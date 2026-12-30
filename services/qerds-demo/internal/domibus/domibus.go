// Package domibus talks to an access point of the European Commission's
// Domibus, over its default web service plugin.
package domibus

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"

	"gbo-demo/qerds-demo/internal/delivery"
)

// maxAnswer holds the largest document the agreement (pmode.xml) allows, in
// base64.
const maxAnswer = 8 << 20

const (
	ebms    = "http://docs.oasis-open.org/ebxml-msg/ebms/v3.0/ns/core/200704/"
	partyID = "urn:oasis:names:tc:ebcore:partyid-type:unregistered"
)

// AccessPoint is one Domibus.
type AccessPoint struct {
	// Base is the address of the server, without /domibus.
	Base string
	HTTP *http.Client
}

type answer struct {
	Messaging struct {
		Properties []struct {
			Name  string `xml:"name,attr"`
			Value string `xml:",chardata"`
		} `xml:"UserMessage>MessageProperties>Property"`
	} `xml:"Header>Messaging"`
	Body struct {
		Pending   []string `xml:"listPendingMessagesResponse>messageID"`
		Status    string   `xml:"getStatusResponse"`
		Documents []string `xml:"retrieveMessageResponse>payload>value"`
		Fault     *struct {
			Reason string `xml:"Reason>Text"`
			Code   string `xml:"Detail>FaultDetail>code"`
			Detail string `xml:"Detail>FaultDetail>message"`
		} `xml:"Fault"`
	} `xml:"Body"`
}

func (a AccessPoint) call(ctx context.Context, header, body string) (answer, error) {
	envelope := `<soap:Envelope xmlns:soap="http://www.w3.org/2003/05/soap-envelope" xmlns:eb="` + ebms +
		`" xmlns:ws="http://eu.domibus.wsplugin/"><soap:Header>` + header + `</soap:Header><soap:Body>` + body + `</soap:Body></soap:Envelope>`
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, a.Base+"/domibus/services/wsplugin", strings.NewReader(envelope))
	if err != nil {
		return answer{}, err
	}
	req.Header.Set("Content-Type", "application/soap+xml")
	res, err := a.HTTP.Do(req)
	var dial *net.OpError
	if errors.As(err, &dial) && dial.Op == "dial" {
		return answer{}, refused{err}
	}
	if err != nil {
		return answer{}, err
	}
	defer func() { _ = res.Body.Close() }()
	raw, err := io.ReadAll(io.LimitReader(res.Body, maxAnswer))
	if err != nil {
		return answer{}, err
	}
	var out answer
	err = xml.Unmarshal(raw, &out)
	if f := out.Body.Fault; err == nil && f != nil {
		return answer{}, fmt.Errorf("access point: %s: %s %s", strings.TrimSpace(f.Reason), f.Code, f.Detail)
	}
	if res.StatusCode != http.StatusOK {
		err := fmt.Errorf("access point answered %s", res.Status)
		if res.StatusCode == http.StatusNotFound || res.StatusCode == http.StatusServiceUnavailable {
			err = refused{err}
		}
		return answer{}, err
	}
	return out, err
}

// refused is an error after which it is certain that the access point did
// nothing: it could not be reached, or the server runs but Domibus not yet.
type refused struct{ error }

func text(s string) string {
	var b bytes.Buffer
	_ = xml.EscapeText(&b, []byte(s))
	return b.String()
}

// Submit hands a message over for delivery; the access point sends it later.
// After an error the message may still have been taken, unless notTaken.
func (a AccessPoint) Submit(ctx context.Context, m delivery.Message) (notTaken bool, err error) {
	header := fmt.Sprintf(`<eb:Messaging><eb:UserMessage><eb:MessageInfo><eb:MessageId>%[5]s</eb:MessageId></eb:MessageInfo><eb:PartyInfo>`+
		`<eb:From><eb:PartyId type="%[1]s">demo-authority</eb:PartyId><eb:Role>%[2]ssender</eb:Role></eb:From>`+
		`<eb:To><eb:PartyId type="%[1]s">demo-company</eb:PartyId><eb:Role>%[2]sreceiver</eb:Role></eb:To></eb:PartyInfo>`+
		`<eb:CollaborationInfo><eb:Service type="urn:gbo-demo">urn:gbo-demo:formal-message</eb:Service><eb:Action>Deliver</eb:Action></eb:CollaborationInfo>`+
		`<eb:MessageProperties><eb:Property name="originalSender">%[3]s</eb:Property><eb:Property name="finalRecipient">%[4]s</eb:Property></eb:MessageProperties>`+
		`<eb:PayloadInfo><eb:PartInfo href="cid:message"><eb:PartProperties><eb:Property name="MimeType">application/pdf</eb:Property></eb:PartProperties></eb:PartInfo></eb:PayloadInfo>`+
		`</eb:UserMessage></eb:Messaging>`, partyID, ebms, text(m.Sender), text(m.Recipient), text(m.ID))
	_, err = a.call(ctx, header, `<ws:submitRequest><payload payloadId="cid:message" contentType="application/pdf"><value>`+
		base64.StdEncoding.EncodeToString(m.Document)+`</value></payload></ws:submitRequest>`)
	return errors.As(err, new(refused)), err
}

// Progress is how far the delivery of a message this access point sends is.
// A receiver that refuses the message and one that is down look the same
// here: Domibus tries both again.
func (a AccessPoint) Progress(ctx context.Context, id string) (delivery.Progress, error) {
	out, err := a.call(ctx, "", "<ws:statusRequestWithAccessPointRole><messageID>"+text(id)+"</messageID><accessPointRole>SENDING</accessPointRole></ws:statusRequestWithAccessPointRole>")
	if err != nil {
		return "", err
	}
	switch out.Body.Status {
	case "READY_TO_SEND", "SEND_ENQUEUED", "SEND_IN_PROGRESS", "WAITING_FOR_RECEIPT":
		return delivery.UnderWay, nil
	case "SEND_ATTEMPT_FAILED", "WAITING_FOR_RETRY":
		return delivery.Retrying, nil
	case "ACKNOWLEDGED", "ACKNOWLEDGED_WITH_WARNING":
		return delivery.Received, nil
	case "SEND_FAILURE":
		return delivery.Failed, nil
	case "NOT_FOUND", "DELETED":
		return delivery.Lost, nil
	}
	return "", fmt.Errorf("access point gave status %q", out.Body.Status)
}

// Pending are the ids of the messages that came in and are not taken yet.
func (a AccessPoint) Pending(ctx context.Context) ([]string, error) {
	out, err := a.call(ctx, "", "<ws:listPendingMessagesRequest/>")
	return out.Body.Pending, err
}

// Read returns a message that came in. It stays at the access point until
// Take.
func (a AccessPoint) Read(ctx context.Context, id string) (delivery.Message, error) {
	out, err := a.call(ctx, "", `<ws:retrieveMessageRequest markAsDownloaded="false"><messageID>`+text(id)+"</messageID></ws:retrieveMessageRequest>")
	if err != nil {
		return delivery.Message{}, err
	}
	if len(out.Body.Documents) != 1 {
		return delivery.Message{}, fmt.Errorf("message %s has %d documents", id, len(out.Body.Documents))
	}
	m := delivery.Message{ID: id}
	for _, p := range out.Messaging.Properties {
		switch p.Name {
		case "originalSender":
			m.Sender = p.Value
		case "finalRecipient":
			m.Recipient = p.Value
		}
	}
	m.Document, err = base64.StdEncoding.DecodeString(out.Body.Documents[0])
	return m, err
}

// Take tells the access point that the message is kept elsewhere: it deletes
// it.
func (a AccessPoint) Take(ctx context.Context, id string) error {
	_, err := a.call(ctx, "", "<ws:markMessageAsDownloadedRequest><messageID>"+text(id)+"</messageID></ws:markMessageAsDownloadedRequest>")
	return err
}
