// Package logbookreader reads logbooks for the register through the
// register's Outway (cr-outway) and the FSC read service of each logbook:
// POST /data-processing-operations with one traceId, the reduced read API
// of ldv-logboek. The Inway in front of the logbook puts the request to
// the PDP (LDV_READ_FSC).
//
// Client reads a source's delivery logbook, for the uses of a consent
// (#686). Chain reads the service provider's logbook and the logbooks its
// records point to, for the reason of a use (package chain).
package logbookreader

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"consent-register/uses"
)

// Client implements uses.Logbooks.
type Client struct {
	// Services maps a logbook ID (peer ID plus read service name) to the
	// Outway's grant link for that read service, for example
	// http://cr-outway:8080/ldv-lezen-bd. No discovery: static, as #686
	// says.
	Services map[string]string
	HTTP     *http.Client
}

// Read implements uses.Logbooks.
func (c Client) Read(ctx context.Context, logbookID, traceID string) ([]uses.Record, bool, error) {
	base, ok := c.Services[logbookID]
	if !ok {
		return nil, false, uses.ErrNoReadService
	}
	answer, truncated, err := read(ctx, c.HTTP, base, traceID)
	if err != nil {
		return nil, false, err
	}
	records := make([]uses.Record, 0, len(answer.Operations))
	for _, operation := range answer.Operations {
		start, err := time.Parse(time.RFC3339Nano, operation.StartTime)
		if err != nil {
			return nil, false, fmt.Errorf("the logbook sent startTime %q: %w", operation.StartTime, err)
		}
		records = append(records, uses.Record{
			StartTime:    start,
			ActivityURI:  operation.Attributes.DPL.Core.ProcessingActivityID,
			Organisation: answer.Metadata.OrganizationName,
		})
	}
	return records, truncated, nil
}

// readAnswer is what the register decodes of a reduced read answer: the
// organisation, and per record its start time, activity and pointer.
// Nothing else is decoded, so nothing else can be passed on.
type readAnswer struct {
	Metadata struct {
		OrganizationName string `json:"organizationName"`
	} `json:"metadata"`
	Operations []struct {
		TraceID    string `json:"traceId"`
		StartTime  string `json:"startTime"`
		Attributes struct {
			// The read side nests the attributes and spells them in
			// camelCase: dpl.core.processing_activity_id on the write side
			// is attributes.dpl.core.processingActivityId here.
			DPL struct {
				Core struct {
					ProcessingActivityID string `json:"processingActivityId"`
				} `json:"core"`
				Read struct {
					NextLogbookID string `json:"nextLogbookId"`
				} `json:"read"`
			} `json:"dpl"`
		} `json:"attributes"`
	} `json:"dataProcessingOperations"`
}

// read reads one logbook by trace ID through its grant link. It keeps only
// the records of that trace, and reports whether the logbook cut the
// answer off (ldv-logboek's Gbo-Ldv-Truncated, a local extension: the read
// API has no paging).
func read(ctx context.Context, client *http.Client, base, traceID string) (readAnswer, bool, error) {
	var answer readAnswer
	body, err := json.Marshal(map[string]string{"traceId": traceID})
	if err != nil {
		return answer, false, err
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodPost,
		strings.TrimRight(base, "/")+"/data-processing-operations", bytes.NewReader(body))
	if err != nil {
		return answer, false, fmt.Errorf("build read request: %w", err)
	}
	request.Header.Set("Content-Type", "application/json")
	if client == nil {
		client = http.DefaultClient
	}
	response, err := client.Do(request)
	if err != nil {
		return answer, false, fmt.Errorf("read the logbook: %w", err)
	}
	defer func() { _ = response.Body.Close() }()
	if response.StatusCode != http.StatusOK {
		detail, _ := io.ReadAll(io.LimitReader(response.Body, 512))
		return answer, false, fmt.Errorf("the logbook answered %d: %s", response.StatusCode, strings.TrimSpace(string(detail)))
	}
	if err := json.NewDecoder(io.LimitReader(response.Body, 4<<20)).Decode(&answer); err != nil {
		return answer, false, fmt.Errorf("decode the logbook answer: %w", err)
	}
	// The read is by trace ID; a record of another trace is not part of
	// this one.
	kept := answer.Operations[:0]
	for _, operation := range answer.Operations {
		if operation.TraceID == traceID {
			kept = append(kept, operation)
		}
	}
	answer.Operations = kept
	return answer, response.Header.Get("Gbo-Ldv-Truncated") == "true", nil
}
