package logbookreader

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	"consent-register/chain"
)

const (
	hbvOIN    = "99999999900000000300"
	bdLogbook = "https://logboek.belastingdienst.nl/data-processing-operations"
	hbvURI    = "https://logboek.hypotheek-bv.test/verwerkingsactiviteiten/hbv-inkomensgegevens-opvragen/v1"
	bdURI     = "https://logboek.belastingdienst.nl/verwerkingsactiviteiten/bd-ib-2025/v1"
)

// readService answers as ldv-logboek's reduced read API does, and keeps
// the path and body of the last request.
func readService(t *testing.T, answer string) (*httptest.Server, *string, *map[string]any) {
	t.Helper()
	var path string
	var body map[string]any
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		path = r.URL.Path
		body = nil
		_ = json.NewDecoder(r.Body).Decode(&body)
		_, _ = w.Write([]byte(answer))
	}))
	t.Cleanup(server.Close)
	return server, &path, &body
}

func TestTheServiceProvidersLogbookIsReadByItsOIN(t *testing.T) {
	server, path, body := readService(t, `{"metadata":{"logbookId":"x","organizationName":"Hypotheek-BV"},"dataProcessingOperations":[
		{"traceId":"`+trace+`","spanId":"00f067aa0ba902b7","name":"n","status":"Ok","startTime":"2026-11-19T09:00:00Z","endTime":"2026-11-19T09:00:01Z",
		 "attributes":{"dpl":{"core":{"processingActivityId":"`+hbvURI+`"},"read":{"nextLogbookId":"`+bdLogbook+`"}}}},
		{"traceId":"00000000000000000000000000000001","spanId":"00f067aa0ba902b8","name":"n","status":"Ok","startTime":"2026-11-19T09:00:00Z","endTime":"2026-11-19T09:00:01Z",
		 "attributes":{"dpl":{"core":{"processingActivityId":"https://other/v1"}}}}]}`)
	reader := Chain{ServiceProviders: map[string]string{hbvOIN: server.URL + "/ldv-lezen-hbv"}, HTTP: server.Client()}

	answer, err := reader.ServiceProvider(context.Background(), hbvOIN, trace)
	if err != nil {
		t.Fatal(err)
	}
	if *path != "/ldv-lezen-hbv/data-processing-operations" || len(*body) != 1 || (*body)["traceId"] != trace {
		t.Errorf("path %s, body %v", *path, *body)
	}
	want := chain.Answer{Organisation: "Hypotheek-BV", Records: []chain.Record{{ActivityURI: hbvURI, NextLogbookID: bdLogbook}}}
	if answer.Organisation != want.Organisation || len(answer.Records) != 1 || answer.Records[0] != want.Records[0] {
		t.Errorf("answer = %+v", answer)
	}
}

func TestAFurtherLogbookIsReadByItsLogbookID(t *testing.T) {
	server, path, _ := readService(t, `{"metadata":{"organizationName":"Belastingdienst"},"dataProcessingOperations":[
		{"traceId":"`+trace+`","startTime":"2026-11-19T09:00:00Z","attributes":{"dpl":{"core":{"processingActivityId":"`+bdURI+`"}}}}]}`)
	reader := Chain{Logbooks: map[string]string{bdLogbook: server.URL + "/ldv-lezen-bd-verwerkingen"}, HTTP: server.Client()}

	answer, err := reader.Read(context.Background(), bdLogbook, trace)
	if err != nil {
		t.Fatal(err)
	}
	if *path != "/ldv-lezen-bd-verwerkingen/data-processing-operations" {
		t.Errorf("path = %s", *path)
	}
	if answer.Organisation != "Belastingdienst" || len(answer.Records) != 1 || answer.Records[0] != (chain.Record{ActivityURI: bdURI}) {
		t.Errorf("answer = %+v", answer)
	}
}

func TestALogbookWithoutAReadServiceIsUnknown(t *testing.T) {
	if _, err := (Chain{}).ServiceProvider(context.Background(), hbvOIN, trace); !errors.Is(err, chain.ErrUnknownLogbook) {
		t.Errorf("service provider: err = %v", err)
	}
	if _, err := (Chain{}).Read(context.Background(), bdLogbook, trace); !errors.Is(err, chain.ErrUnknownLogbook) {
		t.Errorf("logbook: err = %v", err)
	}
}

func TestARefusedChainReadIsAnError(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusUnauthorized)
	}))
	defer server.Close()
	reader := Chain{Logbooks: map[string]string{bdLogbook: server.URL}, HTTP: server.Client()}
	if _, err := reader.Read(context.Background(), bdLogbook, trace); err == nil || errors.Is(err, chain.ErrUnknownLogbook) {
		t.Fatalf("err = %v", err)
	}
}

// A truncated answer keeps the records the logbook did send, pointers
// included, and says it is not whole.
func TestATruncatedChainAnswerKeepsWhatWasRead(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.Header().Set("Gbo-Ldv-Truncated", "true")
		_, _ = w.Write([]byte(`{"metadata":{"organizationName":"Hypotheek-BV"},"dataProcessingOperations":[
			{"traceId":"` + trace + `","startTime":"2026-11-19T09:00:00Z","attributes":{"dpl":{"core":{"processingActivityId":"` + hbvURI + `"},"read":{"nextLogbookId":"` + bdLogbook + `"}}}}]}`))
	}))
	defer server.Close()
	reader := Chain{ServiceProviders: map[string]string{hbvOIN: server.URL}, HTTP: server.Client()}
	answer, err := reader.ServiceProvider(context.Background(), hbvOIN, trace)
	if err != nil {
		t.Fatalf("err = %v", err)
	}
	if !answer.Truncated || answer.Organisation != "Hypotheek-BV" || len(answer.Records) != 1 ||
		answer.Records[0] != (chain.Record{ActivityURI: hbvURI, NextLogbookID: bdLogbook}) {
		t.Fatalf("answer = %+v", answer)
	}
}
