package main

import (
	"bytes"
	"strings"
	"testing"

	otellog "go.opentelemetry.io/otel/log"
	"go.opentelemetry.io/otel/log/noop"
)

// Without an OTLP endpoint the wrapper only passes the output through,
// line for line and unchanged.
func TestTeePassesOutputThrough(t *testing.T) {
	in := "first\n\n{\"msg\":\"Decision Log\"}\nlast"
	var out bytes.Buffer
	tee(strings.NewReader(in), &out, nil, 0)
	if got, want := out.String(), "first\n\n{\"msg\":\"Decision Log\"}\nlast\n"; got != want {
		t.Fatalf("output = %q, want %q", got, want)
	}
}

// A line above maxLine does not stop the copying: the lines after it still
// arrive. Otherwise the PDP blocks on a full pipe.
func TestTeeKeepsReadingAfterALineAboveMaxLine(t *testing.T) {
	in := strings.Repeat("x", maxLine+1) + "\nafter\n"
	for name, logger := range map[string]otellog.Logger{"console only": nil, "exporting": noop.Logger{}} {
		var out bytes.Buffer
		tee(strings.NewReader(in), &out, logger, 0)
		if out.String() != in {
			t.Errorf("%s: %d of %d bytes passed through", name, out.Len(), len(in))
		}
	}
}

// A decision-log line far beyond bufio's default token size still passes.
func TestTeeLongLine(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	var out bytes.Buffer
	tee(strings.NewReader(long+"\n"), &out, nil, 0)
	if out.Len() != len(long)+1 {
		t.Fatalf("output length = %d, want %d", out.Len(), len(long)+1)
	}
}
