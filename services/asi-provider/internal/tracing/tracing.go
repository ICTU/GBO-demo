// Package tracing ties the ASIP's spans to FSC, as the eudi-adapter does.
// Every request to the ASIP gets one Fsc-Transaction-Id, for its one query to
// the authentic source. Without an incoming traceparent the trace id is that
// id, so the FSC transaction log, the PDP decision log and the trace share
// one value, and the developer portal finds the transaction from the trace.
//
// Spans carry no BSN and no attribute value: names and identifiers only.
package tracing

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"strings"
	"time"

	"github.com/google/uuid"
	"go.opentelemetry.io/contrib/instrumentation/net/http/otelhttp"
	"go.opentelemetry.io/otel"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracegrpc"
	"go.opentelemetry.io/otel/propagation"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.24.0"
	"go.opentelemetry.io/otel/trace"
)

// TransactionIDAttribute is the span attribute the developer portal reads
// the FSC transaction from.
const TransactionIDAttribute = "gbo.fsc.transaction_id"

type transactionKey struct{}

// Init sets the W3C trace context propagator, and the OTLP exporter when
// OTEL_EXPORTER_OTLP_ENDPOINT is set; without it no span is exported (the
// service on its own, the tests). It returns the shutdown of the exporter.
func Init(ctx context.Context, serviceName string) (func(context.Context) error, error) {
	otel.SetTextMapPropagator(propagation.NewCompositeTextMapPropagator(propagation.TraceContext{}, propagation.Baggage{}))
	endpoint := os.Getenv("OTEL_EXPORTER_OTLP_ENDPOINT")
	if endpoint == "" {
		return func(context.Context) error { return nil }, nil
	}
	exp, err := otlptracegrpc.New(ctx, otlpTraceOptions(endpoint)...)
	if err != nil {
		return nil, fmt.Errorf("OTLP exporter: %w", err)
	}
	res, err := resource.New(ctx, resource.WithAttributes(semconv.ServiceName(serviceName)))
	if err != nil {
		return nil, err
	}
	tp := sdktrace.NewTracerProvider(
		sdktrace.WithBatcher(exp, sdktrace.WithBatchTimeout(100*time.Millisecond)),
		sdktrace.WithResource(res),
	)
	otel.SetTracerProvider(tp)
	return tp.Shutdown, nil
}

// Middleware mints the request's Fsc-Transaction-Id, ties the trace to it
// when the caller sent no traceparent, and starts the server span. The span
// is named after the method and path, which hold no personal data, and
// carries the transaction id: with a traceparent of the caller (a QTSP sends
// one per call) the trace id differs from it, and a trace consumer finds the
// FSC transaction of the request on its server span.
func Middleware(next http.Handler, serviceName string) http.Handler {
	// The server span exists only inside otelhttp: the transaction id goes
	// on it there, from the context this middleware sets.
	withTransaction := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if id, ok := r.Context().Value(transactionKey{}).(string); ok {
			trace.SpanFromContext(r.Context()).SetAttributes(attribute.String(TransactionIDAttribute, id))
		}
		next.ServeHTTP(w, r)
	})
	instrumented := otelhttp.NewHandler(withTransaction, serviceName,
		otelhttp.WithSpanNameFormatter(func(_ string, r *http.Request) string { return r.Method + " " + r.URL.Path }),
		otelhttp.WithFilter(func(r *http.Request) bool { return r.URL.Path != "/healthz" }))
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id, err := uuid.NewV7()
		if err != nil {
			http.Error(w, "could not generate a transaction id", http.StatusInternalServerError)
			return
		}
		txID := id.String()
		if r.Header.Get("Traceparent") == "" {
			if span, err := randomSpanID(); err == nil {
				r.Header.Set("Traceparent", "00-"+strings.ReplaceAll(txID, "-", "")+"-"+span+"-01")
			}
		}
		instrumented.ServeHTTP(w, r.WithContext(context.WithValue(r.Context(), transactionKey{}, txID)))
	})
}

// TransactionID returns the Fsc-Transaction-Id of the request in ctx, or a
// fresh UUID v7 outside a request (the Outway rejects other versions).
func TransactionID(ctx context.Context) (string, error) {
	if id, ok := ctx.Value(transactionKey{}).(string); ok {
		return id, nil
	}
	id, err := uuid.NewV7()
	if err != nil {
		return "", fmt.Errorf("generate Fsc-Transaction-Id: %w", err)
	}
	return id.String(), nil
}

func randomSpanID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	return hex.EncodeToString(b[:]), nil
}

// otlpTraceOptions picks how the OTLP exporter reaches the collector. A bare
// host:port, as older deployments set it, keeps the
// plaintext gRPC connection this service always made. A URL, as Aspire sets
// it, is left to the SDK: it reads the scheme (http means plaintext), the
// headers and the certificate settings from the OTEL_EXPORTER_OTLP_*
// variables itself, which WithEndpoint and WithInsecure would override.
func otlpTraceOptions(endpoint string) []otlptracegrpc.Option {
	if endpoint == "" || strings.Contains(endpoint, "://") {
		return nil
	}
	return []otlptracegrpc.Option{otlptracegrpc.WithEndpoint(endpoint), otlptracegrpc.WithInsecure()}
}
