package logbookreader

import (
	"context"
	"errors"
	"net/http"

	"consent-register/chain"
)

// ErrTruncated says a logbook cut its answer off. The chain then counts as
// incomplete rather than risk following only part of it.
var ErrTruncated = errors.New("the logbook cut its answer off")

// Chain implements chain.Logbooks over FSC, like Client: the service
// provider's logbook by its OIN, and every further logbook by the
// dpl.read.nextLogbookId that points to it. Both maps are static
// configuration, without discovery, as for the delivery logbooks.
type Chain struct {
	// ServiceProviders maps a service provider's OIN to the Outway's grant
	// link for its logbook's read service, for example
	// http://cr-outway:8080/ldv-lezen-hbv.
	ServiceProviders map[string]string
	// Logbooks maps a logbook ID as a nextLogbookId names it, for example
	// https://logboek.belastingdienst.nl/data-processing-operations, to the
	// grant link for that logbook's read service.
	Logbooks map[string]string
	HTTP     *http.Client
}

// ServiceProvider implements chain.Logbooks.
func (c Chain) ServiceProvider(ctx context.Context, serviceProviderOIN, traceID string) (chain.Answer, error) {
	base, ok := c.ServiceProviders[serviceProviderOIN]
	if !ok {
		return chain.Answer{}, chain.ErrUnknownLogbook
	}
	return c.read(ctx, base, traceID)
}

// Read implements chain.Logbooks.
func (c Chain) Read(ctx context.Context, logbookID, traceID string) (chain.Answer, error) {
	base, ok := c.Logbooks[logbookID]
	if !ok {
		return chain.Answer{}, chain.ErrUnknownLogbook
	}
	return c.read(ctx, base, traceID)
}

func (c Chain) read(ctx context.Context, base, traceID string) (chain.Answer, error) {
	answer, truncated, err := read(ctx, c.HTTP, base, traceID)
	if err != nil {
		return chain.Answer{}, err
	}
	if truncated {
		return chain.Answer{}, ErrTruncated
	}
	out := chain.Answer{Organisation: answer.Metadata.OrganizationName, Records: make([]chain.Record, 0, len(answer.Operations))}
	for _, operation := range answer.Operations {
		out.Records = append(out.Records, chain.Record{
			ActivityURI:   operation.Attributes.DPL.Core.ProcessingActivityID,
			NextLogbookID: operation.Attributes.DPL.Read.NextLogbookID,
		})
	}
	return out, nil
}
