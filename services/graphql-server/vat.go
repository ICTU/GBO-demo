package main

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"time"

	"github.com/graphql-go/graphql"
	"go.opentelemetry.io/otel/trace"
)

// ── VAT registrations ─────────────────────────────────────────────────────────
// The view behind the VAT number attestation for a business wallet: the
// current VAT registration of one company. gbo-semantiek v0.3 has no VAT
// data, so these types are this demo's own. The companies and their numbers
// are made up.

// VATRegistration is one VAT registration as the source keeps it.
type VATRegistration struct {
	BtwIdentificatienummer        string  `json:"btwIdentificatienummer"`
	Naam                          string  `json:"naam"`
	Begindatum                    string  `json:"begindatum"`
	Einddatum                     *string `json:"einddatum"`
	IntracommunautaireTransacties bool    `json:"intracommunautaireTransacties"`
}

// Company is a legal person the Belastingdienst knows.
type Company struct {
	KvkNummer      string           `json:"kvkNummer"`
	StatutaireNaam string           `json:"statutaireNaam"`
	BtwRegistratie *VATRegistration `json:"btwRegistratie"`
}

// currentRegistration returns the VAT registration that is valid on day, or
// nil: a company that never had one, whose registration has ended or whose
// registration has not started. The last day of a registration still counts.
func (c Company) currentRegistration(day time.Time) (*VATRegistration, error) {
	r := c.BtwRegistratie
	if r == nil {
		return nil, nil
	}
	today := day.Format(time.DateOnly)
	for _, date := range []*string{&r.Begindatum, r.Einddatum} {
		if date == nil {
			continue
		}
		if _, err := time.Parse(time.DateOnly, *date); err != nil {
			return nil, fmt.Errorf("VAT registration of %s: %w", c.StatutaireNaam, err)
		}
	}
	if today < r.Begindatum || (r.Einddatum != nil && today > *r.Einddatum) {
		return nil, nil
	}
	return r, nil
}

// loadCompanies returns the companies indexed by KvK number.
func loadCompanies(path string) (map[string]Company, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read %s: %w", path, err)
	}
	var companies []Company
	if err := json.Unmarshal(data, &companies); err != nil {
		return nil, fmt.Errorf("parse %s: %w", path, err)
	}
	store := make(map[string]Company, len(companies))
	for _, c := range companies {
		store[c.KvkNummer] = c
	}
	slog.Info("mock data loaded", "companies", len(store))
	return store, nil
}

var kvkNummerScalar = stringScalar("KvkNummer", "Nummer van een onderneming in het Handelsregister: 8 cijfers.")

var btwRegistratieType = graphql.NewObject(graphql.ObjectConfig{
	Name: "BtwRegistratie",
	Fields: graphql.Fields{
		"btwIdentificatienummer":        {Type: graphql.NewNonNull(graphql.String)},
		"naam":                          {Type: graphql.NewNonNull(graphql.String)},
		"begindatum":                    {Type: graphql.NewNonNull(datumScalar)},
		"intracommunautaireTransacties": {Type: graphql.NewNonNull(graphql.Boolean)},
		"statutaireNaam":                {Type: graphql.NewNonNull(graphql.String)},
		"euid":                          {Type: graphql.NewNonNull(graphql.String)},
	},
})

// btwRegistratieField answers with the current registration only. The
// selection is made here, as in akteVanOverlijden of the BRP: the caller
// gets a registration to attest or nothing, and need not judge dates. It is
// a list of none or one: what the mapping profile gbo-simple-v1 takes.
func btwRegistratieField(tracer trace.Tracer, companies map[string]Company, now func() time.Time) *graphql.Field {
	return &graphql.Field{
		Type: graphql.NewList(graphql.NewNonNull(btwRegistratieType)),
		Args: graphql.FieldConfigArgument{
			"kvkNummer": {Type: graphql.NewNonNull(kvkNummerScalar)},
		},
		Resolve: func(p graphql.ResolveParams) (interface{}, error) {
			_, span := tracer.Start(p.Context, "resolve.btwRegistratie")
			defer span.End()

			kvkNummer, _ := p.Args["kvkNummer"].(string)
			facts := queryFactsFrom(p.Context)
			facts.noteCompanyAsked()
			company, exists := companies[kvkNummer]
			if !exists {
				return []map[string]interface{}{}, nil
			}
			// Looking the company up is the processing, whether or not it
			// has a current registration.
			facts.noteCompany(kvkNummer)
			registration, err := company.currentRegistration(now())
			if err != nil {
				return nil, err
			}
			if registration == nil {
				return []map[string]interface{}{}, nil
			}
			return []map[string]interface{}{{
				"btwIdentificatienummer":        registration.BtwIdentificatienummer,
				"naam":                          registration.Naam,
				"begindatum":                    registration.Begindatum,
				"intracommunautaireTransacties": registration.IntracommunautaireTransacties,
				"statutaireNaam":                company.StatutaireNaam,
				"euid":                          euidPrefix + company.KvkNummer,
			}}, nil
		},
	}
}

// euidPrefix makes a European Unique Identifier of a KvK number: country,
// register and number. Directive (EU) 2017/1132 establishes the EUID.
const euidPrefix = "NLNHR."
