package main

import (
	"encoding/json"
	"fmt"
	"math"
	"slices"
	"strconv"
	"time"

	asimapping "gbo-demo/asi-mapping"
	"gbo-demo/eudi-adapter/internal/gbosimplev1"

	"github.com/graphql-go/graphql/language/ast"
	"github.com/graphql-go/graphql/language/parser"
	"github.com/graphql-go/graphql/language/source"
)

const sourceMetadataMediaType = "application/json"

type sourceMetadataDocument struct {
	SchemaVersion string                     `json:"schema_version"`
	SourceOIN     string                     `json:"source_oin"`
	Version       string                     `json:"version"`
	IssuedAt      string                     `json:"issued_at"`
	ExpiresAt     string                     `json:"expires_at"`
	Capabilities  sourceMetadataCapabilities `json:"capabilities"`
}

type sourceMetadataCapabilities struct {
	EUDI *sourceEUDICapability `json:"eudi,omitempty"`
	// ASI is validated here and kept in the release with the payload; the
	// ASIP does not read it yet.
	ASI *asimapping.Capability `json:"asi,omitempty"`
}

// errASIOnly rejects a document without EUDI attestations that offers asi:
// a source that only offers attributes for verification issues nothing, and
// what it needs instead of the issuer certificates is not settled yet.
var errASIOnly = fmt.Errorf("source metadata with asi only is not supported yet")

type sourceEUDICapability struct {
	Version      string                        `json:"version"`
	Attestations []sourceAttestationDefinition `json:"attestations"`
}

func (d sourceMetadataDocument) eudiAttestations() []sourceAttestationDefinition {
	if d.Capabilities.EUDI == nil {
		return nil
	}
	return d.Capabilities.EUDI.Attestations
}

type sourceAttestationDefinition struct {
	TypeID      string `json:"type_id"`
	TypeVersion string `json:"type_version"`
	// Subject is whom the attestation is about, and so what
	// graphql.subject_variable receives: subjectPerson (the default when
	// absent) a BSN, subjectOrganisation a KvK number.
	Subject        string         `json:"subject,omitempty"`
	Offers         []sourceOffer  `json:"offers"`
	GraphQL        sourceGraphQL  `json:"graphql"`
	MappingProfile string         `json:"mapping_profile"`
	Display        sourceDisplays `json:"display"`
	Claims         sourceClaims   `json:"claims"`
}

type sourceOffer struct {
	ID          string         `json:"id"`
	Label       string         `json:"label"`
	Description string         `json:"description,omitempty"`
	Parameters  map[string]any `json:"parameters"`
}

type sourceGraphQL struct {
	ServiceReference string                     `json:"service_reference,omitempty"`
	Endpoint         string                     `json:"endpoint"`
	Document         string                     `json:"document"`
	SubjectVariable  string                     `json:"subject_variable"`
	Parameters       map[string]sourceParameter `json:"parameters"`
	ResultPointer    string                     `json:"result_pointer"`
}

type sourceParameter struct {
	Type     string `json:"type"`
	Required bool   `json:"required"`
}

type mappingRule = gbosimplev1.Rule

type activeSourceMetadata struct {
	Version      string
	SourceID     string
	SourceOIN    string
	TypeID       string
	Definition   sourceAttestationDefinition
	VCT          string
	VCTIntegrity string
	CacheState   string
}

type sourceMetadataRuntime interface {
	current(now time.Time) (*activeSourceMetadata, error)
}

func validateSourceAttestation(definition sourceAttestationDefinition) error {
	if !typeIDPattern.MatchString(definition.TypeID) {
		return fmt.Errorf("type_id has an invalid format")
	}
	if !numericVersionPattern.MatchString(definition.TypeVersion) {
		return fmt.Errorf("type_version has an invalid format")
	}
	switch definition.Subject {
	case "", subjectPerson, subjectOrganisation:
	default:
		return fmt.Errorf("subject must be %q or %q", subjectPerson, subjectOrganisation)
	}
	if definition.GraphQL.SubjectVariable == "" {
		return fmt.Errorf("graphql.subject_variable is required")
	}
	// An offer's parameter by that name would replace the established subject.
	if _, taken := definition.GraphQL.Parameters[definition.GraphQL.SubjectVariable]; taken {
		return fmt.Errorf("graphql.parameters must not name the subject variable %q", definition.GraphQL.SubjectVariable)
	}
	if definition.GraphQL.ResultPointer == "" {
		return fmt.Errorf("graphql.result_pointer is required")
	}
	if err := validateSourceOffers(definition); err != nil {
		return err
	}
	if definition.MappingProfile != "gbo-simple-v1" {
		return fmt.Errorf("unsupported mapping_profile %q", definition.MappingProfile)
	}
	if err := validateSourceClaims(definition); err != nil {
		return err
	}
	if err := validateSourceDisplay(definition); err != nil {
		return err
	}
	document, err := parser.Parse(parser.ParseParams{Source: source.NewSource(&source.Source{Body: []byte(definition.GraphQL.Document), Name: "source-metadata.graphql"})})
	if err != nil {
		return fmt.Errorf("invalid GraphQL document: %w", err)
	}
	operationCount := 0
	for _, node := range document.Definitions {
		if operation, ok := node.(*ast.OperationDefinition); ok {
			operationCount++
			if operation.Operation != ast.OperationTypeQuery {
				return fmt.Errorf("GraphQL document must contain a query operation")
			}
			if err := asksAboutTheSubject(operation, definition); err != nil {
				return err
			}
		}
	}
	if operationCount != 1 {
		return fmt.Errorf("GraphQL document must contain exactly one query operation")
	}
	return nil
}

// subjectArgument is the argument in which a source takes the subject of a
// lookup, the one the policies read it from.
func (d sourceAttestationDefinition) subjectArgument() string {
	if d.Subject == subjectOrganisation {
		return "kvkNummer"
	}
	return "bsn"
}

// asksAboutTheSubject checks that every lookup of the query is about the
// subject the wallet disclosed: another argument may name someone else.
// Otherwise the source would answer about whomever the query or an offer
// names, under the disclosed subject.
func asksAboutTheSubject(query *ast.OperationDefinition, definition sourceAttestationDefinition) error {
	name, variable := definition.subjectArgument(), definition.GraphQL.SubjectVariable
	// The policies take a company from the variable of that name only, so any
	// other would be refused at every issuance.
	if definition.Subject == subjectOrganisation && variable != name {
		return fmt.Errorf("graphql.subject_variable of an attestation about an organisation must be %q, not %q", name, variable)
	}
	for _, selection := range query.SelectionSet.Selections {
		field, ok := selection.(*ast.Field)
		if !ok {
			return fmt.Errorf("the GraphQL query must name its lookups itself, not in a fragment")
		}
		if !slices.ContainsFunc(field.Arguments, func(argument *ast.Argument) bool {
			value, ok := argument.Value.(*ast.Variable)
			return ok && argument.Name.Value == name && value.Name.Value == variable
		}) {
			return fmt.Errorf("the lookup %q does not take the subject variable $%s as its argument %q", field.Name.Value, variable, name)
		}
	}
	return nil
}

func validateSourceOffers(definition sourceAttestationDefinition) error {
	if len(definition.Offers) == 0 {
		return fmt.Errorf("offers must contain at least one concrete issuance option")
	}
	seen := make(map[string]struct{}, len(definition.Offers))
	for _, offer := range definition.Offers {
		if offer.ID == "" || offer.Label == "" {
			return fmt.Errorf("offer id and label are required")
		}
		if _, duplicate := seen[offer.ID]; duplicate {
			return fmt.Errorf("duplicate offer id %q", offer.ID)
		}
		seen[offer.ID] = struct{}{}
		for name, parameter := range definition.GraphQL.Parameters {
			value, supplied := offer.Parameters[name]
			if !supplied {
				if parameter.Required {
					return fmt.Errorf("offer %q has no value for required parameter %q", offer.ID, name)
				}
				continue
			}
			if _, err := formatOfferParameter(name, parameter.Type, value); err != nil {
				return fmt.Errorf("offer %q: %w", offer.ID, err)
			}
		}
		for name := range offer.Parameters {
			if _, declared := definition.GraphQL.Parameters[name]; !declared {
				return fmt.Errorf("offer %q supplies undeclared parameter %q", offer.ID, name)
			}
		}
	}
	return nil
}

func formatOfferParameter(name, parameterType string, value any) (string, error) {
	switch parameterType {
	case "string":
		text, ok := value.(string)
		if !ok {
			return "", fmt.Errorf("source parameter %q must be a string", name)
		}
		return text, nil
	case "date":
		text, ok := value.(string)
		if !ok {
			return "", fmt.Errorf("source parameter %q must be an ISO date", name)
		}
		if _, err := time.Parse(time.DateOnly, text); err != nil {
			return "", fmt.Errorf("source parameter %q must be an ISO date", name)
		}
		return text, nil
	case "integer":
		switch number := value.(type) {
		case float64:
			if number != float64(int64(number)) {
				return "", fmt.Errorf("source parameter %q must be an integer", name)
			}
			return strconv.FormatInt(int64(number), 10), nil
		case int:
			return strconv.Itoa(number), nil
		case int64:
			return strconv.FormatInt(number, 10), nil
		case json.Number:
			integer, err := number.Int64()
			if err != nil {
				return "", fmt.Errorf("source parameter %q must be an integer", name)
			}
			return strconv.FormatInt(integer, 10), nil
		default:
			return "", fmt.Errorf("source parameter %q must be an integer", name)
		}
	case "number":
		var number float64
		switch value := value.(type) {
		case float64:
			number = value
		case float32:
			number = float64(value)
		case int:
			number = float64(value)
		case int64:
			number = float64(value)
		case json.Number:
			parsed, err := value.Float64()
			if err != nil {
				return "", fmt.Errorf("source parameter %q must be a number", name)
			}
			number = parsed
		default:
			return "", fmt.Errorf("source parameter %q must be a number", name)
		}
		if math.IsNaN(number) || math.IsInf(number, 0) {
			return "", fmt.Errorf("source parameter %q must be a finite number", name)
		}
		return strconv.FormatFloat(number, 'g', -1, 64), nil
	case "boolean":
		boolean, ok := value.(bool)
		if !ok {
			return "", fmt.Errorf("source parameter %q must be a boolean", name)
		}
		return strconv.FormatBool(boolean), nil
	default:
		return "", fmt.Errorf("source parameter %q has unsupported type %q", name, parameterType)
	}
}

func validateGraphQLEndpoint(graphql sourceGraphQL, transport string) error {
	switch transport {
	case sourceTransportFSC:
		if !serviceReferencePattern.MatchString(graphql.ServiceReference) {
			return fmt.Errorf("service_reference is required and must be valid for FSC transport")
		}
		return validateAbsoluteURLPath(graphql.Endpoint)
	case sourceTransportUnsecured:
		if graphql.ServiceReference != "" {
			return fmt.Errorf("service_reference is not allowed for unsecured transport")
		}
		return validateAbsoluteUnsecuredEndpoint(graphql.Endpoint)
	default:
		return fmt.Errorf("unsupported data transport %q", transport)
	}
}

func (s *activeSourceMetadata) current(_ time.Time) (*activeSourceMetadata, error) {
	return s, nil
}

func (s *activeSourceMetadata) queryPlan(subject string, supplied map[string][]string) (sourceQueryPlan, error) {
	variables := map[string]any{s.Definition.GraphQL.SubjectVariable: subject}
	for name, parameter := range s.Definition.GraphQL.Parameters {
		values, configured := supplied[name]
		if configured && len(values) != 1 {
			return sourceQueryPlan{}, fmt.Errorf("source parameter %q must occur exactly once", name)
		}
		if configured {
			value, err := parseSourceParameter(name, parameter.Type, values[0])
			if err != nil {
				return sourceQueryPlan{}, err
			}
			variables[name] = value
		} else if parameter.Required {
			return sourceQueryPlan{}, fmt.Errorf("no runtime value for required source parameter %q", name)
		}
	}
	for name := range supplied {
		if _, declared := s.Definition.GraphQL.Parameters[name]; !declared {
			return sourceQueryPlan{}, fmt.Errorf("request supplies undeclared source parameter %q", name)
		}
	}
	if !s.matchesPublishedOffer(supplied, variables) {
		return sourceQueryPlan{}, fmt.Errorf("source parameters do not match a published offer")
	}
	return sourceQueryPlan{ServiceReference: s.Definition.GraphQL.ServiceReference, Endpoint: s.Definition.GraphQL.Endpoint, Query: s.Definition.GraphQL.Document, Variables: variables}, nil
}

func (s *activeSourceMetadata) matchesPublishedOffer(supplied map[string][]string, variables map[string]any) bool {
	for _, offer := range s.Definition.Offers {
		if len(offer.Parameters) != len(supplied) {
			continue
		}
		matches := true
		for name, offeredValue := range offer.Parameters {
			parameter, declared := s.Definition.GraphQL.Parameters[name]
			if !declared {
				matches = false
				break
			}
			offered, err := formatOfferParameter(name, parameter.Type, offeredValue)
			if err != nil {
				matches = false
				break
			}
			requested, err := formatOfferParameter(name, parameter.Type, variables[name])
			if err != nil || requested != offered {
				matches = false
				break
			}
		}
		if matches {
			return true
		}
	}
	return false
}

func parseSourceParameter(name, parameterType, raw string) (any, error) {
	switch parameterType {
	case "string":
		return raw, nil
	case "integer":
		value, err := strconv.ParseInt(raw, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("source parameter %q must be an integer", name)
		}
		return value, nil
	case "number":
		value, err := strconv.ParseFloat(raw, 64)
		if err != nil || math.IsNaN(value) || math.IsInf(value, 0) {
			return nil, fmt.Errorf("source parameter %q must be a finite number", name)
		}
		return value, nil
	case "boolean":
		value, err := strconv.ParseBool(raw)
		if err != nil {
			return nil, fmt.Errorf("source parameter %q must be a boolean", name)
		}
		return value, nil
	case "date":
		if _, err := time.Parse(time.DateOnly, raw); err != nil {
			return nil, fmt.Errorf("source parameter %q must be an ISO date", name)
		}
		return raw, nil
	default:
		return nil, fmt.Errorf("source parameter %q has unsupported type %q", name, parameterType)
	}
}

func (s *activeSourceMetadata) project(rawGraphQL []byte) (gbosimplev1.Projection, error) {
	root, err := gbosimplev1.DecodeJSON(rawGraphQL)
	if err != nil {
		return gbosimplev1.Projection{}, fmt.Errorf("decode GraphQL response for source projection: %w", err)
	}
	projection, err := gbosimplev1.Project(root, s.Definition.GraphQL.ResultPointer, s.Definition.mapping())
	if err != nil {
		return gbosimplev1.Projection{}, fmt.Errorf("project source response: %w", err)
	}
	return projection, nil
}
