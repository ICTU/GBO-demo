// Package onboarding contains the DvTP admission use cases and business rules.
package onboarding

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

var validPeerID = regexp.MustCompile(`^[A-Za-z0-9]{20}$`)

// Source is a source holder to which a private party can be admitted.
type Source struct {
	PeerID string `json:"peer_id"`
	Name   string `json:"name"`
}

// Participant is a private or technical party's admission state.
type Participant struct {
	PeerID               string   `json:"peer_id"`
	Name                 string   `json:"name"`
	Active               bool     `json:"active"`
	AllowedSourcePeerIDs []string `json:"allowed_source_peer_ids"`
	UpdatedAt            string   `json:"-"`
}

// Integration registers an integrator as processor for a service provider:
// it may connect to a source on that provider's behalf, over an FSC delegated
// connection. The mandate names only the provider. What the integrator may
// ask for follows from the consents given to that provider; a narrower limit
// belongs in the processing agreement between the two.
type Integration struct {
	IntegratorPeerID      string `json:"integrator_peer_id"`
	ServiceProviderPeerID string `json:"service_provider_peer_id"`
}

// Mandate is one integration as the policy reads it, on the integrator's entry.
type Mandate struct {
	PeerID string `json:"peer_id"`
}

// PolicyParticipant is a participant as the OpenFTV feed carries it: its
// admission, and the service providers it may act for when it is an integrator.
type PolicyParticipant struct {
	Participant
	ActsFor []Mandate `json:"acts_for"`
}

// ProviderService is a service a provider asks citizens consent for, with
// the purpose the citizen is shown and the data sets the service may ask
// consent for.
//
// Demo shortcut: the register does not check that a registered data set
// exists. The list of known data sets is the consent portal's
// (CONSENT_KNOWN_SCOPES), so a misspelled data set is registered and never
// asked for. A real deployment derives the data sets from the service
// catalogue (#382), which knows them.
type ProviderService struct {
	Service string   `json:"service"`
	Purpose string   `json:"purpose"`
	Scopes  []string `json:"scopes"`
}

// ServiceProvider registers, by peer ID, what a provider may ask consent for
// and where the consent portal may send the citizen back to. It admits no
// one: the provider still needs an active participant entry.
type ServiceProvider struct {
	PeerID          string            `json:"peer_id"`
	ReturnLocations []string          `json:"return_locations"`
	Services        []ProviderService `json:"services"`
}

// ConsentParticipant is a participant as the consent portal reads it.
type ConsentParticipant struct {
	PeerID          string            `json:"peer_id"`
	Name            string            `json:"name"`
	Active          bool              `json:"active"`
	Services        []ProviderService `json:"services"`
	ReturnLocations []string          `json:"return_locations"`
}

// Configuration contains deployment-specific FSC identities.
type Configuration struct {
	SourceHolders      []Source          `json:"source_holders"`
	SystemParticipants []Participant     `json:"system_participants,omitempty"`
	SeedParticipants   []Participant     `json:"seed_participants,omitempty"`
	Integrations       []Integration     `json:"integrations,omitempty"`
	ServiceProviders   []ServiceProvider `json:"service_providers,omitempty"`
}

type Repository interface {
	List(context.Context) ([]Participant, error)
	Save(context.Context, Participant) error
	UpdateDetails(context.Context, Participant) (bool, error)
	InsertIfAbsent(context.Context, Participant) error
	ToggleActive(context.Context, string) (bool, error)
}

type Service struct {
	repository         Repository
	sources            []Source
	systemParticipants []Participant
	seedParticipants   []Participant
	mandates           map[string][]Mandate
	reservedPeerIDs    map[string]bool
	allowedSources     map[string]bool
	serviceProviders   map[string]ServiceProvider
}

func NewService(repository Repository, configuration Configuration) (*Service, error) {
	if repository == nil {
		return nil, errors.New("repository is required")
	}
	service := &Service{repository: repository, mandates: make(map[string][]Mandate), reservedPeerIDs: make(map[string]bool), allowedSources: make(map[string]bool), serviceProviders: make(map[string]ServiceProvider)}
	for _, source := range configuration.SourceHolders {
		source.PeerID = strings.TrimSpace(source.PeerID)
		source.Name = strings.TrimSpace(source.Name)
		if !validPeerID.MatchString(source.PeerID) {
			return nil, fmt.Errorf("source holder peer_id %q must contain exactly 20 alphanumeric characters", source.PeerID)
		}
		if source.Name == "" {
			return nil, fmt.Errorf("source holder %q requires a name", source.PeerID)
		}
		if service.allowedSources[source.PeerID] {
			return nil, fmt.Errorf("duplicate source holder peer_id %q", source.PeerID)
		}
		service.allowedSources[source.PeerID] = true
		service.sources = append(service.sources, source)
	}
	if len(service.sources) == 0 {
		return nil, errors.New("at least one source holder is required")
	}
	for _, participant := range configuration.SystemParticipants {
		normalized, err := service.normalizeParticipant(participant, false)
		if err != nil {
			return nil, fmt.Errorf("system participant: %w", err)
		}
		if service.reservedPeerIDs[normalized.PeerID] {
			return nil, fmt.Errorf("duplicate system participant peer_id %q", normalized.PeerID)
		}
		service.reservedPeerIDs[normalized.PeerID] = true
		service.systemParticipants = append(service.systemParticipants, normalized)
	}
	seedPeerIDs := make(map[string]bool, len(configuration.SeedParticipants))
	for _, participant := range configuration.SeedParticipants {
		normalized, err := service.normalizeParticipant(participant, true)
		if err != nil {
			return nil, fmt.Errorf("seed participant: %w", err)
		}
		if seedPeerIDs[normalized.PeerID] {
			return nil, fmt.Errorf("duplicate seed participant peer_id %q", normalized.PeerID)
		}
		seedPeerIDs[normalized.PeerID] = true
		service.seedParticipants = append(service.seedParticipants, normalized)
	}
	if err := service.addIntegrations(configuration.Integrations); err != nil {
		return nil, err
	}
	if err := service.addServiceProviders(configuration.ServiceProviders); err != nil {
		return nil, err
	}
	return service, nil
}

func (s *Service) addServiceProviders(providers []ServiceProvider) error {
	for _, provider := range providers {
		peerID := strings.TrimSpace(provider.PeerID)
		if !validPeerID.MatchString(peerID) {
			return fmt.Errorf("service provider peer_id %q must contain exactly 20 alphanumeric characters", peerID)
		}
		if _, exists := s.serviceProviders[peerID]; exists {
			return fmt.Errorf("duplicate service provider peer_id %q", peerID)
		}
		if len(provider.Services) == 0 {
			return fmt.Errorf("service provider %q requires at least one service", peerID)
		}
		for _, location := range provider.ReturnLocations {
			if strings.TrimSpace(location) == "" {
				return fmt.Errorf("service provider %q: return locations must not be empty", peerID)
			}
		}
		services := make([]ProviderService, 0, len(provider.Services))
		seen := make(map[string]bool, len(provider.Services))
		for _, service := range provider.Services {
			service.Service = strings.TrimSpace(service.Service)
			service.Purpose = strings.TrimSpace(service.Purpose)
			if service.Service == "" {
				return fmt.Errorf("service provider %q: every service requires a name", peerID)
			}
			if service.Purpose == "" {
				return fmt.Errorf("service provider %q: service %q requires a purpose", peerID, service.Service)
			}
			if seen[service.Service] {
				return fmt.Errorf("service provider %q: duplicate service %q", peerID, service.Service)
			}
			seen[service.Service] = true
			scopes, err := normalizeScopes(service.Scopes)
			if err != nil {
				return fmt.Errorf("service provider %q: service %q: %w", peerID, service.Service, err)
			}
			service.Scopes = scopes
			services = append(services, service)
		}
		s.serviceProviders[peerID] = ServiceProvider{
			PeerID:          peerID,
			ReturnLocations: append([]string{}, provider.ReturnLocations...),
			Services:        services,
		}
	}
	return nil
}

// normalizeScopes returns the data sets of a service with surrounding
// whitespace removed. A service asks consent for at least one data set, and
// names each once.
func normalizeScopes(scopes []string) ([]string, error) {
	if len(scopes) == 0 {
		return nil, errors.New("at least one data set is required")
	}
	normalized := make([]string, 0, len(scopes))
	seen := make(map[string]bool, len(scopes))
	for _, scope := range scopes {
		scope = strings.TrimSpace(scope)
		if scope == "" {
			return nil, errors.New("data sets must not be empty")
		}
		if seen[scope] {
			return nil, fmt.Errorf("duplicate data set %q", scope)
		}
		seen[scope] = true
		normalized = append(normalized, scope)
	}
	return normalized, nil
}

// addIntegrations validates the configured integrations. An integration does
// not admit anyone: the integrator and the service provider each still need an
// active entry of their own, and the policy fails closed on a mandate whose
// integrator has none.
func (s *Service) addIntegrations(integrations []Integration) error {
	registered := make(map[[2]string]bool, len(integrations))
	for _, integration := range integrations {
		integrator := strings.TrimSpace(integration.IntegratorPeerID)
		provider := strings.TrimSpace(integration.ServiceProviderPeerID)
		if !validPeerID.MatchString(integrator) || !validPeerID.MatchString(provider) {
			return fmt.Errorf("integration %q for %q: peer IDs must contain exactly 20 alphanumeric characters", integrator, provider)
		}
		if integrator == provider {
			return fmt.Errorf("integration %q: an integrator cannot act for itself", integrator)
		}
		if registered[[2]string{integrator, provider}] {
			return fmt.Errorf("duplicate integration %q for %q", integrator, provider)
		}
		registered[[2]string{integrator, provider}] = true
		s.mandates[integrator] = append(s.mandates[integrator], Mandate{PeerID: provider})
	}
	return nil
}

func (s *Service) Sources() []Source { return append([]Source(nil), s.sources...) }

// List returns only operator-managed private participants for the UI. Filtering
// configured technical peers also protects upgrades where such a peer existed
// in the database before it became deployment-managed configuration.
func (s *Service) List(ctx context.Context) ([]Participant, error) {
	participants, err := s.repository.List(ctx)
	if err != nil {
		return nil, err
	}
	privateParticipants := make([]Participant, 0, len(participants))
	for _, participant := range participants {
		if !s.reservedPeerIDs[participant.PeerID] {
			privateParticipants = append(privateParticipants, participant)
		}
	}
	return privateParticipants, nil
}

// ListForPolicy includes configured technical participants in the OpenFTV
// feed without persisting them or exposing them as mutable UI records, and
// attaches each integrator's mandates to its entry.
func (s *Service) ListForPolicy(ctx context.Context) ([]PolicyParticipant, error) {
	participants, err := s.List(ctx)
	if err != nil {
		return nil, err
	}
	all := append(append([]Participant(nil), participants...), s.systemParticipants...)
	result := make([]PolicyParticipant, 0, len(all))
	for _, participant := range all {
		actsFor := append([]Mandate{}, s.mandates[participant.PeerID]...)
		result = append(result, PolicyParticipant{Participant: participant, ActsFor: actsFor})
	}
	return result, nil
}

// ConsentParticipant returns a participant's admission together with its
// registered services, each with its data sets, and return locations. A participant without a service
// provider registration has none. found is false for an unknown peer ID.
func (s *Service) ConsentParticipant(ctx context.Context, peerID string) (participant ConsentParticipant, found bool, err error) {
	if !validPeerID.MatchString(peerID) {
		return ConsentParticipant{}, false, nil
	}
	participants, err := s.ListForPolicy(ctx)
	if err != nil {
		return ConsentParticipant{}, false, err
	}
	for _, candidate := range participants {
		if candidate.PeerID != peerID {
			continue
		}
		provider := s.serviceProviders[peerID]
		return ConsentParticipant{
			PeerID:          candidate.PeerID,
			Name:            candidate.Name,
			Active:          candidate.Active,
			Services:        copyServices(provider.Services),
			ReturnLocations: append([]string{}, provider.ReturnLocations...),
		}, true, nil
	}
	return ConsentParticipant{}, false, nil
}

// copyServices returns the services with data sets of their own, so that a
// caller cannot change the registration.
func copyServices(services []ProviderService) []ProviderService {
	copied := make([]ProviderService, 0, len(services))
	for _, service := range services {
		service.Scopes = append([]string{}, service.Scopes...)
		copied = append(copied, service)
	}
	return copied
}

func (s *Service) Save(ctx context.Context, participant Participant) error {
	normalized, err := s.normalizeParticipant(participant, true)
	if err != nil {
		return err
	}
	return s.repository.Save(ctx, normalized)
}

func (s *Service) UpdateDetails(ctx context.Context, peerID, name string, allowedSourcePeerIDs []string) (bool, error) {
	normalized, err := s.normalizeParticipant(Participant{PeerID: peerID, Name: name, AllowedSourcePeerIDs: allowedSourcePeerIDs}, true)
	if err != nil {
		return false, err
	}
	return s.repository.UpdateDetails(ctx, normalized)
}

func (s *Service) ToggleActive(ctx context.Context, peerID string) (bool, error) {
	if !validPeerID.MatchString(peerID) {
		return false, errors.New("invalid Peer ID")
	}
	if s.reservedPeerIDs[peerID] {
		return false, errors.New("peer ID is reserved for a technical system party")
	}
	return s.repository.ToggleActive(ctx, peerID)
}

func (s *Service) SeedDemo(ctx context.Context) error {
	for _, participant := range s.seedParticipants {
		if err := s.repository.InsertIfAbsent(ctx, participant); err != nil {
			return fmt.Errorf("seed participant %s: %w", participant.PeerID, err)
		}
	}
	return nil
}

func (s *Service) normalizeParticipant(participant Participant, rejectReserved bool) (Participant, error) {
	participant.PeerID = strings.TrimSpace(participant.PeerID)
	participant.Name = strings.TrimSpace(participant.Name)
	if !validPeerID.MatchString(participant.PeerID) {
		return Participant{}, errors.New("peer ID must contain exactly 20 alphanumeric characters")
	}
	if rejectReserved && s.reservedPeerIDs[participant.PeerID] {
		return Participant{}, errors.New("peer ID is reserved for a technical system party")
	}
	if participant.Name == "" {
		return Participant{}, errors.New("name is required")
	}
	unique := make(map[string]bool, len(participant.AllowedSourcePeerIDs))
	for _, sourcePeerID := range participant.AllowedSourcePeerIDs {
		if !s.allowedSources[sourcePeerID] {
			return Participant{}, fmt.Errorf("unknown source holder Peer ID %q", sourcePeerID)
		}
		unique[sourcePeerID] = true
	}
	participant.AllowedSourcePeerIDs = participant.AllowedSourcePeerIDs[:0]
	for sourcePeerID := range unique {
		participant.AllowedSourcePeerIDs = append(participant.AllowedSourcePeerIDs, sourcePeerID)
	}
	sort.Strings(participant.AllowedSourcePeerIDs)
	if len(participant.AllowedSourcePeerIDs) == 0 {
		return Participant{}, errors.New("select at least one source")
	}
	return participant, nil
}
