package onboarding

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

func TestLoadConfiguration(t *testing.T) {
	path := filepath.Join(t.TempDir(), "onboarding.json")
	body := `{
  "source_holders": [{"peer_id":"0000009958MINBZK0000","name":"MinBZK"}],
  "system_participants": [{
    "peer_id":"0000009961MINEZK0000",
    "name":"EUDI issuer",
    "active":true,
    "allowed_source_peer_ids":["0000009958MINBZK0000"]
  }]
}`
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	configuration, err := LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	if len(configuration.SourceHolders) != 1 || len(configuration.SystemParticipants) != 1 {
		t.Fatalf("configuration = %+v", configuration)
	}
}

func TestLoadConfigurationRejectsUnknownAndTrailingData(t *testing.T) {
	for name, body := range map[string]string{
		"unknown field": `{"source_holders":[],"source_oins":[]}`,
		"trailing data": `{"source_holders":[]} {}`,
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(t.TempDir(), "onboarding.json")
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
			_, err := LoadConfiguration(path)
			if err == nil || !strings.Contains(err.Error(), "decode onboarding configuration") {
				t.Fatalf("LoadConfiguration error = %v", err)
			}
		})
	}
}

func TestLoadConfigurationRejectsOversizedFile(t *testing.T) {
	path := filepath.Join(t.TempDir(), "onboarding.json")
	if err := os.WriteFile(path, []byte(strings.Repeat(" ", maximumConfigurationSize+1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfiguration(path); err == nil || !strings.Contains(err.Error(), "exceeds") {
		t.Fatalf("LoadConfiguration error = %v", err)
	}
}

func writeConfiguration(t *testing.T, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), "onboarding.json")
	if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const serviceProviderConfigurationJSON = `{
  "source_holders": [{"peer_id":"0000009958MINBZK0000","name":"MinBZK"}],
  "service_providers": [{
    "peer_id":"0000009950HYPBV00000",
    "return_locations":["${TEST_PROVIDER_URL}/return", "https://fixed.example/${TEST_PROVIDER_PATH}"],
    "services":[{"service":"aangiftegegevens","purpose":"Hypotheek-aanvraag","scopes":["bd:ib:2025"]}]
  }]
}`

func TestLoadConfigurationExpandsReturnLocations(t *testing.T) {
	t.Setenv("TEST_PROVIDER_URL", "https://hypotheek.example")
	t.Setenv("TEST_PROVIDER_PATH", "terug")
	configuration, err := LoadConfiguration(writeConfiguration(t, serviceProviderConfigurationJSON))
	if err != nil {
		t.Fatal(err)
	}
	got := configuration.ServiceProviders[0].ReturnLocations
	if len(got) != 2 || got[0] != "https://hypotheek.example/return" || got[1] != "https://fixed.example/terug" {
		t.Fatalf("return locations = %q", got)
	}
}

func TestLoadConfigurationDropsTrailingSlashFromVariable(t *testing.T) {
	t.Setenv("TEST_PROVIDER_URL", "https://hypotheek.example/")
	t.Setenv("TEST_PROVIDER_PATH", "terug")
	configuration, err := LoadConfiguration(writeConfiguration(t, serviceProviderConfigurationJSON))
	if err != nil {
		t.Fatal(err)
	}
	if got := configuration.ServiceProviders[0].ReturnLocations[0]; got != "https://hypotheek.example/return" {
		t.Fatalf("return location = %q", got)
	}
}

func TestLoadConfigurationRejectsUnsetVariable(t *testing.T) {
	t.Setenv("TEST_PROVIDER_URL", "https://hypotheek.example")
	t.Setenv("TEST_PROVIDER_PATH", "")
	_, err := LoadConfiguration(writeConfiguration(t, serviceProviderConfigurationJSON))
	if err == nil || !strings.Contains(err.Error(), "TEST_PROVIDER_PATH") {
		t.Fatalf("LoadConfiguration error = %v", err)
	}
	if err := os.Unsetenv("TEST_PROVIDER_PATH"); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadConfiguration(writeConfiguration(t, serviceProviderConfigurationJSON)); err == nil || !strings.Contains(err.Error(), "TEST_PROVIDER_PATH") {
		t.Fatalf("LoadConfiguration error = %v", err)
	}
}

func TestLoadConfigurationExpandsOnlyReturnLocations(t *testing.T) {
	t.Setenv("TEST_PROVIDER_URL", "https://hypotheek.example")
	t.Setenv("TEST_PROVIDER_PATH", "terug")
	t.Setenv("TEST_NAME", "expanded")
	body := strings.Replace(serviceProviderConfigurationJSON, `"name":"MinBZK"`, `"name":"${TEST_NAME}"`, 1)
	configuration, err := LoadConfiguration(writeConfiguration(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if configuration.SourceHolders[0].Name != "${TEST_NAME}" {
		t.Fatalf("source holder name = %q", configuration.SourceHolders[0].Name)
	}
}

func TestLoadConfigurationReadsTheDataSetsOfAService(t *testing.T) {
	t.Setenv("TEST_PROVIDER_URL", "https://hypotheek.example")
	t.Setenv("TEST_PROVIDER_PATH", "terug")
	configuration, err := LoadConfiguration(writeConfiguration(t, serviceProviderConfigurationJSON))
	if err != nil {
		t.Fatal(err)
	}
	if got := configuration.ServiceProviders[0].Services[0].Scopes; len(got) != 1 || got[0] != "bd:ib:2025" {
		t.Fatalf("scopes = %q", got)
	}
}

// A mandate names only the provider. A configuration that still lists the
// policy rules of an integration is refused, so that an operator notices
// that the rules no longer limit anything.
func TestLoadConfigurationRejectsRulesOnAnIntegration(t *testing.T) {
	body := `{
  "source_holders": [{"peer_id":"0000009958MINBZK0000","name":"MinBZK"}],
  "integrations": [{
    "integrator_peer_id":"0000009950INTEGR0000",
    "service_provider_peer_id":"0000009950HYPBV00000",
    "rules":["DVT0001"]
  }]
}`
	_, err := LoadConfiguration(writeConfiguration(t, body))
	if err == nil || !strings.Contains(err.Error(), `unknown field "rules"`) {
		t.Fatalf("LoadConfiguration error = %v", err)
	}
}

// A service registered before data sets were recorded loads, and is then
// refused by the service: it may ask consent for nothing.
func TestServiceWithoutDataSetsFailsStartup(t *testing.T) {
	t.Setenv("TEST_PROVIDER_URL", "https://hypotheek.example")
	t.Setenv("TEST_PROVIDER_PATH", "terug")
	body := strings.Replace(serviceProviderConfigurationJSON, `,"scopes":["bd:ib:2025"]`, "", 1)
	configuration, err := LoadConfiguration(writeConfiguration(t, body))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(newMemoryRepository(), configuration); err == nil || !strings.Contains(err.Error(), "at least one data set") {
		t.Fatalf("NewService error = %v", err)
	}
}

func loadAndValidate(t *testing.T, path string) Configuration {
	t.Helper()
	configuration, err := LoadConfiguration(path)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := NewService(newMemoryRepository(), configuration); err != nil {
		t.Fatal(err)
	}
	return configuration
}

func TestDemoConfigurationLoads(t *testing.T) {
	t.Setenv("DIENSTVERLENER_PUBLIC_URL", "http://localhost:9001")
	t.Setenv("KEYPER_PUBLIC_URL", "http://localhost:9004")
	configuration := loadAndValidate(t, filepath.Join("..", "..", "config", "demo.json"))
	got := map[string][]string{}
	for _, provider := range configuration.ServiceProviders {
		for _, service := range provider.Services {
			got[provider.PeerID+" "+service.Service] = service.Scopes
		}
	}
	want := map[string][]string{
		"99999999900000000300 aangiftegegevens":    {"bd:ib:2025", "bd:ib:2024"},
		"99999999900000001000 installatieregister": {"lvg:vbo:eigendom"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("registered data sets = %v, want %v", got, want)
	}
}

func TestExampleConfigMapLoads(t *testing.T) {
	manifest, err := os.ReadFile(filepath.Join("..", "..", "..", "..", "deploy", "helm", "gbo-app", "examples", "dvtp-onboarding-configmap.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	_, block, found := strings.Cut(string(manifest), "onboarding.json: |\n")
	if !found {
		t.Fatal("example ConfigMap has no onboarding.json")
	}
	var body strings.Builder
	for _, line := range strings.Split(block, "\n") {
		body.WriteString(strings.TrimPrefix(line, "    ") + "\n")
	}
	loadAndValidate(t, writeConfiguration(t, body.String()))
}
