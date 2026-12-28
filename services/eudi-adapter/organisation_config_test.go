package main

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// companyFixture is a source with one type about a citizen and one about a
// company.
func companyFixture(t *testing.T) credentialIssuerFixture {
	t.Helper()
	return newCredentialIssuerFixtureOf(t, testIncome, testCompanyType)
}

func (f credentialIssuerFixture) withEBWOIDIssuers(t *testing.T) credentialIssuerFixture {
	t.Helper()
	copyTestFile(t, filepath.Join(f.options.secretsDir, "development-ca", "reader-ca-cert.pem"), filepath.Join(f.options.rootsDir, ebwoidIssuersFile))
	return f
}

func TestACompanyAttestationIsOfferedOnAnEBWOIDWithoutAWalletKey(t *testing.T) {
	out := companyFixture(t).withEBWOIDIssuers(t).materialized(t)
	if want := []issuerAnchors{{Name: "ebwoid", RootsFile: ebwoidIssuersFile}}; !reflect.DeepEqual(out.EBWOIDTrustAnchors, want) {
		t.Fatalf("EBWOID trust anchors %+v, want %+v", out.EBWOIDTrustAnchors, want)
	}
	if len(out.PIDTrustAnchors) != 1 || out.PIDTrustAnchors[0].Name != "nl" {
		t.Fatalf("PID trust anchors %+v: an EBWOID issuer must not become a PID issuer", out.PIDTrustAnchors)
	}
	configurations := out.Providers[0].CredentialConfigurations
	if len(configurations) != 2 || configurations[0].Unbound || !configurations[1].Unbound || configurations[1].VCT != testCompanyType {
		t.Fatalf("configurations %+v: only the company's is without a wallet key", configurations)
	}
	if len(out.DisclosureOffers) != 2 || configurations[0].Subject != "" || configurations[1].Subject != subjectOrganisation {
		t.Fatalf("offers %+v of %+v: only the company's asks for an EBWOID", out.DisclosureOffers, configurations)
	}
}

func TestWithoutEBWOIDIssuersOnlyCitizensGetAnOffer(t *testing.T) {
	out := companyFixture(t).materialized(t)
	if len(out.EBWOIDTrustAnchors) != 0 {
		t.Fatalf("EBWOID trust anchors %+v", out.EBWOIDTrustAnchors)
	}
	configurations := out.Providers[0].CredentialConfigurations
	if len(configurations) != 1 || configurations[0].VCT != testIncome || len(out.DisclosureOffers) != 1 || configurations[0].Subject != "" {
		t.Fatalf("configurations %+v, offers %+v: want only the citizen's", configurations, out.DisclosureOffers)
	}
}

func TestTheVerifierRegistrationNamesTheEBWOIDOnlyForACompanyType(t *testing.T) {
	credentials := func(f credentialIssuerFixture) string {
		payload := jwtPayload(t, readFile(t, filepath.Join(f.options.secretsDir, "belastingdienst", verifierRegistrationFile)))
		body, _ := json.Marshal(payload["credentials"])
		return string(body)
	}
	const pid = `{"claim":[{"path":["bsn"]}],"format":"dc+sd-jwt","meta":{"vct_values":["urn:eudi:pid:nl:1"]}}`
	const ebwoid = `{"claim":[{"path":["id"]},{"path":["name"]}],"format":"dc+sd-jwt","meta":{"vct_values":["uri:eu.ebw.oid.1"]}}`
	if got := credentials(newCredentialIssuerFixture(t)); got != "["+pid+"]" {
		t.Errorf("citizens only: %s", got)
	}
	if got := credentials(companyFixture(t)); got != "["+pid+","+ebwoid+"]" {
		t.Errorf("with a company type: %s", got)
	}
}

func TestACompanyOfferNeedsARegistrationForTheEBWOID(t *testing.T) {
	f := companyFixture(t).withEBWOIDIssuers(t)
	source, err := walletRegistrationSourceFromRelease(f.release, "belastingdienst")
	if err != nil {
		t.Fatal(err)
	}
	// As registered before the source had a type about companies.
	source.Organisations = false
	if err := provisionWalletRegistration(f.registration, source); err != nil {
		t.Fatal(err)
	}
	err = materializeCredentialIssuer(f.options, f.release)
	if err == nil || !strings.Contains(err.Error(), "does not authorize the id of the EBWOID") || !strings.Contains(err.Error(), "make provision-wallet-registration SOURCE_ID=belastingdienst") {
		t.Fatalf("got %v", err)
	}
}

func TestTheOffersListNamesACompanyOffer(t *testing.T) {
	var offers []publicIssuanceOffer
	if err := json.Unmarshal(companyFixture(t).release.Offers, &offers); err != nil {
		t.Fatal(err)
	}
	if len(offers) != 2 || offers[0].Subject != "" || offers[1].Subject != subjectOrganisation {
		t.Fatalf("offers %+v", offers)
	}
	citizens := newCredentialIssuerFixture(t).release
	if strings.Contains(string(citizens.Offers), "subject") {
		t.Fatalf("offers %s: an offer to a citizen stays as it was", citizens.Offers)
	}
}
