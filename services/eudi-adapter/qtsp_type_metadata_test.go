package main

import (
	"flag"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	testQTSPMetadataDir = "config/qtsp-types"
	testLegacyQTSPVCT   = "https://gbo.ictu.nl/credentials/qtsp-attestation/v1"
	testOtherQTSPVCT    = "https://gbo.ictu.nl/credentials/qtsp-fixture/v1"
)

func testMultipleQTSPTypes(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	copyTestFile(t, filepath.Join(testQTSPMetadataDir, "qtsp-attestation-v1.json"), filepath.Join(dir, "first.json"))
	body := []byte("{\"vct\":\"" + testOtherQTSPVCT + "\"," +
		"\"display\":[{\"lang\":\"en-US\",\"name\":\"Fixture\"}]," +
		"\"claims\":[{\"path\":[\"attribute\",\"field\"],\"display\":[{\"lang\":\"en-US\",\"label\":\"Field\"}]}]}")
	if err := os.WriteFile(filepath.Join(dir, "second.json"), body, 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestQTSPTypeMetadataLegacyFlagOverridesDirectory(t *testing.T) {
	var options qtspMetadataOptions
	set := flag.NewFlagSet("materialize-issuance-release", flag.ContinueOnError)
	options.addFlags(set, testMultipleQTSPTypes(t))
	if err := set.Parse([]string{"--qtsp-type-metadata", filepath.Join(testQTSPMetadataDir, "qtsp-attestation-v1.json")}); err != nil {
		t.Fatal(err)
	}
	types, err := options.load()
	if err != nil {
		t.Fatal(err)
	}
	if len(types) != 1 || types[0].VCT != testLegacyQTSPVCT || types[0].configurationID != "qtsp-reference-attestation" {
		t.Fatalf("old flag must load just the existing v1 type, got %v", qtspVCTs(types))
	}
}

func TestQTSPTypeMetadataRejectsDuplicateVCT(t *testing.T) {
	dir := testMultipleQTSPTypes(t)
	copyTestFile(t, filepath.Join(dir, "second.json"), filepath.Join(dir, "third.json"))
	_, err := (qtspMetadataOptions{dir: dir}).load()
	if err == nil || !strings.Contains(err.Error(), "duplicate QTSP VCT") || !strings.Contains(err.Error(), testOtherQTSPVCT) {
		t.Fatalf("duplicate VCT = %v", err)
	}
}

func TestQTSPTypeMetadataRejectsInvalidFiles(t *testing.T) {
	for _, tc := range []struct {
		name, body, want string
	}{
		{"empty directory", "", "contains no JSON files"},
		{"invalid JSON", "{", "unexpected end of JSON"},
		{"missing VCT", "{}", "VCT"},
		{"missing display", "{\"vct\":\"" + testOtherQTSPVCT + "\",\"claims\":[{}]}", "must have display and claims"},
		{"missing claims", "{\"vct\":\"" + testOtherQTSPVCT + "\",\"display\":[{}]}", "must have display and claims"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			if tc.body != "" {
				if err := os.WriteFile(filepath.Join(dir, "type.json"), []byte(tc.body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			_, err := (qtspMetadataOptions{dir: dir}).load()
			if err == nil || !strings.Contains(err.Error(), tc.want) {
				t.Fatalf("load error = %v, want %q", err, tc.want)
			}
		})
	}
}
