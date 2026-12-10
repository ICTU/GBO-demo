package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

type qtspMetadataOptions struct {
	dir        string
	legacyFile string
}

func (o *qtspMetadataOptions) addFlags(set *flag.FlagSet, defaultDir string) {
	set.StringVar(&o.dir, "qtsp-type-metadata-dir", defaultDir, "directory containing reference QTSP Type Metadata JSON files")
	set.StringVar(&o.legacyFile, "qtsp-type-metadata", "", "reference QTSP Type Metadata JSON (overrides the directory)")
}

type qtspTypeMetadata struct {
	VCT     string `json:"vct"`
	Display []struct {
		Lang string `json:"lang"`
		Name string `json:"name"`
	} `json:"display"`
	Claims []struct {
		Path    []string `json:"path"`
		Display []struct {
			Lang  string `json:"lang"`
			Label string `json:"label"`
		} `json:"display"`
	} `json:"claims"`

	filename        string
	configurationID string
	body            []byte
}

// Derive names from the demo's per-product VCTs. Keep the existing v1
// configuration ID and file name so neither issuer needs a wallet migration.
var qtspTypeVCTPattern = regexp.MustCompile(`^https://gbo\.ictu\.nl/credentials/qtsp-([a-z0-9]+(-[a-z0-9]+)*)/(v[1-9][0-9]*)$`)

func (o qtspMetadataOptions) load() ([]qtspTypeMetadata, error) {
	var paths []string
	if o.legacyFile != "" {
		paths = []string{o.legacyFile}
	} else {
		entries, err := os.ReadDir(o.dir)
		if err != nil {
			return nil, fmt.Errorf("read QTSP Type Metadata directory: %w", err)
		}
		for _, entry := range entries {
			if !entry.IsDir() && filepath.Ext(entry.Name()) == ".json" {
				paths = append(paths, filepath.Join(o.dir, entry.Name()))
			}
		}
		if len(paths) == 0 {
			return nil, fmt.Errorf("QTSP Type Metadata directory %q contains no JSON files", o.dir)
		}
	}
	types := make([]qtspTypeMetadata, 0, len(paths))
	seenVCTs := make(map[string]string, len(paths))
	seenIDs := make(map[string]string, len(paths))
	for _, path := range paths {
		metadata, err := readQTSPTypeMetadata(path)
		if err != nil {
			return nil, fmt.Errorf("QTSP Type Metadata %q: %w", path, err)
		}
		if earlier, ok := seenVCTs[metadata.VCT]; ok {
			return nil, fmt.Errorf("duplicate QTSP VCT %q in %q and %q", metadata.VCT, earlier, path)
		}
		seenVCTs[metadata.VCT] = path
		if earlier, ok := seenIDs[metadata.configurationID]; ok {
			return nil, fmt.Errorf("duplicate QTSP credential configuration %q in %q and %q", metadata.configurationID, earlier, path)
		}
		seenIDs[metadata.configurationID] = path
		types = append(types, metadata)
	}
	return types, nil
}

func readQTSPTypeMetadata(path string) (qtspTypeMetadata, error) {
	body, err := os.ReadFile(path)
	if err != nil {
		return qtspTypeMetadata{}, err
	}
	var metadata qtspTypeMetadata
	if err := json.Unmarshal(body, &metadata); err != nil {
		return qtspTypeMetadata{}, err
	}
	parts := qtspTypeVCTPattern.FindStringSubmatch(metadata.VCT)
	if parts == nil {
		return qtspTypeMetadata{}, fmt.Errorf("VCT %q must have the form https://gbo.ictu.nl/credentials/qtsp-<type>/v<version>", metadata.VCT)
	}
	if len(metadata.Display) == 0 || len(metadata.Claims) == 0 {
		return qtspTypeMetadata{}, fmt.Errorf("VCT %q must have display and claims", metadata.VCT)
	}
	typeName, version := parts[1], parts[3]
	metadata.filename = "type-qtsp-" + typeName + "-" + version + ".json"
	metadata.configurationID = qtspCertificateSetID + "-" + typeName
	if version != "v1" {
		metadata.configurationID += "-" + version
	}
	metadata.body = body
	return metadata, nil
}

func qtspVCTs(types []qtspTypeMetadata) []string {
	vcts := make([]string, 0, len(types))
	for _, metadata := range types {
		vcts = append(vcts, metadata.VCT)
	}
	return vcts
}

func (m qtspTypeMetadata) issuerDisplay() []issuerDisplay {
	display := make([]issuerDisplay, 0, len(m.Display))
	for _, d := range m.Display {
		display = append(display, issuerDisplay{Name: d.Name, Locale: d.Lang})
	}
	return display
}

func (m qtspTypeMetadata) issuerClaims() []issuerClaim {
	claims := make([]issuerClaim, 0, len(m.Claims))
	for _, c := range m.Claims {
		claim := issuerClaim{Path: c.Path, Mandatory: true}
		for _, d := range c.Display {
			claim.Display = append(claim.Display, issuerDisplay{Name: d.Label, Locale: d.Lang})
		}
		claims = append(claims, claim)
	}
	return claims
}
