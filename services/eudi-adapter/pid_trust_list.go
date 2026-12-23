package main

import (
	"errors"
	"os"
	"strings"

	"gbo-demo/oid4vc-kit/lote"
)

func defaultPIDTrustListURL() string {
	if value := os.Getenv("GBO_PID_TRUST_LIST_URL"); value != "" {
		return value
	}
	if value := os.Getenv("EUDI_TRUST_PUBLIC_URL"); value != "" {
		return strings.TrimRight(value, "/") + "/lote/PIDProviders.jwt"
	}
	return ""
}

// copyPIDTrustList copies only the independently managed public signing
// root to the runtime config. It never fetches or snapshots the PID anchors.
func copyPIDTrustList(endpoint, rootFile, dir string) (*lote.File, error) {
	if endpoint == "" {
		return nil, nil
	}
	if rootFile == "" {
		return nil, errors.New("PID LoTE URL requires an independently provisioned signer root")
	}
	file := lote.File{URL: endpoint, SignerRootFile: rootFile}
	if _, err := file.Open(func(p string) string { return p }); err != nil {
		return nil, err
	}
	raw, err := os.ReadFile(rootFile)
	if err != nil {
		return nil, err
	}
	const name = "lote-signer-root.pem"
	if err = writeFileAtomically(dir, name, raw, 0o644); err != nil {
		return nil, err
	}
	return &lote.File{URL: endpoint, SignerRootFile: name}, nil
}
