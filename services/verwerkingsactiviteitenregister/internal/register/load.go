package register

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// LoadDir reads every <organisatie>.json in dir. The file name must equal
// the document's organisatie, so the key a path uses is the file that
// answers it. The register is read-only: it changes through a new file
// version (git) and a restart.
func LoadDir(dir string) (*Registry, error) {
	paths, err := filepath.Glob(filepath.Join(dir, "*.json"))
	if err != nil {
		return nil, err
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no register documents in %s", dir)
	}
	documents := make([]Document, 0, len(paths))
	for _, path := range paths {
		payload, err := os.ReadFile(path)
		if err != nil {
			return nil, err
		}
		document, err := Parse(payload)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
		}
		if want := strings.TrimSuffix(filepath.Base(path), ".json"); document.Organisatie != want {
			return nil, fmt.Errorf("%s: organisatie is %q, the file name says %q", filepath.Base(path), document.Organisatie, want)
		}
		documents = append(documents, document)
	}
	return New(documents...)
}
