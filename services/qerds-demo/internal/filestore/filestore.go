// Package filestore keeps values as JSON files in a directory, one per id.
package filestore

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
)

type Store[T any] struct{ dir string }

// Open makes the directory when it is not there.
func Open[T any](dir string) (Store[T], error) {
	return Store[T]{dir}, os.MkdirAll(dir, 0o700)
}

// path does not use the id itself: it comes from another system.
func (s Store[T]) path(id string) string {
	sum := sha256.Sum256([]byte(id))
	return filepath.Join(s.dir, hex.EncodeToString(sum[:])+".json")
}

// Save writes v to disk before it returns, in place of what id had.
func (s Store[T]) Save(id string, v T) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(s.dir, "new-*")
	if err != nil {
		return err
	}
	_, err = f.Write(raw)
	err = errors.Join(err, f.Sync(), f.Close())
	if err == nil {
		err = os.Rename(f.Name(), s.path(id))
	}
	if err != nil {
		return errors.Join(err, os.Remove(f.Name()))
	}
	return nil
}

func (s Store[T]) Get(id string) (T, bool, error) {
	v, err := read[T](s.path(id))
	if errors.Is(err, fs.ErrNotExist) {
		return v, false, nil
	}
	return v, err == nil, err
}

func (s Store[T]) All() ([]T, error) {
	files, err := filepath.Glob(filepath.Join(s.dir, "*.json"))
	if err != nil {
		return nil, err
	}
	all := make([]T, 0, len(files))
	for _, f := range files {
		v, err := read[T](f)
		if err != nil {
			return nil, err
		}
		all = append(all, v)
	}
	return all, nil
}

func read[T any](file string) (v T, err error) {
	raw, err := os.ReadFile(file)
	if err != nil {
		return v, err
	}
	return v, json.Unmarshal(raw, &v)
}
