// Package jsonlstore keeps run records in an append-only JSON Lines file,
// one record per line. It is the run store's persistence: the service
// reads the whole file once at start and keeps its index in memory.
//
// Demo shortcut: the file lives in the container's own filesystem, so
// recreating the container empties it; the stream then tells clients to
// reset. A real deployment would need a volume or a database.
package jsonlstore

import (
	"bufio"
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"path/filepath"

	"gbo-demo/dev-portal-backend/internal/runs"
)

// maxLine bounds one record; a record carries at most a query's response.
const maxLine = 4 << 20

// Store is a runs.Store on the file at Path.
type Store struct {
	Path string
}

// New returns the store on path. The directory is created when it is
// missing.
func New(path string) (*Store, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, err
	}
	return &Store{Path: path}, nil
}

// Load reads every record. A missing file is an empty store. A line that is
// not a record (a write cut off by a crash) is skipped and logged.
func (s *Store) Load() ([]runs.Record, error) {
	f, err := os.Open(s.Path)
	if errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var out []runs.Record
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64<<10), maxLine)
	line := 0
	for sc.Scan() {
		line++
		if len(bytes.TrimSpace(sc.Bytes())) == 0 {
			continue
		}
		var r runs.Record
		if err := json.Unmarshal(sc.Bytes(), &r); err != nil {
			slog.Warn("runs: skipping unreadable line", "path", s.Path, "line", line, "err", err.Error())
			continue
		}
		out = append(out, r)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("read %s: %w", s.Path, err)
	}
	return out, nil
}

// Append writes r as one line. When the file does not end in a newline (a
// write cut off by a crash), it starts a fresh line first, so the cut-off
// line does not swallow this record.
func (s *Store) Append(r runs.Record) error {
	line, err := json.Marshal(r)
	if err != nil {
		return err
	}
	f, err := os.OpenFile(s.Path, os.O_RDWR|os.O_APPEND|os.O_CREATE, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	if cut, err := endsMidLine(f); err != nil {
		return err
	} else if cut {
		line = append([]byte{'\n'}, line...)
	}
	_, err = f.Write(append(line, '\n'))
	return err
}

// endsMidLine reports whether the non-empty file f lacks a final newline.
func endsMidLine(f *os.File) (bool, error) {
	info, err := f.Stat()
	if err != nil || info.Size() == 0 {
		return false, err
	}
	last := make([]byte, 1)
	if _, err := f.ReadAt(last, info.Size()-1); err != nil && !errors.Is(err, io.EOF) {
		return false, err
	}
	return last[0] != '\n', nil
}
