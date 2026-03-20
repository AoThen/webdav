package store

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestMemoryStore(t *testing.T) {
	s := NewMemoryStore()

	state := &IPState{
		Failures: []time.Time{time.Now()},
	}

	err := s.SetIP("192.168.1.1", state)
	if err != nil {
		t.Fatalf("SetIP error: %v", err)
	}

	got, ok := s.GetIP("192.168.1.1")
	if !ok {
		t.Fatal("GetIP should return ok=true")
	}
	if len(got.Failures) != 1 {
		t.Errorf("failures count = %d, want 1", len(got.Failures))
	}

	err = s.DeleteIP("192.168.1.1")
	if err != nil {
		t.Fatalf("DeleteIP error: %v", err)
	}

	_, ok = s.GetIP("192.168.1.1")
	if ok {
		t.Error("GetIP should return ok=false after delete")
	}
}

func TestJSONStore(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "test.json")

	s := NewJSONStore(path)

	_, err := s.Load()
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}

	state := &IPState{
		Failures:    []time.Time{time.Now()},
		BannedAt:    time.Now(),
		BannedUntil: time.Now().Add(time.Hour),
	}

	err = s.SetIP("10.0.0.1", state)
	if err != nil {
		t.Fatalf("SetIP error: %v", err)
	}

	got, ok := s.GetIP("10.0.0.1")
	if !ok {
		t.Fatal("GetIP should return ok=true")
	}
	if got.BannedAt.IsZero() {
		t.Error("BannedAt should not be zero")
	}

	if err := s.Close(); err != nil {
		t.Fatalf("Close error: %v", err)
	}

	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("JSON file should exist after Close")
	}

	s2 := NewJSONStore(path)
	_, err = s2.Load()
	if err != nil {
		t.Fatalf("Load error on second store: %v", err)
	}

	got, ok = s2.GetIP("10.0.0.1")
	if !ok {
		t.Fatal("GetIP should return ok=true after reload")
	}
	if got.BannedAt.IsZero() {
		t.Error("BannedAt should not be zero after reload")
	}
}

func TestJSONStoreEmptyFile(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "empty.json")

	if err := os.WriteFile(path, []byte{}, 0644); err != nil {
		t.Fatalf("write empty file: %v", err)
	}

	s := NewJSONStore(path)
	_, err := s.Load()
	if err != nil {
		t.Fatalf("Load empty file error: %v", err)
	}
}

func TestJSONStoreAutosave(t *testing.T) {
	tmpDir := t.TempDir()
	path := filepath.Join(tmpDir, "autosave.json")

	s := NewJSONStore(path)
	_, err := s.Load()
	if err != nil {
		t.Fatalf("Load error: %v", err)
	}

	s.StartAutosave(50 * time.Millisecond)

	state := &IPState{
		BannedAt:    time.Now(),
		BannedUntil: time.Now().Add(time.Hour),
	}

	err = s.SetIP("192.168.1.1", state)
	if err != nil {
		t.Fatalf("SetIP error: %v", err)
	}

	time.Sleep(100 * time.Millisecond)

	if _, err := os.Stat(path); os.IsNotExist(err) {
		t.Fatal("JSON file should exist after autosave")
	}
}
