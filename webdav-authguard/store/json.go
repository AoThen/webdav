package store

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

type JSONStore struct {
	mu       sync.RWMutex
	path     string
	data     *Data
	loaded   bool
	dirty    bool
	stopChan chan struct{}
	stopped  bool
}

func NewJSONStore(path string) *JSONStore {
	return &JSONStore{
		path:     path,
		data:     &Data{IPs: make(map[string]*IPState), Version: 1},
		stopChan: make(chan struct{}),
	}
}

func (s *JSONStore) Load() (*Data, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.loaded {
		return s.data.Clone(), nil
	}

	data, err := os.ReadFile(s.path)
	if err != nil {
		if os.IsNotExist(err) {
			s.loaded = true
			return s.data.Clone(), nil
		}
		return nil, err
	}

	if len(data) == 0 {
		s.loaded = true
		return s.data.Clone(), nil
	}

	if err := json.Unmarshal(data, s.data); err != nil {
		return nil, err
	}

	if s.data.IPs == nil {
		s.data.IPs = make(map[string]*IPState)
	}

	s.loaded = true
	return s.data.Clone(), nil
}

func (s *JSONStore) StartAutosave(interval time.Duration) {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ticker.C:
				s.flush()
			case <-s.stopChan:
				return
			}
		}
	}()
}

func (s *JSONStore) flush() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.dirty {
		return nil
	}

	err := s.saveToFileLocked()
	if err == nil {
		s.dirty = false
	}
	return err
}

func (s *JSONStore) Save(data *Data) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.data = data
	s.dirty = true
	return s.saveToFileLocked()
}

func (s *JSONStore) saveToFileLocked() error {
	s.data.Modified = time.Now()

	data, err := json.MarshalIndent(s.data, "", "  ")
	if err != nil {
		return err
	}

	dir := filepath.Dir(s.path)
	if err := os.MkdirAll(dir, 0755); err != nil {
		return err
	}

	tmpPath := s.path + ".tmp"
	if err := os.WriteFile(tmpPath, data, 0600); err != nil {
		return err
	}

	return os.Rename(tmpPath, s.path)
}

func (s *JSONStore) GetIP(ip string) (*IPState, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state, ok := s.data.IPs[ip]
	if !ok {
		return nil, false
	}
	return state.Clone(), true
}

func (s *JSONStore) SetIP(ip string, state *IPState) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.data.IPs[ip] = state
	s.dirty = true
	return nil
}

func (s *JSONStore) DeleteIP(ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	delete(s.data.IPs, ip)
	s.dirty = true
	return nil
}

func (s *JSONStore) ListIPs() map[string]*IPState {
	s.mu.RLock()
	defer s.mu.RUnlock()

	result := make(map[string]*IPState, len(s.data.IPs))
	for k, v := range s.data.IPs {
		result[k] = v.Clone()
	}
	return result
}

func (s *JSONStore) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !s.stopped {
		close(s.stopChan)
		s.stopped = true
	}

	if s.dirty {
		return s.saveToFileLocked()
	}
	return nil
}
