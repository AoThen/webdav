package store

import (
	"sync"
	"time"
)

type IPState struct {
	Failures    []time.Time `json:"failures"`
	BannedAt    time.Time   `json:"banned_at,omitempty"`
	BannedUntil time.Time   `json:"banned_until,omitempty"`
}

func (s *IPState) Clone() *IPState {
	if s == nil {
		return nil
	}
	clone := &IPState{
		BannedAt:    s.BannedAt,
		BannedUntil: s.BannedUntil,
	}
	if s.Failures != nil {
		clone.Failures = make([]time.Time, len(s.Failures))
		copy(clone.Failures, s.Failures)
	}
	return clone
}

type Data struct {
	IPs      map[string]*IPState `json:"ips"`
	Version  int                 `json:"version"`
	Modified time.Time           `json:"modified"`
}

func (d *Data) Clone() *Data {
	if d == nil {
		return nil
	}
	clone := &Data{
		Version:  d.Version,
		Modified: d.Modified,
		IPs:      make(map[string]*IPState, len(d.IPs)),
	}
	for k, v := range d.IPs {
		clone.IPs[k] = v.Clone()
	}
	return clone
}

type Store interface {
	Load() (*Data, error)
	Save(*Data) error
	GetIP(string) (*IPState, bool)
	SetIP(string, *IPState) error
	DeleteIP(string) error
	ListIPs() map[string]*IPState
	Close() error
}

type MemoryStore struct {
	mu   sync.RWMutex
	data *Data
}

func NewMemoryStore() *MemoryStore {
	return &MemoryStore{
		data: &Data{
			IPs:     make(map[string]*IPState),
			Version: 1,
		},
	}
}

func (s *MemoryStore) Load() (*Data, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	clone := &Data{
		IPs:      make(map[string]*IPState, len(s.data.IPs)),
		Version:  s.data.Version,
		Modified: s.data.Modified,
	}
	for k, v := range s.data.IPs {
		clone.IPs[k] = v.Clone()
	}
	return clone, nil
}

func (s *MemoryStore) Save(data *Data) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data = data
	return nil
}

func (s *MemoryStore) GetIP(ip string) (*IPState, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	state, ok := s.data.IPs[ip]
	if !ok {
		return nil, false
	}
	return state.Clone(), true
}

func (s *MemoryStore) SetIP(ip string, state *IPState) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.data.IPs[ip] = state
	s.data.Modified = time.Now()
	return nil
}

func (s *MemoryStore) DeleteIP(ip string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	delete(s.data.IPs, ip)
	s.data.Modified = time.Now()
	return nil
}

func (s *MemoryStore) ListIPs() map[string]*IPState {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result := make(map[string]*IPState, len(s.data.IPs))
	for k, v := range s.data.IPs {
		result[k] = v.Clone()
	}
	return result
}

func (s *MemoryStore) Close() error {
	return nil
}
