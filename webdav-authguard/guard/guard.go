package guard

import (
	"sync"
	"time"

	"github.com/hacdias/webdav/webdav-authguard/store"
)

type Guard struct {
	mu        sync.RWMutex
	store     store.Store
	whitelist *Whitelist
	window    *SlidingWindow
	maxFail   int
	banDur    time.Duration
}

func NewGuard(s store.Store, whitelist *Whitelist, windowDur time.Duration, maxFail, maxIPs int, banDur time.Duration) *Guard {
	return &Guard{
		store:     s,
		whitelist: whitelist,
		window:    NewSlidingWindow(windowDur, maxFail, maxIPs),
		maxFail:   maxFail,
		banDur:    banDur,
	}
}

type CheckResult struct {
	Allowed     bool
	Banned      bool
	FailCount   int
	BannedUntil time.Time
}

func (g *Guard) Check(ip string) CheckResult {
	if g.whitelist != nil && g.whitelist.Contains(ip) {
		return CheckResult{Allowed: true}
	}

	g.mu.RLock()
	defer g.mu.RUnlock()

	state, _ := g.store.GetIP(ip)
	if state != nil && !state.BannedUntil.IsZero() {
		if time.Now().Before(state.BannedUntil) {
			return CheckResult{
				Allowed:     false,
				Banned:      true,
				BannedUntil: state.BannedUntil,
			}
		}
	}

	return CheckResult{
		Allowed:   true,
		FailCount: g.window.GetFailureCount(ip),
	}
}

func (g *Guard) RecordFailure(ip string) (banned bool, failCount int) {
	if g.whitelist != nil && g.whitelist.Contains(ip) {
		return false, 0
	}

	g.mu.Lock()
	defer g.mu.Unlock()

	failCount = g.window.AddFailure(ip)

	if failCount >= g.maxFail {
		now := time.Now()
		state := &store.IPState{
			Failures:    g.window.GetFailures(ip),
			BannedAt:    now,
			BannedUntil: now.Add(g.banDur),
		}
		_ = g.store.SetIP(ip, state)
		return true, failCount
	}

	return false, failCount
}

func (g *Guard) Ban(ip string, duration time.Duration) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	if duration == 0 {
		duration = g.banDur
	}

	now := time.Now()
	state := &store.IPState{
		Failures:    g.window.GetFailures(ip),
		BannedAt:    now,
		BannedUntil: now.Add(duration),
	}
	return g.store.SetIP(ip, state)
}

func (g *Guard) Unban(ip string) error {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.window.Reset(ip)
	return g.store.DeleteIP(ip)
}

func (g *Guard) GetStats() Stats {
	g.mu.RLock()
	defer g.mu.RUnlock()

	ips := g.store.ListIPs()
	stats := Stats{
		TotalIPs: len(ips),
	}

	for _, state := range ips {
		if !state.BannedUntil.IsZero() && time.Now().Before(state.BannedUntil) {
			stats.BannedIPs++
		}
	}

	return stats
}

type Stats struct {
	TotalIPs  int `json:"total_ips"`
	BannedIPs int `json:"banned_ips"`
}

func (g *Guard) ListBanned() []BannedIP {
	g.mu.RLock()
	defer g.mu.RUnlock()

	var banned []BannedIP
	now := time.Now()

	for ip, state := range g.store.ListIPs() {
		if !state.BannedUntil.IsZero() && now.Before(state.BannedUntil) {
			banned = append(banned, BannedIP{
				IP:          ip,
				BannedAt:    state.BannedAt,
				BannedUntil: state.BannedUntil,
			})
		}
	}

	return banned
}

type BannedIP struct {
	IP          string    `json:"ip"`
	BannedAt    time.Time `json:"banned_at"`
	BannedUntil time.Time `json:"banned_until"`
}

func (g *Guard) Cleanup() {
	g.mu.Lock()
	defer g.mu.Unlock()

	g.window.Cleanup()

	now := time.Now()
	for ip, state := range g.store.ListIPs() {
		if !state.BannedUntil.IsZero() && now.After(state.BannedUntil) {
			_ = g.store.DeleteIP(ip)
		}
	}
}
