package api

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/hacdias/webdav/webdav-authguard/guard"
	"github.com/hacdias/webdav/webdav-authguard/notify"
	"github.com/hacdias/webdav/webdav-authguard/store"
	"go.uber.org/zap"
)

func newTestServer() *Server {
	s := store.NewMemoryStore()
	whitelist, _ := guard.ParseWhitelist(nil)
	g := guard.NewGuard(s, whitelist, time.Minute, 3, 1000, time.Hour)
	logger := zap.NewNop()

	return NewServer(g, notify.NewMultiNotifier(), logger, Options{
		CheckPath:      "/check",
		FailPath:       "/fail",
		IPParam:        "ip",
		TrustedHeaders: []string{"X-Forwarded-For"},
		BlockStatus:    403,
		BlockMessage:   "Access denied",
		APIEnabled:     true,
		APIPrefix:      "/api",
		APISecret:      "test-secret",
		TrustedProxies: []string{"127.0.0.0/8", "10.0.0.0/8"},
	})
}

func TestHandleHealth(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest("GET", "/health", nil)
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestHandleCheckAllowed(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest("GET", "/check", nil)
	req.RemoteAddr = "192.168.1.1:12345"
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestHandleCheckBanned(t *testing.T) {
	srv := newTestServer()
	srv.guard.Ban("192.168.1.1", 0)

	req := httptest.NewRequest("GET", "/check", nil)
	req.RemoteAddr = "192.168.1.1:12345"
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestHandleFailTrustedSource(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest("GET", "/fail?ip=10.0.0.1", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestHandleFailUntrustedSource(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest("GET", "/fail?ip=10.0.0.1", nil)
	req.RemoteAddr = "8.8.8.8:12345"
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusForbidden {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusForbidden)
	}
}

func TestHandleFailInvalidIP(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest("GET", "/fail?ip=invalid", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestHandleFailWithoutIPParam(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest("GET", "/fail", nil)
	req.RemoteAddr = "127.0.0.1:12345"
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&resp)

	if resp["ip"] != "127.0.0.1" {
		t.Errorf("ip = %v, want 127.0.0.1", resp["ip"])
	}
}

func TestExtractIPFromHeader(t *testing.T) {
	srv := newTestServer()

	tests := []struct {
		name     string
		header   string
		expected string
	}{
		{"single IP", "192.168.1.1", "192.168.1.1"},
		{"multiple IPs, first non-trusted", "8.8.8.8, 10.0.0.1, 127.0.0.1", "8.8.8.8"},
		{"all trusted, return first", "127.0.0.1, 10.0.0.1", "127.0.0.1"},
		{"with spaces", " 192.168.1.1 , 10.0.0.1 ", "192.168.1.1"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := srv.extractIPFromHeader(tt.header)
			if result != tt.expected {
				t.Errorf("extractIPFromHeader(%q) = %q, want %q", tt.header, result, tt.expected)
			}
		})
	}
}

func TestIsTrustedSource(t *testing.T) {
	srv := newTestServer()

	tests := []struct {
		remoteAddr string
		expected   bool
	}{
		{"127.0.0.1:12345", true},
		{"10.0.0.1:12345", true},
		{"192.168.1.1:12345", false},
		{"8.8.8.8:12345", false},
	}

	for _, tt := range tests {
		t.Run(tt.remoteAddr, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/", nil)
			req.RemoteAddr = tt.remoteAddr

			result := srv.isTrustedSource(req)
			if result != tt.expected {
				t.Errorf("isTrustedSource(%q) = %v, want %v", tt.remoteAddr, result, tt.expected)
			}
		})
	}
}

func TestAPIStatus(t *testing.T) {
	srv := newTestServer()
	srv.guard.Ban("10.0.0.1", time.Hour)

	req := httptest.NewRequest("GET", "/api/status", nil)
	req.Header.Set("Authorization", "Bearer test-secret")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	var resp map[string]interface{}
	json.NewDecoder(rec.Body).Decode(&resp)

	banned, ok := resp["banned_ips"].([]interface{})
	if !ok {
		t.Errorf("banned_ips type = %T, want []interface{}", resp["banned_ips"])
		return
	}
	if len(banned) != 1 {
		t.Errorf("banned_ips length = %d, want 1", len(banned))
	}
}

func TestAPIStats(t *testing.T) {
	srv := newTestServer()
	srv.guard.RecordFailure("10.0.0.1")
	srv.guard.RecordFailure("10.0.0.2")

	req := httptest.NewRequest("GET", "/api/stats", nil)
	req.Header.Set("Authorization", "Bearer test-secret")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestAPIBan(t *testing.T) {
	srv := newTestServer()

	body := `{"ip": "10.0.0.1", "duration": "1h"}`
	req := httptest.NewRequest("POST", "/api/ban", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-secret")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	result := srv.guard.Check("10.0.0.1")
	if result.Allowed {
		t.Error("IP should be banned")
	}
}

func TestAPIBanInvalidIP(t *testing.T) {
	srv := newTestServer()

	body := `{"ip": "invalid"}`
	req := httptest.NewRequest("POST", "/api/ban", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-secret")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusBadRequest {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusBadRequest)
	}
}

func TestAPIUnban(t *testing.T) {
	srv := newTestServer()
	srv.guard.Ban("10.0.0.1", 0)

	body := `{"ip": "10.0.0.1"}`
	req := httptest.NewRequest("POST", "/api/unban", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer test-secret")
	req.Header.Set("Content-Type", "application/json")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusOK)
	}

	result := srv.guard.Check("10.0.0.1")
	if !result.Allowed {
		t.Error("IP should be unbanned")
	}
}

func TestAPIUnauthorized(t *testing.T) {
	srv := newTestServer()

	tests := []struct {
		name   string
		header string
	}{
		{"no header", ""},
		{"wrong prefix", "Basic test-secret"},
		{"wrong secret", "Bearer wrong-secret"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			req := httptest.NewRequest("GET", "/api/status", nil)
			if tt.header != "" {
				req.Header.Set("Authorization", tt.header)
			}
			rec := httptest.NewRecorder()

			srv.ServeHTTP(rec, req)

			if rec.Code != http.StatusUnauthorized {
				t.Errorf("status = %d, want %d", rec.Code, http.StatusUnauthorized)
			}
		})
	}
}

func TestAPIDisabled(t *testing.T) {
	s := store.NewMemoryStore()
	whitelist, _ := guard.ParseWhitelist(nil)
	g := guard.NewGuard(s, whitelist, 0, 3, 1000, 0)
	logger := zap.NewNop()

	srv := NewServer(g, notify.NewMultiNotifier(), logger, Options{
		APIEnabled: false,
	})

	req := httptest.NewRequest("GET", "/api/status", nil)
	req.Header.Set("Authorization", "Bearer test-secret")
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestRouteNotFound(t *testing.T) {
	srv := newTestServer()
	req := httptest.NewRequest("GET", "/unknown", nil)
	rec := httptest.NewRecorder()

	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusNotFound {
		t.Errorf("status = %d, want %d", rec.Code, http.StatusNotFound)
	}
}

func TestDurationUnmarshal(t *testing.T) {
	tests := []struct {
		input    string
		expected int64
	}{
		{`"1h"`, int64(3600000000000)},
		{`"30m"`, int64(1800000000000)},
		{`"1h30m"`, int64(5400000000000)},
		{`3600000000000`, int64(3600000000000)},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			var d Duration
			if err := json.Unmarshal([]byte(tt.input), &d); err != nil {
				t.Fatalf("Unmarshal error: %v", err)
			}
			if int64(d) != tt.expected {
				t.Errorf("Duration = %d, want %d", int64(d), tt.expected)
			}
		})
	}
}

func TestRateLimiter(t *testing.T) {
	rl := newRateLimiter(time.Minute, 3, 100)

	ip := "192.168.1.1"

	if !rl.allow(ip) {
		t.Error("first request should be allowed")
	}
	if !rl.allow(ip) {
		t.Error("second request should be allowed")
	}
	if !rl.allow(ip) {
		t.Error("third request should be allowed")
	}
	if rl.allow(ip) {
		t.Error("fourth request should be blocked")
	}
}

func TestRateLimiterDifferentIPs(t *testing.T) {
	rl := newRateLimiter(time.Minute, 2, 100)

	if !rl.allow("192.168.1.1") {
		t.Error("first IP first request should be allowed")
	}
	if !rl.allow("192.168.1.1") {
		t.Error("first IP second request should be allowed")
	}
	if rl.allow("192.168.1.1") {
		t.Error("first IP third request should be blocked")
	}

	if !rl.allow("192.168.1.2") {
		t.Error("second IP first request should be allowed")
	}
	if !rl.allow("192.168.1.2") {
		t.Error("second IP second request should be allowed")
	}
	if rl.allow("192.168.1.2") {
		t.Error("second IP third request should be blocked")
	}
}

func TestRateLimiterCleanup(t *testing.T) {
	rl := newRateLimiter(100*time.Millisecond, 3, 100)

	ip := "192.168.1.1"
	rl.allow(ip)
	rl.allow(ip)
	rl.allow(ip)

	if rl.allow(ip) {
		t.Error("should be blocked after 3 requests")
	}

	time.Sleep(150 * time.Millisecond)
	rl.cleanup()

	if !rl.allow(ip) {
		t.Error("should be allowed after window expires and cleanup")
	}
}

func TestRateLimiterMaxIPs(t *testing.T) {
	rl := newRateLimiter(time.Minute, 10, 5)

	for i := 0; i < 10; i++ {
		rl.allow("192.168.1." + string(rune('0'+i)))
	}

	rl.mu.Lock()
	count := len(rl.requests)
	rl.mu.Unlock()

	if count > 5 {
		t.Errorf("should track at most 5 IPs, got %d", count)
	}
}

func newTestServerWithRateLimit() *Server {
	s := store.NewMemoryStore()
	whitelist, _ := guard.ParseWhitelist(nil)
	g := guard.NewGuard(s, whitelist, time.Minute, 3, 1000, time.Hour)
	logger := zap.NewNop()

	return NewServer(g, notify.NewMultiNotifier(), logger, Options{
		CheckPath:      "/check",
		FailPath:       "/fail",
		IPParam:        "ip",
		TrustedHeaders: []string{"X-Forwarded-For"},
		BlockStatus:    403,
		BlockMessage:   "Access denied",
		APIEnabled:     true,
		APIPrefix:      "/api",
		APISecret:      "test-secret",
		TrustedProxies: []string{"127.0.0.0/8", "10.0.0.0/8"},
		RateLimit: RateLimitOptions{
			Enabled: true,
			Window:  time.Minute,
			MaxReqs: 3,
			MaxIPs:  1000,
		},
	})
}

func TestHandleCheckRateLimited(t *testing.T) {
	srv := newTestServerWithRateLimit()

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/check", nil)
		req.RemoteAddr = "192.168.1.1:12345"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
		if rec.Code != http.StatusOK {
			t.Errorf("request %d: status = %d, want %d", i+1, rec.Code, http.StatusOK)
		}
	}

	req := httptest.NewRequest("GET", "/check", nil)
	req.RemoteAddr = "192.168.1.1:12345"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusTooManyRequests {
		t.Errorf("rate limited request: status = %d, want %d", rec.Code, http.StatusTooManyRequests)
	}
}

func TestHandleCheckRateLimitDifferentIPs(t *testing.T) {
	srv := newTestServerWithRateLimit()

	for i := 0; i < 3; i++ {
		req := httptest.NewRequest("GET", "/check", nil)
		req.RemoteAddr = "192.168.1.1:12345"
		rec := httptest.NewRecorder()
		srv.ServeHTTP(rec, req)
	}

	req := httptest.NewRequest("GET", "/check", nil)
	req.RemoteAddr = "192.168.1.2:12345"
	rec := httptest.NewRecorder()
	srv.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Errorf("different IP should not be rate limited: status = %d, want %d", rec.Code, http.StatusOK)
	}
}

func TestCleanupRateLimiter(t *testing.T) {
	srv := newTestServerWithRateLimit()

	srv.CleanupRateLimiter()
}
