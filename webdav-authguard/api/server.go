package api

import (
	"crypto/subtle"
	"encoding/json"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/hacdias/webdav/webdav-authguard/guard"
	"github.com/hacdias/webdav/webdav-authguard/notify"
	"go.uber.org/zap"
)

const maxRequestBodySize = 1024

type Duration time.Duration

func (d *Duration) UnmarshalJSON(b []byte) error {
	var v interface{}
	if err := json.Unmarshal(b, &v); err != nil {
		return err
	}
	switch value := v.(type) {
	case float64:
		*d = Duration(time.Duration(value))
	case string:
		parsed, err := time.ParseDuration(value)
		if err != nil {
			return err
		}
		*d = Duration(parsed)
	}
	return nil
}

func (d Duration) Duration() time.Duration {
	return time.Duration(d)
}

type rateLimiter struct {
	mu         sync.Mutex
	requests   map[string][]time.Time
	window     time.Duration
	maxReqs    int
	maxIPs     int
	ipOrder    []string
}

func newRateLimiter(window time.Duration, maxReqs, maxIPs int) *rateLimiter {
	if maxIPs <= 0 {
		maxIPs = 10000
	}
	return &rateLimiter{
		requests: make(map[string][]time.Time),
		window:   window,
		maxReqs:  maxReqs,
		maxIPs:   maxIPs,
		ipOrder:  make([]string, 0),
	}
}

func (rl *rateLimiter) allow(ip string) bool {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	now := time.Now()
	cutoff := now.Add(-rl.window)

	requests := rl.requests[ip]
	valid := make([]time.Time, 0, len(requests)+1)
	for _, t := range requests {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}

	if len(valid) >= rl.maxReqs {
		rl.requests[ip] = valid
		return false
	}

	if _, exists := rl.requests[ip]; !exists {
		if len(rl.requests) >= rl.maxIPs {
			oldest := rl.ipOrder[0]
			delete(rl.requests, oldest)
			rl.ipOrder = rl.ipOrder[1:]
		}
		rl.ipOrder = append(rl.ipOrder, ip)
	}

	valid = append(valid, now)
	rl.requests[ip] = valid
	return true
}

func (rl *rateLimiter) cleanup() {
	rl.mu.Lock()
	defer rl.mu.Unlock()

	cutoff := time.Now().Add(-rl.window)
	newOrder := make([]string, 0, len(rl.ipOrder))

	for _, ip := range rl.ipOrder {
		requests := rl.requests[ip]
		valid := make([]time.Time, 0)
		for _, t := range requests {
			if t.After(cutoff) {
				valid = append(valid, t)
			}
		}
		if len(valid) == 0 {
			delete(rl.requests, ip)
		} else {
			rl.requests[ip] = valid
			newOrder = append(newOrder, ip)
		}
	}
	rl.ipOrder = newOrder
}

type Server struct {
	guard          *guard.Guard
	notifier       notify.Notifier
	logger         *zap.Logger
	checkPath      string
	failPath       string
	ipParam        string
	trustedHeaders []string
	blockStatus    int
	blockMessage   string
	apiEnabled     bool
	apiPrefix      string
	apiSecret      string
	trustedProxies []*net.IPNet
	rateLimiter    *rateLimiter
	rateLimitOn    bool
}

func NewServer(g *guard.Guard, n notify.Notifier, logger *zap.Logger, opts Options) *Server {
	trustedProxies := make([]*net.IPNet, 0)
	for _, cidr := range opts.TrustedProxies {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			if ip := net.ParseIP(cidr); ip != nil {
				if ip.To4() != nil {
					_, ipNet, _ = net.ParseCIDR(cidr + "/32")
				} else {
					_, ipNet, _ = net.ParseCIDR(cidr + "/128")
				}
			}
		}
		if ipNet != nil {
			trustedProxies = append(trustedProxies, ipNet)
		}
	}

	var rl *rateLimiter
	if opts.RateLimit.Enabled {
		window := opts.RateLimit.Window
		if window <= 0 {
			window = time.Minute
		}
		maxReqs := opts.RateLimit.MaxReqs
		if maxReqs <= 0 {
			maxReqs = 100
		}
		maxIPs := opts.RateLimit.MaxIPs
		if maxIPs <= 0 {
			maxIPs = 10000
		}
		rl = newRateLimiter(window, maxReqs, maxIPs)
	}

	return &Server{
		guard:          g,
		notifier:       n,
		logger:         logger,
		checkPath:      opts.CheckPath,
		failPath:       opts.FailPath,
		ipParam:        opts.IPParam,
		trustedHeaders: opts.TrustedHeaders,
		blockStatus:    opts.BlockStatus,
		blockMessage:   opts.BlockMessage,
		apiEnabled:     opts.APIEnabled,
		apiPrefix:      opts.APIPrefix,
		apiSecret:      opts.APISecret,
		trustedProxies: trustedProxies,
		rateLimiter:    rl,
		rateLimitOn:    opts.RateLimit.Enabled,
	}
}

type Options struct {
	CheckPath      string
	FailPath       string
	IPParam        string
	TrustedHeaders []string
	BlockStatus    int
	BlockMessage   string
	APIEnabled     bool
	APIPrefix      string
	APISecret      string
	TrustedProxies []string
	RateLimit      RateLimitOptions
}

type RateLimitOptions struct {
	Enabled  bool
	Window   time.Duration
	MaxReqs  int
	MaxIPs   int
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	path := r.URL.Path

	switch {
	case path == s.checkPath:
		s.handleCheck(w, r)
	case path == s.failPath:
		s.handleFail(w, r)
	case path == "/health":
		s.handleHealth(w, r)
	case s.apiEnabled && strings.HasPrefix(path, s.apiPrefix):
		s.handleAPI(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) extractIP(r *http.Request) string {
	for _, header := range s.trustedHeaders {
		if value := r.Header.Get(header); value != "" {
			ip := s.extractIPFromHeader(value)
			if ip != "" && net.ParseIP(ip) != nil {
				return ip
			}
		}
	}

	host, _, _ := net.SplitHostPort(r.RemoteAddr)
	return host
}

func (s *Server) extractIPFromHeader(value string) string {
	ips := strings.Split(value, ",")
	for i := len(ips) - 1; i >= 0; i-- {
		ip := strings.TrimSpace(ips[i])
		if ip == "" {
			continue
		}
		if len(s.trustedProxies) == 0 {
			return ip
		}
		parsedIP := net.ParseIP(ip)
		if parsedIP == nil {
			continue
		}
		isTrusted := false
		for _, ipNet := range s.trustedProxies {
			if ipNet.Contains(parsedIP) {
				isTrusted = true
				break
			}
		}
		if !isTrusted {
			return ip
		}
	}
	return strings.TrimSpace(ips[0])
}

func (s *Server) isTrustedSource(r *http.Request) bool {
	if len(s.trustedProxies) == 0 {
		return true
	}

	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		host = r.RemoteAddr
	}

	ip := net.ParseIP(host)
	if ip == nil {
		return false
	}

	for _, ipNet := range s.trustedProxies {
		if ipNet.Contains(ip) {
			return true
		}
	}

	return false
}

func isValidIP(ip string) bool {
	return net.ParseIP(ip) != nil
}

func writeJSON(w http.ResponseWriter, status int, data interface{}) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(data)
}

func (s *Server) handleCheck(w http.ResponseWriter, r *http.Request) {
	ip := s.extractIP(r)

	if s.rateLimitOn && s.rateLimiter != nil {
		if !s.rateLimiter.allow(ip) {
			s.logger.Warn("rate limit exceeded", zap.String("ip", ip))
			writeJSON(w, http.StatusTooManyRequests, map[string]string{
				"error": "rate limit exceeded",
			})
			return
		}
	}

	result := s.guard.Check(ip)

	s.logger.Debug("check request",
		zap.String("ip", ip),
		zap.Bool("allowed", result.Allowed),
		zap.Bool("banned", result.Banned),
	)

	if !result.Allowed {
		writeJSON(w, s.blockStatus, map[string]interface{}{
			"error":        s.blockMessage,
			"ip":           ip,
			"banned_until": result.BannedUntil,
		})
		return
	}

	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleFail(w http.ResponseWriter, r *http.Request) {
	if !s.isTrustedSource(r) {
		s.logger.Warn("unauthorized fail request",
			zap.String("remote_addr", r.RemoteAddr),
		)
		http.Error(w, "forbidden", http.StatusForbidden)
		return
	}

	ip := r.URL.Query().Get(s.ipParam)
	if ip == "" {
		ip = s.extractIP(r)
	}

	if !isValidIP(ip) {
		s.logger.Warn("invalid ip in fail request", zap.String("ip", ip))
		http.Error(w, "invalid ip", http.StatusBadRequest)
		return
	}

	banned, failCount := s.guard.RecordFailure(ip)

	s.logger.Info("fail recorded",
		zap.String("ip", ip),
		zap.Int("fail_count", failCount),
		zap.Bool("banned", banned),
	)

	if banned {
		result := s.guard.Check(ip)
		if err := s.notifier.Notify(notify.Event{
			Type:        "banned",
			IP:          ip,
			Timestamp:   time.Now(),
			FailCount:   failCount,
			BannedUntil: result.BannedUntil,
		}); err != nil {
			s.logger.Error("notify failed", zap.Error(err), zap.String("ip", ip))
		}
	}

	writeJSON(w, http.StatusOK, map[string]interface{}{
		"ip":         ip,
		"fail_count": failCount,
		"banned":     banned,
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleAPI(w http.ResponseWriter, r *http.Request) {
	if !s.apiEnabled {
		http.NotFound(w, r)
		return
	}

	if s.apiSecret != "" {
		auth := r.Header.Get("Authorization")
		if auth == "" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		if !strings.HasPrefix(auth, "Bearer ") {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		token := strings.TrimPrefix(auth, "Bearer ")
		if subtle.ConstantTimeCompare([]byte(token), []byte(s.apiSecret)) != 1 {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
	}

	path := strings.TrimPrefix(r.URL.Path, s.apiPrefix)

	switch {
	case path == "/status" && r.Method == http.MethodGet:
		s.apiStatus(w, r)
	case path == "/stats" && r.Method == http.MethodGet:
		s.apiStats(w, r)
	case path == "/ban" && r.Method == http.MethodPost:
		s.apiBan(w, r)
	case path == "/unban" && r.Method == http.MethodPost:
		s.apiUnban(w, r)
	default:
		http.NotFound(w, r)
	}
}

func (s *Server) apiStatus(w http.ResponseWriter, r *http.Request) {
	banned := s.guard.ListBanned()
	writeJSON(w, http.StatusOK, map[string]interface{}{
		"banned_ips": banned,
	})
}

func (s *Server) apiStats(w http.ResponseWriter, r *http.Request) {
	stats := s.guard.GetStats()
	writeJSON(w, http.StatusOK, stats)
}

func (s *Server) apiBan(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)

	var req struct {
		IP       string   `json:"ip"`
		Duration Duration `json:"duration"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if req.IP == "" {
		http.Error(w, "ip required", http.StatusBadRequest)
		return
	}

	if !isValidIP(req.IP) {
		http.Error(w, "invalid ip format", http.StatusBadRequest)
		return
	}

	if err := s.guard.Ban(req.IP, req.Duration.Duration()); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.logger.Info("manual ban", zap.String("ip", req.IP), zap.Duration("duration", req.Duration.Duration()))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) apiUnban(w http.ResponseWriter, r *http.Request) {
	r.Body = http.MaxBytesReader(w, r.Body, maxRequestBodySize)

	var req struct {
		IP string `json:"ip"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	if req.IP == "" {
		http.Error(w, "ip required", http.StatusBadRequest)
		return
	}

	if !isValidIP(req.IP) {
		http.Error(w, "invalid ip format", http.StatusBadRequest)
		return
	}

	if err := s.guard.Unban(req.IP); err != nil {
		http.Error(w, err.Error(), http.StatusInternalServerError)
		return
	}

	s.logger.Info("manual unban", zap.String("ip", req.IP))
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) CleanupRateLimiter() {
	if s.rateLimiter != nil {
		s.rateLimiter.cleanup()
	}
}
