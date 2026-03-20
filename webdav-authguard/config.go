package main

import (
	"errors"
	"fmt"
	"net"
	"os"
	"strings"
	"time"

	"github.com/spf13/viper"
)

type Config struct {
	Listen         string       `mapstructure:"listen"`
	Check          CheckConfig  `mapstructure:"check"`
	Fail           FailConfig   `mapstructure:"fail"`
	Window         WindowConfig `mapstructure:"window"`
	Ban            BanConfig    `mapstructure:"ban"`
	Whitelist      []string     `mapstructure:"whitelist"`
	TrustedProxies []string     `mapstructure:"trusted_proxies"`
	Store          StoreConfig  `mapstructure:"store"`
	API            APIConfig    `mapstructure:"api"`
	Notify         NotifyConfig `mapstructure:"notify"`
}

type CheckConfig struct {
	Path           string        `mapstructure:"path"`
	TrustedHeaders []string      `mapstructure:"trusted_headers"`
	BlockStatus    int           `mapstructure:"block_status"`
	BlockMessage   string        `mapstructure:"block_message"`
	RateLimit      RateLimitCfg  `mapstructure:"rate_limit"`
}

type RateLimitCfg struct {
	Enabled bool          `mapstructure:"enabled"`
	Window  time.Duration `mapstructure:"window"`
	MaxReqs int           `mapstructure:"max_requests"`
	MaxIPs  int           `mapstructure:"max_tracked_ips"`
}

type FailConfig struct {
	Path    string `mapstructure:"path"`
	IPParam string `mapstructure:"ip_param"`
}

type WindowConfig struct {
	Duration      time.Duration `mapstructure:"duration"`
	MaxFailures   int           `mapstructure:"max_failures"`
	MaxTrackedIPs int           `mapstructure:"max_tracked_ips"`
}

type BanConfig struct {
	Duration time.Duration `mapstructure:"duration"`
}

type StoreConfig struct {
	Type             string        `mapstructure:"type"`
	Path             string        `mapstructure:"path"`
	AutosaveInterval time.Duration `mapstructure:"autosave_interval"`
}

type APIConfig struct {
	Enabled bool   `mapstructure:"enabled"`
	Prefix  string `mapstructure:"prefix"`
	Secret  string `mapstructure:"secret"`
}

type NotifyConfig struct {
	Webhook WebhookConfig `mapstructure:"webhook"`
	Email   EmailConfig   `mapstructure:"email"`
}

type WebhookConfig struct {
	Enabled bool              `mapstructure:"enabled"`
	URL     string            `mapstructure:"url"`
	Method  string            `mapstructure:"method"`
	Headers map[string]string `mapstructure:"headers"`
}

type EmailConfig struct {
	Enabled            bool     `mapstructure:"enabled"`
	SMTPHost           string   `mapstructure:"smtp_host"`
	SMTPPort           int      `mapstructure:"smtp_port"`
	SMTPUser           string   `mapstructure:"smtp_user"`
	SMTPPass           string   `mapstructure:"smtp_pass"`
	From               string   `mapstructure:"from"`
	To                 []string `mapstructure:"to"`
	Subject            string   `mapstructure:"subject"`
	UseTLS             bool     `mapstructure:"use_tls"`
	UseStartTLS        bool     `mapstructure:"use_starttls"`
	InsecureSkipVerify bool     `mapstructure:"insecure_skip_verify"`
}

func ParseConfig(filename string) (*Config, error) {
	v := viper.New()

	v.SetDefault("listen", ":8080")
	v.SetDefault("check.path", "/check")
	v.SetDefault("check.trusted_headers", []string{"X-Forwarded-For", "X-Real-IP"})
	v.SetDefault("check.block_status", 403)
	v.SetDefault("check.block_message", "Access denied: too many failed login attempts")
	v.SetDefault("check.rate_limit.enabled", false)
	v.SetDefault("check.rate_limit.window", "1m")
	v.SetDefault("check.rate_limit.max_requests", 100)
	v.SetDefault("check.rate_limit.max_tracked_ips", 10000)
	v.SetDefault("fail.path", "/fail")
	v.SetDefault("fail.ip_param", "ip")
	v.SetDefault("window.duration", "10m")
	v.SetDefault("window.max_failures", 5)
	v.SetDefault("window.max_tracked_ips", 100000)
	v.SetDefault("ban.duration", "1h")
	v.SetDefault("store.type", "json")
	v.SetDefault("store.path", "/data/authguard.json")
	v.SetDefault("store.autosave_interval", "30s")
	v.SetDefault("api.enabled", true)
	v.SetDefault("api.prefix", "/api")
	v.SetDefault("trusted_proxies", []string{"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "127.0.0.0/8"})
	v.SetDefault("notify.webhook.enabled", false)
	v.SetDefault("notify.webhook.method", "POST")
	v.SetDefault("notify.email.enabled", false)
	v.SetDefault("notify.email.smtp_port", 587)
	v.SetDefault("notify.email.subject", "[Alert] IP Banned")
	v.SetDefault("notify.email.use_tls", false)
	v.SetDefault("notify.email.use_starttls", true)
	v.SetDefault("notify.email.insecure_skip_verify", false)

	v.SetEnvPrefix("AUTHGUARD")
	v.SetEnvKeyReplacer(strings.NewReplacer(".", "_"))
	v.AutomaticEnv()

	if filename != "" {
		v.SetConfigFile(filename)
		if err := v.ReadInConfig(); err != nil {
			return nil, err
		}
	}

	cfg := &Config{}
	if err := v.Unmarshal(cfg); err != nil {
		return nil, err
	}

	expandConfigEnv(cfg)

	return cfg, nil
}

func expandConfigEnv(cfg *Config) {
	cfg.API.Secret = expandEnv(cfg.API.Secret)

	cfg.Notify.Email.SMTPHost = expandEnv(cfg.Notify.Email.SMTPHost)
	cfg.Notify.Email.SMTPUser = expandEnv(cfg.Notify.Email.SMTPUser)
	cfg.Notify.Email.SMTPPass = expandEnv(cfg.Notify.Email.SMTPPass)
	cfg.Notify.Email.From = expandEnv(cfg.Notify.Email.From)
	for i := range cfg.Notify.Email.To {
		cfg.Notify.Email.To[i] = expandEnv(cfg.Notify.Email.To[i])
	}

	cfg.Notify.Webhook.URL = expandEnv(cfg.Notify.Webhook.URL)
	for k, v := range cfg.Notify.Webhook.Headers {
		cfg.Notify.Webhook.Headers[k] = expandEnv(v)
	}
}

func expandEnv(s string) string {
	if strings.HasPrefix(s, "${") && strings.HasSuffix(s, "}") {
		env := s[2 : len(s)-1]
		return os.Getenv(env)
	}
	return s
}

func (c *Config) Validate() error {
	c.API.Prefix = strings.TrimSuffix(c.API.Prefix, "/")

	for _, cidr := range c.TrustedProxies {
		if _, _, err := net.ParseCIDR(cidr); err != nil {
			if net.ParseIP(cidr) == nil {
				return fmt.Errorf("invalid trusted_proxies entry %q: not a valid CIDR or IP address", cidr)
			}
		}
	}

	if c.Window.Duration <= 0 {
		c.Window.Duration = 10 * time.Minute
	}
	if c.Ban.Duration <= 0 {
		c.Ban.Duration = time.Hour
	}
	if c.Store.AutosaveInterval <= 0 {
		c.Store.AutosaveInterval = 30 * time.Second
	}

	if strings.HasPrefix(c.API.Prefix, c.Check.Path) || strings.HasPrefix(c.Check.Path, c.API.Prefix) {
		return errors.New("check path and api prefix must not overlap")
	}
	if strings.HasPrefix(c.API.Prefix, c.Fail.Path) || strings.HasPrefix(c.Fail.Path, c.API.Prefix) {
		return errors.New("fail path and api prefix must not overlap")
	}
	if c.Check.Path == c.Fail.Path {
		return errors.New("check path and fail path must be different")
	}

	if c.Window.MaxFailures <= 0 {
		return fmt.Errorf("window.max_failures must be positive, got %d", c.Window.MaxFailures)
	}
	if c.Check.BlockStatus < 100 || c.Check.BlockStatus > 599 {
		return fmt.Errorf("check.block_status must be a valid HTTP status code, got %d", c.Check.BlockStatus)
	}

	if c.API.Enabled && c.API.Secret == "" {
		return errors.New("api.secret is required when api.enabled is true (set api.enabled=false to disable authentication)")
	}

	if len(c.TrustedProxies) == 0 {
		return errors.New("trusted_proxies cannot be empty - this would allow any source to report failures. " +
			"Use default values or specify your proxy network ranges (e.g., 10.0.0.0/8)")
	}

	return nil
}
