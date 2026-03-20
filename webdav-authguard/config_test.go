package main

import (
	"os"
	"testing"
	"time"
)

func TestParseConfigDefaults(t *testing.T) {
	cfg, err := ParseConfig("")
	if err != nil {
		t.Fatalf("ParseConfig error: %v", err)
	}

	cfg.API.Enabled = false

	if err := cfg.Validate(); err != nil {
		t.Fatalf("Validate error: %v", err)
	}

	if cfg.Listen != ":8080" {
		t.Errorf("Listen = %q, want :8080", cfg.Listen)
	}
	if cfg.Check.Path != "/check" {
		t.Errorf("Check.Path = %q, want /check", cfg.Check.Path)
	}
	if cfg.Fail.Path != "/fail" {
		t.Errorf("Fail.Path = %q, want /fail", cfg.Fail.Path)
	}
	if cfg.Window.Duration != 10*time.Minute {
		t.Errorf("Window.Duration = %v, want 10m", cfg.Window.Duration)
	}
	if cfg.Window.MaxFailures != 5 {
		t.Errorf("Window.MaxFailures = %d, want 5", cfg.Window.MaxFailures)
	}
	if cfg.Ban.Duration != time.Hour {
		t.Errorf("Ban.Duration = %v, want 1h", cfg.Ban.Duration)
	}
	if cfg.API.Prefix != "/api" {
		t.Errorf("API.Prefix = %q, want /api", cfg.API.Prefix)
	}
}

func TestValidateTrustedProxies(t *testing.T) {
	tests := []struct {
		name           string
		trustedProxies []string
		wantErr        bool
	}{
		{"valid CIDR", []string{"10.0.0.0/8"}, false},
		{"valid IP", []string{"192.168.1.1"}, false},
		{"invalid CIDR", []string{"192.168.1.0/33"}, true},
		{"invalid entry", []string{"not-an-ip"}, true},
		{"empty", []string{}, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := ParseConfig("")
			cfg.TrustedProxies = tt.trustedProxies
			cfg.API.Secret = "test-secret"

			err := cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateAPIPrefixNormalization(t *testing.T) {
	tests := []struct {
		name     string
		prefix   string
		expected string
	}{
		{"no trailing slash", "/api", "/api"},
		{"trailing slash", "/api/", "/api"},
		{"multiple slashes", "/api//", "/api/"},
		{"empty", "", ""},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := ParseConfig("")
			cfg.API.Prefix = tt.prefix
			cfg.API.Secret = "test-secret"
			_ = cfg.Validate()

			if cfg.API.Prefix != tt.expected {
				t.Errorf("API.Prefix = %q, want %q", cfg.API.Prefix, tt.expected)
			}
		})
	}
}

func TestValidatePathOverlap(t *testing.T) {
	tests := []struct {
		name        string
		checkPath   string
		failPath    string
		apiPrefix   string
		wantErr     bool
		errContains string
	}{
		{"no overlap", "/check", "/fail", "/api", false, ""},
		{"check equals fail", "/check", "/check", "/api", true, "must be different"},
		{"api prefix overlaps check", "/api/check", "/fail", "/api", true, "overlap"},
		{"api prefix overlaps fail", "/check", "/api/fail", "/api", true, "overlap"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := ParseConfig("")
			_ = cfg.Validate()
			cfg.Check.Path = tt.checkPath
			cfg.Fail.Path = tt.failPath
			cfg.API.Prefix = tt.apiPrefix
			cfg.API.Secret = "test-secret"

			err := cfg.Validate()
			if tt.wantErr {
				if err == nil {
					t.Errorf("Validate() should return error")
				}
			} else {
				if err != nil {
					t.Errorf("Validate() error = %v, want nil", err)
				}
			}
		})
	}
}

func TestValidateAPISecret(t *testing.T) {
	t.Run("enabled without secret", func(t *testing.T) {
		cfg, _ := ParseConfig("")
		_ = cfg.Validate()
		cfg.API.Enabled = true
		cfg.API.Secret = ""

		err := cfg.Validate()
		if err == nil {
			t.Error("Validate() should error when API enabled without secret")
		}
	})

	t.Run("disabled without secret", func(t *testing.T) {
		cfg, _ := ParseConfig("")
		_ = cfg.Validate()
		cfg.API.Enabled = false
		cfg.API.Secret = ""

		err := cfg.Validate()
		if err != nil {
			t.Errorf("Validate() should not error when API disabled, got: %v", err)
		}
	})
}

func TestExpandEnv(t *testing.T) {
	os.Setenv("TEST_SECRET", "my-secret-value")
	defer os.Unsetenv("TEST_SECRET")

	tests := []struct {
		input    string
		expected string
	}{
		{"${TEST_SECRET}", "my-secret-value"},
		{"prefix-${TEST_SECRET}-suffix", "prefix-${TEST_SECRET}-suffix"},
		{"${NON_EXISTENT}", ""},
		{"plain-text", "plain-text"},
	}

	for _, tt := range tests {
		t.Run(tt.input, func(t *testing.T) {
			result := expandEnv(tt.input)
			if result != tt.expected {
				t.Errorf("expandEnv(%q) = %q, want %q", tt.input, result, tt.expected)
			}
		})
	}
}

func TestExpandConfigEnv(t *testing.T) {
	os.Setenv("TEST_API_SECRET", "api-secret")
	os.Setenv("TEST_SMTP_HOST", "smtp.test.com")
	os.Setenv("TEST_SMTP_FROM", "from@test.com")
	os.Setenv("TEST_SMTP_TO", "to@test.com")
	defer func() {
		os.Unsetenv("TEST_API_SECRET")
		os.Unsetenv("TEST_SMTP_HOST")
		os.Unsetenv("TEST_SMTP_FROM")
		os.Unsetenv("TEST_SMTP_TO")
	}()

	cfg := &Config{
		API: APIConfig{
			Secret: "${TEST_API_SECRET}",
		},
		Notify: NotifyConfig{
			Email: EmailConfig{
				SMTPHost: "${TEST_SMTP_HOST}",
				From:     "${TEST_SMTP_FROM}",
				To:       []string{"${TEST_SMTP_TO}"},
			},
		},
	}

	expandConfigEnv(cfg)

	if cfg.API.Secret != "api-secret" {
		t.Errorf("API.Secret = %q, want api-secret", cfg.API.Secret)
	}
	if cfg.Notify.Email.SMTPHost != "smtp.test.com" {
		t.Errorf("SMTPHost = %q, want smtp.test.com", cfg.Notify.Email.SMTPHost)
	}
	if cfg.Notify.Email.From != "from@test.com" {
		t.Errorf("From = %q, want from@test.com", cfg.Notify.Email.From)
	}
	if len(cfg.Notify.Email.To) != 1 || cfg.Notify.Email.To[0] != "to@test.com" {
		t.Errorf("To = %v, want [to@test.com]", cfg.Notify.Email.To)
	}
}

func TestValidateBlockStatus(t *testing.T) {
	tests := []struct {
		name        string
		blockStatus int
		wantErr     bool
	}{
		{"valid 403", 403, false},
		{"valid 200", 200, false},
		{"valid 500", 500, false},
		{"too low 99", 99, true},
		{"too high 600", 600, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := ParseConfig("")
			cfg.API.Enabled = false
			cfg.Check.BlockStatus = tt.blockStatus

			err := cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func TestValidateMaxFailures(t *testing.T) {
	tests := []struct {
		name        string
		maxFailures int
		wantErr     bool
	}{
		{"valid 1", 1, false},
		{"valid 10", 10, false},
		{"zero", 0, true},
		{"negative", -1, true},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg, _ := ParseConfig("")
			cfg.API.Enabled = false
			cfg.Window.MaxFailures = tt.maxFailures

			err := cfg.Validate()
			if (err != nil) != tt.wantErr {
				t.Errorf("Validate() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}
