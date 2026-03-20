package notify

import (
	"strings"
	"testing"
	"time"
)

func TestEmailNotifierEnabled(t *testing.T) {
	tests := []struct {
		name     string
		enabled  bool
		host     string
		to       []string
		expected bool
	}{
		{"enabled with host and to", true, "smtp.example.com", []string{"admin@example.com"}, true},
		{"enabled without host", true, "", []string{"admin@example.com"}, false},
		{"enabled without to", true, "smtp.example.com", []string{}, false},
		{"disabled", false, "smtp.example.com", []string{"admin@example.com"}, false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := NewEmailNotifier(tt.enabled, tt.host, 587, "", "", "from@example.com", tt.to, "Subject", false, false, false)
			if n.Enabled() != tt.expected {
				t.Errorf("Enabled() = %v, want %v", n.Enabled(), tt.expected)
			}
		})
	}
}

func TestEmailNotifierNotifyDisabled(t *testing.T) {
	n := NewEmailNotifier(false, "", 587, "", "", "", nil, "", false, false, false)

	err := n.Notify(Event{IP: "10.0.0.1"})
	if err != nil {
		t.Errorf("Notify on disabled notifier should return nil, got: %v", err)
	}
}

func TestEmailTemplate(t *testing.T) {
	event := Event{
		Type:        "banned",
		IP:          "192.168.1.1",
		Timestamp:   time.Date(2024, 1, 1, 12, 0, 0, 0, time.UTC),
		FailCount:   5,
		BannedUntil: time.Date(2024, 1, 1, 13, 0, 0, 0, time.UTC),
	}

	data := struct {
		From        string
		To          string
		Subject     string
		Date        string
		IP          string
		Type        string
		Timestamp   string
		FailCount   int
		BannedUntil string
	}{
		From:        "alert@example.com",
		To:          "admin@example.com",
		Subject:     "[Alert] IP Banned",
		Date:        time.Now().Format(time.RFC1123Z),
		IP:          event.IP,
		Type:        event.Type,
		Timestamp:   event.Timestamp.Format(time.RFC3339),
		FailCount:   event.FailCount,
		BannedUntil: event.BannedUntil.Format(time.RFC3339),
	}

	n := NewEmailNotifier(true, "smtp.example.com", 587, "", "", "alert@example.com", []string{"admin@example.com"}, "[Alert] IP Banned", false, false, false)

	var buf strings.Builder
	err := n.tmpl.Execute(&buf, data)
	if err != nil {
		t.Fatalf("template execute error: %v", err)
	}

	result := buf.String()

	if !strings.Contains(result, "From: alert@example.com") {
		t.Error("email should contain From header")
	}
	if !strings.Contains(result, "To: admin@example.com") {
		t.Error("email should contain To header")
	}
	if !strings.Contains(result, "Subject: [Alert] IP Banned") {
		t.Error("email should contain Subject header")
	}
	if !strings.Contains(result, "IP Address: 192.168.1.1") {
		t.Error("email should contain IP address")
	}
	if !strings.Contains(result, "Failure Count: 5") {
		t.Error("email should contain failure count")
	}
}

func TestEmailTemplateNoFailCount(t *testing.T) {
	event := Event{
		Type:      "test",
		IP:        "10.0.0.1",
		Timestamp: time.Now(),
	}

	data := struct {
		From        string
		To          string
		Subject     string
		Date        string
		IP          string
		Type        string
		Timestamp   string
		FailCount   int
		BannedUntil string
	}{
		From:      "alert@example.com",
		To:        "admin@example.com",
		Subject:   "Test",
		Date:      time.Now().Format(time.RFC1123Z),
		IP:        event.IP,
		Type:      event.Type,
		Timestamp: event.Timestamp.Format(time.RFC3339),
	}

	n := NewEmailNotifier(true, "smtp.example.com", 587, "", "", "alert@example.com", []string{"admin@example.com"}, "Test", false, false, false)

	var buf strings.Builder
	err := n.tmpl.Execute(&buf, data)
	if err != nil {
		t.Fatalf("template execute error: %v", err)
	}

	result := buf.String()

	if strings.Contains(result, "Failure Count:") {
		t.Error("email should not contain Failure Count when FailCount is 0")
	}
}

func TestJoinAddresses(t *testing.T) {
	tests := []struct {
		addrs    []string
		expected string
	}{
		{[]string{"a@example.com"}, "a@example.com"},
		{[]string{"a@example.com", "b@example.com"}, "a@example.com, b@example.com"},
		{[]string{"a@example.com", "b@example.com", "c@example.com"}, "a@example.com, b@example.com, c@example.com"},
		{[]string{}, ""},
	}

	for _, tt := range tests {
		t.Run(tt.expected, func(t *testing.T) {
			result := joinAddresses(tt.addrs)
			if result != tt.expected {
				t.Errorf("joinAddresses(%v) = %q, want %q", tt.addrs, result, tt.expected)
			}
		})
	}
}

func TestEmailNotifierFields(t *testing.T) {
	n := NewEmailNotifier(
		true,
		"smtp.example.com",
		587,
		"user@example.com",
		"password",
		"from@example.com",
		[]string{"to@example.com"},
		"Test Subject",
		true,
		false,
		false,
	)

	if n.host != "smtp.example.com" {
		t.Errorf("host = %s, want smtp.example.com", n.host)
	}
	if n.port != 587 {
		t.Errorf("port = %d, want 587", n.port)
	}
	if n.user != "user@example.com" {
		t.Errorf("user = %s, want user@example.com", n.user)
	}
	if n.pass != "password" {
		t.Errorf("pass = %s, want password", n.pass)
	}
	if n.from != "from@example.com" {
		t.Errorf("from = %s, want from@example.com", n.from)
	}
	if len(n.to) != 1 || n.to[0] != "to@example.com" {
		t.Errorf("to = %v, want [to@example.com]", n.to)
	}
	if n.subject != "Test Subject" {
		t.Errorf("subject = %s, want Test Subject", n.subject)
	}
	if !n.useTLS {
		t.Error("useTLS should be true")
	}
	if n.useStartTLS {
		t.Error("useStartTLS should be false")
	}
}
