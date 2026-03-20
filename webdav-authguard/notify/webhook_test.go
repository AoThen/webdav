package notify

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestWebhookNotifierEnabled(t *testing.T) {
	tests := []struct {
		name     string
		enabled  bool
		url      string
		expected bool
	}{
		{"enabled with url", true, "http://example.com", true},
		{"enabled without url", true, "", false},
		{"disabled with url", false, "http://example.com", false},
		{"disabled without url", false, "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			n := NewWebhookNotifier(tt.enabled, tt.url, "POST", nil)
			if n.Enabled() != tt.expected {
				t.Errorf("Enabled() = %v, want %v", n.Enabled(), tt.expected)
			}
		})
	}
}

func TestWebhookNotifierNotifyDisabled(t *testing.T) {
	n := NewWebhookNotifier(false, "", "POST", nil)

	err := n.Notify(Event{IP: "10.0.0.1"})
	if err != nil {
		t.Errorf("Notify on disabled notifier should return nil, got: %v", err)
	}
}

func TestWebhookNotifierNotifySuccess(t *testing.T) {
	var receivedEvent Event
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Content-Type") != "application/json" {
			t.Error("Content-Type should be application/json")
		}
		if r.Header.Get("X-Custom") != "custom-value" {
			t.Error("X-Custom header not set")
		}

		if err := json.NewDecoder(r.Body).Decode(&receivedEvent); err != nil {
			t.Errorf("decode error: %v", err)
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := NewWebhookNotifier(true, srv.URL, "POST", map[string]string{
		"X-Custom": "custom-value",
	})

	err := n.Notify(Event{
		Type:        "banned",
		IP:          "10.0.0.1",
		Timestamp:   time.Now(),
		FailCount:   5,
		BannedUntil: time.Now().Add(time.Hour),
	})

	if err != nil {
		t.Fatalf("Notify error: %v", err)
	}

	if receivedEvent.IP != "10.0.0.1" {
		t.Errorf("IP = %s, want 10.0.0.1", receivedEvent.IP)
	}
	if receivedEvent.Type != "banned" {
		t.Errorf("Type = %s, want banned", receivedEvent.Type)
	}
}

func TestWebhookNotifierNotifyError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer srv.Close()

	n := NewWebhookNotifier(true, srv.URL, "POST", nil)

	err := n.Notify(Event{IP: "10.0.0.1"})
	if err == nil {
		t.Error("Notify should return error on 500 response")
	}
}

func TestWebhookNotifierNotifyConnectionError(t *testing.T) {
	n := NewWebhookNotifier(true, "http://nonexistent.invalid:9999", "POST", nil)

	err := n.Notify(Event{IP: "10.0.0.1"})
	if err == nil {
		t.Error("Notify should return error on connection failure")
	}
}

func TestWebhookNotifierCustomMethod(t *testing.T) {
	var method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := NewWebhookNotifier(true, srv.URL, "PUT", nil)

	err := n.Notify(Event{IP: "10.0.0.1"})
	if err != nil {
		t.Fatalf("Notify error: %v", err)
	}

	if method != "PUT" {
		t.Errorf("Method = %s, want PUT", method)
	}
}

func TestWebhookNotifierDefaultMethod(t *testing.T) {
	var method string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		method = r.Method
		w.WriteHeader(http.StatusOK)
	}))
	defer srv.Close()

	n := NewWebhookNotifier(true, srv.URL, "", nil)

	err := n.Notify(Event{IP: "10.0.0.1"})
	if err != nil {
		t.Fatalf("Notify error: %v", err)
	}

	if method != "POST" {
		t.Errorf("Method = %s, want POST", method)
	}
}
