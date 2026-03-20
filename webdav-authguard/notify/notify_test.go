package notify

import (
	"errors"
	"testing"
	"time"
)

type mockNotifier struct {
	enabled bool
	err     error
	called  bool
	event   Event
}

func (m *mockNotifier) Notify(event Event) error {
	m.called = true
	m.event = event
	return m.err
}

func (m *mockNotifier) Enabled() bool {
	return m.enabled
}

func TestMultiNotifierEnabled(t *testing.T) {
	tests := []struct {
		name       string
		notifiers  []Notifier
		wantEnabled bool
	}{
		{
			name:       "no notifiers",
			notifiers:  []Notifier{},
			wantEnabled: false,
		},
		{
			name: "all disabled",
			notifiers: []Notifier{
				&mockNotifier{enabled: false},
				&mockNotifier{enabled: false},
			},
			wantEnabled: false,
		},
		{
			name: "one enabled",
			notifiers: []Notifier{
				&mockNotifier{enabled: false},
				&mockNotifier{enabled: true},
			},
			wantEnabled: true,
		},
		{
			name: "all enabled",
			notifiers: []Notifier{
				&mockNotifier{enabled: true},
				&mockNotifier{enabled: true},
			},
			wantEnabled: true,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			m := NewMultiNotifier(tt.notifiers...)
			if m.Enabled() != tt.wantEnabled {
				t.Errorf("Enabled() = %v, want %v", m.Enabled(), tt.wantEnabled)
			}
		})
	}
}

func TestMultiNotifierNotify(t *testing.T) {
	event := Event{
		Type:      "banned",
		IP:        "192.168.1.1",
		Timestamp: time.Now(),
		FailCount: 5,
	}

	t.Run("no notifiers", func(t *testing.T) {
		m := NewMultiNotifier()
		err := m.Notify(event)
		if err != nil {
			t.Errorf("Notify with no notifiers should return nil, got: %v", err)
		}
	})

	t.Run("all disabled", func(t *testing.T) {
		n1 := &mockNotifier{enabled: false}
		n2 := &mockNotifier{enabled: false}
		m := NewMultiNotifier(n1, n2)

		err := m.Notify(event)
		if err != nil {
			t.Errorf("Notify with all disabled notifiers should return nil, got: %v", err)
		}
		if n1.called || n2.called {
			t.Error("disabled notifiers should not be called")
		}
	})

	t.Run("one enabled success", func(t *testing.T) {
		n1 := &mockNotifier{enabled: false}
		n2 := &mockNotifier{enabled: true}
		m := NewMultiNotifier(n1, n2)

		err := m.Notify(event)
		if err != nil {
			t.Errorf("Notify should return nil, got: %v", err)
		}
		if !n2.called {
			t.Error("enabled notifier should be called")
		}
		if n2.event.IP != event.IP {
			t.Errorf("event IP = %s, want %s", n2.event.IP, event.IP)
		}
	})

	t.Run("one enabled with error", func(t *testing.T) {
		n1 := &mockNotifier{enabled: true, err: errors.New("notification failed")}
		n2 := &mockNotifier{enabled: true}
		m := NewMultiNotifier(n1, n2)

		err := m.Notify(event)
		if err == nil {
			t.Error("Notify should return error when one notifier fails")
		}
		if !n1.called || !n2.called {
			t.Error("both notifiers should be called even if one fails")
		}
	})

	t.Run("all enabled with errors", func(t *testing.T) {
		n1 := &mockNotifier{enabled: true, err: errors.New("error1")}
		n2 := &mockNotifier{enabled: true, err: errors.New("error2")}
		m := NewMultiNotifier(n1, n2)

		err := m.Notify(event)
		if err == nil {
			t.Error("Notify should return error")
		}
		if err.Error() != "error1; error2" {
			t.Errorf("error message = %q, want %q", err.Error(), "error1; error2")
		}
	})

	t.Run("multiple enabled all success", func(t *testing.T) {
		n1 := &mockNotifier{enabled: true}
		n2 := &mockNotifier{enabled: true}
		n3 := &mockNotifier{enabled: true}
		m := NewMultiNotifier(n1, n2, n3)

		err := m.Notify(event)
		if err != nil {
			t.Errorf("Notify should return nil, got: %v", err)
		}
		if !n1.called || !n2.called || !n3.called {
			t.Error("all enabled notifiers should be called")
		}
	})
}

func TestEventFields(t *testing.T) {
	now := time.Now()
	event := Event{
		Type:        "banned",
		IP:          "10.0.0.1",
		Timestamp:   now,
		FailCount:   3,
		BannedUntil: now.Add(time.Hour),
	}

	if event.Type != "banned" {
		t.Errorf("Type = %s, want banned", event.Type)
	}
	if event.IP != "10.0.0.1" {
		t.Errorf("IP = %s, want 10.0.0.1", event.IP)
	}
	if event.Timestamp != now {
		t.Errorf("Timestamp mismatch")
	}
	if event.FailCount != 3 {
		t.Errorf("FailCount = %d, want 3", event.FailCount)
	}
	if event.BannedUntil != now.Add(time.Hour) {
		t.Errorf("BannedUntil mismatch")
	}
}
