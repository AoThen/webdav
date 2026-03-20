package notify

import (
	"errors"
	"strings"
	"time"
)

type Event struct {
	Type        string    `json:"type"`
	IP          string    `json:"ip"`
	Timestamp   time.Time `json:"timestamp"`
	FailCount   int       `json:"fail_count,omitempty"`
	BannedUntil time.Time `json:"banned_until,omitempty"`
}

type Notifier interface {
	Notify(event Event) error
	Enabled() bool
}

type MultiNotifier struct {
	notifiers []Notifier
}

func NewMultiNotifier(notifiers ...Notifier) *MultiNotifier {
	return &MultiNotifier{notifiers: notifiers}
}

func (m *MultiNotifier) Notify(event Event) error {
	var errs []string
	for _, n := range m.notifiers {
		if n.Enabled() {
			if err := n.Notify(event); err != nil {
				errs = append(errs, err.Error())
			}
		}
	}
	if len(errs) > 0 {
		return errors.New(strings.Join(errs, "; "))
	}
	return nil
}

func (m *MultiNotifier) Enabled() bool {
	for _, n := range m.notifiers {
		if n.Enabled() {
			return true
		}
	}
	return false
}
