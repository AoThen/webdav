package guard

import (
	"testing"
	"time"
)

func TestSlidingWindow(t *testing.T) {
	w := NewSlidingWindow(time.Minute, 3, 1000)

	ip := "192.168.1.1"

	count := w.GetFailureCount(ip)
	if count != 0 {
		t.Errorf("initial count = %d, want 0", count)
	}

	count = w.AddFailure(ip)
	if count != 1 {
		t.Errorf("after first failure, count = %d, want 1", count)
	}

	count = w.AddFailure(ip)
	if count != 2 {
		t.Errorf("after second failure, count = %d, want 2", count)
	}

	count = w.AddFailure(ip)
	if count != 3 {
		t.Errorf("after third failure, count = %d, want 3", count)
	}

	w.Reset(ip)
	count = w.GetFailureCount(ip)
	if count != 0 {
		t.Errorf("after reset, count = %d, want 0", count)
	}
}

func TestSlidingWindowExpiration(t *testing.T) {
	w := NewSlidingWindow(100*time.Millisecond, 5, 1000)

	ip := "10.0.0.1"
	w.AddFailure(ip)

	if count := w.GetFailureCount(ip); count != 1 {
		t.Errorf("count = %d, want 1", count)
	}

	time.Sleep(150 * time.Millisecond)

	if count := w.GetFailureCount(ip); count != 0 {
		t.Errorf("after expiration, count = %d, want 0", count)
	}
}

func TestSlidingWindowMultipleIPs(t *testing.T) {
	w := NewSlidingWindow(time.Minute, 3, 1000)

	w.AddFailure("192.168.1.1")
	w.AddFailure("192.168.1.1")
	w.AddFailure("192.168.1.2")

	if count := w.GetFailureCount("192.168.1.1"); count != 2 {
		t.Errorf("192.168.1.1 count = %d, want 2", count)
	}
	if count := w.GetFailureCount("192.168.1.2"); count != 1 {
		t.Errorf("192.168.1.2 count = %d, want 1", count)
	}
}

func TestSlidingWindowMaxIPs(t *testing.T) {
	w := NewSlidingWindow(time.Minute, 3, 3)

	w.AddFailure("192.168.1.1")
	w.AddFailure("192.168.1.2")
	w.AddFailure("192.168.1.3")

	if w.Size() != 3 {
		t.Errorf("size = %d, want 3", w.Size())
	}

	w.AddFailure("192.168.1.4")

	if w.Size() != 3 {
		t.Errorf("size after eviction = %d, want 3", w.Size())
	}

	if w.GetFailureCount("192.168.1.1") != 0 {
		t.Error("oldest IP should have been evicted")
	}
}
