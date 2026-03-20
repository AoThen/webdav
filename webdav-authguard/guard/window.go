package guard

import (
	"time"
)

type SlidingWindow struct {
	failures map[string][]time.Time
	duration time.Duration
	maxCount int
	maxIPs   int
	ipOrder  []string
}

func NewSlidingWindow(duration time.Duration, maxCount, maxIPs int) *SlidingWindow {
	if maxIPs <= 0 {
		maxIPs = 100000
	}
	return &SlidingWindow{
		failures: make(map[string][]time.Time),
		duration: duration,
		maxCount: maxCount,
		maxIPs:   maxIPs,
		ipOrder:  make([]string, 0),
	}
}

func (w *SlidingWindow) AddFailure(ip string) int {
	now := time.Now()
	cutoff := now.Add(-w.duration)

	failures := w.failures[ip]
	valid := make([]time.Time, 0, len(failures)+1)
	for _, t := range failures {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	valid = append(valid, now)

	if _, exists := w.failures[ip]; !exists {
		if len(w.failures) >= w.maxIPs {
			w.evictOldest()
		}
		w.ipOrder = append(w.ipOrder, ip)
	}

	w.failures[ip] = valid
	return len(valid)
}

func (w *SlidingWindow) evictOldest() {
	if len(w.ipOrder) == 0 {
		return
	}
	oldest := w.ipOrder[0]
	delete(w.failures, oldest)
	w.ipOrder = w.ipOrder[1:]
}

func (w *SlidingWindow) GetFailureCount(ip string) int {
	now := time.Now()
	cutoff := now.Add(-w.duration)

	failures := w.failures[ip]
	count := 0
	for _, t := range failures {
		if t.After(cutoff) {
			count++
		}
	}
	return count
}

func (w *SlidingWindow) Reset(ip string) {
	delete(w.failures, ip)
	for i, v := range w.ipOrder {
		if v == ip {
			w.ipOrder = append(w.ipOrder[:i], w.ipOrder[i+1:]...)
			break
		}
	}
}

func (w *SlidingWindow) GetFailures(ip string) []time.Time {
	now := time.Now()
	cutoff := now.Add(-w.duration)

	failures := w.failures[ip]
	valid := make([]time.Time, 0)
	for _, t := range failures {
		if t.After(cutoff) {
			valid = append(valid, t)
		}
	}
	return valid
}

func (w *SlidingWindow) Cleanup() {
	cutoff := time.Now().Add(-w.duration)
	newOrder := make([]string, 0, len(w.ipOrder))

	for _, ip := range w.ipOrder {
		failures := w.failures[ip]
		valid := make([]time.Time, 0)
		for _, t := range failures {
			if t.After(cutoff) {
				valid = append(valid, t)
			}
		}
		if len(valid) == 0 {
			delete(w.failures, ip)
		} else {
			w.failures[ip] = valid
			newOrder = append(newOrder, ip)
		}
	}
	w.ipOrder = newOrder
}

func (w *SlidingWindow) Size() int {
	return len(w.failures)
}
