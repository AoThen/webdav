package guard

import (
	"testing"
	"time"

	"github.com/hacdias/webdav/webdav-authguard/store"
)

func newTestGuard() *Guard {
	s := store.NewMemoryStore()
	whitelist, _ := ParseWhitelist([]string{"127.0.0.1/8"})
	return NewGuard(s, whitelist, time.Minute, 3, 1000, time.Hour)
}

func TestGuardCheckAllowed(t *testing.T) {
	g := newTestGuard()

	result := g.Check("192.168.1.1")
	if !result.Allowed {
		t.Error("new IP should be allowed")
	}
	if result.Banned {
		t.Error("new IP should not be banned")
	}
}

func TestGuardCheckWhitelisted(t *testing.T) {
	g := newTestGuard()

	result := g.Check("127.0.0.1")
	if !result.Allowed {
		t.Error("whitelisted IP should always be allowed")
	}
}

func TestGuardRecordFailure(t *testing.T) {
	g := newTestGuard()

	banned, count := g.RecordFailure("192.168.1.1")
	if banned {
		t.Error("first failure should not ban")
	}
	if count != 1 {
		t.Errorf("count = %d, want 1", count)
	}

	banned, count = g.RecordFailure("192.168.1.1")
	if banned {
		t.Error("second failure should not ban")
	}
	if count != 2 {
		t.Errorf("count = %d, want 2", count)
	}

	banned, count = g.RecordFailure("192.168.1.1")
	if !banned {
		t.Error("third failure should ban")
	}
	if count != 3 {
		t.Errorf("count = %d, want 3", count)
	}

	result := g.Check("192.168.1.1")
	if result.Allowed {
		t.Error("banned IP should not be allowed")
	}
	if !result.Banned {
		t.Error("banned IP should show as banned")
	}
}

func TestGuardRecordFailureWhitelisted(t *testing.T) {
	g := newTestGuard()

	banned, count := g.RecordFailure("127.0.0.1")
	if banned {
		t.Error("whitelisted IP should never be banned")
	}
	if count != 0 {
		t.Errorf("count = %d, want 0", count)
	}
}

func TestGuardBan(t *testing.T) {
	g := newTestGuard()

	err := g.Ban("10.0.0.1", time.Hour)
	if err != nil {
		t.Fatalf("Ban error: %v", err)
	}

	result := g.Check("10.0.0.1")
	if result.Allowed {
		t.Error("banned IP should not be allowed")
	}
	if !result.Banned {
		t.Error("banned IP should show as banned")
	}
}

func TestGuardBanDefaultDuration(t *testing.T) {
	g := newTestGuard()

	err := g.Ban("10.0.0.2", 0)
	if err != nil {
		t.Fatalf("Ban error: %v", err)
	}

	result := g.Check("10.0.0.2")
	if result.Allowed {
		t.Error("banned IP should not be allowed")
	}
}

func TestGuardUnban(t *testing.T) {
	g := newTestGuard()

	g.Ban("10.0.0.3", time.Hour)

	err := g.Unban("10.0.0.3")
	if err != nil {
		t.Fatalf("Unban error: %v", err)
	}

	result := g.Check("10.0.0.3")
	if !result.Allowed {
		t.Error("unbanned IP should be allowed")
	}
}

func TestGuardGetStats(t *testing.T) {
	g := newTestGuard()

	stats := g.GetStats()
	if stats.TotalIPs != 0 {
		t.Errorf("initial TotalIPs = %d, want 0", stats.TotalIPs)
	}

	g.Ban("192.168.1.1", time.Hour)
	g.Ban("192.168.1.2", time.Hour)

	stats = g.GetStats()
	if stats.TotalIPs != 2 {
		t.Errorf("TotalIPs = %d, want 2", stats.TotalIPs)
	}
	if stats.BannedIPs != 2 {
		t.Errorf("BannedIPs = %d, want 2", stats.BannedIPs)
	}
}

func TestGuardListBanned(t *testing.T) {
	g := newTestGuard()

	banned := g.ListBanned()
	if len(banned) != 0 {
		t.Errorf("initial banned count = %d, want 0", len(banned))
	}

	g.Ban("10.0.0.1", time.Hour)
	g.Ban("10.0.0.2", time.Hour)

	banned = g.ListBanned()
	if len(banned) != 2 {
		t.Errorf("banned count = %d, want 2", len(banned))
	}
}

func TestGuardCleanup(t *testing.T) {
	g := newTestGuard()

	g.Ban("10.0.0.1", -time.Hour)

	g.Cleanup()

	banned := g.ListBanned()
	if len(banned) != 0 {
		t.Errorf("expired ban should be cleaned up, got %d banned", len(banned))
	}
}

func TestGuardMultipleIPs(t *testing.T) {
	g := newTestGuard()

	g.RecordFailure("192.168.1.1")
	g.RecordFailure("192.168.1.2")
	g.RecordFailure("192.168.1.3")

	for _, ip := range []string{"192.168.1.1", "192.168.1.2", "192.168.1.3"} {
		result := g.Check(ip)
		if !result.Allowed {
			t.Errorf("%s should be allowed", ip)
		}
		if result.FailCount != 1 {
			t.Errorf("%s FailCount = %d, want 1", ip, result.FailCount)
		}
	}
}

func TestGuardConcurrentAccess(t *testing.T) {
	g := newTestGuard()

	done := make(chan bool)

	for i := 0; i < 10; i++ {
		go func(id int) {
			ip := "192.168.1." + string(rune('0'+id))
			for j := 0; j < 10; j++ {
				g.RecordFailure(ip)
				g.Check(ip)
			}
			done <- true
		}(i)
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}
