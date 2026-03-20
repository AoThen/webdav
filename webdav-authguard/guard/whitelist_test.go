package guard

import (
	"testing"
)

func TestWhitelistContains(t *testing.T) {
	tests := []struct {
		cidrs    []string
		ip       string
		expected bool
	}{
		{[]string{"127.0.0.0/8"}, "127.0.0.1", true},
		{[]string{"127.0.0.0/8"}, "192.168.1.1", false},
		{[]string{"10.0.0.0/8", "192.168.0.0/16"}, "10.1.2.3", true},
		{[]string{"10.0.0.0/8", "192.168.0.0/16"}, "192.168.1.1", true},
		{[]string{"10.0.0.0/8", "192.168.0.0/16"}, "172.16.0.1", false},
		{[]string{"::1/128"}, "::1", true},
		{[]string{"2001:db8::/32"}, "2001:db8::1", true},
		{[]string{"2001:db8::/32"}, "2002:db8::1", false},
		{[]string{}, "127.0.0.1", false},
		{[]string{"127.0.0.1"}, "127.0.0.1", true},
		{[]string{"192.168.1.100"}, "192.168.1.100", true},
	}

	for _, tt := range tests {
		w, err := ParseWhitelist(tt.cidrs)
		if err != nil {
			t.Errorf("ParseWhitelist(%v) error: %v", tt.cidrs, err)
			continue
		}
		if got := w.Contains(tt.ip); got != tt.expected {
			t.Errorf("Whitelist(%v).Contains(%q) = %v, want %v", tt.cidrs, tt.ip, got, tt.expected)
		}
	}
}

func TestWhitelistInvalidCIDR(t *testing.T) {
	_, err := ParseWhitelist([]string{"invalid"})
	if err == nil {
		t.Error("ParseWhitelist should return error for invalid CIDR")
	}
}
