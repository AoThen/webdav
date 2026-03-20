package guard

import (
	"net"
	"strings"
)

type Whitelist struct {
	nets []*net.IPNet
}

func ParseWhitelist(cidrs []string) (*Whitelist, error) {
	w := &Whitelist{
		nets: make([]*net.IPNet, 0, len(cidrs)),
	}

	for _, cidr := range cidrs {
		cidr = strings.TrimSpace(cidr)
		if cidr == "" {
			continue
		}

		if !strings.Contains(cidr, "/") {
			if strings.Contains(cidr, ":") {
				cidr = cidr + "/128"
			} else {
				cidr = cidr + "/32"
			}
		}

		_, ipNet, err := net.ParseCIDR(cidr)
		if err != nil {
			return nil, err
		}
		w.nets = append(w.nets, ipNet)
	}

	return w, nil
}

func (w *Whitelist) Contains(ipStr string) bool {
	if w == nil || len(w.nets) == 0 {
		return false
	}

	ip := net.ParseIP(ipStr)
	if ip == nil {
		return false
	}

	for _, ipNet := range w.nets {
		if ipNet.Contains(ip) {
			return true
		}
	}

	return false
}

func (w *Whitelist) IsEmpty() bool {
	return w == nil || len(w.nets) == 0
}
