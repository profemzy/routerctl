package intent

import (
	"fmt"
	"net/netip"
	"strings"
)

// IPRange represents an inclusive IPv4 address interval [Start, End].
type IPRange struct {
	Start netip.Addr
	End   netip.Addr
}

func (r IPRange) Contains(ip netip.Addr) bool {
	return r.Start.Compare(ip) <= 0 && ip.Compare(r.End) <= 0
}

// ParsePoolRanges parses RouterOS /ip/pool range entries:
// - inclusive dash range ("198.51.100.201-198.51.100.203")
// - single IP ("198.51.100.208")
// - CIDR ("198.51.100.218/31")
func ParsePoolRanges(entries []string) ([]IPRange, error) {
	var out []IPRange
	for _, raw := range entries {
		for _, tok := range strings.Split(raw, ",") {
			s := strings.TrimSpace(tok)
			if s == "" {
				continue
			}
			switch {
			case strings.Contains(s, "-"):
				parts := strings.Split(s, "-")
				if len(parts) != 2 {
					return nil, fmt.Errorf("invalid pool range %q", s)
				}
				lo, err1 := parseIPv4(parts[0])
				hi, err2 := parseIPv4(parts[1])
				if err1 != nil || err2 != nil || lo.Compare(hi) > 0 {
					return nil, fmt.Errorf("invalid pool range %q", s)
				}
				out = append(out, IPRange{Start: lo, End: hi})
			case strings.Contains(s, "/"):
				p, err := netip.ParsePrefix(s)
				if err != nil || !p.Addr().Is4() {
					return nil, fmt.Errorf("invalid pool CIDR %q", s)
				}
				m := p.Masked()
				out = append(out, IPRange{Start: m.Addr(), End: broadcastAddr(m)})
			default:
				ip, err := parseIPv4(s)
				if err != nil {
					return nil, fmt.Errorf("invalid pool IP %q", s)
				}
				out = append(out, IPRange{Start: ip, End: ip})
			}
		}
	}
	return out, nil
}

// IPInRanges reports whether rawIP falls inside any parsed pool range.
func IPInRanges(rawIP string, ranges []IPRange) bool {
	ip, err := parseIPv4(rawIP)
	if err != nil {
		return false
	}
	for _, r := range ranges {
		if r.Contains(ip) {
			return true
		}
	}
	return false
}
