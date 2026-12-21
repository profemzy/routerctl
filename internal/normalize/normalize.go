package normalize

import (
	"fmt"
	"net"
	"net/netip"
	"slices"
	"strconv"
	"strings"
	"time"
)

const DefaultCommentPrefix = "managed:"

// CommentPrefix returns a trimmed ownership prefix, falling back to DefaultCommentPrefix.
func CommentPrefix(prefix string) string {
	p := strings.TrimSpace(prefix)
	if p == "" {
		return DefaultCommentPrefix
	}
	return p
}

// IsManagedComment reports whether a RouterOS comment carries the configured ownership prefix.
func IsManagedComment(comment, prefix string) bool {
	return strings.HasPrefix(strings.TrimSpace(comment), CommentPrefix(prefix))
}

// ManagedComment ensures a desired comment carries exactly one "<prefix> " marker without double-prefixing.
func ManagedComment(raw, prefix string) string {
	p := CommentPrefix(prefix)
	s := strings.TrimSpace(raw)
	if strings.HasPrefix(s, p) {
		rest := strings.TrimSpace(strings.TrimPrefix(s, p))
		return p + " " + rest
	}
	return p + " " + s
}

// SubPrefix builds a slice-specific marker such as "managed: syslog-" or "managed: fw-log-".
func SubPrefix(prefix, sub string) string {
	p := CommentPrefix(prefix)
	s := strings.TrimSpace(sub)
	if strings.HasPrefix(s, p) {
		s = strings.TrimSpace(strings.TrimPrefix(s, p))
	}
	return p + " " + s
}

// MAC normalizes a MAC address to lowercase colon-separated aa:bb:cc:dd:ee:ff.
func MAC(raw string) (string, error) {
	hw, err := net.ParseMAC(strings.TrimSpace(raw))
	if err != nil {
		return "", fmt.Errorf("invalid MAC %q: %w", raw, err)
	}
	if len(hw) != 6 {
		return "", fmt.Errorf("MAC %q must be 6 bytes", raw)
	}
	return strings.ToLower(hw.String()), nil
}

// Prefix normalizes an IPv4/IPv6 address or CIDR to canonical netip.Prefix (single IPs become /32 or /128).
func Prefix(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", fmt.Errorf("empty address")
	}
	if strings.Contains(s, "/") {
		p, err := netip.ParsePrefix(s)
		if err != nil {
			return "", fmt.Errorf("invalid CIDR %q: %w", raw, err)
		}
		return p.Masked().String(), nil
	}
	addr, err := netip.ParseAddr(s)
	if err != nil {
		return "", fmt.Errorf("invalid IP %q: %w", raw, err)
	}
	addr = addr.Unmap()
	return netip.PrefixFrom(addr, addr.BitLen()).String(), nil
}

// IPv4 normalizes a single IPv4 address string.
func IPv4(raw string) (string, error) {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !addr.Is4() {
		return "", fmt.Errorf("invalid IPv4 address %q", raw)
	}
	return addr.String(), nil
}

// Duration parses Go-style ("15m", "1h") or RouterOS HH:MM:SS ("00:15:00", "1d00:00:00") durations into time.Duration.
func Duration(raw string) (time.Duration, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return 0, fmt.Errorf("empty duration")
	}
	if d, err := time.ParseDuration(s); err == nil {
		return d, nil
	}
	var days int
	if idx := strings.IndexByte(s, 'd'); idx > 0 {
		n, err := strconv.Atoi(s[:idx])
		if err != nil {
			return 0, fmt.Errorf("invalid duration %q", raw)
		}
		days = n
		s = s[idx+1:]
	}
	if s == "" {
		return time.Duration(days) * 24 * time.Hour, nil
	}
	parts := strings.Split(s, ":")
	if len(parts) == 3 {
		h, err1 := strconv.Atoi(parts[0])
		m, err2 := strconv.Atoi(parts[1])
		sec, err3 := strconv.Atoi(parts[2])
		if err1 == nil && err2 == nil && err3 == nil {
			return time.Duration(days)*24*time.Hour +
				time.Duration(h)*time.Hour +
				time.Duration(m)*time.Minute +
				time.Duration(sec)*time.Second, nil
		}
	}
	return 0, fmt.Errorf("invalid RouterOS duration %q", raw)
}

// Topics canonicalizes a slice or comma-separated RouterOS topic list (preserving '!' negations).
func Topics(items []string) []string {
	var out []string
	seen := make(map[string]struct{}, len(items))
	for _, item := range items {
		for _, tok := range strings.Split(item, ",") {
			t := strings.ToLower(strings.TrimSpace(tok))
			if t == "" {
				continue
			}
			if _, ok := seen[t]; ok {
				continue
			}
			seen[t] = struct{}{}
			out = append(out, t)
		}
	}
	slices.SortFunc(out, func(a, b string) int {
		aNeg := strings.HasPrefix(a, "!")
		bNeg := strings.HasPrefix(b, "!")
		if aNeg != bNeg {
			if aNeg {
				return 1
			}
			return -1
		}
		return strings.Compare(a, b)
	})
	return out
}

// Ports canonicalizes a comma-separated port list ("80, 22, 8291" -> "22,80,8291").
func Ports(raw string) string {
	if strings.TrimSpace(raw) == "" {
		return ""
	}
	var parts []string
	for _, p := range strings.Split(raw, ",") {
		p = strings.TrimSpace(p)
		if p != "" {
			parts = append(parts, p)
		}
	}
	slices.SortFunc(parts, func(a, b string) int {
		ai, aErr := strconv.Atoi(strings.SplitN(a, "-", 2)[0])
		bi, bErr := strconv.Atoi(strings.SplitN(b, "-", 2)[0])
		if aErr == nil && bErr == nil && ai != bi {
			if ai < bi {
				return -1
			}
			return 1
		}
		return strings.Compare(a, b)
	})
	return strings.Join(parts, ",")
}

// KidSchedule normalizes a RouterOS Kid Control day schedule slot (e.g. "07h-20h" -> "7h-20h").
func KidSchedule(slots []string) []string {
	var out []string
	for _, slot := range slots {
		for _, part := range strings.Split(slot, ",") {
			p := strings.ToLower(strings.TrimSpace(part))
			if p == "" {
				continue
			}
			bounds := strings.Split(p, "-")
			for i, b := range bounds {
				bounds[i] = normalizeHourToken(b)
			}
			out = append(out, strings.Join(bounds, "-"))
		}
	}
	slices.Sort(out)
	return out
}

func normalizeHourToken(tok string) string {
	tok = strings.TrimSpace(tok)
	if strings.HasSuffix(tok, "h") {
		num := strings.TrimSuffix(tok, "h")
		if n, err := strconv.Atoi(num); err == nil {
			return fmt.Sprintf("%dh", n)
		}
	}
	return tok
}
