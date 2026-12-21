package intent

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/profemzy/routerctl/internal/normalize"
	"gopkg.in/yaml.v3"
)

var (
	macStrictRE  = regexp.MustCompile(`^[0-9a-f]{2}(?::[0-9a-f]{2}){5}$`)
	fwLogLimitRE = regexp.MustCompile(`^[1-9]\d*,[1-9]\d*:(?:packet|bit)$`)
)

var (
	validFWLogChains    = map[string]bool{"input": true, "forward": true}
	validFWLogProtocols = map[string]bool{"tcp": true, "udp": true, "icmp": true}
	requiredKidDays     = []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"}
)

// Load reads and strictly decodes a YAML or JSON routerctl intent file, rejecting unknown fields.
func Load(path string) (*Intent, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("read intent %s: %w", path, err)
	}
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".yaml", ".yml":
		return ParseYAML(raw)
	case ".json":
		return ParseJSON(raw)
	default:
		return ParseAuto(raw)
	}
}

// LoadReader reads and strictly decodes YAML or JSON intent bytes from r (such as stdin).
func LoadReader(r io.Reader) (*Intent, error) {
	if r == nil {
		return nil, fmt.Errorf("read intent from stdin: nil reader")
	}
	raw, err := io.ReadAll(r)
	if err != nil {
		return nil, fmt.Errorf("read intent from stdin: %w", err)
	}
	raw = stripUTF8BOM(raw)
	if len(bytes.TrimSpace(raw)) == 0 {
		return nil, fmt.Errorf("read intent from stdin: empty input")
	}
	return ParseAuto(raw)
}

// ParseAuto detects JSON vs YAML from leading non-whitespace bytes and strictly decodes the intent.
func ParseAuto(raw []byte) (*Intent, error) {
	raw = stripUTF8BOM(raw)
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		return ParseJSON(raw)
	}
	return ParseYAML(raw)
}

// ParseJSON strictly decodes JSON bytes into an Intent.
func ParseJSON(raw []byte) (*Intent, error) {
	raw = stripUTF8BOM(raw)
	var doc Intent
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode intent JSON: %w", err)
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return nil, fmt.Errorf("decode intent JSON: unexpected trailing data")
	}
	return &doc, nil
}

// ParseYAML strictly decodes YAML bytes into an Intent.
func ParseYAML(raw []byte) (*Intent, error) {
	raw = stripUTF8BOM(raw)
	var doc Intent
	dec := yaml.NewDecoder(bytes.NewReader(raw))
	dec.KnownFields(true)
	if err := dec.Decode(&doc); err != nil {
		return nil, fmt.Errorf("decode intent YAML: %w", err)
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("decode intent YAML: unexpected second YAML document")
	}
	return &doc, nil
}

func stripUTF8BOM(raw []byte) []byte {
	return bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
}

// Validate checks all schema and semantic invariants for every configured slice.
func (i *Intent) Validate() []string {
	problems := []string{}
	add := func(msg string) { problems = append(problems, msg) }

	if i.SchemaVersion != 1 {
		add(fmt.Sprintf("unsupported schema_version: %d (expected 1)", i.SchemaVersion))
	}

	prefix := i.CommentPrefix()
	if strings.ContainsAny(prefix, "\r\n\"") {
		add(fmt.Sprintf("ownership.comment_prefix %q contains illegal characters", prefix))
	}

	configured := 0

	if i.Clock != nil {
		configured++
		if strings.TrimSpace(i.Clock.Timezone) == "" {
			add("clock.timezone is required")
		}
	}

	if i.DNS != nil {
		configured++
		for _, ns := range i.DNS.Servers {
			if _, err := parseIPv4(ns); err != nil {
				add(fmt.Sprintf("dns.servers has invalid IPv4 %q", ns))
			}
		}
		seenDNS := map[string]bool{}
		for idx, rec := range i.DNS.StaticRecords {
			label := fmt.Sprintf("dns.static_records[%d]", idx)
			name := strings.ToLower(strings.TrimSpace(rec.Name))
			if name == "" {
				add(fmt.Sprintf("%s is missing name", label))
			} else if seenDNS[name] {
				add(fmt.Sprintf("duplicate dns.static_records name %q", rec.Name))
			} else {
				seenDNS[name] = true
			}
			if _, err := parseIPv4(rec.Address); err != nil {
				add(fmt.Sprintf("%s has invalid IPv4 address %q", label, rec.Address))
			}
			if strings.TrimSpace(rec.Comment) == "" {
				add(fmt.Sprintf("%s is missing comment", label))
			}
		}
	}

	if i.DHCP != nil {
		configured++
		if len(i.DHCP.Segments) == 0 {
			add("dhcp.segments must declare at least one segment when dhcp is configured")
		}
		seenSegs := map[string]bool{}
		seenIfaces := map[string]bool{}
		seenServers := map[string]bool{}
		seenIPs := map[netip.Addr]string{}

		for _, seg := range i.DHCP.Segments {
			if strings.TrimSpace(seg.Name) == "" {
				add("dhcp segment is missing name")
			} else if seenSegs[seg.Name] {
				add(fmt.Sprintf("duplicate dhcp segment name %q", seg.Name))
			} else {
				seenSegs[seg.Name] = true
			}

			iface := strings.TrimSpace(seg.Interface)
			srv := strings.TrimSpace(seg.Server)
			if iface == "" && srv == "" {
				add(fmt.Sprintf("dhcp segment %s must set interface or server", seg.Name))
			}
			if iface != "" {
				if seenIfaces[iface] {
					add(fmt.Sprintf("duplicate dhcp segment interface %q", iface))
				}
				seenIfaces[iface] = true
			}
			if srv != "" {
				if seenServers[srv] {
					add(fmt.Sprintf("duplicate dhcp segment server %q", srv))
				}
				seenServers[srv] = true
			}

			var net netip.Prefix
			hasNet := false
			if strings.TrimSpace(seg.Subnet) != "" {
				p, err := parseStrictIPv4Prefix(seg.Subnet)
				if err != nil {
					add(fmt.Sprintf("dhcp segment %s has invalid subnet %q", seg.Name, seg.Subnet))
				} else {
					net = p
					hasNet = true
				}
			}

			seenNames := map[string]bool{}
			seenMACs := map[string]bool{}
			for _, r := range seg.Reservations {
				if strings.TrimSpace(r.Name) == "" {
					add(fmt.Sprintf("reservation in dhcp segment %s is missing name", seg.Name))
				} else if seenNames[r.Name] {
					add(fmt.Sprintf("duplicate reservation name %q in dhcp segment %s", r.Name, seg.Name))
				} else {
					seenNames[r.Name] = true
				}
				mac := strings.ToLower(strings.TrimSpace(r.MAC))
				if !macStrictRE.MatchString(mac) {
					add(fmt.Sprintf("reservation %s/%s has invalid MAC %q", seg.Name, r.Name, r.MAC))
				} else if seenMACs[mac] {
					add(fmt.Sprintf("duplicate MAC %s in dhcp segment %s", mac, seg.Name))
				} else {
					seenMACs[mac] = true
				}
				ip, err := parseIPv4(r.IP)
				if err != nil {
					add(fmt.Sprintf("reservation %s/%s has invalid IPv4 %q", seg.Name, r.Name, r.IP))
				} else {
					if hasNet && !isUsableHost(ip, net) {
						add(fmt.Sprintf("reservation %s/%s IP %s is outside subnet %s", seg.Name, r.Name, ip, net))
					}
					if prev, dup := seenIPs[ip]; dup {
						add(fmt.Sprintf("duplicate reservation IP %s (%s and %s/%s)", ip, prev, seg.Name, r.Name))
					} else {
						seenIPs[ip] = seg.Name + "/" + r.Name
					}
				}
			}
		}
	}

	if i.AddressLists != nil {
		configured++
		seenLists := map[string]bool{}
		for idx, al := range i.AddressLists {
			listName := strings.TrimSpace(al.List)
			if listName == "" {
				add(fmt.Sprintf("address_lists[%d] is missing list name", idx))
				continue
			}
			if seenLists[listName] {
				add(fmt.Sprintf("duplicate address_lists entry for list %q", listName))
				continue
			}
			seenLists[listName] = true

			seenAddrs := map[string]bool{}
			for eIdx, e := range al.Entries {
				p, err := normalize.Prefix(e.Address)
				if err != nil {
					add(fmt.Sprintf("address_lists[%s].entries[%d] has invalid address %q", listName, eIdx, e.Address))
					continue
				}
				if seenAddrs[p] {
					add(fmt.Sprintf("duplicate address %s in address list %q", p, listName))
				} else {
					seenAddrs[p] = true
				}
				if strings.TrimSpace(e.Comment) == "" {
					add(fmt.Sprintf("address_lists[%s].entries[%d] (%s) is missing comment", listName, eIdx, e.Address))
				}
			}
		}
	}

	if i.Syslog != nil {
		configured++
		act := i.Syslog.Action
		if strings.TrimSpace(act.Name) == "" {
			add("syslog.action.name is required")
		}
		if _, err := parseIPv4(act.Remote); err != nil {
			add(fmt.Sprintf("syslog.action.remote has invalid IPv4 %q", act.Remote))
		}
		if act.RemotePort < 1 || act.RemotePort > 65535 {
			add(fmt.Sprintf("syslog.action.remote_port %d is out of range (1-65535)", act.RemotePort))
		}
		if strings.TrimSpace(act.SourceAddress) != "" {
			if _, err := parseIPv4(act.SourceAddress); err != nil {
				add(fmt.Sprintf("syslog.action.source_address has invalid IPv4 %q", act.SourceAddress))
			}
		}

		rulePrefix := i.Syslog.EffectiveRulePrefix(prefix)
		seenComments := map[string]bool{}
		seenTopics := map[string]string{}
		for idx, r := range i.Syslog.Rules {
			label := fmt.Sprintf("syslog.rules[%d]", idx)
			normCmt := normalize.ManagedComment(r.Comment, prefix)
			if !strings.HasPrefix(normCmt, rulePrefix) || len(normCmt) <= len(rulePrefix) {
				add(fmt.Sprintf("%s comment %q must resolve under %q", label, r.Comment, rulePrefix))
			} else if seenComments[normCmt] {
				add(fmt.Sprintf("duplicate syslog.rules comment %q", normCmt))
			} else {
				seenComments[normCmt] = true
			}
			topics := normalize.Topics([]string{r.Topics})
			if len(topics) == 0 {
				add(fmt.Sprintf("%s is missing topics", label))
			} else {
				tKey := strings.Join(topics, ",")
				if prev, dup := seenTopics[tKey]; dup {
					add(fmt.Sprintf("duplicate syslog.rules canonical topics %q (%q and %q)", tKey, prev, normCmt))
				} else {
					seenTopics[tKey] = normCmt
				}
			}
		}

		if hb := i.Syslog.Heartbeat; hb != nil {
			if strings.TrimSpace(hb.Scheduler) == "" {
				add("syslog.heartbeat.scheduler is required")
			}
			if strings.TrimSpace(hb.Comment) == "" {
				add("syslog.heartbeat.comment is required")
			}
			if _, err := normalize.Duration(hb.Interval); err != nil {
				add(fmt.Sprintf("syslog.heartbeat.interval %q is invalid", hb.Interval))
			}
			if strings.TrimSpace(hb.Message) == "" {
				add("syslog.heartbeat.message is required")
			}
		}
	}

	if i.FirewallLogRules != nil {
		configured++
		fwPrefix := i.FirewallLogRules.EffectivePrefix(prefix)
		seenComments := map[string]bool{}
		seenChainPrefix := map[[2]string]bool{}
		for idx, rule := range i.FirewallLogRules.Rules {
			label := fmt.Sprintf("firewall_log_rules.rules[%d]", idx)
			normCmt := normalize.ManagedComment(rule.Comment, prefix)
			if !strings.HasPrefix(normCmt, fwPrefix) || len(normCmt) <= len(fwPrefix) {
				add(fmt.Sprintf("%s comment %q must resolve under %q", label, rule.Comment, fwPrefix))
			} else if seenComments[normCmt] {
				add(fmt.Sprintf("duplicate firewall_log_rules comment %q", normCmt))
			} else {
				seenComments[normCmt] = true
			}
			if strings.TrimSpace(rule.Prefix) == "" {
				add(fmt.Sprintf("%s is missing prefix", label))
			}
			if !validFWLogChains[rule.Chain] {
				add(fmt.Sprintf("%s has invalid chain %q", label, rule.Chain))
			} else if strings.TrimSpace(rule.Prefix) != "" {
				key := [2]string{rule.Chain, strings.TrimSpace(rule.Prefix)}
				if seenChainPrefix[key] {
					add(fmt.Sprintf("duplicate firewall_log_rules (chain, prefix) (%q, %q)", key[0], key[1]))
				} else {
					seenChainPrefix[key] = true
				}
			}
			if !fwLogLimitRE.MatchString(rule.Limit) {
				add(fmt.Sprintf("%s has invalid limit %q", label, rule.Limit))
			}
			if strings.TrimSpace(rule.BeforeComment) == "" {
				add(fmt.Sprintf("%s is missing before_comment anchor", label))
			}
			if rule.InInterfaceList != "" && strings.TrimSpace(rule.InInterfaceList) == "" {
				add(fmt.Sprintf("%s has invalid in_interface_list %q", label, rule.InInterfaceList))
			}
			if rule.OutInterfaceList != "" && strings.TrimSpace(rule.OutInterfaceList) == "" {
				add(fmt.Sprintf("%s has invalid out_interface_list %q", label, rule.OutInterfaceList))
			}
			if strings.TrimSpace(rule.Protocol) == "" && strings.TrimSpace(rule.InInterfaceList) == "" && strings.TrimSpace(rule.OutInterfaceList) == "" && strings.TrimSpace(rule.DstPort) == "" {
				add(fmt.Sprintf("%s must declare at least one structured matcher", label))
			}
			if rule.Protocol != "" && !validFWLogProtocols[rule.Protocol] {
				add(fmt.Sprintf("%s has invalid protocol %q", label, rule.Protocol))
			}
			if rule.DstPort != "" {
				if !validPortSpec(rule.DstPort) {
					add(fmt.Sprintf("%s has invalid dst_port %q", label, rule.DstPort))
				}
				if rule.Protocol != "tcp" && rule.Protocol != "udp" {
					add(fmt.Sprintf("%s declares dst_port without tcp/udp protocol", label))
				}
			}
		}
	}

	if i.KidControl != nil {
		configured++
		kc := i.KidControl
		if strings.TrimSpace(kc.Profile) == "" {
			add("kid_control.profile is required")
		}
		for _, day := range requiredKidDays {
			if strings.TrimSpace(kc.AllowedHours[day]) == "" {
				add(fmt.Sprintf("kid_control.allowed_hours missing %q", day))
			}
		}
		seenNames := map[string]bool{}
		seenMACs := map[string]string{}
		for idx, dev := range kc.Devices {
			label := fmt.Sprintf("kid_control.devices[%d]", idx)
			if strings.TrimSpace(dev.Name) == "" {
				add(fmt.Sprintf("%s is missing name", label))
			} else if seenNames[dev.Name] {
				add(fmt.Sprintf("duplicate kid_control device name %q", dev.Name))
			} else {
				seenNames[dev.Name] = true
			}
			if len(dev.MACs) == 0 {
				add(fmt.Sprintf("kid_control device %q must declare at least one MAC", dev.Name))
			}
			for _, rawMAC := range dev.MACs {
				mac := strings.ToLower(strings.TrimSpace(rawMAC))
				if !macStrictRE.MatchString(mac) {
					add(fmt.Sprintf("kid_control device %q has invalid MAC %q", dev.Name, rawMAC))
				} else if prev, dup := seenMACs[mac]; dup {
					add(fmt.Sprintf("duplicate kid_control MAC %s on %q and %q", mac, prev, dev.Name))
				} else {
					seenMACs[mac] = dev.Name
				}
			}
		}
		if oa := kc.OperatorAudit; oa != nil {
			if strings.TrimSpace(oa.User) == "" || strings.TrimSpace(oa.Group) == "" {
				add("kid_control.operator_audit requires user and group")
			}
			if len(oa.AllowedAddresses) == 0 {
				add("kid_control.operator_audit requires at least one allowed_addresses entry")
			}
			for _, addr := range oa.AllowedAddresses {
				if _, err := normalize.Prefix(addr); err != nil {
					add(fmt.Sprintf("kid_control.operator_audit has invalid address %q", addr))
				}
			}
		}
	}

	for idx, u := range i.DeclaredUncovered {
		if strings.TrimSpace(u.Section) == "" || strings.TrimSpace(u.Reason) == "" {
			add(fmt.Sprintf("declared_uncovered[%d] requires section and reason", idx))
		}
	}

	if configured == 0 && len(i.DeclaredUncovered) == 0 {
		add("intent configures no slices and no declared_uncovered sections")
	}

	return problems
}

func parseIPv4(raw string) (netip.Addr, error) {
	a, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil || !a.Is4() {
		return netip.Addr{}, fmt.Errorf("invalid IPv4 %q", raw)
	}
	return a, nil
}

func parseStrictIPv4Prefix(raw string) (netip.Prefix, error) {
	p, err := netip.ParsePrefix(strings.TrimSpace(raw))
	if err != nil || !p.Addr().Is4() || p.Masked() != p {
		return netip.Prefix{}, fmt.Errorf("invalid strict IPv4 CIDR %q", raw)
	}
	return p, nil
}

func isUsableHost(addr netip.Addr, net netip.Prefix) bool {
	if !net.Contains(addr) {
		return false
	}
	if net.Bits() <= 30 {
		if addr == net.Addr() || addr == broadcastAddr(net) {
			return false
		}
	}
	return true
}

func broadcastAddr(p netip.Prefix) netip.Addr {
	b := p.Masked().Addr().As4()
	hostBits := uint32(32 - p.Bits())
	mask := uint32(0)
	if hostBits > 0 {
		mask = (uint32(1) << hostBits) - 1
	}
	v := uint32(b[0])<<24 | uint32(b[1])<<16 | uint32(b[2])<<8 | uint32(b[3])
	v |= mask
	return netip.AddrFrom4([4]byte{byte(v >> 24), byte(v >> 16), byte(v >> 8), byte(v)})
}

func validPortSpec(raw string) bool {
	parts := strings.Split(raw, ",")
	if len(parts) == 0 {
		return false
	}
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if part == "" {
			return false
		}
		if strings.Contains(part, "-") {
			bounds := strings.Split(part, "-")
			if len(bounds) != 2 {
				return false
			}
			lo, err1 := strconv.Atoi(bounds[0])
			hi, err2 := strconv.Atoi(bounds[1])
			if err1 != nil || err2 != nil || lo < 1 || lo > hi || hi > 65535 {
				return false
			}
		} else {
			n, err := strconv.Atoi(part)
			if err != nil || n < 1 || n > 65535 {
				return false
			}
		}
	}
	return true
}
