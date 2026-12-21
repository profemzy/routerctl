package slices

import (
	"fmt"
	"slices"
	"strings"

	"github.com/profemzy/routerctl/internal/normalize"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/snapshot"
	"github.com/profemzy/routerctl/internal/sshros"
)

// InspectLive produces a read-only live router inventory and ownership summary from a captured
// Snapshot without requiring a desired-state intent file. Ownership counts use commentPrefix
// (defaulting to "managed:"). CanonicalState is populated deterministically (without ephemeral .id
// values) so SliceDigests reflect actual live router configuration.
func InspectLive(snap *snapshot.Snapshot, selected []Analyzer, commentPrefix string) []plan.SliceResult {
	prefix := normalize.CommentPrefix(commentPrefix)
	results := make([]plan.SliceResult, 0, len(selected))
	for _, a := range selected {
		switch a.Name() {
		case "clock":
			results = append(results, inspectLiveClock(snap))
		case "dns":
			results = append(results, inspectLiveDNS(snap, prefix))
		case "dhcp":
			results = append(results, inspectLiveDHCP(snap, prefix))
		case "address-lists":
			results = append(results, inspectLiveAddressLists(snap, prefix))
		case "syslog":
			results = append(results, inspectLiveSyslog(snap, prefix))
		case "fw-log":
			results = append(results, inspectLiveFWLog(snap, prefix))
		case "kid-control":
			results = append(results, inspectLiveKidControl(snap))
		case "coverage":
			results = append(results, plan.SliceResult{
				Slice:          "coverage",
				CanonicalState: struct{}{},
			})
		}
	}
	return results
}

func inspectLiveClock(snap *snapshot.Snapshot) plan.SliceResult {
	return plan.SliceResult{
		Slice: "clock",
		Inventory: plan.InventorySummary{
			Unmanaged: 1,
			Details: map[string]any{
				"timezone":   snap.Clock.TimeZoneName,
				"autodetect": snap.Clock.TimeZoneAutodetect,
			},
		},
		CanonicalState: canonicalClock{
			Configured:         false,
			TimeZoneName:       snap.Clock.TimeZoneName,
			TimeZoneAutodetect: snap.Clock.TimeZoneAutodetect,
		},
	}
}

func inspectLiveDNS(snap *snapshot.Snapshot, prefix string) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "dns",
		Inventory: plan.InventorySummary{
			Details: map[string]any{
				"servers": normalizeServerList(snap.DNS.Servers),
			},
		},
	}
	var canonStatic []canonicalDNSStatic
	for _, rec := range snap.DNSStatic {
		if rec.Dynamic {
			res.Inventory.Dynamic++
			continue
		}
		recType := strings.ToUpper(strings.TrimSpace(rec.Type))
		if recType == "" {
			recType = "A"
		}
		if normalize.IsManagedComment(rec.Comment, prefix) {
			res.Inventory.Owned++
		} else {
			res.Inventory.Unmanaged++
		}
		canonStatic = append(canonStatic, canonicalDNSStatic{
			Name:     strings.ToLower(strings.TrimSpace(rec.Name)),
			Type:     recType,
			Address:  strings.TrimSpace(rec.Address),
			Comment:  strings.TrimSpace(rec.Comment),
			Disabled: rec.Disabled,
		})
	}
	slices.SortFunc(canonStatic, func(a, b canonicalDNSStatic) int {
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		if a.Type != b.Type {
			return strings.Compare(a.Type, b.Type)
		}
		return strings.Compare(a.Address, b.Address)
	})
	res.CanonicalState = canonicalDNS{
		Configured: false,
		Servers:    normalizeServerList(snap.DNS.Servers),
		Static:     canonStatic,
	}
	return res
}

func inspectLiveDHCP(snap *snapshot.Snapshot, prefix string) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "dhcp",
		Inventory: plan.InventorySummary{
			Details: map[string]any{},
		},
	}
	var mappings []dhcpServerMapping
	for _, srv := range snap.DHCPServers {
		if srv.Dynamic {
			continue
		}
		mappings = append(mappings, dhcpServerMapping{
			Interface:   strings.TrimSpace(srv.Interface),
			Server:      strings.TrimSpace(srv.Name),
			AddressPool: strings.TrimSpace(srv.AddressPool),
		})
	}
	slices.SortFunc(mappings, func(a, b dhcpServerMapping) int {
		if a.Server != b.Server {
			return strings.Compare(a.Server, b.Server)
		}
		return strings.Compare(a.Interface, b.Interface)
	})
	if len(mappings) > 0 {
		res.Inventory.Details["server_mapping"] = mappings
	}
	var canonLeases []canonicalDHCPLease
	for _, lease := range snap.DHCPLeases {
		if lease.Dynamic {
			res.Inventory.Dynamic++
			continue
		}
		mac, err := normalize.MAC(lease.MACAddress)
		if err != nil {
			mac = strings.ToLower(strings.TrimSpace(lease.MACAddress))
		}
		if normalize.IsManagedComment(lease.Comment, prefix) {
			res.Inventory.Owned++
		} else {
			res.Inventory.Unmanaged++
		}
		canonLeases = append(canonLeases, canonicalDHCPLease{
			Server:   strings.TrimSpace(lease.Server),
			MAC:      mac,
			Address:  strings.TrimSpace(lease.Address),
			Comment:  strings.TrimSpace(lease.Comment),
			Disabled: lease.Disabled,
		})
	}
	slices.SortFunc(canonLeases, func(a, b canonicalDHCPLease) int {
		if a.Server != b.Server {
			return strings.Compare(a.Server, b.Server)
		}
		if a.MAC != b.MAC {
			return strings.Compare(a.MAC, b.MAC)
		}
		return strings.Compare(a.Address, b.Address)
	})
	res.CanonicalState = canonicalDHCP{
		Configured:     false,
		ServerMappings: mappings,
		OwnedLeases:    canonLeases,
	}
	return res
}

func inspectLiveAddressLists(snap *snapshot.Snapshot, prefix string) plan.SliceResult {
	res := plan.SliceResult{Slice: "address-lists"}
	var canon []canonicalAddressListEntry
	for _, entry := range snap.AddressLists {
		if entry.Dynamic {
			res.Inventory.Dynamic++
			continue
		}
		normAddr, err := normalize.Prefix(entry.Address)
		if err != nil {
			normAddr = strings.TrimSpace(entry.Address)
		}
		if normalize.IsManagedComment(entry.Comment, prefix) {
			res.Inventory.Owned++
		} else {
			res.Inventory.Unmanaged++
		}
		canon = append(canon, canonicalAddressListEntry{
			List:     strings.TrimSpace(entry.List),
			Address:  normAddr,
			Comment:  strings.TrimSpace(entry.Comment),
			Disabled: entry.Disabled,
			Timeout:  strings.TrimSpace(entry.Timeout),
		})
	}
	slices.SortFunc(canon, func(a, b canonicalAddressListEntry) int {
		if a.List != b.List {
			return strings.Compare(a.List, b.List)
		}
		if a.Address != b.Address {
			return strings.Compare(a.Address, b.Address)
		}
		return strings.Compare(a.Comment, b.Comment)
	})
	res.CanonicalState = canonicalAddressLists{
		Configured: false,
		Entries:    canon,
	}
	return res
}

type canonicalLiveSyslog struct {
	Configured bool                    `json:"configured"`
	Actions    []canonicalSyslogAction `json:"actions,omitempty"`
	Rules      []canonicalSyslogRule   `json:"rules,omitempty"`
	Schedulers []canonicalScheduler    `json:"schedulers,omitempty"`
}

func inspectLiveSyslog(snap *snapshot.Snapshot, prefix string) plan.SliceResult {
	res := plan.SliceResult{Slice: "syslog"}
	canon := canonicalLiveSyslog{Configured: false}
	for _, act := range snap.LoggingActions {
		// Align unmanaged counting with SyslogAnalyzer (all non-owned logging actions count as unmanaged).
		res.Inventory.Unmanaged++
		canon.Actions = append(canon.Actions, canonicalSyslogAction{
			Name:            act.Name,
			Target:          act.Target,
			Remote:          act.Remote,
			RemotePort:      act.RemotePort,
			RemoteProtocol:  act.RemoteProtocol,
			SrcAddress:      act.SrcAddress,
			RemoteLogFormat: act.RemoteLogFormat,
			SyslogFacility:  act.SyslogFacility,
			AddTopicsString: act.AddTopicsString,
		})
	}
	for _, r := range snap.LoggingRules {
		if normalize.IsManagedComment(r.Comment, prefix) {
			res.Inventory.Owned++
		} else {
			res.Inventory.Unmanaged++
		}
		canon.Rules = append(canon.Rules, canonicalSyslogRule{
			Action:   strings.TrimSpace(r.Action),
			Topics:   normalize.Topics(r.Topics),
			Comment:  strings.TrimSpace(r.Comment),
			Disabled: r.Disabled,
		})
	}
	for _, sc := range snap.Schedulers {
		if normalize.IsManagedComment(sc.Comment, prefix) {
			res.Inventory.Owned++
		} else {
			res.Inventory.Unmanaged++
		}
		canon.Schedulers = append(canon.Schedulers, canonicalScheduler{
			Name:     strings.TrimSpace(sc.Name),
			Comment:  strings.TrimSpace(sc.Comment),
			Interval: strings.TrimSpace(sc.Interval),
			OnEvent:  strings.TrimSpace(sc.OnEvent),
			Disabled: sc.Disabled,
		})
	}
	slices.SortFunc(canon.Actions, func(a, b canonicalSyslogAction) int {
		return strings.Compare(a.Name, b.Name)
	})
	slices.SortFunc(canon.Rules, func(a, b canonicalSyslogRule) int {
		if a.Action != b.Action {
			return strings.Compare(a.Action, b.Action)
		}
		if a.Comment != b.Comment {
			return strings.Compare(a.Comment, b.Comment)
		}
		return strings.Compare(strings.Join(a.Topics, ","), strings.Join(b.Topics, ","))
	})
	slices.SortFunc(canon.Schedulers, func(a, b canonicalScheduler) int {
		if a.Name != b.Name {
			return strings.Compare(a.Name, b.Name)
		}
		return strings.Compare(a.Comment, b.Comment)
	})
	res.CanonicalState = canon
	return res
}

func inspectLiveFWLog(snap *snapshot.Snapshot, prefix string) plan.SliceResult {
	res := plan.SliceResult{Slice: "fw-log"}
	fwLogPrefix := normalize.SubPrefix(prefix, "fw-log-")
	chainCounters := make(map[string]int)
	var canon []canonicalFWFilterEntry
	for _, r := range snap.FirewallFilters {
		if r.Dynamic {
			res.Inventory.Dynamic++
			continue
		}
		chain := strings.TrimSpace(r.Chain)
		idx := chainCounters[chain]
		chainCounters[chain] = idx + 1

		cmt := strings.TrimSpace(r.Comment)
		role := "unmanaged"
		if strings.HasPrefix(cmt, fwLogPrefix) {
			res.Inventory.Owned++
			role = "owned"
		} else if normalize.IsManagedComment(cmt, prefix) {
			res.Inventory.Unmanaged++
			role = "untracked_managed"
			res.UntrackedManaged = append(res.UntrackedManaged, plan.UntrackedManaged{
				Slice:   "fw-log",
				Menu:    string(sshros.MenuFirewallFilter),
				Comment: cmt,
				Detail:  fmt.Sprintf("chain=%s action=%s (outside %q)", r.Chain, r.Action, fwLogPrefix),
			})
		} else {
			res.Inventory.Unmanaged++
		}
		canon = append(canon, canonicalFWFilterEntry{
			ChainOrder:       idx,
			Role:             role,
			Chain:            chain,
			Action:           strings.TrimSpace(r.Action),
			Comment:          cmt,
			LogPrefix:        strings.TrimSpace(r.LogPrefix),
			Protocol:         strings.TrimSpace(r.Protocol),
			InInterfaceList:  strings.TrimSpace(r.InInterfaceList),
			OutInterfaceList: strings.TrimSpace(r.OutInterfaceList),
			DstPort:          normalize.Ports(r.DstPort),
			Limit:            strings.TrimSpace(r.Limit),
			Disabled:         r.Disabled,
		})
	}
	res.CanonicalState = canonicalFWLog{
		Configured: false,
		Entries:    canon,
	}
	return res
}

type canonicalLiveKidControl struct {
	Configured bool                  `json:"configured"`
	Profiles   []canonicalKidProfile `json:"profiles,omitempty"`
	Devices    []canonicalKidDevice  `json:"devices,omitempty"`
}

func inspectLiveKidControl(snap *snapshot.Snapshot) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "kid-control",
		Inventory: plan.InventorySummary{
			Details: map[string]any{},
		},
	}
	canon := canonicalLiveKidControl{Configured: false}
	for _, p := range snap.KidControl {
		res.Inventory.Unmanaged++
		if p.Paused {
			res.Inventory.Details["profile_paused"] = true
			res.Inventory.Details["profile_pause_left"] = p.PauseLeft
		}
		canon.Profiles = append(canon.Profiles, canonicalKidProfile{
			Name: strings.TrimSpace(p.Name),
			Schedule: map[string][]string{
				"mon": normalize.KidSchedule(p.Mon),
				"tue": normalize.KidSchedule(p.Tue),
				"wed": normalize.KidSchedule(p.Wed),
				"thu": normalize.KidSchedule(p.Thu),
				"fri": normalize.KidSchedule(p.Fri),
				"sat": normalize.KidSchedule(p.Sat),
				"sun": normalize.KidSchedule(p.Sun),
			},
			Disabled: p.Disabled,
		})
	}
	for _, d := range snap.KidControlDevices {
		if d.Dynamic {
			res.Inventory.Dynamic++
			continue
		}
		res.Inventory.Unmanaged++
		mac, err := normalize.MAC(d.MACAddress)
		if err != nil {
			mac = strings.ToLower(strings.TrimSpace(d.MACAddress))
		}
		canon.Devices = append(canon.Devices, canonicalKidDevice{
			User:     strings.TrimSpace(d.User),
			MAC:      mac,
			Name:     strings.TrimSpace(d.Name),
			Disabled: d.Disabled,
		})
	}
	slices.SortFunc(canon.Profiles, func(a, b canonicalKidProfile) int {
		return strings.Compare(a.Name, b.Name)
	})
	slices.SortFunc(canon.Devices, func(a, b canonicalKidDevice) int {
		if a.User != b.User {
			return strings.Compare(a.User, b.User)
		}
		if a.MAC != b.MAC {
			return strings.Compare(a.MAC, b.MAC)
		}
		return strings.Compare(a.Name, b.Name)
	})
	res.CanonicalState = canon
	return res
}
