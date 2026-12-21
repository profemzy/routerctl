package slices

import (
	"fmt"
	"slices"
	"strconv"
	"strings"

	"github.com/profemzy/routerctl/internal/intent"
	"github.com/profemzy/routerctl/internal/normalize"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/snapshot"
	"github.com/profemzy/routerctl/internal/sshros"
)

type DHCPAnalyzer struct{}

func (DHCPAnalyzer) Name() string { return "dhcp" }

type dhcpServerMapping struct {
	Segment     string `json:"segment"`
	Interface   string `json:"interface"`
	Server      string `json:"server"`
	AddressPool string `json:"address_pool"`
}

type canonicalDHCPLease struct {
	Server   string `json:"server"`
	MAC      string `json:"mac"`
	Address  string `json:"address"`
	Comment  string `json:"comment"`
	Disabled bool   `json:"disabled"`
}

type canonicalDHCP struct {
	Configured     bool                 `json:"configured"`
	ServerMappings []dhcpServerMapping  `json:"server_mappings,omitempty"`
	OwnedLeases    []canonicalDHCPLease `json:"owned_leases,omitempty"`
}

type desiredLease struct {
	Segment string
	Server  string
	Name    string
	IP      string
	MAC     string
	Comment string
}

type serverKey struct {
	server string
	val    string
}

func (DHCPAnalyzer) Analyze(snap *snapshot.Snapshot, doc *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "dhcp",
		Inventory: plan.InventorySummary{
			Details: map[string]any{},
		},
	}
	if doc.DHCP == nil {
		res.Inventory.Details["configured"] = false
		res.CanonicalState = canonicalDHCP{Configured: false}
		return res
	}

	prefix := doc.CommentPrefix()

	// 1. Derive each segment's DHCP server and pool dynamically from live /ip/dhcp-server.
	var mappings []dhcpServerMapping
	segToServer := make(map[string]dhcpServerMapping)
	knownServers := make(map[string]string)

	for _, seg := range doc.DHCP.Segments {
		var matches []snapshot.DHCPServer
		explicitSrv := strings.TrimSpace(seg.Server)
		wantIface := strings.TrimSpace(seg.Interface)
		for _, srv := range snap.DHCPServers {
			if srv.Dynamic {
				continue
			}
			if explicitSrv != "" {
				if strings.TrimSpace(srv.Name) == explicitSrv {
					matches = append(matches, srv)
				}
			} else if strings.TrimSpace(srv.Interface) == wantIface {
				matches = append(matches, srv)
			}
		}
		if len(matches) == 0 {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "dhcp_server_mapping_missing",
				Key:    seg.Name,
				Detail: fmt.Sprintf("no live non-dynamic /ip/dhcp-server matches segment %s (interface=%q server=%q)", seg.Name, wantIface, explicitSrv),
			})
			continue
		}
		if len(matches) > 1 {
			names := make([]string, len(matches))
			for i, m := range matches {
				names[i] = m.Name
			}
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "dhcp_server_mapping_ambiguous",
				Key:    seg.Name,
				Detail: fmt.Sprintf("multiple live /ip/dhcp-server entries match segment %s (interface=%q): %s", seg.Name, wantIface, strings.Join(names, ", ")),
			})
			continue
		}
		m := dhcpServerMapping{
			Segment:     seg.Name,
			Interface:   strings.TrimSpace(matches[0].Interface),
			Server:      strings.TrimSpace(matches[0].Name),
			AddressPool: strings.TrimSpace(matches[0].AddressPool),
		}
		mappings = append(mappings, m)
		segToServer[seg.Name] = m
		knownServers[m.Server] = seg.Name
	}

	slices.SortFunc(mappings, func(a, b dhcpServerMapping) int {
		return strings.Compare(a.Segment, b.Segment)
	})
	res.Inventory.Details["server_mapping"] = mappings

	// 2. Read-only pool overlap audit against live /ip/pool.
	poolsByName := make(map[string]snapshot.DHCPPool, len(snap.DHCPPools))
	for _, p := range snap.DHCPPools {
		poolsByName[strings.TrimSpace(p.Name)] = p
	}
	for _, seg := range doc.DHCP.Segments {
		m, ok := segToServer[seg.Name]
		if !ok || m.AddressPool == "" {
			continue
		}
		pool, exists := poolsByName[m.AddressPool]
		if !exists {
			res.Warnings = append(res.Warnings, plan.Warning{
				Slice:  "dhcp",
				Code:   "dhcp_pool_missing",
				Detail: fmt.Sprintf("derived pool %q for segment %s (%s) not found in /ip/pool", m.AddressPool, seg.Name, m.Server),
			})
			continue
		}
		ranges, err := intent.ParsePoolRanges(pool.Ranges)
		if err != nil {
			res.Warnings = append(res.Warnings, plan.Warning{
				Slice:  "dhcp",
				Code:   "dhcp_pool_parse_warning",
				Detail: fmt.Sprintf("could not parse ranges for pool %q: %v", m.AddressPool, err),
			})
			continue
		}
		for _, r := range seg.Reservations {
			if intent.IPInRanges(r.IP, ranges) {
				res.Warnings = append(res.Warnings, plan.Warning{
					Slice:  "dhcp",
					Code:   "dhcp_pool_overlap",
					Detail: fmt.Sprintf("reservation %s/%s (%s) overlaps live dynamic pool %q (%s)", seg.Name, r.Name, r.IP, m.AddressPool, strings.Join(pool.Ranges, ",")),
				})
			}
		}
	}

	// 3. Build desired lease maps scoped per (server, mac) and per (server, ip).
	// Segments with nil Reservations omit reservation reconciliation/pruning for that server.
	reconciledServers := make(map[string]bool)
	desiredByMAC := make(map[serverKey]desiredLease)
	desiredByIP := make(map[serverKey]desiredLease)
	desiredAnyMAC := make(map[string]desiredLease)
	desiredAnyIP := make(map[string]desiredLease)
	var desiredKeys []serverKey

	for _, seg := range doc.DHCP.Segments {
		m, ok := segToServer[seg.Name]
		if !ok {
			continue
		}
		if seg.Reservations == nil {
			continue // omitted reservations key: do not prune live managed leases on this server
		}
		reconciledServers[m.Server] = true
		for _, r := range seg.Reservations {
			mac, err := normalize.MAC(r.MAC)
			if err != nil {
				continue
			}
			ip := strings.TrimSpace(r.IP)
			dl := desiredLease{
				Segment: seg.Name,
				Server:  m.Server,
				Name:    r.Name,
				IP:      ip,
				MAC:     mac,
				Comment: normalize.ManagedComment(r.Name, prefix),
			}
			skMAC := serverKey{server: m.Server, val: mac}
			desiredByMAC[skMAC] = dl
			desiredByIP[serverKey{server: m.Server, val: ip}] = dl
			desiredAnyMAC[mac] = dl
			desiredAnyIP[ip] = dl
			desiredKeys = append(desiredKeys, skMAC)
		}
	}
	slices.SortFunc(desiredKeys, func(a, b serverKey) int {
		if a.server != b.server {
			return strings.Compare(a.server, b.server)
		}
		return strings.Compare(a.val, b.val)
	})

	if len(reconciledServers) == 0 {
		res.CanonicalState = canonicalDHCP{
			Configured:     true,
			ServerMappings: mappings,
		}
		return res
	}

	// 4. Marker-first discovery across static /ip/dhcp-server/lease entries.
	ownedByMAC := make(map[serverKey][]snapshot.DHCPLease)
	ownedByIP := make(map[serverKey][]snapshot.DHCPLease)
	unmanagedByMAC := make(map[serverKey][]snapshot.DHCPLease)
	unmanagedByIP := make(map[serverKey][]snapshot.DHCPLease)
	var unmanagedWildcard []snapshot.DHCPLease
	var canonLeases []canonicalDHCPLease

	for _, lease := range snap.DHCPLeases {
		if lease.Dynamic {
			res.Inventory.Dynamic++
			continue
		}
		srv := strings.TrimSpace(lease.Server)
		ip := strings.TrimSpace(lease.Address)
		mac, macErr := normalize.MAC(lease.MACAddress)
		if macErr != nil {
			mac = strings.ToLower(strings.TrimSpace(lease.MACAddress))
		}

		if normalize.IsManagedComment(lease.Comment, prefix) {
			res.Inventory.Owned++
			canonLeases = append(canonLeases, canonicalDHCPLease{
				Server:   srv,
				MAC:      mac,
				Address:  ip,
				Comment:  strings.TrimSpace(lease.Comment),
				Disabled: lease.Disabled,
			})
			if srv == "" || srv == "all" {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "dhcp",
					Code:   "managed_lease_missing_server",
					Key:    fmt.Sprintf("%s/%s", srv, mac),
					Detail: fmt.Sprintf("managed static lease %q (%s, %s) has server=%q (explicit per-segment server required)", lease.Comment, mac, ip, srv),
				})
				continue
			}
			if _, ok := knownServers[srv]; !ok {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "dhcp",
					Code:   "managed_lease_unknown_server",
					Key:    fmt.Sprintf("%s/%s", srv, mac),
					Detail: fmt.Sprintf("managed static lease %q (%s, %s) references unknown DHCP server %q", lease.Comment, mac, ip, srv),
				})
				continue
			}
			ownedByMAC[serverKey{server: srv, val: mac}] = append(ownedByMAC[serverKey{server: srv, val: mac}], lease)
			ownedByIP[serverKey{server: srv, val: ip}] = append(ownedByIP[serverKey{server: srv, val: ip}], lease)
		} else {
			res.Inventory.Unmanaged++
			if srv == "" || srv == "all" {
				unmanagedWildcard = append(unmanagedWildcard, lease)
			} else {
				unmanagedByMAC[serverKey{server: srv, val: mac}] = append(unmanagedByMAC[serverKey{server: srv, val: mac}], lease)
				unmanagedByIP[serverKey{server: srv, val: ip}] = append(unmanagedByIP[serverKey{server: srv, val: ip}], lease)
			}
		}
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
		Configured:     true,
		ServerMappings: mappings,
		OwnedLeases:    canonLeases,
	}

	// 5. Per-server duplicate managed MAC & IP checks.
	dupMAC := make(map[serverKey]bool)
	dupIP := make(map[serverKey]bool)

	var ownedMACKeys []serverKey
	for k := range ownedByMAC {
		ownedMACKeys = append(ownedMACKeys, k)
	}
	slices.SortFunc(ownedMACKeys, func(a, b serverKey) int {
		if a.server != b.server {
			return strings.Compare(a.server, b.server)
		}
		return strings.Compare(a.val, b.val)
	})
	for _, k := range ownedMACKeys {
		if len(ownedByMAC[k]) > 1 {
			dupMAC[k] = true
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "duplicate_managed_lease_mac",
				Key:    fmt.Sprintf("%s/%s", k.server, k.val),
				Detail: fmt.Sprintf("found %d managed static leases for MAC %s on server %s", len(ownedByMAC[k]), k.val, k.server),
			})
		}
	}

	var ownedIPKeys []serverKey
	for k := range ownedByIP {
		ownedIPKeys = append(ownedIPKeys, k)
	}
	slices.SortFunc(ownedIPKeys, func(a, b serverKey) int {
		if a.server != b.server {
			return strings.Compare(a.server, b.server)
		}
		return strings.Compare(a.val, b.val)
	})
	for _, k := range ownedIPKeys {
		if len(ownedByIP[k]) > 1 {
			dupIP[k] = true
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "duplicate_managed_lease_ip",
				Key:    fmt.Sprintf("%s/%s", k.server, k.val),
				Detail: fmt.Sprintf("found %d managed static leases for IP %s on server %s", len(ownedByIP[k]), k.val, k.server),
			})
		}
	}

	// 6. Unmanaged static lease collisions & warnings.
	collidedDesiredMAC := make(map[serverKey]bool)
	for _, lease := range unmanagedWildcard {
		mac, _ := normalize.MAC(lease.MACAddress)
		ip := strings.TrimSpace(lease.Address)
		collided := false
		if dl, ok := desiredAnyMAC[mac]; ok {
			collided = true
			collidedDesiredMAC[serverKey{server: dl.Server, val: dl.MAC}] = true
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "unmanaged_lease_collision",
				Key:    fmt.Sprintf("%s/%s", dl.Server, dl.MAC),
				Detail: fmt.Sprintf("unmanaged static lease with server=%q collides on MAC %s (address=%s)", lease.Server, mac, ip),
			})
		}
		if dl, ok := desiredAnyIP[ip]; ok {
			collided = true
			collidedDesiredMAC[serverKey{server: dl.Server, val: dl.MAC}] = true
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "unmanaged_lease_collision",
				Key:    fmt.Sprintf("%s/%s", dl.Server, dl.MAC),
				Detail: fmt.Sprintf("unmanaged static lease with server=%q collides on IP %s (mac=%s)", lease.Server, ip, mac),
			})
		}
		if !collided {
			res.Warnings = append(res.Warnings, plan.Warning{
				Slice:  "dhcp",
				Code:   "unmanaged_static_lease",
				Detail: fmt.Sprintf("unmanaged static DHCP lease server=%q mac=%s ip=%s comment=%q", lease.Server, mac, ip, lease.Comment),
			})
		}
	}

	reportedUnmanagedID := make(map[string]bool)
	for _, k := range desiredKeys {
		dl := desiredByMAC[k]
		if unm := unmanagedByMAC[k]; len(unm) > 0 {
			collidedDesiredMAC[k] = true
			for _, u := range unm {
				reportedUnmanagedID[u.ID] = true
			}
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "unmanaged_lease_collision",
				Key:    fmt.Sprintf("%s/%s", dl.Server, dl.MAC),
				Detail: fmt.Sprintf("unmanaged static lease on %s collides on MAC %s (address=%s)", dl.Server, dl.MAC, unm[0].Address),
			})
		}
		if unm := unmanagedByIP[serverKey{server: dl.Server, val: dl.IP}]; len(unm) > 0 {
			collidedDesiredMAC[k] = true
			for _, u := range unm {
				reportedUnmanagedID[u.ID] = true
			}
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dhcp",
				Code:   "unmanaged_lease_collision",
				Key:    fmt.Sprintf("%s/%s", dl.Server, dl.MAC),
				Detail: fmt.Sprintf("unmanaged static lease on %s collides on IP %s (mac=%s)", dl.Server, dl.IP, unm[0].MACAddress),
			})
		}
	}

	for _, lease := range snap.DHCPLeases {
		if lease.Dynamic || normalize.IsManagedComment(lease.Comment, prefix) {
			continue
		}
		srv := strings.TrimSpace(lease.Server)
		if srv == "" || srv == "all" || reportedUnmanagedID[lease.ID] {
			continue
		}
		res.Warnings = append(res.Warnings, plan.Warning{
			Slice:  "dhcp",
			Code:   "unmanaged_static_lease",
			Detail: fmt.Sprintf("unmanaged static DHCP lease server=%s mac=%s ip=%s comment=%q", srv, strings.ToLower(lease.MACAddress), lease.Address, lease.Comment),
		})
	}

	// 7. Reconcile desired reservations against owned static leases.
	for _, k := range desiredKeys {
		dl := desiredByMAC[k]
		if collidedDesiredMAC[k] || dupMAC[k] || dupIP[serverKey{server: dl.Server, val: dl.IP}] {
			continue
		}
		liveRecs := ownedByMAC[k]
		keyStr := fmt.Sprintf("%s/%s", dl.Server, dl.MAC)
		if len(liveRecs) == 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "dhcp",
				Menu:    string(sshros.MenuDHCPLease),
				Kind:    plan.ActionCreate,
				Key:     keyStr,
				Summary: fmt.Sprintf("create DHCP lease %s (%s -> %s on %s)", dl.Name, dl.MAC, dl.IP, dl.Server),
				Changes: []plan.FieldDiff{
					{Field: "server", After: dl.Server},
					{Field: "mac-address", After: dl.MAC},
					{Field: "address", After: dl.IP},
					{Field: "comment", After: dl.Comment},
					{Field: "disabled", After: "false"},
				},
			})
			continue
		}
		live := liveRecs[0]
		var diffs []plan.FieldDiff
		if strings.TrimSpace(live.Address) != dl.IP {
			diffs = append(diffs, plan.FieldDiff{Field: "address", Before: live.Address, After: dl.IP})
		}
		if strings.TrimSpace(live.Comment) != dl.Comment {
			diffs = append(diffs, plan.FieldDiff{Field: "comment", Before: live.Comment, After: dl.Comment})
		}
		if live.Disabled {
			diffs = append(diffs, plan.FieldDiff{Field: "disabled", Before: strconv.FormatBool(live.Disabled), After: "false"})
		}
		if len(diffs) > 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "dhcp",
				Menu:    string(sshros.MenuDHCPLease),
				Kind:    plan.ActionUpdate,
				Key:     keyStr,
				LiveID:  live.ID,
				Summary: fmt.Sprintf("update DHCP lease %s (%s on %s)", dl.Name, dl.MAC, dl.Server),
				Changes: diffs,
			})
		}
	}

	// 8. Prune stale managed static leases not in intent (only on servers with explicit reservations).
	for _, k := range ownedMACKeys {
		if !reconciledServers[k.server] {
			continue
		}
		if _, ok := desiredByMAC[k]; ok {
			continue
		}
		if dupMAC[k] {
			continue
		}
		live := ownedByMAC[k][0]
		res.Actions = append(res.Actions, plan.Action{
			Slice:   "dhcp",
			Menu:    string(sshros.MenuDHCPLease),
			Kind:    plan.ActionDelete,
			Key:     fmt.Sprintf("%s/%s", k.server, k.val),
			LiveID:  live.ID,
			Summary: fmt.Sprintf("delete stale managed DHCP lease %s (%s on %s, comment=%q)", live.Address, k.val, k.server, live.Comment),
		})
	}

	return res
}
