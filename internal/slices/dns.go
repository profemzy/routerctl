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

type DNSAnalyzer struct{}

func (DNSAnalyzer) Name() string { return "dns" }

type canonicalDNSStatic struct {
	Name     string `json:"name"`
	Type     string `json:"type"`
	Address  string `json:"address"`
	Comment  string `json:"comment"`
	Disabled bool   `json:"disabled"`
}

type canonicalDNS struct {
	Configured bool                 `json:"configured"`
	Servers    []string             `json:"servers,omitempty"`
	Static     []canonicalDNSStatic `json:"static,omitempty"`
}

type desiredDNSStatic struct {
	Name    string
	Address string
	Comment string
}

func (DNSAnalyzer) Analyze(snap *snapshot.Snapshot, doc *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "dns",
	}
	if doc.DNS == nil {
		res.Inventory.Details = map[string]any{"configured": false}
		res.CanonicalState = canonicalDNS{Configured: false}
		return res
	}

	prefix := doc.CommentPrefix()
	liveServers := normalizeServerList(snap.DNS.Servers)

	if doc.DNS.Servers != nil {
		res.Inventory.Owned = 1
		desiredServers := normalizeServerList(doc.DNS.Servers)
		if !slices.Equal(liveServers, desiredServers) {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "dns",
				Menu:    string(sshros.MenuDNS),
				Kind:    plan.ActionUpdate,
				Key:     "settings",
				Summary: "update upstream DNS servers",
				Changes: []plan.FieldDiff{
					{
						Field:  "servers",
						Before: strings.Join(liveServers, ","),
						After:  strings.Join(desiredServers, ","),
					},
				},
			})
		}
	}

	if doc.DNS.StaticRecords == nil {
		res.CanonicalState = canonicalDNS{Configured: true, Servers: liveServers}
		return res
	}

	desired := make(map[string]desiredDNSStatic, len(doc.DNS.StaticRecords))
	var desiredKeys []string
	for _, entry := range doc.DNS.StaticRecords {
		key := strings.ToLower(strings.TrimSpace(entry.Name))
		if _, dup := desired[key]; dup {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dns",
				Code:   "duplicate_desired_dns",
				Key:    key,
				Detail: fmt.Sprintf("duplicate desired static DNS record for %q", entry.Name),
			})
			continue
		}
		desired[key] = desiredDNSStatic{
			Name:    strings.TrimSpace(entry.Name),
			Address: strings.TrimSpace(entry.Address),
			Comment: normalize.ManagedComment(entry.Comment, prefix),
		}
		desiredKeys = append(desiredKeys, key)
	}
	slices.Sort(desiredKeys)

	// Marker-first discovery across ALL /ip/dns/static types.
	ownedA := make(map[string][]snapshot.DNSStaticRecord)
	unmanagedA := make(map[string][]snapshot.DNSStaticRecord)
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
		lowerName := strings.ToLower(strings.TrimSpace(rec.Name))

		if normalize.IsManagedComment(rec.Comment, prefix) {
			res.Inventory.Owned++
			canonStatic = append(canonStatic, canonicalDNSStatic{
				Name:     lowerName,
				Type:     recType,
				Address:  strings.TrimSpace(rec.Address),
				Comment:  strings.TrimSpace(rec.Comment),
				Disabled: rec.Disabled,
			})
			if recType != "A" {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "dns",
					Code:   "unsupported_managed_dns_type",
					Key:    fmt.Sprintf("%s/%s", lowerName, recType),
					Detail: fmt.Sprintf("managed static DNS record %q has unsupported type %q (only type A is supported in v0.1)", rec.Name, recType),
				})
				continue
			}
			ownedA[lowerName] = append(ownedA[lowerName], rec)
		} else {
			res.Inventory.Unmanaged++
			if recType == "A" {
				unmanagedA[lowerName] = append(unmanagedA[lowerName], rec)
			}
		}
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
		Configured: true,
		Servers:    liveServers,
		Static:     canonStatic,
	}

	var ownedKeys []string
	for k := range ownedA {
		ownedKeys = append(ownedKeys, k)
	}
	slices.Sort(ownedKeys)

	for _, k := range ownedKeys {
		if len(ownedA[k]) > 1 {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dns",
				Code:   "duplicate_managed_dns",
				Key:    k + "/A",
				Detail: fmt.Sprintf("found %d managed static DNS A records for %q", len(ownedA[k]), k),
			})
		}
	}

	for _, k := range desiredKeys {
		want := desired[k]
		if unm := unmanagedA[k]; len(unm) > 0 {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "dns",
				Code:   "unmanaged_dns_collision",
				Key:    k + "/A",
				Detail: fmt.Sprintf("unmanaged static DNS A record already exists for %q (address=%s)", want.Name, unm[0].Address),
			})
			continue
		}
		liveRecs := ownedA[k]
		if len(liveRecs) > 1 {
			continue
		}
		if len(liveRecs) == 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "dns",
				Menu:    string(sshros.MenuDNSStatic),
				Kind:    plan.ActionCreate,
				Key:     k + "/A",
				Summary: fmt.Sprintf("create static DNS A record %s -> %s", want.Name, want.Address),
				Changes: []plan.FieldDiff{
					{Field: "name", After: want.Name},
					{Field: "type", After: "A"},
					{Field: "address", After: want.Address},
					{Field: "comment", After: want.Comment},
					{Field: "disabled", After: "false"},
				},
			})
			continue
		}

		live := liveRecs[0]
		var diffs []plan.FieldDiff
		if live.Name != want.Name {
			diffs = append(diffs, plan.FieldDiff{Field: "name", Before: live.Name, After: want.Name})
		}
		if strings.TrimSpace(live.Address) != want.Address {
			diffs = append(diffs, plan.FieldDiff{Field: "address", Before: live.Address, After: want.Address})
		}
		if strings.TrimSpace(live.Comment) != want.Comment {
			diffs = append(diffs, plan.FieldDiff{Field: "comment", Before: live.Comment, After: want.Comment})
		}
		if live.Disabled {
			diffs = append(diffs, plan.FieldDiff{Field: "disabled", Before: strconv.FormatBool(live.Disabled), After: "false"})
		}
		if len(diffs) > 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "dns",
				Menu:    string(sshros.MenuDNSStatic),
				Kind:    plan.ActionUpdate,
				Key:     k + "/A",
				LiveID:  live.ID,
				Summary: fmt.Sprintf("update static DNS A record %s", want.Name),
				Changes: diffs,
			})
		}
	}

	for _, k := range ownedKeys {
		if _, ok := desired[k]; ok {
			continue
		}
		if len(ownedA[k]) != 1 {
			continue
		}
		live := ownedA[k][0]
		res.Actions = append(res.Actions, plan.Action{
			Slice:   "dns",
			Menu:    string(sshros.MenuDNSStatic),
			Kind:    plan.ActionDelete,
			Key:     k + "/A",
			LiveID:  live.ID,
			Summary: fmt.Sprintf("delete stale managed static DNS A record %s (%s)", live.Name, live.Address),
		})
	}

	return res
}

func normalizeServerList(raw []string) []string {
	var out []string
	for _, item := range raw {
		for _, tok := range strings.Split(item, ",") {
			s := strings.TrimSpace(tok)
			if s != "" {
				out = append(out, s)
			}
		}
	}
	return out
}
