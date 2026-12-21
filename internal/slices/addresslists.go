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

type AddressListsAnalyzer struct{}

func (AddressListsAnalyzer) Name() string { return "address-lists" }

type canonicalAddressListEntry struct {
	List     string `json:"list"`
	Address  string `json:"address"`
	Comment  string `json:"comment"`
	Disabled bool   `json:"disabled"`
	Timeout  string `json:"timeout"`
}

type canonicalAddressLists struct {
	Configured bool                        `json:"configured"`
	Entries    []canonicalAddressListEntry `json:"entries,omitempty"`
}

type listAddrKey struct {
	list string
	addr string
}

func (k listAddrKey) String() string {
	return k.list + "/" + k.addr
}

func (AddressListsAnalyzer) Analyze(snap *snapshot.Snapshot, doc *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "address-lists",
	}
	if doc.AddressLists == nil {
		res.Inventory.Details = map[string]any{"configured": false}
		res.CanonicalState = canonicalAddressLists{Configured: false}
		return res
	}

	prefix := doc.CommentPrefix()
	declaredLists := make(map[string]bool, len(doc.AddressLists))
	reconciledLists := make(map[string]bool, len(doc.AddressLists))
	desired := make(map[listAddrKey]string) // (list, canonical CIDR) -> managed comment
	var desiredKeys []listAddrKey

	for _, al := range doc.AddressLists {
		listName := strings.TrimSpace(al.List)
		declaredLists[listName] = true
		if al.Entries == nil {
			continue // omitted entries key: never prune live managed entries in this list
		}
		reconciledLists[listName] = true
		for _, item := range al.Entries {
			p, err := normalize.Prefix(item.Address)
			if err != nil {
				continue
			}
			k := listAddrKey{list: listName, addr: p}
			desired[k] = normalize.ManagedComment(item.Comment, prefix)
			desiredKeys = append(desiredKeys, k)
		}
	}
	slices.SortFunc(desiredKeys, func(a, b listAddrKey) int {
		if a.list != b.list {
			return strings.Compare(a.list, b.list)
		}
		return strings.Compare(a.addr, b.addr)
	})

	// Marker-first discovery across ALL static /ip/firewall/address-list entries.
	ownedValid := make(map[listAddrKey][]snapshot.AddressListEntry)
	unmanagedInDeclared := make(map[listAddrKey][]snapshot.AddressListEntry)
	var canon []canonicalAddressListEntry

	for _, entry := range snap.AddressLists {
		listName := strings.TrimSpace(entry.List)
		if entry.Dynamic {
			if declaredLists[listName] {
				res.Inventory.Dynamic++
			}
			continue
		}
		normAddr, addrErr := normalize.Prefix(entry.Address)
		if addrErr != nil {
			normAddr = strings.TrimSpace(entry.Address)
		}

		if normalize.IsManagedComment(entry.Comment, prefix) {
			res.Inventory.Owned++
			canon = append(canon, canonicalAddressListEntry{
				List:     listName,
				Address:  normAddr,
				Comment:  strings.TrimSpace(entry.Comment),
				Disabled: entry.Disabled,
				Timeout:  strings.TrimSpace(entry.Timeout),
			})
			if !declaredLists[listName] {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "address-lists",
					Code:   "managed_address_list_undeclared_list",
					Key:    fmt.Sprintf("%s/%s", listName, normAddr),
					Detail: fmt.Sprintf("managed address-list entry %q (%s) belongs to undeclared list %q", entry.Comment, normAddr, listName),
				})
				continue
			}
			if addrErr != nil {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "address-lists",
					Code:   "invalid_managed_address",
					Key:    fmt.Sprintf("%s/%s", listName, entry.Address),
					Detail: fmt.Sprintf("managed address-list entry %q in list %q has unparseable address %q", entry.Comment, listName, entry.Address),
				})
				continue
			}
			k := listAddrKey{list: listName, addr: normAddr}
			if strings.TrimSpace(entry.Timeout) != "" {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "address-lists",
					Code:   "managed_address_has_timeout",
					Key:    k.String(),
					Detail: fmt.Sprintf("managed address-list entry %s (%q) has non-empty timeout %q (temporary entries must never carry %s)", k, entry.Comment, entry.Timeout, prefix),
				})
				continue
			}
			ownedValid[k] = append(ownedValid[k], entry)
		} else if declaredLists[listName] {
			res.Inventory.Unmanaged++
			k := listAddrKey{list: listName, addr: normAddr}
			unmanagedInDeclared[k] = append(unmanagedInDeclared[k], entry)
		}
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
		Configured: true,
		Entries:    canon,
	}

	var ownedKeys []listAddrKey
	for k := range ownedValid {
		ownedKeys = append(ownedKeys, k)
	}
	slices.SortFunc(ownedKeys, func(a, b listAddrKey) int {
		if a.list != b.list {
			return strings.Compare(a.list, b.list)
		}
		return strings.Compare(a.addr, b.addr)
	})
	for _, k := range ownedKeys {
		if len(ownedValid[k]) > 1 {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "address-lists",
				Code:   "duplicate_managed_address_list_entry",
				Key:    k.String(),
				Detail: fmt.Sprintf("found %d managed address-list entries for %s", len(ownedValid[k]), k),
			})
		}
	}

	var unmKeys []listAddrKey
	for k := range unmanagedInDeclared {
		unmKeys = append(unmKeys, k)
	}
	slices.SortFunc(unmKeys, func(a, b listAddrKey) int {
		if a.list != b.list {
			return strings.Compare(a.list, b.list)
		}
		return strings.Compare(a.addr, b.addr)
	})
	for _, k := range unmKeys {
		if _, isDesired := desired[k]; isDesired {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "address-lists",
				Code:   "unmanaged_address_list_collision",
				Key:    k.String(),
				Detail: fmt.Sprintf("unmanaged address-list entry already exists for %s (comment=%q, timeout=%q)", k, unmanagedInDeclared[k][0].Comment, unmanagedInDeclared[k][0].Timeout),
			})
		} else {
			for _, u := range unmanagedInDeclared[k] {
				res.Warnings = append(res.Warnings, plan.Warning{
					Slice:  "address-lists",
					Code:   "unmanaged_address_list_entry",
					Detail: fmt.Sprintf("unmanaged entry %s (comment=%q, timeout=%q)", k, u.Comment, u.Timeout),
				})
			}
		}
	}

	for _, k := range desiredKeys {
		wantComment := desired[k]
		if len(unmanagedInDeclared[k]) > 0 {
			continue
		}
		liveRecs := ownedValid[k]
		if len(liveRecs) > 1 {
			continue
		}
		if hasTimedManagedError(res.AuditErrors, k.String()) {
			continue
		}
		if len(liveRecs) == 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "address-lists",
				Menu:    string(sshros.MenuAddressList),
				Kind:    plan.ActionCreate,
				Key:     k.String(),
				Summary: fmt.Sprintf("create address-list entry %s (%s)", k, wantComment),
				Changes: []plan.FieldDiff{
					{Field: "list", After: k.list},
					{Field: "address", After: k.addr},
					{Field: "comment", After: wantComment},
					{Field: "disabled", After: "false"},
				},
			})
			continue
		}
		live := liveRecs[0]
		var diffs []plan.FieldDiff
		if strings.TrimSpace(live.Comment) != wantComment {
			diffs = append(diffs, plan.FieldDiff{Field: "comment", Before: live.Comment, After: wantComment})
		}
		if live.Disabled {
			diffs = append(diffs, plan.FieldDiff{Field: "disabled", Before: strconv.FormatBool(live.Disabled), After: "false"})
		}
		if len(diffs) > 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "address-lists",
				Menu:    string(sshros.MenuAddressList),
				Kind:    plan.ActionUpdate,
				Key:     k.String(),
				LiveID:  live.ID,
				Summary: fmt.Sprintf("update address-list entry %s", k),
				Changes: diffs,
			})
		}
	}

	for _, k := range ownedKeys {
		if !reconciledLists[k.list] {
			continue // entries key omitted for this list; do not prune
		}
		if _, ok := desired[k]; ok {
			continue
		}
		if len(ownedValid[k]) != 1 {
			continue
		}
		live := ownedValid[k][0]
		res.Actions = append(res.Actions, plan.Action{
			Slice:   "address-lists",
			Menu:    string(sshros.MenuAddressList),
			Kind:    plan.ActionDelete,
			Key:     k.String(),
			LiveID:  live.ID,
			Summary: fmt.Sprintf("delete stale managed address-list entry %s (%q)", k, live.Comment),
		})
	}

	return res
}

func hasTimedManagedError(errs []plan.AuditError, key string) bool {
	for _, e := range errs {
		if e.Code == "managed_address_has_timeout" && e.Key == key {
			return true
		}
	}
	return false
}
