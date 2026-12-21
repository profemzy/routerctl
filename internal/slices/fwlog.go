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

type FirewallLogAnalyzer struct{}

func (FirewallLogAnalyzer) Name() string { return "fw-log" }

type canonicalFWFilterEntry struct {
	ChainOrder       int    `json:"chain_order"`
	Role             string `json:"role"` // "owned" or "anchor"
	Chain            string `json:"chain"`
	Action           string `json:"action"`
	Comment          string `json:"comment"`
	LogPrefix        string `json:"log_prefix"`
	Protocol         string `json:"protocol"`
	InInterfaceList  string `json:"in_interface_list"`
	OutInterfaceList string `json:"out_interface_list"`
	DstPort          string `json:"dst_port"`
	Limit            string `json:"limit"`
	Disabled         bool   `json:"disabled"`
}

type canonicalFWLog struct {
	Configured bool                     `json:"configured"`
	Entries    []canonicalFWFilterEntry `json:"entries,omitempty"`
}

func (FirewallLogAnalyzer) Analyze(snap *snapshot.Snapshot, doc *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "fw-log",
	}
	if doc.FirewallLogRules == nil || doc.FirewallLogRules.Rules == nil {
		res.Inventory.Details = map[string]any{"configured": false}
		res.CanonicalState = canonicalFWLog{Configured: false}
		return res
	}

	prefix := doc.CommentPrefix()
	fwLogPrefix := doc.FirewallLogRules.EffectivePrefix(prefix)
	desiredRules := doc.FirewallLogRules.Rules

	type chainPrefixKey struct {
		chain  string
		prefix string
	}
	desiredByComment := make(map[string]intent.FirewallLogRuleIntent, len(desiredRules))
	referencedAnchors := make(map[[2]string]bool)

	for _, r := range desiredRules {
		cmt := normalize.ManagedComment(r.Comment, prefix)
		desiredByComment[cmt] = r
		referencedAnchors[[2]string{r.Chain, strings.TrimSpace(r.BeforeComment)}] = true
	}

	type indexedRule struct {
		chainIdx int
		rule     snapshot.FirewallFilterRule
	}
	chainCounters := make(map[string]int)
	chainNonDynamic := make(map[string][]indexedRule)

	ownedByComment := make(map[string][]indexedRule)
	ownedByChainPrefix := make(map[chainPrefixKey][]indexedRule)
	unmanagedLogByChainPrefix := make(map[chainPrefixKey][]indexedRule)
	var canon []canonicalFWFilterEntry

	for _, r := range snap.FirewallFilters {
		if r.Dynamic {
			res.Inventory.Dynamic++
			continue
		}
		chain := strings.TrimSpace(r.Chain)
		idx := chainCounters[chain]
		chainCounters[chain] = idx + 1
		ir := indexedRule{chainIdx: idx, rule: r}
		chainNonDynamic[chain] = append(chainNonDynamic[chain], ir)

		cmt := strings.TrimSpace(r.Comment)
		if strings.HasPrefix(cmt, fwLogPrefix) {
			res.Inventory.Owned++
			ownedByComment[cmt] = append(ownedByComment[cmt], ir)
			if strings.TrimSpace(r.Action) == "log" && strings.TrimSpace(r.LogPrefix) != "" {
				cpk := chainPrefixKey{chain: chain, prefix: strings.TrimSpace(r.LogPrefix)}
				ownedByChainPrefix[cpk] = append(ownedByChainPrefix[cpk], ir)
			}
			canon = append(canon, canonicalFWFilterEntry{
				ChainOrder:       idx,
				Role:             "owned",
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
		} else {
			res.Inventory.Unmanaged++
			if normalize.IsManagedComment(cmt, prefix) {
				res.UntrackedManaged = append(res.UntrackedManaged, plan.UntrackedManaged{
					Slice:   "fw-log",
					Menu:    string(sshros.MenuFirewallFilter),
					Comment: cmt,
					Detail:  fmt.Sprintf("chain=%s action=%s (advisory only; managed filter rule not owned by fw-log)", chain, r.Action),
				})
			}
			if strings.TrimSpace(r.Action) == "log" && strings.TrimSpace(r.LogPrefix) != "" {
				cpk := chainPrefixKey{chain: chain, prefix: strings.TrimSpace(r.LogPrefix)}
				unmanagedLogByChainPrefix[cpk] = append(unmanagedLogByChainPrefix[cpk], ir)
			}
			if referencedAnchors[[2]string{chain, cmt}] {
				canon = append(canon, canonicalFWFilterEntry{
					ChainOrder: idx,
					Role:       "anchor",
					Chain:      chain,
					Action:     strings.TrimSpace(r.Action),
					Comment:    cmt,
					Disabled:   r.Disabled,
				})
			}
		}
	}

	slices.SortFunc(canon, func(a, b canonicalFWFilterEntry) int {
		if a.Chain != b.Chain {
			return strings.Compare(a.Chain, b.Chain)
		}
		if a.ChainOrder != b.ChainOrder {
			if a.ChainOrder < b.ChainOrder {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Comment, b.Comment)
	})
	res.CanonicalState = canonicalFWLog{
		Configured: true,
		Entries:    canon,
	}

	var ownedComments []string
	for cmt := range ownedByComment {
		ownedComments = append(ownedComments, cmt)
	}
	slices.Sort(ownedComments)

	dupComment := make(map[string]bool)
	for _, cmt := range ownedComments {
		if len(ownedByComment[cmt]) > 1 {
			dupComment[cmt] = true
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "fw-log",
				Code:   "duplicate_managed_fw_log",
				Key:    cmt,
				Detail: fmt.Sprintf("found %d managed firewall filter rules with comment %q", len(ownedByComment[cmt]), cmt),
			})
		}
	}

	var ownedCPKeys []chainPrefixKey
	for k := range ownedByChainPrefix {
		ownedCPKeys = append(ownedCPKeys, k)
	}
	slices.SortFunc(ownedCPKeys, func(a, b chainPrefixKey) int {
		if a.chain != b.chain {
			return strings.Compare(a.chain, b.chain)
		}
		return strings.Compare(a.prefix, b.prefix)
	})
	dupCP := make(map[chainPrefixKey]bool)
	for _, k := range ownedCPKeys {
		if len(ownedByChainPrefix[k]) > 1 {
			dupCP[k] = true
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "fw-log",
				Code:   "duplicate_managed_fw_log_prefix",
				Key:    fmt.Sprintf("%s/%s", k.chain, k.prefix),
				Detail: fmt.Sprintf("found %d managed firewall log rules for chain=%q log-prefix=%q", len(ownedByChainPrefix[k]), k.chain, k.prefix),
			})
		}
	}

	type anchorGroupKey struct {
		chain         string
		beforeComment string
	}
	validAnchorIdx := make(map[anchorGroupKey]int)
	anchorFailed := make(map[anchorGroupKey]bool)
	anchorGroups := make(map[anchorGroupKey][]intent.FirewallLogRuleIntent)
	var anchorGroupOrder []anchorGroupKey

	for _, want := range desiredRules {
		cmt := normalize.ManagedComment(want.Comment, prefix)
		agk := anchorGroupKey{chain: want.Chain, beforeComment: strings.TrimSpace(want.BeforeComment)}
		if _, seen := anchorGroups[agk]; !seen {
			anchorGroupOrder = append(anchorGroupOrder, agk)
			var matches []indexedRule
			for _, ir := range chainNonDynamic[want.Chain] {
				if strings.TrimSpace(ir.rule.Comment) == agk.beforeComment {
					matches = append(matches, ir)
				}
			}
			switch len(matches) {
			case 0:
				anchorFailed[agk] = true
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "fw-log",
					Code:   "fw_log_anchor_missing",
					Key:    cmt,
					Detail: fmt.Sprintf("anchor rule %q not found among non-dynamic rules in chain %q", agk.beforeComment, agk.chain),
				})
			case 1:
				if matches[0].rule.Disabled {
					anchorFailed[agk] = true
					res.AuditErrors = append(res.AuditErrors, plan.AuditError{
						Slice:  "fw-log",
						Code:   "fw_log_anchor_disabled",
						Key:    cmt,
						Detail: fmt.Sprintf("anchor rule %q in chain %q is disabled", agk.beforeComment, agk.chain),
					})
				} else {
					validAnchorIdx[agk] = matches[0].chainIdx
				}
			default:
				anchorFailed[agk] = true
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "fw-log",
					Code:   "fw_log_anchor_ambiguous",
					Key:    cmt,
					Detail: fmt.Sprintf("anchor rule %q matched %d non-dynamic rules in chain %q", agk.beforeComment, len(matches), agk.chain),
				})
			}
		}
		anchorGroups[agk] = append(anchorGroups[agk], want)

		cpk := chainPrefixKey{chain: want.Chain, prefix: strings.TrimSpace(want.Prefix)}
		if unm := unmanagedLogByChainPrefix[cpk]; len(unm) > 0 {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "fw-log",
				Code:   "unmanaged_fw_log_collision",
				Key:    cmt,
				Detail: fmt.Sprintf("unmanaged firewall log rule collides with %q on chain=%q log-prefix=%q (comment=%q)", cmt, cpk.chain, cpk.prefix, unm[0].rule.Comment),
			})
			continue
		}
		if dupComment[cmt] || dupCP[cpk] {
			continue
		}

		liveRecs := ownedByComment[cmt]
		wantPorts := normalize.Ports(want.DstPort)
		if len(liveRecs) == 0 {
			changes := []plan.FieldDiff{
				{Field: "chain", After: want.Chain},
				{Field: "action", After: "log"},
				{Field: "comment", After: cmt},
				{Field: "log-prefix", After: want.Prefix},
				{Field: "limit", After: want.Limit},
				{Field: "before-comment", After: want.BeforeComment},
				{Field: "disabled", After: "false"},
			}
			if want.Protocol != "" {
				changes = append(changes, plan.FieldDiff{Field: "protocol", After: want.Protocol})
			}
			if want.InInterfaceList != "" {
				changes = append(changes, plan.FieldDiff{Field: "in-interface-list", After: want.InInterfaceList})
			}
			if want.OutInterfaceList != "" {
				changes = append(changes, plan.FieldDiff{Field: "out-interface-list", After: want.OutInterfaceList})
			}
			if wantPorts != "" {
				changes = append(changes, plan.FieldDiff{Field: "dst-port", After: wantPorts})
			}
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "fw-log",
				Menu:    string(sshros.MenuFirewallFilter),
				Kind:    plan.ActionCreate,
				Key:     cmt,
				Summary: fmt.Sprintf("create firewall log rule %s (chain=%s prefix=%s before %q)", cmt, want.Chain, want.Prefix, want.BeforeComment),
				Changes: changes,
			})
			continue
		}

		live := liveRecs[0].rule
		var diffs []plan.FieldDiff
		if strings.TrimSpace(live.Chain) != want.Chain {
			diffs = append(diffs, plan.FieldDiff{Field: "chain", Before: live.Chain, After: want.Chain})
		}
		if strings.TrimSpace(live.Action) != "log" {
			diffs = append(diffs, plan.FieldDiff{Field: "action", Before: live.Action, After: "log"})
		}
		if strings.TrimSpace(live.LogPrefix) != strings.TrimSpace(want.Prefix) {
			diffs = append(diffs, plan.FieldDiff{Field: "log-prefix", Before: live.LogPrefix, After: want.Prefix})
		}
		if strings.TrimSpace(live.Protocol) != strings.TrimSpace(want.Protocol) {
			diffs = append(diffs, plan.FieldDiff{Field: "protocol", Before: live.Protocol, After: want.Protocol})
		}
		if strings.TrimSpace(live.InInterfaceList) != strings.TrimSpace(want.InInterfaceList) {
			diffs = append(diffs, plan.FieldDiff{Field: "in-interface-list", Before: live.InInterfaceList, After: want.InInterfaceList})
		}
		if strings.TrimSpace(live.OutInterfaceList) != strings.TrimSpace(want.OutInterfaceList) {
			diffs = append(diffs, plan.FieldDiff{Field: "out-interface-list", Before: live.OutInterfaceList, After: want.OutInterfaceList})
		}
		livePorts := normalize.Ports(live.DstPort)
		if livePorts != wantPorts {
			diffs = append(diffs, plan.FieldDiff{Field: "dst-port", Before: livePorts, After: wantPorts})
		}
		if strings.TrimSpace(live.Limit) != strings.TrimSpace(want.Limit) {
			diffs = append(diffs, plan.FieldDiff{Field: "limit", Before: live.Limit, After: want.Limit})
		}
		if live.Disabled {
			diffs = append(diffs, plan.FieldDiff{Field: "disabled", Before: strconv.FormatBool(live.Disabled), After: "false"})
		}
		if len(diffs) > 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "fw-log",
				Menu:    string(sshros.MenuFirewallFilter),
				Kind:    plan.ActionUpdate,
				Key:     cmt,
				LiveID:  live.ID,
				Summary: fmt.Sprintf("update firewall log rule %s", cmt),
				Changes: diffs,
			})
		}
	}

	for _, agk := range anchorGroupOrder {
		if anchorFailed[agk] {
			continue
		}
		anchorIdx := validAnchorIdx[agk]
		group := anchorGroups[agk]
		n := len(group)
		for i, want := range group {
			cmt := normalize.ManagedComment(want.Comment, prefix)
			if dupComment[cmt] {
				continue
			}
			liveRecs := ownedByComment[cmt]
			if len(liveRecs) != 1 {
				continue
			}
			live := liveRecs[0]
			if strings.TrimSpace(live.rule.Chain) != agk.chain {
				continue
			}
			expectedIdx := anchorIdx - n + i
			if live.chainIdx != expectedIdx {
				res.Actions = append(res.Actions, plan.Action{
					Slice:   "fw-log",
					Menu:    string(sshros.MenuFirewallFilter),
					Kind:    plan.ActionMove,
					Key:     cmt,
					LiveID:  live.rule.ID,
					Summary: fmt.Sprintf("move firewall log rule %s directly before %q in chain %s", cmt, agk.beforeComment, agk.chain),
					Changes: []plan.FieldDiff{
						{
							Field:  "chain-position",
							Before: strconv.Itoa(live.chainIdx),
							After:  fmt.Sprintf("%d (before %q at %d)", expectedIdx, agk.beforeComment, anchorIdx),
						},
					},
				})
			}
		}
	}

	for _, cmt := range ownedComments {
		if _, ok := desiredByComment[cmt]; ok {
			continue
		}
		if dupComment[cmt] {
			continue
		}
		live := ownedByComment[cmt][0].rule
		res.Actions = append(res.Actions, plan.Action{
			Slice:   "fw-log",
			Menu:    string(sshros.MenuFirewallFilter),
			Kind:    plan.ActionDelete,
			Key:     cmt,
			LiveID:  live.ID,
			Summary: fmt.Sprintf("delete stale managed firewall log rule %s (chain=%s)", cmt, live.Chain),
		})
	}

	return res
}
