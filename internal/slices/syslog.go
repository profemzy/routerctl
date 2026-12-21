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

type SyslogAnalyzer struct{}

func (SyslogAnalyzer) Name() string { return "syslog" }

type canonicalSyslogAction struct {
	Name            string `json:"name"`
	Target          string `json:"target"`
	Remote          string `json:"remote"`
	RemotePort      int    `json:"remote_port"`
	RemoteProtocol  string `json:"remote_protocol"`
	SrcAddress      string `json:"src_address"`
	RemoteLogFormat string `json:"remote_log_format"`
	SyslogFacility  string `json:"syslog_facility"`
	AddTopicsString bool   `json:"add_topics_string"`
}

type canonicalSyslogRule struct {
	Action   string   `json:"action"`
	Topics   []string `json:"topics"`
	Comment  string   `json:"comment"`
	Disabled bool     `json:"disabled"`
}

type canonicalScheduler struct {
	Name     string `json:"name"`
	Comment  string `json:"comment"`
	Interval string `json:"interval"`
	OnEvent  string `json:"on_event"`
	Disabled bool   `json:"disabled"`
}

type canonicalSyslog struct {
	Configured bool                   `json:"configured"`
	Action     *canonicalSyslogAction `json:"action,omitempty"`
	Rules      []canonicalSyslogRule  `json:"rules,omitempty"`
	Schedulers []canonicalScheduler   `json:"schedulers,omitempty"`
}

func (SyslogAnalyzer) Analyze(snap *snapshot.Snapshot, doc *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "syslog",
	}
	cfg := doc.Syslog
	if cfg == nil {
		res.Inventory.Details = map[string]any{"configured": false}
		res.CanonicalState = canonicalSyslog{Configured: false}
		return res
	}

	prefix := doc.CommentPrefix()
	rulePrefix := cfg.EffectiveRulePrefix(prefix)
	heartbeatPrefix := normalize.SubPrefix(prefix, "syslog-heartbeat")
	if cfg.Heartbeat != nil && strings.TrimSpace(cfg.Heartbeat.Comment) != "" {
		heartbeatPrefix = normalize.ManagedComment(cfg.Heartbeat.Comment, prefix)
	}

	canon := canonicalSyslog{Configured: true}
	desiredActionName := strings.TrimSpace(cfg.Action.Name)

	// 1. /system/logging/action
	var matchedAction *snapshot.LoggingAction
	for i := range snap.LoggingActions {
		act := snap.LoggingActions[i]
		if strings.TrimSpace(act.Name) == desiredActionName {
			res.Inventory.Owned++
			copyAct := act
			matchedAction = &copyAct
			canon.Action = &canonicalSyslogAction{
				Name:            act.Name,
				Target:          act.Target,
				Remote:          act.Remote,
				RemotePort:      act.RemotePort,
				RemoteProtocol:  act.RemoteProtocol,
				SrcAddress:      act.SrcAddress,
				RemoteLogFormat: act.RemoteLogFormat,
				SyslogFacility:  act.SyslogFacility,
				AddTopicsString: act.AddTopicsString,
			}
		} else {
			res.Inventory.Unmanaged++
			if strings.TrimSpace(act.Target) == "remote" && !act.Default {
				res.Warnings = append(res.Warnings, plan.Warning{
					Slice:  "syslog",
					Code:   "unmanaged_remote_logging_action",
					Detail: fmt.Sprintf("unmanaged remote logging action %q (remote=%s:%d)", act.Name, act.Remote, act.RemotePort),
				})
			}
		}
	}

	wantAct := cfg.Action
	if matchedAction == nil {
		res.Actions = append(res.Actions, plan.Action{
			Slice:   "syslog",
			Menu:    string(sshros.MenuLoggingAction),
			Kind:    plan.ActionCreate,
			Key:     desiredActionName,
			Summary: fmt.Sprintf("create remote logging action %s -> %s:%d", desiredActionName, wantAct.Remote, wantAct.RemotePort),
			Changes: []plan.FieldDiff{
				{Field: "name", After: desiredActionName},
				{Field: "target", After: "remote"},
				{Field: "remote", After: wantAct.Remote},
				{Field: "remote-port", After: strconv.Itoa(wantAct.RemotePort)},
				{Field: "remote-protocol", After: wantAct.Protocol},
				{Field: "src-address", After: wantAct.SourceAddress},
				{Field: "remote-log-format", After: wantAct.LogFormat},
				{Field: "syslog-facility", After: wantAct.Facility},
				{Field: "add-topics-string", After: strconv.FormatBool(wantAct.AddTopicsString)},
			},
		})
	} else {
		var diffs []plan.FieldDiff
		if strings.TrimSpace(matchedAction.Target) != "remote" {
			diffs = append(diffs, plan.FieldDiff{Field: "target", Before: matchedAction.Target, After: "remote"})
		}
		if strings.TrimSpace(matchedAction.Remote) != strings.TrimSpace(wantAct.Remote) {
			diffs = append(diffs, plan.FieldDiff{Field: "remote", Before: matchedAction.Remote, After: wantAct.Remote})
		}
		if matchedAction.RemotePort != wantAct.RemotePort {
			diffs = append(diffs, plan.FieldDiff{Field: "remote-port", Before: strconv.Itoa(matchedAction.RemotePort), After: strconv.Itoa(wantAct.RemotePort)})
		}
		if strings.TrimSpace(matchedAction.RemoteProtocol) != strings.TrimSpace(wantAct.Protocol) {
			diffs = append(diffs, plan.FieldDiff{Field: "remote-protocol", Before: matchedAction.RemoteProtocol, After: wantAct.Protocol})
		}
		if strings.TrimSpace(matchedAction.SrcAddress) != strings.TrimSpace(wantAct.SourceAddress) {
			diffs = append(diffs, plan.FieldDiff{Field: "src-address", Before: matchedAction.SrcAddress, After: wantAct.SourceAddress})
		}
		if strings.TrimSpace(matchedAction.RemoteLogFormat) != strings.TrimSpace(wantAct.LogFormat) {
			diffs = append(diffs, plan.FieldDiff{Field: "remote-log-format", Before: matchedAction.RemoteLogFormat, After: wantAct.LogFormat})
		}
		if strings.TrimSpace(matchedAction.SyslogFacility) != strings.TrimSpace(wantAct.Facility) {
			diffs = append(diffs, plan.FieldDiff{Field: "syslog-facility", Before: matchedAction.SyslogFacility, After: wantAct.Facility})
		}
		if matchedAction.AddTopicsString != wantAct.AddTopicsString {
			diffs = append(diffs, plan.FieldDiff{Field: "add-topics-string", Before: strconv.FormatBool(matchedAction.AddTopicsString), After: strconv.FormatBool(wantAct.AddTopicsString)})
		}
		if len(diffs) > 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "syslog",
				Menu:    string(sshros.MenuLoggingAction),
				Kind:    plan.ActionUpdate,
				Key:     desiredActionName,
				LiveID:  matchedAction.ID,
				Summary: fmt.Sprintf("update remote logging action %s", desiredActionName),
				Changes: diffs,
			})
		}
	}

	// 2. /system/logging rules: only reconcile/prune when rules key is explicitly provided (nil skips pruning).
	if cfg.Rules != nil {
		type desiredRule struct {
			comment   string
			topics    []string
			topicsKey string
		}
		desiredRules := make(map[string]desiredRule)
		desiredByTopics := make(map[string]desiredRule)
		dupDesiredComment := make(map[string]bool)
		dupDesiredTopics := make(map[string]bool)
		var desiredRuleKeys []string

		for _, r := range cfg.Rules {
			cmt := normalize.ManagedComment(r.Comment, prefix)
			topics := normalize.Topics([]string{r.Topics})
			tKey := strings.Join(topics, ",")
			dr := desiredRule{comment: cmt, topics: topics, topicsKey: tKey}

			if _, dup := desiredRules[cmt]; dup {
				dupDesiredComment[cmt] = true
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "syslog",
					Code:   "duplicate_desired_syslog_rule",
					Key:    cmt,
					Detail: fmt.Sprintf("duplicate desired syslog.rules comment %q in intent", cmt),
				})
				continue
			}
			if prev, dup := desiredByTopics[tKey]; dup {
				dupDesiredTopics[tKey] = true
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "syslog",
					Code:   "duplicate_desired_syslog_topics",
					Key:    tKey,
					Detail: fmt.Sprintf("duplicate desired syslog.rules canonical topics %q on %q and %q", tKey, prev.comment, cmt),
				})
			} else {
				desiredByTopics[tKey] = dr
			}
			desiredRules[cmt] = dr
			desiredRuleKeys = append(desiredRuleKeys, cmt)
		}
		slices.Sort(desiredRuleKeys)

		type actionTopicsKey struct {
			action string
			topics string
		}
		ownedByComment := make(map[string][]snapshot.LoggingRule)
		ownedByActionTopics := make(map[actionTopicsKey][]snapshot.LoggingRule)
		unmanagedByActionTopics := make(map[actionTopicsKey][]snapshot.LoggingRule)

		for _, rule := range snap.LoggingRules {
			cmt := strings.TrimSpace(rule.Comment)
			topics := normalize.Topics(rule.Topics)
			tKey := strings.Join(topics, ",")
			act := strings.TrimSpace(rule.Action)

			if strings.HasPrefix(cmt, rulePrefix) {
				res.Inventory.Owned++
				canon.Rules = append(canon.Rules, canonicalSyslogRule{
					Action:   act,
					Topics:   topics,
					Comment:  cmt,
					Disabled: rule.Disabled,
				})
				ownedByComment[cmt] = append(ownedByComment[cmt], rule)
				ownedByActionTopics[actionTopicsKey{action: act, topics: tKey}] = append(
					ownedByActionTopics[actionTopicsKey{action: act, topics: tKey}], rule,
				)
			} else {
				res.Inventory.Unmanaged++
				unmanagedByActionTopics[actionTopicsKey{action: act, topics: tKey}] = append(
					unmanagedByActionTopics[actionTopicsKey{action: act, topics: tKey}], rule,
				)
			}
		}

		slices.SortFunc(canon.Rules, func(a, b canonicalSyslogRule) int {
			if a.Action != b.Action {
				return strings.Compare(a.Action, b.Action)
			}
			at, bt := strings.Join(a.Topics, ","), strings.Join(b.Topics, ",")
			if at != bt {
				return strings.Compare(at, bt)
			}
			return strings.Compare(a.Comment, b.Comment)
		})

		var ownedComments []string
		for k := range ownedByComment {
			ownedComments = append(ownedComments, k)
		}
		slices.Sort(ownedComments)

		dupComment := make(map[string]bool)
		for _, cmt := range ownedComments {
			if len(ownedByComment[cmt]) > 1 {
				dupComment[cmt] = true
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "syslog",
					Code:   "duplicate_managed_syslog_rule",
					Key:    cmt,
					Detail: fmt.Sprintf("found %d managed logging rules with comment %q", len(ownedByComment[cmt]), cmt),
				})
			}
		}

		var ownedATKeys []actionTopicsKey
		for k := range ownedByActionTopics {
			ownedATKeys = append(ownedATKeys, k)
		}
		slices.SortFunc(ownedATKeys, func(a, b actionTopicsKey) int {
			if a.action != b.action {
				return strings.Compare(a.action, b.action)
			}
			return strings.Compare(a.topics, b.topics)
		})
		dupTopics := make(map[actionTopicsKey]bool)
		for _, k := range ownedATKeys {
			if len(ownedByActionTopics[k]) > 1 {
				dupTopics[k] = true
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "syslog",
					Code:   "duplicate_managed_syslog_topics",
					Key:    fmt.Sprintf("%s/%s", k.action, k.topics),
					Detail: fmt.Sprintf("found %d managed logging rules with action=%q topics=%q", len(ownedByActionTopics[k]), k.action, k.topics),
				})
			}
		}

		for _, cmt := range desiredRuleKeys {
			want := desiredRules[cmt]
			if dupDesiredComment[cmt] || dupDesiredTopics[want.topicsKey] {
				continue
			}
			atKey := actionTopicsKey{action: desiredActionName, topics: want.topicsKey}
			if unm := unmanagedByActionTopics[atKey]; len(unm) > 0 {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "syslog",
					Code:   "unmanaged_syslog_rule_collision",
					Key:    cmt,
					Detail: fmt.Sprintf("unmanaged /system/logging rule collides with %q on action=%q topics=%q", cmt, desiredActionName, want.topicsKey),
				})
				continue
			}
			if dupComment[cmt] || dupTopics[atKey] {
				continue
			}
			liveRecs := ownedByComment[cmt]
			if len(liveRecs) == 0 {
				res.Actions = append(res.Actions, plan.Action{
					Slice:   "syslog",
					Menu:    string(sshros.MenuLogging),
					Kind:    plan.ActionCreate,
					Key:     cmt,
					Summary: fmt.Sprintf("create logging rule %s (%s -> %s)", cmt, want.topicsKey, desiredActionName),
					Changes: []plan.FieldDiff{
						{Field: "comment", After: cmt},
						{Field: "action", After: desiredActionName},
						{Field: "topics", After: want.topicsKey},
						{Field: "disabled", After: "false"},
					},
				})
				continue
			}
			live := liveRecs[0]
			liveTopics := strings.Join(normalize.Topics(live.Topics), ",")
			var diffs []plan.FieldDiff
			if strings.TrimSpace(live.Action) != desiredActionName {
				diffs = append(diffs, plan.FieldDiff{Field: "action", Before: live.Action, After: desiredActionName})
			}
			if liveTopics != want.topicsKey {
				diffs = append(diffs, plan.FieldDiff{Field: "topics", Before: liveTopics, After: want.topicsKey})
			}
			if live.Disabled {
				diffs = append(diffs, plan.FieldDiff{Field: "disabled", Before: strconv.FormatBool(live.Disabled), After: "false"})
			}
			if len(diffs) > 0 {
				res.Actions = append(res.Actions, plan.Action{
					Slice:   "syslog",
					Menu:    string(sshros.MenuLogging),
					Kind:    plan.ActionUpdate,
					Key:     cmt,
					LiveID:  live.ID,
					Summary: fmt.Sprintf("update logging rule %s", cmt),
					Changes: diffs,
				})
			}
		}

		for _, cmt := range ownedComments {
			if _, ok := desiredRules[cmt]; ok {
				continue
			}
			if dupComment[cmt] {
				continue
			}
			live := ownedByComment[cmt][0]
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "syslog",
				Menu:    string(sshros.MenuLogging),
				Kind:    plan.ActionDelete,
				Key:     cmt,
				LiveID:  live.ID,
				Summary: fmt.Sprintf("delete stale managed logging rule %s (action=%s)", cmt, live.Action),
			})
		}
	}

	// 3. Optional /system/scheduler heartbeat
	if cfg.Heartbeat != nil {
		hb := cfg.Heartbeat
		desiredSchedName := strings.TrimSpace(hb.Scheduler)
		wantComment := normalize.ManagedComment(hb.Comment, prefix)
		wantOnEvent := fmt.Sprintf(":log info %q", hb.Message)
		wantDur, wantDurErr := normalize.Duration(hb.Interval)

		var matchedSched *snapshot.SchedulerEntry
		var unmanagedSchedCollision *snapshot.SchedulerEntry
		var orphanHeartbeats []snapshot.SchedulerEntry

		for i := range snap.Schedulers {
			sc := snap.Schedulers[i]
			name := strings.TrimSpace(sc.Name)
			cmt := strings.TrimSpace(sc.Comment)
			isOwnedHeartbeat := strings.HasPrefix(cmt, heartbeatPrefix)

			if name == desiredSchedName {
				if !normalize.IsManagedComment(cmt, prefix) {
					copySc := sc
					unmanagedSchedCollision = &copySc
					res.Inventory.Unmanaged++
				} else {
					res.Inventory.Owned++
					copySc := sc
					matchedSched = &copySc
					canon.Schedulers = append(canon.Schedulers, canonicalScheduler{
						Name:     sc.Name,
						Comment:  cmt,
						Interval: sc.Interval,
						OnEvent:  sc.OnEvent,
						Disabled: sc.Disabled,
					})
				}
			} else if isOwnedHeartbeat {
				res.Inventory.Owned++
				orphanHeartbeats = append(orphanHeartbeats, sc)
				canon.Schedulers = append(canon.Schedulers, canonicalScheduler{
					Name:     sc.Name,
					Comment:  cmt,
					Interval: sc.Interval,
					OnEvent:  sc.OnEvent,
					Disabled: sc.Disabled,
				})
			} else {
				res.Inventory.Unmanaged++
			}
		}

		slices.SortFunc(canon.Schedulers, func(a, b canonicalScheduler) int {
			return strings.Compare(a.Name, b.Name)
		})

		if unmanagedSchedCollision != nil {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "syslog",
				Code:   "unmanaged_scheduler_collision",
				Key:    desiredSchedName,
				Detail: fmt.Sprintf("unmanaged /system/scheduler named %q collides with syslog heartbeat (comment=%q)", desiredSchedName, unmanagedSchedCollision.Comment),
			})
		} else if matchedSched == nil {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "syslog",
				Menu:    string(sshros.MenuScheduler),
				Kind:    plan.ActionCreate,
				Key:     desiredSchedName,
				Summary: fmt.Sprintf("create syslog heartbeat scheduler %s (interval %s)", desiredSchedName, hb.Interval),
				Changes: []plan.FieldDiff{
					{Field: "name", After: desiredSchedName},
					{Field: "comment", After: wantComment},
					{Field: "interval", After: hb.Interval},
					{Field: "on-event", After: wantOnEvent},
					{Field: "disabled", After: "false"},
				},
			})
		} else {
			var diffs []plan.FieldDiff
			if strings.TrimSpace(matchedSched.Comment) != wantComment {
				diffs = append(diffs, plan.FieldDiff{Field: "comment", Before: matchedSched.Comment, After: wantComment})
			}
			liveDur, liveDurErr := normalize.Duration(matchedSched.Interval)
			if wantDurErr != nil || liveDurErr != nil || liveDur != wantDur {
				diffs = append(diffs, plan.FieldDiff{Field: "interval", Before: matchedSched.Interval, After: hb.Interval})
			}
			if strings.TrimSpace(matchedSched.OnEvent) != wantOnEvent {
				diffs = append(diffs, plan.FieldDiff{Field: "on-event", Before: matchedSched.OnEvent, After: wantOnEvent})
			}
			if matchedSched.Disabled {
				diffs = append(diffs, plan.FieldDiff{Field: "disabled", Before: strconv.FormatBool(matchedSched.Disabled), After: "false"})
			}
			if len(diffs) > 0 {
				res.Actions = append(res.Actions, plan.Action{
					Slice:   "syslog",
					Menu:    string(sshros.MenuScheduler),
					Kind:    plan.ActionUpdate,
					Key:     desiredSchedName,
					LiveID:  matchedSched.ID,
					Summary: fmt.Sprintf("update syslog heartbeat scheduler %s", desiredSchedName),
					Changes: diffs,
				})
			}
		}

		slices.SortFunc(orphanHeartbeats, func(a, b snapshot.SchedulerEntry) int {
			return strings.Compare(a.Name, b.Name)
		})
		for _, sc := range orphanHeartbeats {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "syslog",
				Menu:    string(sshros.MenuScheduler),
				Kind:    plan.ActionDelete,
				Key:     sc.Name,
				LiveID:  sc.ID,
				Summary: fmt.Sprintf("delete orphaned managed heartbeat scheduler %s (%q)", sc.Name, sc.Comment),
			})
		}
	}

	res.CanonicalState = canon
	return res
}
