package slices

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/profemzy/routerctl/internal/intent"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/snapshot"
	"github.com/profemzy/routerctl/internal/sshros"
)

type mapReader map[sshros.Menu][]byte

func (m mapReader) ReadJSON(_ context.Context, menu sshros.Menu) ([]byte, error) {
	if err := sshros.ValidateMenu(menu); err != nil {
		return nil, err
	}
	b, ok := m[menu]
	if !ok {
		return nil, fmt.Errorf("missing fixture %s", menu)
	}
	return b, nil
}
func (m mapReader) Close() error { return nil }

func loadSanitizedFixture(t *testing.T) (*snapshot.Snapshot, *intent.Intent) {
	t.Helper()
	intentPath := filepath.Join("..", "testdata", "sanitized", "intent.yaml")
	doc, err := intent.Load(intentPath)
	if err != nil {
		t.Fatalf("load intent: %v", err)
	}
	if probs := doc.Validate(); len(probs) > 0 {
		t.Fatalf("sanitized intent invalid: %v", probs)
	}

	raw, err := os.ReadFile(filepath.Join("..", "testdata", "sanitized", "snapshot_clean.json"))
	if err != nil {
		t.Fatalf("read snapshot fixture: %v", err)
	}
	var byMenu map[string]json.RawMessage
	if err := json.Unmarshal(raw, &byMenu); err != nil {
		t.Fatalf("unmarshal snapshot fixture: %v", err)
	}
	mr := make(mapReader, len(byMenu))
	for k, v := range byMenu {
		mr[sshros.Menu(k)] = v
	}
	snap, err := snapshot.Capture(context.Background(), mr)
	if err != nil {
		t.Fatalf("capture snapshot: %v", err)
	}
	return snap, doc
}

func runAll(t *testing.T, snap *snapshot.Snapshot, doc *intent.Intent) *plan.Report {
	t.Helper()
	analyzers := FixedOrder()
	results := make([]plan.SliceResult, 0, len(analyzers))
	for _, a := range analyzers {
		results = append(results, a.Analyze(snap, doc))
	}
	rep, err := plan.Assemble("test", snap.Identity.Name, snap.Resource.Version, doc, results)
	if err != nil {
		t.Fatalf("assemble report: %v", err)
	}
	return rep
}

func TestCleanGoldenFixtureAndDeterminism(t *testing.T) {
	snap, doc := loadSanitizedFixture(t)

	rep1 := runAll(t, snap, doc)
	rep2 := runAll(t, snap, doc)

	if len(rep1.Actions) != 0 {
		t.Fatalf("expected 0 actions on clean fixture, got %+v", rep1.Actions)
	}
	if len(rep1.AuditErrors) != 0 {
		t.Fatalf("expected 0 audit errors on clean fixture, got %+v", rep1.AuditErrors)
	}
	if len(rep1.UntrackedManaged) != 3 {
		t.Fatalf("expected 3 advisory untracked managed firewall rules, got %d: %+v", len(rep1.UntrackedManaged), rep1.UntrackedManaged)
	}
	if len(rep1.UncoveredIntent) != 1 || rep1.UncoveredIntent[0].Section != "segments[HOTSPOT].hotspot" {
		t.Fatalf("expected 1 uncovered item, got %+v", rep1.UncoveredIntent)
	}

	if got := rep1.ExitCode("drift", false, false); got != 2 {
		t.Fatalf("drift exit code = %d, want 2", got)
	}
	if got := rep1.ExitCode("drift", false, true); got != 0 {
		t.Fatalf("drift --ignore-uncovered exit code = %d, want 0", got)
	}

	b1, _ := json.Marshal(rep1.Fingerprint)
	b2, _ := json.Marshal(rep2.Fingerprint)
	if string(b1) != string(b2) {
		t.Fatalf("non-deterministic fingerprint:\n%s\nvs\n%s", b1, b2)
	}
}

func TestOmittedOptionalSlicesNeverPruneLiveRecords(t *testing.T) {
	snap, _ := loadSanitizedFixture(t)
	minimal := &intent.Intent{
		SchemaVersion: 1,
		Clock:         &intent.ClockIntent{Timezone: "Etc/UTC"},
	}

	rep := runAll(t, snap, minimal)
	if len(rep.Actions) != 0 {
		t.Fatalf("omitted slices must NEVER emit Delete/other actions, got %+v", rep.Actions)
	}
	if len(rep.AuditErrors) != 0 {
		t.Fatalf("unexpected audit errors for minimal clock-only intent: %+v", rep.AuditErrors)
	}
}

func TestOmittedNestedListsNeverPruneVsExplicitEmptyListsClear(t *testing.T) {
	snap, _ := loadSanitizedFixture(t)

	// 1. Omitted nested lists in BOTH YAML and JSON must decode to nil and emit 0 actions (never prune!).
	omittedYAML := `
schema_version: 1
dns:
  servers: ["1.1.1.1", "9.9.9.9"]
dhcp:
  segments:
    - name: "SERVERS"
      interface: "ether2"
address_lists:
  - list: "mgmt-admins"
syslog:
  action:
    name: "labsyslog"
    remote: "192.0.2.10"
    remote_port: 5514
    protocol: "udp"
    source_address: "192.0.2.1"
    log_format: "syslog"
    facility: "local0"
    add_topics_string: true
firewall_log_rules:
  comment_prefix: "fw-log-"
kid_control:
  profile: "kids"
  allowed_hours:
    mon: "7h-20h"
    tue: "7h-20h"
    wed: "7h-20h"
    thu: "7h-20h"
    fri: "7h-22h"
    sat: "8h-22h"
    sun: "8h-20h"
`
	omittedJSON := `{
  "schema_version": 1,
  "dns": {"servers": ["1.1.1.1", "9.9.9.9"]},
  "dhcp": {"segments": [{"name": "SERVERS", "interface": "ether2"}]},
  "address_lists": [{"list": "mgmt-admins"}],
  "syslog": {
    "action": {
      "name": "labsyslog",
      "remote": "192.0.2.10",
      "remote_port": 5514,
      "protocol": "udp",
      "source_address": "192.0.2.1",
      "log_format": "syslog",
      "facility": "local0",
      "add_topics_string": true
    }
  },
  "firewall_log_rules": {"comment_prefix": "fw-log-"},
  "kid_control": {
    "profile": "kids",
    "allowed_hours": {
      "mon": "7h-20h", "tue": "7h-20h", "wed": "7h-20h",
      "thu": "7h-20h", "fri": "7h-22h", "sat": "8h-22h", "sun": "8h-20h"
    }
  }
}`

	for _, tc := range []struct {
		name  string
		parse func() (*intent.Intent, error)
	}{
		{"YAML omitted nested lists", func() (*intent.Intent, error) { return intent.ParseYAML([]byte(omittedYAML)) }},
		{"JSON omitted nested lists", func() (*intent.Intent, error) { return intent.ParseJSON([]byte(omittedJSON)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := tc.parse()
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			if probs := doc.Validate(); len(probs) > 0 {
				t.Fatalf("validate failed: %v", probs)
			}
			rep := runAll(t, snap, doc)
			if len(rep.Actions) != 0 {
				t.Fatalf("omitted nested lists must NEVER emit actions/deletes, got %+v", rep.Actions)
			}
			if len(rep.AuditErrors) != 0 {
				t.Fatalf("omitted nested lists emitted unexpected audit errors: %+v", rep.AuditErrors)
			}
		})
	}

	// 2. Explicit empty nested lists ([]) in BOTH YAML and JSON deliberately clear owned entries.
	explicitYAML := `
schema_version: 1
dns:
  servers: ["1.1.1.1", "9.9.9.9"]
  static_records: []
dhcp:
  segments:
    - name: "SERVERS"
      interface: "ether2"
      reservations: []
    - name: "CLIENTS"
      interface: "ether3"
    - name: "HOTSPOT"
      interface: "ether4"
address_lists:
  - list: "mgmt-admins"
    entries: []
syslog:
  action:
    name: "labsyslog"
    remote: "192.0.2.10"
    remote_port: 5514
    protocol: "udp"
    source_address: "192.0.2.1"
    log_format: "syslog"
    facility: "local0"
    add_topics_string: true
  rules: []
firewall_log_rules:
  comment_prefix: "fw-log-"
  rules: []
kid_control:
  profile: "kids"
  allowed_hours:
    mon: "7h-20h"
    tue: "7h-20h"
    wed: "7h-20h"
    thu: "7h-20h"
    fri: "7h-22h"
    sat: "8h-22h"
    sun: "8h-20h"
  devices: []
`
	explicitJSON := `{
  "schema_version": 1,
  "dns": {"servers": ["1.1.1.1", "9.9.9.9"], "static_records": []},
  "dhcp": {
    "segments": [
      {"name": "SERVERS", "interface": "ether2", "reservations": []},
      {"name": "CLIENTS", "interface": "ether3"},
      {"name": "HOTSPOT", "interface": "ether4"}
    ]
  },
  "address_lists": [{"list": "mgmt-admins", "entries": []}],
  "syslog": {
    "action": {
      "name": "labsyslog",
      "remote": "192.0.2.10",
      "remote_port": 5514,
      "protocol": "udp",
      "source_address": "192.0.2.1",
      "log_format": "syslog",
      "facility": "local0",
      "add_topics_string": true
    },
    "rules": []
  },
  "firewall_log_rules": {"comment_prefix": "fw-log-", "rules": []},
  "kid_control": {
    "profile": "kids",
    "allowed_hours": {
      "mon": "7h-20h", "tue": "7h-20h", "wed": "7h-20h",
      "thu": "7h-20h", "fri": "7h-22h", "sat": "8h-22h", "sun": "8h-20h"
    },
    "devices": []
  }
}`

	wantDeletesBySlice := map[string]int{
		"dns":           2, // 2 managed static DNS records
		"dhcp":          4, // ONLY 4 leases on SERVERS (CLIENTS & HOTSPOT omitted reservations -> NOT pruned!)
		"address-lists": 3, // 3 mgmt-admins entries
		"syslog":        2, // 2 managed syslog rules
		"fw-log":        2, // 2 managed fw-log rules
		"kid-control":   3, // 3 static user=kids devices
	}

	for _, tc := range []struct {
		name  string
		parse func() (*intent.Intent, error)
	}{
		{"YAML explicit empty lists", func() (*intent.Intent, error) { return intent.ParseYAML([]byte(explicitYAML)) }},
		{"JSON explicit empty lists", func() (*intent.Intent, error) { return intent.ParseJSON([]byte(explicitJSON)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := tc.parse()
			if err != nil {
				t.Fatalf("parse: %v", err)
			}
			rep := runAll(t, snap, doc)
			if len(rep.AuditErrors) != 0 {
				t.Fatalf("unexpected audit errors: %+v", rep.AuditErrors)
			}
			gotDeletes := map[string]int{}
			for _, a := range rep.Actions {
				if a.Kind != plan.ActionDelete {
					t.Fatalf("expected only Delete actions, got %+v", a)
				}
				gotDeletes[a.Slice]++
			}
			for sliceName, wantCount := range wantDeletesBySlice {
				if gotDeletes[sliceName] != wantCount {
					t.Fatalf("slice %s delete count = %d, want %d (all=%v)", sliceName, gotDeletes[sliceName], wantCount, gotDeletes)
				}
			}
		})
	}
}

func TestCustomOwnershipPrefixAndMultipleAddressLists(t *testing.T) {
	snap, _ := loadSanitizedFixture(t)
	snap.AddressLists = []snapshot.AddressListEntry{
		{ID: "*1", List: "admins", Address: "192.0.2.10/32", Comment: "rctl: ops-box"},
		{ID: "*2", List: "blocklist", Address: "203.0.113.55/32", Comment: "rctl: scanner"},
		{ID: "*3", List: "rogue-list", Address: "198.51.100.9/32", Comment: "rctl: escaped"},
	}
	doc := &intent.Intent{
		SchemaVersion: 1,
		Ownership:     &intent.OwnershipConfig{CommentPrefix: "rctl:"},
		AddressLists: []intent.AddressListIntent{
			{List: "admins", Entries: []intent.AddressListEntryIntent{{Address: "192.0.2.10/32", Comment: "ops-box"}}},
			{List: "blocklist", Entries: []intent.AddressListEntryIntent{{Address: "203.0.113.55/32", Comment: "scanner"}}},
		},
	}

	res := AddressListsAnalyzer{}.Analyze(snap, doc)
	assertHasAuditCode(t, res.AuditErrors, "managed_address_list_undeclared_list")
	if len(res.Actions) != 0 {
		t.Fatalf("expected 0 actions on matching declared lists, got %+v", res.Actions)
	}
}

func TestDHCPEdgeCases(t *testing.T) {
	t.Run("per-server duplicate MAC is exit 3", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		snap.DHCPLeases = append(snap.DHCPLeases, snapshot.DHCPLease{
			ID: "*999", Server: "dhcp-servers", Address: "192.0.2.199", MACAddress: "02:00:00:00:00:01", Comment: "managed: duplicate-mac",
		})
		res := DHCPAnalyzer{}.Analyze(snap, doc)
		assertHasAuditCode(t, res.AuditErrors, "duplicate_managed_lease_mac")
	})

	t.Run("managed lease with server=all or empty fails closed exit 3", func(t *testing.T) {
		for _, srv := range []string{"", "all"} {
			snap, doc := loadSanitizedFixture(t)
			snap.DHCPLeases[0].Server = srv
			res := DHCPAnalyzer{}.Analyze(snap, doc)
			assertHasAuditCode(t, res.AuditErrors, "managed_lease_missing_server")
		}
	})

	t.Run("pool overlap emits warning and rename updates comment in place", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		doc.DHCP.Segments[0].Reservations[0].Name = "srv-alpha-renamed"
		doc.DHCP.Segments[0].Reservations[0].IP = "192.0.2.205"
		snap.DHCPLeases[0].Address = "192.0.2.205"

		res := DHCPAnalyzer{}.Analyze(snap, doc)
		if len(res.AuditErrors) != 0 {
			t.Fatalf("unexpected audit errors: %+v", res.AuditErrors)
		}
		if len(res.Actions) != 1 || res.Actions[0].Kind != plan.ActionUpdate {
			t.Fatalf("expected 1 Update action, got %+v", res.Actions)
		}
		foundOverlap := false
		for _, w := range res.Warnings {
			if w.Code == "dhcp_pool_overlap" {
				foundOverlap = true
			}
		}
		if !foundOverlap {
			t.Fatalf("expected dhcp_pool_overlap warning, got %+v", res.Warnings)
		}
	})
}

func TestManagedRuleFieldMutationsNeverEscapeOwnership(t *testing.T) {
	t.Run("fw-log mutated action and chain stays owned as Update", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		for i := range snap.FirewallFilters {
			if snap.FirewallFilters[i].Comment == "managed: fw-log-fwd" {
				snap.FirewallFilters[i].Action = "accept"
				snap.FirewallFilters[i].Chain = "input"
			}
		}
		res := FirewallLogAnalyzer{}.Analyze(snap, doc)
		if len(res.AuditErrors) != 0 || len(res.Actions) != 1 || res.Actions[0].Kind != plan.ActionUpdate {
			t.Fatalf("expected 1 Update action with 0 audit errors, got actions=%+v errs=%+v", res.Actions, res.AuditErrors)
		}
	})

	t.Run("fw-log disabled anchor fails closed exit 3", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		for i := range snap.FirewallFilters {
			if snap.FirewallFilters[i].Comment == "managed: mgmt-drop" {
				snap.FirewallFilters[i].Disabled = true
			}
		}
		res := FirewallLogAnalyzer{}.Analyze(snap, doc)
		assertHasAuditCode(t, res.AuditErrors, "fw_log_anchor_disabled")
	})

	t.Run("fw-log out of position emits Move", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		snap.FirewallFilters[0], snap.FirewallFilters[1] = snap.FirewallFilters[1], snap.FirewallFilters[0]
		res := FirewallLogAnalyzer{}.Analyze(snap, doc)
		if len(res.Actions) != 1 || res.Actions[0].Kind != plan.ActionMove {
			t.Fatalf("expected 1 Move action, got %+v", res.Actions)
		}
	})

	t.Run("syslog rule mutated action stays owned as Update", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		for i := range snap.LoggingRules {
			if snap.LoggingRules[i].Comment == "managed: syslog-account" {
				snap.LoggingRules[i].Action = "memory"
			}
		}
		res := SyslogAnalyzer{}.Analyze(snap, doc)
		if len(res.AuditErrors) != 0 || len(res.Actions) != 1 || res.Actions[0].Kind != plan.ActionUpdate {
			t.Fatalf("expected 1 Update action, got actions=%+v errs=%+v", res.Actions, res.AuditErrors)
		}
	})

	t.Run("duplicate desired syslog rules fail closed exit 3", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		doc.Syslog.Rules = append(doc.Syslog.Rules,
			intent.SyslogRuleIntent{Comment: "managed: syslog-account", Topics: "dhcp,!debug"},
			intent.SyslogRuleIntent{Comment: "managed: syslog-account-alt", Topics: "!debug,account"},
		)
		res := SyslogAnalyzer{}.Analyze(snap, doc)
		assertHasAuditCode(t, res.AuditErrors, "duplicate_desired_syslog_rule")
		assertHasAuditCode(t, res.AuditErrors, "duplicate_desired_syslog_topics")
	})

	t.Run("DNS non-A managed record triggers exit 3 instead of silent prune", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		snap.DNSStatic = append(snap.DNSStatic, snapshot.DNSStaticRecord{
			ID: "*77", Name: "v6.example.test", Address: "2001:db8::1", Type: "AAAA", Comment: "managed: ipv6 test",
		})
		res := DNSAnalyzer{}.Analyze(snap, doc)
		assertHasAuditCode(t, res.AuditErrors, "unsupported_managed_dns_type")
		if len(res.Actions) != 0 {
			t.Fatalf("non-A managed DNS record must never be pruned, got %+v", res.Actions)
		}
	})

	t.Run("address-lists marker-first catches undeclared list and timeout as exit 3", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		snap.AddressLists[0].List = "other-list"
		snap.AddressLists[1].Timeout = "1h"
		res := AddressListsAnalyzer{}.Analyze(snap, doc)
		assertHasAuditCode(t, res.AuditErrors, "managed_address_list_undeclared_list")
		assertHasAuditCode(t, res.AuditErrors, "managed_address_has_timeout")
	})
}

func TestKidControlEdgeCases(t *testing.T) {
	t.Run("device removal triggers Delete, MAC reorder updates in place, disabled profile triggers Update", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		doc.KidControl.Devices = []intent.KidDeviceIntent{
			{Name: "kid-phone", MACs: []string{"02:00:00:00:02:02", "02:00:00:00:02:01"}},
		}
		snap.KidControl[0].Disabled = true

		res := KidControlAnalyzer{}.Analyze(snap, doc)
		if len(res.AuditErrors) != 0 {
			t.Fatalf("unexpected audit errors: %+v", res.AuditErrors)
		}
		var deletes, updates int
		for _, a := range res.Actions {
			switch a.Kind {
			case plan.ActionDelete:
				deletes++
			case plan.ActionUpdate:
				updates++
			}
		}
		if deletes != 1 || updates != 3 {
			t.Fatalf("expected 1 delete and 3 updates, got %+v", res.Actions)
		}
	})

	t.Run("duplicate static Kid Control MAC and name fail closed exit 3", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		snap.KidControlDevices = append(snap.KidControlDevices,
			snapshot.KidControlDevice{ID: "*91", Name: "kid-desktop-dup", User: "kids", MACAddress: "02:00:00:00:01:55"},
			snapshot.KidControlDevice{ID: "*92", Name: "kid-desktop", User: "kids", MACAddress: "02:00:00:00:09:01"},
		)
		res := KidControlAnalyzer{}.Analyze(snap, doc)
		assertHasAuditCode(t, res.AuditErrors, "duplicate_kid_device_mac")
		assertHasAuditCode(t, res.AuditErrors, "duplicate_kid_device_name")
	})

	t.Run("operator_audit allowlist rejects dude and unknown positive policies", func(t *testing.T) {
		snap, doc := loadSanitizedFixture(t)
		snap.Users[1].Address = []string{"192.0.2.99/32"}
		snap.UserGroups[1].Policy = append(snap.UserGroups[1].Policy, "dude", "future-priv")
		res := KidControlAnalyzer{}.Analyze(snap, doc)
		assertHasAuditCode(t, res.AuditErrors, "operator_audit_user_wrong_address")
		assertHasAuditCode(t, res.AuditErrors, "operator_audit_group_excess_policy")
	})
}

func assertHasAuditCode(t *testing.T, errs []plan.AuditError, code string) {
	t.Helper()
	for _, e := range errs {
		if e.Code == code {
			return
		}
	}
	t.Fatalf("expected audit error code %q, got %+v", code, errs)
}
