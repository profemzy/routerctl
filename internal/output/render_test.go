package output

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	"github.com/profemzy/routerctl/internal/plan"
)

func sampleReport() *plan.Report {
	return &plan.Report{
		Fingerprint: plan.PlanFingerprint{
			PlanFormatVersion: "v1",
			ToolVersion:       "v0.1.2",
			RouterIdentity:    "sanitized-router",
			RouterOSVersion:   "7.25.3",
			IntentSHA256:      "abcdef0123456789abcdef",
			SliceDigests: map[string]string{
				"clock":    "111111111111aaaa",
				"dhcp":     "222222222222bbbb",
				"coverage": "333333333333cccc",
			},
		},
		Slices: []plan.SliceResult{
			{
				Slice:     "clock",
				Inventory: plan.InventorySummary{Owned: 1},
			},
			{
				Slice: "dhcp",
				Inventory: plan.InventorySummary{
					Owned:     4,
					Unmanaged: 1,
					Dynamic:   2,
					Details: map[string]any{
						"server_mapping": []map[string]string{
							{
								"segment":      "FIRST-FLOOR",
								"interface":    "ether3",
								"server":       "dhcp-first",
								"address_pool": "pool-first",
							},
							{
								"segment":      "SERVERS",
								"interface":    "ether2",
								"server":       "dhcp-servers",
								"address_pool": "pool-servers",
							},
						},
					},
				},
			},
			{
				Slice: "coverage",
				Uncovered: []plan.UncoveredItem{
					{Section: "hotspot", Reason: "not in v0.1"},
				},
			},
		},
		Actions:     []plan.Action{},
		AuditErrors: []plan.AuditError{},
		Warnings:    []plan.Warning{},
		UncoveredIntent: []plan.UncoveredItem{
			{Section: "hotspot", Reason: "not in v0.1"},
		},
		UntrackedManaged: []plan.UntrackedManaged{
			{Slice: "fw-log", Menu: "/ip/firewall/filter", Comment: "managed: allow-dns", Detail: "chain=input"},
			{Slice: "fw-log", Menu: "/ip/firewall/filter", Comment: "managed: allow-ssh", Detail: "chain=input"},
		},
	}
}

func TestRenderTableDefaultVsVerboseAndHumanDHCPMapping(t *testing.T) {
	rep := sampleReport()

	// Default plan table output with --ignore-uncovered:
	// - No DIGEST column
	// - No coverage pseudo-slice row
	// - Human-readable DHCP mapping (no raw JSON)
	// - Collapsed Advisory summary line
	var buf bytes.Buffer
	err := RenderReportWithOptions(&buf, FormatTable, "plan", rep, RenderOptions{
		Verbose:         false,
		IgnoreUncovered: true,
		IntentProvided:  true,
		ExitCode:        0,
	})
	if err != nil {
		t.Fatalf("RenderReportWithOptions default: %v", err)
	}
	out := buf.String()

	if strings.Contains(out, "DIGEST") {
		t.Fatalf("expected DIGEST column hidden by default:\n%s", out)
	}
	if strings.Contains(out, "\ncoverage ") {
		t.Fatalf("expected coverage pseudo-slice row omitted from main table:\n%s", out)
	}
	if strings.Contains(out, `[{"`) || strings.Contains(out, `"address_pool"`) {
		t.Fatalf("expected human-readable DHCP mapping, got raw JSON:\n%s", out)
	}
	if !strings.Contains(out, "FIRST-FLOOR") || !strings.Contains(out, "(ether3) -> dhcp-first [pool-first]") {
		t.Fatalf("missing human-readable DHCP mapping:\n%s", out)
	}
	if !strings.Contains(out, "Advisory: 2 untracked managed rules, 1 declared uncovered item (re-run with --verbose to list)") {
		t.Fatalf("expected collapsed advisory summary:\n%s", out)
	}
	if strings.Contains(out, "managed: allow-dns") {
		t.Fatalf("expected untracked rules collapsed in default mode:\n%s", out)
	}
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("expected no ANSI escape sequences on non-TTY buffer:\n%s", out)
	}

	// Verbose mode expands DIGEST, untracked rules, and uncovered intent.
	buf.Reset()
	err = RenderReportWithOptions(&buf, FormatTable, "plan", rep, RenderOptions{
		Verbose:         true,
		IgnoreUncovered: true,
		IntentProvided:  true,
		ExitCode:        0,
	})
	if err != nil {
		t.Fatalf("RenderReportWithOptions verbose: %v", err)
	}
	vout := buf.String()
	for _, want := range []string{"DIGEST", "111111111111", "managed: allow-dns", "Uncovered Intent (1) [ignored]"} {
		if !strings.Contains(vout, want) {
			t.Fatalf("verbose output missing %q:\n%s", want, vout)
		}
	}
}

func TestRenderTableExitFootersAndSubcommandDifferentiation(t *testing.T) {
	rep := sampleReport()

	// drift exiting 2 due to uncovered intent -> clear exit 2 footer.
	var buf bytes.Buffer
	err := RenderReportWithOptions(&buf, FormatTable, "drift", rep, RenderOptions{
		IgnoreUncovered: false,
		IntentProvided:  true,
		ExitCode:        2,
	})
	if err != nil {
		t.Fatal(err)
	}
	out := buf.String()
	if !strings.Contains(out, "Status: UNCOVERED INTENT") {
		t.Fatalf("expected drift status line:\n%s", out)
	}
	if !strings.Contains(out, "Exit 2: 0 planned actions, 1 uncovered intent item (pass --ignore-uncovered to ignore declared uncovered intent)") {
		t.Fatalf("expected Exit 2 footer:\n%s", out)
	}

	// drift clean with --ignore-uncovered -> concise PASS view, no exit footer.
	buf.Reset()
	err = RenderReportWithOptions(&buf, FormatTable, "drift", rep, RenderOptions{
		IgnoreUncovered: true,
		IntentProvided:  true,
		ExitCode:        0,
	})
	if err != nil {
		t.Fatal(err)
	}
	cleanDrift := buf.String()
	if !strings.Contains(cleanDrift, "Status: PASS") {
		t.Fatalf("expected PASS status on clean drift:\n%s", cleanDrift)
	}
	if strings.Contains(cleanDrift, "Exit 2:") || strings.Contains(cleanDrift, "Planned Actions: 0") {
		t.Fatalf("clean drift should be concise:\n%s", cleanDrift)
	}

	// inspect live mode (no intent) does not frame around Planned Actions: 0.
	buf.Reset()
	err = RenderReportWithOptions(&buf, FormatTable, "inspect", rep, RenderOptions{
		IntentProvided: false,
		ExitCode:       0,
	})
	if err != nil {
		t.Fatal(err)
	}
	inspectOut := buf.String()
	if strings.Contains(inspectOut, "Planned Actions: 0") {
		t.Fatalf("inspect should not frame around Planned Actions: 0:\n%s", inspectOut)
	}
	if !strings.Contains(inspectOut, "Inventory: 5 owned, 1 unmanaged, 2 dynamic") {
		t.Fatalf("inspect missing inventory summary:\n%s", inspectOut)
	}
}

func TestRenderTableColorControlsAndJSONPreservation(t *testing.T) {
	rep := sampleReport()
	yes := true

	t.Setenv("NO_COLOR", "")
	var buf bytes.Buffer
	if err := RenderReportWithOptions(&buf, FormatTable, "drift", rep, RenderOptions{
		Color:          &yes,
		IntentProvided: true,
		ExitCode:       2,
	}); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("expected ANSI highlighting when color enabled:\n%s", buf.String())
	}

	// --no-color suppresses ANSI even when TTY/Color is true.
	buf.Reset()
	if err := RenderReportWithOptions(&buf, FormatTable, "drift", rep, RenderOptions{
		Color:          &yes,
		NoColor:        true,
		IntentProvided: true,
		ExitCode:       2,
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("expected --no-color to disable ANSI:\n%s", buf.String())
	}

	// NO_COLOR env suppresses ANSI.
	t.Setenv("NO_COLOR", "1")
	buf.Reset()
	if err := RenderReportWithOptions(&buf, FormatTable, "drift", rep, RenderOptions{
		Color:          &yes,
		IntentProvided: true,
		ExitCode:       2,
	}); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(buf.String(), "\x1b[") {
		t.Fatalf("expected NO_COLOR=1 to disable ANSI:\n%s", buf.String())
	}

	// JSON output preserves structured server_mapping and slice digests.
	buf.Reset()
	if err := RenderReportWithOptions(&buf, FormatJSON, "plan", rep, RenderOptions{}); err != nil {
		t.Fatal(err)
	}
	var decoded plan.Report
	if err := json.Unmarshal(buf.Bytes(), &decoded); err != nil {
		t.Fatalf("decode JSON report: %v", err)
	}
	if decoded.Fingerprint.SliceDigests["clock"] != "111111111111aaaa" {
		t.Fatalf("JSON output lost slice digest: %+v", decoded.Fingerprint.SliceDigests)
	}
}

func TestRenderTableAuditErrorsAndDriftActionsAndKidControl(t *testing.T) {
	// Nil report fails gracefully without panicking.
	var buf bytes.Buffer
	if err := RenderReport(&buf, FormatTable, "plan", nil); err == nil {
		t.Fatal("expected error rendering nil report")
	}

	// Exit 3 with 0 actions must NOT claim "all configured slices match intent".
	repAudit := sampleReport()
	repAudit.AuditErrors = []plan.AuditError{
		{Slice: "fw-log", Code: "fw_log_anchor_missing", Key: "input", Detail: "anchor missing"},
	}
	for _, cmd := range []string{"plan", "inspect", "drift"} {
		buf.Reset()
		if err := RenderReportWithOptions(&buf, FormatTable, cmd, repAudit, RenderOptions{
			IntentProvided: true,
			ExitCode:       3,
		}); err != nil {
			t.Fatalf("render %s exit 3: %v", cmd, err)
		}
		out := buf.String()
		if strings.Contains(out, "all configured slices match intent") {
			t.Fatalf("%s with audit errors should not say all slices match intent:\n%s", cmd, out)
		}
		if !strings.Contains(out, "Exit 3: 1 audit/ownership error (fail-closed; cannot be suppressed by --ignore-uncovered)") {
			t.Fatalf("%s missing Exit 3 footer:\n%s", cmd, out)
		}
	}

	// Drift with real planned actions + --ignore-uncovered still prints DRIFT DETECTED, diffs, and Exit 2 footer.
	repDrift := sampleReport()
	repDrift.Actions = []plan.Action{
		{
			Slice:   "clock",
			Menu:    "/system/clock",
			Kind:    plan.ActionUpdate,
			Key:     "singleton",
			Summary: "update router clock timezone settings",
			Changes: []plan.FieldDiff{{Field: "time-zone-name", Before: "UTC", After: "America/Edmonton"}},
		},
	}
	repDrift.Slices = append(repDrift.Slices, plan.SliceResult{
		Slice: "kid-control",
		Inventory: plan.InventorySummary{
			Details: map[string]any{
				"profile_paused":     true,
				"profile_pause_left": "",
			},
		},
	})
	buf.Reset()
	if err := RenderReportWithOptions(&buf, FormatTable, "drift", repDrift, RenderOptions{
		IgnoreUncovered: true,
		IntentProvided:  true,
		ExitCode:        2,
	}); err != nil {
		t.Fatalf("render drift with actions: %v", err)
	}
	driftOut := buf.String()
	for _, want := range []string{
		"Status: DRIFT DETECTED (1 planned action)",
		"Planned Actions (1):",
		`time-zone-name: "UTC" -> "America/Edmonton"`,
		"Kid Control Runtime: profile currently paused (active break; not drift)",
		"Exit 2: 1 planned action (1 uncovered intent item ignored via --ignore-uncovered)",
	} {
		if !strings.Contains(driftOut, want) {
			t.Fatalf("drift output missing %q:\n%s", want, driftOut)
		}
	}
}
