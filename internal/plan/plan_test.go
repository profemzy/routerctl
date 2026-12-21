package plan

import "testing"

func TestExitCodePrecedence(t *testing.T) {
	rep := &Report{
		Actions:         []Action{{Slice: "dns", Kind: ActionUpdate, Key: "settings"}},
		AuditErrors:     []AuditError{{Slice: "fw-log", Code: "fw_log_anchor_missing"}},
		UncoveredIntent: []UncoveredItem{{Section: "hotspot", Reason: "not in v0.1"}},
	}

	if got := rep.ExitCode("inspect", false, false); got != 3 {
		t.Fatalf("inspect with audit error = %d, want 3", got)
	}
	if got := rep.ExitCode("plan", false, true); got != 3 {
		t.Fatalf("plan with audit error and --ignore-uncovered = %d, want 3", got)
	}
	if got := rep.ExitCode("drift", false, true); got != 3 {
		t.Fatalf("drift with audit error and --ignore-uncovered = %d, want 3", got)
	}

	rep.AuditErrors = nil
	if got := rep.ExitCode("drift", false, true); got != 2 {
		t.Fatalf("drift with real actions and --ignore-uncovered = %d, want 2", got)
	}
	if got := rep.ExitCode("plan", false, false); got != 0 {
		t.Fatalf("plan without --detailed-exitcode = %d, want 0", got)
	}
	if got := rep.ExitCode("plan", true, true); got != 2 {
		t.Fatalf("plan --detailed-exitcode with real actions = %d, want 2", got)
	}

	rep.Actions = nil
	if got := rep.ExitCode("drift", false, false); got != 2 {
		t.Fatalf("drift with uncovered = %d, want 2", got)
	}
	if got := rep.ExitCode("drift", false, true); got != 0 {
		t.Fatalf("drift --ignore-uncovered with only uncovered = %d, want 0", got)
	}
	if got := rep.ExitCode("inspect", false, false); got != 0 {
		t.Fatalf("inspect with only uncovered = %d, want 0", got)
	}
}
