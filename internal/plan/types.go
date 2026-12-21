package plan

// ActionKind describes one planned mutation (read-only in v0.1).
type ActionKind string

const (
	ActionCreate ActionKind = "create"
	ActionUpdate ActionKind = "update"
	ActionDelete ActionKind = "delete"
	ActionMove   ActionKind = "move"
)

type FieldDiff struct {
	Field  string `json:"field"`
	Before string `json:"before"`
	After  string `json:"after"`
}

type Action struct {
	Slice   string      `json:"slice"`
	Menu    string      `json:"menu"`
	Kind    ActionKind  `json:"kind"`
	Key     string      `json:"key"`
	LiveID  string      `json:"live_id,omitempty"` // display/diagnostic only, never durable identity
	Summary string      `json:"summary"`
	Changes []FieldDiff `json:"changes,omitempty"`
}

// AuditError represents a fail-closed exit-3 condition (collision, ambiguity, anchor failure, security audit failure).
type AuditError struct {
	Slice  string `json:"slice"`
	Code   string `json:"code"`
	Key    string `json:"key,omitempty"`
	Detail string `json:"detail"`
}

type Warning struct {
	Slice  string `json:"slice"`
	Code   string `json:"code"`
	Detail string `json:"detail"`
}

type UncoveredItem struct {
	Section string `json:"section"`
	Reason  string `json:"reason"`
}

type UntrackedManaged struct {
	Slice   string `json:"slice"`
	Menu    string `json:"menu"`
	Comment string `json:"comment"`
	Detail  string `json:"detail"`
}

type InventorySummary struct {
	Owned     int            `json:"owned"`
	Unmanaged int            `json:"unmanaged"`
	Dynamic   int            `json:"dynamic"`
	Details   map[string]any `json:"details,omitempty"`
}

type SliceResult struct {
	Slice            string             `json:"slice"`
	Inventory        InventorySummary   `json:"inventory"`
	Actions          []Action           `json:"actions,omitempty"`
	AuditErrors      []AuditError       `json:"audit_errors,omitempty"`
	Warnings         []Warning          `json:"warnings,omitempty"`
	Uncovered        []UncoveredItem    `json:"uncovered_intent,omitempty"`
	UntrackedManaged []UntrackedManaged `json:"untracked_managed,omitempty"`
	CanonicalState   any                `json:"-"` // hashed into PlanFingerprint, omitted from JSON output
}

type PlanFingerprint struct {
	PlanFormatVersion string            `json:"plan_format_version"`
	ToolVersion       string            `json:"tool_version"`
	RouterIdentity    string            `json:"router_identity"`
	RouterOSVersion   string            `json:"routeros_version"`
	IntentSHA256      string            `json:"intent_sha256"`
	SliceDigests      map[string]string `json:"slice_digests"`
}

type Report struct {
	Fingerprint      PlanFingerprint    `json:"fingerprint"`
	Slices           []SliceResult      `json:"slices"`
	Actions          []Action           `json:"actions"`
	AuditErrors      []AuditError       `json:"audit_errors"`
	Warnings         []Warning          `json:"warnings"`
	UncoveredIntent  []UncoveredItem    `json:"uncovered_intent"`
	UntrackedManaged []UntrackedManaged `json:"untracked_managed"`
}

// ExitCode computes the exact per-command exit code using precedence 1 > 3 > 2 > 0.
// Operational errors (exit 1) are handled before ExitCode is called.
func (r *Report) ExitCode(command string, detailedExitCode, ignoreUncovered bool) int {
	if len(r.AuditErrors) > 0 {
		return 3
	}
	hasDrift := len(r.Actions) > 0
	hasUncovered := len(r.UncoveredIntent) > 0 && !ignoreUncovered

	switch command {
	case "inspect":
		return 0
	case "plan":
		if detailedExitCode && (hasDrift || hasUncovered) {
			return 2
		}
		return 0
	case "drift":
		if hasDrift || hasUncovered {
			return 2
		}
		return 0
	default:
		return 0
	}
}
