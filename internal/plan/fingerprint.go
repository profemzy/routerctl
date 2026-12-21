package plan

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"slices"
	"strings"
)

const FormatVersion = "v1"

// SHA256JSON hashes the deterministic JSON encoding of v (encoding/json sorts map keys).
func SHA256JSON(v any) (string, error) {
	b, err := json.Marshal(v)
	if err != nil {
		return "", fmt.Errorf("marshal for digest: %w", err)
	}
	sum := sha256.Sum256(b)
	return hex.EncodeToString(sum[:]), nil
}

// Assemble builds a deterministic Report from ordered slice results.
func Assemble(toolVersion, routerIdentity, routerOSVersion string, desired any, results []SliceResult) (*Report, error) {
	intentHash, err := SHA256JSON(desired)
	if err != nil {
		return nil, err
	}
	rep := &Report{
		Fingerprint: PlanFingerprint{
			PlanFormatVersion: FormatVersion,
			ToolVersion:       toolVersion,
			RouterIdentity:    routerIdentity,
			RouterOSVersion:   routerOSVersion,
			IntentSHA256:      intentHash,
			SliceDigests:      make(map[string]string, len(results)),
		},
		Slices:           make([]SliceResult, 0, len(results)),
		Actions:          []Action{},
		AuditErrors:      []AuditError{},
		Warnings:         []Warning{},
		UncoveredIntent:  []UncoveredItem{},
		UntrackedManaged: []UntrackedManaged{},
	}

	for _, sr := range results {
		sortActions(sr.Actions)
		digest, err := SHA256JSON(sr.CanonicalState)
		if err != nil {
			return nil, fmt.Errorf("hash slice %s: %w", sr.Slice, err)
		}
		rep.Fingerprint.SliceDigests[sr.Slice] = digest
		rep.Slices = append(rep.Slices, sr)
		rep.Actions = append(rep.Actions, sr.Actions...)
		rep.AuditErrors = append(rep.AuditErrors, sr.AuditErrors...)
		rep.Warnings = append(rep.Warnings, sr.Warnings...)
		rep.UncoveredIntent = append(rep.UncoveredIntent, sr.Uncovered...)
		rep.UntrackedManaged = append(rep.UntrackedManaged, sr.UntrackedManaged...)
	}
	return rep, nil
}

func actionOrder(k ActionKind) int {
	switch k {
	case ActionCreate:
		return 1
	case ActionUpdate:
		return 2
	case ActionMove:
		return 3
	case ActionDelete:
		return 4
	default:
		return 9
	}
}

func sortActions(actions []Action) {
	slices.SortStableFunc(actions, func(a, b Action) int {
		if a.Menu != b.Menu {
			return strings.Compare(a.Menu, b.Menu)
		}
		ao, bo := actionOrder(a.Kind), actionOrder(b.Kind)
		if ao != bo {
			if ao < bo {
				return -1
			}
			return 1
		}
		return strings.Compare(a.Key, b.Key)
	})
}
