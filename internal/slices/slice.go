package slices

import (
	"fmt"
	"strings"

	"github.com/profemzy/routerctl/internal/intent"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/snapshot"
)

// Analyzer is completely pure and I/O-free: all RouterOS menus are captured once into *snapshot.Snapshot.
type Analyzer interface {
	Name() string
	Analyze(snap *snapshot.Snapshot, desired *intent.Intent) plan.SliceResult
}

// FixedOrder returns all v0.1 read-only slices in their fixed, deterministic execution order.
func FixedOrder() []Analyzer {
	return []Analyzer{
		ClockAnalyzer{},
		DNSAnalyzer{},
		DHCPAnalyzer{},
		AddressListsAnalyzer{},
		SyslogAnalyzer{},
		FirewallLogAnalyzer{},
		KidControlAnalyzer{},
		CoverageAnalyzer{},
	}
}

// Select filters the fixed slice order by optional --only and --exclude lists, failing closed on unknown names.
func Select(only, exclude []string) ([]Analyzer, error) {
	all := FixedOrder()
	valid := make(map[string]bool, len(all))
	for _, a := range all {
		valid[a.Name()] = true
	}

	onlySet := make(map[string]bool)
	for _, raw := range only {
		for _, tok := range strings.Split(raw, ",") {
			name := strings.TrimSpace(tok)
			if name == "" {
				continue
			}
			if !valid[name] {
				return nil, fmt.Errorf("unknown slice %q in --only (valid: %s)", name, validNames(all))
			}
			onlySet[name] = true
		}
	}

	excludeSet := make(map[string]bool)
	for _, raw := range exclude {
		for _, tok := range strings.Split(raw, ",") {
			name := strings.TrimSpace(tok)
			if name == "" {
				continue
			}
			if !valid[name] {
				return nil, fmt.Errorf("unknown slice %q in --exclude (valid: %s)", name, validNames(all))
			}
			excludeSet[name] = true
		}
	}

	var selected []Analyzer
	for _, a := range all {
		if len(onlySet) > 0 && !onlySet[a.Name()] {
			continue
		}
		if excludeSet[a.Name()] {
			continue
		}
		selected = append(selected, a)
	}
	if len(selected) == 0 {
		return nil, fmt.Errorf("slice filter excluded all slices")
	}
	return selected, nil
}

// EnsureCoverage guarantees CoverageAnalyzer is present so --only/--exclude cannot bypass uncovered-intent exit gating.
func EnsureCoverage(selected []Analyzer) []Analyzer {
	for _, a := range selected {
		if a.Name() == "coverage" {
			return selected
		}
	}
	return append(selected, CoverageAnalyzer{})
}

// ValidNames returns all valid slice names in fixed execution order.
func ValidNames() []string {
	all := FixedOrder()
	names := make([]string, len(all))
	for i, a := range all {
		names[i] = a.Name()
	}
	return names
}

func validNames(all []Analyzer) string {
	names := make([]string, len(all))
	for i, a := range all {
		names[i] = a.Name()
	}
	return strings.Join(names, ", ")
}
