package slices

import (
	"slices"
	"strings"

	"github.com/profemzy/routerctl/internal/intent"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/snapshot"
)

type CoverageAnalyzer struct{}

func (CoverageAnalyzer) Name() string { return "coverage" }

func (CoverageAnalyzer) Analyze(_ *snapshot.Snapshot, doc *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "coverage",
		Inventory: plan.InventorySummary{
			Details: map[string]any{},
		},
	}

	for _, u := range doc.DeclaredUncovered {
		res.Uncovered = append(res.Uncovered, plan.UncoveredItem{
			Section: strings.TrimSpace(u.Section),
			Reason:  strings.TrimSpace(u.Reason),
		})
	}
	slices.SortFunc(res.Uncovered, func(a, b plan.UncoveredItem) int {
		if a.Section != b.Section {
			return strings.Compare(a.Section, b.Section)
		}
		return strings.Compare(a.Reason, b.Reason)
	})

	if len(doc.Metadata) > 0 {
		res.Inventory.Details["metadata"] = doc.Metadata
	}

	res.CanonicalState = struct {
		Uncovered []plan.UncoveredItem `json:"uncovered"`
	}{
		Uncovered: res.Uncovered,
	}
	return res
}
