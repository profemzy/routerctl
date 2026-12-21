package slices

import (
	"strconv"

	"github.com/profemzy/routerctl/internal/intent"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/snapshot"
	"github.com/profemzy/routerctl/internal/sshros"
)

type ClockAnalyzer struct{}

func (ClockAnalyzer) Name() string { return "clock" }

type canonicalClock struct {
	Configured         bool   `json:"configured"`
	TimeZoneName       string `json:"time_zone_name,omitempty"`
	TimeZoneAutodetect bool   `json:"time_zone_autodetect,omitempty"`
}

func (ClockAnalyzer) Analyze(snap *snapshot.Snapshot, desired *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "clock",
	}
	if desired.Clock == nil {
		res.Inventory.Details = map[string]any{"configured": false}
		res.CanonicalState = canonicalClock{Configured: false}
		return res
	}

	res.Inventory.Owned = 1
	res.CanonicalState = canonicalClock{
		Configured:         true,
		TimeZoneName:       snap.Clock.TimeZoneName,
		TimeZoneAutodetect: snap.Clock.TimeZoneAutodetect,
	}

	var diffs []plan.FieldDiff
	if snap.Clock.TimeZoneName != desired.Clock.Timezone {
		diffs = append(diffs, plan.FieldDiff{
			Field:  "time-zone-name",
			Before: snap.Clock.TimeZoneName,
			After:  desired.Clock.Timezone,
		})
	}
	if snap.Clock.TimeZoneAutodetect != desired.Clock.Autodetect {
		diffs = append(diffs, plan.FieldDiff{
			Field:  "time-zone-autodetect",
			Before: strconv.FormatBool(snap.Clock.TimeZoneAutodetect),
			After:  strconv.FormatBool(desired.Clock.Autodetect),
		})
	}

	if len(diffs) > 0 {
		res.Actions = append(res.Actions, plan.Action{
			Slice:   "clock",
			Menu:    string(sshros.MenuClock),
			Kind:    plan.ActionUpdate,
			Key:     "singleton",
			Summary: "update router clock timezone settings",
			Changes: diffs,
		})
	}
	return res
}
