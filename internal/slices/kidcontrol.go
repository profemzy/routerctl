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

type KidControlAnalyzer struct{}

func (KidControlAnalyzer) Name() string { return "kid-control" }

type canonicalKidProfile struct {
	Name     string              `json:"name"`
	Schedule map[string][]string `json:"schedule"`
	Disabled bool                `json:"disabled"`
}

type canonicalKidDevice struct {
	User     string `json:"user"`
	MAC      string `json:"mac"`
	Name     string `json:"name"`
	Disabled bool   `json:"disabled"`
}

type canonicalOperatorAudit struct {
	UserName  string   `json:"user_name"`
	UserGroup string   `json:"user_group"`
	Addresses []string `json:"addresses"`
	Disabled  bool     `json:"disabled"`
	Expired   bool     `json:"expired"`
	Policies  []string `json:"policies"`
}

type canonicalKidControl struct {
	Configured    bool                    `json:"configured"`
	Profile       *canonicalKidProfile    `json:"profile,omitempty"`
	Devices       []canonicalKidDevice    `json:"devices,omitempty"`
	OperatorAudit *canonicalOperatorAudit `json:"operator_audit,omitempty"`
}

var defaultAllowedOperatorPolicies = []string{"read", "ssh", "test"}

func (KidControlAnalyzer) Analyze(snap *snapshot.Snapshot, doc *intent.Intent) plan.SliceResult {
	res := plan.SliceResult{
		Slice: "kid-control",
		Inventory: plan.InventorySummary{
			Details: map[string]any{},
		},
	}
	if doc.KidControl == nil {
		res.Inventory.Details["configured"] = false
		res.CanonicalState = canonicalKidControl{Configured: false}
		return res
	}

	kc := doc.KidControl
	kidName := strings.TrimSpace(kc.Profile)
	canon := canonicalKidControl{Configured: true}

	// 1. /ip/kid-control profile
	var matchingProfiles []snapshot.KidControlProfile
	for _, p := range snap.KidControl {
		if strings.TrimSpace(p.Name) == kidName {
			matchingProfiles = append(matchingProfiles, p)
		} else {
			res.Inventory.Unmanaged++
		}
	}

	switch len(matchingProfiles) {
	case 0:
		changes := []plan.FieldDiff{
			{Field: "name", After: kidName},
			{Field: "disabled", After: "false"},
		}
		for _, day := range []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"} {
			wantSlots := normalize.KidSchedule([]string{kc.AllowedHours[day]})
			changes = append(changes, plan.FieldDiff{Field: day, After: strings.Join(wantSlots, ",")})
		}
		res.Actions = append(res.Actions, plan.Action{
			Slice:   "kid-control",
			Menu:    string(sshros.MenuKidControl),
			Kind:    plan.ActionCreate,
			Key:     kidName,
			Summary: fmt.Sprintf("create Kid Control profile %q", kidName),
			Changes: changes,
		})
	case 1:
		res.Inventory.Owned++
		p := matchingProfiles[0]
		liveSched := map[string][]string{
			"mon": normalize.KidSchedule(p.Mon),
			"tue": normalize.KidSchedule(p.Tue),
			"wed": normalize.KidSchedule(p.Wed),
			"thu": normalize.KidSchedule(p.Thu),
			"fri": normalize.KidSchedule(p.Fri),
			"sat": normalize.KidSchedule(p.Sat),
			"sun": normalize.KidSchedule(p.Sun),
		}
		canon.Profile = &canonicalKidProfile{
			Name:     p.Name,
			Schedule: liveSched,
			Disabled: p.Disabled,
		}
		res.Inventory.Details["profile_paused"] = p.Paused
		if p.Paused && p.PauseLeft != "" {
			res.Inventory.Details["profile_pause_left"] = p.PauseLeft
		}

		var diffs []plan.FieldDiff
		for _, day := range []string{"mon", "tue", "wed", "thu", "fri", "sat", "sun"} {
			wantSlots := normalize.KidSchedule([]string{kc.AllowedHours[day]})
			if !slices.Equal(liveSched[day], wantSlots) {
				diffs = append(diffs, plan.FieldDiff{
					Field:  day,
					Before: strings.Join(liveSched[day], ","),
					After:  strings.Join(wantSlots, ","),
				})
			}
		}
		if p.Disabled {
			diffs = append(diffs, plan.FieldDiff{
				Field:  "disabled",
				Before: strconv.FormatBool(p.Disabled),
				After:  "false",
			})
		}
		if len(diffs) > 0 {
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "kid-control",
				Menu:    string(sshros.MenuKidControl),
				Kind:    plan.ActionUpdate,
				Key:     kidName,
				LiveID:  p.ID,
				Summary: fmt.Sprintf("update Kid Control profile %q", kidName),
				Changes: diffs,
			})
		}
	default:
		res.Inventory.Owned += len(matchingProfiles)
		res.AuditErrors = append(res.AuditErrors, plan.AuditError{
			Slice:  "kid-control",
			Code:   "duplicate_kid_control_profile",
			Key:    kidName,
			Detail: fmt.Sprintf("found %d Kid Control profiles named %q", len(matchingProfiles), kidName),
		})
	}

	// 2-3. Reconcile static /ip/kid-control/device entries only when devices key is explicitly provided (nil skips pruning).
	if kc.Devices != nil {
		desiredKidMACs := make(map[string]string)
		var desiredMACOrder []string
		for _, dev := range kc.Devices {
			for i, rawMAC := range dev.MACs {
				mac, err := normalize.MAC(rawMAC)
				if err != nil {
					continue
				}
				entryName := dev.Name
				if len(dev.MACs) > 1 {
					entryName = fmt.Sprintf("%s-%d", dev.Name, i+1)
				}
				desiredKidMACs[mac] = entryName
				desiredMACOrder = append(desiredMACOrder, mac)
			}
		}
		slices.Sort(desiredMACOrder)

		ownedByMAC := make(map[string][]snapshot.KidControlDevice)
		otherProfileByMAC := make(map[string][]snapshot.KidControlDevice)
		staticMACsByName := make(map[string]map[string]bool)

		for _, dev := range snap.KidControlDevices {
			if dev.Dynamic {
				res.Inventory.Dynamic++
				continue
			}
			mac, err := normalize.MAC(dev.MACAddress)
			if err != nil {
				mac = strings.ToLower(strings.TrimSpace(dev.MACAddress))
			}
			user := strings.TrimSpace(dev.User)
			name := strings.TrimSpace(dev.Name)

			if name != "" {
				if staticMACsByName[name] == nil {
					staticMACsByName[name] = make(map[string]bool)
				}
				staticMACsByName[name][mac] = true
			}

			if user == kidName {
				res.Inventory.Owned++
				ownedByMAC[mac] = append(ownedByMAC[mac], dev)
				canon.Devices = append(canon.Devices, canonicalKidDevice{
					User:     user,
					MAC:      mac,
					Name:     name,
					Disabled: dev.Disabled,
				})
			} else {
				res.Inventory.Unmanaged++
				otherProfileByMAC[mac] = append(otherProfileByMAC[mac], dev)
			}
		}

		slices.SortFunc(canon.Devices, func(a, b canonicalKidDevice) int {
			if a.User != b.User {
				return strings.Compare(a.User, b.User)
			}
			if a.MAC != b.MAC {
				return strings.Compare(a.MAC, b.MAC)
			}
			return strings.Compare(a.Name, b.Name)
		})

		var ownedMACs []string
		for mac := range ownedByMAC {
			ownedMACs = append(ownedMACs, mac)
		}
		slices.Sort(ownedMACs)

		dupMAC := make(map[string]bool)
		for _, mac := range ownedMACs {
			if len(ownedByMAC[mac]) > 1 {
				dupMAC[mac] = true
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "kid-control",
					Code:   "duplicate_kid_device_mac",
					Key:    mac,
					Detail: fmt.Sprintf("found %d static Kid Control devices for MAC %s under user %q", len(ownedByMAC[mac]), mac, kidName),
				})
			}
		}

		var seenNames []string
		for name := range staticMACsByName {
			seenNames = append(seenNames, name)
		}
		slices.Sort(seenNames)
		for _, name := range seenNames {
			if len(staticMACsByName[name]) > 1 {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "kid-control",
					Code:   "duplicate_kid_device_name",
					Key:    name,
					Detail: fmt.Sprintf("static Kid Control device name %q is assigned to %d distinct MAC addresses", name, len(staticMACsByName[name])),
				})
			}
		}

		for _, mac := range desiredMACOrder {
			wantName := desiredKidMACs[mac]
			if other := otherProfileByMAC[mac]; len(other) > 0 {
				res.AuditErrors = append(res.AuditErrors, plan.AuditError{
					Slice:  "kid-control",
					Code:   "kid_device_other_profile_collision",
					Key:    mac,
					Detail: fmt.Sprintf("desired kid MAC %s (%s) is assigned to static Kid Control user %q instead of %q", mac, wantName, other[0].User, kidName),
				})
				continue
			}
			if dupMAC[mac] {
				continue
			}
			liveRecs := ownedByMAC[mac]
			if len(liveRecs) == 0 {
				res.Actions = append(res.Actions, plan.Action{
					Slice:   "kid-control",
					Menu:    string(sshros.MenuKidControlDevice),
					Kind:    plan.ActionCreate,
					Key:     mac,
					Summary: fmt.Sprintf("create Kid Control device %s (%s -> user=%s)", wantName, mac, kidName),
					Changes: []plan.FieldDiff{
						{Field: "name", After: wantName},
						{Field: "mac-address", After: mac},
						{Field: "user", After: kidName},
						{Field: "disabled", After: "false"},
					},
				})
				continue
			}
			live := liveRecs[0]
			var diffs []plan.FieldDiff
			if strings.TrimSpace(live.Name) != wantName {
				diffs = append(diffs, plan.FieldDiff{Field: "name", Before: live.Name, After: wantName})
			}
			if live.Disabled {
				diffs = append(diffs, plan.FieldDiff{Field: "disabled", Before: strconv.FormatBool(live.Disabled), After: "false"})
			}
			if len(diffs) > 0 {
				res.Actions = append(res.Actions, plan.Action{
					Slice:   "kid-control",
					Menu:    string(sshros.MenuKidControlDevice),
					Kind:    plan.ActionUpdate,
					Key:     mac,
					LiveID:  live.ID,
					Summary: fmt.Sprintf("update Kid Control device %s (%s)", wantName, mac),
					Changes: diffs,
				})
			}
		}

		for _, mac := range ownedMACs {
			if _, ok := desiredKidMACs[mac]; ok {
				continue
			}
			if dupMAC[mac] {
				continue
			}
			live := ownedByMAC[mac][0]
			res.Actions = append(res.Actions, plan.Action{
				Slice:   "kid-control",
				Menu:    string(sshros.MenuKidControlDevice),
				Kind:    plan.ActionDelete,
				Key:     mac,
				LiveID:  live.ID,
				Summary: fmt.Sprintf("delete static Kid Control device %s (%s) not listed in kid_control.devices", live.Name, mac),
			})
		}
	}

	// 4. Optional read-only operator_audit security check (positive allowlist).
	if oa := kc.OperatorAudit; oa != nil {
		canon.OperatorAudit = auditOperator(&res, snap, oa)
	}

	res.CanonicalState = canon
	return res
}

func auditOperator(res *plan.SliceResult, snap *snapshot.Snapshot, oa *intent.OperatorAuditIntent) *canonicalOperatorAudit {
	var wantAddrs []string
	for _, raw := range oa.AllowedAddresses {
		if p, err := normalize.Prefix(raw); err == nil {
			wantAddrs = append(wantAddrs, p)
		}
	}
	slices.Sort(wantAddrs)

	allowedPols := make(map[string]bool)
	polSource := oa.AllowedPolicies
	if len(polSource) == 0 {
		polSource = defaultAllowedOperatorPolicies
	}
	var allowedPolList []string
	for _, p := range polSource {
		lp := strings.ToLower(strings.TrimSpace(p))
		if lp != "" && !strings.HasPrefix(lp, "!") {
			allowedPols[lp] = true
			allowedPolList = append(allowedPolList, lp)
		}
	}
	slices.Sort(allowedPolList)

	res.Inventory.Details["operator_audit"] = map[string]any{
		"user":              oa.User,
		"group":             oa.Group,
		"allowed_addresses": wantAddrs,
		"allowed_policies":  allowedPolList,
	}

	var matchedUser *snapshot.RouterUser
	for i := range snap.Users {
		if strings.TrimSpace(snap.Users[i].Name) == strings.TrimSpace(oa.User) {
			u := snap.Users[i]
			matchedUser = &u
			break
		}
	}
	var matchedGroup *snapshot.RouterUserGroup
	for i := range snap.UserGroups {
		if strings.TrimSpace(snap.UserGroups[i].Name) == strings.TrimSpace(oa.Group) {
			g := snap.UserGroups[i]
			matchedGroup = &g
			break
		}
	}

	out := &canonicalOperatorAudit{}
	if matchedUser == nil {
		res.AuditErrors = append(res.AuditErrors, plan.AuditError{
			Slice:  "kid-control",
			Code:   "operator_audit_user_missing",
			Key:    oa.User,
			Detail: fmt.Sprintf("operator audit router user %q not found in /user", oa.User),
		})
	} else {
		var normAddrs []string
		for _, a := range matchedUser.Address {
			if p, pErr := normalize.Prefix(a); pErr == nil {
				normAddrs = append(normAddrs, p)
			} else if strings.TrimSpace(a) != "" {
				normAddrs = append(normAddrs, strings.TrimSpace(a))
			}
		}
		slices.Sort(normAddrs)
		out.UserName = matchedUser.Name
		out.UserGroup = matchedUser.Group
		out.Addresses = normAddrs
		out.Disabled = matchedUser.Disabled
		out.Expired = matchedUser.Expired

		if matchedUser.Disabled {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "kid-control",
				Code:   "operator_audit_user_disabled",
				Key:    oa.User,
				Detail: fmt.Sprintf("operator audit user %q is disabled", oa.User),
			})
		}
		if matchedUser.Expired {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "kid-control",
				Code:   "operator_audit_user_expired",
				Key:    oa.User,
				Detail: fmt.Sprintf("operator audit user %q is expired", oa.User),
			})
		}
		if strings.TrimSpace(matchedUser.Group) != strings.TrimSpace(oa.Group) {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "kid-control",
				Code:   "operator_audit_user_wrong_group",
				Key:    oa.User,
				Detail: fmt.Sprintf("operator audit user %q belongs to group %q, expected %q", oa.User, matchedUser.Group, oa.Group),
			})
		}
		if !slices.Equal(normAddrs, wantAddrs) {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "kid-control",
				Code:   "operator_audit_user_wrong_address",
				Key:    oa.User,
				Detail: fmt.Sprintf("operator audit user %q allowed addresses are %v, expected %v", oa.User, normAddrs, wantAddrs),
			})
		}
	}

	if matchedGroup == nil {
		res.AuditErrors = append(res.AuditErrors, plan.AuditError{
			Slice:  "kid-control",
			Code:   "operator_audit_group_missing",
			Key:    oa.Group,
			Detail: fmt.Sprintf("operator audit router group %q not found in /user/group", oa.Group),
		})
	} else {
		policies := slices.Clone(matchedGroup.Policy)
		slices.Sort(policies)
		out.Policies = policies
		var bad []string
		for _, pol := range matchedGroup.Policy {
			p := strings.ToLower(strings.TrimSpace(pol))
			if p == "" || strings.HasPrefix(p, "!") {
				continue
			}
			if !allowedPols[p] {
				bad = append(bad, p)
			}
		}
		slices.Sort(bad)
		if len(bad) > 0 {
			res.AuditErrors = append(res.AuditErrors, plan.AuditError{
				Slice:  "kid-control",
				Code:   "operator_audit_group_excess_policy",
				Key:    oa.Group,
				Detail: fmt.Sprintf("operator audit group %q grants non-allowlisted positive policies: %s (allowed: %s)", oa.Group, strings.Join(bad, ", "), strings.Join(allowedPolList, ", ")),
			})
		}
	}

	return out
}
