package slices

import (
	"testing"

	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/snapshot"
)

func TestInspectLiveCountsAndNonConstantDigests(t *testing.T) {
	snap1, _ := loadSanitizedFixture(t)
	snap2, _ := loadSanitizedFixture(t)

	all := FixedOrder()
	res1 := InspectLive(snap1, all, "")
	res1Again := InspectLive(snap1, all, "")

	rep1, err := plan.Assemble("test", snap1.Identity.Name, snap1.Resource.Version, struct{}{}, res1)
	if err != nil {
		t.Fatalf("Assemble rep1: %v", err)
	}
	rep1Again, err := plan.Assemble("test", snap1.Identity.Name, snap1.Resource.Version, struct{}{}, res1Again)
	if err != nil {
		t.Fatalf("Assemble rep1Again: %v", err)
	}

	if len(rep1.Slices) != len(all) {
		t.Fatalf("slice count = %d, want %d", len(rep1.Slices), len(all))
	}
	for name, d := range rep1.Fingerprint.SliceDigests {
		if rep1Again.Fingerprint.SliceDigests[name] != d {
			t.Fatalf("non-deterministic live digest for slice %s: %s vs %s", name, d, rep1Again.Fingerprint.SliceDigests[name])
		}
	}

	// Mutate live snapshot entries across slices and verify live SliceDigests change accordingly.
	snap2.DNSStatic = append(snap2.DNSStatic, snapshot.DNSStaticRecord{
		ID:      "*999",
		Name:    "new.example.test",
		Address: "192.0.2.99",
		Type:    "A",
		Comment: "managed: new-host",
	})
	snap2.AddressLists = append(snap2.AddressLists, snapshot.AddressListEntry{
		ID:      "*998",
		List:    "mgmt-admins",
		Address: "192.0.2.98/32",
		Comment: "managed: extra-admin",
	})
	snap2.LoggingRules = append(snap2.LoggingRules, snapshot.LoggingRule{
		ID:      "*997",
		Action:  "remote-sys",
		Topics:  []string{"info"},
		Comment: "managed: syslog-extra",
	})
	snap2.FirewallFilters = append(snap2.FirewallFilters, snapshot.FirewallFilterRule{
		ID:      "*996",
		Chain:   "input",
		Action:  "log",
		Comment: "managed: fw-log-extra",
	})
	snap2.KidControlDevices = append(snap2.KidControlDevices, snapshot.KidControlDevice{
		ID:         "*995",
		Name:       "tablet",
		User:       "kids",
		MACAddress: "02:00:00:00:00:99",
	})

	rep2, err := plan.Assemble("test", snap2.Identity.Name, snap2.Resource.Version, struct{}{}, InspectLive(snap2, all, ""))
	if err != nil {
		t.Fatalf("Assemble rep2: %v", err)
	}

	for _, changedSlice := range []string{"dns", "address-lists", "syslog", "fw-log", "kid-control"} {
		if rep1.Fingerprint.SliceDigests[changedSlice] == rep2.Fingerprint.SliceDigests[changedSlice] {
			t.Fatalf("expected live digest for %s to change when snapshot mutated", changedSlice)
		}
	}

	// Custom prefix shifts owned counts cleanly.
	customRes := InspectLive(snap1, []Analyzer{DNSAnalyzer{}, DHCPAnalyzer{}}, "custom-prefix:")
	for _, sr := range customRes {
		if sr.Inventory.Owned != 0 {
			t.Fatalf("expected 0 owned under unmatched custom prefix for %s, got %d", sr.Slice, sr.Inventory.Owned)
		}
	}

	// Syslog unmanaged logging action count matches SyslogAnalyzer (counts default actions too).
	var liveSyslogOwned, liveSyslogUnmanaged int
	for _, sr := range res1 {
		if sr.Slice == "syslog" {
			liveSyslogOwned = sr.Inventory.Owned
			liveSyslogUnmanaged = sr.Inventory.Unmanaged
		}
	}
	if liveSyslogOwned == 0 || liveSyslogUnmanaged < len(snap1.LoggingActions) {
		t.Fatalf("unexpected live syslog inventory: owned=%d unmanaged=%d actions=%d",
			liveSyslogOwned, liveSyslogUnmanaged, len(snap1.LoggingActions))
	}
}
