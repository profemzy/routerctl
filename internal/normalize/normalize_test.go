package normalize

import (
	"slices"
	"testing"
	"time"
)

func TestManagedCommentNoDoublePrefix(t *testing.T) {
	cases := map[string]string{
		"nas web UI name":           "managed: nas web UI name",
		"managed: nas web UI name":  "managed: nas web UI name",
		"managed:nas web UI name":   "managed: nas web UI name",
		"  managed:   syslog-dhcp ": "managed: syslog-dhcp",
	}
	for in, want := range cases {
		if got := ManagedComment(in, ""); got != want {
			t.Fatalf("ManagedComment(%q) = %q, want %q", in, got, want)
		}
	}

	if got := ManagedComment("srv-alpha", "routerctl:"); got != "routerctl: srv-alpha" {
		t.Fatalf("custom prefix got %q", got)
	}
	if got := SubPrefix("routerctl:", "fw-log-"); got != "routerctl: fw-log-" {
		t.Fatalf("SubPrefix got %q", got)
	}
}

func TestTopicsPreservesNegation(t *testing.T) {
	got := Topics([]string{"!debug,account", "Account"})
	want := []string{"account", "!debug"}
	if !slices.Equal(got, want) {
		t.Fatalf("Topics = %v, want %v", got, want)
	}
}

func TestDurationRouterOSAndGoFormats(t *testing.T) {
	d1, err := Duration("15m")
	if err != nil {
		t.Fatal(err)
	}
	d2, err := Duration("00:15:00")
	if err != nil {
		t.Fatal(err)
	}
	if d1 != 15*time.Minute || d1 != d2 {
		t.Fatalf("Duration mismatch: %v vs %v", d1, d2)
	}
	d3, err := Duration("1d02:03:04")
	if err != nil {
		t.Fatal(err)
	}
	want3 := 26*time.Hour + 3*time.Minute + 4*time.Second
	if d3 != want3 {
		t.Fatalf("1d02:03:04 = %v, want %v", d3, want3)
	}
}

func TestKidScheduleNormalization(t *testing.T) {
	got := KidSchedule([]string{"07h-20h"})
	want := []string{"7h-20h"}
	if !slices.Equal(got, want) {
		t.Fatalf("KidSchedule = %v, want %v", got, want)
	}
}

func TestPrefixNormalization(t *testing.T) {
	p1, err := Prefix("192.0.2.48")
	if err != nil || p1 != "192.0.2.48/32" {
		t.Fatalf("Prefix(192.0.2.48) = %q, %v", p1, err)
	}
	p2, err := Prefix("192.0.2.48/32")
	if err != nil || p2 != "192.0.2.48/32" {
		t.Fatalf("Prefix(192.0.2.48/32) = %q, %v", p2, err)
	}
}
