package intent

import (
	"path/filepath"
	"strings"
	"testing"
)

func TestLoadSanitizedYAMLAndStrictUnknownFields(t *testing.T) {
	doc, err := Load(filepath.Join("..", "testdata", "sanitized", "intent.yaml"))
	if err != nil {
		t.Fatalf("Load sanitized intent.yaml: %v", err)
	}
	if probs := doc.Validate(); len(probs) > 0 {
		t.Fatalf("sanitized intent invalid: %v", probs)
	}

	// Reject unknown fields in YAML and JSON.
	if _, err := ParseYAML([]byte("schema_version: 1\nunknown_field: true\nclock:\n  timezone: Etc/UTC\n")); err == nil {
		t.Fatal("expected ParseYAML to reject unknown field")
	}
	if _, err := ParseJSON([]byte(`{"schema_version":1,"unknown_field":true,"clock":{"timezone":"Etc/UTC"}}`)); err == nil {
		t.Fatal("expected ParseJSON to reject unknown field")
	}
}

func TestValidateEdgeCases(t *testing.T) {
	cases := []struct {
		name        string
		yaml        string
		wantContain string
	}{
		{
			name:        "empty intent with no slices",
			yaml:        "schema_version: 1\n",
			wantContain: "configures no slices",
		},
		{
			name: "whitespace-only fw-log in_interface_list",
			yaml: `schema_version: 1
firewall_log_rules:
  rules:
    - comment: "managed: fw-log-fwd"
      prefix: "fw-drop-fwd"
      chain: "forward"
      in_interface_list: "   "
      out_interface_list: "LAN"
      limit: "10,20:packet"
      before_comment: "drop all else"
`,
			wantContain: "invalid in_interface_list",
		},
		{
			name: "duplicate syslog canonical topics",
			yaml: `schema_version: 1
syslog:
  action:
    name: "sys"
    remote: "192.0.2.10"
    remote_port: 5514
    protocol: "udp"
    log_format: "syslog"
    facility: "local0"
  rules:
    - comment: "managed: syslog-a"
      topics: "account,!debug"
    - comment: "managed: syslog-b"
      topics: "!debug,account"
`,
			wantContain: "duplicate syslog.rules canonical topics",
		},
		{
			name: "duplicate address list entry",
			yaml: `schema_version: 1
address_lists:
  - list: "mgmt-admins"
    entries:
      - address: "192.0.2.10"
        comment: "host-a"
      - address: "192.0.2.10/32"
        comment: "host-b"
`,
			wantContain: "duplicate address 192.0.2.10/32",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			doc, err := ParseYAML([]byte(tc.yaml))
			if err != nil {
				t.Fatalf("ParseYAML: %v", err)
			}
			probs := doc.Validate()
			joined := strings.Join(probs, "\n")
			if !strings.Contains(joined, tc.wantContain) {
				t.Fatalf("expected validation problem containing %q, got %v", tc.wantContain, probs)
			}
		})
	}
}

func TestParsePoolRangesAllRouterOSFormats(t *testing.T) {
	ranges, err := ParsePoolRanges([]string{
		"198.51.100.200-198.51.100.203",
		"198.51.100.208",
		"198.51.100.218/31",
	})
	if err != nil {
		t.Fatalf("ParsePoolRanges: %v", err)
	}
	for _, in := range []string{"198.51.100.200", "198.51.100.203", "198.51.100.208", "198.51.100.218", "198.51.100.219"} {
		if !IPInRanges(in, ranges) {
			t.Fatalf("expected %s to be inside pool ranges", in)
		}
	}
	for _, out := range []string{"198.51.100.199", "198.51.100.204", "198.51.100.217", "198.51.100.220"} {
		if IPInRanges(out, ranges) {
			t.Fatalf("expected %s to be outside pool ranges", out)
		}
	}
}
