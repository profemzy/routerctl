package output

import (
	"encoding/json"
	"fmt"
	"io"
	"strings"
	"text/tabwriter"

	"github.com/profemzy/routerctl/internal/plan"
)

type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
)

func ParseFormat(raw string) (Format, error) {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "", "table":
		return FormatTable, nil
	case "json":
		return FormatJSON, nil
	default:
		return "", fmt.Errorf("unsupported format %q (expected table or json)", raw)
	}
}

func RenderReport(w io.Writer, format Format, command string, rep *plan.Report) error {
	if format == FormatJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(rep)
	}
	return renderTable(w, command, rep)
}

func renderTable(w io.Writer, command string, rep *plan.Report) error {
	fmt.Fprintf(w, "routerctl %s - %s (RouterOS %s)\n", command, rep.Fingerprint.RouterIdentity, rep.Fingerprint.RouterOSVersion)
	fmt.Fprintf(w, "Plan Format: %s | Tool: %s | Intent SHA256: %s\n\n",
		rep.Fingerprint.PlanFormatVersion,
		rep.Fingerprint.ToolVersion,
		shortHash(rep.Fingerprint.IntentSHA256),
	)

	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "SLICE\tOWNED\tUNMANAGED\tDYNAMIC\tACTIONS\tAUDIT_ERR\tWARNINGS\tUNCOVERED\tDIGEST")
	for _, s := range rep.Slices {
		fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n",
			s.Slice,
			s.Inventory.Owned,
			s.Inventory.Unmanaged,
			s.Inventory.Dynamic,
			len(s.Actions),
			len(s.AuditErrors),
			len(s.Warnings),
			len(s.Uncovered),
			shortHash(rep.Fingerprint.SliceDigests[s.Slice]),
		)
	}
	if err := tw.Flush(); err != nil {
		return err
	}

	for _, s := range rep.Slices {
		if len(s.Inventory.Details) == 0 {
			continue
		}
		if s.Slice == "dhcp" {
			if raw, ok := s.Inventory.Details["server_mapping"]; ok {
				b, _ := json.Marshal(raw)
				fmt.Fprintf(w, "\nDHCP Server Mapping: %s\n", string(b))
			}
		}
		if s.Slice == "kid-control" {
			if paused, ok := s.Inventory.Details["profile_paused"].(bool); ok && paused {
				left, _ := s.Inventory.Details["profile_pause_left"].(string)
				fmt.Fprintf(w, "\nKid Control Runtime: profile currently paused (active break, pause-left=%s; not drift)\n", left)
			}
		}
	}

	if len(rep.Actions) > 0 {
		fmt.Fprintf(w, "\nPlanned Actions (%d):\n", len(rep.Actions))
		for _, a := range rep.Actions {
			prefix := "+"
			switch a.Kind {
			case plan.ActionUpdate:
				prefix = "~"
			case plan.ActionDelete:
				prefix = "-"
			case plan.ActionMove:
				prefix = "^"
			}
			idSuffix := ""
			if a.LiveID != "" {
				idSuffix = fmt.Sprintf(" [live .id=%s]", a.LiveID)
			}
			fmt.Fprintf(w, "  %s [%s] %s %s: %s%s\n", prefix, a.Slice, a.Kind, a.Key, a.Summary, idSuffix)
			for _, c := range a.Changes {
				if c.Before == "" {
					fmt.Fprintf(w, "      %s: -> %q\n", c.Field, c.After)
				} else {
					fmt.Fprintf(w, "      %s: %q -> %q\n", c.Field, c.Before, c.After)
				}
			}
		}
	} else {
		fmt.Fprintln(w, "\nPlanned Actions: 0 (all configured slices match intent)")
	}

	if len(rep.AuditErrors) > 0 {
		fmt.Fprintf(w, "\nAudit / Ownership Errors (%d) [exit 3]:\n", len(rep.AuditErrors))
		for _, e := range rep.AuditErrors {
			fmt.Fprintf(w, "  ! [%s] %s (%s): %s\n", e.Slice, e.Code, e.Key, e.Detail)
		}
	}

	if len(rep.UntrackedManaged) > 0 {
		fmt.Fprintf(w, "\nUntracked Managed Inventory (%d) [advisory]:\n", len(rep.UntrackedManaged))
		for _, u := range rep.UntrackedManaged {
			fmt.Fprintf(w, "  * [%s] %s %q: %s\n", u.Slice, u.Menu, u.Comment, u.Detail)
		}
	}

	if len(rep.UncoveredIntent) > 0 {
		fmt.Fprintf(w, "\nUncovered Intent (%d):\n", len(rep.UncoveredIntent))
		for _, u := range rep.UncoveredIntent {
			fmt.Fprintf(w, "  ? %s: %s\n", u.Section, u.Reason)
		}
	}

	if len(rep.Warnings) > 0 {
		fmt.Fprintf(w, "\nWarnings (%d):\n", len(rep.Warnings))
		for _, warn := range rep.Warnings {
			fmt.Fprintf(w, "  - [%s] %s: %s\n", warn.Slice, warn.Code, warn.Detail)
		}
	}

	return nil
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
