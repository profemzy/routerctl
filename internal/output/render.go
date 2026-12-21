package output

import (
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strings"
	"text/tabwriter"

	"github.com/profemzy/routerctl/internal/plan"
)

type Format string

const (
	FormatTable Format = "table"
	FormatJSON  Format = "json"
)

// RenderOptions controls human-readable table formatting, verbosity, color, and exit footers.
type RenderOptions struct {
	Verbose          bool
	NoColor          bool
	Color            *bool // optional explicit override (primarily for tests); nil auto-detects TTY + NO_COLOR
	DetailedExitCode bool
	IgnoreUncovered  bool
	IntentProvided   bool
	ExitCode         int
}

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

// RenderReport renders a report using default table/JSON options.
func RenderReport(w io.Writer, format Format, command string, rep *plan.Report) error {
	if rep == nil {
		return fmt.Errorf("cannot render nil report")
	}
	return RenderReportWithOptions(w, format, command, rep, RenderOptions{
		IntentProvided: true,
		ExitCode:       rep.ExitCode(command, false, false),
	})
}

// RenderReportWithOptions renders a report in JSON or human-readable table format.
func RenderReportWithOptions(w io.Writer, format Format, command string, rep *plan.Report, opts RenderOptions) error {
	if rep == nil {
		return fmt.Errorf("cannot render nil report")
	}
	if format == FormatJSON {
		enc := json.NewEncoder(w)
		enc.SetIndent("", "  ")
		enc.SetEscapeHTML(false)
		return enc.Encode(rep)
	}
	return renderTable(w, command, rep, opts)
}

type ansiStyler struct {
	enabled bool
}

func (s ansiStyler) wrap(code, text string) string {
	if !s.enabled || text == "" {
		return text
	}
	return "\x1b[" + code + "m" + text + "\x1b[0m"
}

func (s ansiStyler) bold(t string) string   { return s.wrap("1", t) }
func (s ansiStyler) dim(t string) string    { return s.wrap("2", t) }
func (s ansiStyler) red(t string) string    { return s.wrap("31", t) }
func (s ansiStyler) green(t string) string  { return s.wrap("32", t) }
func (s ansiStyler) yellow(t string) string { return s.wrap("33", t) }

func shouldUseColor(w io.Writer, opts RenderOptions) bool {
	if opts.NoColor {
		return false
	}
	if os.Getenv("NO_COLOR") != "" {
		return false
	}
	if opts.Color != nil {
		return *opts.Color
	}
	if strings.EqualFold(strings.TrimSpace(os.Getenv("TERM")), "dumb") {
		return false
	}
	return supportsTerminalColor(w)
}

type dhcpMappingRow struct {
	Segment     string `json:"segment"`
	Interface   string `json:"interface"`
	Server      string `json:"server"`
	AddressPool string `json:"address_pool"`
}

func parseDHCPMappings(raw any) ([]dhcpMappingRow, bool) {
	if raw == nil {
		return nil, false
	}
	b, err := json.Marshal(raw)
	if err != nil {
		return nil, false
	}
	var rows []dhcpMappingRow
	if err := json.Unmarshal(b, &rows); err != nil || len(rows) == 0 {
		return nil, false
	}
	return rows, true
}

func renderTable(w io.Writer, command string, rep *plan.Report, opts RenderOptions) error {
	st := ansiStyler{enabled: shouldUseColor(w, opts)}

	isClean := len(rep.Actions) == 0 && len(rep.AuditErrors) == 0
	effectiveUncovered := len(rep.UncoveredIntent)
	if opts.IgnoreUncovered {
		effectiveUncovered = 0
	}
	isDriftClean := isClean && effectiveUncovered == 0

	// Filter out the coverage pseudo-slice from the main slice table.
	displaySlices := make([]plan.SliceResult, 0, len(rep.Slices))
	var totalOwned, totalUnmanaged, totalDynamic int
	for _, s := range rep.Slices {
		if s.Slice == "coverage" {
			continue
		}
		displaySlices = append(displaySlices, s)
		totalOwned += s.Inventory.Owned
		totalUnmanaged += s.Inventory.Unmanaged
		totalDynamic += s.Inventory.Dynamic
	}

	// 1. Header & subcommand-specific framing.
	fmt.Fprintf(w, "%s - %s (RouterOS %s)\n",
		st.bold("routerctl "+command),
		rep.Fingerprint.RouterIdentity,
		rep.Fingerprint.RouterOSVersion,
	)

	switch command {
	case "drift":
		fmt.Fprintf(w, "%s\n", formatDriftStatus(st, rep, opts))
		if opts.Verbose {
			fmt.Fprintf(w, "%s\n", st.dim(fmt.Sprintf("Plan Format: %s | Tool: %s | Intent SHA256: %s",
				rep.Fingerprint.PlanFormatVersion,
				rep.Fingerprint.ToolVersion,
				shortHash(rep.Fingerprint.IntentSHA256),
			)))
		}
	case "inspect":
		if !opts.IntentProvided {
			fmt.Fprintf(w, "%s\n", st.dim(`Mode: live router inventory (no intent file; ownership prefix "managed:")`))
			fmt.Fprintf(w, "Inventory: %d owned, %d unmanaged, %d dynamic\n", totalOwned, totalUnmanaged, totalDynamic)
			if opts.Verbose {
				fmt.Fprintf(w, "%s\n", st.dim(fmt.Sprintf("Plan Format: %s | Tool: %s",
					rep.Fingerprint.PlanFormatVersion,
					rep.Fingerprint.ToolVersion,
				)))
			}
		} else {
			fmt.Fprintf(w, "Inventory: %d owned, %d unmanaged, %d dynamic\n", totalOwned, totalUnmanaged, totalDynamic)
			if opts.Verbose {
				fmt.Fprintf(w, "%s\n", st.dim(fmt.Sprintf("Plan Format: %s | Tool: %s | Intent SHA256: %s",
					rep.Fingerprint.PlanFormatVersion,
					rep.Fingerprint.ToolVersion,
					shortHash(rep.Fingerprint.IntentSHA256),
				)))
			}
		}
	default: // plan
		fmt.Fprintf(w, "%s\n", st.dim(fmt.Sprintf("Plan Format: %s | Tool: %s | Intent SHA256: %s",
			rep.Fingerprint.PlanFormatVersion,
			rep.Fingerprint.ToolVersion,
			shortHash(rep.Fingerprint.IntentSHA256),
		)))
	}

	// 2. Main slice table (no coverage pseudo-row; DIGEST shown only with --verbose).
	if len(displaySlices) > 0 {
		fmt.Fprintln(w)
		tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		switch {
		case command == "inspect" && !opts.IntentProvided:
			if opts.Verbose {
				fmt.Fprintln(tw, "SLICE\tOWNED\tUNMANAGED\tDYNAMIC\tDIGEST")
			} else {
				fmt.Fprintln(tw, "SLICE\tOWNED\tUNMANAGED\tDYNAMIC")
			}
			for _, s := range displaySlices {
				if opts.Verbose {
					fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%s\n",
						s.Slice, s.Inventory.Owned, s.Inventory.Unmanaged, s.Inventory.Dynamic,
						shortHash(rep.Fingerprint.SliceDigests[s.Slice]),
					)
				} else {
					fmt.Fprintf(tw, "%s\t%d\t%d\t%d\n",
						s.Slice, s.Inventory.Owned, s.Inventory.Unmanaged, s.Inventory.Dynamic,
					)
				}
			}
		default:
			actionCol := "ACTIONS"
			if command == "inspect" {
				actionCol = "DIFFS"
			}
			if opts.Verbose {
				fmt.Fprintf(tw, "SLICE\tOWNED\tUNMANAGED\tDYNAMIC\t%s\tAUDIT_ERR\tWARNINGS\tDIGEST\n", actionCol)
			} else {
				fmt.Fprintf(tw, "SLICE\tOWNED\tUNMANAGED\tDYNAMIC\t%s\tAUDIT_ERR\tWARNINGS\n", actionCol)
			}
			for _, s := range displaySlices {
				if opts.Verbose {
					fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\t%s\n",
						s.Slice,
						s.Inventory.Owned,
						s.Inventory.Unmanaged,
						s.Inventory.Dynamic,
						len(s.Actions),
						len(s.AuditErrors),
						len(s.Warnings),
						shortHash(rep.Fingerprint.SliceDigests[s.Slice]),
					)
				} else {
					fmt.Fprintf(tw, "%s\t%d\t%d\t%d\t%d\t%d\t%d\n",
						s.Slice,
						s.Inventory.Owned,
						s.Inventory.Unmanaged,
						s.Inventory.Dynamic,
						len(s.Actions),
						len(s.AuditErrors),
						len(s.Warnings),
					)
				}
			}
		}
		if err := tw.Flush(); err != nil {
			return err
		}
	}

	// 3. Slice details: human-readable DHCP Server Mapping & Kid Control runtime note.
	// On clean drift runs without --verbose, keep output concise and omit details.
	showSliceDetails := command != "drift" || !isDriftClean || opts.Verbose
	if showSliceDetails {
		for _, s := range displaySlices {
			if len(s.Inventory.Details) == 0 {
				continue
			}
			if s.Slice == "dhcp" {
				if raw, ok := s.Inventory.Details["server_mapping"]; ok {
					if rows, ok := parseDHCPMappings(raw); ok {
						fmt.Fprintf(w, "\n%s\n", st.bold("DHCP Server Mapping:"))
						mtw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
						for _, m := range rows {
							poolSuffix := ""
							if m.AddressPool != "" {
								poolSuffix = fmt.Sprintf(" [%s]", m.AddressPool)
							}
							if m.Segment != "" {
								fmt.Fprintf(mtw, "  %s\t(%s) -> %s%s\n", m.Segment, m.Interface, m.Server, poolSuffix)
							} else {
								fmt.Fprintf(mtw, "  %s\t-> %s%s\n", m.Interface, m.Server, poolSuffix)
							}
						}
						if err := mtw.Flush(); err != nil {
							return err
						}
					}
				}
			}
			if s.Slice == "kid-control" {
				if paused, ok := s.Inventory.Details["profile_paused"].(bool); ok && paused {
					left, _ := s.Inventory.Details["profile_pause_left"].(string)
					if strings.TrimSpace(left) != "" {
						fmt.Fprintf(w, "\nKid Control Runtime: profile currently paused (active break, pause-left=%s; not drift)\n", left)
					} else {
						fmt.Fprintln(w, "\nKid Control Runtime: profile currently paused (active break; not drift)")
					}
				}
			}
		}
	}

	// 4. Planned Actions / Intent Differences.
	if len(rep.Actions) > 0 {
		heading := fmt.Sprintf("Planned Actions (%d):", len(rep.Actions))
		if command == "inspect" {
			heading = fmt.Sprintf("Intent Differences (%d):", len(rep.Actions))
		}
		fmt.Fprintf(w, "\n%s\n", st.bold(heading))
		for _, a := range rep.Actions {
			styledPrefix := st.green("+")
			switch a.Kind {
			case plan.ActionUpdate:
				styledPrefix = st.yellow("~")
			case plan.ActionDelete:
				styledPrefix = st.red("-")
			case plan.ActionMove:
				styledPrefix = st.yellow("^")
			}
			idSuffix := ""
			if a.LiveID != "" {
				idSuffix = fmt.Sprintf(" [live .id=%s]", a.LiveID)
			}
			fmt.Fprintf(w, "  %s [%s] %s %s: %s%s\n", styledPrefix, a.Slice, a.Kind, a.Key, a.Summary, idSuffix)
			for _, c := range a.Changes {
				if c.Before == "" {
					fmt.Fprintf(w, "      %s: -> %q\n", c.Field, c.After)
				} else {
					fmt.Fprintf(w, "      %s: %q -> %q\n", c.Field, c.Before, c.After)
				}
			}
		}
	} else {
		switch command {
		case "plan":
			if len(rep.AuditErrors) > 0 {
				fmt.Fprintf(w, "\n%s\n", st.red(fmt.Sprintf("Planned Actions: 0 (blocked by %s)",
					pluralize(len(rep.AuditErrors), "audit/ownership error", "audit/ownership errors"))))
			} else {
				fmt.Fprintf(w, "\n%s\n", st.green("Planned Actions: 0 (all configured slices match intent)"))
			}
		case "inspect":
			if opts.IntentProvided {
				if len(rep.AuditErrors) > 0 {
					fmt.Fprintf(w, "\n%s\n", st.red(fmt.Sprintf("Intent Alignment: blocked by %s",
						pluralize(len(rep.AuditErrors), "audit/ownership error", "audit/ownership errors"))))
				} else {
					fmt.Fprintf(w, "\n%s\n", st.green("Intent Alignment: all configured slices match intent"))
				}
			}
		case "drift":
			// Concise drift status is already rendered at the top.
		}
	}

	// 5. Audit / Ownership Errors (always expanded).
	if len(rep.AuditErrors) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.red(fmt.Sprintf("Audit / Ownership Errors (%d) [exit 3]:", len(rep.AuditErrors))))
		for _, e := range rep.AuditErrors {
			fmt.Fprintf(w, "  %s [%s] %s (%s): %s\n", st.red("!"), e.Slice, e.Code, e.Key, e.Detail)
		}
	}

	// 6. Warnings.
	if len(rep.Warnings) > 0 {
		fmt.Fprintf(w, "\n%s\n", st.yellow(fmt.Sprintf("Warnings (%d):", len(rep.Warnings))))
		for _, warn := range rep.Warnings {
			fmt.Fprintf(w, "  - [%s] %s: %s\n", warn.Slice, warn.Code, warn.Detail)
		}
	}

	// 7. Advisories (Untracked Managed Inventory & Uncovered Intent).
	collapseUntracked := !opts.Verbose && len(rep.UntrackedManaged) > 0
	collapseUncovered := !opts.Verbose && opts.IgnoreUncovered && len(rep.UncoveredIntent) > 0

	if len(rep.UntrackedManaged) > 0 && !collapseUntracked {
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Untracked Managed Inventory (%d) [advisory]:", len(rep.UntrackedManaged))))
		for _, u := range rep.UntrackedManaged {
			fmt.Fprintf(w, "  * [%s] %s %q: %s\n", u.Slice, u.Menu, u.Comment, u.Detail)
		}
	}

	if len(rep.UncoveredIntent) > 0 && !collapseUncovered {
		suffix := ""
		if opts.IgnoreUncovered {
			suffix = " [ignored]"
		}
		if opts.Verbose {
			if dig := shortHash(rep.Fingerprint.SliceDigests["coverage"]); dig != "" {
				suffix += fmt.Sprintf(" [digest=%s]", dig)
			}
		}
		fmt.Fprintf(w, "\n%s\n", st.bold(fmt.Sprintf("Uncovered Intent (%d)%s:", len(rep.UncoveredIntent), suffix)))
		for _, u := range rep.UncoveredIntent {
			fmt.Fprintf(w, "  ? %s: %s\n", u.Section, u.Reason)
		}
	}

	if collapseUntracked || collapseUncovered {
		var parts []string
		if collapseUntracked {
			parts = append(parts, pluralize(len(rep.UntrackedManaged), "untracked managed rule", "untracked managed rules"))
		}
		if collapseUncovered {
			parts = append(parts, pluralize(len(rep.UncoveredIntent), "declared uncovered item", "declared uncovered items"))
		}
		fmt.Fprintf(w, "\n%s\n", st.dim(fmt.Sprintf("Advisory: %s (re-run with --verbose to list)", strings.Join(parts, ", "))))
	}

	// 8. Exit code reason footer for exit 2 / exit 3.
	if footer := formatExitFooter(st, rep, opts); footer != "" {
		fmt.Fprintf(w, "\n%s\n", footer)
	}

	return nil
}

func formatDriftStatus(st ansiStyler, rep *plan.Report, opts RenderOptions) string {
	switch opts.ExitCode {
	case 3:
		return st.red(fmt.Sprintf("Status: AUDIT FAILURE (%s)",
			pluralize(len(rep.AuditErrors), "audit/ownership error", "audit/ownership errors")))
	case 2:
		if len(rep.Actions) > 0 {
			if len(rep.UncoveredIntent) > 0 && !opts.IgnoreUncovered {
				return st.yellow(fmt.Sprintf("Status: DRIFT DETECTED (%s, %s)",
					pluralize(len(rep.Actions), "planned action", "planned actions"),
					pluralize(len(rep.UncoveredIntent), "uncovered intent item", "uncovered intent items")))
			}
			return st.yellow(fmt.Sprintf("Status: DRIFT DETECTED (%s)",
				pluralize(len(rep.Actions), "planned action", "planned actions")))
		}
		return st.yellow(fmt.Sprintf("Status: UNCOVERED INTENT (%s, 0 planned actions)",
			pluralize(len(rep.UncoveredIntent), "uncovered intent item", "uncovered intent items")))
	default:
		if len(rep.UncoveredIntent) > 0 && opts.IgnoreUncovered {
			return st.green(fmt.Sprintf("Status: PASS (no drift; %s ignored)",
				pluralize(len(rep.UncoveredIntent), "uncovered intent item", "uncovered intent items")))
		}
		return st.green("Status: PASS (no drift detected)")
	}
}

func formatExitFooter(st ansiStyler, rep *plan.Report, opts RenderOptions) string {
	switch opts.ExitCode {
	case 3:
		msg := fmt.Sprintf("Exit 3: %s",
			pluralize(len(rep.AuditErrors), "audit/ownership error", "audit/ownership errors"))
		if len(rep.Actions) > 0 {
			msg += fmt.Sprintf(", %s", pluralize(len(rep.Actions), "planned action", "planned actions"))
		}
		msg += " (fail-closed; cannot be suppressed by --ignore-uncovered)"
		return st.red(msg)
	case 2:
		actStr := pluralize(len(rep.Actions), "planned action", "planned actions")
		if len(rep.UncoveredIntent) > 0 && !opts.IgnoreUncovered {
			uncStr := pluralize(len(rep.UncoveredIntent), "uncovered intent item", "uncovered intent items")
			if len(rep.Actions) == 0 {
				return st.yellow(fmt.Sprintf("Exit 2: %s, %s (pass --ignore-uncovered to ignore declared uncovered intent)", actStr, uncStr))
			}
			return st.yellow(fmt.Sprintf("Exit 2: %s, %s (pass --ignore-uncovered to suppress uncovered-intent gating)", actStr, uncStr))
		}
		if len(rep.UncoveredIntent) > 0 && opts.IgnoreUncovered {
			uncStr := pluralize(len(rep.UncoveredIntent), "uncovered intent item", "uncovered intent items")
			return st.yellow(fmt.Sprintf("Exit 2: %s (%s ignored via --ignore-uncovered)", actStr, uncStr))
		}
		return st.yellow(fmt.Sprintf("Exit 2: %s, 0 uncovered intent items", actStr))
	default:
		return ""
	}
}

func pluralize(n int, singular, plural string) string {
	if n == 1 {
		return fmt.Sprintf("1 %s", singular)
	}
	return fmt.Sprintf("%d %s", n, plural)
}

func shortHash(h string) string {
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
