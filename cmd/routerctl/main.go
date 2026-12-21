package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"
	"time"

	"github.com/profemzy/routerctl/internal/config"
	"github.com/profemzy/routerctl/internal/intent"
	"github.com/profemzy/routerctl/internal/output"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/slices"
	"github.com/profemzy/routerctl/internal/snapshot"
	"github.com/profemzy/routerctl/internal/sshros"
)

// version can be overridden at build time with -ldflags "-X main.version=v0.1.0".
var version = "v0.1.0-dev"

type stringList []string

func (s *stringList) String() string { return strings.Join(*s, ",") }
func (s *stringList) Set(v string) error {
	*s = append(*s, v)
	return nil
}

type dialFunc func(ctx context.Context, cfg config.ConnectionConfig, opts ...sshros.Option) (sshros.Reader, error)

func defaultDial(ctx context.Context, cfg config.ConnectionConfig, opts ...sshros.Option) (sshros.Reader, error) {
	return sshros.Dial(ctx, cfg, opts...)
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr))
}

func run(args []string, stdout, stderr io.Writer) int {
	return runWithDialer(args, stdout, stderr, defaultDial)
}

func runWithDialer(args []string, stdout, stderr io.Writer, dial dialFunc) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	sub := args[0]
	switch sub {
	case "-h", "--help", "help":
		printUsage(stdout)
		return 0
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdout, stderr)
	case "inspect", "plan", "drift":
		return runRemote(sub, args[1:], stdout, stderr, dial)
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", sub)
		printUsage(stderr)
		return 1
	}
}

func toolVersion() string {
	if version != "v0.1.0-dev" {
		return version
	}
	info, ok := debug.ReadBuildInfo()
	if !ok {
		return version
	}
	var rev string
	var dirty bool
	for _, s := range info.Settings {
		switch s.Key {
		case "vcs.revision":
			rev = s.Value
		case "vcs.modified":
			dirty = s.Value == "true"
		}
	}
	if rev == "" {
		return version
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if dirty {
		return fmt.Sprintf("%s+%s-dirty", version, rev)
	}
	return fmt.Sprintf("%s+%s", version, rev)
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(stderr)
	formatRaw := "table"
	fs.StringVar(&formatRaw, "format", "table", "Output format: table|json")
	fs.StringVar(&formatRaw, "o", "table", "Output format: table|json")
	if err := fs.Parse(args); err != nil {
		return 1
	}
	format, err := output.ParseFormat(formatRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	ver := toolVersion()
	if format == output.FormatJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]string{
			"version":             ver,
			"go_version":          runtime.Version(),
			"plan_format_version": plan.FormatVersion,
		})
		return 0
	}
	fmt.Fprintf(stdout, "routerctl %s (%s, plan format %s)\n", ver, runtime.Version(), plan.FormatVersion)
	return 0
}

func runValidate(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	var cfgPath, intentPath, formatRaw string
	fs.StringVar(&cfgPath, "config", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&cfgPath, "c", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&intentPath, "intent", "", "Path to desired-state YAML or JSON file")
	fs.StringVar(&intentPath, "file", "", "Alias for --intent")
	fs.StringVar(&intentPath, "f", "", "Alias for --intent")
	fs.StringVar(&formatRaw, "format", "table", "Output format: table|json")
	fs.StringVar(&formatRaw, "o", "table", "Output format: table|json")

	if err := fs.Parse(args); err != nil {
		return 1
	}
	format, err := output.ParseFormat(formatRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	if intentPath == "" && cfgPath != "" {
		cfg, err := config.LoadFile(cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		intentPath = cfg.IntentPath
	}
	if intentPath == "" {
		intentPath = "routerctl.yaml"
	}

	doc, err := intent.Load(intentPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	problems := doc.Validate()
	if format == output.FormatJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"intent":   intentPath,
			"valid":    len(problems) == 0,
			"problems": problems,
		})
		if len(problems) > 0 {
			return 1
		}
		return 0
	}

	if len(problems) > 0 {
		fmt.Fprintf(stderr, "intent validation failed (%d problems) for %s:\n", len(problems), intentPath)
		for _, p := range problems {
			fmt.Fprintf(stderr, "  - %s\n", p)
		}
		return 1
	}
	fmt.Fprintf(stdout, "intent valid: %s (prefix=%q, declared_uncovered=%d)\n",
		intentPath, doc.CommentPrefix(), len(doc.DeclaredUncovered))
	return 0
}

func runRemote(sub string, args []string, stdout, stderr io.Writer, dial dialFunc) int {
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	fs.SetOutput(stderr)

	var (
		cfgPath          string
		intentPath       string
		host             string
		port             int
		user             string
		keyFile          string
		knownHosts       string
		formatRaw        string
		timeoutRaw       string
		outPath          string
		detailedExitCode bool
		ignoreUncovered  bool
		onlySlices       stringList
		excludeSlices    stringList
	)

	fs.StringVar(&cfgPath, "config", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&cfgPath, "c", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&intentPath, "intent", "", "Path to desired-state YAML or JSON file")
	fs.StringVar(&intentPath, "file", "", "Alias for --intent")
	fs.StringVar(&intentPath, "f", "", "Alias for --intent")
	fs.StringVar(&host, "host", "", "RouterOS SSH host")
	fs.IntVar(&port, "port", 0, "RouterOS SSH port (default 22)")
	fs.StringVar(&user, "user", "", "RouterOS SSH user (default admin)")
	fs.StringVar(&keyFile, "key-file", "", "SSH private key path (default ~/.ssh/id_ed25519)")
	fs.StringVar(&knownHosts, "known-hosts", "", "SSH known_hosts path (default ~/.ssh/known_hosts)")
	fs.StringVar(&formatRaw, "format", "table", "Output format: table|json")
	fs.StringVar(&formatRaw, "o", "table", "Output format: table|json")
	fs.StringVar(&timeoutRaw, "timeout", "", "Per-menu command timeout (e.g. 15s)")
	fs.Var(&onlySlices, "only", "Comma-separated or repeated slice names to include")
	fs.Var(&excludeSlices, "exclude", "Comma-separated or repeated slice names to exclude")

	if sub == "plan" {
		fs.BoolVar(&detailedExitCode, "detailed-exitcode", false, "Return exit 2 when planned actions or uncovered intent exist")
		fs.StringVar(&outPath, "out", "", "Write JSON plan report to file")
		fs.BoolVar(&ignoreUncovered, "ignore-uncovered", false, "Do not treat uncovered intent as exit 2 under --detailed-exitcode")
	}
	if sub == "drift" {
		fs.BoolVar(&ignoreUncovered, "ignore-uncovered", false, "Do not treat uncovered intent as drift (exit 2)")
	}

	if err := fs.Parse(args); err != nil {
		return 1
	}

	format, err := output.ParseFormat(formatRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	selectedAnalyzers, err := slices.Select(onlySlices, excludeSlices)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if sub == "drift" || sub == "plan" {
		selectedAnalyzers = slices.EnsureCoverage(selectedAnalyzers)
	}

	cfg := config.Default()
	if cfgPath != "" {
		cfg, err = config.LoadFile(cfgPath)
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
	}
	if host != "" {
		cfg.Host = host
	}
	if port != 0 {
		cfg.Port = port
	}
	if user != "" {
		cfg.User = user
	}
	if keyFile != "" {
		cfg.KeyFile = keyFile
	}
	if knownHosts != "" {
		cfg.KnownHosts = knownHosts
	}
	if intentPath != "" {
		cfg.IntentPath = intentPath
	}
	if cfg.IntentPath == "" {
		cfg.IntentPath = "routerctl.yaml"
	}
	if timeoutRaw != "" {
		d, err := time.ParseDuration(timeoutRaw)
		if err != nil || d <= 0 {
			fmt.Fprintf(stderr, "error: invalid --timeout %q\n", timeoutRaw)
			return 1
		}
		cfg.CommandTimeout = d
	}
	cfg.ExpandPaths("")

	doc, err := intent.Load(cfg.IntentPath)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	if problems := doc.Validate(); len(problems) > 0 {
		fmt.Fprintf(stderr, "error: intent validation failed (%d problems):\n", len(problems))
		for _, p := range problems {
			fmt.Fprintf(stderr, "  - %s\n", p)
		}
		return 1
	}

	ctx := context.Background()
	client, err := dial(ctx, cfg, sshros.WithWarnLogger(func(f string, a ...any) {
		fmt.Fprintf(stderr, "warn: "+f+"\n", a...)
	}))
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	defer client.Close()

	snap, err := snapshot.Capture(ctx, client)
	if err != nil {
		fmt.Fprintf(stderr, "error: snapshot capture failed: %v\n", err)
		return 1
	}

	results := make([]plan.SliceResult, 0, len(selectedAnalyzers))
	for _, analyzer := range selectedAnalyzers {
		results = append(results, analyzer.Analyze(snap, doc))
	}

	rep, err := plan.Assemble(toolVersion(), snap.Identity.Name, snap.Resource.Version, doc, results)
	if err != nil {
		fmt.Fprintf(stderr, "error: assemble report: %v\n", err)
		return 1
	}

	if outPath != "" {
		b, err := json.MarshalIndent(rep, "", "  ")
		if err != nil {
			fmt.Fprintf(stderr, "error: marshal plan file: %v\n", err)
			return 1
		}
		if err := os.WriteFile(outPath, append(b, '\n'), 0o600); err != nil {
			fmt.Fprintf(stderr, "error: write plan file %s: %v\n", outPath, err)
			return 1
		}
	}

	if err := output.RenderReport(stdout, format, sub, rep); err != nil {
		fmt.Fprintf(stderr, "error: render report: %v\n", err)
		return 1
	}

	return rep.ExitCode(sub, detailedExitCode, ignoreUncovered)
}

func printUsage(w io.Writer) {
	fmt.Fprintln(w, `routerctl - read-only declarative inspection, planning, and drift detection for MikroTik RouterOS 7.13+

Usage:
  routerctl validate -f routerctl.yaml [-o table|json]
  routerctl inspect  -f routerctl.yaml --host <ip> [-o table|json]
  routerctl plan     -f routerctl.yaml --host <ip> [--detailed-exitcode] [--ignore-uncovered] [--out plan.json] [-o table|json]
  routerctl drift    -f routerctl.yaml --host <ip> [--ignore-uncovered] [-o table|json]
  routerctl version  [-o table|json]

Exit codes (precedence 1 > 3 > 2 > 0):
  0  Clean / success
  1  Operational, validation, SSH transport, or JSON decode error
  2  Drift or uncovered intent detected (drift, or plan with --detailed-exitcode)
  3  Ownership collision, ambiguity, anchor failure, or security audit failure`)
}
