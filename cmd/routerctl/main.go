package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"runtime/debug"
	"strings"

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
	return runWithIO(args, os.Stdin, stdout, stderr, defaultDial)
}

func runWithDialer(args []string, stdout, stderr io.Writer, dial dialFunc) int {
	return runWithIO(args, os.Stdin, stdout, stderr, dial)
}

func runWithIO(args []string, stdin io.Reader, stdout, stderr io.Writer, dial dialFunc) int {
	if len(args) == 0 {
		printUsage(stderr)
		return 1
	}

	sub := args[0]
	switch sub {
	case "-h", "--help":
		printUsage(stdout)
		return 0
	case "help":
		return runHelp(args[1:], stdout, stderr)
	case "version":
		return runVersion(args[1:], stdout, stderr)
	case "validate":
		return runValidate(args[1:], stdin, stdout, stderr)
	case "inspect", "plan", "drift":
		return runRemote(sub, args[1:], stdin, stdout, stderr, dial)
	default:
		if strings.HasPrefix(sub, "-") {
			fmt.Fprintf(stderr, "error: flag %q must appear after a subcommand (e.g. routerctl drift --host <ip> ...)\n\n", sub)
		} else {
			fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", sub)
		}
		printUsage(stderr)
		return 1
	}
}

func runHelp(args []string, stdout, stderr io.Writer) int {
	if len(args) == 0 {
		printUsage(stdout)
		return 0
	}
	switch args[0] {
	case "help", "-h", "--help":
		printUsage(stdout)
		return 0
	case "validate":
		printValidateUsage(stdout)
		return 0
	case "inspect", "plan", "drift":
		printRemoteUsage(stdout, args[0])
		return 0
	case "version":
		printVersionUsage(stdout)
		return 0
	default:
		fmt.Fprintf(stderr, "error: unknown subcommand %q\n\n", args[0])
		printUsage(stderr)
		return 1
	}
}

func toolVersion() string {
	info, ok := debug.ReadBuildInfo()
	if !ok {
		info = nil
	}
	return resolveVersion(version, info)
}

func resolveVersion(ldflagsVersion string, info *debug.BuildInfo) string {
	base := strings.TrimSpace(ldflagsVersion)
	if base != "" && base != "dev" && base != "v0.1.0-dev" {
		return base
	}
	if base == "" {
		base = "v0.1.0-dev"
	}
	if info == nil {
		return base
	}
	if mainVer := strings.TrimSpace(info.Main.Version); mainVer != "" && mainVer != "(devel)" {
		return mainVer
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
		return base
	}
	if len(rev) > 12 {
		rev = rev[:12]
	}
	if dirty {
		return fmt.Sprintf("%s+%s-dirty", base, rev)
	}
	return fmt.Sprintf("%s+%s", base, rev)
}

func runVersion(args []string, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("version", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	formatRaw := "table"
	fs.StringVar(&formatRaw, "format", "table", "Output format: table|json")
	fs.StringVar(&formatRaw, "o", "table", "Output format: table|json")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printVersionUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n\n", err)
		printVersionUsage(stderr)
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument(s): %s\n\n", strings.Join(fs.Args(), " "))
		printVersionUsage(stderr)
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
		if err := enc.Encode(map[string]string{
			"version":             ver,
			"go_version":          runtime.Version(),
			"plan_format_version": plan.FormatVersion,
		}); err != nil {
			fmt.Fprintf(stderr, "error: encode version JSON: %v\n", err)
			return 1
		}
		return 0
	}
	fmt.Fprintf(stdout, "routerctl %s (%s, plan format %s)\n", ver, runtime.Version(), plan.FormatVersion)
	return 0
}

func runValidate(args []string, stdin io.Reader, stdout, stderr io.Writer) int {
	fs := flag.NewFlagSet("validate", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var cfgPath, intentPath, formatRaw string
	fs.StringVar(&cfgPath, "config", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&cfgPath, "c", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&intentPath, "intent", "", "Path to desired-state YAML or JSON file (or - for stdin)")
	fs.StringVar(&intentPath, "file", "", "Alias for --intent")
	fs.StringVar(&intentPath, "f", "", "Alias for --intent")
	fs.StringVar(&formatRaw, "format", "table", "Output format: table|json")
	fs.StringVar(&formatRaw, "o", "table", "Output format: table|json")

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printValidateUsage(stdout)
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n\n", err)
		printValidateUsage(stderr)
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument(s): %s (use -f/--intent to pass the intent file; flags must follow the subcommand)\n\n", strings.Join(fs.Args(), " "))
		printValidateUsage(stderr)
		return 1
	}
	format, err := output.ParseFormat(formatRaw)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}

	setFlags := visitedFlags(fs)
	var resolvedIntent string
	if (setFlags["intent"] || setFlags["file"] || setFlags["f"]) && !(setFlags["config"] || setFlags["c"]) {
		trimmed := strings.TrimSpace(intentPath)
		if trimmed == "" {
			fmt.Fprintf(stderr, "error: invalid --intent: path must not be empty (use \"-\" for stdin)\n")
			return 1
		}
		resolvedIntent = config.ExpandIntentPath(trimmed)
	} else {
		resolved, err := config.Resolve(config.Overrides{
			ConfigPath: cfgPath,
			ConfigSet:  setFlags["config"] || setFlags["c"],
			IntentPath: intentPath,
			IntentSet:  setFlags["intent"] || setFlags["file"] || setFlags["f"],
		})
		if err != nil {
			fmt.Fprintf(stderr, "error: %v\n", err)
			return 1
		}
		resolvedIntent = resolved.Config.IntentPath
	}
	if resolvedIntent == "" {
		resolvedIntent = config.DefaultIntentFile
	}

	doc, err := loadIntent(resolvedIntent, stdin)
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	problems := doc.Validate()
	if problems == nil {
		problems = []string{}
	}
	if format == output.FormatJSON {
		enc := json.NewEncoder(stdout)
		enc.SetIndent("", "  ")
		if err := enc.Encode(map[string]any{
			"intent":   resolvedIntent,
			"valid":    len(problems) == 0,
			"problems": problems,
		}); err != nil {
			fmt.Fprintf(stderr, "error: encode validation JSON: %v\n", err)
			return 1
		}
		if len(problems) > 0 {
			return 1
		}
		return 0
	}

	if len(problems) > 0 {
		fmt.Fprintf(stderr, "intent validation failed (%d problems) for %s:\n", len(problems), resolvedIntent)
		for _, p := range problems {
			fmt.Fprintf(stderr, "  - %s\n", p)
		}
		return 1
	}
	fmt.Fprintf(stdout, "intent valid: %s (prefix=%q, declared_uncovered=%d)\n",
		resolvedIntent, doc.CommentPrefix(), len(doc.DeclaredUncovered))
	return 0
}

func runRemote(sub string, args []string, stdin io.Reader, stdout, stderr io.Writer, dial dialFunc) int {
	fs := flag.NewFlagSet(sub, flag.ContinueOnError)
	fs.SetOutput(io.Discard)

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
		verbose          bool
		noColor          bool
		onlySlices       stringList
		excludeSlices    stringList
	)

	validSliceList := strings.Join(slices.ValidNames(), ", ")
	fs.StringVar(&cfgPath, "config", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&cfgPath, "c", "", "Path to routerctl JSON connection config file")
	fs.StringVar(&intentPath, "intent", "", "Path to desired-state YAML or JSON file (or - for stdin)")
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
	fs.BoolVar(&verbose, "verbose", false, "Show expanded details in table output")
	fs.BoolVar(&verbose, "v", false, "Alias for --verbose")
	fs.BoolVar(&noColor, "no-color", false, "Disable ANSI colors in table output")
	fs.Var(&onlySlices, "only", fmt.Sprintf("Comma-separated or repeated slice names to include (valid: %s)", validSliceList))
	fs.Var(&excludeSlices, "exclude", fmt.Sprintf("Comma-separated or repeated slice names to exclude (valid: %s)", validSliceList))

	if sub == "plan" {
		fs.BoolVar(&detailedExitCode, "detailed-exitcode", false, "Return exit 2 when planned actions or uncovered intent exist")
		fs.StringVar(&outPath, "out", "", "Write JSON plan report to file")
		fs.BoolVar(&ignoreUncovered, "ignore-uncovered", false, "Do not treat uncovered intent as exit 2 under --detailed-exitcode")
	}
	if sub == "drift" {
		fs.BoolVar(&ignoreUncovered, "ignore-uncovered", false, "Do not treat uncovered intent as drift (exit 2)")
	}

	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			printRemoteUsage(stdout, sub)
			return 0
		}
		fmt.Fprintf(stderr, "error: %v\n\n", err)
		printRemoteUsage(stderr, sub)
		return 1
	}
	if fs.NArg() > 0 {
		fmt.Fprintf(stderr, "error: unexpected argument(s): %s (flags must follow the subcommand; use -f/--intent for the intent file)\n\n", strings.Join(fs.Args(), " "))
		printRemoteUsage(stderr, sub)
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

	setFlags := visitedFlags(fs)
	resolved, err := config.Resolve(config.Overrides{
		ConfigPath:    cfgPath,
		ConfigSet:     setFlags["config"] || setFlags["c"],
		IntentPath:    intentPath,
		IntentSet:     setFlags["intent"] || setFlags["file"] || setFlags["f"],
		Host:          host,
		HostSet:       setFlags["host"],
		Port:          port,
		PortSet:       setFlags["port"],
		User:          user,
		UserSet:       setFlags["user"],
		KeyFile:       keyFile,
		KeyFileSet:    setFlags["key-file"],
		KnownHosts:    knownHosts,
		KnownHostsSet: setFlags["known-hosts"],
		TimeoutRaw:    timeoutRaw,
		TimeoutSet:    setFlags["timeout"],
	})
	if err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
		return 1
	}
	cfg := resolved.Config

	var doc *intent.Intent
	intentProvided := false

	if sub == "inspect" && resolved.IntentSource == "" {
		// Allow inspect without an intent file; if ./routerctl.yaml exists, use it automatically.
		if info, statErr := os.Stat(config.DefaultIntentFile); statErr == nil && !info.IsDir() {
			cfg.IntentPath = config.DefaultIntentFile
			intentProvided = true
		}
	} else {
		if cfg.IntentPath == "" {
			cfg.IntentPath = config.DefaultIntentFile
		}
		intentProvided = true
	}

	if intentProvided {
		doc, err = loadIntent(cfg.IntentPath, stdin)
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
	}

	if err := cfg.ValidateForSSH(); err != nil {
		fmt.Fprintf(stderr, "error: %v\n", err)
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

	var results []plan.SliceResult
	var desiredForHash any
	if intentProvided {
		results = make([]plan.SliceResult, 0, len(selectedAnalyzers))
		for _, analyzer := range selectedAnalyzers {
			results = append(results, analyzer.Analyze(snap, doc))
		}
		desiredForHash = doc
	} else {
		results = slices.InspectLive(snap, selectedAnalyzers, "")
		desiredForHash = struct{}{}
	}

	rep, err := plan.Assemble(toolVersion(), snap.Identity.Name, snap.Resource.Version, desiredForHash, results)
	if err != nil {
		fmt.Fprintf(stderr, "error: assemble report: %v\n", err)
		return 1
	}
	if !intentProvided {
		rep.Fingerprint.IntentSHA256 = ""
	}

	if outPath != "" {
		expandedOut := config.ExpandHomePath(outPath)
		var outBuf bytes.Buffer
		if err := output.RenderReportWithOptions(&outBuf, output.FormatJSON, sub, rep, output.RenderOptions{}); err != nil {
			fmt.Fprintf(stderr, "error: marshal plan file: %v\n", err)
			return 1
		}
		if err := os.WriteFile(expandedOut, outBuf.Bytes(), 0o600); err != nil {
			fmt.Fprintf(stderr, "error: write plan file %s: %v\n", expandedOut, err)
			return 1
		}
	}

	exitCode := rep.ExitCode(sub, detailedExitCode, ignoreUncovered)
	renderOpts := output.RenderOptions{
		Verbose:          verbose,
		NoColor:          noColor,
		DetailedExitCode: detailedExitCode,
		IgnoreUncovered:  ignoreUncovered,
		IntentProvided:   intentProvided,
		ExitCode:         exitCode,
	}
	if err := output.RenderReportWithOptions(stdout, format, sub, rep, renderOpts); err != nil {
		fmt.Fprintf(stderr, "error: render report: %v\n", err)
		return 1
	}

	return exitCode
}

func loadIntent(path string, stdin io.Reader) (*intent.Intent, error) {
	if path == "-" {
		return intent.LoadReader(stdin)
	}
	return intent.Load(path)
}

func visitedFlags(fs *flag.FlagSet) map[string]bool {
	visited := make(map[string]bool)
	fs.Visit(func(f *flag.Flag) {
		visited[f.Name] = true
	})
	return visited
}

func printUsage(w io.Writer) {
	fmt.Fprintf(w, `routerctl - read-only declarative inspection, planning, and drift detection for MikroTik RouterOS 7.13+

Usage:
  routerctl validate [-f <path|->] [-c <config.json>] [-o table|json]
  routerctl inspect  [-f <path|->] --host <ip> [-v|--verbose] [--no-color] [-o table|json]
  routerctl plan     [-f <path|->] --host <ip> [--detailed-exitcode] [--ignore-uncovered] [--out <plan.json>] [-v|--verbose] [--no-color] [-o table|json]
  routerctl drift    [-f <path|->] --host <ip> [--ignore-uncovered] [-v|--verbose] [--no-color] [-o table|json]
  routerctl version  [-o table|json]
  routerctl help     [subcommand]

Note:
  Flags must follow the subcommand. Run "routerctl <subcommand> --help" for full subcommand flags.
  Pass -f - / --intent - to read YAML or JSON intent from stdin.

Environment variables (precedence: CLI flags > env vars > config file > built-in defaults):
  ROUTERCTL_CONFIG       Path to JSON connection config file
  ROUTERCTL_INTENT       Path to YAML/JSON intent file (or "-" for stdin)
  ROUTERCTL_HOST         RouterOS SSH host or IP
  ROUTERCTL_USER         RouterOS SSH username (default: admin)
  ROUTERCTL_PORT         RouterOS SSH port (default: 22)
  ROUTERCTL_KEY_FILE     SSH private key path (default: ~/.ssh/id_ed25519)
  ROUTERCTL_KNOWN_HOSTS  SSH known_hosts path (default: ~/.ssh/known_hosts)
  ROUTERCTL_TIMEOUT      Per-menu SSH command timeout (default: 15s)
  NO_COLOR               Disable ANSI colors in table output when non-empty

%s

Exit codes (precedence 1 > 3 > 2 > 0):
  0  Clean / success
  1  Operational, validation, SSH transport, or JSON decode error
  2  Drift or uncovered intent detected (drift, or plan with --detailed-exitcode)
  3  Ownership collision, ambiguity, anchor failure, or security audit failure
`, config.SchemaDoc())
}

func printVersionUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  routerctl version [-o|--format table|json]

Flags:
  -o, --format <table|json>   Output format: table or json (default: table)
  -h, --help                  Show this help and exit 0`)
}

func printValidateUsage(w io.Writer) {
	fmt.Fprintln(w, `Usage:
  routerctl validate [flags]

Validate a YAML or JSON desired-state intent file offline (pass -f - to read from stdin).

Flags:
  -f, --intent, --file <path|->   Path to YAML/JSON intent file, or "-" for stdin (default: routerctl.yaml, env: ROUTERCTL_INTENT)
  -c, --config <path>             Path to JSON connection config (env: ROUTERCTL_CONFIG; auto-discovers ./.routerctl.json, ~/.config/routerctl/config.json)
  -o, --format <table|json>       Output format: table or json (default: table)
  -h, --help                      Show this help and exit 0`)
}

func printRemoteUsage(w io.Writer, sub string) {
	validSlices := strings.Join(slices.ValidNames(), ", ")
	var summary string
	switch sub {
	case "inspect":
		summary = "Capture one read-only RouterOS snapshot and report live router inventory and ownership.\n  If no intent is provided (-f/--intent, ROUTERCTL_INTENT, config intent, or ./routerctl.yaml), inspect reports live inventory using prefix \"managed:\"."
	case "plan":
		summary = "Compute a deterministic read-only diff and SHA-256 plan fingerprint against desired-state intent."
	case "drift":
		summary = "Check live RouterOS state against desired-state intent; exits 2 on drift or uncovered intent, 3 on audit errors."
	}

	fmt.Fprintf(w, `Usage:
  routerctl %s [flags]

%s

Flags:
  -f, --intent, --file <path|->   Path to YAML/JSON intent file, or "-" for stdin (default: routerctl.yaml, env: ROUTERCTL_INTENT)
  -c, --config <path>             Path to JSON connection config (env: ROUTERCTL_CONFIG; auto-discovers ./.routerctl.json, ~/.config/routerctl/config.json)
      --host <host>               RouterOS SSH host or IP (env: ROUTERCTL_HOST)
      --port <port>               RouterOS SSH port (default: 22, env: ROUTERCTL_PORT)
      --user <user>               RouterOS SSH username (default: admin, env: ROUTERCTL_USER)
      --key-file <path>           SSH private key path (default: ~/.ssh/id_ed25519, env: ROUTERCTL_KEY_FILE)
      --known-hosts <path>        SSH known_hosts path (default: ~/.ssh/known_hosts, env: ROUTERCTL_KNOWN_HOSTS)
      --timeout <duration>        Per-menu SSH command timeout (default: 15s, env: ROUTERCTL_TIMEOUT)
  -o, --format <table|json>       Output format: table or json (default: table)
  -v, --verbose                   Show expanded details in table output (slice digests, advisories, DHCP mapping)
      --no-color                  Disable ANSI colors in table output (also respects NO_COLOR)
      --only <slices>             Comma-separated or repeated slice names to include
                                  Valid slices: %s
      --exclude <slices>          Comma-separated or repeated slice names to exclude
                                  Valid slices: %s
`, sub, summary, validSlices, validSlices)

	if sub == "plan" {
		fmt.Fprintln(w, `      --detailed-exitcode         Return exit 2 when planned actions or uncovered intent exist
      --ignore-uncovered          Do not treat uncovered intent as exit 2 under --detailed-exitcode
      --out <path>                Write JSON plan report to local file (mode 0600)`)
	}
	if sub == "drift" {
		fmt.Fprintln(w, `      --ignore-uncovered          Do not treat uncovered intent as drift (exit 2)`)
	}
	fmt.Fprintf(w, `  -h, --help                      Show this help and exit 0

Valid JSON config keys: %s
`, strings.Join(config.ValidConfigKeys, ", "))
}
