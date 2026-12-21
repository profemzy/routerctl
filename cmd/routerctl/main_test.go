package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime/debug"
	"strings"
	"testing"

	"github.com/profemzy/routerctl/internal/config"
	"github.com/profemzy/routerctl/internal/plan"
	"github.com/profemzy/routerctl/internal/slices"
	"github.com/profemzy/routerctl/internal/sshros"
)

type fixtureReader map[sshros.Menu][]byte

func (f fixtureReader) ReadJSON(_ context.Context, menu sshros.Menu) ([]byte, error) {
	if err := sshros.ValidateMenu(menu); err != nil {
		return nil, err
	}
	b, ok := f[menu]
	if !ok {
		return nil, fmt.Errorf("missing fixture %s", menu)
	}
	return b, nil
}
func (f fixtureReader) Close() error { return nil }

func loadFixtureDialer(t *testing.T) (string, dialFunc) {
	t.Helper()
	intentPath := filepath.Join("..", "..", "internal", "testdata", "sanitized", "intent.yaml")
	snapPath := filepath.Join("..", "..", "internal", "testdata", "sanitized", "snapshot_clean.json")
	raw, err := os.ReadFile(snapPath)
	if err != nil {
		t.Fatalf("read snapshot fixture: %v", err)
	}
	var byMenu map[string]json.RawMessage
	if err := json.Unmarshal(raw, &byMenu); err != nil {
		t.Fatalf("unmarshal snapshot fixture: %v", err)
	}
	fr := make(fixtureReader, len(byMenu))
	for k, v := range byMenu {
		fr[sshros.Menu(k)] = v
	}
	dial := func(context.Context, config.ConnectionConfig, ...sshros.Option) (sshros.Reader, error) {
		return fr, nil
	}
	return intentPath, dial
}

func isolateCLIEnv(t *testing.T) string {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("USERPROFILE", home)
	for _, k := range []string{
		config.EnvConfig,
		config.EnvIntent,
		config.EnvHost,
		config.EnvUser,
		config.EnvPort,
		config.EnvKeyFile,
		config.EnvKnownHosts,
		config.EnvTimeout,
		"NO_COLOR",
	} {
		t.Setenv(k, "")
	}
	return home
}

func TestCLIDriftAndPlanSliceFiltersPreserveUncoveredGating(t *testing.T) {
	isolateCLIEnv(t)
	intentPath, dial := loadFixtureDialer(t)

	cases := []struct {
		name     string
		args     []string
		wantExit int
		wantUnc  int
	}{
		{
			name:     "drift --only clock still exits 2 on uncovered hotspot",
			args:     []string{"drift", "-f", intentPath, "--host", "192.0.2.1", "--only", "clock", "-o", "json"},
			wantExit: 2,
			wantUnc:  1,
		},
		{
			name:     "drift --only clock --ignore-uncovered exits 0",
			args:     []string{"drift", "-f", intentPath, "--host", "192.0.2.1", "--only", "clock", "--ignore-uncovered", "-o", "json"},
			wantExit: 0,
			wantUnc:  1,
		},
		{
			name:     "drift --exclude coverage still exits 2 on uncovered hotspot",
			args:     []string{"drift", "-f", intentPath, "--host", "192.0.2.1", "--exclude", "coverage", "-o", "json"},
			wantExit: 2,
			wantUnc:  1,
		},
		{
			name:     "plan --only clock --detailed-exitcode exits 2",
			args:     []string{"plan", "-f", intentPath, "--host", "192.0.2.1", "--only", "clock", "--detailed-exitcode", "-o", "json"},
			wantExit: 2,
			wantUnc:  1,
		},
		{
			name:     "plan --only clock --detailed-exitcode --ignore-uncovered exits 0",
			args:     []string{"plan", "-f", intentPath, "--host", "192.0.2.1", "--only", "clock", "--detailed-exitcode", "--ignore-uncovered", "-o", "json"},
			wantExit: 0,
			wantUnc:  1,
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			gotExit := runWithDialer(tc.args, &stdout, &stderr, dial)
			if gotExit != tc.wantExit {
				t.Fatalf("exit code = %d, want %d (stderr=%s)", gotExit, tc.wantExit, stderr.String())
			}
			var rep plan.Report
			if err := json.Unmarshal(stdout.Bytes(), &rep); err != nil {
				t.Fatalf("decode JSON output: %v\nraw=%s", err, stdout.String())
			}
			if len(rep.UncoveredIntent) != tc.wantUnc {
				t.Fatalf("uncovered_intent count = %d, want %d (%+v)", len(rep.UncoveredIntent), tc.wantUnc, rep.UncoveredIntent)
			}
		})
	}
}

func TestCLIHelpReturnsZeroAcrossRootAndSubcommands(t *testing.T) {
	isolateCLIEnv(t)
	cases := [][]string{
		{"--help"},
		{"-h"},
		{"help"},
		{"help", "help"},
		{"help", "--help"},
		{"help", "-h"},
		{"help", "validate"},
		{"help", "inspect"},
		{"help", "plan"},
		{"help", "drift"},
		{"help", "version"},
		{"validate", "--help"},
		{"validate", "-h"},
		{"inspect", "--help"},
		{"inspect", "-h"},
		{"plan", "--help"},
		{"plan", "-h"},
		{"drift", "--help"},
		{"drift", "-h"},
		{"version", "--help"},
		{"version", "-h"},
	}

	for _, args := range cases {
		t.Run(strings.Join(args, " "), func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runWithIO(args, strings.NewReader(""), &stdout, &stderr, defaultDial)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, stderr.String())
			}
			if stdout.Len() == 0 {
				t.Fatal("expected help output on stdout")
			}
			if stderr.Len() != 0 {
				t.Fatalf("expected empty stderr on --help, got: %s", stderr.String())
			}
		})
	}

	// Root --help documents JSON config schema and env vars.
	var rootOut, rootErr bytes.Buffer
	_ = runWithIO([]string{"--help"}, strings.NewReader(""), &rootOut, &rootErr, defaultDial)
	for _, want := range []string{"ROUTERCTL_HOST", "ROUTERCTL_CONFIG", ".routerctl.json", "command_timeout", "known_hosts"} {
		if !strings.Contains(rootOut.String(), want) {
			t.Fatalf("root --help missing %q:\n%s", want, rootOut.String())
		}
	}

	// Subcommand --help lists all valid slice names in --only/--exclude and uses --long flags.
	var driftOut, driftErr bytes.Buffer
	_ = runWithIO([]string{"drift", "--help"}, strings.NewReader(""), &driftOut, &driftErr, defaultDial)
	for _, s := range slices.ValidNames() {
		if !strings.Contains(driftOut.String(), s) {
			t.Fatalf("drift --help missing valid slice %q:\n%s", s, driftOut.String())
		}
	}
	for _, want := range []string{"--host", "--only", "--exclude", "--verbose", "--no-color"} {
		if !strings.Contains(driftOut.String(), want) {
			t.Fatalf("drift --help missing standardized flag %q:\n%s", want, driftOut.String())
		}
	}
}

func TestCLIStdinReadingValidAndInvalid(t *testing.T) {
	isolateCLIEnv(t)
	intentPath, dial := loadFixtureDialer(t)
	rawYAML, err := os.ReadFile(intentPath)
	if err != nil {
		t.Fatalf("read intent fixture: %v", err)
	}

	// 1. validate -f - with valid YAML and JSON.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"valid YAML", string(rawYAML)},
		{"valid JSON", `{"schema_version":1,"clock":{"timezone":"Etc/UTC"}}`},
	} {
		t.Run("validate "+tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runWithIO([]string{"validate", "-f", "-", "-o", "json"}, strings.NewReader(tc.body), &stdout, &stderr, dial)
			if code != 0 {
				t.Fatalf("exit code = %d, want 0 (stderr=%s stdout=%s)", code, stderr.String(), stdout.String())
			}
			if !strings.Contains(stdout.String(), `"problems": []`) {
				t.Fatalf("expected empty JSON array problems:[], got:\n%s", stdout.String())
			}
		})
	}

	// 2. validate -f - with invalid YAML / JSON fails with exit 1.
	for _, tc := range []struct {
		name string
		body string
	}{
		{"invalid YAML unknown field", "schema_version: 1\nunknown_key: true\n"},
		{"invalid JSON syntax", `{"schema_version": 1, broken`},
		{"empty stdin", "   \n"},
	} {
		t.Run("validate "+tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runWithIO([]string{"validate", "-f", "-"}, strings.NewReader(tc.body), &stdout, &stderr, dial)
			if code != 1 {
				t.Fatalf("exit code = %d, want 1 (stdout=%s stderr=%s)", code, stdout.String(), stderr.String())
			}
		})
	}

	// 3. inspect, plan, drift with -f - / --intent -.
	for _, tc := range []struct {
		name     string
		args     []string
		wantExit int
	}{
		{"inspect -f -", []string{"inspect", "-f", "-", "--host", "192.0.2.1"}, 0},
		{"plan --intent -", []string{"plan", "--intent", "-", "--host", "192.0.2.1"}, 0},
		{"drift -f -", []string{"drift", "-f", "-", "--host", "192.0.2.1", "--ignore-uncovered"}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := runWithIO(tc.args, bytes.NewReader(rawYAML), &stdout, &stderr, dial)
			if code != tc.wantExit {
				t.Fatalf("exit code = %d, want %d (stderr=%s)", code, tc.wantExit, stderr.String())
			}
		})
	}
}

func TestCLIValidateJSONProblemsEmptyArrayNotNull(t *testing.T) {
	isolateCLIEnv(t)
	intentPath, dial := loadFixtureDialer(t)
	var stdout, stderr bytes.Buffer
	code := runWithIO([]string{"validate", "-f", intentPath, "-o", "json"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 0 {
		t.Fatalf("exit code = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	raw := stdout.String()
	if strings.Contains(raw, `"problems": null`) {
		t.Fatalf("expected problems: [] instead of null:\n%s", raw)
	}
	if !strings.Contains(raw, `"problems": []`) {
		t.Fatalf("expected problems: [] in JSON output:\n%s", raw)
	}
}

func TestCLIEnvPrecedenceAndAutoDiscovery(t *testing.T) {
	isolateCLIEnv(t)
	intentPath, baseDial := loadFixtureDialer(t)
	absIntent, err := filepath.Abs(intentPath)
	if err != nil {
		t.Fatal(err)
	}

	tmpDir := t.TempDir()
	localCfg := filepath.Join(tmpDir, ".routerctl.json")
	cfgJSON := fmt.Sprintf(`{"host":"192.0.2.10","port":2222,"user":"cfguser","intent":%q}`, absIntent)
	if err := os.WriteFile(localCfg, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	var captured config.ConnectionConfig
	captureDial := func(ctx context.Context, cfg config.ConnectionConfig, opts ...sshros.Option) (sshros.Reader, error) {
		captured = cfg
		return baseDial(ctx, cfg, opts...)
	}

	// Auto-discovered ./.routerctl.json supplies host, port, user, intent.
	t.Setenv(config.EnvHost, "")
	t.Setenv(config.EnvUser, "")
	t.Setenv(config.EnvPort, "")
	t.Setenv(config.EnvIntent, "")
	t.Setenv(config.EnvConfig, "")
	var stdout, stderr bytes.Buffer
	code := runWithIO([]string{"drift", "--ignore-uncovered"}, strings.NewReader(""), &stdout, &stderr, captureDial)
	if code != 0 {
		t.Fatalf("auto-discovered drift exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if captured.Host != "192.0.2.10" || captured.Port != 2222 || captured.User != "cfguser" {
		t.Fatalf("unexpected auto-discovered config: %+v", captured)
	}

	// Env vars override auto-discovered config; CLI flag overrides env var.
	t.Setenv(config.EnvHost, "192.0.2.20")
	t.Setenv(config.EnvUser, "envuser")
	t.Setenv(config.EnvPort, "2233")
	stdout.Reset()
	stderr.Reset()
	code = runWithIO([]string{"drift", "--ignore-uncovered", "--host", "192.0.2.30"}, strings.NewReader(""), &stdout, &stderr, captureDial)
	if code != 0 {
		t.Fatalf("flag+env drift exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if captured.Host != "192.0.2.30" || captured.User != "envuser" || captured.Port != 2233 {
		t.Fatalf("precedence failed: got %+v", captured)
	}
}

func TestCLIExit2FooterAndVerboseTableOutput(t *testing.T) {
	isolateCLIEnv(t)
	intentPath, dial := loadFixtureDialer(t)

	// 1. drift without --ignore-uncovered exits 2 with clear footer.
	var stdout, stderr bytes.Buffer
	code := runWithIO([]string{"drift", "-f", intentPath, "--host", "192.0.2.1"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 2 {
		t.Fatalf("drift exit = %d, want 2 (stderr=%s)", code, stderr.String())
	}
	out := stdout.String()
	if !strings.Contains(out, "Exit 2: 0 planned actions, 1 uncovered intent item (pass --ignore-uncovered to ignore declared uncovered intent)") {
		t.Fatalf("missing Exit 2 footer:\n%s", out)
	}
	if strings.Contains(out, "DIGEST") {
		t.Fatalf("DIGEST should be hidden without --verbose:\n%s", out)
	}
	if strings.Contains(out, "\ncoverage ") {
		t.Fatalf("coverage pseudo-slice row should be omitted:\n%s", out)
	}
	if !strings.Contains(out, "Advisory: 3 untracked managed rules (re-run with --verbose to list)") {
		t.Fatalf("expected collapsed untracked advisory:\n%s", out)
	}

	// 2. drift with --ignore-uncovered exits 0 and collapses both advisories.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO([]string{"drift", "-f", intentPath, "--host", "192.0.2.1", "--ignore-uncovered"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 0 {
		t.Fatalf("drift --ignore-uncovered exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	cleanOut := stdout.String()
	if strings.Contains(cleanOut, "Exit 2:") {
		t.Fatalf("unexpected Exit 2 footer on clean run:\n%s", cleanOut)
	}
	if !strings.Contains(cleanOut, "Advisory: 3 untracked managed rules, 1 declared uncovered item (re-run with --verbose to list)") {
		t.Fatalf("expected collapsed combined advisory:\n%s", cleanOut)
	}

	// 3. plan --detailed-exitcode exits 2 with footer, and --verbose expands DIGEST + advisories + human DHCP mapping.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO([]string{"plan", "-f", intentPath, "--host", "192.0.2.1", "--detailed-exitcode", "--verbose"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 2 {
		t.Fatalf("plan --detailed-exitcode exit = %d, want 2 (stderr=%s)", code, stderr.String())
	}
	verboseOut := stdout.String()
	for _, want := range []string{
		"DIGEST",
		"DHCP Server Mapping:",
		"-> dhcp-",
		"Untracked Managed Inventory (3) [advisory]:",
		"Exit 2: 0 planned actions, 1 uncovered intent item",
	} {
		if !strings.Contains(verboseOut, want) {
			t.Fatalf("verbose plan output missing %q:\n%s", want, verboseOut)
		}
	}
	if strings.Contains(verboseOut, `[{"segment"`) {
		t.Fatalf("expected human-readable DHCP mapping, got raw JSON:\n%s", verboseOut)
	}
}

func TestCLIInspectWithoutIntentFile(t *testing.T) {
	isolateCLIEnv(t)
	intentPath, dial := loadFixtureDialer(t)
	rawIntent, err := os.ReadFile(intentPath)
	if err != nil {
		t.Fatal(err)
	}
	tmpDir := t.TempDir()
	origWD, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	if err := os.Chdir(tmpDir); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.Chdir(origWD) })

	// Without ./routerctl.yaml -> live router inventory mode.
	var stdout, stderr bytes.Buffer
	code := runWithIO([]string{"inspect", "--host", "192.0.2.1"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 0 {
		t.Fatalf("inspect without -f exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	out := stdout.String()
	if strings.Contains(out, "Planned Actions: 0") {
		t.Fatalf("inspect should not say Planned Actions: 0:\n%s", out)
	}
	if !strings.Contains(out, "Mode: live router inventory") || !strings.Contains(out, "DHCP Server Mapping:") {
		t.Fatalf("inspect live inventory output missing expected sections:\n%s", out)
	}

	// When ./routerctl.yaml exists -> inspect uses it automatically.
	if err := os.WriteFile(filepath.Join(tmpDir, "routerctl.yaml"), rawIntent, 0o600); err != nil {
		t.Fatal(err)
	}
	stdout.Reset()
	stderr.Reset()
	code = runWithIO([]string{"inspect", "--host", "192.0.2.1"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 0 {
		t.Fatalf("inspect with auto ./routerctl.yaml exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	if !strings.Contains(stdout.String(), "Intent Alignment: all configured slices match intent") {
		t.Fatalf("expected intent-backed inspect output when ./routerctl.yaml exists:\n%s", stdout.String())
	}
}

func TestCLIValidateTildeExpansionEnvStdinVersionJSONAndPlanOut(t *testing.T) {
	home := isolateCLIEnv(t)
	intentPath, dial := loadFixtureDialer(t)
	rawIntent, err := os.ReadFile(intentPath)
	if err != nil {
		t.Fatal(err)
	}

	// 1. validate -f ~/my-intent.yaml expands home prefix.
	homeIntent := filepath.Join(home, "my-intent.yaml")
	if err := os.WriteFile(homeIntent, rawIntent, 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	code := runWithIO([]string{"validate", "-f", "~/my-intent.yaml"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 0 {
		t.Fatalf("validate -f ~/my-intent.yaml exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}

	// 2. ROUTERCTL_INTENT=- reads from stdin.
	t.Setenv(config.EnvIntent, "-")
	stdout.Reset()
	stderr.Reset()
	code = runWithIO([]string{"validate", "-o", "json"}, bytes.NewReader(rawIntent), &stdout, &stderr, dial)
	if code != 0 || !strings.Contains(stdout.String(), `"intent": "-"`) {
		t.Fatalf("ROUTERCTL_INTENT=- failed: code=%d stdout=%s stderr=%s", code, stdout.String(), stderr.String())
	}
	t.Setenv(config.EnvIntent, "")

	// 3. version -o json returns expected keys.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO([]string{"version", "-o", "json"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 0 {
		t.Fatalf("version -o json exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	var verPayload map[string]string
	if err := json.Unmarshal(stdout.Bytes(), &verPayload); err != nil {
		t.Fatalf("decode version JSON: %v", err)
	}
	if verPayload["version"] == "" || verPayload["go_version"] == "" || verPayload["plan_format_version"] != plan.FormatVersion {
		t.Fatalf("unexpected version JSON payload: %+v", verPayload)
	}

	// 4. plan --out matches plan -o json byte-for-byte (no HTML escaping of ->) and expands ~/.
	stdout.Reset()
	stderr.Reset()
	code = runWithIO([]string{"plan", "-f", intentPath, "--host", "192.0.2.1", "--out", "~/plan-out.json", "-o", "json"}, strings.NewReader(""), &stdout, &stderr, dial)
	if code != 0 {
		t.Fatalf("plan --out exit = %d, want 0 (stderr=%s)", code, stderr.String())
	}
	fileBytes, err := os.ReadFile(filepath.Join(home, "plan-out.json"))
	if err != nil {
		t.Fatalf("read ~/plan-out.json: %v", err)
	}
	if !bytes.Equal(fileBytes, stdout.Bytes()) {
		t.Fatalf("plan --out file differs from plan -o json stdout")
	}
}

func TestResolveVersionBuildInfoFallback(t *testing.T) {
	if got := resolveVersion("v0.2.0", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.5"}}); got != "v0.2.0" {
		t.Fatalf("ldflags version should win: got %q", got)
	}
	if got := resolveVersion("v0.1.0-dev", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.5"}}); got != "v0.1.5" {
		t.Fatalf("Main.Version fallback failed: got %q, want v0.1.5", got)
	}
	if got := resolveVersion("dev", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.6"}}); got != "v0.1.6" {
		t.Fatalf("Main.Version fallback for dev failed: got %q, want v0.1.6", got)
	}
	if got := resolveVersion("", &debug.BuildInfo{Main: debug.Module{Version: "v0.1.7"}}); got != "v0.1.7" {
		t.Fatalf("Main.Version fallback for empty failed: got %q, want v0.1.7", got)
	}
	develInfo := &debug.BuildInfo{
		Main: debug.Module{Version: "(devel)"},
		Settings: []debug.BuildSetting{
			{Key: "vcs.revision", Value: "1234567890abcdef"},
			{Key: "vcs.modified", Value: "true"},
		},
	}
	if got := resolveVersion("v0.1.0-dev", develInfo); got != "v0.1.0-dev+1234567890ab-dirty" {
		t.Fatalf("(devel) vcs fallback failed: got %q", got)
	}
	if got := resolveVersion("v0.1.0-dev", nil); got != "v0.1.0-dev" {
		t.Fatalf("nil buildinfo fallback failed: got %q", got)
	}
}
