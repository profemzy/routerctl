package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/profemzy/routerctl/internal/config"
	"github.com/profemzy/routerctl/internal/plan"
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

func TestCLIDriftAndPlanSliceFiltersPreserveUncoveredGating(t *testing.T) {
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
