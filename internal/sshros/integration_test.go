//go:build integration

package sshros

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/profemzy/routerctl/internal/config"
)

// TestRealRouterOSLargeMenuSerialization verifies on a real RouterOS or CHR instance (strictly read-only)
// that all allowlisted menus serialize cleanly and that RouterOS :serialize to=json options=json.no-string-conversion
// streams a ~3.7 MiB payload intact over SSH without silent truncation below DefaultMaxResponseBytes (4 MiB).
//
// Run with:
//
//	ROUTERCTL_INTEGRATION_HOST=<router-ip> go test -tags=integration -v ./internal/sshros
func TestRealRouterOSLargeMenuSerialization(t *testing.T) {
	host := strings.TrimSpace(os.Getenv("ROUTERCTL_INTEGRATION_HOST"))
	if host == "" {
		t.Skip("set ROUTERCTL_INTEGRATION_HOST to run real RouterOS/CHR read-only integration test")
	}

	cfg := config.Default()
	cfg.Host = host
	if v := strings.TrimSpace(os.Getenv("ROUTERCTL_INTEGRATION_PORT")); v != "" {
		if p, err := strconv.Atoi(v); err == nil {
			cfg.Port = p
		}
	}
	if v := strings.TrimSpace(os.Getenv("ROUTERCTL_INTEGRATION_USER")); v != "" {
		cfg.User = v
	}
	if v := strings.TrimSpace(os.Getenv("ROUTERCTL_INTEGRATION_KEY_FILE")); v != "" {
		cfg.KeyFile = v
	}
	if v := strings.TrimSpace(os.Getenv("ROUTERCTL_INTEGRATION_KNOWN_HOSTS")); v != "" {
		cfg.KnownHosts = v
	}
	cfg.CommandTimeout = 30 * time.Second
	cfg.ExpandPaths("")

	ctx := context.Background()
	client, err := Dial(ctx, cfg)
	if err != nil {
		t.Fatalf("Dial %s: %v", cfg.Host, err)
	}
	defer client.Close()

	for _, menu := range AllMenus {
		payload, err := client.ReadJSON(ctx, menu)
		if err != nil {
			t.Fatalf("ReadJSON(%s) failed: %v", menu, err)
		}
		t.Logf("menu %-25s %7d bytes (valid JSON)", menu, len(payload))
	}

	begin, end, err := newSentinelPair()
	if err != nil {
		t.Fatalf("newSentinelPair: %v", err)
	}
	probeCmd := fmt.Sprintf(
		`:local a ({}); :local s "0123456789abcdef"; :for j from=1 to=7 do={ :set s ($s . $s) }; :for i from=1 to=1900 do={ :set ($a->[:tostr $i]) $s }; :put "%s"; :put [:serialize to=json options=json.no-string-conversion $a]; :put "%s"`,
		begin, end,
	)

	sess, err := client.conn.NewSession()
	if err != nil {
		t.Fatalf("NewSession: %v", err)
	}
	defer sess.Close()
	stdout, err := sess.StdoutPipe()
	if err != nil {
		t.Fatalf("StdoutPipe: %v", err)
	}
	if err := sess.Start(probeCmd); err != nil {
		t.Fatalf("Start probe: %v", err)
	}
	raw, readErr := io.ReadAll(io.LimitReader(stdout, DefaultMaxResponseBytes+1))
	waitErr := sess.Wait()
	if readErr != nil || waitErr != nil {
		t.Fatalf("probe read/wait error: read=%v wait=%v", readErr, waitErr)
	}
	if int64(len(raw)) > DefaultMaxResponseBytes {
		t.Fatalf("probe unexpectedly exceeded 4 MiB cap (%d bytes)", len(raw))
	}

	payload, err := ExtractFramedJSON(raw, begin, end)
	if err != nil {
		t.Fatalf("ExtractFramedJSON on ~3.7 MiB RouterOS payload failed: %v", err)
	}
	if len(payload) < 3_500_000 {
		t.Fatalf("expected > 3.5 MiB payload from RouterOS, got %d bytes", len(payload))
	}
	var decoded map[string]string
	if err := json.Unmarshal(payload, &decoded); err != nil {
		t.Fatalf("json.Unmarshal large payload: %v", err)
	}
	if len(decoded) != 1900 || len(decoded["1"]) != 2048 {
		t.Fatalf("unexpected decoded map size: keys=%d valLen=%d", len(decoded), len(decoded["1"]))
	}
	t.Logf("verified real RouterOS large JSON serialization: %d bytes (%d keys, 0 truncation)", len(payload), len(decoded))
}
