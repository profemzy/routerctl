package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestResolvePrecedenceFlagOverEnvOverConfigOverDefault(t *testing.T) {
	tmp := t.TempDir()
	cwd := filepath.Join(tmp, "work")
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(cwd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "routerctl"), 0o755); err != nil {
		t.Fatal(err)
	}

	cfgFile := filepath.Join(cwd, "explicit.json")
	cfgJSON := `{
		"host": "192.0.2.10",
		"port": 2222,
		"user": "cfguser",
		"key_file": "~/cfg_key",
		"known_hosts": "~/cfg_kh",
		"intent": "cfg-intent.yaml",
		"command_timeout": "20s"
	}`
	if err := os.WriteFile(cfgFile, []byte(cfgJSON), 0o600); err != nil {
		t.Fatal(err)
	}

	envMap := map[string]string{
		EnvConfig:     cfgFile,
		EnvHost:       "192.0.2.20",
		EnvPort:       "2200",
		EnvUser:       "envuser",
		EnvKeyFile:    "~/env_key",
		EnvKnownHosts: "~/env_kh",
		EnvIntent:     "env-intent.yaml",
		EnvTimeout:    "25s",
	}
	lookupEnv := func(k string) (string, bool) {
		v, ok := envMap[k]
		return v, ok
	}

	// 1. Env overrides config file.
	res, err := ResolveWith(Overrides{}, lookupEnv, cwd, home)
	if err != nil {
		t.Fatalf("ResolveWith env: %v", err)
	}
	if res.ConfigSource != cfgFile {
		t.Fatalf("ConfigSource = %q, want %q", res.ConfigSource, cfgFile)
	}
	if res.IntentSource != "env" {
		t.Fatalf("IntentSource = %q, want env", res.IntentSource)
	}
	if res.Config.Host != "192.0.2.20" || res.Config.Port != 2200 || res.Config.User != "envuser" {
		t.Fatalf("unexpected env override result: %+v", res.Config)
	}
	if res.Config.KeyFile != filepath.Join(home, "env_key") {
		t.Fatalf("KeyFile = %q, want %q", res.Config.KeyFile, filepath.Join(home, "env_key"))
	}
	if res.Config.KnownHosts != filepath.Join(home, "env_kh") {
		t.Fatalf("KnownHosts = %q, want %q", res.Config.KnownHosts, filepath.Join(home, "env_kh"))
	}
	if res.Config.IntentPath != "env-intent.yaml" {
		t.Fatalf("IntentPath = %q, want env-intent.yaml", res.Config.IntentPath)
	}
	if res.Config.CommandTimeout != 25*time.Second {
		t.Fatalf("CommandTimeout = %v, want 25s", res.Config.CommandTimeout)
	}

	// 2. CLI flags override env vars and config file.
	res2, err := ResolveWith(Overrides{
		Host:          "192.0.2.30",
		HostSet:       true,
		Port:          2299,
		PortSet:       true,
		User:          "cliuser",
		UserSet:       true,
		KeyFile:       "~/cli_key",
		KeyFileSet:    true,
		KnownHosts:    "~/cli_kh",
		KnownHostsSet: true,
		IntentPath:    "-",
		IntentSet:     true,
		TimeoutRaw:    "30s",
		TimeoutSet:    true,
	}, lookupEnv, cwd, home)
	if err != nil {
		t.Fatalf("ResolveWith flags: %v", err)
	}
	if res2.IntentSource != "flag" {
		t.Fatalf("IntentSource = %q, want flag", res2.IntentSource)
	}
	if res2.Config.Host != "192.0.2.30" || res2.Config.Port != 2299 || res2.Config.User != "cliuser" {
		t.Fatalf("CLI flag override failed: %+v", res2.Config)
	}
	if res2.Config.IntentPath != "-" {
		t.Fatalf("stdin IntentPath corrupted: %q", res2.Config.IntentPath)
	}
	if res2.Config.CommandTimeout != 30*time.Second {
		t.Fatalf("CommandTimeout = %v, want 30s", res2.Config.CommandTimeout)
	}
}

func TestAutoDiscoverConfigOrderAndMissingOptional(t *testing.T) {
	tmp := t.TempDir()
	cwd := filepath.Join(tmp, "work")
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(cwd, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(home, ".config", "routerctl"), 0o755); err != nil {
		t.Fatal(err)
	}

	noEnv := func(string) (string, bool) { return "", false }

	// Neither exists -> succeeds with defaults.
	res, err := ResolveWith(Overrides{}, noEnv, cwd, home)
	if err != nil {
		t.Fatalf("ResolveWith no config files: %v", err)
	}
	if res.ConfigSource != "" {
		t.Fatalf("expected empty ConfigSource, got %q", res.ConfigSource)
	}
	if res.Config.Port != DefaultPort || res.Config.User != DefaultUser {
		t.Fatalf("unexpected defaults: %+v", res.Config)
	}

	// Only ~/.config/routerctl/config.json exists -> discovered.
	homeCfg := filepath.Join(home, ".config", "routerctl", "config.json")
	if err := os.WriteFile(homeCfg, []byte(`{"host":"192.0.2.50","user":"homeuser","intent":"-"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = ResolveWith(Overrides{}, noEnv, cwd, home)
	if err != nil {
		t.Fatalf("ResolveWith home config: %v", err)
	}
	if res.ConfigSource != homeCfg {
		t.Fatalf("ConfigSource = %q, want %q", res.ConfigSource, homeCfg)
	}
	if res.Config.Host != "192.0.2.50" || res.Config.User != "homeuser" || res.Config.IntentPath != "-" {
		t.Fatalf("unexpected home config values: %+v", res.Config)
	}

	// ./.routerctl.json takes precedence over ~/.config/routerctl/config.json.
	localCfg := filepath.Join(cwd, ".routerctl.json")
	if err := os.WriteFile(localCfg, []byte(`{"host":"192.0.2.60","user":"localuser"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	res, err = ResolveWith(Overrides{}, noEnv, cwd, home)
	if err != nil {
		t.Fatalf("ResolveWith local config: %v", err)
	}
	if res.ConfigSource != localCfg {
		t.Fatalf("ConfigSource = %q, want %q", res.ConfigSource, localCfg)
	}
	if res.Config.Host != "192.0.2.60" || res.Config.User != "localuser" {
		t.Fatalf("unexpected local config values: %+v", res.Config)
	}
}

func TestValidateForSSHIncludesValidKeysHint(t *testing.T) {
	cfg := Default()
	err := cfg.ValidateForSSH()
	if err == nil {
		t.Fatal("expected error when host is empty")
	}
	msg := err.Error()
	for _, want := range []string{"--host", EnvHost, "key_file", "known_hosts", "command_timeout"} {
		if !strings.Contains(msg, want) {
			t.Fatalf("expected error %q to contain %q", msg, want)
		}
	}
}

func TestInvalidEnvValuesFailClosed(t *testing.T) {
	tmp := t.TempDir()
	_, err := ResolveWith(Overrides{}, func(k string) (string, bool) {
		if k == EnvPort {
			return "notaport", true
		}
		return "", false
	}, tmp, tmp)
	if err == nil || !strings.Contains(err.Error(), EnvPort) {
		t.Fatalf("expected invalid %s error, got %v", EnvPort, err)
	}

	_, err = ResolveWith(Overrides{}, func(k string) (string, bool) {
		if k == EnvTimeout {
			return "-5s", true
		}
		return "", false
	}, tmp, tmp)
	if err == nil || !strings.Contains(err.Error(), EnvTimeout) {
		t.Fatalf("expected invalid %s error, got %v", EnvTimeout, err)
	}
}

func TestHomeExpansionWindowsBackslashAndBOMAndStrictConfig(t *testing.T) {
	tmp := t.TempDir()
	home := filepath.Join(tmp, "home")
	if err := os.MkdirAll(home, 0o755); err != nil {
		t.Fatal(err)
	}

	// Windows-style ~\ and bare ~ expansion.
	got := expandHomeWith(`~\.ssh\id_ed25519`, home)
	want := filepath.Join(home, ".ssh", "id_ed25519")
	if got != want {
		t.Fatalf("expandHomeWith backslash = %q, want %q", got, want)
	}
	if expandHomeWith("~", home) != home {
		t.Fatalf("expandHomeWith(~) = %q, want %q", expandHomeWith("~", home), home)
	}

	// UTF-8 BOM in config JSON is accepted cleanly.
	bomCfg := filepath.Join(tmp, "bom.json")
	raw := append([]byte{0xEF, 0xBB, 0xBF}, []byte(`{"host":"192.0.2.77","port":2222}`)...)
	if err := os.WriteFile(bomCfg, raw, 0o600); err != nil {
		t.Fatal(err)
	}
	cfg, err := LoadFile(bomCfg)
	if err != nil {
		t.Fatalf("LoadFile with UTF-8 BOM failed: %v", err)
	}
	if cfg.Host != "192.0.2.77" || cfg.Port != 2222 {
		t.Fatalf("unexpected BOM config: %+v", cfg)
	}

	// Trailing JSON data is rejected.
	trailingCfg := filepath.Join(tmp, "trailing.json")
	if err := os.WriteFile(trailingCfg, []byte(`{"host":"192.0.2.1"}{"extra":true}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(trailingCfg); err == nil || !strings.Contains(err.Error(), "trailing JSON") {
		t.Fatalf("expected trailing JSON error, got %v", err)
	}

	// Invalid port in config file fails at load time.
	badPortCfg := filepath.Join(tmp, "badport.json")
	if err := os.WriteFile(badPortCfg, []byte(`{"host":"192.0.2.1","port":70000}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFile(badPortCfg); err == nil || !strings.Contains(err.Error(), "invalid port") {
		t.Fatalf("expected invalid port error, got %v", err)
	}

	// Explicit empty CLI flags fail closed instead of silently falling back.
	noEnv := func(string) (string, bool) { return "", false }
	for _, tc := range []struct {
		name string
		ov   Overrides
	}{
		{"empty --config", Overrides{ConfigSet: true, ConfigPath: "  "}},
		{"empty --intent", Overrides{IntentSet: true, IntentPath: ""}},
		{"empty --user", Overrides{UserSet: true, User: ""}},
		{"empty --key-file", Overrides{KeyFileSet: true, KeyFile: ""}},
		{"empty --known-hosts", Overrides{KnownHostsSet: true, KnownHosts: ""}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := ResolveWith(tc.ov, noEnv, tmp, home); err == nil {
				t.Fatalf("expected error for %s", tc.name)
			}
		})
	}
}
