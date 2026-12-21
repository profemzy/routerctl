package config

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

const (
	DefaultPort           = 22
	DefaultUser           = "admin"
	DefaultDialTimeout    = 10 * time.Second
	DefaultCommandTimeout = 15 * time.Second
	DefaultIntentFile     = "routerctl.yaml"
)

const (
	EnvConfig     = "ROUTERCTL_CONFIG"
	EnvIntent     = "ROUTERCTL_INTENT"
	EnvHost       = "ROUTERCTL_HOST"
	EnvUser       = "ROUTERCTL_USER"
	EnvPort       = "ROUTERCTL_PORT"
	EnvKeyFile    = "ROUTERCTL_KEY_FILE"
	EnvKnownHosts = "ROUTERCTL_KNOWN_HOSTS"
	EnvTimeout    = "ROUTERCTL_TIMEOUT"
)

// ValidConfigKeys lists all supported keys in a routerctl JSON connection config file.
var ValidConfigKeys = []string{
	"host",
	"port",
	"user",
	"key_file",
	"known_hosts",
	"intent",
	"dial_timeout",
	"command_timeout",
}

// ConnectionConfig holds non-secret SSH connection settings for routerctl.
type ConnectionConfig struct {
	Host           string        `json:"host"`
	Port           int           `json:"port,omitempty"`
	User           string        `json:"user,omitempty"`
	KeyFile        string        `json:"key_file,omitempty"`
	KnownHosts     string        `json:"known_hosts,omitempty"`
	IntentPath     string        `json:"intent,omitempty"`
	DialTimeout    time.Duration `json:"-"`
	CommandTimeout time.Duration `json:"-"`

	DialTimeoutRaw    string `json:"dial_timeout,omitempty"`
	CommandTimeoutRaw string `json:"command_timeout,omitempty"`
}

// Overrides carries explicitly provided CLI flag values for precedence resolution.
type Overrides struct {
	ConfigPath    string
	ConfigSet     bool
	IntentPath    string
	IntentSet     bool
	Host          string
	HostSet       bool
	Port          int
	PortSet       bool
	User          string
	UserSet       bool
	KeyFile       string
	KeyFileSet    bool
	KnownHosts    string
	KnownHostsSet bool
	TimeoutRaw    string
	TimeoutSet    bool
}

// Resolved holds the merged ConnectionConfig along with provenance metadata.
type Resolved struct {
	Config       ConnectionConfig
	ConfigSource string // path of loaded config file, or "" if none
	IntentSource string // "flag", "env", "config", or "" if unset
}

func Default() ConnectionConfig {
	home, _ := os.UserHomeDir()
	return defaultWithHome(home)
}

func defaultWithHome(home string) ConnectionConfig {
	return ConnectionConfig{
		Port:           DefaultPort,
		User:           DefaultUser,
		KeyFile:        filepath.Join(home, ".ssh", "id_ed25519"),
		KnownHosts:     filepath.Join(home, ".ssh", "known_hosts"),
		DialTimeout:    DefaultDialTimeout,
		CommandTimeout: DefaultCommandTimeout,
	}
}

// DiscoverConfigPath checks ./.routerctl.json then ~/.config/routerctl/config.json,
// returning the first existing file or "" if neither exists.
func DiscoverConfigPath() string {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	return DiscoverConfigPathIn(cwd, home)
}

// DiscoverConfigPathIn checks <cwd>/.routerctl.json then <home>/.config/routerctl/config.json.
func DiscoverConfigPathIn(cwd, home string) string {
	candidates := make([]string, 0, 2)
	if cwd != "" {
		candidates = append(candidates, filepath.Join(cwd, ".routerctl.json"))
	}
	if home != "" {
		candidates = append(candidates, filepath.Join(home, ".config", "routerctl", "config.json"))
	}
	for _, p := range candidates {
		info, err := os.Stat(p)
		if err == nil && !info.IsDir() {
			return p
		}
	}
	return ""
}

// Resolve merges built-in defaults, optional/explicit config file, environment variables,
// and CLI flag overrides using strict precedence: CLI flags > env vars > config file > defaults.
func Resolve(ov Overrides) (Resolved, error) {
	cwd, _ := os.Getwd()
	home, _ := os.UserHomeDir()
	return ResolveWith(ov, os.LookupEnv, cwd, home)
}

// ResolveWith is the deterministic, testable core of Resolve.
func ResolveWith(ov Overrides, lookupEnv func(string) (string, bool), cwd, home string) (Resolved, error) {
	res := Resolved{
		Config: defaultWithHome(home),
	}

	envStr := func(key string) (string, bool) {
		if lookupEnv == nil {
			return "", false
		}
		v, ok := lookupEnv(key)
		if !ok {
			return "", false
		}
		v = strings.TrimSpace(v)
		if v == "" {
			return "", false
		}
		return v, true
	}

	// 1. Config file: explicit --config > ROUTERCTL_CONFIG > auto-discovery.
	var cfgPath string
	switch {
	case ov.ConfigSet:
		trimmed := strings.TrimSpace(ov.ConfigPath)
		if trimmed == "" {
			return res, fmt.Errorf("invalid --config: path must not be empty")
		}
		cfgPath = expandHomeWith(trimmed, home)
	default:
		if v, ok := envStr(EnvConfig); ok {
			cfgPath = expandHomeWith(v, home)
		} else {
			cfgPath = DiscoverConfigPathIn(cwd, home)
		}
	}

	if cfgPath != "" {
		loaded, err := loadFileWithHome(cfgPath, home)
		if err != nil {
			return res, err
		}
		res.Config = loaded
		res.ConfigSource = cfgPath
		if strings.TrimSpace(loaded.IntentPath) != "" {
			res.IntentSource = "config"
		}
	}

	// 2. Environment variables override config file and defaults.
	if v, ok := envStr(EnvHost); ok {
		res.Config.Host = v
	}
	if v, ok := envStr(EnvUser); ok {
		res.Config.User = v
	}
	if v, ok := envStr(EnvPort); ok {
		p, err := strconv.Atoi(v)
		if err != nil || p < 1 || p > 65535 {
			return res, fmt.Errorf("invalid %s %q (expected 1-65535)", EnvPort, v)
		}
		res.Config.Port = p
	}
	if v, ok := envStr(EnvKeyFile); ok {
		res.Config.KeyFile = expandHomeWith(v, home)
	}
	if v, ok := envStr(EnvKnownHosts); ok {
		res.Config.KnownHosts = expandHomeWith(v, home)
	}
	if v, ok := envStr(EnvIntent); ok {
		res.Config.IntentPath = expandIntentWith(v, home)
		res.IntentSource = "env"
	}
	if v, ok := envStr(EnvTimeout); ok {
		d, err := time.ParseDuration(v)
		if err != nil || d <= 0 {
			return res, fmt.Errorf("invalid %s %q (expected positive Go duration, e.g. 15s)", EnvTimeout, v)
		}
		res.Config.CommandTimeout = d
	}

	// 3. CLI flags override env vars, config file, and defaults.
	if ov.HostSet {
		res.Config.Host = strings.TrimSpace(ov.Host)
	}
	if ov.PortSet {
		if ov.Port < 1 || ov.Port > 65535 {
			return res, fmt.Errorf("invalid --port %d (expected 1-65535)", ov.Port)
		}
		res.Config.Port = ov.Port
	}
	if ov.UserSet {
		trimmed := strings.TrimSpace(ov.User)
		if trimmed == "" {
			return res, fmt.Errorf("invalid --user: value must not be empty")
		}
		res.Config.User = trimmed
	}
	if ov.KeyFileSet {
		trimmed := strings.TrimSpace(ov.KeyFile)
		if trimmed == "" {
			return res, fmt.Errorf("invalid --key-file: path must not be empty")
		}
		res.Config.KeyFile = expandHomeWith(trimmed, home)
	}
	if ov.KnownHostsSet {
		trimmed := strings.TrimSpace(ov.KnownHosts)
		if trimmed == "" {
			return res, fmt.Errorf("invalid --known-hosts: path must not be empty")
		}
		res.Config.KnownHosts = expandHomeWith(trimmed, home)
	}
	if ov.IntentSet {
		trimmed := strings.TrimSpace(ov.IntentPath)
		if trimmed == "" {
			return res, fmt.Errorf("invalid --intent: path must not be empty (use \"-\" for stdin)")
		}
		res.Config.IntentPath = expandIntentWith(trimmed, home)
		res.IntentSource = "flag"
	}
	if ov.TimeoutSet {
		d, err := time.ParseDuration(strings.TrimSpace(ov.TimeoutRaw))
		if err != nil || d <= 0 {
			return res, fmt.Errorf("invalid --timeout %q (expected positive Go duration, e.g. 15s)", ov.TimeoutRaw)
		}
		res.Config.CommandTimeout = d
	}

	res.Config.expandPathsWithHome("", home)
	return res, nil
}

func LoadFile(path string) (ConnectionConfig, error) {
	home, _ := os.UserHomeDir()
	return loadFileWithHome(path, home)
}

func loadFileWithHome(path, home string) (ConnectionConfig, error) {
	cfg := defaultWithHome(home)
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	raw = bytes.TrimPrefix(raw, []byte{0xEF, 0xBB, 0xBF})
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w (valid keys: %s)", path, err, strings.Join(ValidConfigKeys, ", "))
	}
	if err := dec.Decode(&struct{}{}); err != io.EOF {
		return cfg, fmt.Errorf("parse config %s: unexpected trailing JSON data", path)
	}
	if cfg.Port < 0 || cfg.Port > 65535 {
		return cfg, fmt.Errorf("invalid port %d in config %s (expected 1-65535)", cfg.Port, path)
	}
	if cfg.DialTimeoutRaw != "" {
		d, err := time.ParseDuration(cfg.DialTimeoutRaw)
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("invalid dial_timeout %q", cfg.DialTimeoutRaw)
		}
		cfg.DialTimeout = d
	}
	if cfg.CommandTimeoutRaw != "" {
		d, err := time.ParseDuration(cfg.CommandTimeoutRaw)
		if err != nil || d <= 0 {
			return cfg, fmt.Errorf("invalid command_timeout %q", cfg.CommandTimeoutRaw)
		}
		cfg.CommandTimeout = d
	}
	cfg.expandPathsWithHome(filepath.Dir(path), home)
	return cfg, nil
}

func (c *ConnectionConfig) ExpandPaths(baseDir string) {
	home, _ := os.UserHomeDir()
	c.expandPathsWithHome(baseDir, home)
}

func (c *ConnectionConfig) expandPathsWithHome(baseDir, home string) {
	c.KeyFile = expandHomeWith(c.KeyFile, home)
	c.KnownHosts = expandHomeWith(c.KnownHosts, home)
	if c.IntentPath != "" && c.IntentPath != "-" {
		c.IntentPath = expandHomeWith(c.IntentPath, home)
		if !filepath.IsAbs(c.IntentPath) && baseDir != "" {
			c.IntentPath = filepath.Join(baseDir, c.IntentPath)
		}
	}
	if c.Port == 0 {
		c.Port = DefaultPort
	}
	if c.User == "" {
		c.User = DefaultUser
	}
	if c.DialTimeout <= 0 {
		c.DialTimeout = DefaultDialTimeout
	}
	if c.CommandTimeout <= 0 {
		c.CommandTimeout = DefaultCommandTimeout
	}
}

func (c ConnectionConfig) ValidateForSSH() error {
	if strings.TrimSpace(c.Host) == "" {
		return fmt.Errorf("router host is required (pass --host, set %s, or set \"host\" in config; valid config keys: %s)",
			EnvHost, strings.Join(ValidConfigKeys, ", "))
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("invalid SSH port %d", c.Port)
	}
	if strings.TrimSpace(c.User) == "" {
		return fmt.Errorf("SSH user is required (pass --user, set %s, or set \"user\" in config)", EnvUser)
	}
	if strings.TrimSpace(c.KnownHosts) == "" {
		return fmt.Errorf("known_hosts path is required (strict host key checking is mandatory; pass --known-hosts or set %s)", EnvKnownHosts)
	}
	return nil
}

// SchemaDoc returns a concise description and example of the JSON connection config file.
func SchemaDoc() string {
	return `Config file (auto-discovered at ./.routerctl.json, then ~/.config/routerctl/config.json):
  Supported keys: host, port, user, key_file, known_hosts, intent, dial_timeout, command_timeout
  Example:
    {
      "host": "192.0.2.1",
      "port": 22,
      "user": "admin",
      "key_file": "~/.ssh/id_ed25519",
      "known_hosts": "~/.ssh/known_hosts",
      "intent": "./routerctl.yaml",
      "dial_timeout": "10s",
      "command_timeout": "15s"
    }`
}

// ExpandHomePath expands a leading "~", "~/", or "~\" against the current user's home directory.
func ExpandHomePath(p string) string {
	home, _ := os.UserHomeDir()
	return expandHomeWith(strings.TrimSpace(p), home)
}

// ExpandIntentPath expands a leading home prefix on an intent path while leaving "-" (stdin) unchanged.
func ExpandIntentPath(p string) string {
	home, _ := os.UserHomeDir()
	return expandIntentWith(strings.TrimSpace(p), home)
}

func expandIntentWith(p, home string) string {
	if p == "" || p == "-" {
		return p
	}
	return expandHomeWith(p, home)
}

func expandHomeWith(p, home string) string {
	if p == "" || home == "" {
		return p
	}
	if p == "~" {
		return home
	}
	if strings.HasPrefix(p, "~/") {
		return filepath.Join(home, filepath.FromSlash(p[2:]))
	}
	if strings.HasPrefix(p, `~\`) {
		rest := strings.ReplaceAll(p[2:], `\`, "/")
		return filepath.Join(home, filepath.FromSlash(rest))
	}
	return p
}
