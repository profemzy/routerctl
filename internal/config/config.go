package config

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"
)

const (
	DefaultPort           = 22
	DefaultUser           = "admin"
	DefaultDialTimeout    = 10 * time.Second
	DefaultCommandTimeout = 15 * time.Second
)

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

func Default() ConnectionConfig {
	home, _ := os.UserHomeDir()
	return ConnectionConfig{
		Port:           DefaultPort,
		User:           DefaultUser,
		KeyFile:        filepath.Join(home, ".ssh", "id_ed25519"),
		KnownHosts:     filepath.Join(home, ".ssh", "known_hosts"),
		DialTimeout:    DefaultDialTimeout,
		CommandTimeout: DefaultCommandTimeout,
	}
}

func LoadFile(path string) (ConnectionConfig, error) {
	cfg := Default()
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, fmt.Errorf("read config %s: %w", path, err)
	}
	dec := json.NewDecoder(strings.NewReader(string(raw)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&cfg); err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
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
	cfg.ExpandPaths(filepath.Dir(path))
	return cfg, nil
}

func (c *ConnectionConfig) ExpandPaths(baseDir string) {
	c.KeyFile = expandHome(c.KeyFile)
	c.KnownHosts = expandHome(c.KnownHosts)
	if c.IntentPath != "" {
		c.IntentPath = expandHome(c.IntentPath)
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
		return fmt.Errorf("router host is required (pass --host or set host in config)")
	}
	if c.Port < 1 || c.Port > 65535 {
		return fmt.Errorf("invalid SSH port %d", c.Port)
	}
	if strings.TrimSpace(c.User) == "" {
		return fmt.Errorf("SSH user is required")
	}
	if strings.TrimSpace(c.KnownHosts) == "" {
		return fmt.Errorf("known_hosts path is required (strict host key checking is mandatory)")
	}
	return nil
}

func expandHome(p string) string {
	if p == "" || !strings.HasPrefix(p, "~/") {
		return p
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return p
	}
	return filepath.Join(home, p[2:])
}
