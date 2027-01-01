package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"github.com/BurntSushi/toml"
)

// Duration wraps time.Duration for TOML decoding (e.g. "5m", "30s", "90d").
type Duration struct{ time.Duration }

func (d *Duration) UnmarshalText(b []byte) error {
	s := strings.TrimSpace(string(b))
	if s == "" || s == "0" {
		d.Duration = 0
		return nil
	}
	v, err := parseExtendedDuration(s)
	if err != nil {
		return err
	}
	d.Duration = v
	return nil
}

func parseExtendedDuration(s string) (time.Duration, error) {
	if daysStr, ok := strings.CutSuffix(s, "d"); ok {
		var days float64
		if _, err := fmt.Sscanf(daysStr, "%f", &days); err != nil {
			return 0, fmt.Errorf("invalid day duration %q", s)
		}
		return time.Duration(days * float64(24*time.Hour)), nil
	}
	return time.ParseDuration(s)
}

// SubjectConfig configures one subject collected by this agent (§6.2).
type SubjectConfig struct {
	Collectors string `toml:"collectors"`
}

// Config holds the full v2 agent configuration.
type Config struct {
	Server           string                   `toml:"server"`
	ServerCA         string                   `toml:"server_ca"`
	ServerSPKI       string                   `toml:"server_spki"`
	PrivateDir       string                   `toml:"private_dir"`
	StateDir         string                   `toml:"state_dir"`
	Interval         Duration                 `toml:"interval"`
	CollectorTimeout Duration                 `toml:"collector_timeout"`
	RotateEvery      Duration                 `toml:"rotate_every"`
	EnrolTokenFile   string                   `toml:"enrol_token_file"`
	EnrolTokenKeep   bool                     `toml:"enrol_token_keep"`
	Sandbox          string                   `toml:"sandbox"` // auto | require | off
	DryRun           bool                     `toml:"dry_run"`
	Subjects         map[string]SubjectConfig `toml:"subjects"`
}

func defaultConfig() Config {
	return Config{
		Server:           "https://127.0.0.1:8443",
		PrivateDir:       "/var/lib/secmon/private",
		StateDir:         "/var/lib/secmon/state",
		Interval:         Duration{0},
		CollectorTimeout: Duration{30 * time.Second},
		Sandbox:          "auto",
		Subjects: map[string]SubjectConfig{
			"self": {Collectors: filepath.Join("collectors", runtime.GOOS)},
		},
	}
}

// LoadConfig loads a TOML agent configuration file on top of defaults.
func LoadConfig(path string) (Config, error) {
	cfg := defaultConfig()
	// Clear default subjects when a config file explicitly specifies [subjects.*].
	raw, err := os.ReadFile(path)
	if err != nil {
		return cfg, err
	}
	var parsed Config
	meta, err := toml.Decode(string(raw), &parsed)
	if err != nil {
		return cfg, fmt.Errorf("parse config %s: %w", path, err)
	}
	if len(meta.Undecoded()) > 0 {
		return cfg, fmt.Errorf("config %s: unknown keys %v", path, meta.Undecoded())
	}
	if parsed.Server != "" {
		cfg.Server = parsed.Server
	}
	if parsed.ServerCA != "" {
		cfg.ServerCA = parsed.ServerCA
	}
	if parsed.ServerSPKI != "" {
		cfg.ServerSPKI = parsed.ServerSPKI
	}
	if parsed.PrivateDir != "" {
		cfg.PrivateDir = parsed.PrivateDir
	}
	if parsed.StateDir != "" {
		cfg.StateDir = parsed.StateDir
	}
	if meta.IsDefined("interval") {
		cfg.Interval = parsed.Interval
	}
	if meta.IsDefined("collector_timeout") {
		cfg.CollectorTimeout = parsed.CollectorTimeout
	}
	if meta.IsDefined("rotate_every") {
		cfg.RotateEvery = parsed.RotateEvery
	}
	if parsed.EnrolTokenFile != "" {
		cfg.EnrolTokenFile = parsed.EnrolTokenFile
	}
	if meta.IsDefined("enrol_token_keep") {
		cfg.EnrolTokenKeep = parsed.EnrolTokenKeep
	}
	if parsed.Sandbox != "" {
		cfg.Sandbox = parsed.Sandbox
	}
	if meta.IsDefined("dry_run") {
		cfg.DryRun = parsed.DryRun
	}
	if len(parsed.Subjects) > 0 {
		cfg.Subjects = parsed.Subjects
	}
	return cfg, cfg.Validate()
}

// Validate checks config invariants including private_dir/state_dir separation (§5.1, §7.1).
func (c *Config) Validate() error {
	if c.PrivateDir == "" || c.StateDir == "" {
		return errors.New("private_dir and state_dir must be set")
	}
	absPriv, err := filepath.Abs(c.PrivateDir)
	if err != nil {
		return err
	}
	absState, err := filepath.Abs(c.StateDir)
	if err != nil {
		return err
	}
	if absPriv == absState || isSubpath(absPriv, absState) || isSubpath(absState, absPriv) {
		return fmt.Errorf("private_dir (%s) and state_dir (%s) must be disjoint directories (§5.1, §7.1)", absPriv, absState)
	}
	if c.CollectorTimeout.Duration <= 0 {
		return errors.New("collector_timeout must be > 0")
	}
	if c.Interval.Duration < 0 {
		return errors.New("interval must be >= 0")
	}
	if c.RotateEvery.Duration < 0 {
		return errors.New("rotate_every must be >= 0")
	}
	switch c.Sandbox {
	case "", "auto", "require", "off":
	default:
		return fmt.Errorf("invalid sandbox mode %q (want auto, require, or off)", c.Sandbox)
	}
	if len(c.Subjects) == 0 {
		return errors.New("at least one subject must be configured")
	}
	for name, sc := range c.Subjects {
		if name == "" || sc.Collectors == "" {
			return fmt.Errorf("subject %q must specify collectors directory", name)
		}
	}
	return nil
}

func isSubpath(parent, child string) bool {
	rel, err := filepath.Rel(parent, child)
	if err != nil {
		return false
	}
	return rel != "." && rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}
