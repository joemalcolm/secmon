// secmon-agent runs collector executables, assembles their strict JSON Lines
// output into a v2 snapshot, and pushes it to secmon-server over mTLS.
//
// It also embeds the $SECMON_EMIT helper (`emit kv|list` or direct `kv|list`),
// `run-collector` debugging subcommand (§5.4), and the Linux Landlock
// `sandbox-exec` trampoline (§5.1, §7.1, §15).
package main

import (
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"sort"
	"time"

	"github.com/joemalcolm/secmon/internal/clock"
)

// agentVersion is overridden at release build time via -ldflags "-X main.agentVersion=...".
var agentVersion = "0.2.0-dev"

func main() {
	selfExe, _ := os.Executable()
	os.Exit(run(os.Args[0], os.Args[1:], selfExe, os.Stdin, os.Stdout, os.Stderr))
}

func run(argv0 string, args []string, selfExe string, stdin io.Reader, stdout, stderr io.Writer) int {
	if filepath.Base(argv0) == "secmon-emit" {
		if err := runEmit(args, stdin, stdout); err != nil {
			fmt.Fprintf(stderr, "secmon-emit: %v\n", err)
			return 1
		}
		return 0
	}

	if len(args) >= 1 {
		switch args[0] {
		case "emit":
			if err := runEmit(args[1:], stdin, stdout); err != nil {
				fmt.Fprintf(stderr, "secmon-agent emit: %v\n", err)
				return 1
			}
			return 0
		case "kv", "list":
			// Allows $SECMON_EMIT to point directly at the secmon-agent binary.
			if err := runEmit(args, stdin, stdout); err != nil {
				fmt.Fprintf(stderr, "secmon-agent %s: %v\n", args[0], err)
				return 1
			}
			return 0
		case "run-collector":
			if selfExe == "" {
				fmt.Fprintln(stderr, "secmon-agent: executable path unknown")
				return 1
			}
			if err := runCollectorCmd(args[1:], selfExe, stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "secmon-agent run-collector: %v\n", err)
				return 1
			}
			return 0
		case "sandbox-exec":
			if err := runSandboxExec(args[1:], stderr); err != nil {
				fmt.Fprintf(stderr, "secmon-agent sandbox-exec: %v\n", err)
				return 1
			}
			return 0
		case "rotate":
			if err := runRotateCmd(args[1:], stdout, stderr); err != nil {
				fmt.Fprintf(stderr, "secmon-agent rotate: %v\n", err)
				return 1
			}
			return 0
		case "version":
			fmt.Fprintln(stdout, agentVersion)
			return 0
		}
	}

	if err := runAgent(args, selfExe, stdout, stderr); err != nil {
		fmt.Fprintf(stderr, "secmon-agent: %v\n", err)
		return 1
	}
	return 0
}

func runAgent(args []string, selfExe string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("secmon-agent", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "TOML configuration file")
	collectors := fs.String("collectors", "", "override self collectors directory")
	server := fs.String("server", "", "secmon-server ingress URL")
	serverCA := fs.String("server-ca", "", "optional server CA PEM path")
	serverSPKI := fs.String("server-spki", "", "optional pinned server SPKI SHA-256")
	privateDir := fs.String("private-dir", "", "agent-private directory (0700: key, seq)")
	stateDir := fs.String("state-dir", "", "per-collector state root directory")
	enrolToken := fs.String("enrol-token-file", "", "path to enrolment token file")
	interval := fs.Duration("interval", -1, "collection interval (0 runs once)")
	rotateEvery := fs.String("rotate-every", "", "automatic mTLS key rotation interval (e.g. 90d, 2160h; 0 disables)")
	timeout := fs.Duration("collector-timeout", 0, "per-collector timeout")
	sandbox := fs.String("sandbox", "", "collector sandbox mode: auto|require|off")
	dryRun := fs.Bool("dry-run", false, "print snapshots to stdout without pushing or mutating seq")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var cfg Config
	var err error
	if *cfgPath != "" {
		cfg, err = LoadConfig(*cfgPath)
		if err != nil {
			return err
		}
	} else {
		cfg = defaultConfig()
	}

	if *collectors != "" {
		cfg.Subjects["self"] = SubjectConfig{Collectors: *collectors}
	}
	if *server != "" {
		cfg.Server = *server
	}
	if *serverCA != "" {
		cfg.ServerCA = *serverCA
	}
	if *serverSPKI != "" {
		cfg.ServerSPKI = *serverSPKI
	}
	if *privateDir != "" {
		cfg.PrivateDir = *privateDir
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	if *enrolToken != "" {
		cfg.EnrolTokenFile = *enrolToken
	}
	if *interval >= 0 {
		cfg.Interval = Duration{*interval}
	}
	if *rotateEvery != "" {
		var d Duration
		if err := d.UnmarshalText([]byte(*rotateEvery)); err != nil {
			return fmt.Errorf("invalid -rotate-every %q: %w", *rotateEvery, err)
		}
		cfg.RotateEvery = d
	}
	if *timeout > 0 {
		cfg.CollectorTimeout = Duration{*timeout}
	}
	if *sandbox != "" {
		cfg.Sandbox = *sandbox
	}
	if *dryRun {
		cfg.DryRun = true
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	clk := clock.Real{}
	runner := &Runner{
		Cfg:     cfg,
		SelfExe: selfExe,
		Clock:   clk,
		Stderr:  stderr,
	}

	var id *AgentIdentity
	var client *Client
	if !cfg.DryRun {
		id, err = LoadOrCreateIdentity(cfg.PrivateDir, clk.Now())
		if err != nil {
			return err
		}
		client, err = NewClient(cfg, id)
		if err != nil {
			return err
		}
	}

	ctx := context.Background()
	for {
		if !cfg.DryRun && NeedsRotation(id, cfg.RotateEvery.Duration, clk.Now()) {
			oldSPKI := id.SPKI
			newID, newClient, rErr := RotateIdentity(ctx, cfg, client, clk.Now())
			if rErr != nil {
				fmt.Fprintf(stderr, "automatic key rotation failed (will retry next cycle): %v\n", rErr)
			} else {
				id = newID
				client = newClient
				fmt.Fprintf(stderr, "rotated agent mTLS key: %s -> %s\n", oldSPKI[:12], id.SPKI[:12])
			}
		}
		if err := runCycle(ctx, cfg, runner, client, stdout, stderr); err != nil {
			if cfg.Interval.Duration == 0 {
				return err
			}
			fmt.Fprintf(stderr, "cycle error: %v\n", err)
		}
		if cfg.Interval.Duration == 0 {
			return nil
		}
		time.Sleep(cfg.Interval.Duration)
	}
}

func runCycle(ctx context.Context, cfg Config, runner *Runner, client *Client, stdout, stderr io.Writer) error {
	// Run "self" first so enrolment uses the reporter's own asset.id.
	names := make([]string, 0, len(cfg.Subjects))
	for name := range cfg.Subjects {
		names = append(names, name)
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i] == "self" {
			return true
		}
		if names[j] == "self" {
			return false
		}
		return names[i] < names[j]
	})

	var firstErr error
	for _, subName := range names {
		sc := cfg.Subjects[subName]
		snap, err := runner.CollectSubject(ctx, subName, sc.Collectors, cfg.DryRun)
		if err != nil {
			fmt.Fprintf(stderr, "collect %s: %v\n", subName, err)
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		if cfg.DryRun {
			b, err := json.MarshalIndent(snap, "", "  ")
			if err != nil {
				return err
			}
			fmt.Fprintln(stdout, string(b))
			continue
		}
		if subName == "self" {
			if err := client.EnrolIfNeeded(ctx, cfg, snap.AssetID); err != nil {
				fmt.Fprintf(stderr, "enrol %s: %v\n", snap.AssetID, err)
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
		}
		maxBackoff := cfg.Interval.Duration
		if maxBackoff <= 0 {
			maxBackoff = 30 * time.Second
		}
		if err := client.PushSnapshot(ctx, snap, maxBackoff); err != nil {
			fmt.Fprintf(stderr, "push %s: %v\n", snap.AssetID, err)
			if firstErr == nil {
				firstErr = err
			}
		}
	}
	return firstErr
}

func runRotateCmd(args []string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("rotate", flag.ContinueOnError)
	fs.SetOutput(stderr)
	cfgPath := fs.String("config", "", "TOML configuration file")
	server := fs.String("server", "", "secmon-server ingress URL")
	serverCA := fs.String("server-ca", "", "optional server CA PEM path")
	serverSPKI := fs.String("server-spki", "", "optional pinned server SPKI SHA-256")
	privateDir := fs.String("private-dir", "", "agent-private directory (0700: key, cert)")
	stateDir := fs.String("state-dir", "", "per-collector state root directory")
	if err := fs.Parse(args); err != nil {
		return err
	}

	var cfg Config
	var err error
	if *cfgPath != "" {
		cfg, err = LoadConfig(*cfgPath)
		if err != nil {
			return err
		}
	} else {
		cfg = defaultConfig()
	}
	if *server != "" {
		cfg.Server = *server
	}
	if *serverCA != "" {
		cfg.ServerCA = *serverCA
	}
	if *serverSPKI != "" {
		cfg.ServerSPKI = *serverSPKI
	}
	if *privateDir != "" {
		cfg.PrivateDir = *privateDir
	}
	if *stateDir != "" {
		cfg.StateDir = *stateDir
	}
	if err := cfg.Validate(); err != nil {
		return err
	}

	now := time.Now().UTC()
	curID, err := LoadOrCreateIdentity(cfg.PrivateDir, now)
	if err != nil {
		return err
	}
	curClient, err := NewClient(cfg, curID)
	if err != nil {
		return err
	}
	newID, _, err := RotateIdentity(context.Background(), cfg, curClient, now)
	if err != nil {
		return err
	}
	return json.NewEncoder(stdout).Encode(map[string]string{
		"old_spki": curID.SPKI,
		"new_spki": newID.SPKI,
		"status":   "rotated_pending_server_promotion",
	})
}
