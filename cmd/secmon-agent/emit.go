package main

import (
	"bytes"
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/exec"
	"sort"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/registry"
)

// runEmit implements the $SECMON_EMIT helper (§5.4):
//
//	emit kv   <key> <value>
//	emit list <key> [elem ...]   # reads LF-separated elements from stdin when no elem args are given
func runEmit(args []string, stdin io.Reader, stdout io.Writer) error {
	if len(args) < 2 {
		return errors.New("usage: emit kv <key> <value> | emit list <key> [elem ...]")
	}
	switch args[0] {
	case "kv":
		if len(args) != 3 {
			return errors.New("usage: emit kv <key> <value>")
		}
		rec, err := proto.EncodeKVRecord(args[1], args[2])
		if err != nil {
			return err
		}
		_, err = stdout.Write(rec)
		return err

	case "list":
		key := args[1]
		var items []string
		if len(args) > 2 {
			items = args[2:]
		} else {
			var err error
			items, err = readLFList(stdin)
			if err != nil {
				return err
			}
		}
		rec, err := proto.EncodeListRecord(key, items)
		if err != nil {
			return err
		}
		_, err = stdout.Write(rec)
		return err

	default:
		return fmt.Errorf("unknown emit mode %q (want kv or list)", args[0])
	}
}

func readLFList(r io.Reader) ([]string, error) {
	// Cap read slightly above MaxListTotalBytes + MaxListElements (for LF separators).
	const maxStdin = proto.MaxListTotalBytes + proto.MaxListElements + 1
	data, err := io.ReadAll(io.LimitReader(r, maxStdin+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxStdin {
		return nil, fmt.Errorf("list stdin: %w", proto.ErrTooLarge)
	}
	if len(data) == 0 {
		return []string{}, nil
	}
	// Strip a single trailing LF if present.
	if data[len(data)-1] == '\n' {
		data = data[:len(data)-1]
	}
	rawLines := bytes.Split(data, []byte{'\n'})
	items := make([]string, len(rawLines))
	for i, b := range rawLines {
		items[i] = string(b)
	}
	return items, nil
}

// runCollectorCmd implements `secmon-agent run-collector <path> [--pretty]` (§5.4).
func runCollectorCmd(args []string, selfExe string, stdout, stderr io.Writer) error {
	fs := flag.NewFlagSet("run-collector", flag.ContinueOnError)
	fs.SetOutput(stderr)
	pretty := fs.Bool("pretty", false, "display parsed collector output in readable form")
	timeout := fs.Duration("timeout", 30*time.Second, "collector execution timeout")
	stateDir := fs.String("state-dir", "", "SECMON_STATE_DIR for the collector (defaults to a temporary dir)")
	subject := fs.String("subject", "self", "SECMON_SUBJECT value")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 1 {
		return errors.New("usage: secmon-agent run-collector [--pretty] [--timeout 30s] <path>")
	}
	collectorPath := fs.Arg(0)

	dir := *stateDir
	if dir == "" {
		tmp, err := os.MkdirTemp("", "secmon-run-collector-*")
		if err != nil {
			return err
		}
		defer os.RemoveAll(tmp)
		dir = tmp
	}

	ctx, cancel := context.WithTimeout(context.Background(), *timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, collectorPath)
	cmd.Stdin = nil // /dev/null
	cmd.Stderr = stderr
	cmd.Env = setEnv(os.Environ(), map[string]string{
		"LC_ALL":           "C",
		"SECMON_STATE_DIR": dir,
		"SECMON_SUBJECT":   *subject,
		"SECMON_EMIT":      selfExe,
	})

	rawOut, err := cmd.Output()
	if err != nil {
		return fmt.Errorf("collector %s failed: %w", collectorPath, err)
	}
	parsed, err := proto.ParseCollectorOutput(bytes.NewReader(rawOut))
	if err != nil {
		return fmt.Errorf("collector %s output invalid: %w", collectorPath, err)
	}

	// Validate values and purl lists against the key registry.
	now := time.Now().UTC()
	for k, v := range parsed.KV {
		if err := registry.ValidateValue(k, v, now, registry.DefaultMaxClockSkew); err != nil {
			fmt.Fprintf(stderr, "warning: %v\n", err)
		}
		if base, ok := strings.CutSuffix(k, ".sha256"); ok {
			if items, exists := parsed.Lists[v]; exists {
				if err := registry.ValidateList(base, items); err != nil {
					fmt.Fprintf(stderr, "warning: %v\n", err)
				}
			}
		}
	}

	if !*pretty {
		_, err = stdout.Write(rawOut)
		return err
	}

	keys := make([]string, 0, len(parsed.KV))
	for k := range parsed.KV {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(stdout, "%s = %s\n", k, parsed.KV[k])
		if base, ok := strings.CutSuffix(k, ".sha256"); ok {
			if items, exists := parsed.Lists[parsed.KV[k]]; exists {
				fmt.Fprintf(stdout, "  [%s: %d items]\n", base, len(items))
				for i, item := range items {
					if i >= 10 {
						fmt.Fprintf(stdout, "  ... (%d more)\n", len(items)-i)
						break
					}
					fmt.Fprintf(stdout, "  - %s\n", item)
				}
			}
		}
	}
	return nil
}

func setEnv(base []string, overrides map[string]string) []string {
	out := make([]string, 0, len(base)+len(overrides))
	for _, entry := range base {
		k, _, ok := strings.Cut(entry, "=")
		if ok {
			if _, drop := overrides[k]; drop {
				continue
			}
		}
		out = append(out, entry)
	}
	keys := make([]string, 0, len(overrides))
	for k := range overrides {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		out = append(out, k+"="+overrides[k])
	}
	return out
}
