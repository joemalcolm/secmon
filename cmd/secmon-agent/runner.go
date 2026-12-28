package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/joemalcolm/secmon/internal/clock"
	"github.com/joemalcolm/secmon/internal/proto"
)

// Runner executes collectors for configured subjects and assembles protocol v2 snapshots.
type Runner struct {
	Cfg     Config
	SelfExe string
	Clock   clock.Clock
	Stderr  io.Writer
}

// CollectSubject runs every executable collector in collectorDir in lexical order
// and builds a validated protocol v2 Snapshot (§5, §6.3).
//
// Invariants:
//   - Each collector gets its own isolated SECMON_STATE_DIR (<state_dir>/<subject>/<collector>/).
//   - Failed/timed-out/malformed collectors fail closed: stdout is discarded and kv is empty.
//   - Intra-agent ownership (§5.6): first collector to emit a key wins; conflicts go to agent.warnings.
//   - When dryRun is true, seq on disk is NOT touched (uses seq=1 for preview).
func (r *Runner) CollectSubject(ctx context.Context, subjectName, collectorDir string, dryRun bool) (*proto.Snapshot, error) {
	entries, err := os.ReadDir(collectorDir)
	if err != nil {
		return nil, fmt.Errorf("read collectors dir %s: %w", collectorDir, err)
	}
	var names []string
	for _, e := range entries {
		full := filepath.Join(collectorDir, e.Name())
		fi, err := os.Stat(full) // follow symlinks (§5.1)
		if err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no executable collectors in %s", collectorDir)
	}
	sort.Strings(names)
	// Reserve 1 collector slot for the pseudo-collector "agent".
	if len(names) >= proto.MaxCollectors {
		return nil, fmt.Errorf("too many collectors (%d >= %d)", len(names), proto.MaxCollectors)
	}

	absColDir, err := filepath.Abs(collectorDir)
	if err != nil {
		return nil, err
	}
	absStateDir, err := filepath.Abs(r.Cfg.StateDir)
	if err != nil {
		return nil, err
	}
	subDir := subjectDirName(subjectName)

	collectors := make(map[string]proto.CollectorResult, len(names)+1)
	allLists := make(map[string][]string)
	owners := make(map[string]string) // key -> first owning collector
	var warnings []string
	agentKV := map[string]string{
		"agent.version":  agentVersion,
		"agent.interval": strconv.Itoa(int(r.Cfg.Interval.Duration.Seconds())),
	}

	resolvedAssetID := ""
	for _, name := range names {
		colPath := filepath.Join(absColDir, name)
		colKey := collectorStatusKey(name)
		colStateDir := filepath.Join(absStateDir, subDir, name)
		if err := os.MkdirAll(colStateDir, 0o700); err != nil {
			return nil, fmt.Errorf("create collector state dir %s: %w", colStateDir, err)
		}

		overrides := map[string]string{
			"LC_ALL":           "C",
			"SECMON_STATE_DIR": colStateDir,
			"SECMON_SUBJECT":   subjectName,
			"SECMON_EMIT":      r.SelfExe,
			"TMPDIR":           colStateDir,
		}
		// §5.1: preserve operator $SECMON_ASSET_ID for the first collector; once
		// asset.id is resolved, set (replacing any prior value) for subsequent collectors.
		if resolvedAssetID != "" {
			overrides["SECMON_ASSET_ID"] = resolvedAssetID
		}
		env := setEnv(os.Environ(), overrides)

		start := time.Now()
		stdout, runErr := r.execCollector(ctx, colPath, colStateDir, env)
		elapsedMs := time.Since(start).Milliseconds()

		if runErr != nil {
			collectors[name] = proto.CollectorResult{
				Status: "error",
				Ms:     elapsedMs,
				Error:  sanitizeError(runErr.Error()),
				KV:     map[string]string{},
			}
			agentKV["agent.collector."+colKey] = "error"
			continue
		}

		parsed, parseErr := proto.ParseCollectorOutput(bytes.NewReader(stdout))
		if parseErr != nil {
			// §5.3: fail closed — discard partial output completely.
			collectors[name] = proto.CollectorResult{
				Status: "error",
				Ms:     elapsedMs,
				Error:  sanitizeError(parseErr.Error()),
				KV:     map[string]string{},
			}
			agentKV["agent.collector."+colKey] = "error"
			continue
		}

		// §5.6: intra-agent key ownership — first collector wins.
		keptKV := make(map[string]string, len(parsed.KV))
		kvKeys := make([]string, 0, len(parsed.KV))
		for k := range parsed.KV {
			kvKeys = append(kvKeys, k)
		}
		sort.Strings(kvKeys)
		for _, k := range kvKeys {
			if prevOwner, exists := owners[k]; exists {
				warnings = append(warnings, fmt.Sprintf("key conflict: %s already owned by %s (ignored from %s)", k, prevOwner, name))
				continue
			}
			owners[k] = name
			keptKV[k] = parsed.KV[k]
		}

		// Attach only lists referenced by keptKV.
		for k, v := range keptKV {
			if strings.HasSuffix(k, ".sha256") {
				if items, ok := parsed.Lists[v]; ok {
					allLists[v] = items
				}
			}
		}

		if resolvedAssetID == "" {
			if id, ok := keptKV["asset.id"]; ok {
				resolvedAssetID = id
			}
		}

		collectors[name] = proto.CollectorResult{
			Status: "ok",
			Ms:     elapsedMs,
			KV:     keptKV,
		}
		agentKV["agent.collector."+colKey] = "ok"
	}

	if resolvedAssetID == "" {
		return nil, errors.New("no collector emitted asset.id")
	}
	if !proto.ValidAssetID(resolvedAssetID) {
		return nil, fmt.Errorf("invalid resolved asset.id %q", resolvedAssetID)
	}

	if len(warnings) > 0 {
		w := strings.Join(warnings, "; ")
		if len(w) > proto.MaxScalarBytes {
			w = truncateUTF8(w, proto.MaxScalarBytes)
		}
		agentKV["agent.warnings"] = w
	}
	collectors["agent"] = proto.CollectorResult{
		Status: "ok",
		KV:     agentKV,
	}

	var seq uint64 = 1
	if !dryRun {
		var err error
		seq, err = nextSeq(r.Cfg.PrivateDir, subjectName)
		if err != nil {
			return nil, fmt.Errorf("nextSeq: %w", err)
		}
	}

	now := r.Clock.Now()
	snap := &proto.Snapshot{
		Proto:       proto.Version,
		AssetID:     resolvedAssetID,
		Seq:         seq,
		CollectedAt: now.Unix(),
		Collectors:  collectors,
	}
	if len(allLists) > 0 {
		snap.Lists = allLists
	}
	if err := proto.ValidateSnapshot(snap); err != nil {
		return nil, fmt.Errorf("assembled snapshot invalid: %w", err)
	}
	return snap, nil
}

func (r *Runner) execCollector(ctx context.Context, collectorPath, collectorStateDir string, env []string) ([]byte, error) {
	cctx, cancel := context.WithTimeout(ctx, r.Cfg.CollectorTimeout.Duration)
	defer cancel()

	var cmd *exec.Cmd
	useSandbox := r.Cfg.Sandbox != "off" && sandboxSupported() && r.SelfExe != ""
	if useSandbox {
		mode := r.Cfg.Sandbox
		if mode == "" {
			mode = "auto"
		}
		args := buildSandboxArgs(mode, collectorPath, r.SelfExe, collectorStateDir)
		cmd = exec.CommandContext(cctx, r.SelfExe, args...)
	} else {
		cmd = exec.CommandContext(cctx, collectorPath)
	}
	cmd.Env = env
	cmd.Stdin = nil // /dev/null
	var stderrBuf bytes.Buffer
	cmd.Stderr = &limitedBuffer{buf: &stderrBuf, max: proto.MaxCollectorErrorBytes}

	out, err := cmd.Output()
	if err != nil {
		if errors.Is(cctx.Err(), context.DeadlineExceeded) {
			return nil, fmt.Errorf("timed out after %s", r.Cfg.CollectorTimeout.Duration)
		}
		msg := strings.TrimSpace(stderrBuf.String())
		if msg != "" {
			return nil, fmt.Errorf("%v: %s", err, msg)
		}
		return nil, err
	}
	return out, nil
}

type limitedBuffer struct {
	buf *bytes.Buffer
	max int
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	rem := l.max - l.buf.Len()
	if rem > 0 {
		if len(p) > rem {
			l.buf.Write(p[:rem])
		} else {
			l.buf.Write(p)
		}
	}
	return len(p), nil
}

func collectorStatusKey(name string) string {
	return strings.TrimSuffix(name, filepath.Ext(name))
}

func sanitizeError(s string) string {
	var b strings.Builder
	for _, r := range s {
		if r == 0 || r == '\n' || r == '\r' || r == '\t' || r < 0x20 || r == 0x7f {
			b.WriteByte(' ')
		} else if r == utf8.RuneError {
			b.WriteByte('?')
		} else {
			b.WriteRune(r)
		}
	}
	clean := strings.TrimSpace(b.String())
	return truncateUTF8(clean, proto.MaxCollectorErrorBytes)
}

func truncateUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	// Walk back to a valid UTF-8 rune boundary.
	for maxBytes > 0 && !utf8.RuneStart(s[maxBytes]) {
		maxBytes--
	}
	return s[:maxBytes]
}
