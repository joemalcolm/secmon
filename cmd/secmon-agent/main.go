// secmon-agent runs collector executables, assembles their key=value output
// into a full snapshot, and pushes it to secmon-server.
//
// Collectors run in lexical order. The first one to emit asset.id fixes the
// asset identity; later collectors see it as $SECMON_ASSET_ID.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"time"

	"secmon/internal/proto"
)

const agentVersion = "0.1.0"

type config struct {
	collectors string
	server     string
	token      string
	stateDir   string
	interval   time.Duration
	timeout    time.Duration
	dryRun     bool
}

func main() {
	var c config
	flag.StringVar(&c.collectors, "collectors", "./collectors/"+runtime.GOOS, "directory of collector executables")
	flag.StringVar(&c.server, "server", "http://127.0.0.1:8080", "secmon-server base URL")
	flag.StringVar(&c.token, "token", os.Getenv("SECMON_TOKEN"), "bearer token (or $SECMON_TOKEN)")
	flag.StringVar(&c.stateDir, "state-dir", "/var/lib/secmon", "persistent agent state (sequence number, fallback asset id)")
	flag.DurationVar(&c.interval, "interval", 0, "run every interval; 0 runs once and exits")
	flag.DurationVar(&c.timeout, "collector-timeout", 30*time.Second, "per-collector timeout")
	flag.BoolVar(&c.dryRun, "dry-run", false, "print the snapshot instead of pushing it")
	flag.Parse()

	if err := os.MkdirAll(c.stateDir, 0o700); err != nil {
		log.Fatalf("state dir: %v", err)
	}
	for {
		if err := runOnce(c); err != nil {
			log.Printf("run failed: %v", err)
			if c.interval == 0 {
				os.Exit(1)
			}
		}
		if c.interval == 0 {
			return
		}
		time.Sleep(c.interval)
	}
}

func runOnce(c config) error {
	snap, err := collect(c)
	if err != nil {
		return err
	}
	body, err := json.Marshal(snap)
	if err != nil {
		return err
	}
	if c.dryRun {
		var out bytes.Buffer
		json.Indent(&out, body, "", "  ")
		fmt.Println(out.String())
		return nil
	}
	req, err := http.NewRequest("POST", strings.TrimRight(c.server, "/")+"/v1/snapshot", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if c.token != "" {
		req.Header.Set("Authorization", "Bearer "+c.token)
	}
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode/100 != 2 {
		return fmt.Errorf("server: %s", resp.Status)
	}
	log.Printf("pushed snapshot seq=%d asset=%s keys=%d", snap.Seq, snap.AssetID, len(snap.KV))
	return nil
}

func collect(c config) (*proto.Snapshot, error) {
	entries, err := os.ReadDir(c.collectors)
	if err != nil {
		return nil, err
	}
	var names []string
	for _, e := range entries {
		// Stat, not e.Info(): collectors may be symlinks into a shared tree.
		if fi, err := os.Stat(filepath.Join(c.collectors, e.Name())); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			names = append(names, e.Name())
		}
	}
	if len(names) == 0 {
		return nil, fmt.Errorf("no executable collectors in %s", c.collectors)
	}
	sort.Strings(names)

	kv := map[string]string{}
	blobs := map[string]string{}
	assetID := ""
	for _, name := range names {
		env := append(os.Environ(), "SECMON_STATE_DIR="+c.stateDir)
		if assetID != "" {
			env = append(env, "SECMON_ASSET_ID="+assetID)
		}
		out, err := runCollector(filepath.Join(c.collectors, name), env, c.timeout)
		status := "ok"
		if err != nil {
			status = "error"
			log.Printf("collector %s: %v", name, err)
		}
		warns, perr := proto.Parse(bytes.NewReader(out), kv, blobs)
		for _, w := range warns {
			log.Printf("collector %s: %s", name, w)
		}
		if perr != nil {
			status = "error"
		}
		kv["agent.collector."+strings.TrimSuffix(name, filepath.Ext(name))] = status
		if assetID == "" {
			assetID = kv["asset.id"]
		}
	}
	if assetID == "" {
		return nil, fmt.Errorf("no collector emitted asset.id")
	}

	seq, err := nextSeq(c.stateDir)
	if err != nil {
		return nil, err
	}
	kv["agent.version"] = agentVersion
	kv["agent.goos"] = runtime.GOOS
	kv["agent.interval"] = strconv.Itoa(int(c.interval.Seconds()))
	return &proto.Snapshot{
		Proto:       proto.Version,
		AssetID:     assetID,
		Seq:         seq,
		CollectedAt: time.Now().Unix(),
		KV:          kv,
		Blobs:       blobs,
	}, nil
}

func runCollector(path string, env []string, timeout time.Duration) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, path)
	cmd.Env = env
	cmd.Stderr = os.Stderr
	return cmd.Output()
}

// nextSeq persists a monotonically increasing sequence number so the server
// can spot replays and agent state resets.
func nextSeq(dir string) (uint64, error) {
	p := filepath.Join(dir, "seq")
	var n uint64
	if b, err := os.ReadFile(p); err == nil {
		n, _ = strconv.ParseUint(strings.TrimSpace(string(b)), 10, 64)
	}
	n++
	tmp := p + ".tmp"
	if err := os.WriteFile(tmp, []byte(strconv.FormatUint(n, 10)+"\n"), 0o600); err != nil {
		return 0, err
	}
	return n, os.Rename(tmp, p)
}
