// Package svc implements service collector helpers (§8.3):
//   - generic svc-records passthrough from local status files or localhost APIs
//     (enforcing strict timeouts, body size caps, and disabled redirects)
//   - lockfile-to-purl extractors for Go (go.sum), Node (package-lock.json),
//     and PHP (composer.lock) producing canonical purls for app.deps / app.deps_dev.
package svc

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/proto"
	"github.com/joemalcolm/secmon/internal/registry"
)

// ReadRecordsFile reads and strictly validates §5.2 JSONL records from a local status file.
func ReadRecordsFile(path string) (*proto.CollectorOutput, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return proto.ParseCollectorOutput(f)
}

// FetchRecordsHTTP fetches §5.2 JSONL records from a local service API endpoint.
// Per §8.3: enforces a strict timeout, caps response body size at
// proto.MaxCollectorOutputBytes, and disables HTTP redirects to prevent SSRF.
func FetchRecordsHTTP(ctx context.Context, endpoint, bearerToken string, timeout time.Duration) (*proto.CollectorOutput, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	client := &http.Client{
		Timeout: timeout,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("HTTP redirects are disabled for service collectors (§8.3)")
		},
	}
	cctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(cctx, http.MethodGet, endpoint, nil)
	if err != nil {
		return nil, err
	}
	if bearerToken != "" {
		req.Header.Set("Authorization", "Bearer "+bearerToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("service endpoint returned HTTP %d", resp.StatusCode)
	}
	return proto.ParseCollectorOutput(resp.Body)
}

// ParseGoSum extracts sorted, deduplicated pkg:golang/<module>@<version> purls
// from a go.sum file (§8.2, §8.3).
func ParseGoSum(r io.Reader) ([]string, error) {
	seen := make(map[string]struct{})
	sc := bufio.NewScanner(io.LimitReader(r, proto.MaxListTotalBytes))
	sc.Buffer(make([]byte, 16*1024), 1024*1024)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 {
			continue
		}
		mod := fields[0]
		ver := strings.TrimSuffix(fields[1], "/go.mod")
		if mod == "" || ver == "" {
			continue
		}
		p := "pkg:golang/" + encodePURLPath(mod) + "@" + encodePURLComponent(ver)
		if err := registry.ValidatePURL(p); err != nil {
			return nil, fmt.Errorf("go.sum %s@%s: %w", mod, ver, err)
		}
		seen[p] = struct{}{}
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	return sortedKeys(seen), nil
}

// ParsePackageLockJSON extracts sorted, deduplicated pkg:npm purls from npm
// package-lock.json (v2/v3 "packages" map), separating runtime (app.deps) and
// development (app.deps_dev) dependencies (§8.2, §8.3).
func ParsePackageLockJSON(r io.Reader) (runtimeDeps, devDeps []string, err error) {
	raw, err := io.ReadAll(io.LimitReader(r, proto.MaxCollectorOutputBytes))
	if err != nil {
		return nil, nil, err
	}
	var doc struct {
		Packages map[string]struct {
			Name    string `json:"name"`
			Version string `json:"version"`
			Dev     bool   `json:"dev"`
		} `json:"packages"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse package-lock.json: %w", err)
	}

	rtSeen := make(map[string]struct{})
	devSeen := make(map[string]struct{})
	for path, pkg := range doc.Packages {
		if path == "" || pkg.Version == "" {
			continue // root project or unversioned link
		}
		name := pkg.Name
		if name == "" {
			if idx := strings.LastIndex(path, "node_modules/"); idx >= 0 {
				name = path[idx+len("node_modules/"):]
			}
		}
		if name == "" {
			continue
		}
		p := "pkg:npm/" + encodeNPMName(name) + "@" + encodePURLComponent(pkg.Version)
		if err := registry.ValidatePURL(p); err != nil {
			return nil, nil, fmt.Errorf("package-lock %s@%s: %w", name, pkg.Version, err)
		}
		if pkg.Dev {
			devSeen[p] = struct{}{}
		} else {
			rtSeen[p] = struct{}{}
		}
	}
	// If a package appears as both runtime and dev, keep it in runtime only.
	for p := range rtSeen {
		delete(devSeen, p)
	}
	return sortedKeys(rtSeen), sortedKeys(devSeen), nil
}

// ParseComposerLock extracts sorted pkg:composer purls from composer.lock.
func ParseComposerLock(r io.Reader) (runtimeDeps, devDeps []string, err error) {
	raw, err := io.ReadAll(io.LimitReader(r, proto.MaxCollectorOutputBytes))
	if err != nil {
		return nil, nil, err
	}
	type item struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	}
	var doc struct {
		Packages    []item `json:"packages"`
		PackagesDev []item `json:"packages-dev"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return nil, nil, fmt.Errorf("parse composer.lock: %w", err)
	}
	build := func(items []item) ([]string, error) {
		seen := make(map[string]struct{}, len(items))
		for _, it := range items {
			if it.Name == "" || it.Version == "" {
				continue
			}
			p := "pkg:composer/" + encodePURLPath(it.Name) + "@" + encodePURLComponent(it.Version)
			if err := registry.ValidatePURL(p); err != nil {
				return nil, fmt.Errorf("composer.lock %s@%s: %w", it.Name, it.Version, err)
			}
			seen[p] = struct{}{}
		}
		return sortedKeys(seen), nil
	}
	runtimeDeps, err = build(doc.Packages)
	if err != nil {
		return nil, nil, err
	}
	devDeps, err = build(doc.PackagesDev)
	if err != nil {
		return nil, nil, err
	}
	return runtimeDeps, devDeps, nil
}

func encodeNPMName(name string) string {
	// Per purl-spec for npm: scoped "@scope/pkg" encodes '@' as "%40".
	parts := strings.Split(name, "/")
	for i, part := range parts {
		parts[i] = strings.ReplaceAll(encodePURLComponent(part), "@", "%40")
	}
	return strings.Join(parts, "/")
}

func encodePURLPath(path string) string {
	parts := strings.Split(path, "/")
	for i, part := range parts {
		parts[i] = encodePURLComponent(part)
	}
	return strings.Join(parts, "/")
}

func encodePURLComponent(s string) string {
	// url.PathEscape preserves '/', so encode '/' explicitly if present.
	return strings.ReplaceAll(url.PathEscape(s), "/", "%2F")
}

func sortedKeys(m map[string]struct{}) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}
