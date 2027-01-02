// Package registry defines the secmon v2 key namespace (§8), typed value
// validation (§5.5), profile required keys (§8.1), volatile keys (§13), and
// reserved/observer prefix helpers.
package registry

import (
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/joemalcolm/secmon/internal/proto"
)

// DefaultMaxClockSkew is the default allowed forward skew for past-oriented
// timestamps and snapshot collected_at (§5.5, §6.3, §15).
const DefaultMaxClockSkew = 5 * time.Minute

// ValueType identifies the validation rule for a registered key (§5.5).
type ValueType int

const (
	TypeString ValueType = iota
	TypeInt
	TypeTime     // unix seconds; if PastOnly, <= serverNow + maxClockSkew
	TypeDate     // ISO 8601 YYYY-MM-DD
	TypeEnum     // one of KeySpec.Enum
	TypeHash     // 96 lowercase hex chars (SHA-384)
	TypeList     // list of strings; represented in kv as .sha384 + .count
	TypeListPURL // list of purls (<=512 B each)
)

// Profile identifies a subject profile (§1.2).
type Profile string

const (
	ProfileSystem  Profile = "system"
	ProfileService Profile = "service"
)

// KeySpec describes one registered secmon key.
type KeySpec struct {
	Type     ValueType
	PastOnly bool     // applies to TypeTime
	Enum     []string // applies to TypeEnum
	Volatile bool
}

var exactKeys = map[string]KeySpec{
	// Identity & classification (§4, §8.1)
	"asset.id":           {Type: TypeString},
	"asset.id_source":    {Type: TypeString},
	"asset.kind":         {Type: TypeEnum, Enum: []string{"host", "vm", "container", "zone", "jail", "service"}},
	"asset.profile":      {Type: TypeEnum, Enum: []string{"system", "service"}},
	"asset.lifecycle":    {Type: TypeEnum, Enum: []string{"long", "ephemeral"}},
	"asset.support_tier": {Type: TypeEnum, Enum: []string{"standard", "lts", "esm", "elts", "eus"}},
	"asset.group":        {Type: TypeString},
	"asset.parent":       {Type: TypeString},
	"asset.previous_id":  {Type: TypeString},

	// Host, virt, container, k8s (§8.1)
	"host.name":              {Type: TypeString},
	"host.arch":              {Type: TypeEnum, Enum: []string{"amd64", "arm32", "arm64", "ia64", "ppc32", "ppc64", "riscv64", "s390x", "x86"}},
	"kernel.machine":         {Type: TypeString},
	"virt.type":              {Type: TypeString},
	"container.id":           {Type: TypeString},
	"container.runtime":      {Type: TypeString},
	"container.image.name":   {Type: TypeString},
	"container.image.digest": {Type: TypeString},
	"k8s.namespace.name":     {Type: TypeString},
	"k8s.pod.name":           {Type: TypeString},

	// Boot (§8.1)
	"boot.id":       {Type: TypeString},
	"boot.time":     {Type: TypeTime, PastOnly: true},
	"proc1.started": {Type: TypeTime, PastOnly: true},

	// OS & kernel (§8.1)
	"os.type":        {Type: TypeEnum, Enum: []string{"linux", "freebsd", "solaris", "openbsd", "netbsd", "darwin", "windows", "aix", "dragonflybsd", "hpux", "zos"}},
	"os.id":          {Type: TypeString},
	"os.name":        {Type: TypeString},
	"os.version":     {Type: TypeString},
	"os.description": {Type: TypeString},
	"os.support_end": {Type: TypeDate},
	"kernel.name":    {Type: TypeString},
	"kernel.release": {Type: TypeString},
	"kernel.version": {Type: TypeString},

	// Packages (§8.1)
	"pkg.manager":         {Type: TypeEnum, Enum: []string{"dpkg", "rpm", "apk", "pkg", "pkgsrc", "ips", "none"}},
	"pkg.inventory":       {Type: TypeListPURL},
	"pkg.reboot_required": {Type: TypeEnum, Enum: []string{"yes", "no"}},
	"pkg.audit":           {Type: TypeList},

	// Logging (§8.1)
	"log.syslog":           {Type: TypeString},
	"log.forwarder":        {Type: TypeString},
	"log.auditd":           {Type: TypeEnum, Enum: []string{"running", "stopped"}},
	"log.canary.nonce":     {Type: TypeString, Volatile: true},
	"log.canary.submitted": {Type: TypeEnum, Enum: []string{"yes", "no"}},
	"log.canary.local":     {Type: TypeEnum, Enum: []string{"found", "absent"}},

	// Agent (§8.1)
	"agent.version":  {Type: TypeString},
	"agent.interval": {Type: TypeInt},
	"agent.warnings": {Type: TypeString},

	// Service & app (§8.3)
	"service.name":    {Type: TypeString},
	"service.version": {Type: TypeString},
	"app.commit":      {Type: TypeString},
	"app.deployed_at": {Type: TypeTime, PastOnly: true},
	"app.deps":        {Type: TypeListPURL},
	"app.deps_dev":    {Type: TypeListPURL},

	// TLS, HTTP, DNS (§8.3)
	"tls.cert.sha384":    {Type: TypeHash},
	"tls.cert.not_after": {Type: TypeTime, PastOnly: false},
	"tls.cert.issuer":    {Type: TypeString},
	"tls.cert.sans":      {Type: TypeList},
	"http.status":        {Type: TypeInt},
	"http.server":        {Type: TypeString},
	"http.hsts":          {Type: TypeEnum, Enum: []string{"yes", "no"}},
	"dns.a":              {Type: TypeList},
	"dns.aaaa":           {Type: TypeList},
}

// Lookup returns the KeySpec for k (after stripping any ext.<alias>. prefix).
// It also handles dynamic keys (agent.collector.<name>, sync.<source>.*, and
// .sha384/.count metadata keys for registered list keys).
func Lookup(k string) (KeySpec, bool) {
	if _, bare, ok := StripObserverPrefix(k); ok {
		k = bare
	}
	if spec, ok := exactKeys[k]; ok {
		return spec, true
	}
	// List metadata keys: <list>.sha384 -> TypeHash, <list>.count -> TypeInt.
	if base, ok := strings.CutSuffix(k, ".sha384"); ok {
		if ls, exists := exactKeys[base]; exists && (ls.Type == TypeList || ls.Type == TypeListPURL) {
			return KeySpec{Type: TypeHash}, true
		}
	}
	if base, ok := strings.CutSuffix(k, ".count"); ok {
		if ls, exists := exactKeys[base]; exists && (ls.Type == TypeList || ls.Type == TypeListPURL) {
			return KeySpec{Type: TypeInt}, true
		}
	}
	// agent.collector.<name>
	if rest, ok := strings.CutPrefix(k, "agent.collector."); ok && rest != "" && !strings.Contains(rest, ".") {
		return KeySpec{Type: TypeEnum, Enum: []string{"ok", "error"}}, true
	}
	// sync.<source>.<field> where <source> matches [a-z0-9_-]+
	if rest, ok := strings.CutPrefix(k, "sync."); ok {
		src, field, ok := strings.Cut(rest, ".")
		if ok && validSourceSegment(src) {
			switch field {
			case "status":
				return KeySpec{Type: TypeEnum, Enum: []string{"ok", "error"}}, true
			case "error", "upstream_version":
				return KeySpec{Type: TypeString}, true
			case "last_attempt", "last_success":
				return KeySpec{Type: TypeTime, PastOnly: true, Volatile: true}, true
			case "records":
				return KeySpec{Type: TypeInt}, true
			}
		}
	}
	return KeySpec{}, false
}

func validSourceSegment(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-') {
			return false
		}
	}
	return true
}

// IsVolatile reports whether k is a volatile key whose history is not kept (§13).
func IsVolatile(k string) bool {
	spec, ok := Lookup(k)
	return ok && spec.Volatile
}

// IsReservedServerKey reports whether k is in the server-derived srv.* namespace.
func IsReservedServerKey(k string) bool { return strings.HasPrefix(k, "srv.") }

// IsObserverKey reports whether k is in the observer ext.* namespace.
func IsObserverKey(k string) bool { return strings.HasPrefix(k, "ext.") }

// IsExperimentalKey reports whether k is in the experimental x.* namespace.
func IsExperimentalKey(k string) bool { return strings.HasPrefix(k, "x.") }

// StripObserverPrefix strips "ext.<alias>." from k and returns (alias, bareKey, true).
func StripObserverPrefix(k string) (alias, bare string, ok bool) {
	rest, found := strings.CutPrefix(k, "ext.")
	if !found {
		return "", k, false
	}
	a, b, found := strings.Cut(rest, ".")
	if !found || a == "" || b == "" {
		return "", k, false
	}
	return a, b, true
}

// ValidateValue validates a scalar key-value pair against the registry (§5.5).
// Unregistered keys pass as plain strings (assuming proto.ValidScalar).
func ValidateValue(key, val string, serverNow time.Time, maxClockSkew time.Duration) error {
	if !proto.ValidScalar(val) {
		return fmt.Errorf("invalid scalar for %q", key)
	}
	spec, ok := Lookup(key)
	if !ok {
		return nil
	}
	switch spec.Type {
	case TypeString:
		if key == "asset.id" && !proto.ValidAssetID(val) {
			return fmt.Errorf("invalid asset.id %q", val)
		}
		return nil
	case TypeInt:
		_, err := parseStrictInt(val)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		return nil
	case TypeTime:
		n, err := parseStrictInt(val)
		if err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		if spec.PastOnly {
			limit := serverNow.Unix() + int64(maxClockSkew.Seconds())
			if n > limit {
				return fmt.Errorf("%s=%d exceeds server_now + max_clock_skew (%d)", key, n, limit)
			}
		}
		return nil
	case TypeDate:
		if err := validateISODate(val); err != nil {
			return fmt.Errorf("%s: %w", key, err)
		}
		return nil
	case TypeEnum:
		for _, allowed := range spec.Enum {
			if val == allowed {
				return nil
			}
		}
		return fmt.Errorf("%s=%q not in allowed enum %v", key, val, spec.Enum)
	case TypeHash:
		if !proto.ValidHash(val) {
			return fmt.Errorf("%s=%q is not a 96-char lowercase hex SHA-384", key, val)
		}
		return nil
	case TypeList, TypeListPURL:
		return fmt.Errorf("%s is a list key and must be represented via .sha384/.count", key)
	default:
		return nil
	}
}

// ValidateList validates the elements of a list key against the registry.
// For purl list keys (pkg.inventory, app.deps, app.deps_dev), every element
// must be a valid purl (<= 512 bytes).
func ValidateList(key string, items []string) error {
	spec, ok := Lookup(key)
	if !ok {
		return nil
	}
	if spec.Type != TypeList && spec.Type != TypeListPURL {
		return fmt.Errorf("%s is not a list key", key)
	}
	if spec.Type == TypeListPURL {
		for i, item := range items {
			if err := ValidatePURL(item); err != nil {
				return fmt.Errorf("%s[%d]: %w", key, i, err)
			}
		}
	}
	return nil
}

// RequiredKeys returns the required scalar/metadata keys for profile (§8.1),
// given current state (used to exempt pkg.inventory when pkg.manager=none).
func RequiredKeys(profile Profile, state map[string]string) []string {
	req := []string{
		"asset.id",
		"asset.id_source",
		"asset.kind",
		"asset.profile",
		"asset.lifecycle",
		"agent.version",
		"agent.interval",
	}
	if profile == ProfileSystem {
		req = append(req,
			"host.name",
			"host.arch",
			"boot.id",
			"boot.time",
			"os.type",
			"os.id",
			"os.version",
			"kernel.name",
			"kernel.release",
			"pkg.manager",
			"log.syslog",
			"log.forwarder",
			"log.canary.nonce",
			"log.canary.submitted",
		)
		if state["pkg.manager"] != "none" {
			req = append(req, "pkg.inventory.sha384", "pkg.inventory.count")
		}
	}
	return req
}

// MissingRequiredKeys returns all required keys absent from state for profile.
func MissingRequiredKeys(profile Profile, state map[string]string) []string {
	var missing []string
	for _, k := range RequiredKeys(profile, state) {
		if _, ok := state[k]; !ok {
			missing = append(missing, k)
		}
	}
	return missing
}

// parseStrictInt enforces §5.5 int grammar: ^-?[0-9]{1,18}$.
func parseStrictInt(s string) (int64, error) {
	if len(s) == 0 {
		return 0, errors.New("empty integer")
	}
	digits := s
	if s[0] == '-' {
		digits = s[1:]
	}
	if len(digits) == 0 || len(digits) > 18 {
		return 0, fmt.Errorf("invalid integer %q", s)
	}
	for i := 0; i < len(digits); i++ {
		if digits[i] < '0' || digits[i] > '9' {
			return 0, fmt.Errorf("invalid integer %q", s)
		}
	}
	return strconv.ParseInt(s, 10, 64)
}

func validateISODate(s string) error {
	if len(s) != 10 || s[4] != '-' || s[7] != '-' {
		return fmt.Errorf("invalid date %q (want YYYY-MM-DD)", s)
	}
	for _, idx := range []int{0, 1, 2, 3, 5, 6, 8, 9} {
		if s[idx] < '0' || s[idx] > '9' {
			return fmt.Errorf("invalid date %q (want YYYY-MM-DD)", s)
		}
	}
	t, err := time.Parse("2006-01-02", s)
	if err != nil || t.Format("2006-01-02") != s {
		return fmt.Errorf("invalid calendar date %q", s)
	}
	return nil
}
