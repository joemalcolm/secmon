//go:build linux

package main

import (
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"unsafe"

	"golang.org/x/sys/unix"
)

// landlockFSAllV1 is the full Landlock ABI v1 filesystem access mask.
const (
	landlockFSReadExec = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_READ_DIR

	landlockFSReadWrite = landlockFSReadExec |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE |
		unix.LANDLOCK_ACCESS_FS_REMOVE_DIR |
		unix.LANDLOCK_ACCESS_FS_REMOVE_FILE |
		unix.LANDLOCK_ACCESS_FS_MAKE_CHAR |
		unix.LANDLOCK_ACCESS_FS_MAKE_DIR |
		unix.LANDLOCK_ACCESS_FS_MAKE_REG |
		unix.LANDLOCK_ACCESS_FS_MAKE_SOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_FIFO |
		unix.LANDLOCK_ACCESS_FS_MAKE_BLOCK |
		unix.LANDLOCK_ACCESS_FS_MAKE_SYM

	// File-only subset (required by Linux Landlock when adding a rule for a regular file).
	landlockFSFileMask = unix.LANDLOCK_ACCESS_FS_EXECUTE |
		unix.LANDLOCK_ACCESS_FS_READ_FILE |
		unix.LANDLOCK_ACCESS_FS_WRITE_FILE
)

// landlockABI probes the running kernel's supported Landlock ABI version.
// Returns 0 if Landlock is unavailable or disabled.
func landlockABI() int {
	r1, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		0,
		0,
		uintptr(unix.LANDLOCK_CREATE_RULESET_VERSION),
	)
	if errno != 0 {
		return 0
	}
	return int(r1)
}

// applyLandlock restricts the current process with a Landlock filesystem
// allowlist so collector code cannot open/read/stat the agent's privateDir.
// Returns (applied, error). When mode == "auto" and the kernel lacks Landlock,
// returns (false, nil).
func applyLandlock(mode string, readExecPaths, readWritePaths []string) (bool, error) {
	if mode == "off" {
		return false, nil
	}
	abi := landlockABI()
	if abi < 1 {
		if mode == "require" {
			return false, errors.New("landlock LSM unavailable on this kernel")
		}
		return false, nil
	}

	handledFS := uint64(landlockFSReadWrite)
	if abi >= 2 {
		handledFS |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		handledFS |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}

	attr := unix.LandlockRulesetAttr{
		Handled_access_fs: handledFS,
	}
	// Pass 8 bytes (Handled_access_fs only) for maximum compatibility across ABI v1–v3,
	// since Handled_access_net was only added in ABI v4.
	attrSize := unsafe.Sizeof(attr.Handled_access_fs)
	fd, _, errno := unix.Syscall(
		unix.SYS_LANDLOCK_CREATE_RULESET,
		uintptr(unsafe.Pointer(&attr)),
		attrSize,
		0,
	)
	if errno != 0 {
		if mode == "require" {
			return false, fmt.Errorf("landlock_create_ruleset: %w", errno)
		}
		return false, nil
	}
	rulesetFD := int(fd)
	defer unix.Close(rulesetFD)

	addPath := func(p string, access uint64) error {
		if p == "" {
			return nil
		}
		fi, err := os.Stat(p)
		if err != nil {
			if os.IsNotExist(err) {
				return nil
			}
			return nil // skip unreadable/non-existent system paths
		}
		allowed := access & handledFS
		if !fi.IsDir() {
			allowed &= landlockFSFileMask | unix.LANDLOCK_ACCESS_FS_TRUNCATE
		}
		if allowed == 0 {
			return nil
		}
		pfd, err := unix.Open(p, unix.O_PATH|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil
		}
		defer unix.Close(pfd)

		rule := unix.LandlockPathBeneathAttr{
			Allowed_access: allowed,
			Parent_fd:      int32(pfd),
		}
		_, _, errno := unix.Syscall6(
			unix.SYS_LANDLOCK_ADD_RULE,
			uintptr(rulesetFD),
			uintptr(unix.LANDLOCK_RULE_PATH_BENEATH),
			uintptr(unsafe.Pointer(&rule)),
			0, 0, 0,
		)
		if errno != 0 {
			return fmt.Errorf("landlock_add_rule(%s): %w", p, errno)
		}
		return nil
	}

	rwAccess := uint64(landlockFSReadWrite)
	if abi >= 2 {
		rwAccess |= unix.LANDLOCK_ACCESS_FS_REFER
	}
	if abi >= 3 {
		rwAccess |= unix.LANDLOCK_ACCESS_FS_TRUNCATE
	}

	for _, p := range readExecPaths {
		if err := addPath(p, landlockFSReadExec); err != nil {
			return false, err
		}
	}
	for _, p := range readWritePaths {
		if err := addPath(p, rwAccess); err != nil {
			return false, err
		}
	}

	if err := unix.Prctl(unix.PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0); err != nil {
		return false, fmt.Errorf("prctl(NO_NEW_PRIVS): %w", err)
	}
	if _, _, errno := unix.Syscall(unix.SYS_LANDLOCK_RESTRICT_SELF, uintptr(rulesetFD), 0, 0); errno != 0 {
		return false, fmt.Errorf("landlock_restrict_self: %w", errno)
	}
	return true, nil
}

// standardSystemReadPaths are standard OS directories collectors need to read
// and execute binaries from; privateDir is deliberately excluded.
var standardSystemReadPaths = []string{
	"/bin",
	"/sbin",
	"/usr",
	"/lib",
	"/lib64",
	"/etc",
	"/proc",
	"/sys",
	"/run",
	"/var/lib/dpkg",
	"/var/lib/rpm",
	"/var/lib/apk",
	"/var/lib/dbus",
	"/var/run",
	"/var/log",
	"/var/cache",
}

// runSandboxExec is an internal self-re-exec trampoline (`secmon-agent sandbox-exec`)
// that applies Landlock restrictions and immediately execve's the target collector.
func runSandboxExec(args []string, stderr io.Writer) error {
	fs := flag.NewFlagSet("sandbox-exec", flag.ContinueOnError)
	fs.SetOutput(stderr)
	mode := fs.String("mode", "auto", "sandbox mode (auto|require|off)")
	roList := fs.String("ro", "", "colon-separated extra read+exec paths")
	rwList := fs.String("rw", "", "colon-separated read+write paths")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() < 1 {
		return errors.New("sandbox-exec: missing collector path")
	}
	target := fs.Arg(0)

	roPaths := append([]string(nil), standardSystemReadPaths...)
	if *roList != "" {
		roPaths = append(roPaths, filepath.SplitList(*roList)...)
	}
	// Allow extra PATH directories (e.g. test stubs) except anything empty.
	for _, d := range filepath.SplitList(os.Getenv("PATH")) {
		if d != "" {
			roPaths = append(roPaths, d)
		}
	}
	// Allow optional fixture root (SECMON_ROOT) when testing collectors.
	if root := os.Getenv("SECMON_ROOT"); root != "" {
		roPaths = append(roPaths, root)
	}

	rwPaths := []string{"/dev"}
	if *rwList != "" {
		rwPaths = append(rwPaths, filepath.SplitList(*rwList)...)
	}

	applied, err := applyLandlock(*mode, dedupPaths(roPaths), dedupPaths(rwPaths))
	if err != nil {
		return err
	}
	if !applied && *mode == "auto" {
		fmt.Fprintln(stderr, "secmon-agent: warning: Landlock unavailable; running collector without FS sandbox")
	}

	return syscall.Exec(target, fs.Args(), os.Environ())
}

func dedupPaths(paths []string) []string {
	seen := make(map[string]struct{}, len(paths))
	out := make([]string, 0, len(paths))
	for _, p := range paths {
		if p == "" {
			continue
		}
		clean := filepath.Clean(p)
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	return out
}

func sandboxSupported() bool { return true }

// buildSandboxArgs constructs arguments for the sandbox-exec trampoline.
func buildSandboxArgs(mode, collectorPath, selfExe, collectorStateDir string) []string {
	ro := []string{filepath.Dir(collectorPath), selfExe}
	// Resolve symlinks on collectorPath so symlinked collectors remain readable.
	if real, err := filepath.EvalSymlinks(collectorPath); err == nil && real != collectorPath {
		ro = append(ro, filepath.Dir(real))
	}
	if realExe, err := filepath.EvalSymlinks(selfExe); err == nil && realExe != selfExe {
		ro = append(ro, realExe)
	}
	return []string{
		"sandbox-exec",
		"-mode", mode,
		"-ro", strings.Join(dedupPaths(ro), string(os.PathListSeparator)),
		"-rw", collectorStateDir,
		"--",
		collectorPath,
	}
}
