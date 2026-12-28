// secmon-agent runs collector executables, assembles their strict JSON Lines
// output into a v2 snapshot, and pushes it to secmon-server.
//
// It also embeds the $SECMON_EMIT helper (`emit kv|list` or direct `kv|list`)
// and `run-collector` debugging subcommand (§5.4).
package main

import (
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const agentVersion = "0.2.0-dev"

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
		case "version":
			fmt.Fprintln(stdout, agentVersion)
			return 0
		}
	}

	fmt.Fprintf(stderr, "secmon-agent %s: daemon runner scheduled for Milestone 1; available commands: emit, run-collector, version\n", agentVersion)
	return 2
}
