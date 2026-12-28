// secmon-agent runs collector executables, assembles their strict JSON Lines
// output into a v2 snapshot, and pushes it to secmon-server.
//
// It also embeds the $SECMON_EMIT helper (`emit kv|list` or direct `kv|list`)
// and `run-collector` debugging subcommand (§5.4).
package main

import (
	"fmt"
	"os"
	"path/filepath"
)

const agentVersion = "0.2.0-dev"

func main() {
	if filepath.Base(os.Args[0]) == "secmon-emit" {
		if err := runEmit(os.Args[1:], os.Stdin, os.Stdout); err != nil {
			fmt.Fprintf(os.Stderr, "secmon-emit: %v\n", err)
			os.Exit(1)
		}
		return
	}

	if len(os.Args) >= 2 {
		switch os.Args[1] {
		case "emit":
			if err := runEmit(os.Args[2:], os.Stdin, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "secmon-agent emit: %v\n", err)
				os.Exit(1)
			}
			return
		case "kv", "list":
			// Allows $SECMON_EMIT to point directly at the secmon-agent binary.
			if err := runEmit(os.Args[1:], os.Stdin, os.Stdout); err != nil {
				fmt.Fprintf(os.Stderr, "secmon-agent %s: %v\n", os.Args[1], err)
				os.Exit(1)
			}
			return
		case "run-collector":
			selfExe, err := os.Executable()
			if err != nil {
				fmt.Fprintf(os.Stderr, "secmon-agent: executable path: %v\n", err)
				os.Exit(1)
			}
			if err := runCollectorCmd(os.Args[2:], selfExe, os.Stdout, os.Stderr); err != nil {
				fmt.Fprintf(os.Stderr, "secmon-agent run-collector: %v\n", err)
				os.Exit(1)
			}
			return
		case "version":
			fmt.Println(agentVersion)
			return
		}
	}

	fmt.Fprintf(os.Stderr, "secmon-agent %s: daemon runner scheduled for Milestone 1; available commands: emit, run-collector, version\n", agentVersion)
	os.Exit(2)
}
