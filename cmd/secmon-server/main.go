// secmon-server receives protocol v2 asset snapshots, maintains state history,
// derives conditions and events, and serves the read API, exports, and MCP.
//
// Full server implementation lands in Milestones 2–7 (see docs/IMPLEMENTATION_PLAN.md).
package main

import (
	"fmt"
	"os"

	_ "modernc.org/sqlite"
)

const serverVersion = "0.2.0-dev"

func main() {
	if len(os.Args) >= 2 && os.Args[1] == "version" {
		fmt.Println(serverVersion)
		return
	}
	fmt.Fprintf(os.Stderr, "secmon-server %s: server planes and storage scheduled for Milestone 2\n", serverVersion)
	os.Exit(2)
}
