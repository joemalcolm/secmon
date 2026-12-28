//go:build !linux

package main

import (
	"errors"
	"io"
)

func sandboxSupported() bool { return false }

func runSandboxExec(_ []string, _ io.Writer) error {
	return errors.New("landlock sandbox-exec is only supported on Linux")
}

func buildSandboxArgs(_, _, _, _ string) []string { return nil }
