package app

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
)

const defaultPostAuthTimeout = 15 * time.Second

// ValidatePostAuthHook validates an optional executable path passed via CLI.
// Keeping this outside config.json ensures configuration files cannot trigger
// arbitrary command execution.
func ValidatePostAuthHook(rawPath string) (string, error) {
	path := strings.TrimSpace(rawPath)
	if path == "" {
		return "", nil
	}
	if strings.ContainsRune(path, '\x00') {
		return "", errors.New("post-auth hook path contains an invalid null character")
	}
	info, err := os.Stat(path)
	if err != nil {
		return "", fmt.Errorf("inspect post-auth hook: %w", err)
	}
	if info.IsDir() {
		return "", errors.New("post-auth hook path must be an executable file, not a directory")
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o111 == 0 {
		return "", errors.New("post-auth hook file is not executable")
	}
	return path, nil
}

// ExecPostAuthHook returns a callback that invokes hookPath directly without a
// shell and discards child stdout/stderr so JSON output remains clean.
func ExecPostAuthHook(hookPath string) func(context.Context) error {
	if hookPath == "" {
		return nil
	}
	return func(ctx context.Context) error {
		cmd := exec.CommandContext(ctx, hookPath)
		cmd.Stdin = nil
		cmd.Stdout = io.Discard
		cmd.Stderr = io.Discard
		cmd.Env = append(os.Environ(), "RUIJIE_AUTH_EVENT=authenticated")
		return cmd.Run()
	}
}
