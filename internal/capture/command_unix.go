//go:build !windows

package capture

import (
	"context"
	"os/exec"
)

func command(ctx context.Context, eco bool, path string, args ...string) *exec.Cmd {
	if eco {
		return exec.CommandContext(ctx, "nice", append([]string{"-n", "10", path}, args...)...)
	}
	return exec.CommandContext(ctx, path, args...)
}
