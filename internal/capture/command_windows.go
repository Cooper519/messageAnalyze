package capture

import (
	"context"
	"os/exec"
	"syscall"
)

// 降低子进程优先级，不改变同一服务中其他任务的调度。
func command(ctx context.Context, eco bool, path string, args ...string) *exec.Cmd {
	cmd := exec.CommandContext(ctx, path, args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{HideWindow: true}
	if eco {
		const belowNormalPriorityClass = 0x4000
		cmd.SysProcAttr.CreationFlags = belowNormalPriorityClass
	}
	return cmd
}
