//go:build unix

// Unix 进程组：子进程自成进程组，超时/超限时整组终止，防孤儿进程残留。
package next

import (
	"os/exec"
	"syscall"
)

func prepareProcessGroup(cmd *exec.Cmd) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		killProcessGroup(cmd)
		return nil
	}
}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process == nil {
		return
	}
	// 负 PID = 整个进程组。
	_ = syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL)
}
