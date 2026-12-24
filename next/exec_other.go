//go:build !unix

// 非 Unix 平台（Windows）：无进程组语义，退化为杀主进程。
package next

import "os/exec"

func prepareProcessGroup(cmd *exec.Cmd) {}

func killProcessGroup(cmd *exec.Cmd) {
	if cmd.Process != nil {
		_ = cmd.Process.Kill()
	}
}
