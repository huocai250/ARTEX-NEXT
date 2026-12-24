// ExecRunner 输出上限（V4.0 第十一/十四章）。作者：火柴(huocai250)，AGPL-3.0。
package next

import (
	"bytes"
	"context"
	"errors"
	"os/exec"
	"sync"
)

// MaxExecOutput 真实命令输出默认捕获上限（stdout+stderr
// 合计），超出截断并杀进程组。第十三轮 L1：可经
// ARTEX_NEXT_EXEC_MAX_OUTPUT 配置；未设时取
// max(MaxExecOutput, ARTEX_NEXT_TOOL_MAX_OUTPUT)，工具
// 保留上限调大时捕获上限同步生效，不再被 1MiB 静默截断。
const MaxExecOutput = 1 << 20 // 1MiB

// ExecMaxOutputFromEnv 实际捕获上限。
func ExecMaxOutputFromEnv(getenv func(string) string) int {
	if n := envPositiveInt(getenv, "ARTEX_NEXT_EXEC_MAX_OUTPUT", 0); n > 0 {
		return n
	}
	if n := ToolMaxOutputFromEnv(getenv); n > MaxExecOutput {
		return n
	}
	return MaxExecOutput
}

type cappedBuffer struct {
	mu       sync.Mutex
	buf      bytes.Buffer
	limit    int
	overflow bool
	onOver   func()
}

func (b *cappedBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.buf.Len() >= b.limit {
		if !b.overflow {
			b.overflow = true
			if b.onOver != nil {
				go b.onOver()
			}
		}
		return len(p), nil // 吞掉多余输出，避免子进程阻塞在管道上
	}
	room := b.limit - b.buf.Len()
	if len(p) > room {
		b.buf.Write(p[:room])
		if !b.overflow {
			b.overflow = true
			if b.onOver != nil {
				go b.onOver()
			}
		}
		return len(p), nil
	}
	return b.buf.Write(p)
}

func (b *cappedBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	s := b.buf.String()
	if b.overflow {
		s += "\n...[output truncated at limit]"
	}
	return s
}

// runCommand 执行参数数组命令（默认捕获上限）。
func runCommand(ctx context.Context, argv []string) (string, int, error) {
	return runCommandLimit(ctx, argv, 0)
}

// runCommandLimit 同 runCommand，limit>0 为捕获上限字节，
// <=0 读 env（ExecMaxOutputFromEnv）。进程组清理见
// exec_unix/other。
func runCommandLimit(ctx context.Context, argv []string, limit int) (string, int, error) {
	if len(argv) == 0 {
		return "", -1, errors.New("next: 空命令")
	}
	if limit <= 0 {
		limit = ExecMaxOutputFromEnv(nil)
	}
	cmd := exec.CommandContext(ctx, argv[0], argv[1:]...)
	prepareProcessGroup(cmd)
	out := &cappedBuffer{limit: limit}
	out.onOver = func() { killProcessGroup(cmd) }
	cmd.Stdout = out
	cmd.Stderr = out
	err := cmd.Run()
	code := 0
	if err != nil && out.overflow && ctx.Err() == nil {
		// 输出超限被我们杀进程组：截断结果视为成功返回（带截断标注）。
		return out.String(), 0, nil
	}
	if err != nil {
		code = -1
		var ee *exec.ExitError
		if errors.As(err, &ee) {
			code = ee.ExitCode()
		}
		if ctx.Err() != nil {
			killProcessGroup(cmd)
			return out.String(), code, ctx.Err()
		}
	}
	return out.String(), code, err
}
