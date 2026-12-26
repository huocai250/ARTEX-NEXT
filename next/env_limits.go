// 第十二轮中低项：上限可配。作者：火柴(huocai250)，AGPL-3.0。
// 参谋单轮建议/续跳单轮生成/工具原始输出保留上限经 env
// 可调（与既有 ARTEX_NEXT_MAX_ASSETS/QUOTA_LIMIT 同口径）；
// 无效/缺省回代码默认值，显式设置不硬编码截断。
package next

import (
	"os"
	"strconv"
	"strings"
)

func envPositiveInt(getenv func(string) string, key string, def int) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	n, err := strconv.Atoi(strings.TrimSpace(getenv(key)))
	if err != nil || n <= 0 {
		return def
	}
	return n
}

// MaxAdviceFromEnv ARTEX_NEXT_MAX_ADVICE（默认 12）。
func MaxAdviceFromEnv(getenv func(string) string) int {
	return envPositiveInt(getenv, "ARTEX_NEXT_MAX_ADVICE", 12)
}

// MaxFollowupPerRunFromEnv ARTEX_NEXT_MAX_FOLLOWUP_PER_RUN（默认 6）。
func MaxFollowupPerRunFromEnv(getenv func(string) string) int {
	return envPositiveInt(getenv, "ARTEX_NEXT_MAX_FOLLOWUP_PER_RUN", 6)
}

// ToolMaxOutputFromEnv ARTEX_NEXT_TOOL_MAX_OUTPUT 字节（默认 64KiB）。
func ToolMaxOutputFromEnv(getenv func(string) string) int {
	return envPositiveInt(getenv, "ARTEX_NEXT_TOOL_MAX_OUTPUT", 64<<10)
}
