// 上限可配。作者：火柴(huocai250)，AGPL-3.0。
// 参谋单轮建议/续跳单轮生成/工具原始输出保留上限经 env
// 可调（与既有 ARTEX_NEXT_MAX_ASSETS/QUOTA_LIMIT 同口径）；
// 缺省回代码默认值；填了无效值回默认值并打警告（不静默），
// 显式设置不硬编码截断。
package next

import (
	"fmt"
	"log"
	"os"
	"strconv"
	"strings"
	"sync"

	"github.com/Autumn-27/artex/config"
)

var envWarned sync.Map // key+value 去重，避免每次读取刷屏

// warnInvalidEnvOnce 无效 env 值警告（每 key+value 只打一次）。
func warnInvalidEnvOnce(key, raw, fallback string) {
	if strings.TrimSpace(raw) == "" {
		return
	}
	if _, dup := envWarned.LoadOrStore(key+"\x00"+raw, struct{}{}); dup {
		return
	}
	log.Printf("[next] 警告: 环境变量 %s=%q 无法识别，已按 %s 处理", key, raw, fallback)
}

// envBoolOr 统一布尔方言（config.ParseBoolValue）：
// on/true/1/yes 开、off/false/0/no 关；未设/无法识别用 def，
// 无法识别打警告。
func envBoolOr(getenv func(string) string, key string, def bool) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := getenv(key)
	if strings.TrimSpace(raw) == "" {
		return def
	}
	if v, ok := config.ParseBoolValue(raw); ok {
		return v
	}
	warnInvalidEnvOnce(key, raw, fmt.Sprintf("默认值 %v（布尔请用 on/off）", def))
	return def
}

func envPositiveInt(getenv func(string) string, key string, def int) int {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.TrimSpace(getenv(key))
	if raw == "" {
		return def
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		fb := fmt.Sprintf("默认值 %d", def)
		if def == 0 {
			fb = "代码默认值"
		}
		warnInvalidEnvOnce(key, raw, fb)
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
