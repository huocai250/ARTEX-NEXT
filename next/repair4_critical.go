// 第四轮修复 H3/中低：CRITICAL 开关统一。作者：火柴(huocai250)，AGPL-3.0。
// 工具注册表、session/lateral、旧路径门、Worker 共用同一开关对象，
// API 切换一处全部生效，不再各拷一份 bool 导致口径漂移。
package next

import "sync/atomic"

// CriticalSwitch CRITICAL 总开关（默认关）。多子系统共享同一指针。
type CriticalSwitch struct{ on atomic.Bool }

func NewCriticalSwitch(on bool) *CriticalSwitch {
	s := &CriticalSwitch{}
	s.on.Store(on)
	return s
}

func (s *CriticalSwitch) Enabled() bool {
	return s != nil && s.on.Load()
}

func (s *CriticalSwitch) Set(on bool) {
	if s != nil {
		s.on.Store(on)
	}
}

// CriticalEnabled 注册表 CRITICAL 是否开启（共享开关优先）。
func (r *ToolRegistry) CriticalEnabled() bool {
	if r.Critical != nil {
		return r.Critical.Enabled()
	}
	return r.EnableCritical
}

// SetCritical 切换 CRITICAL（同步共享开关与兼容字段）。
func (r *ToolRegistry) SetCritical(on bool) {
	r.EnableCritical = on
	if r.Critical != nil {
		r.Critical.Set(on)
	}
}
