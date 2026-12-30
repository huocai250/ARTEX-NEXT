package notify

import (
	"context"
	"fmt"
	"strings"
)

// --- 19: generic events over WeCom / DingTalk / Telegram ------------------
//
// The channel adapters (wecom.go, dingtalk.go, telegram.go, ...) already
// deliver finding-shaped Messages. This file adds the generic-event layer
// on top so non-finding events — a template rerun finishing, a retest
// verdict, an asset change — can be pushed through the same configured
// channels without inventing a fake finding. A GenericEvent is rendered
// into the existing Message/Item shape, so signing, truncation, rate
// limits and SSRF guards in each adapter apply unchanged.

// Generic event kinds. Free-form kinds are accepted (rendered as-is);
// these constants cover the built-in producers.
const (
	EventTaskTemplateRun  = "task_template_run"
	EventFindingRetest    = "finding_retest"
	EventAssetChanged     = "asset_changed"
	EventTaskCompleted    = "task_completed"
	EventGenericBroadcast = "broadcast"
)

// GenericEvent is one non-finding notification.
type GenericEvent struct {
	Kind     string   `json:"kind"`
	Title    string   `json:"title"`
	Body     string   `json:"body"`
	Severity string   `json:"severity"` // low|medium|high|critical; empty = low
	Assets   []string `json:"assets,omitempty"`
	URL      string   `json:"url,omitempty"` // detail link, optional
}

// Validate checks the fields every channel needs to render something sane.
func (e GenericEvent) Validate() error {
	if strings.TrimSpace(e.Title) == "" {
		return fmt.Errorf("通知标题不能为空")
	}
	if e.Severity != "" && !ValidMinSeverity(e.Severity) {
		return fmt.Errorf("severity %q 无效，可选：low / medium / high / critical", e.Severity)
	}
	if e.URL != "" {
		if err := validateHTTPURL(e.URL); err != nil {
			return fmt.Errorf("详情链接无效: %w", err)
		}
	}
	return nil
}

// Message renders the event into the channel Message shape.
func (e GenericEvent) Message(homeURL string) Message {
	severity := e.Severity
	if severity == "" {
		severity = "low"
	}
	kind := e.Kind
	if kind == "" {
		kind = EventGenericBroadcast
	}
	return Message{
		Items: []Item{{
			Name:      strings.TrimSpace(e.Title),
			VulnClass: kind,
			Severity:  severity,
			Summary:   strings.TrimSpace(e.Body),
			Assets:    e.Assets,
			DetailURL: e.URL,
		}},
		HomeURL: homeURL,
	}
}

// Target is one configured channel instance to deliver to.
type Target struct {
	ID     int64          `json:"id,omitempty"`
	Name   string         `json:"name,omitempty"`
	Kind   string         `json:"kind"` // wecom | dingtalk | telegram | feishu | webhook | email
	Config map[string]any `json:"-"`
}

// DeliveryResult is the per-target outcome of a Broadcast. One target
// failing never blocks the others.
type DeliveryResult struct {
	TargetID   int64  `json:"target_id,omitempty"`
	TargetName string `json:"target_name,omitempty"`
	Kind       string `json:"kind"`
	OK         bool   `json:"ok"`
	Permanent  bool   `json:"permanent,omitempty"` // retrying will not help
	Error      string `json:"error,omitempty"`
}

// SendGeneric delivers one generic event to a single channel kind/config.
// It is the one-call entry point for 企业微信 / 钉钉 / Telegram (and the
// other registered kinds).
func SendGeneric(ctx context.Context, kind string, cfg map[string]any, e GenericEvent, homeURL string) error {
	channel, ok := Get(kind)
	if !ok {
		return Permanent(fmt.Errorf("通知渠道类型 %q 未注册，可选：%s", kind, strings.Join(Kinds(), " / ")))
	}
	if err := e.Validate(); err != nil {
		return Permanent(err)
	}
	_, err := channel.Send(ctx, cfg, e.Message(homeURL))
	return err
}

// Broadcast delivers one generic event to every target, in order, and
// reports each outcome. It returns an error only when the event itself is
// invalid or no targets were supplied; per-target failures are in results.
func Broadcast(ctx context.Context, targets []Target, e GenericEvent, homeURL string) ([]DeliveryResult, error) {
	if err := e.Validate(); err != nil {
		return nil, err
	}
	if len(targets) == 0 {
		return nil, fmt.Errorf("没有可投递的通知渠道")
	}
	results := make([]DeliveryResult, 0, len(targets))
	for _, t := range targets {
		res := DeliveryResult{TargetID: t.ID, TargetName: t.Name, Kind: t.Kind}
		if err := SendGeneric(ctx, t.Kind, t.Config, e, homeURL); err != nil {
			res.Error = err.Error()
			res.Permanent = IsPermanent(err)
		} else {
			res.OK = true
		}
		results = append(results, res)
	}
	return results, nil
}
