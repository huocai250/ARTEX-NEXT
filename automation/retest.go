package automation

import (
	"sort"
	"time"
)

// --- 18: finding retest closure ------------------------------------------
//
// The retest runner already records a verdict (reproduced/fixed/
// inconclusive) and flips a finding to "fixed" on a fixed verdict. The
// missing half of the loop is the symmetric side: a reproduced verdict on a
// finding that was marked fixed/resolved must reopen it, an inconclusive or
// failed run must schedule a retry instead of silently ending, and fixed
// findings become due for a confirmation retest after an interval.
// DecideRetestOutcome / PlanRetests encode that policy in one testable place.

// Retest verdicts / run states (mirrors db.FindingRetest values).
const (
	VerdictReproduced   = "reproduced"
	VerdictFixed        = "fixed"
	VerdictInconclusive = "inconclusive"

	RetestPending   = "pending"
	RetestRunning   = "running"
	RetestCompleted = "completed"
	RetestFailed    = "failed"
	RetestStopped   = "stopped"
)

// Finding triage states (mirrors db constants; duplicated as strings so this
// package stays DB-free).
const (
	StatusPending       = "pending"
	StatusInProgress    = "in_progress"
	StatusConfirmed     = "confirmed"
	StatusResolved      = "resolved"
	StatusFixed         = "fixed"
	StatusFalsePositive = "false_positive"
	StatusIgnored       = "ignored"
	StatusDuplicate     = "duplicate"
	StatusRiskAccepted  = "risk_accepted"
)

// ClosureDecision is what should happen to a finding once a retest ends.
type ClosureDecision struct {
	// NextStatus is the triage status the finding should carry; equal to the
	// current status when ShouldChangeStatus is false.
	NextStatus         string `json:"next_status"`
	ShouldChangeStatus bool   `json:"should_change_status"`
	// Action: close | reopen | keep | retry | wait
	Action string `json:"action"`
	// RetryAfter is set for retry actions: earliest sensible next attempt.
	RetryAfter time.Duration `json:"retry_after_ns,omitempty"`
	Reason     string        `json:"reason"`
}

// DefaultRetryBackoff is used when a caller passes a non-positive backoff.
const DefaultRetryBackoff = 24 * time.Hour

// DecideRetestOutcome maps (current status, run state, verdict) to the
// closure action. It never closes a finding on anything but a completed
// "fixed" verdict, and never leaves a reproduced finding in a closed state.
func DecideRetestOutcome(currentStatus, runStatus, verdict string, backoff time.Duration) ClosureDecision {
	if backoff <= 0 {
		backoff = DefaultRetryBackoff
	}
	keep := ClosureDecision{NextStatus: currentStatus, Action: "keep"}
	switch runStatus {
	case RetestPending, RetestRunning:
		keep.Action = "wait"
		keep.Reason = "复测进行中，等待结论"
		return keep
	case RetestFailed, RetestStopped:
		keep.Action = "retry"
		keep.RetryAfter = backoff
		keep.Reason = "复测未完成（" + runStatus + "），保留原状态并安排重试"
		return keep
	case RetestCompleted:
		// fall through to verdict handling
	default:
		keep.Action = "retry"
		keep.RetryAfter = backoff
		keep.Reason = "未知复测状态 " + runStatus + "，保留原状态并安排重试"
		return keep
	}
	switch verdict {
	case VerdictFixed:
		d := ClosureDecision{NextStatus: StatusFixed, Action: "close", Reason: "复测确认已修复，关闭漏洞"}
		d.ShouldChangeStatus = currentStatus != StatusFixed
		return d
	case VerdictReproduced:
		// Still exploitable: a previously closed finding must reopen as
		// confirmed (it is a verified, unfixed vulnerability), not pending.
		d := ClosureDecision{NextStatus: StatusConfirmed, Action: "reopen", Reason: "复测仍可复现，漏洞重新打开为已确认"}
		d.ShouldChangeStatus = currentStatus != StatusConfirmed
		if currentStatus == StatusConfirmed || currentStatus == StatusInProgress {
			d.Action = "keep"
			d.NextStatus = currentStatus
			d.ShouldChangeStatus = false
			d.Reason = "复测仍可复现，维持当前处置状态"
		}
		return d
	case VerdictInconclusive:
		keep.Action = "retry"
		keep.RetryAfter = backoff
		keep.Reason = "复测无法确认，保留原状态并安排重试"
		return keep
	default:
		keep.Action = "retry"
		keep.RetryAfter = backoff
		keep.Reason = "复测无有效结论，保留原状态并安排重试"
		return keep
	}
}

// RetestCandidate is one finding considered for a scheduled retest.
type RetestCandidate struct {
	FindingID    int64     `json:"finding_id"`
	Status       string    `json:"status"`
	Severity     string    `json:"severity"`
	LastRetestAt time.Time `json:"last_retest_at"` // zero = never retested
	ActiveRetest bool      `json:"active_retest"`  // a pending/running retest exists
}

// PlannedRetest is a due candidate with the reason it was selected.
type PlannedRetest struct {
	FindingID int64  `json:"finding_id"`
	Reason    string `json:"reason"`
}

var severityWeight = map[string]int{"critical": 4, "high": 3, "medium": 2, "low": 1}

// PlanRetests selects findings due for (re)testing: fixed/resolved findings
// whose last retest is older than interval (confirmation that the fix held),
// and confirmed findings never retested. Findings with an active retest, and
// terminal triage states (false positive/ignored/duplicate/risk accepted),
// are skipped. Results are ordered by severity (desc) then finding id, and
// capped at limit when limit > 0.
func PlanRetests(candidates []RetestCandidate, now time.Time, interval time.Duration, limit int) []PlannedRetest {
	if interval <= 0 {
		interval = 7 * 24 * time.Hour
	}
	type scored struct {
		PlannedRetest
		weight int
	}
	var due []scored
	for _, c := range candidates {
		if c.ActiveRetest {
			continue
		}
		var reason string
		switch c.Status {
		case StatusFixed, StatusResolved:
			if c.LastRetestAt.IsZero() || now.Sub(c.LastRetestAt) >= interval {
				reason = "已修复/已处理，到期确认复测"
			}
		case StatusConfirmed:
			if c.LastRetestAt.IsZero() {
				reason = "已确认漏洞，尚未复测"
			} else if now.Sub(c.LastRetestAt) >= interval {
				reason = "已确认漏洞，到期复测"
			}
		default:
			continue
		}
		if reason == "" {
			continue
		}
		due = append(due, scored{PlannedRetest{FindingID: c.FindingID, Reason: reason}, severityWeight[c.Severity]})
	}
	sort.Slice(due, func(i, j int) bool {
		if due[i].weight != due[j].weight {
			return due[i].weight > due[j].weight
		}
		return due[i].FindingID < due[j].FindingID
	})
	out := make([]PlannedRetest, 0, len(due))
	for _, d := range due {
		out = append(out, d.PlannedRetest)
	}
	if limit > 0 && len(out) > limit {
		out = out[:limit]
	}
	return out
}
