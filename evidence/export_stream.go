package evidence

import (
	"context"

	"github.com/Autumn-27/artex/db"
)

// StageFindingExport is the single-finding form of StageFindingsExport, for
// streaming exports that process (and release) one finding at a time instead
// of materializing the whole export set. Semantics per finding are
// identical: bindings/report version are frozen under the evidence lock and,
// when copyBodies is set, bodies are privately copied into dest.
//
// The trade-off versus the batch form is atomicity across findings: the
// batch form freezes every finding under one evidence transaction, while
// streaming freezes each finding just before it is written. A concurrent
// evidence change mid-export can therefore be reflected in later findings
// but never in ones already written, and never as a torn per-finding state.
func (s *Store) StageFindingExport(ctx context.Context, f *db.DBFinding, dest string, copyBodies bool) error {
	return s.StageFindingsExport(ctx, []*db.DBFinding{f}, dest, copyBodies)
}
