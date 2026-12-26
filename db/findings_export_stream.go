package db

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"
)

// StreamFindingsForExport is the streaming form of ListFindingsForExport:
// findings are delivered to fn one row at a time, in export order (severity
// desc, created_at desc), carrying the full report field. The caller never
// holds the whole export set in memory — at most the finding currently
// being processed (plus whatever fn itself retains).
//
// Returning an error from fn stops the stream and returns that error.
// Cancelling ctx stops the underlying query. ids/filter semantics match
// ListFindingsForExport exactly (ids non-empty = exact selection).
func (d *DB) StreamFindingsForExport(ctx context.Context, f FindingFilter, ids []int64, fn func(*DBFinding) error) error {
	const order = `ORDER BY CASE f.severity WHEN 'critical' THEN 4 WHEN 'high' THEN 3 WHEN 'medium' THEN 2 WHEN 'low' THEN 1 ELSE 0 END DESC, f.created_at DESC`
	cols := findingSelectCols + `, COALESCE(f.report, '')`

	var q string
	var args []any
	if len(ids) > 0 {
		ph := make([]string, len(ids))
		for i, id := range ids {
			ph[i] = fmt.Sprintf("$%d", i+1)
			args = append(args, id)
		}
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id
			WHERE f.id IN (` + strings.Join(ph, ",") + `)
			` + order
	} else {
		scoped, err := d.applyAssetScope(f)
		if err != nil {
			return err
		}
		where, wargs := scoped.where()
		q = `SELECT ` + cols + `
			FROM findings f
			LEFT JOIN tasks t ON f.task_id = t.id` + where + `
			` + order
		args = wargs
	}

	rows, err := d.QueryContext(ctx, q, args...)
	if err != nil {
		return err
	}
	defer rows.Close()

	for rows.Next() {
		if err := ctx.Err(); err != nil {
			return err
		}
		f := &DBFinding{}
		var aidsJSON string
		if err := rows.Scan(&f.ID, &f.TaskID, &f.NodeID, &f.VulnClass, &f.Name, &f.Severity,
			&f.Summary, &f.Evidence, &f.Worker, &aidsJSON, &f.Status, &f.Remark, &f.CreatedAt,
			&f.TaskDescription, &f.EvidenceVersion, &f.ReportEvidenceVersion, &f.TrafficCount, &f.Report); err != nil {
			return err
		}
		_ = json.Unmarshal([]byte(aidsJSON), &f.AssetIDs)
		if err := fn(f); err != nil {
			return err
		}
	}
	return rows.Err()
}
