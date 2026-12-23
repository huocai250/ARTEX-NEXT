package next

import (
	"context"
	"crypto/sha256"
	"embed"
	"encoding/hex"
	"fmt"
	"io/fs"
	"sort"
	"strconv"
	"strings"
)

// 版本化数据库迁移框架：替代旧 schema.sql 整份幂等执行的无版本方式。
// 迁移文件命名 NNNN_name.sql，执行后在 next_schema_migrations 记版本+校验和；
// 已应用文件被篡改（校验和不符）时拒绝继续，防止环境间漂移。

//go:embed migrations/*.sql
var migrationsFS embed.FS

// Migration 是一条迁移。
type Migration struct {
	Version  int
	Name     string
	SQL      string
	Checksum string
}

// LoadMigrations 从内嵌 FS 读取全部迁移并按版本排序。
func LoadMigrations() ([]Migration, error) {
	entries, err := fs.ReadDir(migrationsFS, "migrations")
	if err != nil {
		return nil, err
	}
	var out []Migration
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		parts := strings.SplitN(strings.TrimSuffix(e.Name(), ".sql"), "_", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("next: 迁移文件名不合规 %s（应为 NNNN_name.sql）", e.Name())
		}
		v, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, fmt.Errorf("next: 迁移版本非数字 %s", e.Name())
		}
		raw, err := migrationsFS.ReadFile("migrations/" + e.Name())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		out = append(out, Migration{Version: v, Name: parts[1], SQL: string(raw), Checksum: hex.EncodeToString(sum[:])})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Version < out[j].Version })
	for i := 1; i < len(out); i++ {
		if out[i].Version == out[i-1].Version {
			return nil, fmt.Errorf("next: 迁移版本重复 %d", out[i].Version)
		}
	}
	return out, nil
}

// Execer 是迁移执行所需的最小数据库接口（pgx/sql 均可适配）。
type Execer interface {
	Exec(ctx context.Context, sql string, args ...any) error
	// Applied 返回 version -> checksum。
	Applied(ctx context.Context) (map[int]string, error)
}

// Plan 返回待应用迁移，并校验已应用迁移未被篡改。
func Plan(applied map[int]string, all []Migration) ([]Migration, error) {
	var pending []Migration
	for _, m := range all {
		if sum, ok := applied[m.Version]; ok {
			if sum != m.Checksum {
				return nil, fmt.Errorf("next: 迁移 %d (%s) 校验和不符，已应用文件被修改，拒绝继续", m.Version, m.Name)
			}
			continue
		}
		pending = append(pending, m)
	}
	return pending, nil
}

// Apply 应用全部待执行迁移，返回本次应用的版本列表。
func Apply(ctx context.Context, db Execer) ([]int, error) {
	all, err := LoadMigrations()
	if err != nil {
		return nil, err
	}
	applied, err := db.Applied(ctx)
	if err != nil {
		return nil, err
	}
	pending, err := Plan(applied, all)
	if err != nil {
		return nil, err
	}
	var done []int
	for _, m := range pending {
		if err := db.Exec(ctx, m.SQL); err != nil {
			return done, fmt.Errorf("next: 迁移 %d (%s) 执行失败: %w", m.Version, m.Name, err)
		}
		if err := db.Exec(ctx,
			"INSERT INTO next_schema_migrations(version,name,checksum) VALUES($1,$2,$3) ON CONFLICT(version) DO NOTHING",
			m.Version, m.Name, m.Checksum); err != nil {
			return done, fmt.Errorf("next: 迁移 %d 记录失败: %w", m.Version, err)
		}
		done = append(done, m.Version)
	}
	return done, nil
}

// --- Phase 9：回滚与备份点（作者：火柴(huocai250)） ---

//go:embed migrations/down/*.sql
var downMigrationsFS embed.FS

// LoadDownMigrations 读取 down 迁移，版本与 up 一一对应。
func LoadDownMigrations() (map[int]Migration, error) {
	entries, err := fs.ReadDir(downMigrationsFS, "migrations/down")
	if err != nil {
		return nil, err
	}
	out := map[int]Migration{}
	for _, e := range entries {
		if e.IsDir() || !strings.HasSuffix(e.Name(), ".sql") {
			continue
		}
		parts := strings.SplitN(strings.TrimSuffix(e.Name(), ".sql"), "_", 2)
		if len(parts) != 2 {
			return nil, fmt.Errorf("next: down 迁移文件名不合规 %s", e.Name())
		}
		v, err := strconv.Atoi(parts[0])
		if err != nil {
			return nil, fmt.Errorf("next: down 迁移版本非数字 %s", e.Name())
		}
		raw, err := downMigrationsFS.ReadFile("migrations/down/" + e.Name())
		if err != nil {
			return nil, err
		}
		sum := sha256.Sum256(raw)
		out[v] = Migration{Version: v, Name: parts[1], SQL: string(raw), Checksum: hex.EncodeToString(sum[:])}
	}
	return out, nil
}

// Rollback 回滚所有 > toVersion 的已应用迁移（降序），返回回滚版本列表。
// 只删 next_ 对象，不触碰旧表；每条 down 与删记录同批执行（事务由 Execer 实现方保证，见 PGStore）。
func Rollback(ctx context.Context, db Execer, toVersion int) ([]int, error) {
	applied, err := db.Applied(ctx)
	if err != nil {
		return nil, err
	}
	downs, err := LoadDownMigrations()
	if err != nil {
		return nil, err
	}
	var versions []int
	for v := range applied {
		if v > toVersion {
			versions = append(versions, v)
		}
	}
	sort.Sort(sort.Reverse(sort.IntSlice(versions)))
	var done []int
	for _, v := range versions {
		d, ok := downs[v]
		if !ok {
			return done, fmt.Errorf("next: 迁移 %d 无 down 脚本，拒绝回滚", v)
		}
		if err := db.Exec(ctx, d.SQL); err != nil {
			return done, fmt.Errorf("next: 回滚 %d (%s) 失败: %w", v, d.Name, err)
		}
		if v == 1 {
			// down 0001 已删 next_schema_migrations 本身，无记录可删。
			done = append(done, v)
			continue
		}
		if err := db.Exec(ctx, "DELETE FROM next_schema_migrations WHERE version=$1", v); err != nil {
			return done, fmt.Errorf("next: 回滚 %d 删记录失败: %w", v, err)
		}
		done = append(done, v)
	}
	return done, nil
}
