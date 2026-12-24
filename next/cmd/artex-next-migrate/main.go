// artex-next-migrate 迁移/回滚/备份 CLI（作者：火柴(huocai250)，AGPL-3.0）。
// DSN 只从环境变量读（默认 DATABASE_URL，可用 -dsn-env 指定变量名），
// 不接受命令行明文 DSN，避免进 shell 历史/进程列表。
// 用法：
//
//	artex-next-migrate status
//	artex-next-migrate migrate
//	artex-next-migrate backup [-note 说明]
//	artex-next-migrate rollback -to 5 -confirm
package main

import (
	"context"
	"database/sql"
	"flag"
	"fmt"
	"os"
	"sort"

	_ "github.com/jackc/pgx/v5/stdlib"

	"github.com/Autumn-27/artex/next"
)

func main() {
	dsnEnv := flag.String("dsn-env", "DATABASE_URL", "存放 PostgreSQL DSN 的环境变量名")
	to := flag.Int("to", -1, "rollback 目标版本")
	confirm := flag.Bool("confirm", false, "rollback 必须显式确认")
	note := flag.String("note", "", "backup 说明")
	flag.Parse()
	args := flag.Args()
	if len(args) != 1 {
		fmt.Fprintln(os.Stderr, "用法: artex-next-migrate [-dsn-env VAR] status|migrate|backup|rollback")
		os.Exit(2)
	}
	dsn := os.Getenv(*dsnEnv)
	if dsn == "" {
		fmt.Fprintf(os.Stderr, "环境变量 %s 为空（DSN 只从环境变量读）\n", *dsnEnv)
		os.Exit(2)
	}
	db, err := sql.Open("pgx", dsn)
	if err != nil {
		fmt.Fprintln(os.Stderr, "打开数据库失败:", err)
		os.Exit(1)
	}
	defer db.Close()
	store := next.NewPGStore(db)
	ctx := context.Background()
	switch args[0] {
	case "status":
		applied, err := store.Applied(ctx)
		if err != nil {
			fatal(err)
		}
		all, err := next.LoadMigrations()
		if err != nil {
			fatal(err)
		}
		for _, m := range all {
			state := "pending"
			if _, ok := applied[m.Version]; ok {
				state = "applied"
			}
			fmt.Printf("%04d %-20s %s\n", m.Version, m.Name, state)
		}
		var extra []int
		for v := range applied {
			found := false
			for _, m := range all {
				if m.Version == v {
					found = true
				}
			}
			if !found {
				extra = append(extra, v)
			}
		}
		sort.Ints(extra)
		for _, v := range extra {
			fmt.Printf("%04d (未知迁移，已应用)\n", v)
		}
	case "migrate":
		done, err := store.Migrate(ctx)
		if err != nil {
			fatal(err)
		}
		fmt.Println("已应用迁移:", done)
	case "backup":
		prefix, err := store.BackupSnapshot(ctx, *note)
		if err != nil {
			fatal(err)
		}
		fmt.Println("备份快照前缀:", prefix)
	case "rollback":
		if *to < 0 || !*confirm {
			fmt.Fprintln(os.Stderr, "rollback 须 -to <版本> -confirm")
			os.Exit(2)
		}
		done, err := store.RollbackTo(ctx, *to)
		if err != nil {
			fmt.Fprintln(os.Stderr, "回滚失败（已回滚部分）:", done, err)
			os.Exit(1)
		}
		fmt.Println("已回滚迁移:", done)
	default:
		fmt.Fprintln(os.Stderr, "未知命令:", args[0])
		os.Exit(2)
	}
}

func fatal(err error) {
	fmt.Fprintln(os.Stderr, "失败:", err)
	os.Exit(1)
}
