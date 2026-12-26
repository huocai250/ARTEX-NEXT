package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 审计第三批 39：统一布尔方言。
func TestParseBoolValueDialect(t *testing.T) {
	for _, v := range []string{"on", "ON", " true ", "1", "yes", "Yes"} {
		if b, ok := ParseBoolValue(v); !ok || !b {
			t.Fatalf("%q 应为 true, got %v %v", v, b, ok)
		}
	}
	for _, v := range []string{"off", "OFF", " false ", "0", "no", "No"} {
		if b, ok := ParseBoolValue(v); !ok || b {
			t.Fatalf("%q 应为 false, got %v %v", v, b, ok)
		}
	}
	for _, v := range []string{"", "  ", "enabled", "2", "y", "ture"} {
		if _, ok := ParseBoolValue(v); ok {
			t.Fatalf("%q 应无法识别", v)
		}
	}
}

func TestBoolFromEnvInvalidFallsBack(t *testing.T) {
	t.Setenv("ARTEX_TEST_BOOL_X", "on")
	if !BoolFromEnv("ARTEX_TEST_BOOL_X", false) {
		t.Fatal("=on 应为 true（此前 gateway 等处静默为 false）")
	}
	t.Setenv("ARTEX_TEST_BOOL_X", "yes")
	if !BoolFromEnv("ARTEX_TEST_BOOL_X", false) {
		t.Fatal("=yes 应为 true（此前紧急停止静默不生效）")
	}
	t.Setenv("ARTEX_TEST_BOOL_X", "garbage")
	if BoolFromEnv("ARTEX_TEST_BOOL_X", false) {
		t.Fatal("垃圾值应回默认值 false")
	}
	if !BoolFromEnv("ARTEX_TEST_BOOL_X", true) {
		t.Fatal("垃圾值应回默认值 true")
	}
	t.Setenv("ARTEX_TEST_BOOL_X", "")
	if !BoolFromEnv("ARTEX_TEST_BOOL_X", true) {
		t.Fatal("未设应回默认值")
	}
}

// 审计第三批 32/42：配置文件写坏/拼错字段警告（即使被 env 覆盖）。
func TestFileWarnings(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.json")
	t.Setenv("ARTEX_CONFIG", path)

	if w := FileWarnings(); len(w) != 0 {
		t.Fatalf("文件不存在不应警告: %v", w)
	}
	_ = os.WriteFile(path, []byte(`{"database":{"host":"h","prot":5432},"skilldir":"x"}`), 0o644)
	w := FileWarnings()
	joined := strings.Join(w, "\n")
	if !strings.Contains(joined, `"prot"`) || !strings.Contains(joined, `"skilldir"`) {
		t.Fatalf("拼错字段应警告: %v", w)
	}
	_ = os.WriteFile(path, []byte(`{"database":{"port":99999}}`), 0o644)
	if w := FileWarnings(); len(w) != 1 || !strings.Contains(w[0], "database.port") {
		t.Fatalf("坏端口应警告: %v", w)
	}
	_ = os.WriteFile(path, []byte(`{broken`), 0o644)
	if w := FileWarnings(); len(w) != 1 || !strings.Contains(w[0], "JSON") {
		t.Fatalf("坏 JSON 应警告: %v", w)
	}
	_ = os.WriteFile(path, []byte(`{"database":{"host":"h","port":5432},"skill_dir":"s"}`), 0o644)
	if w := FileWarnings(); len(w) != 0 {
		t.Fatalf("合法配置不应警告: %v", w)
	}
	// 已知字段类型写错也不能静默：env 同时覆盖时 Load 可能根本不读文件。
	_ = os.WriteFile(path, []byte(`{"database":{"host":123,"password":true,"port":"5432"},"skill_dir":42}`), 0o644)
	w = FileWarnings()
	joined = strings.Join(w, "\n")
	for _, want := range []string{"database.host", "database.password", "database.port", "skill_dir"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("类型错误 %s 应警告: %v", want, w)
		}
	}
	if strings.Contains(joined, "true") {
		t.Fatalf("警告不应回显 password 等敏感值: %v", w)
	}
	_ = os.WriteFile(path, []byte(`null`), 0o644)
	if w := FileWarnings(); len(w) != 1 || !strings.Contains(w[0], "顶层必须是 JSON 对象") {
		t.Fatalf("顶层 null 应警告: %v", w)
	}
	_ = os.WriteFile(path, []byte(`{"database":"postgres://x"}`), 0o644)
	if w := FileWarnings(); len(w) != 1 || !strings.Contains(w[0], "database 必须是对象") || strings.Contains(w[0], "postgres://") {
		t.Fatalf("database 非对象应警告且不回显原值: %v", w)
	}
	// 路径是目录等不可读情况也不能静默当成“文件不存在”。
	t.Setenv("ARTEX_CONFIG", dir)
	if w := FileWarnings(); len(w) != 1 || !strings.Contains(w[0], "无法读取") {
		t.Fatalf("不可读配置应警告: %v", w)
	}
}
