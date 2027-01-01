package next

import "testing"

func TestExtractJSONTextSkipsNonJSONBracketsInPreamble(t *testing.T) {
	cases := map[string]string{
		"分析[初步]：{\"ok\":true}": `{"ok":true}`,
		"参考[文档](https://example.test)：```json\n{\"ok\":true,\"note\":\"[保留字符串]\"}\n```": `{"ok":true,"note":"[保留字符串]"}`,
		"先记录 {草稿}，真正结果是 [{\"id\":1}]。":                                                  `[{"id":1}]`,
		"只有无效片段 {broken": "只有无效片段 {broken",
	}
	for in, want := range cases {
		if got := extractJSONText(in); got != want {
			t.Errorf("extractJSONText(%q)=%q want %q", in, got, want)
		}
	}
}

func TestValidateJSONOutputSkipsBracketPreambleButStillRequiresObject(t *testing.T) {
	obj, err := ValidateJSONOutput("分析[初步]：{\"ok\":true}")
	if err != nil || obj["ok"] != true {
		t.Fatalf("bracketed prose must not hide the following JSON object: obj=%v err=%v", obj, err)
	}
	if _, err := ValidateJSONOutput(`[{"ok":true}]`); err == nil {
		t.Fatal("top-level arrays are not JSON objects and must still be rejected")
	}
}
