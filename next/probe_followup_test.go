package next

import (
	"strings"
	"testing"
)

func TestProbeFollowUpsDoNotInferFromWeakOrEmptySignals(t *testing.T) {
	if got := buildParamProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil param result must not route: %+v", got)
	}
	encodedOnly := &paramProbeResult{Observations: []paramProbeObservation{
		{Name: "safe", MarkerReflected: true, BodyLengthChanged: true},
		{Name: "id", StatusChanged: true, BodyBytesDelta: -12},
	}}
	if got := buildParamProbeFollowUps(encodedOnly); len(got) != 0 {
		t.Fatalf("encoded echo or response difference alone must not select XSS: %+v", got)
	}
	if got := buildSqliProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil SQLi result must not route: %+v", got)
	}
	noSignal := &sqliProbeResult{Observations: []sqliProbeObservation{{Name: "id", ReflectionObserved: true}}}
	if got := buildSqliProbeFollowUps(noSignal); len(got) != 0 {
		t.Fatalf("reflection without error/boolean signal must not route to SQLi: %+v", got)
	}
}

func TestProbeFollowUpsBoundNamesAndKeepToolsIndependent(t *testing.T) {
	obs := make([]paramProbeObservation, 0, 10)
	for _, name := range []string{"a", "b", "c", "d", "e", "f", "g", "h", "i", "j"} {
		obs = append(obs, paramProbeObservation{Name: name, RawSpecialCharsReflected: true})
	}
	got := buildParamProbeFollowUps(&paramProbeResult{Observations: obs})
	if len(got) != 1 || got[0].SkillID != "xss" || !strings.Contains(got[0].Reason, "等 10 个参数") {
		t.Fatalf("many reflected parameters must produce one bounded follow-up: %+v", got)
	}
	for _, tool := range got[0].SuggestedTools {
		if tool == "param_probe" {
			t.Fatalf("follow-up must not recommend rerunning the same probe: %+v", got[0])
		}
	}
	if _, ok := probeFollowUp("missing_skill", "medium", "r", "b", []string{"http_replay"}); ok {
		t.Fatal("unknown skill must not produce a route")
	}
}

func TestProbeFollowUpsSurviveClosedLoopFeedbackTruncation(t *testing.T) {
	action := vulnFollowUp{
		SkillID: "xss", Priority: "medium", Reason: "raw special characters reflected",
		SuggestedTools: []string{"http_replay", "manual_only"}, Boundary: strings.Repeat("boundary ", 40),
	}
	manyParams := make([]paramProbeObservation, 0, paramProbeMaxParams)
	for i := 0; i < paramProbeMaxParams; i++ {
		manyParams = append(manyParams, paramProbeObservation{
			Name: "param_" + string(rune('a'+i)), RawSpecialCharsReflected: true,
			Signals: []string{strings.Repeat("observed-reflected-special-characters ", 12)},
		})
	}
	paramOut := toolOutputFeedback(ToolResult{ParsedOutput: &paramProbeResult{
		Target: "https://example.test/search", NextActions: []vulnFollowUp{action}, Observations: manyParams,
	}})
	if !strings.Contains(paramOut, `"next_actions":[{"skill_id":"xss"`) || !strings.Contains(paramOut, "output truncated at") {
		t.Fatalf("large parameter observation feedback must retain the actionable route: %s", paramOut)
	}

	sqlAction := action
	sqlAction.SkillID = "sql_injection"
	checks := make([]sqliProbeBooleanCheck, 0, 80)
	for i := 0; i < 80; i++ {
		checks = append(checks, sqliProbeBooleanCheck{
			Family: "numeric", Stable: true, Differs: i%2 == 0, TrueStatuses: []int{200, 200},
			FalseStatuses: []int{500, 500}, TrueNormBytes: []int{123456, 123456}, FalseNormBytes: []int{123457, 123457},
		})
	}
	sqlOut := toolOutputFeedback(ToolResult{ParsedOutput: &sqliProbeResult{
		Target: "https://example.test/item", NextActions: []vulnFollowUp{sqlAction},
		Observations: []sqliProbeObservation{{Name: "id", BooleanSignal: true, BooleanChecks: checks}},
	}})
	if !strings.Contains(sqlOut, `"next_actions":[{"skill_id":"sql_injection"`) || !strings.Contains(sqlOut, "output truncated at") {
		t.Fatalf("large SQL probe observation feedback must retain the actionable route: %s", sqlOut)
	}
}

func TestCorsProbeFollowUpsOnlyRouteActionableReflection(t *testing.T) {
	if got := buildCorsProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil CORS result must not route: %+v", got)
	}
	for _, res := range []*corsProbeResult{
		{Classification: "wildcard", AllowOriginPresent: true, AllowOriginWildcard: true},
		{Classification: "wildcard_with_credentials_invalid", AllowOriginPresent: true, AllowOriginWildcard: true, CredentialsAllowed: true},
		{Classification: "fixed_origin", AllowOriginPresent: true},
		{Classification: "ambiguous_allow_origin", AllowOriginPresent: true, AllowOriginMultiple: true, AllowOriginReflectsControlledOrigin: true},
	} {
		if got := buildCorsProbeFollowUps(res); len(got) != 0 {
			t.Fatalf("non-actionable policy %q must not produce a vulnerability route: %+v", res.Classification, got)
		}
	}
	withCredentials := buildCorsProbeFollowUps(&corsProbeResult{
		Classification: "reflected_origin_with_credentials", AllowOriginPresent: true,
		AllowOriginReflectsControlledOrigin: true, CredentialsAllowed: true,
	})
	if len(withCredentials) != 1 || withCredentials[0].SkillID != "cors_misconfig" || withCredentials[0].Priority != "medium" ||
		!strings.Contains(withCredentials[0].Boundary, "不等于敏感数据可被跨域读取") {
		t.Fatalf("credentialed reflection needs a bounded replay route: %+v", withCredentials)
	}
	withoutCredentials := buildCorsProbeFollowUps(&corsProbeResult{
		Classification: "reflected_origin_no_credentials", AllowOriginPresent: true,
		AllowOriginReflectsControlledOrigin: true,
	})
	if len(withoutCredentials) != 1 || withoutCredentials[0].SkillID != "cors_misconfig" || withoutCredentials[0].Priority != "low" ||
		!strings.Contains(withoutCredentials[0].Boundary, "不能据此宣称会话泄露") {
		t.Fatalf("reflection without credentials is only a low-priority review candidate: %+v", withoutCredentials)
	}
	for _, tools := range [][]string{withCredentials[0].SuggestedTools, withoutCredentials[0].SuggestedTools} {
		if len(tools) != 2 || tools[0] != "http_replay" || tools[1] != "manual_only" {
			t.Fatalf("CORS follow-up must independently replay and not repeat cors_probe: %v", tools)
		}
	}
}

func TestRedirectProbeFollowUpsOnlyRouteControlledExternalLocation(t *testing.T) {
	if got := buildRedirectProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil redirect result must not route: %+v", got)
	}
	for _, res := range []*redirectProbeResult{
		{Observations: []redirectProbeObservation{{Name: "next", Classification: "other_location"}}},
		{Observations: []redirectProbeObservation{{Name: "next", Classification: "ambiguous_location", ControlledExternalTarget: true}}},
		{Observations: []redirectProbeObservation{{Name: "next", Classification: "controlled_external_redirect"}}},
	} {
		if got := buildRedirectProbeFollowUps(res); len(got) != 0 {
			t.Fatalf("非受控或无信号结果不应路由: %+v", got)
		}
	}
	res := &redirectProbeResult{Observations: []redirectProbeObservation{
		{Name: "next", Classification: "controlled_external_redirect", ControlledExternalTarget: true},
		{Name: "return", Classification: "other_location"},
	}}
	got := buildRedirectProbeFollowUps(res)
	if len(got) != 1 || got[0].SkillID != "open_redirect" || got[0].Priority != "medium" ||
		len(got[0].SuggestedTools) != 2 || got[0].SuggestedTools[0] != "http_replay" || got[0].SuggestedTools[1] != "manual_only" {
		t.Fatalf("受控外部 Location 应产生独立的开放重定向复核路由: %+v", got)
	}
	if !strings.Contains(got[0].Boundary, "不等于可利用的开放重定向") || !strings.Contains(got[0].Reason, "next") || strings.Contains(got[0].Reason, "return") || strings.Contains(got[0].Reason, "artex-") {
		t.Fatalf("路由必须只点名受控参数并保留结论边界: %+v", got[0])
	}
	res.NextActions = got
	feedback := toolOutputFeedback(ToolResult{ParsedOutput: res})
	if !strings.Contains(feedback, `"next_actions":[{"skill_id":"open_redirect"`) {
		t.Fatalf("重定向探针的下一步路由必须保留在工具反馈中: %s", feedback)
	}
}

func TestSstiProbeFollowUpsOnlyRouteControlledArithmeticSignals(t *testing.T) {
	if got := buildSstiProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil SSTI result must not route: %+v", got)
	}
	for _, res := range []*sstiProbeResult{
		{Observations: []sstiProbeObservation{{Name: "q"}}},
		{Observations: []sstiProbeObservation{{Name: "q", Signal: true}}},
		{Observations: []sstiProbeObservation{{Name: "q", TriggeringFamilies: []string{"brace_expression"}}}},
	} {
		if got := buildSstiProbeFollowUps(res); len(got) != 0 {
			t.Fatalf("不完整或未通过对照的信号不应路由: %+v", got)
		}
	}
	res := &sstiProbeResult{Observations: []sstiProbeObservation{
		{Name: "q", Signal: true, TriggeringFamilies: sstiProbeFamilyOrder},
		{Name: "lang"},
	}}
	got := buildSstiProbeFollowUps(res)
	if len(got) != 1 || got[0].SkillID != "ssti" || got[0].Priority != "medium" ||
		len(got[0].SuggestedTools) != 2 || got[0].SuggestedTools[0] != "http_replay" || got[0].SuggestedTools[1] != "manual_only" {
		t.Fatalf("受控算术信号应产生独立的 SSTI 复核路由: %+v", got)
	}
	if !strings.Contains(got[0].Boundary, "不等于已确认 SSTI") || !strings.Contains(got[0].Reason, "q") || strings.Contains(got[0].Reason, "lang") || strings.Contains(got[0].Reason, "Rendered:") {
		t.Fatalf("路由必须只点名信号参数并保留结论边界: %+v", got[0])
	}
	res.NextActions = got
	feedback := toolOutputFeedback(ToolResult{ParsedOutput: res})
	if !strings.Contains(feedback, `"next_actions":[{"skill_id":"ssti"`) {
		t.Fatalf("SSTI 探针的下一步路由必须保留在工具反馈中: %s", feedback)
	}
}

func TestXssProbeFollowUpsOnlyRouteRawSpecialMarkerSignals(t *testing.T) {
	if got := buildXssProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil XSS result must not route: %+v", got)
	}
	for _, res := range []*xssProbeResult{
		{Observations: []xssProbeObservation{{Name: "q"}}},
		{Observations: []xssProbeObservation{{Name: "q", MarkerReflected: true}}},
		{Observations: []xssProbeObservation{{Name: "q", Signal: true}}},
	} {
		if got := buildXssProbeFollowUps(res); len(got) != 0 {
			t.Fatalf("缺少纯标记反射或完整特殊字符对照时不应路由: %+v", got)
		}
	}
	res := &xssProbeResult{Observations: []xssProbeObservation{
		{Name: "q", MarkerReflected: true, Signal: true, ContentKind: "html"},
		{Name: "lang", MarkerReflected: true},
	}}
	got := buildXssProbeFollowUps(res)
	if len(got) != 1 || got[0].SkillID != "xss" || got[0].Priority != "medium" ||
		len(got[0].SuggestedTools) != 2 || got[0].SuggestedTools[0] != "http_replay" || got[0].SuggestedTools[1] != "manual_only" {
		t.Fatalf("HTML 中完整惰性标记的反射信号应产生独立 XSS 复核路由: %+v", got)
	}
	if !strings.Contains(got[0].Reason, "参数 q ") || strings.Contains(got[0].Reason, "lang") || strings.Contains(got[0].Reason, "artx") || !strings.Contains(got[0].Boundary, "不证明脚本执行") {
		t.Fatalf("路由必须只点名信号参数、保留边界且不回显标记: %+v", got[0])
	}
	res.NextActions = got
	feedback := toolOutputFeedback(ToolResult{ParsedOutput: res})
	if !strings.Contains(feedback, `"next_actions":[{"skill_id":"xss"`) {
		t.Fatalf("XSS 探针的下一步路由必须保留在工具反馈中: %s", feedback)
	}
}

func TestCommandInjectionProbeFollowUpsOnlyRouteControlledArithmeticOutputs(t *testing.T) {
	if got := buildCommandInjectionProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil command result must not route: %+v", got)
	}
	for _, res := range []*commandProbeResult{
		{Observations: []commandProbeObservation{{Name: "host"}}},
		{Observations: []commandProbeObservation{{Name: "host", Signal: true}}},
		{Observations: []commandProbeObservation{{Name: "host", TriggeringFamilies: []string{"semicolon_echo"}}}},
	} {
		if got := buildCommandInjectionProbeFollowUps(res); len(got) != 0 {
			t.Fatalf("不完整或未通过对照的信号不应路由: %+v", got)
		}
	}
	res := &commandProbeResult{Observations: []commandProbeObservation{
		{Name: "host", Signal: true, TriggeringFamilies: commandProbeFamilyOrder},
		{Name: "other"},
	}}
	got := buildCommandInjectionProbeFollowUps(res)
	if len(got) != 1 || got[0].SkillID != "command_injection" || got[0].Priority != "high" ||
		len(got[0].SuggestedTools) != 2 || got[0].SuggestedTools[0] != "http_replay" || got[0].SuggestedTools[1] != "manual_only" {
		t.Fatalf("受控算术回显信号应产生高优先级复核路由: %+v", got)
	}
	if !strings.Contains(got[0].Reason, "参数 host ") || strings.Contains(got[0].Reason, "other") || !strings.Contains(got[0].Boundary, "不等于已确认命令注入或 RCE") {
		t.Fatalf("路由必须只点名信号参数并保留结论边界: %+v", got[0])
	}
	res.NextActions = got
	feedback := toolOutputFeedback(ToolResult{ParsedOutput: res})
	if !strings.Contains(feedback, `"next_actions":[{"skill_id":"command_injection"`) {
		t.Fatalf("命令注入探针的下一步路由必须保留在工具反馈中: %s", feedback)
	}
}

func TestPathTraversalProbeFollowUpsOnlyRouteProofSignatureSignals(t *testing.T) {
	if got := buildPathTraversalProbeFollowUps(nil); len(got) != 0 {
		t.Fatalf("nil traversal result must not route: %+v", got)
	}
	for _, res := range []*traversalProbeResult{
		{Observations: []traversalProbeObservation{{Name: "file"}}},
		{Observations: []traversalProbeObservation{{Name: "file", Signal: true}}},
		{Observations: []traversalProbeObservation{{Name: "file", Signal: true, Families: []string{"unix_passwd"}}}},
		{Observations: []traversalProbeObservation{{Name: "file", Signal: true, Vectors: []string{"absolute_unix"}}}},
	} {
		if got := buildPathTraversalProbeFollowUps(res); len(got) != 0 {
			t.Fatalf("缺少证明结构、向量或信号时不应路由: %+v", got)
		}
	}
	res := &traversalProbeResult{Observations: []traversalProbeObservation{
		{Name: "file", Signal: true, Families: []string{"unix_passwd", "windows_winini"}, Vectors: []string{"absolute_unix", "absolute_windows"}},
		{Name: "other"},
	}}
	got := buildPathTraversalProbeFollowUps(res)
	if len(got) != 1 || got[0].SkillID != "path_traversal" || got[0].Priority != "high" ||
		len(got[0].SuggestedTools) != 2 || got[0].SuggestedTools[0] != "http_replay" || got[0].SuggestedTools[1] != "manual_only" {
		t.Fatalf("证明结构信号应产生高优先级复核路由: %+v", got)
	}
	if !strings.Contains(got[0].Reason, "参数 file ") || strings.Contains(got[0].Reason, "other") || !strings.Contains(got[0].Boundary, "不等于已确认任意文件读取") {
		t.Fatalf("路由必须只点名信号参数并保留边界: %+v", got[0])
	}
	res.NextActions = got
	feedback := toolOutputFeedback(ToolResult{ParsedOutput: res})
	if !strings.Contains(feedback, `"next_actions":[{"skill_id":"path_traversal"`) {
		t.Fatalf("路径遍历探针的下一步路由必须保留在工具反馈中: %s", feedback)
	}
}
