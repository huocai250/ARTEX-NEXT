package notify

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

// 19: generic events must reach 企业微信 / 钉钉 / Telegram through the
// existing adapters (signing/truncation/SSRF guard included), and one
// failing target must not block the others.
func TestBroadcastWeComDingTalkTelegram(t *testing.T) {
	bodies := map[string]map[string]any{}
	paths := map[string]string{}
	mk := func(name, resp string) string {
		srv := capturePost(t, resp, func(_ *testing.T, body map[string]any, r *http.Request) {
			bodies[name] = body
			paths[name] = r.URL.Path
		})
		return srv.URL
	}
	wecomURL := mk("wecom", `{"errcode":0,"errmsg":"ok"}`)
	dingURL := mk("dingtalk", `{"errcode":0,"errmsg":"ok"}`)
	tgURL := mk("telegram", `{"ok":true}`)

	event := GenericEvent{
		Kind: EventAssetChanged, Title: "资产变更：新增 1", Body: "new.example.com 已上线",
		Severity: "medium", Assets: []string{"new.example.com"}, URL: "https://artex.local/assets",
	}
	results, err := Broadcast(context.Background(), []Target{
		{ID: 1, Name: "企微群", Kind: KindWeCom, Config: map[string]any{"webhook": wecomURL}},
		{ID: 2, Name: "钉钉群", Kind: KindDingTalk, Config: map[string]any{"webhook": dingURL}},
		{ID: 3, Name: "TG", Kind: KindTelegram, Config: map[string]any{"bot_token": "123:abc", "chat_id": "-1001", "base_url": tgURL}},
		{ID: 4, Name: "坏渠道", Kind: "nope", Config: map[string]any{}},
	}, event, "https://artex.local")
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 4 {
		t.Fatalf("results = %+v", results)
	}
	for i := 0; i < 3; i++ {
		if !results[i].OK {
			t.Fatalf("target %d (%s) failed: %+v", i, results[i].Kind, results[i])
		}
	}
	if results[3].OK || !results[3].Permanent {
		t.Fatalf("unknown kind must be a permanent failure: %+v", results[3])
	}
	// Each adapter rendered the generic title/body in its own format.
	if md, _ := bodies["wecom"]["markdown"].(map[string]any); md == nil || !strings.Contains(md["content"].(string), "资产变更") {
		t.Fatalf("wecom body = %v", bodies["wecom"])
	}
	if bodies["dingtalk"]["msgtype"] != "actionCard" {
		t.Fatalf("dingtalk with detail URL should use actionCard: %v", bodies["dingtalk"])
	}
	if text, _ := bodies["telegram"]["text"].(string); !strings.Contains(text, "资产变更") || bodies["telegram"]["chat_id"] != "-1001" {
		t.Fatalf("telegram body = %v", bodies["telegram"])
	}
	if !strings.HasSuffix(paths["telegram"], "/bot123:abc/sendMessage") {
		t.Fatalf("telegram path = %q", paths["telegram"])
	}
}

func TestGenericEventValidation(t *testing.T) {
	if err := (GenericEvent{}).Validate(); err == nil {
		t.Fatal("empty title must fail")
	}
	if err := (GenericEvent{Title: "x", Severity: "urgent"}).Validate(); err == nil {
		t.Fatal("bad severity must fail")
	}
	if _, err := Broadcast(context.Background(), nil, GenericEvent{Title: "x"}, ""); err == nil {
		t.Fatal("no targets must fail")
	}
	msg := GenericEvent{Kind: EventFindingRetest, Title: "复测结论", Body: "已修复"}.Message("")
	if len(msg.Items) != 1 || msg.Items[0].Severity != "low" || msg.Items[0].VulnClass != EventFindingRetest {
		t.Fatalf("message = %+v", msg)
	}
}
