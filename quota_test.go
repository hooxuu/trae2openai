package main

import (
	"encoding/json"
	"math"
	"strings"
	"testing"
	"time"
)

// --- entitlement usage ------------------------------------------------------

const ideV1Sample = `{
  "billing_version": 2,
  "is_dollar_usage_billing": false,
  "user_entitlement_pack_list": [
    {
      "display_desc": "免费",
      "entitlement_base_info": {
        "end_time": 1798761599,
        "product_type": 0,
        "quota": {"basic_usage_limit": 0, "credits_limit": 0}
      },
      "usage": {"basic_usage_amount": 0, "credits_amount": 0}
    }
  ]
}`

const ideV2Sample = `{
  "balance_summary": [{"source": 1, "total_balance": 500, "total_quota": 500}],
  "is_dollar_usage_billing": false,
  "user_entitlement_pack_list": [
    {
      "display_desc": "每月登录赠送",
      "entitlement_base_info": {
        "end_time": 1798732799,
        "product_type": 2,
        "quota": {"credits_limit": 500}
      },
      "usage": {}
    }
  ]
}`

func TestParseEntitlementUsageZeroLimitIsNoPack(t *testing.T) {
	now := time.Unix(1796000000, 0)
	snap, err := parseEntitlementUsage([]byte(ideV1Sample), now)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(snap.Packs) != 0 {
		t.Fatalf("expected no packs (limit 0), got %+v", snap.Packs)
	}
	if snap.Currency != "CNY" || snap.Dollars {
		t.Fatalf("currency = %q dollars=%v", snap.Currency, snap.Dollars)
	}
}

func TestParseEntitlementUsageCreditsPack(t *testing.T) {
	now := time.Unix(1796000000, 0)
	snap, err := parseEntitlementUsage([]byte(ideV2Sample), now)
	if err != nil {
		t.Fatalf("parse: %v", err)
	}
	if len(snap.Packs) != 1 {
		t.Fatalf("expected 1 pack, got %+v", snap.Packs)
	}
	p := snap.Packs[0]
	if p.Name != "每月登录赠送" {
		t.Errorf("name = %q", p.Name)
	}
	if p.Limit == nil || *p.Limit != 500 {
		t.Errorf("limit = %v", p.Limit)
	}
	if p.EndsAt == nil || *p.EndsAt != 1798732799 {
		t.Errorf("endsAt = %v", p.EndsAt)
	}
	if snap.Limit == nil || *snap.Limit != 500 || snap.Used != 0 {
		t.Errorf("totals limit=%v used=%v", snap.Limit, snap.Used)
	}
}

func TestParseEntitlementUsageDollarFlag(t *testing.T) {
	raw := strings.Replace(ideV2Sample, `"is_dollar_usage_billing": false`, `"is_dollar_usage_billing": true`, 1)
	snap, err := parseEntitlementUsage([]byte(raw), time.Unix(1796000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Dollars || snap.Currency != "USD" {
		t.Errorf("dollars=%v currency=%q", snap.Dollars, snap.Currency)
	}
}

func TestParseEntitlementUsageUnlimited(t *testing.T) {
	raw := strings.Replace(ideV2Sample, `"credits_limit": 500`, `"credits_limit": -1`, 1)
	snap, err := parseEntitlementUsage([]byte(raw), time.Unix(1796000000, 0))
	if err != nil {
		t.Fatal(err)
	}
	if !snap.Unlimited || snap.Limit != nil || snap.Remaining != nil {
		t.Errorf("unlimited=%v limit=%v remaining=%v", snap.Unlimited, snap.Limit, snap.Remaining)
	}
}

// --- enterprise console -----------------------------------------------------

const tobQuotaSample = `{
  "code": 0, "message": "success",
  "user_model_quota": {
    "tenant_id": "100000001", "user_id": "200000002",
    "seat_pool_currency_quota": 200, "paygo_currency_quota": 500,
    "has_user_quota": false
  }
}`

const tobUsageSample = `{
  "code": 0,
  "user_usage_list": [{
    "tenant_id": "100000001", "user_id": "200000002",
    "model_usage_detail_list": [],
    "in_seat_detail": {
      "chat_usage_details": [
        {"config_name": "glm-5.3-flash", "display_name": "GLM-5.3-Flash", "total_token_usage": 132562306, "total_cost_currency": 15.45140592},
        {"config_name": "glm-5.3", "display_name": "GLM-5.3", "total_token_usage": 12904209, "total_cost_currency": 14.080088},
        {"config_name": "Doubao-Seed-Evolving", "display_name": "Doubao-Seed-Evolving", "total_token_usage": 0, "total_cost_currency": 0}
      ]
    },
    "seat_total_cost_currency": null,
    "extra_total_cost_currency": null
  }]
}`

func mustObj(t *testing.T, s string) map[string]any {
	t.Helper()
	var m map[string]any
	if err := json.Unmarshal([]byte(s), &m); err != nil {
		t.Fatalf("fixture: %v", err)
	}
	return m
}

func TestParseTobQuotaSeatAndPaygo(t *testing.T) {
	snap := parseTobQuota(mustObj(t, tobQuotaSample), mustObj(t, tobUsageSample), time.Unix(1796000000, 0))
	if len(snap.Packs) != 2 {
		t.Fatalf("packs = %+v", snap.Packs)
	}
	seat, paygo := snap.Packs[0], snap.Packs[1]
	if seat.Name != "席位额度" || paygo.Name != "超额（按量）" {
		t.Errorf("names = %q / %q", seat.Name, paygo.Name)
	}
	if seat.Limit == nil || *seat.Limit != 200 || seat.Used < 29.53 || seat.Used > 29.54 {
		t.Errorf("seat = %+v (limit=%v used=%v)", seat, seat.Limit, seat.Used)
	}
	if paygo.Limit == nil || *paygo.Limit != 500 || paygo.Used != 0 {
		t.Errorf("paygo = %+v", paygo)
	}
	if snap.Limit == nil || *snap.Limit != 700 {
		t.Errorf("total limit = %v", snap.Limit)
	}
	if len(snap.Models) != 2 || snap.Models[0].Name != "GLM-5.3-Flash" || snap.Models[1].Name != "GLM-5.3" {
		t.Errorf("models = %+v", snap.Models)
	}
	if snap.Tenant != "100000001" {
		t.Errorf("tenant = %q", snap.Tenant)
	}
}

func TestParseTobQuotaZeroLimitSkipped(t *testing.T) {
	body := mustObj(t, `{"user_model_quota":{"seat_pool_currency_quota":200,"paygo_currency_quota":0}}`)
	snap := parseTobQuota(body, mustObj(t, tobUsageSample), time.Unix(1796000000, 0))
	if len(snap.Packs) != 1 || snap.Packs[0].Name != "席位额度" {
		t.Fatalf("packs = %+v", snap.Packs)
	}
}

// --- OpenAI-shaped responses -------------------------------------------------

func TestBillingJSONShape(t *testing.T) {
	snap := parseTobQuota(mustObj(t, tobQuotaSample), mustObj(t, tobUsageSample), time.Unix(1796000000, 0))
	snap.Seat = "enterprise"
	sub := billingSubscriptionJSON(snap)
	if sub["object"] != "billing_subscription" {
		t.Errorf("object = %v", sub["object"])
	}
	if v, ok := sub["hard_limit_usd"].(float64); !ok || math.Abs(v-700) > 1e-9 {
		t.Errorf("hard_limit_usd = %v", sub["hard_limit_usd"])
	}
	if v, ok := sub["hard_limit"].(float64); !ok || math.Abs(v-70000) > 1e-6 {
		t.Errorf("hard_limit (cents) = %v", sub["hard_limit"])
	}
	if plan, _ := sub["plan"].(map[string]any); plan["id"] != "trae-enterprise" {
		t.Errorf("plan = %v", sub["plan"])
	}
	usage := billingUsageJSON(snap)
	if v, ok := usage["total_usage"].(float64); !ok || math.Abs(v-2953.15) > 0.01 {
		t.Errorf("total_usage = %v (want ~2953.15 cents for 29.5315)", usage["total_usage"])
	}
	if _, ok := usage["daily_costs"].([]any); !ok {
		t.Errorf("daily_costs = %v", usage["daily_costs"])
	}
	grants := billingCreditGrantsJSON(snap)
	if grants["object"] != "credit_summary" {
		t.Errorf("grants object = %v", grants["object"])
	}
}

// --- reference-inspired chat request fixes -----------------------------------

func TestNormalizeToolSchemaDraft3(t *testing.T) {
	in := map[string]any{
		"type": "object",
		"properties": map[string]any{
			"city": map[string]any{"type": "string", "required": true},
			"note": map[string]any{"type": "string"},
		},
	}
	out := normalizeToolSchema(in).(map[string]any)
	props := out["properties"].(map[string]any)
	if _, still := props["city"].(map[string]any)["required"]; still {
		t.Error("property still carries a draft-3 required flag")
	}
	req, _ := out["required"].([]string)
	if len(req) != 1 || req[0] != "city" {
		t.Errorf("required = %v", out["required"])
	}
	// Idempotent
	again := normalizeToolSchema(out).(map[string]any)
	req2, _ := again["required"].([]string)
	if len(req2) != 1 || req2[0] != "city" {
		t.Errorf("second pass required = %v", again["required"])
	}
}

func TestNormalizeToolSchemaLeavesDraft4(t *testing.T) {
	in := map[string]any{
		"type":       "object",
		"properties": map[string]any{"city": map[string]any{"type": "string"}},
		"required":   []any{"city"},
	}
	out := normalizeToolSchema(in).(map[string]any)
	req, _ := out["required"].([]any)
	if len(req) != 1 || req[0] != "city" {
		t.Errorf("required = %v", out["required"])
	}
}

func TestRepairToolHistoryOrphanResult(t *testing.T) {
	msgs := []TraeMessage{
		{Role: "user", Content: []json.RawMessage{json.RawMessage(`{"type":"text","text":"hi"}`)}},
		{Role: "tool", ToolCallID: "nope", Content: []json.RawMessage{json.RawMessage(`{"type":"text","text":"result-body"}`)}},
	}
	out := repairToolHistory(msgs)
	if len(out) != 2 || out[1].Role != "user" {
		t.Fatalf("orphan tool result not demoted: %+v", out)
	}
	txt := contentText(out[1].Content)
	if !strings.Contains(txt, "result-body") || !strings.Contains(txt, "[result of an earlier tool call]") {
		t.Errorf("demoted text = %q", txt)
	}
}

func TestRepairToolHistoryUnansweredCall(t *testing.T) {
	tc := `[{"id":"call_1","type":"function","function_call":{"name":"get_weather","arguments":"{\"city\":\"北京\"}"}}]`
	msgs := []TraeMessage{
		{Role: "user", Content: []json.RawMessage{json.RawMessage(`{"type":"text","text":"weather?"}`)}},
		{Role: "assistant", Content: []json.RawMessage{}, ToolCalls: json.RawMessage(tc)},
	}
	out := repairToolHistory(msgs)
	if len(out) != 2 {
		t.Fatal(len(out))
	}
	if len(out[1].ToolCalls) != 0 {
		t.Errorf("unanswered call kept: %s", string(out[1].ToolCalls))
	}
	if txt := contentText(out[1].Content); !strings.Contains(txt, "called tool get_weather") {
		t.Errorf("note missing: %q", txt)
	}
}

func TestRepairToolHistoryKeepsValidPair(t *testing.T) {
	tc := `[{"id":"call_1","type":"function","function_call":{"name":"get_weather","arguments":"{}"}}]`
	msgs := []TraeMessage{
		{Role: "assistant", Content: []json.RawMessage{}, ToolCalls: json.RawMessage(tc)},
		{Role: "tool", ToolCallID: "call_1", Content: []json.RawMessage{json.RawMessage(`{"type":"text","text":"sunny"}`)}},
	}
	out := repairToolHistory(msgs)
	if len(out) != 2 || out[1].Role != "tool" || out[1].ToolCallID != "call_1" {
		t.Fatalf("valid pair altered: %+v", out)
	}
}

func TestEffortFor(t *testing.T) {
	m := ModelInfo{Efforts: []string{"light", "high", "extra_high"}}
	cases := map[string]string{
		"low":     "light",
		"medium":  "", // not offered -> dropped
		"high":    "high",
		"xhigh":   "extra_high",
		"bogus":   "",
		"":        "",
		"none":    "light",
		"minimal": "light",
	}
	for in, want := range cases {
		if got := effortFor(m, in); got != want {
			t.Errorf("effortFor(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestConversationIDIsStablePerModelAndEffort(t *testing.T) {
	a := conversationID("u1", "glm-5.3__dev", "")
	b := conversationID("u1", "glm-5.3__dev", "")
	if a != b || len(a) != 36 {
		t.Fatalf("not stable: %q vs %q", a, b)
	}
	if c := conversationID("u1", "glm-5.4__dev", ""); c == a {
		t.Error("model switch kept the same conversation id")
	}
	if d := conversationID("u1", "glm-5.3__dev", "high"); d == a {
		t.Error("effort change kept the same conversation id")
	}
	if e := conversationID("", "glm-5.3__dev", ""); len(e) != 36 {
		t.Errorf("anonymous id = %q", e)
	}
}

func TestBuildTraeRequestShape(t *testing.T) {
	model := ModelInfo{
		ConfigName: "glm-5.3", ModelName: "glm-5.3__dev", Multimodal: true,
		Efforts: []string{"light", "high", "extra_high"},
	}
	oai := OAIRequest{
		Model:           "glm-5.3",
		ReasoningEffort: "xhigh",
		User:            "u-1",
		Messages: []OAIMessage{
			{Role: "developer", Content: json.RawMessage(`"be brief"`)},
			{Role: "user", Content: json.RawMessage(`"hi"`)},
		},
		Tools: json.RawMessage(`[{"type":"function","function":{"name":"t","parameters":{"type":"object","properties":{"city":{"type":"string","required":true}}}}}]`),
	}
	req, err := buildTraeRequest(oai, model, "11111111-1111-4111-8111-111111111111")
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		t.Fatal(err)
	}
	meta, _ := body["metadata"].(map[string]any)
	if meta == nil || meta["agent_type"] != "chat" || meta["use_prompt_cache_pool"] != true {
		t.Errorf("metadata = %v", body["metadata"])
	}
	if body["mode_type"] != float64(0) || body["access_type"] != float64(4) {
		t.Errorf("mode/access = %v / %v", body["mode_type"], body["access_type"])
	}
	if body["reasoning_effort_level"] != "extra_high" {
		t.Errorf("reasoning_effort_level = %v", body["reasoning_effort_level"])
	}
	if cm, _ := body["custom_model"].(map[string]any); cm == nil || cm["reasoning_effort"] != "extra_high" || cm["is_preset"] != true {
		t.Errorf("custom_model = %v", body["custom_model"])
	}
	msgs, _ := body["messages"].([]any)
	first, _ := msgs[0].(map[string]any)
	if first["role"] != "system" {
		t.Errorf("developer role not mapped to system: %v", first["role"])
	}
	tools, _ := body["tools"].([]any)
	t0, _ := tools[0].(map[string]any)
	fn, _ := t0["function"].(map[string]any)
	params, _ := fn["parameters"].(string)
	if params == "" || !strings.Contains(params, `"required":["city"]`) {
		t.Errorf("parameters = %v", fn["parameters"])
	}
	if conv, _ := body["conversation_id"].(string); len(conv) != 36 {
		t.Errorf("conversation_id = %q", conv)
	}
}

func TestConvertMessagesOmitImagesOnTextOnlyModel(t *testing.T) {
	msgs := []OAIMessage{
		{Role: "user", Content: json.RawMessage(`[{"type":"text","text":"look"},{"type":"image_url","image_url":{"url":"data:image/png;base64,AAAA"}}]`)},
	}
	out, err := convertMessages(msgs, false)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || len(out[0].Content) != 2 {
		t.Fatalf("out = %+v", out)
	}
	var second map[string]any
	if json.Unmarshal(out[0].Content[1], &second) != nil || second["type"] != "text" {
		t.Errorf("image part not replaced: %s", string(out[0].Content[1]))
	}
	if !strings.Contains(contentText(out[0].Content), "[image omitted]") {
		t.Errorf("no note: %s", contentText(out[0].Content))
	}
	// multimodal model keeps the image part
	out2, _ := convertMessages(msgs, true)
	var kept map[string]any
	_ = json.Unmarshal(out2[0].Content[1], &kept)
	if kept["type"] != "image_url" {
		t.Errorf("image dropped on multimodal model: %s", string(out2[0].Content[1]))
	}
}

func TestBillingUsageTokenJSON(t *testing.T) {
	snap := parseTobQuota(mustObj(t, tobQuotaSample), mustObj(t, tobUsageSample), time.Unix(1796000000, 0))
	out := billingUsageTokenJSON(snap)
	if out["code"] != true {
		t.Errorf("code = %v", out["code"])
	}
	data, _ := out["data"].(map[string]any)
	avail, _ := data["total_available"].(float64)
	// 700 - 29.53149392 = 670.46850608 currency units, times 500000 new-api units
	if math.Abs(avail/500000-670.47) > 0.02 {
		t.Errorf("total_available/500000 = %v", avail/500000)
	}
	if data["unlimited_quota"] != false {
		t.Errorf("unlimited_quota = %v", data["unlimited_quota"])
	}
}

func TestParseTobQuotaIgnoresNotSetSentinel(t *testing.T) {
	// The console returns paygo_currency_quota=9999999999 when pay-as-you-go
	// was never granted; it must not be taken as a real 10-billion quota.
	body := mustObj(t, `{"user_model_quota":{"seat_pool_currency_quota":200,"paygo_currency_quota":9999999999}}`)
	snap := parseTobQuota(body, mustObj(t, tobUsageSample), time.Unix(1796000000, 0))
	if len(snap.Packs) != 1 || snap.Packs[0].Name != "席位额度" {
		t.Fatalf("packs = %+v", snap.Packs)
	}
	if snap.Limit == nil || math.Abs(*snap.Limit-200) > 1e-6 {
		t.Errorf("limit = %v (want 200)", snap.Limit)
	}
	if snap.Remaining == nil || math.Abs(*snap.Remaining-170.4685) > 0.02 {
		t.Errorf("remaining = %v (want ~170.47)", snap.Remaining)
	}
	// /api/usage/token then reports that remaining, not ~1e10
	out := billingUsageTokenJSON(snap)
	data, _ := out["data"].(map[string]any)
	avail, _ := data["total_available"].(float64)
	if got := avail / 500000; math.Abs(got-170.47) > 0.02 {
		t.Errorf("total_available/500000 = %v, want ~170.47", got)
	}
}
