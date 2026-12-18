// Quota (额度) lookup and the OpenAI billing endpoints.
//
// Two sources, chosen by account kind:
//
//  1. Enterprise (ToB) seat quota — only the enterprise console has it. Its
//     endpoints take the console session cookie (not a Cloud-IDE JWT), so this
//     logs in with the console account the way the console page does and then
//     reads the user's "个人用量" page:
//     POST {console}/trae/gtm/tob/api/v1/account/login
//     POST {console}/trae/gtm/tob/api/v1/config/get_personal_quota
//     POST {console}/trae/gtm/tob/api/v1/config/get_user_model_usage
//     Enable with TRAE_CONSOLE_EMAIL + TRAE_CONSOLE_PASSWORD.
//
//  2. Personal / consumer entitlement packs — ide_user_ent_usage v1
//     (basic_usage_*) and v2 (credits_*), asked on the pay host CheckLogin
//     names (GetAIPayHost) with api.trae.cn as the fallback. On an enterprise
//     seat this answers only the account's free personal packs, which is why
//     an enterprise seat without console credentials reports what it got plus
//     a note telling the operator what to set.
//
// The lookup is exposed through the endpoints OpenAI-compatible clients poll:
//
//	GET /v1/dashboard/billing/subscription
//	GET /v1/dashboard/billing/usage
//	GET /v1/dashboard/billing/credit_grants
//
// (with and without the /v1 prefix). Quota is fetched lazily, cached for a
// minute, and `?refresh=1` (or `?force=1`) forces a fresh read.

package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math"
	"net/http"
	"net/http/cookiejar"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	quotaTTL       = 60 * time.Second
	quotaHTTPLimit = 1 << 20

	quotaPathIDEV1 = "/trae/api/v1/pay/ide_user_ent_usage"
	quotaPathIDEV2 = "/trae/api/v2/pay/ide_user_ent_usage"
	checkLoginPath = "/cloudide/api/v3/trae/CheckLogin"
	payHostDefault = "https://api.trae.cn"

	tobLoginPath   = "/trae/gtm/tob/api/v1/account/login"
	tobQuotaPath   = "/trae/gtm/tob/api/v1/config/get_personal_quota"
	tobUsagePath   = "/trae/gtm/tob/api/v1/config/get_user_model_usage"
	tobNotLoggedIn = 30011
	tobConsoleHost = "https://console.enterprise.trae.cn"
)

// ---------------------------------------------------------------------------
// Snapshot
// ---------------------------------------------------------------------------

type quotaPack struct {
	Name      string
	Limit     *float64 // nil = unlimited
	Used      float64
	Remaining *float64 // nil = unlimited
	EndsAt    *int64   // unix seconds, when upstream says
}

type quotaModelUsage struct {
	Name   string  `json:"name"`
	Tokens int64   `json:"tokens"`
	Cost   float64 `json:"cost"`
}

type quotaSnapshot struct {
	Packs     []quotaPack
	Limit     *float64 // nil when unlimited (or no packs at all)
	Used      float64
	Remaining *float64
	Unlimited bool
	Dollars   bool
	Currency  string // "USD" when the upstream says dollar billing, else "CNY"
	FetchedAt int64  // unix seconds
	Source    string // host + path that answered
	Seat      string // "enterprise" for a ToB token
	Tenant    string
	Account   string // e-mail, when known
	Models    []quotaModelUsage
	Note      string
}

// detail is the extra "trae" object attached to the OpenAI-shaped answers.
func (s *quotaSnapshot) detail() map[string]any {
	packs := make([]map[string]any, 0, len(s.Packs))
	for _, p := range s.Packs {
		item := map[string]any{"name": p.Name, "used": p.Used}
		if p.Limit != nil {
			item["limit"] = *p.Limit
		}
		if p.Remaining != nil {
			item["remaining"] = *p.Remaining
		}
		if p.EndsAt != nil {
			item["ends_at"] = *p.EndsAt
		}
		packs = append(packs, item)
	}
	out := map[string]any{
		"packs":      packs,
		"source":     s.Source,
		"fetched_at": s.FetchedAt,
		"currency":   s.Currency,
	}
	if s.Seat != "" {
		out["seat"] = s.Seat
	}
	if s.Tenant != "" {
		out["tenant"] = s.Tenant
	}
	if s.Note != "" {
		out["note"] = s.Note
	}
	if len(s.Models) > 0 {
		out["models"] = s.Models
	}
	return out
}

// ---------------------------------------------------------------------------
// Small JSON helpers (the upstream mixes snake_case and camelCase)
// ---------------------------------------------------------------------------

func jObj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func jArr(v any) []any {
	if a, ok := v.([]any); ok {
		return a
	}
	return nil
}

func jStr(v any) string {
	if s, ok := v.(string); ok {
		return strings.TrimSpace(s)
	}
	return ""
}

func jNum(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case json.Number:
		f, err := n.Float64()
		return f, err == nil
	case string:
		s := strings.TrimSpace(n)
		if s == "" {
			return 0, false
		}
		f, err := strconv.ParseFloat(s, 64)
		return f, err == nil
	}
	return 0, false
}

func jBool(v any) (bool, bool) {
	switch b := v.(type) {
	case bool:
		return b, true
	case float64:
		return b != 0, true
	case string:
		switch strings.ToLower(strings.TrimSpace(b)) {
		case "1", "true", "yes", "on":
			return true, true
		case "0", "false", "no", "off":
			return false, true
		}
	}
	return false, false
}

func jVal(m map[string]any, keys ...string) any {
	if m == nil {
		return nil
	}
	for _, k := range keys {
		if v, ok := m[k]; ok && v != nil {
			return v
		}
	}
	return nil
}

func jObjAt(m map[string]any, keys ...string) map[string]any {
	return jObj(jVal(m, keys...))
}

func jArrAt(m map[string]any, keys ...string) []any {
	return jArr(jVal(m, keys...))
}

func jNumAt(m map[string]any, keys ...string) (float64, bool) {
	return jNum(jVal(m, keys...))
}

// firstNumber finds the first numeric value under any of keys in any source.
func firstNumber(sources []map[string]any, keys ...string) (float64, bool) {
	for _, src := range sources {
		if src == nil {
			continue
		}
		for _, k := range keys {
			if n, ok := jNum(src[k]); ok {
				return n, true
			}
		}
	}
	return 0, false
}

// parseExpiry turns epoch seconds/ms or an ISO date into unix seconds.
func parseExpiry(v any) *int64 {
	switch x := v.(type) {
	case float64:
		if x <= 0 {
			return nil
		}
		n := int64(x)
		if n > 1e12 {
			n /= 1000
		}
		return &n
	case string:
		s := strings.TrimSpace(x)
		if s == "" {
			return nil
		}
		if n, err := strconv.ParseInt(s, 10, 64); err == nil {
			if n > 1e12 {
				n /= 1000
			}
			return &n
		}
		if t, err := time.Parse(time.RFC3339, s); err == nil {
			n := t.Unix()
			return &n
		}
	}
	return nil
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}

func round6(v float64) float64 {
	return math.Round(v*1e6) / 1e6
}

func productName(productType float64) string {
	switch int(productType) {
	case 0:
		return "免费"
	case 1:
		return "Pro"
	case 2:
		return "加油包"
	case 3:
		return "Pro+"
	case 4:
		return "Ultra"
	case 5:
		return "Lite"
	case 100:
		return "Express"
	}
	return ""
}

// ---------------------------------------------------------------------------
// ide_user_ent_usage (personal / CN entitlement packs)
// ---------------------------------------------------------------------------

// parseEntitlementUsage turns an ide_user_ent_usage answer (v1 or v2) into a
// snapshot. A pack whose limit key is absent is not recognised and skipped; a
// limit of 0 is a recognised "no quota" pack (the free tier) and skipped too;
// a limit below 0 means unlimited.
func parseEntitlementUsage(raw []byte, now time.Time) (*quotaSnapshot, error) {
	var body map[string]any
	if err := json.Unmarshal(raw, &body); err != nil {
		return nil, fmt.Errorf("not json: %w", err)
	}
	data := body
	for _, k := range []string{"Data", "data", "Result", "result"} {
		if m := jObjAt(body, k); m != nil {
			data = m
			break
		}
	}
	list := jArrAt(data, "user_entitlement_pack_list", "userEntitlementPackList")
	if list == nil {
		if code, ok := jNumAt(body, "code", "Code"); ok && code != 0 {
			return nil, fmt.Errorf("code=%v %s", code, jStr(jVal(body, "message", "Message")))
		}
		return nil, fmt.Errorf("no entitlement pack list (%.160s)", string(raw))
	}

	snap := &quotaSnapshot{FetchedAt: now.Unix(), Currency: "CNY"}
	if d, ok := jBool(jVal(data, "is_dollar_usage_billing", "isDollarUsageBilling")); ok && d {
		snap.Dollars = true
		snap.Currency = "USD"
	}

	nowUnix := now.Unix()
	for i, pv := range list {
		p := jObj(pv)
		if p == nil {
			continue
		}
		base := jObjAt(p, "entitlement_base_info", "entitlementBaseInfo")

		var quotas []map[string]any
		if q := jObjAt(base, "quota"); q != nil {
			quotas = append(quotas, q)
		}
		if sub := jObjAt(jObjAt(base, "product_extra", "productExtra"), "subscription_extra", "subscriptionExtra"); sub != nil {
			if q := jObjAt(sub, "quota"); q != nil {
				quotas = append(quotas, q)
			}
		}
		if pkg := jObjAt(jObjAt(base, "product_extra", "productExtra"), "package_extra", "packageExtra"); pkg != nil {
			if q := jObjAt(pkg, "quota"); q != nil {
				quotas = append(quotas, q)
			}
		}
		if q := jObjAt(p, "quota"); q != nil {
			quotas = append(quotas, q)
		}

		limit, ok := firstNumber(quotas, "basic_usage_limit", "basicUsageLimit", "credits_limit", "creditsLimit")
		if !ok || limit == 0 {
			continue
		}

		endsAt := parseExpiry(jVal(base, "end_time", "endTime"))
		if endsAt == nil {
			endsAt = parseExpiry(jVal(p, "expire_time", "expireTime"))
		}
		if endsAt != nil && *endsAt <= nowUnix {
			continue
		}

		usage := jObjAt(p, "usage")
		used, _ := firstNumber([]map[string]any{usage}, "basic_usage_amount", "basicUsageAmount", "credits_amount", "creditsAmount")
		if used < 0 {
			used = 0
		}

		name := jStr(jVal(p, "display_desc", "displayDesc"))
		if name == "" {
			if pt, ok := jNumAt(base, "product_type", "productType"); ok {
				name = productName(pt)
			}
		}
		if name == "" {
			name = fmt.Sprintf("套餐 %d", i+1)
		}

		pack := quotaPack{Name: name, Used: round6(used), EndsAt: endsAt}
		if limit < 0 {
			pack.Limit = nil
			pack.Remaining = nil
		} else {
			l := limit
			r := math.Max(limit-used, 0)
			pack.Limit = &l
			pack.Remaining = &r
		}
		snap.Packs = append(snap.Packs, pack)
	}

	snap.finishTotals()
	return snap, nil
}

func (s *quotaSnapshot) finishTotals() {
	var limitSum, usedSum, remSum float64
	unlimited := false
	var earliest *int64
	for _, p := range s.Packs {
		usedSum += p.Used
		if p.Limit == nil {
			unlimited = true
		} else {
			limitSum += *p.Limit
			if p.Remaining != nil {
				remSum += *p.Remaining
			}
		}
		if p.EndsAt != nil && (earliest == nil || *p.EndsAt < *earliest) {
			e := *p.EndsAt
			earliest = &e
		}
	}
	s.Used = round6(usedSum)
	s.Unlimited = unlimited
	if unlimited {
		s.Limit = nil
		s.Remaining = nil
	} else {
		l := round6(limitSum)
		r := round6(remSum)
		s.Limit = &l
		s.Remaining = &r
	}
}

// ---------------------------------------------------------------------------
// Enterprise console (ToB seat quota)
// ---------------------------------------------------------------------------

type tobConsole struct {
	host     string
	email    string
	password string

	mu       sync.Mutex
	client   *http.Client
	loggedIn bool
}

func newTobConsole() *tobConsole {
	email := strings.TrimSpace(os.Getenv("TRAE_CONSOLE_EMAIL"))
	password := os.Getenv("TRAE_CONSOLE_PASSWORD")
	if email == "" || password == "" {
		return nil
	}
	host := strings.TrimRight(envOr("TRAE_CONSOLE_HOST", tobConsoleHost), "/")
	jar, _ := cookiejar.New(nil)
	return &tobConsole{
		host:     host,
		email:    email,
		password: password,
		client:   &http.Client{Jar: jar, Timeout: 25 * time.Second},
	}
}

type tobBusinessError struct {
	code    int
	message string
	notIn   bool
}

func (e *tobBusinessError) Error() string {
	if e.notIn {
		return "not logged in"
	}
	if e.message != "" {
		return fmt.Sprintf("code=%d %s", e.code, e.message)
	}
	return fmt.Sprintf("code=%d", e.code)
}

func (c *tobConsole) headers() map[string]string {
	return map[string]string{
		"Content-Type":    "application/json",
		"Accept":          "application/json",
		"Accept-Language": "zh",
		"User-Agent":      "traeopenai/1.0",
		"Origin":          c.host,
		"Referer":         c.host + "/personal/usage",
	}
}

func (c *tobConsole) post(ctx context.Context, path string, body any) (map[string]any, error) {
	if !c.loggedIn {
		if err := c.login(ctx); err != nil {
			return nil, err
		}
	}
	payload, _ := json.Marshal(body)
	req, err := http.NewRequestWithContext(ctx, "POST", c.host+path, bytes.NewReader(payload))
	if err != nil {
		return nil, err
	}
	for k, v := range c.headers() {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("console unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, quotaHTTPLimit))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("console http %d: %.120s", resp.StatusCode, string(raw))
	}
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("console answer not json: %w", err)
	}
	if code, ok := jNumAt(out, "code"); ok && int(code) != 0 {
		e := &tobBusinessError{code: int(code), message: jStr(jVal(out, "message", "Message"))}
		if e.code == tobNotLoggedIn {
			e.notIn = true
			return nil, e
		}
		return nil, e
	}
	return out, nil
}

func (c *tobConsole) login(ctx context.Context) error {
	payload, _ := json.Marshal(map[string]string{"Email": c.email, "Password": c.password})
	req, err := http.NewRequestWithContext(ctx, "POST", c.host+tobLoginPath, bytes.NewReader(payload))
	if err != nil {
		return err
	}
	for k, v := range c.headers() {
		req.Header.Set(k, v)
	}
	resp, err := c.client.Do(req)
	if err != nil {
		return fmt.Errorf("console unreachable: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, quotaHTTPLimit))
	var out map[string]any
	if err := json.Unmarshal(raw, &out); err != nil {
		return fmt.Errorf("console login answer not json: %w", err)
	}
	if code, ok := jNumAt(out, "code"); ok && int(code) != 0 {
		return &tobBusinessError{code: int(code), message: jStr(jVal(out, "message", "Message"))}
	}
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("console login http %d: %.120s", resp.StatusCode, string(raw))
	}
	c.loggedIn = true
	return nil
}

// read logs in as needed and turns the console's two answers into a snapshot.
func (c *tobConsole) read(ctx context.Context) (*quotaSnapshot, error) {
	c.mu.Lock()
	defer c.mu.Unlock()

	try := func() (map[string]any, map[string]any, error) {
		q, err := c.post(ctx, tobQuotaPath, map[string]any{})
		if err != nil {
			return nil, nil, err
		}
		u, err := c.post(ctx, tobUsagePath, map[string]any{})
		if err != nil {
			return nil, nil, err
		}
		return q, u, nil
	}

	q, u, err := try()
	if err != nil {
		if e, ok := err.(*tobBusinessError); ok && e.notIn {
			// Session expired on its own: one re-login, then give up.
			c.loggedIn = false
			q, u, err = try()
		}
		if err != nil {
			return nil, fmt.Errorf("tob console (check TRAE_CONSOLE_EMAIL / TRAE_CONSOLE_PASSWORD): %w", err)
		}
	}

	snap := parseTobQuota(q, u, time.Now())
	snap.Source = c.host + tobQuotaPath
	return snap, nil
}

func costOfList(list []any) float64 {
	var total float64
	for _, e := range list {
		if m := jObj(e); m != nil {
			if n, ok := jNumAt(m, "total_cost_currency", "totalCostCurrency"); ok {
				total += n
			}
		}
	}
	return total
}

// parseTobQuota turns the console's personal-quota and model-usage answers
// into the same snapshot the entitlement API produces: one pack for the seat
// allowance and one for pay-as-you-go. The *_total_cost_currency aggregates
// come back null in practice, so per-model costs are summed.
func parseTobQuota(quotaBody, usageBody map[string]any, now time.Time) *quotaSnapshot {
	snap := &quotaSnapshot{FetchedAt: now.Unix(), Currency: "CNY"}
	quota := jObjAt(quotaBody, "user_model_quota")
	if quota == nil {
		quota = jObjAt(quotaBody, "data", "Data")
		if quota != nil {
			quota = jObjAt(quota, "user_model_quota")
		}
	}
	list := jArrAt(usageBody, "user_usage_list", "userUsageList")

	var seatUsed, paygoUsed float64
	var models []quotaModelUsage
	for _, ev := range list {
		entry := jObj(ev)
		if entry == nil {
			continue
		}
		inSeat := jObjAt(entry, "in_seat_detail", "inSeatDetail")
		seatItems := jArrAt(inSeat, "chat_usage_details", "chatUsageDetails")
		paygoItems := jArrAt(entry, "model_usage_detail_list", "modelUsageDetailList")

		if n, ok := jNumAt(entry, "seat_total_cost_currency", "seatTotalCostCurrency"); ok {
			seatUsed += n
		} else {
			seatUsed += costOfList(seatItems)
		}
		if n, ok := jNumAt(entry, "extra_total_cost_currency", "extraTotalCostCurrency"); ok {
			paygoUsed += n
		} else {
			paygoUsed += costOfList(paygoItems)
		}

		for _, src := range [][]any{seatItems, paygoItems} {
			for _, mv := range src {
				m := jObj(mv)
				if m == nil {
					continue
				}
				tokens, _ := jNumAt(m, "total_token_usage", "totalTokenUsage")
				cost, _ := jNumAt(m, "total_cost_currency", "totalCostCurrency")
				if tokens == 0 && cost == 0 {
					continue
				}
				name := jStr(jVal(m, "display_name", "displayName"))
				if name == "" {
					name = jStr(jVal(m, "config_name", "configName"))
				}
				if name == "" {
					name = "—"
				}
				models = append(models, quotaModelUsage{Name: name, Tokens: int64(tokens), Cost: round2(cost)})
			}
		}
	}
	sort.Slice(models, func(i, j int) bool { return models[i].Cost > models[j].Cost })
	if len(models) > 12 {
		models = models[:12]
	}
	snap.Models = models

	addPack := func(name string, limit float64, hasLimit bool, used float64) {
		if !hasLimit || limit == 0 {
			return
		}
		pack := quotaPack{Name: name, Used: round6(used)}
		if limit < 0 {
			pack.Limit = nil
		} else {
			l := limit
			r := math.Max(limit-used, 0)
			pack.Limit = &l
			pack.Remaining = &r
		}
		snap.Packs = append(snap.Packs, pack)
	}
	seatLimit, seatOk := jNumAt(quota, "seat_pool_currency_quota", "seatPoolCurrencyQuota")
	paygoLimit, paygoOk := jNumAt(quota, "paygo_currency_quota", "paygoCurrencyQuota")
	// The console writes a 9999999999 placeholder into a side that was never
	// granted (measured: paygo_currency_quota=9999999999 when pay-as-you-go
	// isn't enabled). Taken as a real quota it dwarfs the seat allowance and
	// the balance reads ~1e10. Treat anything of that size as "not set".
	const tobNotSetQuota = 1e9
	if seatOk && seatLimit >= tobNotSetQuota {
		log.Printf("[quota] seat_pool_currency_quota=%v looks like the console not-set sentinel; ignoring", seatLimit)
		seatOk = false
	}
	if paygoOk && paygoLimit >= tobNotSetQuota {
		log.Printf("[quota] paygo_currency_quota=%v looks like the console not-set sentinel; ignoring", paygoLimit)
		paygoOk = false
	}
	addPack("席位额度", seatLimit, seatOk, seatUsed)
	addPack("超额（按量）", paygoLimit, paygoOk, paygoUsed)

	if v := jStr(jVal(quota, "tenant_id", "tenantId")); v != "" {
		snap.Tenant = v
	}
	if v := jStr(jVal(quota, "user_id", "userId")); v != "" {
		snap.Account = v
	}

	snap.finishTotals()
	return snap
}

// ---------------------------------------------------------------------------
// Service: routing, caching, discovery
// ---------------------------------------------------------------------------

type QuotaService struct {
	host    string
	tm      *TokenManager
	payHost string // TRAE_PAY_HOST override, optional
	console *tobConsole

	fetchMu   sync.Mutex
	mu        sync.Mutex
	cached    *quotaSnapshot
	fetchedAt time.Time
}

func NewQuotaService(host string, tm *TokenManager) *QuotaService {
	qs := &QuotaService{
		host:    strings.TrimRight(host, "/"),
		tm:      tm,
		payHost: strings.TrimSpace(os.Getenv("TRAE_PAY_HOST")),
		console: newTobConsole(),
	}
	if qs.console != nil {
		log.Printf("[quota] enterprise console account configured for %s", qs.console.host)
	}
	return qs
}

// Get returns a cached snapshot younger than quotaTTL, or fetches a new one.
// A failed refresh serves the previous snapshot instead of failing the call.
func (qs *QuotaService) Get(ctx context.Context, force bool) (*quotaSnapshot, error) {
	qs.mu.Lock()
	if !force && qs.cached != nil && time.Since(qs.fetchedAt) < quotaTTL {
		s := qs.cached
		qs.mu.Unlock()
		return s, nil
	}
	qs.mu.Unlock()

	qs.fetchMu.Lock()
	defer qs.fetchMu.Unlock()
	qs.mu.Lock()
	if !force && qs.cached != nil && time.Since(qs.fetchedAt) < quotaTTL {
		s := qs.cached
		qs.mu.Unlock()
		return s, nil
	}
	stale := qs.cached
	qs.mu.Unlock()

	snap, err := qs.fetch(ctx)
	if err != nil {
		if stale != nil {
			log.Printf("[quota] WARN: refresh failed: %v (serving the previous snapshot)", err)
			return stale, nil
		}
		return nil, err
	}
	qs.mu.Lock()
	qs.cached = snap
	qs.fetchedAt = time.Now()
	qs.mu.Unlock()
	return snap, nil
}

func (qs *QuotaService) fetch(ctx context.Context) (*quotaSnapshot, error) {
	token, err := qs.tm.AccessToken(ctx)
	if err != nil {
		return nil, err
	}
	tenant, email := jwtAccount(token)

	if tenant != "" && qs.console != nil {
		snap, err := qs.console.read(ctx)
		if err != nil {
			return nil, err
		}
		snap.Seat, snap.Tenant = "enterprise", tenant
		snap.Account = firstNonEmpty(email, snap.Account)
		return snap, nil
	}

	snap, err := qs.fetchEntitlements(ctx, token)
	if err != nil {
		return nil, err
	}
	if tenant != "" {
		snap.Seat, snap.Tenant = "enterprise", tenant
		snap.Note = "enterprise seat: the personal entitlement API only carries personal packs; " +
			"set TRAE_CONSOLE_EMAIL and TRAE_CONSOLE_PASSWORD to read the seat quota from the enterprise console"
	}
	if snap.Account == "" {
		snap.Account = email
	}
	return snap, nil
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}

// jwtAccount reads the enterprise tenant id and e-mail out of a Cloud-IDE JWT.
func jwtAccount(token string) (tenant, email string) {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return
	}
	payload, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(parts[1], "="))
	if err != nil {
		return
	}
	var claims map[string]any
	if json.Unmarshal(payload, &claims) != nil {
		return
	}
	data := claims["data"]
	if s, ok := data.(string); ok {
		var m map[string]any
		if json.Unmarshal([]byte(s), &m) == nil {
			data = m
		}
	}
	m := jObj(data)
	if m == nil {
		return
	}
	if v, ok := jNumAt(m, "tob_tenant_id", "tobTenantId"); ok && v != 0 {
		tenant = strconv.FormatInt(int64(v), 10)
	}
	if tenant == "" {
		if t := jStr(jVal(m, "tenant_id", "tenantId")); strings.HasPrefix(strings.ToLower(t), "tob") {
			tenant = t
		}
	}
	email = jStr(m["email"])
	return
}

func (qs *QuotaService) fetchEntitlements(ctx context.Context, token string) (*quotaSnapshot, error) {
	var hosts []string
	if qs.payHost != "" {
		hosts = append(hosts, normalizeOrigin(qs.payHost))
	} else {
		if h := qs.discoverPayHost(ctx, token); h != "" {
			hosts = append(hosts, h)
		}
		hosts = append(hosts, payHostDefault)
	}

	var best *quotaSnapshot
	var firstErr error
	for _, host := range hosts {
		for _, path := range []string{quotaPathIDEV1, quotaPathIDEV2} {
			snap, err := qs.askEntitlement(ctx, host, path, token)
			if err != nil {
				if firstErr == nil {
					firstErr = err
				}
				continue
			}
			if snap == nil {
				continue
			}
			snap.Source = host + path
			if len(snap.Packs) > 0 {
				return snap, nil
			}
			if best == nil {
				best = snap
			}
		}
	}
	if best != nil {
		return best, nil
	}
	if firstErr == nil {
		firstErr = fmt.Errorf("no quota endpoint answered")
	}
	return nil, firstErr
}

// discoverPayHost asks CheckLogin which host serves the pay API (the IDE asks
// it the same way). Failure is fine: api.trae.cn is the documented fallback.
func (qs *QuotaService) discoverPayHost(ctx context.Context, token string) string {
	req, err := http.NewRequestWithContext(ctx, "POST", qs.host+checkLoginPath,
		strings.NewReader(`{"GetAIPayHost":true,"ReqSource":"IDE"}`))
	if err != nil {
		return ""
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Cloud-IDE-JWT "+token)
	req.Header.Set("x-cloudide-token", token)
	req.Header.Set("X-App-Id", appID)
	resp, err := quotaClient.Do(req)
	if err != nil {
		return ""
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, quotaHTTPLimit))
	var body map[string]any
	if json.Unmarshal(raw, &body) != nil {
		return ""
	}
	data := body
	for _, k := range []string{"Data", "data", "Result", "result"} {
		if m := jObjAt(body, k); m != nil {
			data = m
			break
		}
	}
	host := jStr(jVal(data, "AIPayHost", "AiPayHost", "ai_pay_host"))
	if host == "" || host == "0" {
		return ""
	}
	return normalizeOrigin(host)
}

var quotaClient = &http.Client{Timeout: 25 * time.Second}

func (qs *QuotaService) askEntitlement(ctx context.Context, host, path, token string) (*quotaSnapshot, error) {
	req, err := http.NewRequestWithContext(ctx, "POST", host+path, strings.NewReader(`{"require_usage":true}`))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "traecli/0.219.0")
	req.Header.Set("Authorization", "Cloud-IDE-JWT "+token)
	resp, err := quotaClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, quotaHTTPLimit))
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("%s%s http %d", host, path, resp.StatusCode)
	}
	snap, err := parseEntitlementUsage(raw, time.Now())
	if err != nil {
		return nil, fmt.Errorf("%s%s: %w", host, path, err)
	}
	return snap, nil
}

// normalizeOrigin adds https:// when the scheme is missing and strips trailing
// slashes.
func normalizeOrigin(v string) string {
	s := strings.TrimSpace(v)
	if s == "" {
		return ""
	}
	if !strings.HasPrefix(s, "http://") && !strings.HasPrefix(s, "https://") {
		s = "https://" + s
	}
	return strings.TrimRight(s, "/")
}

// ---------------------------------------------------------------------------
// OpenAI-compatible billing endpoints
// ---------------------------------------------------------------------------

func (s *Server) quotaForRequest(r *http.Request) (*quotaSnapshot, error) {
	q := r.URL.Query()
	force := q.Get("refresh") != "" || q.Get("force") != "" || q.Get("refresh") == "true"
	return s.quota.Get(r.Context(), force)
}

func (s *Server) handleBillingSubscription(w http.ResponseWriter, r *http.Request) {
	snap, err := s.quotaForRequest(r)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "quota unavailable: "+err.Error(), "upstream_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(billingSubscriptionJSON(snap))
}

func billingSubscriptionJSON(snap *quotaSnapshot) map[string]any {
	hard := 0.0
	if snap.Limit != nil {
		hard = *snap.Limit
	}
	var accessUntil int64
	for _, p := range snap.Packs {
		if p.EndsAt != nil && (accessUntil == 0 || *p.EndsAt < accessUntil) {
			accessUntil = *p.EndsAt
		}
	}
	planTitle, planID := "Trae", "trae"
	if snap.Seat == "enterprise" {
		planTitle, planID = "Trae Enterprise", "trae-enterprise"
	}
	cents := round2(hard * 100)
	account := snap.Account
	if account == "" {
		account = "trae"
	}
	return map[string]any{
		"object":                "billing_subscription",
		"has_payment_method":    true,
		"canceled":              false,
		"canceled_at":           nil,
		"delinquent":            nil,
		"access_until":          accessUntil,
		"soft_limit":            cents,
		"hard_limit":            cents,
		"system_hard_limit":     cents,
		"soft_limit_usd":        hard,
		"hard_limit_usd":        hard,
		"system_hard_limit_usd": hard,
		"plan":                  map[string]any{"title": planTitle, "id": planID},
		"account_name":          account,
		"billing_email":         account,
		"currency":              snap.Currency,
		"unlimited":             snap.Unlimited,
		"trae":                  snap.detail(),
	}
}

func (s *Server) handleBillingUsage(w http.ResponseWriter, r *http.Request) {
	snap, err := s.quotaForRequest(r)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "quota unavailable: "+err.Error(), "upstream_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(billingUsageJSON(snap))
}

func billingUsageJSON(snap *quotaSnapshot) map[string]any {
	// OpenAI reports `total_usage` in cents (USD hundredths). The quota here is
	// in currency units (CNY on this backend), so the number is the same unit
	// scaled by 100 - client UIs compute used = total_usage / 100, remaining =
	// hard_limit_usd - used, and that arithmetic stays consistent.
	return map[string]any{
		"object":      "list",
		"daily_costs": []any{},
		"total_usage": round2(snap.Used * 100),
		"currency":    snap.Currency,
		"trae":        snap.detail(),
	}
}

func (s *Server) handleBillingCreditGrants(w http.ResponseWriter, r *http.Request) {
	snap, err := s.quotaForRequest(r)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "quota unavailable: "+err.Error(), "upstream_error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(billingCreditGrantsJSON(snap))
}

func billingCreditGrantsJSON(snap *quotaSnapshot) map[string]any {
	hard, used, avail := 0.0, snap.Used, 0.0
	if snap.Limit != nil {
		hard = *snap.Limit
	}
	if snap.Remaining != nil {
		avail = *snap.Remaining
	}
	grants := make([]map[string]any, 0, len(snap.Packs))
	for i, p := range snap.Packs {
		g := map[string]any{
			"object":    "credit_grant",
			"id":        fmt.Sprintf("trae-pack-%d", i),
			"name":      p.Name,
			"amount":    p.Limit,
			"used":      p.Used,
			"remaining": p.Remaining,
		}
		if p.EndsAt != nil {
			g["expires_at"] = *p.EndsAt
		}
		if p.Limit == nil {
			g["unlimited"] = true
		}
		grants = append(grants, g)
	}
	return map[string]any{
		"object":          "credit_summary",
		"total_granted":   hard,
		"total_used":      used,
		"total_available": avail,
		"currency":        snap.Currency,
		"grants":          map[string]any{"object": "list", "data": grants},
		"trae":            snap.detail(),
	}
}

// handleUsageToken is the new-api (one-api) /api/usage/token shape:
// {"code":true,"data":{"total_available":…}}. Gateways like magpie probe it
// automatically for a relay added by hand (their "自动检测"), and it is also
// what the "Balance URL" field expects when a relay's own query is set by
// hand. The numbers are new-api's units (500000 per currency unit), which is
// exactly what the default balance path divides by:
//
//	$data.total_available / 500000
func (s *Server) handleUsageToken(w http.ResponseWriter, r *http.Request) {
	snap, err := s.quotaForRequest(r)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "quota unavailable: "+err.Error(), "upstream_error")
		return
	}
	out := billingUsageTokenJSON(snap)
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

const newAPIUnit = 500000 // new-api's quota per $1 / one currency unit

func billingUsageTokenJSON(snap *quotaSnapshot) map[string]any {
	const scale = newAPIUnit
	limit, used, remaining := 0.0, snap.Used, 0.0
	if snap.Limit != nil {
		limit = *snap.Limit
	}
	if snap.Remaining != nil {
		remaining = *snap.Remaining
	}
	var expiresAt int64
	for _, p := range snap.Packs {
		if p.EndsAt != nil && (expiresAt == 0 || *p.EndsAt < expiresAt) {
			expiresAt = *p.EndsAt
		}
	}
	unlimited := snap.Unlimited
	if unlimited {
		// A quota of no limit has no number to put here; report the flag and
		// leave total_available 0 rather than inventing an amount.
		limit, used, remaining = 0, 0, 0
	}
	return map[string]any{
		"code":    true,
		"message": "ok",
		"data": map[string]any{
			"object":               "token_usage",
			"name":                 "trae",
			"total_granted":        math.Round(limit * scale),
			"total_used":           math.Round(used * scale),
			"total_available":      math.Round(remaining * scale),
			"unlimited_quota":      unlimited,
			"expires_at":           expiresAt,
			"model_limits":         map[string]any{},
			"model_limits_enabled": false,
		},
	}
}
