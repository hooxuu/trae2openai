// traeopenai: OpenAI-compatible proxy for Trae CLI backend.
//
// Auth flow (reproduced from traecli binary):
//  1. POST /cloudide/api/v3/trae/oauth/ExchangeToken  body {"RefreshToken":"<PAT>"}
//  2. POST /api/ide/v2/llm_raw_chat with Authorization: Cloud-IDE-JWT <token>
//
// Token is refreshed automatically before expiry (refresh reuses the same
// ExchangeToken endpoint, as the original binary does).
package main

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha1"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net/http"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"time"
)

// ---------------------------------------------------------------------------
// Config
// ---------------------------------------------------------------------------

type Config struct {
	Host           string // Trae backend, e.g. https://api.enterprise.trae.cn
	Listen         string // local listen address
	PAT            string // personal access token (= refresh token) bootstrap
	StateFile      string // token persistence path
	APIKey         string // client API key (sk-...) required by callers
	VersionCode    string // client version presented upstream (X-IDE-Version-Code)
	VersionFrom    string // where VersionCode came from (for logs)
	AllowVFallback bool   // TRAE_ALLOW_VERSION_FALLBACK=1: permit a synthetic code
}

func loadConfig() Config {
	versionCode, versionFrom := resolveVersionCode()
	cfg := Config{
		Host:           envOr("TRAE_HOST", "https://api.enterprise.trae.cn"),
		Listen:         envOr("TRAE_LISTEN", "127.0.0.1:8686"),
		PAT:            envOr("TRAE_PAT", os.Getenv("TRAECLI_PERSONAL_ACCESS_TOKEN")),
		VersionCode:    versionCode,
		VersionFrom:    versionFrom,
		AllowVFallback: os.Getenv("TRAE_ALLOW_VERSION_FALLBACK") == "1",
	}
	if f := os.Getenv("TRAE_STATE_FILE"); f != "" {
		cfg.StateFile = f
	} else {
		home, _ := os.UserHomeDir()
		cfg.StateFile = filepath.Join(home, ".trae-openai-state.json")
	}
	return cfg
}

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// resolveVersionCode decides which X-IDE-Version-Code to present upstream:
//
//  1. TRAE_IDE_VERSION_CODE - explicit operator override;
//  2. the constant embedded in the locally installed official CLI, so the proxy
//     tracks the real client instead of inventing a number;
//  3. defaultClientVersionCode - the last value verified against that client.
//
// resolveVersionCode decides which X-IDE-Version-Code to present upstream:
//
//  1. TRAE_IDE_VERSION_CODE - explicit operator override;
//  2. defaultClientVersionCode - the value the official client ships today.
//
// Deliberately no auto-detection. The adapter normally runs in a container
// that has no Trae CLI installed, so reading whatever binary happens to sit on
// the host would be both surprising and wrong. When Trae raises its version
// gate the call fails loudly (see consumeUpstream) instead of guessing, and
// defaultClientVersionCode gets bumped after checking the current CLI.
func resolveVersionCode() (code, source string) {
	if v := strings.TrimSpace(os.Getenv("TRAE_IDE_VERSION_CODE")); v != "" {
		return v, "TRAE_IDE_VERSION_CODE"
	}
	return defaultClientVersionCode, "built-in default"
}

// loadOrCreateAPIKey resolves the client API key (sk-...):
//  1. explicit TRAE_PROXY_API_KEY env var wins;
//  2. otherwise read from / generate a key file next to the state file.
func loadOrCreateAPIKey(cfg Config) string {
	if k := strings.TrimSpace(os.Getenv("TRAE_PROXY_API_KEY")); k != "" {
		return k
	}
	dir := filepath.Dir(cfg.StateFile)
	keyFile := filepath.Join(dir, ".trae-openai-apikey")
	if data, err := os.ReadFile(keyFile); err == nil {
		if k := strings.TrimSpace(string(data)); k != "" {
			return k
		}
	}
	key := generateAPIKey()
	if err := os.WriteFile(keyFile, []byte(key+"\n"), 0600); err != nil {
		log.Printf("[auth] WARN: persist api key failed (%v); key will not survive restarts", err)
	} else {
		log.Printf("[auth] generated new API key, saved to %s", keyFile)
	}
	return key
}

// generateAPIKey returns an OpenAI-style key: "sk-" + 48 random hex chars.
func generateAPIKey() string {
	b := make([]byte, 24)
	rand.Read(b)
	return "sk-" + hex.EncodeToString(b)
}

const (
	appID         = "7b3f9dc2-8a4e-5c6d-2f1b-9e4a3c5b7df0"
	ideVersion    = "99.99.99"
	refreshMargin = 5 * time.Minute // refresh this long before expiry
	minTokenTTL   = 30 * time.Second

	// defaultClientVersionCode is the catalog/chat protocol generation the
	// current official client ships. traecli 0.219.0 (2026-12 build, Rust
	// rewrite) sends "20260908"; the backend trims the catalog by this value,
	// so an older code silently hides newer models (20260206 -> 13 models,
	// 20260908 -> 19). It is a protocol generation marker, not a build date:
	// never invent a value here - a version the official client never released
	// is exactly the kind of signal that makes traffic look synthetic.
	defaultClientVersionCode = "20260908"

	// clientVersionFallback is a synthetic value, used only when the operator
	// opts in with TRAE_ALLOW_VERSION_FALLBACK=1 after the backend moved its
	// version gate past everything real we know about.
	clientVersionFallback = "20990101"

	// errCodeVersionRejected is the SSE error code Trae returns when it refuses
	// the client version. Its payload carries an empty message, so the code is
	// the only usable signal (verified 2026-09: code 4120 for stale versions).
	errCodeVersionRejected = 4120
)

func newUUID() string {
	b := make([]byte, 16)
	rand.Read(b)
	b[6] = (b[6] & 0x0f) | 0x40
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

func randomHex(n int) string {
	b := make([]byte, n)
	rand.Read(b)
	return hex.EncodeToString(b)
}

// ---------------------------------------------------------------------------
// Trae API types
// ---------------------------------------------------------------------------

type OauthToken struct {
	Token           string `json:"Token"`
	TokenExpireAt   int64  `json:"TokenExpireAt"`
	RefreshToken    string `json:"RefreshToken"`
	RefreshExpireAt int64  `json:"RefreshExpireAt"`
}

type apiEnvelope struct {
	Code    int             `json:"code"`
	Message string          `json:"message"`
	Data    json.RawMessage `json:"Data"`
}

// ---------------------------------------------------------------------------
// TokenManager: auth + periodic refresh + persistence
// ---------------------------------------------------------------------------

type TokenManager struct {
	mu   sync.RWMutex
	cfg  Config
	tok  *OauthToken
	stop chan struct{}
}

func NewTokenManager(cfg Config) *TokenManager {
	return &TokenManager{cfg: cfg, stop: make(chan struct{})}
}

func (tm *TokenManager) Bootstrap() error {
	if data, err := os.ReadFile(tm.cfg.StateFile); err == nil {
		var tok OauthToken
		if json.Unmarshal(data, &tok) == nil && tok.Token != "" && tok.RefreshToken != "" {
			tm.mu.Lock()
			tm.tok = &tok
			tm.mu.Unlock()
			log.Printf("[auth] loaded cached token from %s (expires %s)",
				tm.cfg.StateFile, time.UnixMilli(tok.TokenExpireAt).Format(time.RFC3339))
		}
	}
	if tm.current() == nil {
		if tm.cfg.PAT == "" {
			return fmt.Errorf("no cached token and no PAT: set TRAE_PAT / TRAECLI_PERSONAL_ACCESS_TOKEN or run traecli login first")
		}
		if err := tm.exchange(tm.cfg.PAT); err != nil {
			return fmt.Errorf("initial token exchange failed: %w", err)
		}
	} else if tm.nearlyExpired() {
		tm.RefreshNow()
	}
	return nil
}

func (tm *TokenManager) current() *OauthToken {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	return tm.tok
}

func (tm *TokenManager) nearlyExpired() bool {
	tok := tm.current()
	return tok == nil || time.Until(time.UnixMilli(tok.TokenExpireAt)) < refreshMargin
}

// AccessToken returns a valid access token, refreshing synchronously if needed.
func (tm *TokenManager) AccessToken(ctx context.Context) (string, error) {
	if !tm.nearlyExpired() {
		return tm.current().Token, nil
	}
	return tm.RefreshNow()
}

func (tm *TokenManager) refreshPAT() string {
	tm.mu.RLock()
	defer tm.mu.RUnlock()
	if tm.tok != nil && tm.tok.RefreshToken != "" {
		return tm.tok.RefreshToken
	}
	return tm.cfg.PAT
}

// RefreshNow calls ExchangeToken with the latest refresh token.
func (tm *TokenManager) RefreshNow() (string, error) {
	pat := tm.refreshPAT()
	if pat == "" {
		return "", fmt.Errorf("no refresh token available")
	}
	if err := tm.exchange(pat); err != nil {
		return "", err
	}
	return tm.current().Token, nil
}

func (tm *TokenManager) exchange(refreshToken string) error {
	body, _ := json.Marshal(map[string]string{"RefreshToken": refreshToken})
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	req, _ := http.NewRequestWithContext(ctx, "POST",
		tm.cfg.Host+"/cloudide/api/v3/trae/oauth/ExchangeToken", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("http %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}
	var env apiEnvelope
	if err := json.Unmarshal(raw, &env); err != nil {
		return fmt.Errorf("bad response: %w", err)
	}
	if env.Code != 0 {
		// 30021/30022 come back as "网络异常" / "network error", which is
		// misleading: Trae answers that for any rejected refresh token (revoked,
		// expired, or from another tenant). Say so, otherwise the operator goes
		// hunting for a network problem that does not exist.
		if env.Code == 30021 || env.Code == 30022 {
			return fmt.Errorf("code=%d message=%s (not a network problem despite the wording: Trae rejects the refresh token - revoked, expired or wrong tenant. Regenerate the CLI login token: https://docs.trae.cn/cli_login-token)",
				env.Code, env.Message)
		}
		return fmt.Errorf("code=%d message=%s", env.Code, env.Message)
	}
	var tok OauthToken
	if err := json.Unmarshal(env.Data, &tok); err != nil || tok.Token == "" {
		return fmt.Errorf("no token in response")
	}
	if tok.RefreshToken == "" {
		tok.RefreshToken = refreshToken
	}

	tm.mu.Lock()
	tm.tok = &tok
	tm.mu.Unlock()

	data, _ := json.MarshalIndent(tok, "", "  ")
	if err := os.WriteFile(tm.cfg.StateFile, data, 0600); err != nil {
		log.Printf("[auth] WARN: persist token failed: %v", err)
	}
	log.Printf("[auth] token refreshed, expires %s",
		time.UnixMilli(tok.TokenExpireAt).Format(time.RFC3339))
	return nil
}

// StartRefreshLoop refreshes the token proactively before expiry.
func (tm *TokenManager) StartRefreshLoop() {
	go func() {
		for {
			tok := tm.current()
			var wait time.Duration
			if tok == nil {
				wait = time.Minute
			} else {
				wait = time.Until(time.UnixMilli(tok.TokenExpireAt)) - refreshMargin
				if wait < minTokenTTL {
					wait = minTokenTTL
				}
			}
			select {
			case <-tm.stop:
				return
			case <-time.After(wait):
				if _, err := tm.RefreshNow(); err != nil {
					log.Printf("[auth] refresh failed: %v (retry in 30s)", err)
					select {
					case <-tm.stop:
						return
					case <-time.After(30 * time.Second):
					}
				}
			}
		}
	}()
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n] + "..."
	}
	return s
}

// ---------------------------------------------------------------------------
// Model registry (from /api/ide/v1/cli/get_config_list)
// ---------------------------------------------------------------------------

// ModelInfo is one callable model. A catalog entry may expose the same model at
// two tiers: the default "__dev" variant and a Max Mode "__max" variant with a
// much larger context/output budget.

type ModelInfo struct {
	ConfigName      string // exposed OpenAI model id, e.g. "qwen3.8-max"
	ModelName       string // wire model_name of the default tier, e.g. "qwen3.8-max__dev"
	MaxModelName    string // wire model_name of the Max Mode tier, "" when absent
	DisplayName     string
	MaxTokens       int
	PromptMaxTokens int
	ContextWindow   int
	MaxTurn         int
	Multimodal      bool
	MaxMode         bool
	Capability      string   // display_config.model_capability
	Efforts         []string // reasoning_effort_config.options (e.g. light, high, extra_high)
}

// modelsPath is the catalog endpoint the current official client calls
// (traecli 0.219.0; verified by capturing its request with TRAECLI_HOST
// pointing at a local listener). The pre-0.2xx client used
// /api/ide/v1/cli/get_config_list - that endpoint still answers, but this is
// what the client actually sends today.
const modelsPath = "/api/ide/v1/batch_get_detail_param"

// modelsRequestBody mirrors the body the official client sends for the chat
// catalog: the functions it wants, the agent/mode/access profile, and the
// currently selected model (none).
const modelsRequestBody = `{"functions":["chat"],"agent_type":"chat",` +
	`"current_config_info":{"config_name":"","is_custom_model":false},` +
	`"mode_type":0,"access_type":4,"ab_force_vids":"",` +
	`"ab_autotest_advanced_mode":0,"show_custom_model":true}`

// catalogDetail is one entry of model_detail_list: the same model at a
// different context/output tier.

// catalogEntry is one model in the catalog. is_invisible_to_user moved from
// display_config to the entry itself in the newer catalog, so both are read.

type catalogDetail struct {
	ModelName       string `json:"model_name"`
	MaxTokens       int    `json:"max_tokens"`
	PromptMaxTokens int    `json:"prompt_max_tokens"`
	MaxTurn         int    `json:"max_turn"`
}

type catalogEntry struct {
	ConfigName    string           `json:"config_name"`
	ConfigSwitch  bool             `json:"config_switch"`
	Usage         string           `json:"usage"`
	Invisible     *bool            `json:"is_invisible_to_user"`
	ContextWindow map[string]int64 `json:"context_window_tokens"`
	DisplayConfig struct {
		DisplayName     string `json:"display_name"`
		ModelCapability string `json:"model_capability"`
		Multimodal      *bool  `json:"multimodal"`
		MaxMode         *bool  `json:"max_mode"`
		IsCustomModel   *bool  `json:"is_custom_model"`
		Invisible       *bool  `json:"is_invisible_to_user"`
	} `json:"display_config"`
	ReasoningEffortConfig *struct {
		DefaultLevel    string   `json:"default_level"`
		Options         []string `json:"options"`
		SupportThinking *bool    `json:"support_thinking"`
	} `json:"reasoning_effort_config"`
	ModelDetailList []catalogDetail `json:"model_detail_list"`
}

// catalogResponse covers both catalog shapes: function_configs[].config_info_list
// (current client) and the legacy flat config_info_list.

type catalogResponse struct {
	Code                    *int           `json:"code"`
	Message                 string         `json:"message"`
	AllowTenantUserAddModel bool           `json:"allow_tenant_user_add_model"`
	ConfigInfoList          []catalogEntry `json:"config_info_list"`
	FunctionConfigs         []struct {
		Function       string         `json:"function"`
		ConfigInfoList []catalogEntry `json:"config_info_list"`
	} `json:"function_configs"`
}

type ModelRegistry struct {
	mu            sync.RWMutex
	host          string
	tm            *TokenManager
	versionCode   string
	allowFallback bool
	models        map[string]ModelInfo
	fetchErr      error
	lastAt        time.Time
}

func NewModelRegistry(host string, tm *TokenManager, versionCode string, allowFallback bool) *ModelRegistry {
	return &ModelRegistry{host: host, tm: tm, versionCode: versionCode, allowFallback: allowFallback,
		models: map[string]ModelInfo{}}
}

// Fetch loads the model catalog. The catalog is gated on X-IDE-Version-Code
// too, and a refused version answers HTTP 500 code 2001 with an empty list -
// which used to leave a stale catalog and nothing else. A synthetic retry only
// happens when the operator opted in with TRAE_ALLOW_VERSION_FALLBACK=1.
func (mr *ModelRegistry) Fetch(ctx context.Context) error {
	err := mr.fetchWith(ctx, mr.versionCode)
	if err != nil && mr.allowFallback && mr.versionCode != clientVersionFallback {
		log.Printf("[models] WARN: fetch with version_code=%s failed: %v; retrying with synthetic %s (TRAE_ALLOW_VERSION_FALLBACK=1)",
			mr.versionCode, err, clientVersionFallback)
		err = mr.fetchWith(ctx, clientVersionFallback)
	}

	mr.mu.Lock()
	mr.fetchErr = err
	mr.mu.Unlock()
	if err != nil {
		log.Printf("[models] WARN: catalog fetch failed: %v (will serve the previous list)", err)
	}
	return err
}

// LastError reports the most recent catalog fetch failure (nil after a
// success). Callers use it to explain an empty model list instead of answering
// a misleading "model not found".
func (mr *ModelRegistry) LastError() error {
	mr.mu.RLock()
	defer mr.mu.RUnlock()
	return mr.fetchErr
}

func (mr *ModelRegistry) fetchWith(ctx context.Context, versionCode string) error {
	token, err := mr.tm.AccessToken(ctx)
	if err != nil {
		return err
	}
	req, _ := http.NewRequestWithContext(ctx, "POST",
		mr.host+modelsPath, strings.NewReader(modelsRequestBody))
	// Headers the official client sends for this call. It deliberately does not
	// send X-IDE-Function / X-IDE-Version here - only the catalog generation.
	req.Header.Set("Authorization", "Cloud-IDE-JWT "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "*/*")
	req.Header.Set("X-App-Id", appID)
	req.Header.Set("X-IDE-Version-Code", versionCode)

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 {
		return fmt.Errorf("http %d: %s", resp.StatusCode, truncate(string(raw), 200))
	}

	var cat catalogResponse
	if err := json.Unmarshal(raw, &cat); err != nil {
		return fmt.Errorf("parse catalog: %w (body: %s)", err, truncate(string(raw), 200))
	}
	if cat.Code != nil && *cat.Code != 0 {
		return fmt.Errorf("catalog code=%d: %s", *cat.Code, truncate(cat.Message, 200))
	}

	entries := cat.ConfigInfoList
	for _, fc := range cat.FunctionConfigs {
		if len(fc.ConfigInfoList) > 0 {
			entries = fc.ConfigInfoList
			break
		}
	}
	if len(entries) == 0 {
		return fmt.Errorf("catalog empty (body: %s)", truncate(string(raw), 200))
	}

	models := map[string]ModelInfo{}
	skipped := 0
	for _, c := range entries {
		// summary / custom-model placeholders are not chat models; config_switch
		// false means the tenant has not enabled the model for the CLI.
		if !c.ConfigSwitch || c.Usage == "summary" || c.Usage == "custom_model" ||
			c.ConfigName == "summary" || c.ConfigName == "custom_model_placeholder" {
			continue
		}

		var def, mx *catalogDetail
		for i := range c.ModelDetailList {
			d := &c.ModelDetailList[i]
			if d.ModelName == "" {
				continue
			}
			if def == nil {
				def = d
			} else if mx == nil {
				mx = d
			}
		}
		if def == nil {
			// No wire model_name: the backend answers code 4023 "the model is
			// unknown" for anything we would send instead, and the official CLI
			// does not offer these either. Never advertise an uncallable model.
			skipped++
			log.Printf("[models] skip %q: no wire model_name (model_detail_list empty)", c.ConfigName)
			continue
		}

		b := func(p *bool) bool { return p != nil && *p }
		info := ModelInfo{
			ConfigName:      c.ConfigName,
			ModelName:       def.ModelName,
			DisplayName:     c.DisplayConfig.DisplayName,
			MaxTokens:       def.MaxTokens,
			PromptMaxTokens: def.PromptMaxTokens,
			MaxTurn:         def.MaxTurn,
			Multimodal:      b(c.DisplayConfig.Multimodal),
			MaxMode:         b(c.DisplayConfig.MaxMode),
			Capability:      c.DisplayConfig.ModelCapability,
			ContextWindow:   int(c.ContextWindow["dev"]),
		}
		if c.ReasoningEffortConfig != nil {
			info.Efforts = c.ReasoningEffortConfig.Options
		}
		if info.DisplayName == "" {
			info.DisplayName = c.ConfigName
		}
		if info.ContextWindow == 0 {
			info.ContextWindow = int(c.ContextWindow["max"])
		}
		if info.ContextWindow == 0 {
			info.ContextWindow = def.PromptMaxTokens
		}
		if mx != nil {
			info.MaxModelName = mx.ModelName
		}
		models[c.ConfigName] = info
	}
	if len(models) == 0 {
		return fmt.Errorf("catalog produced no usable model (body: %s)", truncate(string(raw), 200))
	}
	if skipped > 0 {
		log.Printf("[models] %d catalog entries skipped (no callable wire model_name)", skipped)
	}

	mr.mu.Lock()
	mr.models = models
	mr.lastAt = time.Now()
	mr.mu.Unlock()
	log.Printf("[models] loaded %d models", len(models))
	return nil
}

// Lookup resolves the model id a client sent. It accepts, in order:
//
//  1. the catalog config_name ("kimi-k3.1-pro-highspeed")
//  2. the wire model_name ("kimi-k3.1-pro-highspeed__dev") or the Max Mode wire
//     name ("glm-5.3__max", which pins that tier)
//  3. the same two, with a "provider/" prefix stripped - clients that are
//     configured with a named provider send "trae/<model>" (pi, LiteLLM,
//     OpenRouter all do this). Without this they get a 404, which streaming
//     clients render as "no output" instead of an error.
func (mr *ModelRegistry) Lookup(name string) (ModelInfo, bool) {
	mr.mu.RLock()
	defer mr.mu.RUnlock()

	if info, ok := mr.lookupLocked(name); ok {
		return info, true
	}
	// Strip a provider prefix ("trae/kimi-k3.1-pro-highspeed"). Only the last
	// segment is tried, and only against exact catalog ids, so this cannot
	// resolve something the catalog does not contain.
	if i := strings.LastIndex(name, "/"); i >= 0 && i+1 < len(name) {
		return mr.lookupLocked(name[i+1:])
	}
	return ModelInfo{}, false
}

func (mr *ModelRegistry) lookupLocked(name string) (ModelInfo, bool) {
	if info, ok := mr.models[name]; ok {
		return info, true
	}
	for _, m := range mr.models {
		if m.ModelName == name {
			return m, true
		}
		if m.MaxModelName != "" && m.MaxModelName == name {
			m.ModelName = m.MaxModelName
			return m, true
		}
	}
	return ModelInfo{}, false
}

func (mr *ModelRegistry) List() []ModelInfo {
	mr.mu.RLock()
	defer mr.mu.RUnlock()
	out := make([]ModelInfo, 0, len(mr.models))
	for _, m := range mr.models {
		out = append(out, m)
	}
	return out
}

func (mr *ModelRegistry) StartRefetchLoop() {
	go func() {
		t := time.NewTicker(30 * time.Minute)
		defer t.Stop()
		for range t.C {
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
			if err := mr.Fetch(ctx); err != nil {
				log.Printf("[models] refetch failed: %v", err)
			}
			cancel()
		}
	}()
}

// ---------------------------------------------------------------------------
// OpenAI-compatible HTTP server
// ---------------------------------------------------------------------------

type Server struct {
	cfg      Config
	tm       *TokenManager
	registry *ModelRegistry
	quota    *QuotaService
}

func (s *Server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /v1/models", s.handleModels)
	mux.HandleFunc("GET /models", s.handleModels)
	mux.HandleFunc("POST /v1/chat/completions", s.handleChat)
	mux.HandleFunc("POST /chat/completions", s.handleChat)
	// OpenAI-compatible billing/quota endpoints. Clients call them either
	// under /v1 or at the root; both are served.
	for _, p := range []string{"/v1/dashboard/billing/subscription", "/dashboard/billing/subscription"} {
		mux.HandleFunc("GET "+p, s.handleBillingSubscription)
	}
	for _, p := range []string{"/v1/dashboard/billing/usage", "/dashboard/billing/usage"} {
		mux.HandleFunc("GET "+p, s.handleBillingUsage)
	}
	for _, p := range []string{"/v1/dashboard/billing/credit_grants", "/dashboard/billing/credit_grants"} {
		mux.HandleFunc("GET "+p, s.handleBillingCreditGrants)
	}
	// new-api (one-api) compatibility: gateways like magpie probe
	// /api/usage/token by themselves to find a relay's balance (their
	// "自动检测").
	for _, p := range []string{"/api/usage/token", "/v1/api/usage/token"} {
		mux.HandleFunc("GET "+p, s.handleUsageToken)
		mux.HandleFunc("POST "+p, s.handleUsageToken)
	}
	// healthz stays public (no auth) for container/load-balancer probes.
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("ok"))
	})
	return s.authMiddleware(mux)
}

func (s *Server) authMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/healthz" {
			next.ServeHTTP(w, r)
			return
		}
		if s.cfg.APIKey != "" {
			auth := r.Header.Get("Authorization")
			if auth != "Bearer "+s.cfg.APIKey {
				writeOpenAIError(w, http.StatusUnauthorized, "invalid api key", "invalid_request_error")
				return
			}
		}
		next.ServeHTTP(w, r)
	})
}

func setIDEHeaders(req *http.Request, token, versionCode string) {
	req.Header.Set("Authorization", "Cloud-IDE-JWT "+token)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-App-Id", appID)
	req.Header.Set("X-IDE-Function", "chat")
	req.Header.Set("X-IDE-Version", ideVersion)
	req.Header.Set("X-IDE-Version-Code", versionCode)
}

func writeOpenAIError(w http.ResponseWriter, status int, msg, typ string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	json.NewEncoder(w).Encode(map[string]any{
		"error": map[string]any{
			"message": msg, "type": typ, "code": status,
		},
	})
}

func (s *Server) handleModels(w http.ResponseWriter, r *http.Request) {
	list := s.registry.List()
	if len(list) == 0 {
		if err := s.registry.LastError(); err != nil {
			// An empty catalog is not "no models": it is usually a rejected token
			// or a rejected client version, and the caller deserves to know which.
			writeOpenAIError(w, http.StatusBadGateway,
				"model catalog unavailable: "+err.Error(), "upstream_error")
			return
		}
	}
	data := make([]map[string]any, 0, len(list))
	for _, m := range list {
		item := map[string]any{
			"id":       m.ConfigName,
			"object":   "model",
			"created":  0,
			"owned_by": "trae",
		}
		// Extra, non-standard fields: harmless for OpenAI clients that ignore
		// unknown keys, and they describe what the model actually is.
		if m.DisplayName != "" {
			item["display_name"] = m.DisplayName
		}
		if m.ContextWindow > 0 {
			item["context_window"] = m.ContextWindow
		}
		if m.MaxMode {
			item["max_mode"] = true
		}
		data = append(data, item)
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(map[string]any{"object": "list", "data": data})
}

// --- OpenAI chat request/response types ---

type OAIMessage struct {
	Role       string          `json:"role"`
	Content    json.RawMessage `json:"content"`
	Name       string          `json:"name,omitempty"`
	ToolCalls  json.RawMessage `json:"tool_calls,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
}

type OAIRequest struct {
	Model           string          `json:"model"`
	Messages        []OAIMessage    `json:"messages"`
	Stream          bool            `json:"stream"`
	Tools           json.RawMessage `json:"tools,omitempty"`
	ToolChoice      json.RawMessage `json:"tool_choice,omitempty"`
	Temperature     *float64        `json:"temperature,omitempty"`
	TopP            *float64        `json:"top_p,omitempty"`
	MaxTokens       *int            `json:"max_tokens,omitempty"`
	ReasoningEffort string          `json:"reasoning_effort,omitempty"`
	User            string          `json:"user,omitempty"`
	StreamOpts      *struct {
		IncludeUsage bool `json:"include_usage"`
	} `json:"stream_options,omitempty"`
}

type TraeMessage struct {
	Role       string            `json:"role"`
	Content    []json.RawMessage `json:"content"`
	ToolCalls  json.RawMessage   `json:"tool_calls,omitempty"`
	ToolCallID string            `json:"tool_call_id,omitempty"`
}

// TraeMetadata travels in the chat body. `use_prompt_cache_pool` is what buys
// the shared prefix cache; without it every turn pays full prompt price.
type TraeMetadata struct {
	AgentType          string `json:"agent_type"`
	UsePromptCachePool bool   `json:"use_prompt_cache_pool"`
}

type TraeChatRequest struct {
	ConfigName     string          `json:"config_name"`
	ConversationID string          `json:"conversation_id"`
	Messages       []TraeMessage   `json:"messages"`
	ModelName      string          `json:"model_name"`
	SessionID      string          `json:"session_id"`
	Tools          json.RawMessage `json:"tools,omitempty"`
	UserInput      string          `json:"user_input"`
	// Metadata, ModeType and AccessType are what the official client sends:
	// the chat agent on the enterprise seat (mode 0 / access 4).
	Metadata   *TraeMetadata `json:"metadata,omitempty"`
	ModeType   int           `json:"mode_type"`
	AccessType int           `json:"access_type"`
	// Reasoning effort (optional): the same spelling both first-party clients
	// use - the top-level level plus the custom_model block that names the
	// same model and level.
	ReasoningEffortLevel string         `json:"reasoning_effort_level,omitempty"`
	CustomModel          map[string]any `json:"custom_model,omitempty"`
}

// buildTraeRequest turns one OpenAI chat request into the Trae wire body: the
// same field set the official client sends (metadata with the shared prompt
// cache pool, the enterprise mode/access pair) plus the level mapping for
// `reasoning_effort`.
func buildTraeRequest(oai OAIRequest, model ModelInfo, sessionID string) (TraeChatRequest, error) {
	effort := effortFor(model, oai.ReasoningEffort)
	convID := conversationID(oai.User, model.ModelName, effort)
	traeMsgs, err := convertMessages(oai.Messages, model.Multimodal)
	if err != nil {
		return TraeChatRequest{}, err
	}
	traeMsgs = repairToolHistory(traeMsgs)
	tools, err := convertTools(oai.Tools)
	if err != nil {
		return TraeChatRequest{}, err
	}
	req := TraeChatRequest{
		ConfigName:     model.ConfigName,
		ConversationID: convID,
		Messages:       traeMsgs,
		ModelName:      model.ModelName,
		SessionID:      sessionID,
		Tools:          tools,
		Metadata:       &TraeMetadata{AgentType: "chat", UsePromptCachePool: true},
		ModeType:       0,
		AccessType:     4,
	}
	if effort != "" {
		req.ReasoningEffortLevel = effort
		req.CustomModel = map[string]any{
			"config_name":        model.ConfigName,
			"model_name":         model.ModelName,
			"is_preset":          true,
			"use_remote_service": true,
			"reasoning_effort":   effort,
		}
	}
	return req, nil
}

func (s *Server) handleChat(w http.ResponseWriter, r *http.Request) {
	var oai OAIRequest
	if err := json.NewDecoder(r.Body).Decode(&oai); err != nil {
		writeOpenAIError(w, http.StatusBadRequest, "invalid request body: "+err.Error(), "invalid_request_error")
		return
	}
	if oai.Model == "" {
		writeOpenAIError(w, http.StatusBadRequest, "model is required", "invalid_request_error")
		return
	}
	model, ok := s.registry.Lookup(oai.Model)
	if !ok {
		if err := s.registry.LastError(); err != nil {
			// The catalog is empty because the upstream call failed (version gate,
			// credentials, network). Saying "model not found" here hides the real
			// problem behind a misleading 404.
			writeOpenAIError(w, http.StatusBadGateway,
				"model catalog unavailable: "+err.Error(), "upstream_error")
			return
		}
		writeOpenAIError(w, http.StatusNotFound,
			fmt.Sprintf("model %q not found; see /v1/models", oai.Model), "model_not_found")
		return
	}

	ctx := r.Context()
	token, err := s.tm.AccessToken(ctx)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway,
			"token unavailable: "+err.Error()+"; check TRAECLI_PERSONAL_ACCESS_TOKEN (https://docs.trae.cn/cli_login-token)",
			"upstream_error")
		return
	}

	// Build Trae request
	sessionID := newUUID()
	traeReq, err := buildTraeRequest(oai, model, sessionID)
	if err != nil {
		writeOpenAIError(w, http.StatusBadRequest, err.Error(), "invalid_request_error")
		return
	}
	payload, _ := json.Marshal(traeReq)

	if debugSSE {
		log.Printf("[req] payload=%s", truncate(string(payload), 2000))
	}

	extra := map[string]any{
		"agent_loop_id":         sessionID,
		"api_host":              s.cfg.Host,
		"api_key":               token,
		"base_url":              s.cfg.Host + "/trae-cli/api/v1/llm/proxy",
		"config_name":           model.ConfigName,
		"config_source":         1,
		"display_name":          model.DisplayName,
		"model_name":            model.ModelName,
		"real_api_key":          "",
		"real_base_url":         "",
		"session_id":            sessionID,
		"user_prompt_submit_id": sessionID,
	}
	extraJSON, _ := json.Marshal(extra)

	// open issues one upstream call with the given client version. It is a closure
	// so a version refusal can be retried without rebuilding the whole Trae
	// payload (TraeChatRequest has no version field - it lives in the
	// X-IDE-Version-Code header).
	open := func(versionCode string) (*http.Response, error) {
		req, err := http.NewRequestWithContext(ctx, "POST",
			s.cfg.Host+"/api/ide/v2/llm_raw_chat", bytes.NewReader(payload))
		if err != nil {
			return nil, err
		}
		setIDEHeaders(req, token, versionCode)
		req.Header.Set("extra", string(extraJSON))
		return http.DefaultClient.Do(req)
	}

	clientVersion := s.cfg.VersionCode
	resp, err := open(clientVersion)
	if err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "upstream request failed: "+err.Error(), "server_error")
		return
	}
	defer resp.Body.Close()

	if ct := resp.Header.Get("Content-Type"); !strings.Contains(ct, "text/event-stream") {
		raw, _ := io.ReadAll(io.LimitReader(resp.Body, 2048))
		msg := fmt.Sprintf("upstream http %d: %s", resp.StatusCode, truncate(string(raw), 400))
		writeOpenAIError(w, http.StatusBadGateway, msg, "server_error")
		return
	}

	chatID := "chatcmpl-" + randomHex(12)
	created := time.Now().Unix()

	if oai.Stream {
		s.streamSSE(w, resp, open, clientVersion, chatID, created, oai, model)
	} else {
		s.collectSSE(w, resp, open, clientVersion, chatID, created, oai, model)
	}
}

// convertMessages: OpenAI messages -> Trae messages (content as part array).
// `allowImages` is false on a text-only model: upstream answers an image part
// there with `1210 messages.content.type 参数非法` (wrapped as a fake rate
// limit), so the image is replaced with a short note instead.
func convertMessages(msgs []OAIMessage, allowImages bool) ([]TraeMessage, error) {
	out := make([]TraeMessage, 0, len(msgs))
	for _, m := range msgs {
		role := m.Role
		if role == "developer" {
			// Trae only knows system / user / assistant / tool.
			role = "system"
		}
		tm := TraeMessage{Role: role, ToolCallID: m.ToolCallID, ToolCalls: denormalizeToolCalls(m.ToolCalls)}
		if len(m.Content) == 0 || string(m.Content) == "null" {
			tm.Content = []json.RawMessage{}
			out = append(out, tm)
			continue
		}
		// string content
		var s string
		if json.Unmarshal(m.Content, &s) == nil {
			part, _ := json.Marshal(map[string]string{"type": "text", "text": s})
			tm.Content = []json.RawMessage{part}
			out = append(out, tm)
			continue
		}
		// array content: keep text parts, pass others through as-is
		var parts []json.RawMessage
		if err := json.Unmarshal(m.Content, &parts); err != nil {
			return nil, fmt.Errorf("message content must be string or array")
		}
		if len(parts) == 0 {
			part, _ := json.Marshal(map[string]string{"type": "text", "text": ""})
			parts = []json.RawMessage{part}
		}
		if !allowImages {
			for i, p := range parts {
				var head struct {
					Type string `json:"type"`
				}
				if json.Unmarshal(p, &head) == nil && head.Type == "image_url" {
					parts[i], _ = json.Marshal(map[string]string{"type": "text", "text": "[image omitted]"})
				}
			}
		}
		tm.Content = parts
		out = append(out, tm)
	}
	return out, nil
}

// repairToolHistory makes the call/result pairing upstream insists on hold
// (else code 4027 "tool_call_id is not found"):
//   - a tool result with no matching call in the preceding assistant message
//     is demoted to user text;
//   - a call left unanswered is dropped from the assistant's tool_calls and
//     noted in its text.
func repairToolHistory(msgs []TraeMessage) []TraeMessage {
	out := make([]TraeMessage, 0, len(msgs))
	i := 0
	for i < len(msgs) {
		m := msgs[i]
		if m.Role == "tool" {
			out = append(out, demoteToolMessage(m))
			i++
			continue
		}
		if m.Role != "assistant" || len(m.ToolCalls) == 0 || string(m.ToolCalls) == "null" {
			out = append(out, m)
			i++
			continue
		}
		var calls []map[string]any
		if json.Unmarshal(m.ToolCalls, &calls) != nil || len(calls) == 0 {
			out = append(out, m)
			i++
			continue
		}
		end := i + 1
		for end < len(msgs) && msgs[end].Role == "tool" {
			end++
		}

		callIDs := make([]string, 0, len(calls))
		known := make(map[string]bool, len(calls))
		for _, c := range calls {
			if id, _ := c["id"].(string); id != "" {
				callIDs = append(callIDs, id)
				known[id] = true
			}
		}

		answered := make(map[string]bool, len(callIDs))
		var results, demoted []TraeMessage
		for j := i + 1; j < end; j++ {
			r := msgs[j]
			id := r.ToolCallID
			if id == "" {
				for _, cand := range callIDs {
					if !answered[cand] {
						id = cand
						r.ToolCallID = id
						break
					}
				}
			}
			if id != "" && known[id] && !answered[id] {
				answered[id] = true
				results = append(results, r)
				continue
			}
			demoted = append(demoted, demoteToolMessage(r))
		}

		kept := make([]map[string]any, 0, len(calls))
		var notes []string
		for _, c := range calls {
			id, _ := c["id"].(string)
			if id != "" && answered[id] {
				kept = append(kept, c)
				continue
			}
			name, args := toolCallNameArgs(c)
			notes = append(notes, fmt.Sprintf("[called tool %s with %s]", name, args))
		}
		if len(notes) > 0 {
			m.Content = appendTextPart(m.Content, strings.Join(notes, "\n"))
			if len(kept) > 0 {
				if b, err := json.Marshal(kept); err == nil {
					m.ToolCalls = b
				}
			} else {
				m.ToolCalls = nil
			}
		}
		out = append(out, m)
		out = append(out, results...)
		out = append(out, demoted...)
		i = end
	}
	// Upstream rejects a message with neither content nor a call.
	for i := range out {
		if len(out[i].Content) == 0 && (len(out[i].ToolCalls) == 0 || string(out[i].ToolCalls) == "null") {
			out[i].Content = []json.RawMessage{json.RawMessage(`{"type":"text","text":""}`)}
		}
	}
	return out
}

func demoteToolMessage(m TraeMessage) TraeMessage {
	text := contentText(m.Content)
	body := "[an earlier tool call returned nothing]"
	if text != "" {
		body = "[result of an earlier tool call]\n" + text
	}
	part, _ := json.Marshal(map[string]string{"type": "text", "text": body})
	return TraeMessage{Role: "user", Content: []json.RawMessage{part}}
}

func contentText(parts []json.RawMessage) string {
	var out []string
	for _, p := range parts {
		var t struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(p, &t) == nil && t.Type == "text" && t.Text != "" {
			out = append(out, t.Text)
		}
	}
	return strings.Join(out, "\n\n")
}

func appendTextPart(parts []json.RawMessage, text string) []json.RawMessage {
	if text == "" {
		return parts
	}
	if len(parts) > 0 {
		var t struct {
			Type string `json:"type"`
			Text string `json:"text"`
		}
		if json.Unmarshal(parts[len(parts)-1], &t) == nil && t.Type == "text" {
			merged := t.Text
			if merged != "" {
				merged += "\n"
			}
			merged += text
			b, _ := json.Marshal(map[string]string{"type": "text", "text": merged})
			parts[len(parts)-1] = b
			return parts
		}
	}
	b, _ := json.Marshal(map[string]string{"type": "text", "text": text})
	return append(parts, b)
}

func toolCallNameArgs(c map[string]any) (string, string) {
	fn := c["function_call"]
	if fn == nil {
		fn = c["function"]
	}
	m, _ := fn.(map[string]any)
	if m == nil {
		return "", "{}"
	}
	name, _ := m["name"].(string)
	args, _ := m["arguments"].(string)
	if args == "" {
		args = "{}"
	}
	return name, args
}

// normalizeToolSchema rewrites JSON Schema from draft-3 to draft-4 `required`.
// Draft-3 marks a property required inside itself (`{"type":"string",
// "required":true}`), while draft-4 moved it to an array on the parent. Some
// models let the draft-3 form through, the strict ones answer `4027 ...
// tools.N.function.parameters/properties/X/required: invalid JSON Schema` and
// because tools are validated as a batch one offending property fails them all.
// Idempotent: a schema already in draft-4 is returned unchanged.
func normalizeToolSchema(v any) any {
	switch x := v.(type) {
	case []any:
		out := make([]any, len(x))
		for i, e := range x {
			out[i] = normalizeToolSchema(e)
		}
		return out
	case map[string]any:
		out := make(map[string]any, len(x)+1)
		for k, val := range x {
			out[k] = val
		}
		var promoted []string
		for _, mk := range []string{"properties", "patternProperties", "$defs", "definitions"} {
			m, ok := out[mk].(map[string]any)
			if !ok {
				continue
			}
			next := make(map[string]any, len(m))
			for name, child := range m {
				if cm, ok := child.(map[string]any); ok {
					if req, isBool := cm["required"].(bool); isBool {
						rest := make(map[string]any, len(cm))
						for k, v2 := range cm {
							if k != "required" {
								rest[k] = v2
							}
						}
						if req && mk == "properties" {
							promoted = append(promoted, name)
						}
						next[name] = normalizeToolSchema(rest)
						continue
					}
				}
				next[name] = normalizeToolSchema(child)
			}
			out[mk] = next
		}
		for _, k := range []string{"items", "additionalProperties", "not", "if", "then", "else", "contains", "propertyNames"} {
			if val, ok := out[k]; ok {
				out[k] = normalizeToolSchema(val)
			}
		}
		for _, k := range []string{"anyOf", "oneOf", "allOf", "prefixItems"} {
			if arr, ok := out[k].([]any); ok {
				out[k] = normalizeToolSchema(arr)
			}
		}
		if len(promoted) > 0 {
			var req []string
			if arr, ok := out["required"].([]any); ok {
				for _, r := range arr {
					if s, ok := r.(string); ok {
						req = append(req, s)
					}
				}
			}
			seen := make(map[string]bool, len(req))
			for _, r := range req {
				seen[r] = true
			}
			for _, p := range promoted {
				if !seen[p] {
					req = append(req, p)
					seen[p] = true
				}
			}
			out["required"] = req
		} else if _, ok := out["required"].(bool); ok {
			delete(out, "required")
		}
		return out
	}
	return v
}

// convertTools: Trae requires function.parameters as a JSON *string*, while
// OpenAI clients send it as an object. Stringify it for each tool.
func convertTools(raw json.RawMessage) (json.RawMessage, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var tools []struct {
		Type     string `json:"type"`
		Function struct {
			Name        string          `json:"name"`
			Description string          `json:"description,omitempty"`
			Parameters  json.RawMessage `json:"parameters"`
		} `json:"function"`
	}
	if err := json.Unmarshal(raw, &tools); err != nil {
		return nil, fmt.Errorf("tools must be an array: %w", err)
	}
	out := make([]map[string]any, 0, len(tools))
	for _, t := range tools {
		fn := map[string]any{"name": t.Function.Name}
		if t.Function.Description != "" {
			fn["description"] = t.Function.Description
		}
		if len(t.Function.Parameters) > 0 {
			if t.Function.Parameters[0] == '"' {
				fn["parameters"] = json.RawMessage(t.Function.Parameters) // already a string
			} else {
				var schema any
				if json.Unmarshal(t.Function.Parameters, &schema) == nil {
					if b, err := json.Marshal(normalizeToolSchema(schema)); err == nil {
						fn["parameters"] = string(b)
					} else {
						fn["parameters"] = string(t.Function.Parameters)
					}
				} else {
					fn["parameters"] = string(t.Function.Parameters) // stringify object
				}
			}
		}
		typ := t.Type
		if typ == "" {
			typ = "function"
		}
		out = append(out, map[string]any{"type": typ, "function": fn})
	}
	return json.Marshal(out)
}

// denormalizeToolCalls is the request-direction inverse of normalizeToolCalls:
// OpenAI clients send assistant tool_calls as {id, type, function:{name,
// arguments}}, but Trae's eino backend emits/expects function_call (not
// function). Without this, the backend cannot register the tool_call_id,
// and the next turn's tool result is rejected with
// "tool_call_id is not found" (code 4027).
func denormalizeToolCalls(raw json.RawMessage) json.RawMessage {
	if len(raw) == 0 || string(raw) == "null" {
		return raw
	}
	var calls []map[string]any
	if json.Unmarshal(raw, &calls) != nil {
		return raw
	}
	for _, c := range calls {
		// already in Trae format (has function_call) — leave as-is
		if _, ok := c["function_call"]; ok {
			continue
		}
		if fn, ok := c["function"]; ok && fn != nil {
			c["function_call"] = fn
			delete(c, "function")
		}
	}
	out, err := json.Marshal(calls)
	if err != nil {
		return raw
	}
	return out
}

// normalizeToolCalls converts Trae's tool_call format
// ({id, type, function_call:{name, arguments}}) to OpenAI's
// ({id, type, function:{name, arguments}}).
func normalizeToolCalls(raw json.RawMessage) json.RawMessage {
	var calls []map[string]any
	if json.Unmarshal(raw, &calls) != nil {
		return raw
	}
	for i, c := range calls {
		if fc, ok := c["function_call"]; ok && fc != nil {
			c["function"] = fc
			delete(c, "function_call")
		}
		if fn, ok := c["function"].(map[string]any); ok {
			delete(fn, "partial_arguments")
			delete(fn, "namespace")
		}
		if _, ok := c["index"]; !ok {
			c["index"] = i
		}
	}
	out, err := json.Marshal(calls)
	if err != nil {
		return raw
	}
	return out
}

// --- effort & conversation id ---

var effortLadder = [][]string{
	{"light", "low"},
	{"medium"},
	{"high"},
	{"extra_high", "xhigh"},
	{"max", "ultra"},
}

var effortRung = map[string]int{
	"none": 0, "minimal": 0, "light": 0, "low": 0,
	"medium":     1,
	"high":       2,
	"extra_high": 3, "xhigh": 3,
	"max": 4, "ultra": 4,
}

// effortFor maps an OpenAI `reasoning_effort` name onto a level the model
// offers (its catalog `reasoning_effort_config.options`). A level the model
// does not offer is dropped - the upstream default wins - rather than rounded
// to a nearby rung the user did not ask for.
func effortFor(m ModelInfo, requested string) string {
	req := strings.ToLower(strings.TrimSpace(requested))
	if req == "" {
		return ""
	}
	if len(m.Efforts) == 0 {
		// No ladder in the catalog: pass a known name through as-is.
		for _, rung := range effortLadder {
			for _, name := range rung {
				if name == req {
					return name
				}
			}
		}
		return ""
	}
	for _, opt := range m.Efforts {
		if opt == req {
			return opt
		}
	}
	rung, ok := effortRung[req]
	if !ok {
		return ""
	}
	for _, name := range effortLadder[rung] {
		for _, opt := range m.Efforts {
			if opt == name {
				return opt
			}
		}
	}
	return ""
}

// conversationID derives the upstream conversation id. Upstream binds a
// conversation to the model (and thinking level) it started on, so a stable
// id per (user, model, effort) keeps prefix-cache state when they match and
// cannot land on a stale one when the client switches model.
func conversationID(user, modelName, effort string) string {
	if user == "" {
		return newUUID()
	}
	h := sha1.Sum([]byte("traeopenai\x00" + user + "\x00" + modelName + "\x00" + effort))
	b := h[:16]
	b[6] = (b[6] & 0x0f) | 0x50
	b[8] = (b[8] & 0x3f) | 0x80
	return fmt.Sprintf("%x-%x-%x-%x-%x", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// --- SSE parsing ---

type sseEvent struct {
	name string
	data string
}

// parseSSE reads events until EOF or ctx done.
func parseSSE(ctx context.Context, body io.Reader, onEvent func(sseEvent)) error {
	sc := bufio.NewScanner(body)
	sc.Buffer(make([]byte, 1024*1024), 8*1024*1024)
	var ev sseEvent
	var dataLines []string
	flush := func() {
		if len(dataLines) > 0 || ev.name != "" {
			ev.data = strings.Join(dataLines, "\n")
			onEvent(ev)
		}
		ev = sseEvent{}
		dataLines = nil
	}
	for sc.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := sc.Text()
		switch {
		case line == "":
			flush()
		case strings.HasPrefix(line, "event:"):
			ev.name = strings.TrimSpace(strings.TrimPrefix(line, "event:"))
		case strings.HasPrefix(line, "data:"):
			dataLines = append(dataLines, strings.TrimSpace(strings.TrimPrefix(line, "data:")))
		}
	}
	flush()
	return sc.Err()
}

type outputEvent struct {
	Response         string          `json:"response"`
	ReasoningContent *string         `json:"reasoning_content"`
	ToolCalls        json.RawMessage `json:"tool_calls"`
}

type usageEvent struct {
	PromptTokens         int `json:"prompt_tokens"`
	CompletionTokens     int `json:"completion_tokens"`
	TotalTokens          int `json:"total_tokens"`
	CacheReadInputTokens int `json:"cache_read_input_tokens"`
	ReasoningTokens      int `json:"reasoning_tokens"`
}

type chatResult struct {
	content   strings.Builder
	reasoning strings.Builder
	toolCalls json.RawMessage
	finish    string
	usage     *usageEvent
	sawDone   bool // set when the upstream "done" event is received

	// errCode/errMsg capture an upstream `event: error` payload. Without them the
	// reason for a contentless completion is thrown away and the caller only sees
	// a vague truncation - exactly how the 2026-09 version and auth rejections
	// stayed invisible for a week.
	errCode int
	errMsg  string
}

// empty reports whether the upstream produced no usable output at all.
func (r *chatResult) empty() bool {
	return r.content.Len() == 0 && r.reasoning.Len() == 0 && len(r.toolCalls) == 0
}

// upstreamErr renders the captured upstream failure, or "" when there was none.
func (r *chatResult) upstreamErr() string {
	if r.errCode == 0 && r.errMsg == "" {
		return ""
	}
	if r.errMsg != "" {
		return fmt.Sprintf("upstream error (code %d): %s", r.errCode, r.errMsg)
	}
	return fmt.Sprintf("upstream error (code %d)", r.errCode)
}

// setUpstreamError records an upstream error payload. Trae uses a flat shape
// ({"code":4120,"error":"","message":"..."}) but the OpenAI nesting
// ({"error":{"code":..,"message":..}}) is accepted too, so nothing is lost.
func (r *chatResult) setUpstreamError(data string) {
	var flat struct {
		Code    int    `json:"code"`
		Error   string `json:"error"`
		Message string `json:"message"`
	}
	if json.Unmarshal([]byte(data), &flat) == nil {
		if flat.Code != 0 {
			r.errCode = flat.Code
		}
		if flat.Message != "" {
			r.errMsg = flat.Message
		} else if flat.Error != "" {
			r.errMsg = flat.Error
		}
	}
	if r.errMsg == "" {
		var nested struct {
			Error struct {
				Code    int    `json:"code"`
				Message string `json:"message"`
			} `json:"error"`
		}
		if json.Unmarshal([]byte(data), &nested) == nil && nested.Error.Message != "" {
			if nested.Error.Code != 0 {
				r.errCode = nested.Error.Code
			}
			r.errMsg = nested.Error.Message
		}
	}
	if r.errMsg == "" {
		// Trae sends these as an empty payload ({"code":4222,"error":"","message":""}),
		// so the code is the only signal. Translate the ones we know instead of
		// handing the caller a blank message - that is what made a plain "quota
		// exhausted" look like a protocol failure.
		if hint := traeErrorHint(r.errCode); hint != "" {
			r.errMsg = hint
		} else {
			r.errMsg = truncate(data, 300) // keep the raw payload as a last resort
		}
	}
	log.Printf("[sse] upstream error code=%d msg=%s", r.errCode, truncate(r.errMsg, 300))
}

// traeErrorHint turns the upstream error codes Trae actually uses into the same
// operator-facing sentences the official client shows. The wording is taken from
// traecli 0.219.0 (and the pre-0.2xx Go build's mapCustomModelQuotaErrorToMessage).
// An empty result means "no known phrasing", and the caller falls back to the raw
// payload.
func traeErrorHint(code int) string {
	switch code {
	case 4023:
		return "the backend does not know this model name: it may have been retired, or the model catalog and X-IDE-Version-Code are from different generations (compare /v1/models)"
	case 4027:
		return "the backend rejected the tool call/result pairing (a tool_call_id it did not record, or an invalid tool JSON Schema)"
	case 4120:
		return "this TRAE CLI version does not support the request; update the client version code (TRAE_IDE_VERSION_CODE) and retry"
	case 4200:
		return "your account has no active paid entitlement. Please contact your administrator."
	case 4214:
		return "account does not exist"
	case 4215:
		return "enterprise subscription expired. Please contact your administrator."
	case 4216:
		return "session expired. Please log in again"
	case 4220:
		return "model usage exhausted. Please check usage or contact administrator."
	case 4221:
		return "model usage has reached enterprise quota limit. Please check usage or contact administrator."
	case 4222:
		return "model usage has reached personal quota limit. Please check usage or contact administrator."
	case 4223:
		return "this model usage has reached enterprise quota limit. Please check usage or contact administrator."
	case 4224:
		return "this model usage has reached personal quota limit. Please check usage or contact administrator."
	case 4227:
		return "usage for this model has reached department quota limit. Please review your usage or contact your administrator."
	case 4240:
		return "this model supports usage on a pay-as-you-go basis only. Please contact the administrator to enable pay-as-you-go billing."
	case 4245:
		return "your account is a Work-only account and does not support TRAE IDE, plugins, or CLI. Please contact your administrator if you need access."
	case 4246:
		return "pay-as-you-go billing is not enabled for your organization. Contact your administrator to enable it, then try again."
	}
	return ""
}

// isQuotaError reports whether the upstream code means "this account/model is out
// of budget" rather than a malformed request. Callers use it to pick a status
// that clients understand (429 instead of a blanket 502).
func isQuotaError(code int) bool {
	switch code {
	case 4200, 4220, 4221, 4222, 4223, 4224, 4227, 4240, 4245, 4246:
		return true
	}
	return false
}

// debugSSE logs every upstream SSE event and payload; enable with
// TRAE_DEBUG_SSE=1. It is what separates "the model returned an empty
// completion" from "the adapter dropped or misread the stream".
var debugSSE = os.Getenv("TRAE_DEBUG_SSE") == "1"

func handleEvents(ctx context.Context, body io.Reader, onOutput func(outputEvent), res *chatResult) error {
	return parseSSE(ctx, body, func(ev sseEvent) {
		if debugSSE {
			log.Printf("[sse] event=%q data=%s", ev.name, truncate(ev.data, 400))
		}
		switch ev.name {
		case "output":
			var o outputEvent
			if json.Unmarshal([]byte(ev.data), &o) != nil {
				return
			}
			res.content.WriteString(o.Response)
			if o.ReasoningContent != nil {
				res.reasoning.WriteString(*o.ReasoningContent)
			}
			if len(o.ToolCalls) > 0 && string(o.ToolCalls) != "null" {
				res.toolCalls = o.ToolCalls
			}
			if onOutput != nil {
				onOutput(o)
			}
		case "token_usage":
			var u usageEvent
			if json.Unmarshal([]byte(ev.data), &u) == nil {
				res.usage = &u
			}
		case "done":
			res.sawDone = true
			var d struct {
				FinishReason string `json:"finish_reason"`
			}
			if json.Unmarshal([]byte(ev.data), &d) == nil && d.FinishReason != "" {
				res.finish = d.FinishReason
			}
		case "error", "exception":
			// The upstream refused the request (stale client version, revoked
			// token, quota...). Keep the payload: it is the only description of
			// the failure, which the client would otherwise never see.
			res.setUpstreamError(ev.data)
		default:
			// Trae can push error side events under other names; never swallow
			// them silently, they are exactly the difference between "model
			// returned empty content" and "upstream failed".
			if strings.Contains(ev.name, "error") || strings.Contains(ev.name, "exception") ||
				strings.Contains(ev.data, `"error"`) {
				log.Printf("[sse] upstream error event %q: %s", ev.name, truncate(ev.data, 400))
				res.setUpstreamError(ev.data)
			} else if debugSSE {
				log.Printf("[sse] unhandled event %q", ev.name)
			}
		}
	})
}

func openAIUsage(u *usageEvent) map[string]any {
	if u == nil {
		return nil
	}
	out := map[string]any{
		"prompt_tokens":     u.PromptTokens,
		"completion_tokens": u.CompletionTokens,
		"total_tokens":      u.TotalTokens,
	}
	// Trae reports cache-read and reasoning token counts separately; surface
	// them in the OpenAI nested detail objects so clients can account for them.
	// Each detail object is omitted when the upstream reported zero, so clients
	// that dislike empty details keep seeing the previous shape.
	if u.CacheReadInputTokens > 0 {
		out["prompt_tokens_details"] = map[string]any{"cached_tokens": u.CacheReadInputTokens}
	}
	if u.ReasoningTokens > 0 {
		out["completion_tokens_details"] = map[string]any{"reasoning_tokens": u.ReasoningTokens}
	}
	return out
}

// writeUpstreamRefusal reports an upstream refusal before any content went out.
// Quota failures become 429 + insufficient_quota (what OpenAI clients and
// gateways know how to display), everything else stays a 502 upstream_error.
func writeUpstreamRefusal(w http.ResponseWriter, res chatResult, modelName string) {
	status, typ := http.StatusBadGateway, "upstream_error"
	if isQuotaError(res.errCode) {
		status, typ = http.StatusTooManyRequests, "insufficient_quota"
	}
	log.Printf("[chat] ERROR: %s (model=%s)", res.upstreamErr(), modelName)
	writeOpenAIError(w, status, res.upstreamErr(), typ)
}

// consumeUpstream reads one upstream SSE stream into res. When the backend
// refuses our client version before producing any output, it retries once with
// clientVersionFallback. The retry is safe because neither serve path has
// written anything to the client at that point.
func (s *Server) consumeUpstream(ctx context.Context, resp *http.Response, open func(string) (*http.Response, error),
	versionCode string, onOutput func(outputEvent), res *chatResult) error {

	err := handleEvents(ctx, resp.Body, onOutput, res)
	resp.Body.Close()
	if err != nil {
		return err
	}
	if res.errCode != errCodeVersionRejected || !res.empty() || versionCode == clientVersionFallback || !s.cfg.AllowVFallback {
		return nil
	}

	log.Printf("[chat] WARN: backend rejected client version_code=%s; retrying once with synthetic %s (TRAE_ALLOW_VERSION_FALLBACK=1). Update traecli or set TRAE_IDE_VERSION_CODE if this repeats.",
		versionCode, clientVersionFallback)
	*res = chatResult{}
	retry, err := open(clientVersionFallback)
	if err != nil {
		return err
	}
	err = handleEvents(ctx, retry.Body, onOutput, res)
	retry.Body.Close()
	return err
}

// collectSSE: non-stream mode — aggregate all events, return one completion.
func (s *Server) collectSSE(w http.ResponseWriter, resp *http.Response, open func(string) (*http.Response, error),
	versionCode, id string, created int64, oai OAIRequest, model ModelInfo) {

	var res chatResult
	if err := s.consumeUpstream(context.Background(), resp, open, versionCode, nil, &res); err != nil {
		writeOpenAIError(w, http.StatusBadGateway, "stream read error: "+err.Error(), "server_error")
		return
	}
	if res.empty() && res.errMsg != "" {
		// Nothing usable came back, but the upstream said why: surface the real
		// reason instead of an empty completion the client renders as a
		// contentless truncation.
		writeUpstreamRefusal(w, res, model.ConfigName)
		return
	}
	if !res.sawDone {
		log.Printf("[chat] WARN: upstream stream ended without done event (content=%d bytes, finish=%q)",
			res.content.Len(), res.finish)
	}
	if res.finish == "" {
		if res.sawDone {
			res.finish = "stop"
		} else {
			res.finish = "length" // stream terminated upstream without a stop
		}
	}
	if res.empty() {
		log.Printf("[chat] WARN: upstream returned empty completion (finish=%q, model=%s)",
			res.finish, model.ConfigName)
	}
	msg := map[string]any{"role": "assistant", "content": res.content.String()}
	if res.reasoning.Len() > 0 {
		msg["reasoning_content"] = res.reasoning.String()
	}
	if len(res.toolCalls) > 0 {
		msg["tool_calls"] = normalizeToolCalls(res.toolCalls)
		msg["content"] = nil
	}
	out := map[string]any{
		"id": id, "object": "chat.completion", "created": created,
		"model": model.ConfigName,
		"choices": []map[string]any{
			{"index": 0, "message": msg, "finish_reason": res.finish},
		},
	}
	if u := openAIUsage(res.usage); u != nil {
		out["usage"] = u
	}
	w.Header().Set("Content-Type", "application/json")
	json.NewEncoder(w).Encode(out)
}

// streamSSE: stream mode — emit chat.completion.chunk per output event.
func (s *Server) streamSSE(w http.ResponseWriter, resp *http.Response, open func(string) (*http.Response, error),
	versionCode, id string, created int64, oai OAIRequest, model ModelInfo) {

	flusher, ok := w.(http.Flusher)
	if !ok {
		writeOpenAIError(w, http.StatusInternalServerError, "streaming unsupported", "server_error")
		return
	}

	// Headers go out lazily, on the first real delta. As long as nothing has been
	// written an upstream refusal can still be reported as a proper HTTP error
	// instead of an empty 200 stream that clients render as a contentless
	// truncation.
	started := false
	send := func(chunk map[string]any) {
		if !started {
			w.Header().Set("Content-Type", "text/event-stream")
			w.Header().Set("Cache-Control", "no-cache")
			w.Header().Set("Connection", "keep-alive")
			w.WriteHeader(http.StatusOK)
			started = true
		}
		data, _ := json.Marshal(chunk)
		fmt.Fprintf(w, "data: %s\n\n", data)
		flusher.Flush()
	}
	roleChunk := func() {
		send(map[string]any{
			"id": id, "object": "chat.completion.chunk", "created": created, "model": model.ConfigName,
			"choices": []map[string]any{{"index": 0, "delta": map[string]any{"role": "assistant"}, "finish_reason": nil}},
		})
	}

	var res chatResult
	ctx := context.Background()
	err := s.consumeUpstream(ctx, resp, open, versionCode, func(o outputEvent) {
		if o.Response == "" && o.ReasoningContent == nil && (len(o.ToolCalls) == 0 || string(o.ToolCalls) == "null") {
			return
		}
		if !started {
			roleChunk() // open on the first output, never on a doomed stream
		}
		delta := map[string]any{}
		if o.Response != "" {
			delta["content"] = o.Response
		}
		if o.ReasoningContent != nil {
			delta["reasoning_content"] = *o.ReasoningContent
		}
		if len(o.ToolCalls) > 0 && string(o.ToolCalls) != "null" {
			delta["tool_calls"] = normalizeToolCalls(o.ToolCalls)
		}
		send(map[string]any{
			"id": id, "object": "chat.completion.chunk", "created": created, "model": model.ConfigName,
			"choices": []map[string]any{{"index": 0, "delta": delta, "finish_reason": nil}},
		})
	}, &res)

	if !started {
		switch {
		case err != nil:
			writeOpenAIError(w, http.StatusBadGateway, "stream read error: "+err.Error(), "server_error")
			return
		case res.empty() && res.errMsg != "":
			writeUpstreamRefusal(w, res, model.ConfigName)
			return
		default:
			roleChunk() // legitimate empty completion: upstream sent done, no output
		}
	}

	finish := res.finish
	if finish == "" {
		if err != nil {
			finish = "error"
		} else if res.sawDone {
			finish = "stop"
		} else {
			finish = "length" // stream ended upstream without a terminal done
		}
	}
	if !res.sawDone && err == nil {
		log.Printf("[chat] WARN: upstream stream ended without done event (content=%d bytes)",
			res.content.Len())
	}
	if res.errMsg != "" && !res.empty() {
		// A partial answer was already streamed: keep it and end honestly with
		// "length". (No error object is emitted mid-stream on purpose - clients
		// disagree on it and some abort the whole turn.)
		log.Printf("[chat] WARN: %s after partial output (finish=%q, model=%s)",
			res.upstreamErr(), finish, model.ConfigName)
	}
	if res.empty() {
		log.Printf("[chat] WARN: upstream returned empty completion (finish=%q, model=%s)",
			finish, model.ConfigName)
	}
	send(map[string]any{
		"id": id, "object": "chat.completion.chunk", "created": created, "model": model.ConfigName,
		"choices": []map[string]any{{"index": 0, "delta": map[string]any{}, "finish_reason": finish}},
	})
	includeUsage := oai.StreamOpts != nil && oai.StreamOpts.IncludeUsage
	if includeUsage {
		send(map[string]any{
			"id": id, "object": "chat.completion.chunk", "created": created, "model": model.ConfigName,
			"choices": []map[string]any{},
			"usage":   openAIUsage(res.usage),
		})
	}
	fmt.Fprintf(w, "data: [DONE]\n\n")
	flusher.Flush()
}

// ---------------------------------------------------------------------------
// main
// ---------------------------------------------------------------------------

func main() {
	log.SetFlags(log.Ltime)
	cfg := loadConfig()
	cfg.APIKey = loadOrCreateAPIKey(cfg)
	log.Printf("[auth] client API key: %s", cfg.APIKey)
	if cfg.Host == "" || cfg.PAT == "" {
		log.Printf("[cfg] TRAE_HOST=%s state=%s", cfg.Host, cfg.StateFile)
	}
	log.Printf("[version] client version code %s (source: %s)", cfg.VersionCode, cfg.VersionFrom)
	if cfg.AllowVFallback {
		log.Printf("[version] WARN: synthetic fallback %s enabled (TRAE_ALLOW_VERSION_FALLBACK=1)", clientVersionFallback)
	}

	tm := NewTokenManager(cfg)
	if err := tm.Bootstrap(); err != nil {
		// Keep serving instead of dying: a crashed container hides the reason
		// behind a restart loop, while an idle adapter reports it on every call
		// (and to /healthz probes). Whatever token exists is retried below.
		log.Printf("[auth] ERROR: %v", err)
		log.Printf("[auth] serving without a usable token for now; requests will fail until it is fixed")
	}
	if tm.current() != nil || tm.refreshPAT() != "" {
		tm.StartRefreshLoop()
	} else {
		log.Printf("[auth] no token and no PAT configured: set TRAECLI_PERSONAL_ACCESS_TOKEN (https://docs.trae.cn/cli_login-token)")
	}

	registry := NewModelRegistry(cfg.Host, tm, cfg.VersionCode, cfg.AllowVFallback)
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	if err := registry.Fetch(ctx); err != nil {
		log.Printf("[models] initial fetch failed: %v (will serve empty list)", err)
	}
	cancel()
	registry.StartRefetchLoop()

	srv := &Server{cfg: cfg, tm: tm, registry: registry, quota: NewQuotaService(cfg.Host, tm)}
	httpSrv := &http.Server{Addr: cfg.Listen, Handler: srv.routes()}

	go func() {
		sig := make(chan os.Signal, 1)
		signal.Notify(sig, syscall.SIGINT, syscall.SIGTERM)
		<-sig
		log.Printf("shutting down")
		shutCtx, c := context.WithTimeout(context.Background(), 5*time.Second)
		defer c()
		httpSrv.Shutdown(shutCtx)
	}()

	log.Printf("listening on http://%s (backend: %s)", cfg.Listen, cfg.Host)
	if err := httpSrv.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatalf("server error: %v", err)
	}
}
