package server

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/Autumn-27/artex/db"
)

const (
	llmBalanceConfigSettingKey = "llm_balance_configs"
	llmBalanceCacheTTL         = 60 * time.Second
	llmBalanceHTTPTimeout      = 10 * time.Second
	llmBalanceMaxBodyBytes     = 512 << 10
	oneAPIQuotaPerUSD          = 500000.0
)

// LLMBalanceConfig holds optional per-profile balance query overrides and/or
// a manual budget for official providers or relays that disable key-level billing APIs.
// Stored encrypted at rest under settings["llm_balance_configs"].
type LLMBalanceConfig struct {
	ManualBudget *float64 `json:"manual_budget,omitempty"`
	Currency     string   `json:"currency,omitempty"`
	BalanceURL   string   `json:"balance_url,omitempty"`
	AccessToken  string   `json:"access_token,omitempty"`
	AuthMode     string   `json:"auth_mode,omitempty"` // "auto" | "bearer" | "cookie"
	UserID       string   `json:"user_id,omitempty"`
}

// LLMBalanceItem is the unified UI-safe balance + local usage snapshot for one LLM profile.
type LLMBalanceItem struct {
	ProfileID      int64    `json:"profile_id"`
	ProfileName    string   `json:"profile_name"`
	Format         string   `json:"format"`
	Model          string   `json:"model"`
	BaseURL        string   `json:"base_url,omitempty"`
	IsDefault      bool     `json:"is_default"`
	ProviderKind   string   `json:"provider_kind"`
	ProviderLabel  string   `json:"provider_label"`
	Status         string   `json:"status"` // "ok" | "unlimited" | "local_only" | "no_key" | "error"
	Source         string   `json:"source"` // "remote_api" | "local_budget" | "local_usage" | "none"
	Currency       string   `json:"currency"`
	Remaining      *float64 `json:"remaining,omitempty"`
	Total          *float64 `json:"total,omitempty"`
	Used           *float64 `json:"used,omitempty"`
	Unlimited      bool     `json:"unlimited,omitempty"`
	Note           string   `json:"note,omitempty"`
	Error          string   `json:"error,omitempty"`
	CheckedAt      string   `json:"checked_at"`
	LocalCalls     int      `json:"local_calls"`
	LocalInputTok  int      `json:"local_input_tokens"`
	LocalOutputTok int      `json:"local_output_tokens"`
	LocalCacheRead int      `json:"local_cache_read_tokens"`
	LocalCost      *float64 `json:"local_cost,omitempty"`
	ManualBudget   *float64 `json:"manual_budget,omitempty"`
	ManualCurrency string   `json:"manual_currency,omitempty"`
	BalanceURL     string   `json:"balance_url,omitempty"`
	AuthMode       string   `json:"auth_mode,omitempty"`
	UserID         string   `json:"user_id,omitempty"`
	HasAccessToken bool     `json:"has_access_token,omitempty"`
}

type cachedLLMBalance struct {
	item      LLMBalanceItem
	expiresAt time.Time
}

var llmBalanceCache = struct {
	sync.RWMutex
	entries map[int64]cachedLLMBalance
}{
	entries: map[int64]cachedLLMBalance{},
}

func invalidateLLMBalanceCache(profileID int64) {
	llmBalanceCache.Lock()
	defer llmBalanceCache.Unlock()
	if profileID <= 0 {
		clear(llmBalanceCache.entries)
		return
	}
	delete(llmBalanceCache.entries, profileID)
}

func (s *Server) loadLLMBalanceConfigs() map[int64]LLMBalanceConfig {
	out := map[int64]LLMBalanceConfig{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	raw, ok, err := s.m.pg.GetSetting(llmBalanceConfigSettingKey)
	if err != nil || !ok || strings.TrimSpace(raw) == "" {
		return out
	}
	var m map[string]LLMBalanceConfig
	if json.Unmarshal([]byte(raw), &m) != nil {
		return out
	}
	for k, v := range m {
		if id, err := strconv.ParseInt(k, 10, 64); err == nil && id > 0 {
			out[id] = v
		}
	}
	return out
}

func (s *Server) saveLLMBalanceConfigs(m map[int64]LLMBalanceConfig) error {
	if s == nil || s.m == nil || s.m.pg == nil {
		return fmt.Errorf("database not available")
	}
	rawMap := make(map[string]LLMBalanceConfig, len(m))
	for k, v := range m {
		rawMap[strconv.FormatInt(k, 10)] = v
	}
	b, err := json.Marshal(rawMap)
	if err != nil {
		return err
	}
	return s.m.pg.SetSetting(llmBalanceConfigSettingKey, string(b))
}

// GET /api/llm/balances?refresh=1
func (s *Server) pgListLLMBalances(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database not ready")
		return
	}
	forceRefresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")
	profiles, err := s.m.pg.ListProfiles()
	if err != nil {
		writeErr(w, 500, "load profiles: "+err.Error())
		return
	}
	usageMap := s.loadProfileUsageMap()
	cfgMap := s.loadLLMBalanceConfigs()

	items := make([]LLMBalanceItem, len(profiles))
	var wg sync.WaitGroup
	for i, p := range profiles {
		wg.Add(1)
		go func(idx int, prof *db.LLMProfile) {
			defer wg.Done()
			// Load decrypted profile key server-side only (never serialized out)
			full, err := s.m.pg.ProfileByID(prof.ID)
			if err != nil || full == nil {
				full = prof
			}
			items[idx] = s.queryProfileBalance(r.Context(), full, usageMap[full.Name], cfgMap[full.ID], forceRefresh)
		}(i, p)
	}
	wg.Wait()

	writeJSON(w, 200, map[string]any{
		"items":      items,
		"checked_at": time.Now().UTC().Format(time.RFC3339),
	})
}

// GET /api/llm/profiles/{id}/balance?refresh=1
func (s *Server) pgGetLLMBalance(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database not ready")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	prof, err := s.m.pg.ProfileByID(id)
	if err != nil || prof == nil {
		writeErr(w, 404, "profile not found")
		return
	}
	forceRefresh := r.URL.Query().Get("refresh") == "1" || strings.EqualFold(r.URL.Query().Get("refresh"), "true")
	usageMap := s.loadProfileUsageMap()
	cfgMap := s.loadLLMBalanceConfigs()
	item := s.queryProfileBalance(r.Context(), prof, usageMap[prof.Name], cfgMap[prof.ID], forceRefresh)
	writeJSON(w, 200, item)
}

// PUT /api/llm/profiles/{id}/balance-config
func (s *Server) pgSaveLLMBalanceConfig(w http.ResponseWriter, r *http.Request) {
	if s.m == nil || s.m.pg == nil {
		writeErr(w, 503, "database not ready")
		return
	}
	id, err := strconv.ParseInt(r.PathValue("id"), 10, 64)
	if err != nil || id <= 0 {
		writeErr(w, 400, "invalid profile id")
		return
	}
	prof, err := s.m.pg.ProfileByID(id)
	if err != nil || prof == nil {
		writeErr(w, 404, "profile not found")
		return
	}
	var req struct {
		ManualBudget     *float64 `json:"manual_budget"`
		ClearBudget      bool     `json:"clear_budget"`
		Currency         string   `json:"currency"`
		BalanceURL       string   `json:"balance_url"`
		AccessToken      string   `json:"access_token"`
		ClearAccessToken bool     `json:"clear_access_token"`
		AuthMode         string   `json:"auth_mode"`
		UserID           string   `json:"user_id"`
	}
	if err := decode(w, r, &req); err != nil {
		writeErr(w, 400, err.Error())
		return
	}
	cfgMap := s.loadLLMBalanceConfigs()
	cur := cfgMap[id]

	if req.ClearBudget {
		cur.ManualBudget = nil
	} else if req.ManualBudget != nil {
		if *req.ManualBudget < 0 || math.IsNaN(*req.ManualBudget) || math.IsInf(*req.ManualBudget, 0) {
			writeErr(w, 400, "manual_budget must be >= 0")
			return
		}
		v := round2(*req.ManualBudget)
		cur.ManualBudget = &v
	}

	cur.Currency = normalizeBalanceCurrency(req.Currency)
	cur.AuthMode = normalizeAuthMode(req.AuthMode)
	cur.UserID = strings.TrimSpace(req.UserID)

	bURL := strings.TrimSpace(req.BalanceURL)
	if bURL != "" {
		guard := newModelURLGuard(s)
		if _, err := guard.validateURL(r.Context(), bURL, "balance_url"); err != nil {
			writeErr(w, 400, "invalid balance_url: "+err.Error())
			return
		}
	}
	cur.BalanceURL = bURL

	if req.ClearAccessToken {
		cur.AccessToken = ""
	} else if tok := strings.TrimSpace(req.AccessToken); tok != "" {
		cur.AccessToken = tok
	}

	cfgMap[id] = cur
	if err := s.saveLLMBalanceConfigs(cfgMap); err != nil {
		writeErr(w, 500, "save balance config: "+err.Error())
		return
	}
	invalidateLLMBalanceCache(id)

	usageMap := s.loadProfileUsageMap()
	item := s.queryProfileBalance(r.Context(), prof, usageMap[prof.Name], cur, true)
	writeJSON(w, 200, item)
}

func (s *Server) loadProfileUsageMap() map[string]db.ProfileUsage {
	out := map[string]db.ProfileUsage{}
	if s == nil || s.m == nil || s.m.pg == nil {
		return out
	}
	rows, err := s.m.pg.UsageByProfile()
	if err != nil {
		return out
	}
	for _, u := range rows {
		out[u.ProfileName] = u
	}
	return out
}

func (s *Server) queryProfileBalance(ctx context.Context, p *db.LLMProfile, usage db.ProfileUsage, cfg LLMBalanceConfig, forceRefresh bool) LLMBalanceItem {
	if !forceRefresh {
		llmBalanceCache.RLock()
		c, ok := llmBalanceCache.entries[p.ID]
		llmBalanceCache.RUnlock()
		if ok && time.Now().Before(c.expiresAt) {
			// Always refresh live local token counters on cached response
			item := c.item
			applyLocalUsage(&item, usage, cfg)
			return item
		}
	}

	item := computeProfileBalance(ctx, s, p, usage, cfg)
	llmBalanceCache.Lock()
	llmBalanceCache.entries[p.ID] = cachedLLMBalance{
		item:      item,
		expiresAt: time.Now().Add(llmBalanceCacheTTL),
	}
	llmBalanceCache.Unlock()
	return item
}

func computeProfileBalance(ctx context.Context, s *Server, p *db.LLMProfile, usage db.ProfileUsage, cfg LLMBalanceConfig) LLMBalanceItem {
	kind, label, defaultCurrency, supportsKeyBalance := detectBalanceProvider(p)
	currency := normalizeBalanceCurrency(cfg.Currency)
	if currency == "" {
		currency = defaultCurrency
	}

	item := LLMBalanceItem{
		ProfileID:      p.ID,
		ProfileName:    p.Name,
		Format:         p.Format,
		Model:          p.Model,
		BaseURL:        p.BaseURL,
		IsDefault:      p.IsDefault,
		ProviderKind:   kind,
		ProviderLabel:  label,
		Currency:       currency,
		CheckedAt:      time.Now().UTC().Format(time.RFC3339),
		ManualBudget:   cfg.ManualBudget,
		ManualCurrency: cfg.Currency,
		BalanceURL:     cfg.BalanceURL,
		AuthMode:       normalizeAuthMode(cfg.AuthMode),
		UserID:         cfg.UserID,
		HasAccessToken: cfg.AccessToken != "",
	}
	applyLocalUsage(&item, usage, cfg)

	if kind == "ollama" {
		item.Status = "local_only"
		item.Source = "local_usage"
		item.Note = "本地 Ollama 免费推理，无云端计费余额"
		return item
	}

	effectiveToken := strings.TrimSpace(cfg.AccessToken)
	if effectiveToken == "" {
		effectiveToken = strings.TrimSpace(p.APIKey)
	}
	if effectiveToken == "" && cfg.BalanceURL == "" {
		item.Status = "no_key"
		item.Source = localSourceFor(cfg)
		item.Note = "未配置 API Key，无法查询远程余额"
		return item
	}

	// Build SSRF-guarded HTTP client reusing ARTEX's modelURLGuard
	client, guard, err := buildBalanceHTTPClient(ctx, s, p)
	if err != nil {
		applyLocalFallback(&item, usage, cfg, "余额查询连接校验未通过："+sanitizeBalanceErr(err, p.APIKey, cfg.AccessToken))
		return item
	}

	qCtx, cancel := context.WithTimeout(ctx, llmBalanceHTTPTimeout)
	defer cancel()

	// 1. Explicit custom BalanceURL or AccessToken takes highest priority
	if cfg.BalanceURL != "" || cfg.AccessToken != "" {
		targetURL := strings.TrimSpace(cfg.BalanceURL)
		if targetURL == "" {
			if origin := extractBaseOrigin(p.BaseURL); origin != "" {
				if kind == "tokenrhythm" {
					targetURL = origin + "/api/wallet/summary"
				} else {
					targetURL = origin + "/api/user/self"
				}
			}
		}
		if targetURL != "" {
			if rb, err := fetchCustomOrNewAPIBalance(qCtx, client, guard, targetURL, effectiveToken, cfg.AuthMode, cfg.UserID); err == nil {
				applyRemoteBalance(&item, rb, "实时接口")
				return item
			} else if cfg.BalanceURL != "" || cfg.AccessToken != "" {
				applyLocalFallback(&item, usage, cfg, "查额接口返回失败（"+sanitizeBalanceErr(err, p.APIKey, cfg.AccessToken)+"），已展示本地统计；请核对 URL 与 Cookie/Token 是否过期")
				return item
			}
		}
	}

	// 2. Official providers that do NOT expose key-level billing APIs -> clean local fallback
	if !supportsKeyBalance {
		applyLocalFallback(&item, usage, cfg, label+" 普通推理 Key 不开放账户余额查询；已展示本平台实测消耗，可点「余额配置」设预算自动扣减")
		return item
	}

	// 3. Built-in official & relay protocol queries
	var rb *remoteBalanceResult
	var qErr error
	origin := extractBaseOrigin(p.BaseURL)

	switch kind {
	case "tokenrhythm":
		if origin == "" {
			origin = "https://tokenrhythm.studio"
		}
		rb, qErr = fetchCustomOrNewAPIBalance(qCtx, client, guard, origin+"/api/wallet/summary", effectiveToken, cfg.AuthMode, cfg.UserID)
		if qErr != nil {
			applyLocalFallback(&item, usage, cfg, "机元律动 /api/wallet/summary 需使用网页看板登录态（Cookie 或 Token）；请点「余额配置」填入后即可查实时余额")
			return item
		}
	case "deepseek":
		if origin == "" {
			origin = "https://api.deepseek.com"
		}
		rb, qErr = fetchDeepSeekBalance(qCtx, client, guard, origin, effectiveToken)
	case "openrouter":
		if origin == "" {
			origin = "https://openrouter.ai"
		}
		rb, qErr = fetchOpenRouterBalance(qCtx, client, guard, origin, effectiveToken)
	case "moonshot":
		if origin == "" {
			origin = "https://api.moonshot.cn"
		}
		rb, qErr = fetchMoonshotBalance(qCtx, client, guard, origin, effectiveToken)
	case "siliconflow":
		if origin == "" {
			origin = "https://api.siliconflow.cn"
		}
		rb, qErr = fetchSiliconFlowBalance(qCtx, client, guard, origin, effectiveToken)
	default:
		// OpenAI-compatible relay stations (One-API / New-API / VoAPI / Veloera / custom)
		if origin == "" {
			applyLocalFallback(&item, usage, cfg, "未配置 Base URL，已展示本地统计")
			return item
		}
		rb, qErr = fetchRelayBalance(qCtx, client, guard, origin, effectiveToken, cfg.UserID)
	}

	if qErr == nil && rb != nil {
		applyRemoteBalance(&item, rb, "")
		return item
	}

	reason := sanitizeBalanceErr(qErr, p.APIKey, cfg.AccessToken)
	applyLocalFallback(&item, usage, cfg, fmt.Sprintf("该通道未开放 API Key 直查余额（%s）；已展示本平台消耗，可在「余额配置」填入中转站查额 URL/Token 或手动预算", reason))
	return item
}

type remoteBalanceResult struct {
	Currency  string
	Remaining *float64
	Total     *float64
	Used      *float64
	Unlimited bool
	Note      string
	Kind      string
}

func applyRemoteBalance(item *LLMBalanceItem, rb *remoteBalanceResult, notePrefix string) {
	item.Source = "remote_api"
	if rb.Currency != "" {
		item.Currency = rb.Currency
	}
	if rb.Kind != "" {
		item.ProviderKind = rb.Kind
	}
	item.Remaining = rb.Remaining
	item.Total = rb.Total
	item.Used = rb.Used
	item.Unlimited = rb.Unlimited
	if rb.Unlimited {
		item.Status = "unlimited"
	} else {
		item.Status = "ok"
	}
	if notePrefix != "" && rb.Note != "" {
		item.Note = notePrefix + " · " + rb.Note
	} else if rb.Note != "" {
		item.Note = rb.Note
	} else if notePrefix != "" {
		item.Note = notePrefix
	}
}

func applyLocalUsage(item *LLMBalanceItem, usage db.ProfileUsage, cfg LLMBalanceConfig) {
	item.LocalCalls = usage.Calls
	item.LocalInputTok = usage.InputTokens
	item.LocalOutputTok = usage.OutputTokens
	item.LocalCacheRead = usage.CacheReadTokens
	if usage.CostEur != nil {
		v := round4(*usage.CostEur)
		item.LocalCost = &v
	}
	if item.Source == "local_budget" && cfg.ManualBudget != nil {
		total := round2(*cfg.ManualBudget)
		used := 0.0
		if item.LocalCost != nil {
			used = *item.LocalCost
		}
		rem := round2(total - used)
		item.Total = &total
		item.Used = &used
		item.Remaining = &rem
	}
}

func applyLocalFallback(item *LLMBalanceItem, usage db.ProfileUsage, cfg LLMBalanceConfig, note string) {
	item.Status = "local_only"
	item.Note = note
	if cfg.ManualBudget != nil {
		item.Source = "local_budget"
		if c := normalizeBalanceCurrency(cfg.Currency); c != "" {
			item.Currency = c
		}
		total := round2(*cfg.ManualBudget)
		used := 0.0
		if usage.CostEur != nil {
			used = round4(*usage.CostEur)
		}
		rem := round2(total - used)
		item.Total = &total
		item.Used = &used
		item.Remaining = &rem
	} else {
		item.Source = "local_usage"
	}
}

func localSourceFor(cfg LLMBalanceConfig) string {
	if cfg.ManualBudget != nil {
		return "local_budget"
	}
	return "local_usage"
}

func detectBalanceProvider(p *db.LLMProfile) (kind, label, currency string, supportsKeyBalance bool) {
	if p.Format == "ollama" {
		return "ollama", "Ollama 本地模型", "USD", false
	}
	if p.Format == "bedrock-gateway" {
		return "bedrock", "AWS Bedrock 网关", "USD", false
	}
	base := strings.ToLower(strings.TrimSpace(p.BaseURL))
	host := ""
	if u, err := url.Parse(base); err == nil {
		host = strings.ToLower(u.Hostname())
	}

	switch {
	case host == "tokenrhythm.studio" || strings.HasSuffix(host, ".tokenrhythm.studio"):
		return "tokenrhythm", "机元律动 (TokenRhythm)", "CNY", true
	case host == "api.deepseek.com" || strings.HasSuffix(host, ".deepseek.com"):
		return "deepseek", "DeepSeek 官方", "CNY", true
	case host == "openrouter.ai" || strings.HasSuffix(host, ".openrouter.ai"):
		return "openrouter", "OpenRouter 官方", "USD", true
	case host == "api.moonshot.cn" || host == "api.moonshot.ai" || strings.HasSuffix(host, ".moonshot.cn"):
		return "moonshot", "Moonshot / Kimi 官方", "CNY", true
	case host == "api.siliconflow.cn" || strings.HasSuffix(host, ".siliconflow.cn"):
		return "siliconflow", "SiliconFlow 硅基流动", "CNY", true
	case host == "api.openai.com" || (host == "" && (p.Format == "openai" || p.Format == "openai-responses")):
		return "openai_official", "OpenAI 官方", "USD", false
	case host == "api.anthropic.com" || (host == "" && p.Format == "anthropic"):
		return "anthropic_official", "Anthropic 官方", "USD", false
	case host == "generativelanguage.googleapis.com":
		return "gemini_official", "Google Gemini 官方", "USD", false
	case strings.Contains(host, "dashscope.aliyuncs.com"):
		return "dashscope_official", "阿里云百炼官方", "CNY", false
	case strings.Contains(host, "volces.com") || strings.Contains(host, "volcengine.com"):
		return "ark_official", "火山方舟官方", "CNY", false
	default:
		return "custom_relay", "中转站 / 兼容网关", "USD", true
	}
}

func extractBaseOrigin(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	return u.Scheme + "://" + u.Host
}

func buildBalanceHTTPClient(ctx context.Context, s *Server, p *db.LLMProfile) (*http.Client, *modelURLGuard, error) {
	if s == nil {
		return &http.Client{Timeout: llmBalanceHTTPTimeout}, nil, nil
	}
	guard := newModelURLGuard(s)
	var proxyURL *url.URL
	if rawProxy := strings.TrimSpace(p.Proxy); rawProxy != "" {
		pu, err := guard.validateURL(ctx, rawProxy, "proxy")
		if err != nil {
			return nil, nil, err
		}
		proxyURL = pu
	}
	tr := s.modelTransport(guard, proxyURL)
	return &http.Client{
		Transport:     tr,
		Timeout:       llmBalanceHTTPTimeout,
		CheckRedirect: sameOriginModelRedirects{guard: guard}.CheckRedirect,
	}, guard, nil
}

func balanceGETJSON(ctx context.Context, client *http.Client, guard *modelURLGuard, rawURL, token, authMode, userID string) (int, []byte, error) {
	if guard != nil {
		if _, err := guard.validateURL(ctx, rawURL, "endpoint"); err != nil {
			return 0, nil, err
		}
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return 0, nil, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36")
	applyBalanceAuthHeader(req, token, authMode)
	if userID != "" {
		req.Header.Set("New-Api-User", userID)
		req.Header.Set("Rix-Api-User", userID)
		req.Header.Set("Veloera-User", userID)
	}
	resp, err := client.Do(req)
	if err != nil {
		return 0, nil, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, llmBalanceMaxBodyBytes))
	if err != nil {
		return resp.StatusCode, nil, err
	}
	return resp.StatusCode, body, nil
}

func normalizeAuthMode(raw string) string {
	switch strings.ToLower(strings.TrimSpace(raw)) {
	case "cookie":
		return "cookie"
	case "bearer":
		return "bearer"
	default:
		return "auto"
	}
}

func applyBalanceAuthHeader(req *http.Request, rawToken, authMode string) {
	tok := strings.TrimSpace(rawToken)
	if tok == "" {
		return
	}
	mode := normalizeAuthMode(authMode)
	lower := strings.ToLower(tok)

	if mode == "cookie" {
		if strings.HasPrefix(lower, "cookie:") {
			tok = strings.TrimSpace(tok[len("cookie:"):])
		}
		if tok != "" {
			req.Header.Set("Cookie", tok)
		}
		return
	}
	if mode == "bearer" {
		if strings.HasPrefix(lower, "authorization:") {
			tok = strings.TrimSpace(tok[len("authorization:"):])
			lower = strings.ToLower(tok)
		}
		if strings.HasPrefix(lower, "bearer ") {
			req.Header.Set("Authorization", tok)
		} else {
			req.Header.Set("Authorization", "Bearer "+tok)
		}
		return
	}

	// Auto mode: detect Cookie vs Authorization header cleanly
	if strings.HasPrefix(lower, "cookie:") {
		req.Header.Set("Cookie", strings.TrimSpace(tok[len("cookie:"):]))
		return
	}
	if strings.HasPrefix(lower, "authorization:") {
		req.Header.Set("Authorization", strings.TrimSpace(tok[len("authorization:"):]))
		return
	}
	if strings.HasPrefix(lower, "bearer ") {
		req.Header.Set("Authorization", tok)
		return
	}
	// Heuristic: cookie pairs look like "name=value" or "a=1; b=2" and do not start with sk- or JWT eyJ
	if strings.Contains(tok, "=") && !strings.HasPrefix(lower, "sk-") && !strings.HasPrefix(tok, "eyJ") {
		req.Header.Set("Cookie", tok)
		return
	}
	req.Header.Set("Authorization", "Bearer "+tok)
}

// ── Provider 1: DeepSeek Official (GET /user/balance) ─────────────────────────

func fetchDeepSeekBalance(ctx context.Context, client *http.Client, guard *modelURLGuard, origin, key string) (*remoteBalanceResult, error) {
	st, body, err := balanceGETJSON(ctx, client, guard, origin+"/user/balance", key, "bearer", "")
	if err != nil {
		return nil, err
	}
	if st != 200 {
		return nil, fmt.Errorf("HTTP %d", st)
	}
	var payload struct {
		IsAvailable  bool `json:"is_available"`
		BalanceInfos []struct {
			Currency        string `json:"currency"`
			TotalBalance    string `json:"total_balance"`
			GrantedBalance  string `json:"granted_balance"`
			ToppedUpBalance string `json:"topped_up_balance"`
		} `json:"balance_infos"`
	}
	if err := json.Unmarshal(body, &payload); err != nil || len(payload.BalanceInfos) == 0 {
		return nil, fmt.Errorf("unexpected balance payload")
	}
	chosen := payload.BalanceInfos[0]
	for _, info := range payload.BalanceInfos {
		if strings.EqualFold(info.Currency, "CNY") {
			chosen = info
			break
		}
	}
	rem, err := strconv.ParseFloat(strings.TrimSpace(chosen.TotalBalance), 64)
	if err != nil {
		return nil, fmt.Errorf("invalid balance number")
	}
	rem = round2(rem)
	note := fmt.Sprintf("充值 %s / 赠送 %s", chosen.ToppedUpBalance, chosen.GrantedBalance)
	if !payload.IsAvailable {
		note = "余额不可用 · " + note
	}
	return &remoteBalanceResult{
		Currency:  normalizeBalanceCurrency(chosen.Currency),
		Remaining: &rem,
		Note:      note,
		Kind:      "deepseek",
	}, nil
}

// ── Provider 2: OpenRouter Official (GET /api/v1/credits) ─────────────────────

func fetchOpenRouterBalance(ctx context.Context, client *http.Client, guard *modelURLGuard, origin, key string) (*remoteBalanceResult, error) {
	st, body, err := balanceGETJSON(ctx, client, guard, origin+"/api/v1/credits", key, "bearer", "")
	if err == nil && st == 200 {
		var payload struct {
			Data struct {
				TotalCredits float64 `json:"total_credits"`
				TotalUsage   float64 `json:"total_usage"`
			} `json:"data"`
		}
		if json.Unmarshal(body, &payload) == nil && (payload.Data.TotalCredits > 0 || payload.Data.TotalUsage > 0) {
			tot := round4(payload.Data.TotalCredits)
			used := round4(payload.Data.TotalUsage)
			rem := round4(tot - used)
			return &remoteBalanceResult{
				Currency:  "USD",
				Total:     &tot,
				Used:      &used,
				Remaining: &rem,
				Kind:      "openrouter",
			}, nil
		}
	}
	// Fallback: /api/v1/auth/key (returns key-level limit_remaining)
	st2, body2, err2 := balanceGETJSON(ctx, client, guard, origin+"/api/v1/auth/key", key, "bearer", "")
	if err2 != nil {
		return nil, err2
	}
	if st2 != 200 {
		return nil, fmt.Errorf("HTTP %d", st2)
	}
	var keyResp struct {
		Data struct {
			Limit          *float64 `json:"limit"`
			LimitRemaining *float64 `json:"limit_remaining"`
			Usage          float64  `json:"usage"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body2, &keyResp); err != nil {
		return nil, fmt.Errorf("invalid openrouter key response")
	}
	used := round4(keyResp.Data.Usage)
	res := &remoteBalanceResult{Currency: "USD", Used: &used, Kind: "openrouter"}
	if keyResp.Data.Limit != nil {
		tot := round4(*keyResp.Data.Limit)
		res.Total = &tot
	}
	if keyResp.Data.LimitRemaining != nil {
		rem := round4(*keyResp.Data.LimitRemaining)
		res.Remaining = &rem
	} else if keyResp.Data.Limit == nil {
		res.Unlimited = true
		res.Note = "Key 无单独上限（按账户余额计费）"
	}
	return res, nil
}

// ── Provider 3: Moonshot / Kimi Official (GET /v1/users/me/balance) ───────────

func fetchMoonshotBalance(ctx context.Context, client *http.Client, guard *modelURLGuard, origin, key string) (*remoteBalanceResult, error) {
	st, body, err := balanceGETJSON(ctx, client, guard, origin+"/v1/users/me/balance", key, "bearer", "")
	if err != nil {
		return nil, err
	}
	if st != 200 {
		return nil, fmt.Errorf("HTTP %d", st)
	}
	var payload struct {
		Data struct {
			AvailableBalance float64 `json:"available_balance"`
			VoucherBalance   float64 `json:"voucher_balance"`
			CashBalance      float64 `json:"cash_balance"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("invalid moonshot payload")
	}
	rem := round2(payload.Data.AvailableBalance)
	return &remoteBalanceResult{
		Currency:  "CNY",
		Remaining: &rem,
		Note:      fmt.Sprintf("现金 %.2f / 代金券 %.2f", payload.Data.CashBalance, payload.Data.VoucherBalance),
		Kind:      "moonshot",
	}, nil
}

// ── Provider 4: SiliconFlow Official (GET /v1/user/info) ──────────────────────

func fetchSiliconFlowBalance(ctx context.Context, client *http.Client, guard *modelURLGuard, origin, key string) (*remoteBalanceResult, error) {
	st, body, err := balanceGETJSON(ctx, client, guard, origin+"/v1/user/info", key, "bearer", "")
	if err != nil {
		return nil, err
	}
	if st != 200 {
		return nil, fmt.Errorf("HTTP %d", st)
	}
	var payload struct {
		Data struct {
			TotalBalance  string `json:"totalBalance"`
			Balance       string `json:"balance"`
			ChargeBalance string `json:"chargeBalance"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		return nil, fmt.Errorf("invalid siliconflow payload")
	}
	rawBal := strings.TrimSpace(payload.Data.TotalBalance)
	if rawBal == "" {
		rawBal = strings.TrimSpace(payload.Data.Balance)
	}
	rem, err := strconv.ParseFloat(rawBal, 64)
	if err != nil {
		return nil, fmt.Errorf("missing totalBalance")
	}
	rem = round2(rem)
	return &remoteBalanceResult{
		Currency:  "CNY",
		Remaining: &rem,
		Note:      fmt.Sprintf("充值余额 %s / 赠送余额 %s", payload.Data.ChargeBalance, payload.Data.Balance),
		Kind:      "siliconflow",
	}, nil
}

// ── Provider 5: OpenAI-Compatible Relays (One-API / New-API / VoAPI / Veloera) ─

func fetchRelayBalance(ctx context.Context, client *http.Client, guard *modelURLGuard, origin, key, userID string) (*remoteBalanceResult, error) {
	// 1. Standard One-API / New-API billing: /v1/dashboard/billing/subscription + /usage
	if rb, err := fetchOneAPIBillingPair(ctx, client, guard, origin+"/v1/dashboard/billing", key, userID); err == nil {
		return rb, nil
	}
	// 2. Prefixless variant: /dashboard/billing/subscription + /usage
	if rb, err := fetchOneAPIBillingPair(ctx, client, guard, origin+"/dashboard/billing", key, userID); err == nil {
		return rb, nil
	}
	// 3. Classic credit_grants endpoint
	if rb, err := fetchCustomOrNewAPIBalance(ctx, client, guard, origin+"/v1/dashboard/billing/credit_grants", key, "bearer", userID); err == nil {
		return rb, nil
	}
	// 4. New-API / One-API token usage endpoint: /api/usage/token
	if rb, err := fetchCustomOrNewAPIBalance(ctx, client, guard, origin+"/api/usage/token", key, "bearer", userID); err == nil {
		return rb, nil
	}
	return nil, fmt.Errorf("未匹配到公开查额接口")
}

func fetchOneAPIBillingPair(ctx context.Context, client *http.Client, guard *modelURLGuard, billingBase, key, userID string) (*remoteBalanceResult, error) {
	st, body, err := balanceGETJSON(ctx, client, guard, billingBase+"/subscription", key, "bearer", userID)
	if err != nil {
		return nil, err
	}
	if st != 200 {
		return nil, fmt.Errorf("HTTP %d", st)
	}
	var sub struct {
		HardLimitUSD       float64 `json:"hard_limit_usd"`
		SystemHardLimitUSD float64 `json:"system_hard_limit_usd"`
		SoftLimitUSD       float64 `json:"soft_limit_usd"`
		AccessUntil        int64   `json:"access_until"`
		UnlimitedQuota     bool    `json:"unlimited_quota"`
	}
	if err := json.Unmarshal(body, &sub); err != nil {
		return nil, err
	}
	limit := sub.HardLimitUSD
	if limit <= 0 {
		limit = sub.SystemHardLimitUSD
	}
	if limit <= 0 && !sub.UnlimitedQuota {
		return nil, fmt.Errorf("no limit in subscription")
	}

	now := time.Now().UTC()
	startDate := now.AddDate(0, 0, -99).Format("2006-01-02")
	endDate := now.AddDate(0, 0, 1).Format("2006-01-02")
	usedUSD := 0.0
	if stU, bodyU, errU := balanceGETJSON(ctx, client, guard, fmt.Sprintf("%s/usage?start_date=%s&end_date=%s", billingBase, startDate, endDate), key, "bearer", userID); errU == nil && stU == 200 {
		var u struct {
			TotalUsage float64 `json:"total_usage"` // in USD cents
		}
		if json.Unmarshal(bodyU, &u) == nil && u.TotalUsage >= 0 {
			usedUSD = round4(u.TotalUsage / 100.0)
		}
	}

	if sub.UnlimitedQuota || limit >= 1e8 {
		return &remoteBalanceResult{
			Currency:  "USD",
			Used:      &usedUSD,
			Unlimited: true,
			Note:      "中转站无限额度令牌",
			Kind:      "oneapi_billing",
		}, nil
	}

	tot := round4(limit)
	rem := round4(limit - usedUSD)
	if rem < 0 {
		rem = 0
	}
	return &remoteBalanceResult{
		Currency:  "USD",
		Total:     &tot,
		Used:      &usedUSD,
		Remaining: &rem,
		Kind:      "oneapi_billing",
	}, nil
}

// fetchCustomOrNewAPIBalance parses common custom relay, TokenRhythm /api/wallet/summary,
// credit_grants, /api/usage/token, and New-API/One-API /api/user/self responses.
func fetchCustomOrNewAPIBalance(ctx context.Context, client *http.Client, guard *modelURLGuard, targetURL, token, authMode, userID string) (*remoteBalanceResult, error) {
	st, body, err := balanceGETJSON(ctx, client, guard, targetURL, token, authMode, userID)
	if err != nil {
		return nil, err
	}
	if st != 200 {
		return nil, fmt.Errorf("HTTP %d", st)
	}
	return parseFlexibleBalanceJSON(body)
}

func parseFlexibleBalanceJSON(body []byte) (*remoteBalanceResult, error) {
	var root map[string]any
	if err := json.Unmarshal(body, &root); err != nil {
		return nil, fmt.Errorf("non-JSON response")
	}
	// Unwrap {"data": {...}} wrapper if present
	obj := root
	if inner, ok := root["data"].(map[string]any); ok {
		obj = inner
	}

	// Case 0: TokenRhythm /api/wallet/summary -> availableBalanceCny / rechargeBalanceCny / giftAvailableCny
	if cnyAvail, ok := jsonFloat(obj, "availableBalanceCny", "available_balance_cny"); ok {
		rem := round4(cnyAvail)
		var parts []string
		if rec, okR := jsonFloat(obj, "rechargeBalanceCny", "recharge_balance_cny"); okR {
			parts = append(parts, fmt.Sprintf("充值 ¥%.2f", rec))
		}
		if gift, okG := jsonFloat(obj, "giftAvailableCny", "gift_available_cny"); okG {
			parts = append(parts, fmt.Sprintf("赠送 ¥%.2f", gift))
		}
		if debt, okD := jsonFloat(obj, "debtBalanceCny", "debt_balance_cny"); okD && debt > 0 {
			parts = append(parts, fmt.Sprintf("欠费 ¥%.2f", debt))
		}
		return &remoteBalanceResult{
			Currency:  "CNY",
			Remaining: &rem,
			Note:      strings.Join(parts, " / "),
			Kind:      "tokenrhythm",
		}, nil
	}
	if usdAvail, ok := jsonFloat(obj, "availableBalanceUsd", "available_balance_usd"); ok {
		rem := round4(usdAvail)
		return &remoteBalanceResult{Currency: "USD", Remaining: &rem, Kind: "custom_relay"}, nil
	}

	// Case A: New-API / One-API /api/user/self -> quota + used_quota (500000 = $1)
	if q, okQ := jsonFloat(obj, "quota"); okQ {
		usedQ, _ := jsonFloat(obj, "used_quota")
		rem := round4(q / oneAPIQuotaPerUSD)
		used := round4(usedQ / oneAPIQuotaPerUSD)
		tot := round4(rem + used)
		if unlim, okU := obj["unlimited_quota"].(bool); okU && unlim {
			return &remoteBalanceResult{Currency: "USD", Used: &used, Unlimited: true, Kind: "newapi_user", Note: "账户无限额度"}, nil
		}
		return &remoteBalanceResult{Currency: "USD", Remaining: &rem, Used: &used, Total: &tot, Kind: "newapi_user"}, nil
	}

	// Case B: New-API /api/usage/token -> total_available / total_granted / total_used (500000 = $1 or USD)
	if avail, okA := jsonFloat(obj, "total_available"); okA {
		granted, hasG := jsonFloat(obj, "total_granted")
		used, hasU := jsonFloat(obj, "total_used")
		scale := 1.0
		// Heuristic: One-API/New-API token quota uses 500,000 units per USD
		if avail > 10000 || granted > 10000 || used > 10000 {
			scale = oneAPIQuotaPerUSD
		}
		if unlim, okU := obj["unlimited_quota"].(bool); okU && unlim {
			uVal := round4(used / scale)
			return &remoteBalanceResult{Currency: "USD", Used: &uVal, Unlimited: true, Kind: "oneapi_billing", Note: "无限额度令牌"}, nil
		}
		rem := round4(avail / scale)
		res := &remoteBalanceResult{Currency: "USD", Remaining: &rem, Kind: "oneapi_billing"}
		if hasG {
			tVal := round4(granted / scale)
			res.Total = &tVal
		}
		if hasU {
			uVal := round4(used / scale)
			res.Used = &uVal
		}
		return res, nil
	}

	// Case C: Generic balance fields (remaining_usd / available_balance / total_balance / totalBalance / balance / remaining)
	currency := "USD"
	if c, ok := obj["currency"].(string); ok && c != "" {
		currency = normalizeBalanceCurrency(c)
	}
	for _, key := range []string{"remaining_usd", "remaining", "availableBalance", "available_balance", "total_balance", "totalBalance", "balance", "credits"} {
		if val, ok := jsonFloat(obj, key); ok {
			rem := round4(val)
			res := &remoteBalanceResult{Currency: currency, Remaining: &rem, Kind: "custom_relay"}
			if tot, okT := jsonFloat(obj, "total", "total_credits", "hard_limit_usd"); okT {
				tVal := round4(tot)
				res.Total = &tVal
			}
			if used, okU := jsonFloat(obj, "used", "total_usage", "used_usd"); okU {
				uVal := round4(used)
				res.Used = &uVal
			}
			return res, nil
		}
	}
	return nil, fmt.Errorf("未在响应中识别到余额字段")
}

func jsonFloat(m map[string]any, keys ...string) (float64, bool) {
	for _, k := range keys {
		raw, ok := m[k]
		if !ok || raw == nil {
			continue
		}
		switch v := raw.(type) {
		case float64:
			return v, true
		case string:
			if f, err := strconv.ParseFloat(strings.TrimSpace(v), 64); err == nil {
				return f, true
			}
		}
	}
	return 0, false
}

func normalizeBalanceCurrency(raw string) string {
	switch strings.ToUpper(strings.TrimSpace(raw)) {
	case "CNY", "RMB", "¥":
		return "CNY"
	case "EUR", "€":
		return "EUR"
	case "USD", "$":
		return "USD"
	default:
		return ""
	}
}

func sanitizeBalanceErr(err error, secrets ...string) string {
	if err == nil {
		return ""
	}
	msg := err.Error()
	for _, sec := range secrets {
		sec = strings.TrimSpace(sec)
		if len(sec) >= 6 {
			msg = strings.ReplaceAll(msg, sec, "***")
		}
	}
	if len(msg) > 120 {
		msg = msg[:120] + "…"
	}
	return msg
}

func round2(v float64) float64 { return math.Round(v*100) / 100 }
func round4(v float64) float64 { return math.Round(v*10000) / 10000 }
