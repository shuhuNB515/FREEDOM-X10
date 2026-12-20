package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/Autumn-27/artex/db"
)

func TestLLMBalanceProvidersAndFallbacks(t *testing.T) {
	// 1. Mock DeepSeek /user/balance
	t.Run("DeepSeekOfficial", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/user/balance" || r.Header.Get("Authorization") != "Bearer sk-ds-secret" {
				w.WriteHeader(401)
				return
			}
			_ = json.NewEncoder(w).Encode(map[string]any{
				"is_available": true,
				"balance_infos": []map[string]string{
					{"currency": "CNY", "total_balance": "128.50", "granted_balance": "10.00", "topped_up_balance": "118.50"},
				},
			})
		}))
		defer srv.Close()

		rb, err := fetchDeepSeekBalance(context.Background(), srv.Client(), nil, srv.URL, "sk-ds-secret")
		if err != nil {
			t.Fatalf("fetchDeepSeekBalance failed: %v", err)
		}
		if rb.Currency != "CNY" || rb.Remaining == nil || *rb.Remaining != 128.50 {
			t.Fatalf("unexpected deepseek result: %+v", rb)
		}
	})

	// 2. Mock OpenRouter /api/v1/credits
	t.Run("OpenRouterOfficial", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/api/v1/credits" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]float64{"total_credits": 50.0, "total_usage": 12.25},
				})
				return
			}
			w.WriteHeader(404)
		}))
		defer srv.Close()

		rb, err := fetchOpenRouterBalance(context.Background(), srv.Client(), nil, srv.URL, "sk-or-secret")
		if err != nil {
			t.Fatalf("fetchOpenRouterBalance failed: %v", err)
		}
		if rb.Currency != "USD" || rb.Remaining == nil || *rb.Remaining != 37.75 || *rb.Total != 50.0 {
			t.Fatalf("unexpected openrouter result: %+v", rb)
		}
	})

	// 3. Mock Moonshot /v1/users/me/balance
	t.Run("MoonshotOfficial", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/users/me/balance" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]float64{"available_balance": 66.8, "cash_balance": 50.0, "voucher_balance": 16.8},
				})
				return
			}
			w.WriteHeader(404)
		}))
		defer srv.Close()

		rb, err := fetchMoonshotBalance(context.Background(), srv.Client(), nil, srv.URL, "sk-ms-secret")
		if err != nil {
			t.Fatalf("fetchMoonshotBalance failed: %v", err)
		}
		if rb.Currency != "CNY" || rb.Remaining == nil || *rb.Remaining != 66.8 {
			t.Fatalf("unexpected moonshot result: %+v", rb)
		}
	})

	// 4. Mock SiliconFlow /v1/user/info
	t.Run("SiliconFlowOfficial", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path == "/v1/user/info" {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"data": map[string]string{"totalBalance": "42.30", "balance": "12.30", "chargeBalance": "30.00"},
				})
				return
			}
			w.WriteHeader(404)
		}))
		defer srv.Close()

		rb, err := fetchSiliconFlowBalance(context.Background(), srv.Client(), nil, srv.URL, "sk-sf-secret")
		if err != nil {
			t.Fatalf("fetchSiliconFlowBalance failed: %v", err)
		}
		if rb.Currency != "CNY" || rb.Remaining == nil || *rb.Remaining != 42.30 {
			t.Fatalf("unexpected siliconflow result: %+v", rb)
		}
	})

	// 5. Mock One-API / New-API Relay (/v1/dashboard/billing/subscription + /usage)
	t.Run("OneAPIRelayBilling", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/v1/dashboard/billing/subscription":
				_ = json.NewEncoder(w).Encode(map[string]any{"hard_limit_usd": 100.0})
			case "/v1/dashboard/billing/usage":
				_ = json.NewEncoder(w).Encode(map[string]any{"total_usage": 2450.0}) // 24.50 USD in cents
			default:
				w.WriteHeader(404)
			}
		}))
		defer srv.Close()

		rb, err := fetchRelayBalance(context.Background(), srv.Client(), nil, srv.URL, "sk-relay-secret", "")
		if err != nil {
			t.Fatalf("fetchRelayBalance failed: %v", err)
		}
		if rb.Remaining == nil || *rb.Remaining != 75.5 || *rb.Used != 24.5 || *rb.Total != 100.0 {
			t.Fatalf("unexpected relay result: %+v", rb)
		}
	})

	// 6. Flexible Parser: New-API /api/user/self (quota / 500000) + /api/usage/token
	t.Run("NewAPIUserSelfAndTokenUsage", func(t *testing.T) {
		rb, err := parseFlexibleBalanceJSON([]byte(`{"success":true,"data":{"quota":25000000,"used_quota":5000000}}`))
		if err != nil {
			t.Fatalf("parseFlexibleBalanceJSON /api/user/self failed: %v", err)
		}
		if rb.Remaining == nil || *rb.Remaining != 50.0 || *rb.Used != 10.0 || *rb.Total != 60.0 {
			t.Fatalf("unexpected newapi user result: %+v", rb)
		}

		rb2, err := parseFlexibleBalanceJSON([]byte(`{"code":true,"data":{"total_granted":10000000,"total_used":2500000,"total_available":7500000}}`))
		if err != nil {
			t.Fatalf("parseFlexibleBalanceJSON /api/usage/token failed: %v", err)
		}
		if rb2.Remaining == nil || *rb2.Remaining != 15.0 || *rb2.Used != 5.0 || *rb2.Total != 20.0 {
			t.Fatalf("unexpected token usage result: %+v", rb2)
		}
	})

	// 7. Official OpenAI/Anthropic without key-level API -> Local Budget deduction
	t.Run("OfficialProviderLocalBudget", func(t *testing.T) {
		budget := 100.0
		cost := 18.25
		item := computeProfileBalance(context.Background(), nil, &db.LLMProfile{
			ID:      99,
			Name:    "openai-prod",
			Format:  "openai",
			BaseURL: "https://api.openai.com/v1",
			Model:   "gpt-5",
			APIKey:  "sk-openai-secret-123456",
		}, db.ProfileUsage{
			ProfileName:  "openai-prod",
			Calls:        42,
			InputTokens:  500000,
			OutputTokens: 80000,
			CostEur:      &cost,
		}, LLMBalanceConfig{
			ManualBudget: &budget,
			Currency:     "USD",
		})
		if item.Status != "local_only" || item.Source != "local_budget" {
			t.Fatalf("expected local_budget fallback, got status=%s source=%s", item.Status, item.Source)
		}
		if item.Remaining == nil || *item.Remaining != 81.75 || item.LocalCalls != 42 {
			t.Fatalf("unexpected budget math: %+v", item)
		}
	})

	// 8. Secret redaction in error sanitization
	t.Run("SecretRedaction", func(t *testing.T) {
		sec := "sk-super-secret-token-999"
		got := sanitizeBalanceErr(errors.New("upstream rejected "+sec+" on host"), sec)
		if strings.Contains(got, sec) || !strings.Contains(got, "***") {
			t.Fatalf("secret was not redacted: %q", got)
		}
	})

	// 9. TokenRhythm /api/wallet/summary with Cookie auth
	t.Run("TokenRhythmWalletSummaryCookie", func(t *testing.T) {
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			if r.URL.Path != "/api/wallet/summary" || !strings.Contains(r.Header.Get("Cookie"), "tr_session=demo_sess") {
				w.WriteHeader(401)
				return
			}
			_, _ = w.Write([]byte(`{"code":0,"message":"ok","data":{"currency":"CNY","availableBalanceCny":"12.30407690","giftAvailableCny":"2.30407690","rechargeBalanceCny":"10.00000000","debtBalanceCny":"0.00000000"}}`))
		}))
		defer srv.Close()

		rb, err := fetchCustomOrNewAPIBalance(context.Background(), srv.Client(), nil, srv.URL+"/api/wallet/summary", "tr_session=demo_sess", "auto", "")
		if err != nil {
			t.Fatalf("TokenRhythm wallet summary failed: %v", err)
		}
		if rb.Currency != "CNY" || rb.Remaining == nil || *rb.Remaining != 12.3041 || !strings.Contains(rb.Note, "充值 ¥10.00") || !strings.Contains(rb.Note, "赠送 ¥2.30") {
			t.Fatalf("unexpected TokenRhythm result: %+v", rb)
		}
	})

	// 10. Verify ServeMux registers all routes cleanly without pattern conflicts
	t.Run("RoutesRegisterCleanly", func(t *testing.T) {
		s := &Server{}
		if s.apiRoutes() == nil {
			t.Fatal("apiRoutes returned nil")
		}
	})
}
