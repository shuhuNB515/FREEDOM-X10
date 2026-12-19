package agent

import "testing"

func TestClassifyFetchBlock(t *testing.T) {
	tests := []struct {
		name   string
		status int
		body   string
		want   FetchBlockClass
	}{
		{"normal_200", 200, `{"code":0,"data":[]}`, BlockNone},
		{"app_json_403", 403, `{"code":403,"msg":"无权限访问该资源"}`, BlockApp403},
		{"plain_403", 403, `Forbidden`, BlockApp403},
		{"http_429", 429, `too many requests`, BlockRateLimited},
		{"http_428", 428, `precondition required`, BlockRateLimited},
		{"text_ratelimit_403", 403, `<html><body>请求过于频繁，请稍后再试</body></html>`, BlockRateLimited},
		{"safeline_waf", 468, `<html>SafeLine 雷池 WAF</html>`, BlockWAF},
		{"baota_waf", 403, `<html><title>宝塔防火墙</title>您的请求已被拦截</html>`, BlockWAF},
		{"aliyun_waf", 405, `<html>阿里云 WAF - 疑似攻击</html>`, BlockWAF},
		{"cloudflare_challenge", 403, `<html>Just a moment... cf-turnstile</html>`, BlockChallenge},
		{"cn_captcha", 200, `<div>请完成人机验证后继续访问</div>`, BlockChallenge},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := ClassifyFetchBlock(tc.status, tc.body); got != tc.want {
				t.Fatalf("ClassifyFetchBlock(%d, %q) = %q, want %q", tc.status, tc.body, got, tc.want)
			}
		})
	}
}

func TestParseHTTPStatusAndRetryAfter(t *testing.T) {
	out := "HTTP/1.1 429 Too Many Requests\nRetry-After: 30\n\nToo Many Requests"
	if got := ParseHTTPStatusFromOutput(out); got != 429 {
		t.Fatalf("status = %d, want 429", got)
	}
	if got := ExtractRetryAfterHint(out); got != "30" {
		t.Fatalf("retry-after = %q, want 30", got)
	}
	out2 := "Status: 403\n{\"msg\":\"forbidden\"}"
	if got := ParseHTTPStatusFromOutput(out2); got != 403 {
		t.Fatalf("status = %d, want 403", got)
	}
	if got := ParseHTTPStatusFromOutput("no status here"); got != 0 {
		t.Fatalf("status = %d, want 0", got)
	}
}
