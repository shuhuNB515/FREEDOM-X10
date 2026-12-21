package agent

import (
	"regexp"
	"strconv"
	"strings"
)

// FetchBlockClass classifies an HTTP response observed by WebFetch so the agent
// and circuit breaker can distinguish normal application denials from WAF/rate
// limits and human-verification challenges. It does not perform evasion.
type FetchBlockClass string

const (
	BlockNone        FetchBlockClass = ""
	BlockApp403      FetchBlockClass = "app_403"
	BlockRateLimited FetchBlockClass = "rate_limited_429"
	BlockWAF         FetchBlockClass = "waf_block"
	BlockChallenge   FetchBlockClass = "captcha_challenge"
)

var (
	reFlattenedHTTPStatus = regexp.MustCompile(`(?im)(?:^|\n)\s*(?:HTTP(?:/[12](?:\.\d)?)?\s+|status(?:\s+code)?\s*[:=]\s*)([1-5]\d{2})\b`)
	reRetryAfter          = regexp.MustCompile(`(?im)(?:^|\n)\s*retry-after\s*:\s*([^\r\n]+)`)
	reJSONPayload         = regexp.MustCompile(`^\s*[\{\[]`)
)

// challengeMarkers identify anti-bot/CAPTCHA/human-verification gates where
// automated requests should stop and hand off to an authorized operator browser.
var challengeMarkers = []string{
	"cf-turnstile",
	"challenges.cloudflare.com",
	"just a moment...",
	"attention required! | cloudflare",
	"verify you are human",
	"checking your browser",
	"g-recaptcha",
	"hcaptcha",
	"geetest",
	"请完成人机验证",
	"请进行安全验证",
	"滑动验证",
	"点击验证",
	"人机验证",
}

// wafMarkers identify defensive WAF or edge-firewall block pages (as opposed to
// normal application-level JSON permission denials).
var wafMarkers = []string{
	"safeline",
	"雷池",
	"chaitin",
	"长亭",
	"web application firewall",
	"request blocked",
	"access denied by",
	"aliyun waf",
	"acw_tc",
	"renderjs",
	"yundun",
	"云盾",
	"宝塔防火墙",
	"网站防火墙",
	"安全狗",
	"safedog",
	"创宇盾",
	"知道创宇",
	"mod_security",
	"modsecurity",
	"edgeone",
	"您的请求已被拦截",
	"访问已被拦截",
	"请求存在异常",
	"疑似攻击",
	"已触发安全防护",
	"forbidden by waf",
	"blocked by firewall",
}

var rateLimitMarkers = []string{
	"too many requests",
	"rate limit exceeded",
	"rate-limit exceeded",
	"请求过于频繁",
	"访问过于频繁",
	"操作过于频繁",
	"请稍后再试",
	"请求频率过高",
}

// ParseHTTPStatusFromOutput extracts an HTTP status code from flattened
// WebFetch text output. Returns 0 when no status code can be identified.
func ParseHTTPStatusFromOutput(output string) int {
	if output == "" {
		return 0
	}
	head := output
	if len(head) > 1024 {
		head = head[:1024]
	}
	m := reFlattenedHTTPStatus.FindStringSubmatch(head)
	if len(m) < 2 {
		return 0
	}
	code, err := strconv.Atoi(m[1])
	if err != nil {
		return 0
	}
	return code
}

// ExtractRetryAfterHint extracts a Retry-After header value from flattened
// WebFetch output, if present.
func ExtractRetryAfterHint(output string) string {
	head := output
	if len(head) > 2048 {
		head = head[:2048]
	}
	m := reRetryAfter.FindStringSubmatch(head)
	if len(m) < 2 {
		return ""
	}
	return strings.TrimSpace(m[1])
}

// ClassifyFetchBlock categorizes a WebFetch HTTP response.
//
// Design rule: an application JSON 403 (e.g. {"code":403,"msg":"无权限"}) is
// classified as BlockApp403 and must NOT trip the WAF circuit breaker, because it
// represents normal RBAC denial rather than IP/edge blocking.
func ClassifyFetchBlock(statusCode int, body string) FetchBlockClass {
	sample := body
	if len(sample) > 8192 {
		sample = sample[:8192]
	}
	lower := strings.ToLower(sample)

	// Explicit rate limit status codes always classify as rate_limited_429.
	if statusCode == 429 || statusCode == 428 {
		return BlockRateLimited
	}

	// Human-verification / CAPTCHA challenge checks run before generic WAF checks.
	if statusCode == 403 || statusCode == 503 || statusCode == 200 || statusCode == 0 {
		for _, mk := range challengeMarkers {
			if strings.Contains(lower, mk) {
				return BlockChallenge
			}
		}
	}

	// Rate-limit text on 403/503/200 responses.
	if statusCode == 403 || statusCode == 503 || statusCode == 200 {
		for _, mk := range rateLimitMarkers {
			if strings.Contains(lower, mk) {
				return BlockRateLimited
			}
		}
	}

	// WAF / firewall block signatures on error/interstitial statuses.
	if statusCode == 403 || statusCode == 405 || statusCode == 406 || statusCode == 418 || statusCode == 503 || statusCode == 521 || statusCode == 468 {
		for _, mk := range wafMarkers {
			if strings.Contains(lower, mk) {
				return BlockWAF
			}
		}
		if statusCode == 468 {
			return BlockWAF
		}
	}

	// Even when flattened output omits status, strong WAF block pages are detected.
	if statusCode == 0 {
		for _, mk := range wafMarkers {
			if strings.Contains(lower, mk) {
				return BlockWAF
			}
		}
	}

	// Remaining 403 responses (commonly JSON API permission denials) stay app_403.
	if statusCode == 403 {
		if reJSONPayload.MatchString(sample) || !strings.Contains(lower, "<html") {
			return BlockApp403
		}
		return BlockApp403
	}

	return BlockNone
}

// TripsBreaker reports whether a block class should advance the consecutive
// WAF/rate-limit circuit breaker.
func (c FetchBlockClass) TripsBreaker() bool {
	return c == BlockRateLimited || c == BlockWAF || c == BlockChallenge
}

// LabelZH returns a concise Chinese diagnostic label for the block class.
func (c FetchBlockClass) LabelZH() string {
	switch c {
	case BlockApp403:
		return "业务无权限 403（非 WAF 封禁，不触发熔断）"
	case BlockRateLimited:
		return "限流 / 频控拦截（429/428 或频率提示）"
	case BlockWAF:
		return "WAF / 安全设备拦截页"
	case BlockChallenge:
		return "人机验证 / 验证码挑战"
	default:
		return "正常"
	}
}
