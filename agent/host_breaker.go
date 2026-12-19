package agent

import (
	"fmt"
	"net/url"
	"strings"
	"sync"
	"time"
)

// DefaultBlockThreshold matches the EDUSRC V2 three-strike backoff policy.
const DefaultBlockThreshold = 3

// BreakerStatus describes the circuit-breaker decision for a WebFetch target.
type BreakerStatus struct {
	Paused      bool            `json:"paused"`
	Scope       string          `json:"scope,omitempty"` // "path" | "host"
	Class       FetchBlockClass `json:"class,omitempty"`
	Count       int             `json:"count,omitempty"`
	RetryAfter  string          `json:"retry_after,omitempty"`
	UpdatedAt   time.Time       `json:"updated_at,omitempty"`
	LastMessage string          `json:"last_message,omitempty"`
}

type taskBreakerState struct {
	hostHits  map[string]int
	pathHits  map[string]int
	hostPause map[string]BreakerStatus
	pathPause map[string]BreakerStatus
}

// FetchBreaker tracks consecutive WAF/rate-limit/challenge blocks per task,
// host, and path to stop runaway retries and protect authorized egress IPs.
type FetchBreaker struct {
	mu        sync.Mutex
	threshold int
	tasks     map[string]*taskBreakerState
}

// NewFetchBreaker returns a breaker using threshold (defaults to DefaultBlockThreshold if <= 0).
func NewFetchBreaker(threshold int) *FetchBreaker {
	if threshold <= 0 {
		threshold = DefaultBlockThreshold
	}
	return &FetchBreaker{
		threshold: threshold,
		tasks:     make(map[string]*taskBreakerState),
	}
}

var defaultFetchBreaker = NewFetchBreaker(DefaultBlockThreshold)

// ResetTaskFetchBreaker clears all breaker counters for taskID.
func ResetTaskFetchBreaker(taskID string) { defaultFetchBreaker.ResetTask(taskID) }

// TaskFetchBreakerSnapshot returns currently paused hosts and paths for taskID.
func TaskFetchBreakerSnapshot(taskID string) (hosts map[string]BreakerStatus, paths map[string]BreakerStatus) {
	return defaultFetchBreaker.Snapshot(taskID)
}

func normalizeHostPath(u *url.URL) (host, pathKey string) {
	host = strings.ToLower(u.Host)
	p := u.Path
	if p == "" {
		p = "/"
	}
	return host, host + p
}

func (b *FetchBreaker) ensureTaskLocked(taskID string) *taskBreakerState {
	st, ok := b.tasks[taskID]
	if !ok {
		st = &taskBreakerState{
			hostHits:  make(map[string]int),
			pathHits:  make(map[string]int),
			hostPause: make(map[string]BreakerStatus),
			pathPause: make(map[string]BreakerStatus),
		}
		b.tasks[taskID] = st
	}
	return st
}

// Check returns whether u is currently paused for taskID.
func (b *FetchBreaker) Check(taskID string, u *url.URL) BreakerStatus {
	if taskID == "" || u == nil || u.Host == "" {
		return BreakerStatus{}
	}
	host, pathKey := normalizeHostPath(u)
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.tasks[taskID]
	if !ok {
		return BreakerStatus{}
	}
	if hs, ok := st.hostPause[host]; ok {
		return hs
	}
	if ps, ok := st.pathPause[pathKey]; ok {
		return ps
	}
	return BreakerStatus{}
}

// Record updates breaker counters from a completed WebFetch response and returns
// the resulting BreakerStatus (Paused=true when the threshold is reached).
func (b *FetchBreaker) Record(taskID string, u *url.URL, cls FetchBlockClass, retryAfter string) BreakerStatus {
	if taskID == "" || u == nil || u.Host == "" {
		return BreakerStatus{}
	}
	host, pathKey := normalizeHostPath(u)
	b.mu.Lock()
	defer b.mu.Unlock()
	st := b.ensureTaskLocked(taskID)

	if !cls.TripsBreaker() {
		// Application 403 does not clear prior WAF streak on the host, while normal
		// non-blocked responses reset both consecutive streaks.
		if cls == BlockNone {
			delete(st.pathHits, pathKey)
			delete(st.hostHits, host)
		}
		return BreakerStatus{Class: cls}
	}

	st.pathHits[pathKey]++
	st.hostHits[host]++
	pCount := st.pathHits[pathKey]
	hCount := st.hostHits[host]
	now := time.Now()

	if hCount >= b.threshold {
		hs := BreakerStatus{
			Paused:     true,
			Scope:      "host",
			Class:      cls,
			Count:      hCount,
			RetryAfter: retryAfter,
			UpdatedAt:  now,
		}
		hs.LastMessage = formatBreakerNotice(host, pathKey, hs)
		st.hostPause[host] = hs
		return hs
	}
	if pCount >= b.threshold {
		ps := BreakerStatus{
			Paused:     true,
			Scope:      "path",
			Class:      cls,
			Count:      pCount,
			RetryAfter: retryAfter,
			UpdatedAt:  now,
		}
		ps.LastMessage = formatBreakerNotice(host, pathKey, ps)
		st.pathPause[pathKey] = ps
		return ps
	}
	return BreakerStatus{
		Paused:     false,
		Class:      cls,
		Count:      hCount,
		RetryAfter: retryAfter,
		UpdatedAt:  now,
	}
}

// ResetTask clears all paused states and counters for taskID.
func (b *FetchBreaker) ResetTask(taskID string) {
	b.mu.Lock()
	defer b.mu.Unlock()
	delete(b.tasks, taskID)
}

// Snapshot copies paused host and path states for taskID.
func (b *FetchBreaker) Snapshot(taskID string) (map[string]BreakerStatus, map[string]BreakerStatus) {
	b.mu.Lock()
	defer b.mu.Unlock()
	hosts := make(map[string]BreakerStatus)
	paths := make(map[string]BreakerStatus)
	st, ok := b.tasks[taskID]
	if !ok {
		return hosts, paths
	}
	for k, v := range st.hostPause {
		hosts[k] = v
	}
	for k, v := range st.pathPause {
		paths[k] = v
	}
	return hosts, paths
}

func formatBreakerNotice(host, pathKey string, st BreakerStatus) string {
	target := host
	scopeLabel := "主机 (host)"
	if st.Scope == "path" {
		target = pathKey
		scopeLabel = "路径 (path)"
	}
	next := "请停止重试该目标，将其记入【未测面与阻塞清单】（原因: blocked_by_waf / rate_limited），严禁误标为“安全”；如需继续评估，请切换低风控资产或向授权方申请测试白名单/低峰窗口。"
	if st.Class == BlockChallenge {
		next = "检测到人机验证/验证码挑战：请停止自动重试，改用共享浏览器 (ARTEX_SHARED_BROWSER=true) 由人工在控制台接管完成验证，或将其记入【未测面与阻塞清单】（needs_manual_browser）。"
	}
	retry := ""
	if st.RetryAfter != "" {
		retry = fmt.Sprintf("；Retry-After=%s", st.RetryAfter)
	}
	return fmt.Sprintf(
		"[WebFetch 自动熔断] %s %s 已连续触发 %d 次「%s」%s。%s",
		scopeLabel, target, st.Count, st.Class.LabelZH(), retry, next,
	)
}
