package agent

import (
	"context"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"
	"time"
)

// BatchTriageRequest accepts a list of authorized domains or URLs and performs
// fast concurrent 0-LLM black-box live probing, L3-L0 asset tiering, 40+ product
// fingerprinting, Nuclei tag mapping, and top-level JS/API/SourceMap discovery.
type BatchTriageRequest struct {
	Targets           []string `json:"targets"`
	RawText           string   `json:"raw_text,omitempty"`
	MaxScriptsPerHost int      `json:"max_scripts_per_host,omitempty"`
	Concurrency       int      `json:"concurrency,omitempty"`
	ProxyAddr         string   `json:"-"`
	ProxyCACert       string   `json:"-"`
}

// BatchTriageItem represents one triaged black-box target.
type BatchTriageItem struct {
	Input                 string               `json:"input"`
	URL                   string               `json:"url"`
	Host                  string               `json:"host"`
	RootDomain            string               `json:"root_domain"`
	Status                int                  `json:"status"`
	Title                 string               `json:"title,omitempty"`
	Server                string               `json:"server,omitempty"`
	Tier                  string               `json:"tier"` // L3 / L2 / L1 / L0
	TierReason            string               `json:"tier_reason"`
	BlockClass            FetchBlockClass      `json:"block_class,omitempty"`
	Fingerprints          []ProductFingerprint `json:"fingerprints,omitempty"`
	RecommendedNucleiTags []string             `json:"recommended_nuclei_tags,omitempty"`
	ScriptsCount          int                  `json:"scripts_count"`
	APIsCount             int                  `json:"apis_count"`
	SampleAPIs            []string             `json:"sample_apis,omitempty"`
	SourceMapsCount       int                  `json:"source_maps_count"`
	BlockedSensitive      bool                 `json:"blocked_sensitive,omitempty"`
	Error                 string               `json:"error,omitempty"`
	DurationMs            int64                `json:"duration_ms"`
}

// BatchTriageResult summarizes a concurrent black-box triage sweep.
type BatchTriageResult struct {
	StartedAt     string            `json:"started_at"`
	DurationMs    int64             `json:"duration_ms"`
	TotalInput    int               `json:"total_input"`
	AliveCount    int               `json:"alive_count"`
	HighValueL3L2 int               `json:"high_value_l3_l2"`
	BlockedCount  int               `json:"blocked_count"`
	Items         []BatchTriageItem `json:"items"`
}

// NormalizeBatchTargets parses targets from either a slice or newline/comma-separated text,
// deduplicating normalized URLs and capping at 30 entries per batch for safe rate control.
func NormalizeBatchTargets(targets []string, rawText string) []string {
	raw := make([]string, 0, len(targets)+16)
	raw = append(raw, targets...)
	if strings.TrimSpace(rawText) != "" {
		repl := strings.NewReplacer(",", "\n", ";", "\n", "\r\n", "\n")
		for _, line := range strings.Split(repl.Replace(rawText), "\n") {
			if t := strings.TrimSpace(line); t != "" && !strings.HasPrefix(t, "#") {
				raw = append(raw, t)
			}
		}
	}
	seen := map[string]struct{}{}
	out := make([]string, 0, len(raw))
	for _, entry := range raw {
		e := strings.TrimSpace(entry)
		if e == "" {
			continue
		}
		key := strings.ToLower(e)
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, e)
		if len(out) >= 30 {
			break
		}
	}
	return out
}

func tierSortRank(tier string) int {
	switch tier {
	case "L3":
		return 4
	case "L2":
		return 3
	case "L1":
		return 2
	default:
		return 1
	}
}

// RunBatchBlackBoxTriage probes multiple authorized targets concurrently with
// strict .gov/.mil hard-block compliance, read-only GET requests, and automatic
// L3 -> L0 ranking so black-box hunters immediately spot high-value systems.
func RunBatchBlackBoxTriage(ctx context.Context, req BatchTriageRequest) (*BatchTriageResult, error) {
	start := time.Now()
	targets := NormalizeBatchTargets(req.Targets, req.RawText)
	if len(targets) == 0 {
		return nil, fmt.Errorf("请至少提供一个已授权的域名或 URL（支持每行一个批量粘贴，单批最多 30 个）")
	}

	maxScripts := req.MaxScriptsPerHost
	if maxScripts <= 0 {
		maxScripts = 4
	}
	if maxScripts > 8 {
		maxScripts = 8
	}
	conc := req.Concurrency
	if conc <= 0 {
		conc = 5
	}
	if conc > 8 {
		conc = 8
	}

	client := (safeClientBuilder{proxy: req.ProxyAddr, caCert: req.ProxyCACert}).build()
	items := make([]BatchTriageItem, len(targets))

	sem := make(chan struct{}, conc)
	var wg sync.WaitGroup

	for idx, rawTarget := range targets {
		wg.Add(1)
		go func(i int, raw string) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()

			tStart := time.Now()
			probeURL := strings.TrimSpace(raw)
			if !strings.HasPrefix(strings.ToLower(probeURL), "http://") && !strings.HasPrefix(strings.ToLower(probeURL), "https://") {
				probeURL = "https://" + probeURL
			}
			item := BatchTriageItem{
				Input: raw,
				URL:   probeURL,
			}
			u, err := url.Parse(probeURL)
			if err != nil || u.Host == "" {
				item.Tier = "L0"
				item.TierReason = "无效 URL 或域名格式"
				item.Error = "invalid target"
				item.DurationMs = time.Since(tStart).Milliseconds()
				items[i] = item
				return
			}
			item.Host = strings.ToLower(u.Hostname())
			item.RootDomain = ExtractRegistrableRoot(u.Host)

			if blocked, reason := CheckSensitiveDomainBlock(u.Host); blocked {
				item.Tier = "L0"
				item.TierReason = reason
				item.BlockedSensitive = true
				item.Error = reason
				item.DurationMs = time.Since(tStart).Milliseconds()
				items[i] = item
				return
			}

			tCtx, cancel := context.WithTimeout(ctx, 18*time.Second)
			defer cancel()

			st, hdrs, body, cls, err := safeReadOnlyGETWithHeaders(tCtx, client, probeURL, nil, item.RootDomain)
			if err != nil && strings.HasPrefix(probeURL, "https://") && !strings.HasPrefix(strings.ToLower(raw), "https://") {
				if st2, hdrs2, body2, cls2, err2 := safeReadOnlyGETWithHeaders(tCtx, client, "http://"+u.Host+u.RequestURI(), nil, item.RootDomain); err2 == nil {
					probeURL = "http://" + u.Host + u.RequestURI()
					item.URL = probeURL
					st, hdrs, body, cls, err = st2, hdrs2, body2, cls2, nil
				}
			}

			item.Status = st
			item.BlockClass = cls
			if err != nil {
				item.Error = err.Error()
				item.Tier, item.TierReason = ClassifyAssetTier(0, "", nil, 0, cls)
				item.DurationMs = time.Since(tStart).Milliseconds()
				items[i] = item
				return
			}

			item.Title = extractTitle(body)
			item.Server = hdrs.Get("Server")
			fps := FingerprintProduct(hdrs, body)
			item.Fingerprints = fps

			tagSet := map[string]struct{}{}
			for _, fp := range fps {
				for _, t := range fp.NucleiTags {
					tagSet[t] = struct{}{}
				}
			}
			item.RecommendedNucleiTags = sortedKeys(tagSet, 12)

			baseU, _ := url.Parse(probeURL)
			hostAPIs := map[string]struct{}{}
			scriptsFetched := 0
			smCount := 0
			if baseU != nil && !cls.TripsBreaker() {
				localHidden := map[string]struct{}{}
				localSecrets := map[string]struct{}{}
				localSubs := map[string]struct{}{}
				localMaps := map[string]struct{}{}
				localCrypto := map[string]struct{}{}

				extractFromSource(body, item.RootDomain, hostAPIs, localHidden, localSubs, localMaps, localCrypto, localSecrets)
				scriptURLs := extractSameDomainScripts(body, baseU, item.RootDomain, maxScripts)
				smProbed := 0
				for _, su := range scriptURLs {
					if tCtx.Err() != nil {
						break
					}
					stJS, _, jsBody, jsCls, jsErr := safeReadOnlyGETWithHeaders(tCtx, client, su, nil, item.RootDomain)
					if jsErr != nil || stJS >= 400 || jsCls.TripsBreaker() {
						continue
					}
					scriptsFetched++
					extractFromSource(jsBody, item.RootDomain, hostAPIs, localHidden, localSubs, localMaps, localCrypto, localSecrets)
					if smProbed < 1 {
						if sp, pErr := url.Parse(su); pErr == nil {
							for _, mapURL := range ExtractSourceMapCandidates(jsBody, sp, item.RootDomain) {
								smProbed++
								stM, _, mapBody, mapCls, mapErr := safeReadOnlyGETWithHeaders(tCtx, client, mapURL, nil, item.RootDomain)
								if mapErr == nil && stM == 200 && !mapCls.TripsBreaker() {
									if _, ok := ParseSourceMapSummary(mapURL, su, mapBody); ok {
										smCount++
									}
								}
								break
							}
						}
					}
				}
			}

			item.ScriptsCount = scriptsFetched
			item.APIsCount = len(hostAPIs)
			item.SourceMapsCount = smCount
			if len(hostAPIs) > 0 && baseU != nil {
				scored := make([]SemanticAPIEndpoint, 0, len(hostAPIs))
				for apiPath := range hostAPIs {
					full := apiPath
					if strings.HasPrefix(apiPath, "/") {
						full = baseU.Scheme + "://" + baseU.Host + apiPath
					}
					scored = append(scored, ClassifyAPIEndpoint(full, baseU.Host, apiPath, "js_extract"))
				}
				sort.Slice(scored, func(a, b int) bool {
					if scored[a].PriorityScore != scored[b].PriorityScore {
						return scored[a].PriorityScore > scored[b].PriorityScore
					}
					return scored[a].URL < scored[b].URL
				})
				for k := 0; k < len(scored) && k < 5; k++ {
					item.SampleAPIs = append(item.SampleAPIs, scored[k].URL)
				}
			}
			item.Tier, item.TierReason = ClassifyAssetTier(st, item.Title, fps, len(hostAPIs), cls)
			item.DurationMs = time.Since(tStart).Milliseconds()
			items[i] = item
		}(idx, rawTarget)
	}
	wg.Wait()

	sort.SliceStable(items, func(i, j int) bool {
		ri, rj := tierSortRank(items[i].Tier), tierSortRank(items[j].Tier)
		if ri != rj {
			return ri > rj
		}
		if len(items[i].Fingerprints) != len(items[j].Fingerprints) {
			return len(items[i].Fingerprints) > len(items[j].Fingerprints)
		}
		if items[i].APIsCount != items[j].APIsCount {
			return items[i].APIsCount > items[j].APIsCount
		}
		return items[i].URL < items[j].URL
	})

	res := &BatchTriageResult{
		StartedAt:  start.UTC().Format(time.RFC3339),
		DurationMs: time.Since(start).Milliseconds(),
		TotalInput: len(targets),
		Items:      items,
	}
	for _, it := range items {
		if it.BlockedSensitive {
			res.BlockedCount++
			continue
		}
		if it.Status > 0 {
			res.AliveCount++
		}
		if it.Tier == "L3" || it.Tier == "L2" {
			res.HighValueL3L2++
		}
	}
	return res, nil
}
