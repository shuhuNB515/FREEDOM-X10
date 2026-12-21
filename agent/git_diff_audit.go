package agent

import (
	"context"
	"fmt"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/Autumn-27/artex/report"
)

// GitDiffAuditRequest configures an incremental static review over recent Git commits
// or an explicit base..head revision range inside an authorized local repository.
type GitDiffAuditRequest struct {
	AuditRoot  string `json:"-"`
	RepoPath   string `json:"repo_path"`
	BaseRef    string `json:"base_ref,omitempty"`    // optional e.g. v1.0.0 or commit SHA
	HeadRef    string `json:"head_ref,omitempty"`    // optional e.g. HEAD or v1.1.0
	LastN      int    `json:"last_n,omitempty"`      // used when BaseRef is empty (default 10)
}

// GitCommitSummary summarizes one commit inspected in the range.
type GitCommitSummary struct {
	Hash    string `json:"hash"`
	Date    string `json:"date"`
	Author  string `json:"author"`
	Subject string `json:"subject"`
}

// GitDiffFinding represents a newly added or modified route or sensitive sink in a diff hunk.
type GitDiffFinding struct {
	Kind         string `json:"kind"` // NEW_ROUTE / NEW_SINK
	Category     string `json:"category"`
	SeverityHint string `json:"severity_hint"`
	CWE          string `json:"cwe,omitempty"`
	Title        string `json:"title"`
	File         string `json:"file"`
	Line         int    `json:"line"`
	AddedLine    string `json:"added_line"`
	AuditGuide   string `json:"audit_guide"`
}

// GitDiffAuditResult holds incremental review output from Git history.
type GitDiffAuditResult struct {
	RepoName     string             `json:"repo_name"`
	DiffRange    string             `json:"diff_range"`
	IsGitRepo    bool               `json:"is_git_repo"`
	DurationMs   int64              `json:"duration_ms"`
	Commits      []GitCommitSummary `json:"commits"`
	ChangedFiles []string           `json:"changed_files"`
	Findings     []GitDiffFinding   `json:"findings"`
	Notes        []string           `json:"notes,omitempty"`
}

var (
	reSafeGitRef  = regexp.MustCompile(`^[A-Za-z0-9._/~^]+$`)
	reDiffHunkHdr = regexp.MustCompile(`^@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@`)
)

func validateGitRef(ref string) error {
	ref = strings.TrimSpace(ref)
	if ref == "" {
		return nil
	}
	if strings.HasPrefix(ref, "-") || strings.Contains(ref, "..") || !reSafeGitRef.MatchString(ref) {
		return fmt.Errorf("非法的 Git 引用格式: %q", ref)
	}
	return nil
}

func runGitReadOnly(ctx context.Context, dir string, args ...string) (string, error) {
	fullArgs := append([]string{"-c", "safe.directory=*"}, args...)
	cmd := exec.CommandContext(ctx, "git", fullArgs...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	return string(out), err
}

// RunGitDiffAudit inspects added/modified lines across recent commits or a version range
// to spotlight newly introduced endpoints and high-priority code review findings.
func RunGitDiffAudit(ctx context.Context, req GitDiffAuditRequest) (*GitDiffAuditResult, error) {
	start := time.Now()
	targetDir, err := resolveSafeAuditDir(req.AuditRoot, req.RepoPath)
	if err != nil {
		return nil, err
	}
	if err := validateGitRef(req.BaseRef); err != nil {
		return nil, err
	}
	if err := validateGitRef(req.HeadRef); err != nil {
		return nil, err
	}

	res := &GitDiffAuditResult{
		RepoName:     filepath.Base(targetDir),
		Commits:      []GitCommitSummary{},
		ChangedFiles: []string{},
		Findings:     []GitDiffFinding{},
	}

	// Verify git repository presence cleanly
	if out, err := runGitReadOnly(ctx, targetDir, "rev-parse", "--is-inside-work-tree"); err != nil || strings.TrimSpace(out) != "true" {
		res.IsGitRepo = false
		res.DurationMs = time.Since(start).Milliseconds()
		res.Notes = append(res.Notes, "该目录不含 .git 历史记录（若是压缩包解压的源码，可继续使用全仓静态扫描、跨文件调用链与变体分析；若通过 git clone 放入则支持版本 Diff 增量审计）。")
		return res, nil
	}
	res.IsGitRepo = true

	headRef := strings.TrimSpace(req.HeadRef)
	if headRef == "" {
		headRef = "HEAD"
	}
	baseRef := strings.TrimSpace(req.BaseRef)
	lastN := req.LastN
	if lastN <= 0 {
		lastN = 10
	}
	if lastN > 100 {
		lastN = 100
	}

	// Count commits to avoid failing on shallow / 1-commit repos
	countOut, err := runGitReadOnly(ctx, targetDir, "rev-list", "--count", headRef)
	commitCount := 0
	if err == nil {
		commitCount, _ = strconv.Atoi(strings.TrimSpace(countOut))
	}

	var diffArgs []string
	var logArgs []string
	if baseRef != "" {
		diffRange := baseRef + ".." + headRef
		res.DiffRange = diffRange
		diffArgs = []string{"diff", "--unified=0", "--no-color", diffRange}
		logArgs = []string{"log", "-n", "30", "--pretty=format:%h\t%cs\t%an\t%s", diffRange}
	} else if commitCount > 1 {
		step := lastN
		if step >= commitCount {
			step = commitCount - 1
		}
		diffRange := fmt.Sprintf("%s~%d..%s", headRef, step, headRef)
		res.DiffRange = diffRange
		diffArgs = []string{"diff", "--unified=0", "--no-color", diffRange}
		logArgs = []string{"log", "-n", strconv.Itoa(step), "--pretty=format:%h\t%cs\t%an\t%s", headRef}
	} else {
		// Single-commit repo: inspect that commit against empty tree
		res.DiffRange = headRef + " (initial commit)"
		diffArgs = []string{"show", "--unified=0", "--no-color", "--format=", headRef}
		logArgs = []string{"log", "-n", "1", "--pretty=format:%h\t%cs\t%an\t%s", headRef}
	}

	if logOut, lerr := runGitReadOnly(ctx, targetDir, logArgs...); lerr == nil {
		for _, line := range strings.Split(strings.TrimSpace(logOut), "\n") {
			parts := strings.SplitN(line, "\t", 4)
			if len(parts) == 4 {
				res.Commits = append(res.Commits, GitCommitSummary{
					Hash:    parts[0],
					Date:    parts[1],
					Author:  parts[2],
					Subject: parts[3],
				})
			}
		}
	}

	diffOut, derr := runGitReadOnly(ctx, targetDir, diffArgs...)
	if derr != nil {
		res.Notes = append(res.Notes, "git diff 读取失败: "+clipForBreaker(strings.TrimSpace(diffOut), 200))
		res.DurationMs = time.Since(start).Milliseconds()
		return res, nil
	}

	changedSet := map[string]struct{}{}
	curFile := ""
	curLang := ""
	curLine := 0

	for _, rawLine := range strings.Split(diffOut, "\n") {
		if strings.HasPrefix(rawLine, "+++ b/") {
			curFile = strings.TrimPrefix(rawLine, "+++ b/")
			ext := strings.ToLower(filepath.Ext(curFile))
			curLang = auditExtLang[ext]
			if curFile != "" {
				changedSet[curFile] = struct{}{}
			}
			continue
		}
		if strings.HasPrefix(rawLine, "@@ ") {
			if m := reDiffHunkHdr.FindStringSubmatch(rawLine); len(m) >= 2 {
				curLine, _ = strconv.Atoi(m[1])
			}
			continue
		}
		if curFile == "" || curLang == "" {
			continue
		}
		// Skip test files
		lf := strings.ToLower(curFile)
		if strings.Contains(lf, "_test.") || strings.Contains(lf, "/test/") || strings.Contains(lf, ".spec.") {
			continue
		}
		if strings.HasPrefix(rawLine, "+") && !strings.HasPrefix(rawLine, "+++") {
			added := strings.TrimPrefix(rawLine, "+")
			trimmed := strings.TrimSpace(added)
			if trimmed != "" && !strings.HasPrefix(trimmed, "//") && !strings.HasPrefix(trimmed, "#") && !strings.HasPrefix(trimmed, "*") {
				// 1. Check newly added/modified route
				if method, routePath, ok := matchRouteLine(curLang, added); ok && len(res.Findings) < 200 {
					sev := "medium"
					if isSensitiveRoutePath(routePath) {
						sev = "high"
					}
					res.Findings = append(res.Findings, GitDiffFinding{
						Kind:         "NEW_ROUTE",
						Category:     "DIFF_ROUTE",
						SeverityHint: sev,
						Title:        fmt.Sprintf("新增/变更路由 [%s] %s", strings.ToUpper(method), routePath),
						File:         curFile,
						Line:         curLine,
						AddedLine:    report.MaskSensitivePII(clipForBreaker(trimmed, 180)),
						AuditGuide:   "增量提交引入或修改了 HTTP 路由：优先核查该路由是否受全局鉴权拦截器保护、是否存在对象越权及参数校验缺失。",
					})
				}
				// 2. Check newly added/modified sensitive code sinks
				if len(res.Findings) < 200 {
					for _, rule := range auditSinkRules {
						if len(rule.langs) > 0 && !rule.langs[curLang] {
							continue
						}
						if rule.re.FindString(added) != "" {
							res.Findings = append(res.Findings, GitDiffFinding{
								Kind:         "NEW_SINK",
								Category:     rule.category,
								SeverityHint: rule.severity,
								CWE:          rule.cwe,
								Title:        "[增量新增] " + rule.title,
								File:         curFile,
								Line:         curLine,
								AddedLine:    report.MaskSensitivePII(clipForBreaker(trimmed, 180)),
								AuditGuide:   "最近提交新增的高危落点：" + rule.guide,
							})
							break
						}
					}
				}
			}
			curLine++
		}
	}

	res.ChangedFiles = sortedKeys(changedSet, 200)
	res.DurationMs = time.Since(start).Milliseconds()
	return res, nil
}
