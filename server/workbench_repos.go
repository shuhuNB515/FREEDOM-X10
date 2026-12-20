package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"
)

var (
	reSafeRepoDirName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$`)
	reSafeGitBranch   = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/\-]{0,79}$`)

	allowedGitCloneHosts = map[string]bool{
		"github.com":     true,
		"gitee.com":      true,
		"gitlab.com":     true,
		"codeberg.org":   true,
		"gitcode.com":    true,
		"bitbucket.org":  true,
		"git.apache.org": true,
	}
)

type cloneAuditRepoReq struct {
	RepoURL string `json:"repo_url"`
	Branch  string `json:"branch,omitempty"`
	Name    string `json:"name,omitempty"`
	Depth   int    `json:"depth,omitempty"`
}

func validatePublicGitCloneURL(rawURL string) (cleanURL string, defaultName string, err error) {
	s := strings.TrimSpace(rawURL)
	if s == "" {
		return "", "", fmt.Errorf("请输入开源仓库的 HTTPS 地址（如 https://github.com/owner/repo）")
	}
	u, err := url.Parse(s)
	if err != nil {
		return "", "", fmt.Errorf("仓库地址格式无效: %w", err)
	}
	if !strings.EqualFold(u.Scheme, "https") {
		return "", "", fmt.Errorf("仅允许 https:// 公开开源仓库地址")
	}
	if u.User != nil {
		return "", "", fmt.Errorf("仓库地址中不允许内嵌凭据")
	}
	host := strings.ToLower(u.Hostname())
	if !allowedGitCloneHosts[host] {
		return "", "", fmt.Errorf("仅允许从受信任的公开代码托管平台克隆（GitHub / Gitee / GitLab / GitCode / Codeberg / Bitbucket / Apache）")
	}
	if u.Port() != "" && u.Port() != "443" {
		return "", "", fmt.Errorf("不支持非标准端口")
	}
	cleanPath := strings.Trim(u.Path, "/")
	segs := strings.Split(cleanPath, "/")
	if len(segs) < 2 {
		return "", "", fmt.Errorf("请填写完整仓库路径，如 https://github.com/owner/repo")
	}
	// Strip GitHub/Gitee tree/blob suffixes if user pasted a browser URL
	if len(segs) > 2 && (segs[2] == "tree" || segs[2] == "blob" || segs[2] == "releases") {
		segs = segs[:2]
	}
	for _, seg := range segs {
		if seg == "" || seg == "." || seg == ".." || strings.ContainsAny(seg, `\;&|$`+"`") {
			return "", "", fmt.Errorf("仓库路径包含非法字符")
		}
	}
	last := strings.TrimSuffix(segs[len(segs)-1], ".git")
	if !reSafeRepoDirName.MatchString(last) {
		return "", "", fmt.Errorf("无法从仓库路径推导出合法目录名")
	}
	normalized := fmt.Sprintf("https://%s/%s", host, strings.Join(segs, "/"))
	if !strings.HasSuffix(normalized, ".git") {
		normalized += ".git"
	}
	return normalized, last, nil
}

func resolveSafeAuditRepoDest(auditRoot, name string) (string, error) {
	name = strings.TrimSpace(name)
	if !reSafeRepoDirName.MatchString(name) || strings.Contains(name, "..") {
		return "", fmt.Errorf("目录名仅允许字母、数字、点、横杠与下划线（最长 64 字符）")
	}
	absRoot, err := filepath.Abs(auditRoot)
	if err != nil {
		return "", fmt.Errorf("invalid audit root: %w", err)
	}
	dest := filepath.Join(absRoot, name)
	rel, err := filepath.Rel(absRoot, dest)
	if err != nil || rel == "." || strings.HasPrefix(rel, "..") || strings.ContainsRune(rel, filepath.Separator) {
		return "", fmt.Errorf("目标路径越界")
	}
	return dest, nil
}

// POST /api/workbench/audit-repos/clone
// Shallow-clones a public open-source Git repository into FREEDOM_AUDIT_ROOT for
// CNVD white-box auditing (symlinks disabled so sandbox extra-bind stays clean).
func (s *Server) workbenchCloneAuditRepo(w http.ResponseWriter, r *http.Request) {
	var req cloneAuditRepoReq
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<16)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	cleanURL, derivedName, err := validatePublicGitCloneURL(req.RepoURL)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	dirName := strings.TrimSpace(req.Name)
	if dirName == "" {
		dirName = derivedName
	}
	auditRoot := workbenchAuditRoot()
	dest, err := resolveSafeAuditRepoDest(auditRoot, dirName)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if _, statErr := os.Lstat(dest); statErr == nil {
		writeErr(w, http.StatusConflict, fmt.Sprintf("目录 %s 已存在，请更换目录名或先删除旧仓库", dirName))
		return
	}
	branch := strings.TrimSpace(req.Branch)
	if branch != "" && (!reSafeGitBranch.MatchString(branch) || strings.Contains(branch, "..")) {
		writeErr(w, http.StatusBadRequest, "分支/Tag 名称不合法")
		return
	}
	depth := req.Depth
	if depth <= 0 {
		depth = 30
	}
	if depth > 200 {
		depth = 200
	}

	args := []string{
		"clone",
		"--depth", fmt.Sprintf("%d", depth),
		"--single-branch",
		"--no-recurse-submodules",
		"-c", "core.symlinks=false",
	}
	if branch != "" {
		args = append(args, "--branch", branch)
	}
	args = append(args, "--", cleanURL, dest)

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	start := time.Now()
	cmd := exec.CommandContext(ctx, "git", args...)
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	out, err := cmd.CombinedOutput()
	if err != nil {
		_ = os.RemoveAll(dest)
		msg := strings.TrimSpace(string(out))
		if len(msg) > 260 {
			msg = msg[len(msg)-260:]
		}
		if msg == "" {
			msg = err.Error()
		}
		writeErr(w, http.StatusBadGateway, "拉取仓库失败: "+msg)
		return
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"name":        dirName,
		"rel_path":    dirName,
		"repo_url":    cleanURL,
		"duration_ms": time.Since(start).Milliseconds(),
	})
}

// DELETE /api/workbench/audit-repos/{name}
// Removes one previously imported repository directory under FREEDOM_AUDIT_ROOT.
func (s *Server) workbenchDeleteAuditRepo(w http.ResponseWriter, r *http.Request) {
	name := strings.TrimSpace(r.PathValue("name"))
	auditRoot := workbenchAuditRoot()
	dest, err := resolveSafeAuditRepoDest(auditRoot, name)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	fi, err := os.Lstat(dest)
	if err != nil {
		if os.IsNotExist(err) {
			writeErr(w, http.StatusNotFound, "仓库目录不存在")
			return
		}
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if fi.Mode()&os.ModeSymlink != 0 || !fi.IsDir() {
		writeErr(w, http.StatusBadRequest, "仅允许删除真实子目录")
		return
	}
	if err := os.RemoveAll(dest); err != nil {
		writeErr(w, http.StatusInternalServerError, "删除仓库失败: "+err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"deleted": name,
	})
}
