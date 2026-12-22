package server

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/Autumn-27/artex/agent"
)

type autoPilotLabRequest struct {
	EntryURL    string   `json:"entry_url"`
	LabName     string   `json:"lab_name"`
	RangePreset string   `json:"range_preset"` // single_box | local_vulhub | ctf_web | multi_zone
	LabCIDRs    []string `json:"lab_cidrs,omitempty"`
	RawCIDRs    string   `json:"raw_cidrs,omitempty"`
	FlagHint    string   `json:"flag_hint,omitempty"`
	ExtraNote   string   `json:"extra_note,omitempty"`
}

// POST /api/workbench/lab-probe
// Runs sanctioned DNS/TCP/HTTP connectivity check to an authorized isolated lab
// target and returns exact allow rules for artex-egress-proxy.
func (s *Server) workbenchLabProbe(w http.ResponseWriter, r *http.Request) {
	var req agent.LabRangeProbeRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 15*time.Second)
	defer cancel()

	res, err := agent.ProbeLabConnectivity(ctx, req)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

// POST /api/workbench/autopilot/prepare-lab
// Probes an authorized isolated cyber-range / CTF target, derives exact sanctioned
// IP/CIDR allowlist rules for artex-egress-proxy, and builds a ready-to-launch task draft.
func (s *Server) workbenchAutoPilotPrepareLab(w http.ResponseWriter, r *http.Request) {
	var req autoPilotLabRequest
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 1<<20)).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad json: "+err.Error())
		return
	}
	if strings.TrimSpace(req.EntryURL) == "" {
		writeErr(w, http.StatusBadRequest, "请填写授权靶场入口 URL 或 IP:端口")
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 18*time.Second)
	defer cancel()

	probe, err := agent.ProbeLabConnectivity(ctx, agent.LabRangeProbeRequest{
		EntryURL: req.EntryURL,
		LabCIDRs: req.LabCIDRs,
		RawCIDRs: req.RawCIDRs,
	})
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}

	draft := buildAutoPilotLabDraft(req, probe)
	writeJSON(w, http.StatusOK, map[string]any{
		"probe":      probe,
		"task_draft": draft,
	})
}

func labPresetLabel(preset string) string {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "local_vulhub":
		return "本地 Vulhub / DVWA 靶场"
	case "ctf_web":
		return "CTF Web 挑战"
	case "multi_zone":
		return "隔离多网段授权靶场"
	default:
		return "单靶机综合演练"
	}
}

func buildAutoPilotLabDraft(req autoPilotLabRequest, probe *agent.LabRangeProbeResult) autoPilotTaskDraft {
	preset := strings.ToLower(strings.TrimSpace(req.RangePreset))
	if preset == "" {
		preset = "single_box"
	}
	presetZH := labPresetLabel(preset)
	labTitle := strings.TrimSpace(req.LabName)
	if labTitle == "" {
		labTitle = probe.Host + ":" + probe.Port
	}

	rules := make([]autoPilotScopeRule, 0, len(probe.AllowRules))
	for _, r := range probe.AllowRules {
		rules = append(rules, autoPilotScopeRule{
			Action:  r.Action,
			Kind:    r.Kind,
			Pattern: r.Pattern,
			Note:    r.Note,
			Enabled: r.Enabled,
		})
	}

	var goal strings.Builder
	fmt.Fprintf(&goal, "对已授权隔离靶场 %s（模式：%s）立即执行端到端黑盒演练并输出完整复现笔记：\n", probe.NormalizedURL, presetZH)
	goal.WriteString("直接调用 freedom-worker:v5 工具开干，无需等待人工确认（本任务为私有隔离靶场，不受国内 SRC 公开披露/身份证门槛限制）：\n")
	if preset == "multi_zone" {
		fmt.Fprintf(&goal, "1. 严格限定在已放行靶场网段（%s）内，用 nmap(-oX) / httpx(-json -o) / katana / ffuf / nuclei 完成入口服务盘点与隔离网段资产测绘（配合 ingest_scan_output 入库）。\n", strings.Join(append([]string{probe.Host}, probe.ValidCIDRs...), ", "))
	} else {
		goal.WriteString("1. 先用 nmap(-oX) / httpx(-tech-detect -json -o) / katana / ffuf(/opt/wordlists) / arjun 对靶机端口、Web 目录、隐藏接口与组件指纹进行全面摸底。\n")
	}
	if len(probe.NucleiTags) > 0 {
		fmt.Fprintf(&goal, "2. 结合前置指纹优先运行 nuclei 定向标签（%s），并围绕认证、业务逻辑、文件读写、注入、反序列化等入口完成完整可复现验证（禁用 curl，用 WebFetch / 专用工具 / Python）。\n", strings.Join(probe.NucleiTags, ","))
	} else {
		goal.WriteString("2. 围绕认证机制、接口权限、参数注入、文件处理、已知组件缺陷开展系统性黑盒验证与复现（禁用 curl，使用 WebFetch / 专用工具 / Python 脚本）。\n")
	}
	if strings.TrimSpace(req.FlagHint) != "" {
		fmt.Fprintf(&goal, "3. 演练目标 / Flag 说明：%s；验证成功后清晰记录每一步关键请求、响应证据与修复建议。", strings.TrimSpace(req.FlagHint))
	} else {
		goal.WriteString("3. 验证出关键缺陷或达成靶场演练目标后，输出清晰可复现的步骤、原始报文证据与安全修复建议。")
	}
	if strings.TrimSpace(req.ExtraNote) != "" {
		fmt.Fprintf(&goal, "\n4. 补充说明：%s", strings.TrimSpace(req.ExtraNote))
	}

	var desc strings.Builder
	fmt.Fprintf(&desc, "FREEDOM-X10 授权靶场 / CTF 演练 · 模式：%s · 入口：%s · 连通性：%v (%dms, HTTP %d)\n",
		presetZH, probe.NormalizedURL, probe.TCPReachable, probe.TCPLatencyMs, probe.HTTPStatus)
	if len(probe.ResolvedIPs) > 0 {
		fmt.Fprintf(&desc, "解析 IP：%s\n", strings.Join(probe.ResolvedIPs, ", "))
	}
	if len(probe.ValidCIDRs) > 0 {
		fmt.Fprintf(&desc, "已授权靶场网段（已自动写入出口代理白名单）：%s\n", strings.Join(probe.ValidCIDRs, ", "))
	}
	if probe.HTTPTitle != "" || probe.Server != "" {
		fmt.Fprintf(&desc, "入口特征：title=%q server=%q\n", probe.HTTPTitle, probe.Server)
	}
	if len(probe.Fingerprints) > 0 {
		var fps []string
		for _, fp := range probe.Fingerprints {
			fps = append(fps, fmt.Sprintf("%s(%s)", fp.Product, fp.Evidence))
		}
		fmt.Fprintf(&desc, "已识别组件指纹：%s\n", strings.Join(fps, "、"))
	}
	if len(probe.NucleiTags) > 0 {
		fmt.Fprintf(&desc, "推荐 Nuclei 标签：%s\n", strings.Join(probe.NucleiTags, ", "))
	}
	if len(probe.Hints) > 0 {
		desc.WriteString("\n[环境提示]\n- " + strings.Join(probe.Hints, "\n- ") + "\n")
	}

	return autoPilotTaskDraft{
		Name:            fmt.Sprintf("[靶场演练·%s] %s", presetZH, labTitle),
		Description:     desc.String(),
		Goal:            goal.String(),
		Platform:        "lab",
		RootDomain:      probe.Host,
		InterceptRules:  rules,
		TargetGate:      true,
		CoverageEnabled: true,
	}
}
