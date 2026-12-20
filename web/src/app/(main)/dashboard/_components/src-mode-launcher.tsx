"use client";

import * as React from "react";

import Link from "next/link";
import { useRouter } from "next/navigation";

import {
  BotIcon,
  Building2Icon,
  Code2Icon,
  CpuIcon,
  FileCheck2Icon,
  GlobeIcon,
  GraduationCapIcon,
  KeyRoundIcon,
  RadarIcon,
  RefreshCwIcon,
  RocketIcon,
  ShieldAlertIcon,
  ShieldCheckIcon,
  UsersIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardHeader } from "@/components/ui/card";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { RadioGroup, RadioGroupItem } from "@/components/ui/radio-group";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { AssetInterceptRuleInput, TaskCredentialInput, TaskTemplate } from "@/lib/types";
import { cn } from "@/lib/utils";

type ReportPlatformChoice = "auto" | "edusrc" | "enterprise" | "butian" | "cnvd";

interface LaunchMode {
  id: string;
  title: string;
  subtitle: string;
  badge: string;
  accent: string;
  icon: React.ElementType;
  templatePrefix: string;
  defaultPlatform: ReportPlatformChoice;
  showCredentialsByDefault?: boolean;
  extraChecklist: string;
}

const LAUNCH_MODES: LaunchMode[] = [
  {
    id: "edusrc-deep",
    title: "EDUSRC 单校精打",
    subtitle: "锁死本校主域及自有子域，无 FOFA 被动发现 + JS 接口抽提 + 只读高价值验证",
    badge: "EDUSRC · 锁面",
    accent: "text-cyan-400 border-cyan-500/30 bg-cyan-500/10",
    icon: GraduationCapIcon,
    templatePrefix: "EDUSRC 单校锁面精打",
    defaultPlatform: "edusrc",
    extraChecklist:
      "严禁探测目标高校关联企业、外包供应商或其他院校；仅保留具备实质危害的漏洞（身份证信息泄露须满足 >3 条有效 18 位校验和身份证，报告最多贴 4 条脱敏样本）。",
  },
  {
    id: "edusrc-quick",
    title: "EDUSRC 快速摸底",
    subtitle: "无账号黑盒优先，快速清点二级子域、未授权业务接口与敏感路径",
    badge: "黑盒 · 快速",
    accent: "text-sky-400 border-sky-500/30 bg-sky-500/10",
    icon: RadarIcon,
    templatePrefix: "EDUSRC 单校快速摸底",
    defaultPlatform: "edusrc",
    extraChecklist: "先调用 passive_scope_recon 与 js_surface_extract 摸清边缘业务系统，再对高价值读接口执行 auth_diff_probe 匿名核验。",
  },
  {
    id: "enterprise-src",
    title: "企业 SRC / 商业众测",
    subtitle: "严格限定授权企业资产清单，按 CIA 业务影响定级并生成企业 SRC 报告",
    badge: "企业 SRC",
    accent: "text-emerald-400 border-emerald-500/30 bg-emerald-500/10",
    icon: Building2Icon,
    templatePrefix: "企业 SRC / 商业众测",
    defaultPlatform: "enterprise",
    extraChecklist: "严格锁定授权域名范围，优先核验核心业务 API、未授权读取、越权对象与高危组件配置，输出符合企业 SRC 审核标准的脱敏证据。",
  },
  {
    id: "butian-src",
    title: "补天漏洞响应专项",
    subtitle: "适配补天事件型/通用型报告规范，明确厂商归属、产品特征与最小脱敏证明",
    badge: "补天标准",
    accent: "text-amber-400 border-amber-500/30 bg-amber-500/10",
    icon: ShieldCheckIcon,
    templatePrefix: "企业 SRC / 商业众测",
    defaultPlatform: "butian",
    extraChecklist: "报告按补天平台要求写清受影响厂商/单位全称、系统名称、事件型或通用型属性、复现步骤与最小脱敏证明。",
  },
  {
    id: "greybox-idor",
    title: "灰盒双账号越权精测",
    subtitle: "填入两组授权测试账号，自动对比匿名 / 账号 A / 账号 B 响应差分定位越权",
    badge: "高产 · 双账号",
    accent: "text-violet-400 border-violet-500/30 bg-violet-500/10",
    icon: UsersIcon,
    templatePrefix: "灰盒双账号越权与业务逻辑精测",
    defaultPlatform: "auto",
    showCredentialsByDefault: true,
    extraChecklist: "优先围绕带业务对象 ID 的读接口与导出接口，使用 auth_diff_probe 做同结构双账号只读差分对照，验证水平/垂直越权与状态校验缺失。",
  },
  {
    id: "api-ai-special",
    title: "API / 小程序 / AI 专项",
    subtitle: "针对前后端分离 SPA、REST/GraphQL 接口或 AI/RAG/MCP 业务进行接口面审计",
    badge: "接口 · AI",
    accent: "text-fuchsia-400 border-fuchsia-500/30 bg-fuchsia-500/10",
    icon: CpuIcon,
    templatePrefix: "API / GraphQL / WebSocket / 小程序接口专项",
    defaultPlatform: "auto",
    extraChecklist: "优先使用 js_surface_extract 提取前端构建包中的隐藏 API、管理路由与参数名，再逐一进行只读权限边界核验。",
  },
];

const FORBIDDEN_SENSITIVE_SUFFIXES = [
  ".gov",
  ".gov.cn",
  ".mil",
  ".mil.cn",
  ".gov.hk",
  ".gov.mo",
  ".gov.tw",
  ".gov.uk",
  ".gouv.fr",
  ".gob.es",
];

function extractHost(raw: string): string {
  const s = raw.trim().toLowerCase();
  if (!s) return "";
  let host = "";
  try {
    const withScheme = /^https?:\/\//i.test(s) ? s : `https://${s}`;
    const u = new URL(withScheme);
    host = u.hostname.replace(/\.+$/, "");
  } catch {
    host = s.replace(/^https?:\/\//i, "").split("/")[0]?.split(":")[0]?.replace(/\.+$/, "") ?? "";
  }
  if (!host || isIPv4(host)) return host;
  const parts = host.split(".");
  if (parts.length <= 2) return host;
  const twoLevel = new Set([
    "edu.cn", "com.cn", "org.cn", "net.cn", "ac.cn", "gov.cn", "mil.cn",
    "edu.hk", "com.hk", "edu.tw", "com.tw", "edu.mo", "com.mo",
    "co.uk", "ac.uk", "co.jp", "ac.jp", "edu.au", "com.au", "edu.sg",
  ]);
  const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
  if (twoLevel.has(lastTwo)) {
    return parts.length >= 3 ? `${parts[parts.length - 3]}.${lastTwo}` : host;
  }
  return lastTwo;
}

function isIPv4(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function checkForbiddenDomain(host: string): string | null {
  if (!host) return null;
  for (const suffix of FORBIDDEN_SENSITIVE_SUFFIXES) {
    if (host.endsWith(suffix) || host === suffix.slice(1)) {
      return `合规熔断：禁止对政府或军事敏感域名（${host}）发起任何探测或任务。`;
    }
  }
  return null;
}

function inferPlatform(choice: ReportPlatformChoice, host: string, orgName: string): "edusrc" | "enterprise" | "butian" | "cnvd" {
  if (choice !== "auto") return choice;
  const hay = `${host} ${orgName}`.toLowerCase();
  if (hay.includes("cnvd") || hay.includes("通用型") || hay.includes("源码审计")) {
    return "cnvd";
  }
  if (hay.includes(".edu.cn") || hay.includes(".edu") || hay.includes("大学") || hay.includes("学院") || hay.includes("高校")) {
    return "edusrc";
  }
  if (hay.includes("补天") || hay.includes("butian")) {
    return "butian";
  }
  return "enterprise";
}

function platformLabel(p: "edusrc" | "enterprise" | "butian" | "cnvd"): string {
  if (p === "cnvd") return "CNVD 通用型/组件平台";
  if (p === "edusrc") return "EDUSRC 教育漏洞平台";
  if (p === "butian") return "补天漏洞响应平台";
  return "企业 SRC / 商业众测";
}

export function SrcModeLauncher({ trafficCaptureOn }: { trafficCaptureOn?: boolean }) {
  const router = useRouter();
  const [templates, setTemplates] = React.useState<TaskTemplate[]>([]);
  const [selectedMode, setSelectedMode] = React.useState<LaunchMode | null>(null);
  const [targetInput, setTargetInput] = React.useState("");
  const [orgName, setOrgName] = React.useState("");
  const [platform, setPlatform] = React.useState<ReportPlatformChoice>("auto");
  const [extraNote, setExtraNote] = React.useState("");
  const [showCreds, setShowCreds] = React.useState(false);
  const [credAUser, setCredAUser] = React.useState("");
  const [credAPass, setCredAPass] = React.useState("");
  const [credBUser, setCredBUser] = React.useState("");
  const [credBPass, setCredBPass] = React.useState("");
  const [submitting, setSubmitting] = React.useState(false);

  // ── 1-Click Auto-Pilot State (Give 1 target -> run end-to-end automatically) ──
  const [autoMode, setAutoMode] = React.useState<"web" | "cnvd">("web");
  const [autoTarget, setAutoTarget] = React.useState("");
  const [autoRepos, setAutoRepos] = React.useState<Array<{ name: string; rel_path: string }>>([]);
  const [autoRepo, setAutoRepo] = React.useState("");
  const [autoCloneUrl, setAutoCloneUrl] = React.useState("");
  const [autoStage, setAutoStage] = React.useState<string>("");

  const refreshRepos = React.useCallback(() => {
    api
      .workbenchAuditRepos()
      .then((r) => {
        setAutoRepos(r.repos ?? []);
        if (!autoRepo && r.repos?.length > 0) setAutoRepo(r.repos[0].rel_path);
      })
      .catch(() => {
        // Non-fatal
      });
  }, [autoRepo]);

  React.useEffect(() => {
    api
      .taskTemplates()
      .then(setTemplates)
      .catch(() => {
        // Non-fatal: launcher still works with built-in prompt fallback.
      });
    refreshRepos();
  }, [refreshRepos]);

  const autoHost = extractHost(autoTarget);
  const autoForbidden = checkForbiddenDomain(autoHost);

  async function handleAutoPilotWeb(e: React.FormEvent) {
    e.preventDefault();
    if (autoStage) return;
    if (!autoHost) {
      toast.error("请输入已授权的目标域名或 URL");
      return;
    }
    if (autoForbidden) {
      toast.error(autoForbidden);
      return;
    }
    setAutoStage("① 零 Token 自动测绘：被动子域 + 组件指纹 + JS 高危接口 + 匿名差分…");
    try {
      const prep = await api.workbenchAutoPilotPrepareWeb({
        target_url: autoTarget.trim(),
        platform: "auto",
        include_passive: true,
        include_search: false,
      });
      setAutoStage(
        `② 前置发现 ${prep.summary.hosts_probed} 主机 / ${prep.summary.fingerprints} 组件 / ${prep.summary.endpoints} 接口，正在拉起 AI 全托管任务…`,
      );
      const created = await api.createTask({
        name: prep.task_draft.name,
        description: prep.task_draft.description,
        goal: prep.task_draft.goal,
        interceptRules: prep.task_draft.intercept_rules,
        targetGate: prep.task_draft.target_gate,
        coverageEnabled: prep.task_draft.coverage_enabled,
      });
      toast.success(
        `全自动托管已启动（前置发现 ${prep.summary.fingerprints} 组件 · ${prep.summary.endpoints} 接口 · ${prep.summary.unauth_signal_hits} 匿名信号）`,
      );
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`全自动启动失败：${(err as Error).message}`);
    } finally {
      setAutoStage("");
    }
  }

  async function handleAutoPilotCNVD(e: React.FormEvent) {
    e.preventDefault();
    if (autoStage) return;
    let targetRepo = autoRepo;
    const rawUrl = autoCloneUrl.trim();
    if (!targetRepo && !rawUrl) {
      toast.error("请选择本地源码仓库，或直接粘贴 GitHub / Gitee 开源仓库地址");
      return;
    }
    try {
      if (rawUrl) {
        setAutoStage("⓪ 正在安全浅克隆公开开源仓库入库（禁用符号链接）…");
        const cloned = await api.workbenchCloneAuditRepo({ repo_url: rawUrl });
        targetRepo = cloned.rel_path;
        setAutoCloneUrl("");
        refreshRepos();
        setAutoRepo(cloned.rel_path);
      }
      setAutoStage("① 零 Token 深度预扫：Git Diff 增量 + 跨文件调用链 + 8 类高危 Sink + 全局鉴权清单…");
      const prep = await api.workbenchAutoPilotPrepareCNVD({
        repo_path: targetRepo,
      });
      setAutoStage(
        `② 定位 ${prep.summary.reachable_chains ?? 0} 条路由直达调用链 / ${prep.summary.git_diff_findings ?? 0} 增量线索 / ${prep.summary.total_sinks} 高危 Sink，正拉起审计+证伪双阶段任务…`,
      );
      const created = await api.createTask({
        name: prep.task_draft.name,
        description: prep.task_draft.description,
        goal: prep.task_draft.goal,
        interceptRules: prep.task_draft.intercept_rules,
        targetGate: prep.task_draft.target_gate,
        coverageEnabled: prep.task_draft.coverage_enabled,
      });
      toast.success(
        `CNVD 全自动深度审计已启动（调用链 ${prep.summary.reachable_chains ?? 0} · 增量 Diff ${prep.summary.git_diff_findings ?? 0} · Sink ${prep.summary.total_sinks}）`,
      );
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`CNVD 源码全自动启动失败：${(err as Error).message}`);
    } finally {
      setAutoStage("");
    }
  }

  const openMode = (mode: LaunchMode) => {
    setSelectedMode(mode);
    setPlatform(mode.defaultPlatform);
    setShowCreds(Boolean(mode.showCredentialsByDefault));
    setExtraNote("");
  };

  const host = extractHost(targetInput);
  const forbiddenError = checkForbiddenDomain(host);
  const resolvedPlatform = inferPlatform(platform, host, orgName);

  async function handleLaunch(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedMode || submitting) return;
    if (!host) {
      toast.error("请输入已授权的目标主域名或 URL");
      return;
    }
    if (forbiddenError) {
      toast.error(forbiddenError);
      return;
    }

    setSubmitting(true);
    try {
      const matchedTpl = templates.find((tpl) => tpl.name.startsWith(selectedMode.templatePrefix));
      const labelOrg = orgName.trim() || host;
      const platLabel = platformLabel(resolvedPlatform);
      const taskName = `[${selectedMode.title}] ${labelOrg} (${host})`;

      const baseDescription = matchedTpl?.description
        ? matchedTpl.description
            .replaceAll("{目标主域}", host)
            .replaceAll("{域名}", host)
            .replaceAll("{校名}", labelOrg)
            .replaceAll("{目标}", labelOrg)
        : `授权评估目标：${labelOrg}（主域：${host}）· 模式：${selectedMode.title} · 报告标准：${platLabel}`;

      let description = `${baseDescription}\n\n[快捷作战台配置]\n- 授权目标主域：${host}\n- 目标单位名称：${labelOrg}\n- 报告平台标准：${platLabel}（platform=${resolvedPlatform}）${extraNote.trim() ? `\n- 补充聚焦说明：${extraNote.trim()}` : ""}`;

      // Keep Goal concise and directly actionable so Goal Decomposer reliably produces structured goals
      // and Workers execute immediately instead of stalling to ask for parameter confirmation.
      let goal = [
        `对已授权目标 ${targetInput.trim()} （主域 ${host} 及其自有子域，模式：${selectedMode.title}）立即执行安全评估并输出符合【${platLabel}】标准的真实漏洞报告。`,
        "直接调用工具开干，无需等待人工确认参数：",
        `1. 先用 passive_scope_recon(root_domain="${host}") 与 js_surface_extract 提取非 www 业务/管理子域与前端 API 接口。`,
        `2. 重点核验未授权敏感数据读取、越权访问（含 auth_diff_probe 匿名/双账号差分）、认证接管、文件读写/导出风险、业务参数注入/SSRF 与高危组件缺陷（禁用 curl，统一使用 WebFetch）。`,
        `3. 严格锁面 ${host} 及其自有子域，严禁政府/军事域与关联企业；过滤零危害噪声（身份证泄露须 >3 条有效 18 位号）。`,
        selectedMode.extraChecklist,
      ].join("\n");

      // Silently run deterministic 0-token pre-flight and put structured intelligence in Description
      try {
        const prep = await api.workbenchAutoPilotPrepareWeb({
          target_url: targetInput.trim(),
          org_name: labelOrg,
          platform: resolvedPlatform,
          include_passive: true,
          include_search: false,
          extra_note: extraNote.trim(),
        });
        description = `${prep.task_draft.description}\n\n${description}`;
        const modeExtra: string[] = [prep.task_draft.goal, `模式专项要点（${selectedMode.title}）：${selectedMode.extraChecklist}`];
        if (credAUser.trim() || credBUser.trim()) {
          modeExtra.push("已配置授权测试账号凭证，请结合任务凭证做登录态与跨账号水平/垂直越权差分核验。");
        }
        goal = modeExtra.join("\n");
      } catch {
        // Non-fatal fallback: keep concise goal & description above.
      }

      const interceptRules: AssetInterceptRuleInput[] = [
        {
          enabled: true,
          action: "allow",
          kind: isIPv4(host) ? "exact_ip" : "domain_suffix",
          pattern: host,
          note: `快捷作战台授权范围锁面 (${selectedMode.title})`,
        },
      ];

      const credentials: TaskCredentialInput[] = [];
      if (credAUser.trim()) {
        credentials.push({
          domain: host,
          username: credAUser.trim(),
          password: credAPass,
          note: "授权测试账号 A（灰盒基准/越权对照）",
        });
      }
      if (credBUser.trim()) {
        credentials.push({
          domain: host,
          username: credBUser.trim(),
          password: credBPass,
          note: "授权测试账号 B（跨账号越权对照）",
        });
      }

      const created = await api.createTask({
        name: taskName,
        categoryId: matchedTpl?.category_id ?? undefined,
        description,
        goal,
        interceptRules,
        credentials,
        targetGate: true,
        coverageEnabled: true,
      });

      toast.success(`任务已创建并启动：${taskName}`);
      setSelectedMode(null);
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`创建任务失败：${(err as Error).message}`);
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <>
      <Card className="border-cyan-500/25">
        <CardHeader className="pb-2">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <div className="flex items-center gap-2">
              <div className="flex size-8 items-center justify-center rounded-lg border border-cyan-400/35 bg-cyan-500/15 text-cyan-400">
                <RocketIcon className="size-4" />
              </div>
              <div>
                <div className="flex flex-wrap items-center gap-2">
                  <h2 className="font-pixel text-sm font-bold tracking-wider text-cyan-200">
                    FREEDOM-X10 // SRC 快捷作战台
                  </h2>
                  <Badge variant="outline" className="font-pixel border-cyan-400/60 bg-cyan-500/15 text-[10px] tracking-wider text-cyan-200">
                    SELECT MODE
                  </Badge>
                </div>
                <p className="text-xs text-muted-foreground">
                  选择对应安全评估类型，自动锁死授权域名边界、加载内置 JS/被动枚举/越权差分工具，并匹配 EDUSRC / 企业 SRC / 补天报告模板
                </p>
              </div>
            </div>

            <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
              <Link href="/function/workbench">
                <Button size="sm" className="font-pixel h-7 gap-1.5 border border-cyan-400/60 bg-cyan-500/20 px-2.5 text-[11px] text-cyan-200 hover:bg-cyan-500/35">
                  <CpuIcon className="size-3.5" />
                  进入双引擎作战台（测绘/差分/CNVD审计）
                </Button>
              </Link>
              <Link href="/function/findings">
                <Button variant="outline" size="sm" className="h-7 gap-1.5 px-2.5 text-xs">
                  <FileCheck2Icon className="size-3.5 text-emerald-400" />
                  四平台报告导出
                </Button>
              </Link>
              <Link href="/system/llm">
                <Button variant="outline" size="sm" className="h-7 gap-1.5 px-2.5 text-xs">
                  <BotIcon className="size-3.5 text-cyan-400" />
                  LLM 模型配置
                </Button>
              </Link>
              {trafficCaptureOn === false && (
                <Link href="/system/settings">
                  <Button
                    variant="outline"
                    size="sm"
                    className="h-7 gap-1.5 border-amber-500/40 bg-amber-500/10 px-2.5 text-xs text-amber-300 hover:bg-amber-500/20"
                  >
                    <ShieldAlertIcon className="size-3.5" />
                    请开启抓包取证
                  </Button>
                </Link>
              )}
            </div>
          </div>
        </CardHeader>

        <CardContent className="space-y-4">
          {/* ── 1-Click Auto-Pilot Hero Box (Zero Manual Tab Hopping) ── */}
          <div className="rounded border-2 border-cyan-400/50 bg-slate-950/65 p-3.5 shadow-[4px_4px_0_rgba(0,229,255,0.22)]">
            <div className="mb-2.5 flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2">
                <span className="font-pixel inline-flex items-center gap-1.5 text-xs font-bold tracking-wider text-emerald-300">
                  <ZapIcon className="size-3.5 text-amber-300" />
                  一键全自动托管（AUTO-PILOT · 给一个目标全程自己搞）
                </span>
                <span className="text-[11px] text-muted-foreground">
                  自动串联：0-Token 前置测绘/指纹/接口/差分（或源码 Sink 扫描） → 自动拉起 AI 全程深挖 → 自动脱敏出报告
                </span>
              </div>
              <div className="flex items-center gap-1 rounded border border-border/70 bg-background/50 p-0.5 text-[11px]">
                <button
                  type="button"
                  onClick={() => setAutoMode("web")}
                  className={cn(
                    "flex items-center gap-1 rounded px-2.5 py-1 font-medium transition-colors",
                    autoMode === "web" ? "bg-cyan-500/25 text-cyan-200" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <GlobeIcon className="size-3" />
                  Web 目标全自动
                </button>
                <button
                  type="button"
                  onClick={() => setAutoMode("cnvd")}
                  className={cn(
                    "flex items-center gap-1 rounded px-2.5 py-1 font-medium transition-colors",
                    autoMode === "cnvd" ? "bg-emerald-500/25 text-emerald-200" : "text-muted-foreground hover:text-foreground",
                  )}
                >
                  <Code2Icon className="size-3" />
                  CNVD 源码全自动
                </button>
              </div>
            </div>

            {autoMode === "web" ? (
              <form onSubmit={handleAutoPilotWeb} className="space-y-2">
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    value={autoTarget}
                    onChange={(e) => setAutoTarget(e.target.value)}
                    placeholder="直接粘贴已授权目标域名或 URL（如 example.edu.cn / https://app.example.com），无需多余配置"
                    className="flex-1 font-mono text-xs"
                    disabled={Boolean(autoStage)}
                  />
                  <Button
                    type="submit"
                    disabled={Boolean(autoStage) || !autoHost || Boolean(autoForbidden)}
                    className="font-pixel gap-1.5 shrink-0 bg-cyan-500 text-slate-950 hover:bg-cyan-400"
                  >
                    {autoStage ? <Spinner data-icon="inline-start" /> : <ZapIcon className="size-4" />}
                    {autoStage ? "全自动准备中…" : "一键全自动开挖"}
                  </Button>
                </div>
                {autoForbidden && <p className="text-xs font-medium text-destructive">{autoForbidden}</p>}
                {autoStage && <p className="font-mono text-xs text-cyan-300 animate-pulse">{autoStage}</p>}
              </form>
            ) : (
              <form onSubmit={handleAutoPilotCNVD} className="space-y-2">
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    value={autoCloneUrl}
                    onChange={(e) => setAutoCloneUrl(e.target.value)}
                    placeholder="直接贴 GitHub / Gitee 公开仓库地址一键克隆并开审（或从右侧选已有仓库）"
                    className="flex-1 font-mono text-xs"
                    disabled={Boolean(autoStage)}
                  />
                  {autoRepos.length > 0 && (
                    <select
                      value={autoRepo}
                      onChange={(e) => setAutoRepo(e.target.value)}
                      disabled={Boolean(autoStage) || Boolean(autoCloneUrl.trim())}
                      className="h-9 rounded border border-input bg-background px-2.5 font-mono text-xs sm:w-44"
                    >
                      {autoRepos.map((r) => (
                        <option key={r.rel_path} value={r.rel_path}>
                          {r.name}
                        </option>
                      ))}
                    </select>
                  )}
                  <Button
                    type="button"
                    variant="outline"
                    size="icon"
                    onClick={refreshRepos}
                    disabled={Boolean(autoStage)}
                    title="刷新本地源码目录"
                  >
                    <RefreshCwIcon className="size-3.5" />
                  </Button>
                  <Button
                    type="submit"
                    disabled={Boolean(autoStage) || (!autoRepo && !autoCloneUrl.trim())}
                    className="font-pixel gap-1.5 shrink-0 bg-emerald-500 text-slate-950 hover:bg-emerald-400"
                  >
                    {autoStage ? <Spinner data-icon="inline-start" /> : <Code2Icon className="size-4" />}
                    {autoStage ? "全自动准备中…" : autoCloneUrl.trim() ? "克隆并一键挖 CNVD" : "一键全自动挖 CNVD"}
                  </Button>
                </div>
                {autoStage && <p className="font-mono text-xs text-emerald-300 animate-pulse">{autoStage}</p>}
              </form>
            )}
          </div>

          <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2 lg:grid-cols-3">
            {LAUNCH_MODES.map((mode) => {
              const Icon = mode.icon;
              return (
                <button
                  key={mode.id}
                  type="button"
                  onClick={() => openMode(mode)}
                  className="mecha-hud-card group flex flex-col items-start gap-2 rounded-xl border border-border/70 bg-background/55 p-3.5 text-left backdrop-blur-md"
                >
                  <div className="flex w-full items-center justify-between gap-2">
                    <div className={cn("flex size-8 items-center justify-center rounded-lg border", mode.accent)}>
                      <Icon className="size-4" />
                    </div>
                    <Badge variant="outline" className={cn("font-mono text-[10px]", mode.accent)}>
                      {mode.badge}
                    </Badge>
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center gap-1.5 text-sm font-semibold group-hover:text-cyan-300 transition-colors">
                      {mode.title}
                    </div>
                    <p className="line-clamp-2 text-xs leading-relaxed text-muted-foreground">{mode.subtitle}</p>
                  </div>
                </button>
              );
            })}
          </div>
        </CardContent>
      </Card>

      <Dialog open={selectedMode !== null} onOpenChange={(open) => !open && !submitting && setSelectedMode(null)}>
        <DialogContent className="sm:max-w-lg">
          <form onSubmit={handleLaunch} className="flex flex-col gap-4">
            <DialogHeader>
              <DialogTitle className="flex items-center gap-2">
                {selectedMode && <selectedMode.icon className="size-4 text-cyan-400" />}
                启动：{selectedMode?.title}
              </DialogTitle>
              <DialogDescription>
                {selectedMode?.subtitle}
              </DialogDescription>
            </DialogHeader>

            <div className="space-y-3.5">
              <div className="space-y-1.5">
                <Label htmlFor="launcher-target">授权目标主域名或 URL *</Label>
                <Input
                  id="launcher-target"
                  value={targetInput}
                  onChange={(e) => setTargetInput(e.target.value)}
                  placeholder="例如：example.edu.cn 或 https://app.example.com"
                  autoFocus
                  disabled={submitting}
                />
                {host && !forbiddenError && (
                  <p className="font-mono text-[11px] text-emerald-400">
                    ✓ 自动范围锁面：仅允许 {isIPv4(host) ? host : `${host} 及 *.${host}`}（内置政军域红线生效）
                  </p>
                )}
                {forbiddenError && (
                  <p className="text-xs font-medium text-destructive">{forbiddenError}</p>
                )}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="launcher-org">目标单位 / 学校名称（可选，用于报告抬头）</Label>
                <Input
                  id="launcher-org"
                  value={orgName}
                  onChange={(e) => setOrgName(e.target.value)}
                  placeholder="例如：XX 大学 / XX 科技有限公司"
                  disabled={submitting}
                />
              </div>

              <div className="space-y-2">
                <div className="flex items-center justify-between">
                  <Label>漏洞报告平台格式</Label>
                  <Badge variant="outline" className="font-mono text-[10px] text-cyan-300 border-cyan-500/35">
                    当前匹配：{platformLabel(resolvedPlatform)}
                  </Badge>
                </div>
                <RadioGroup
                  value={platform}
                  onValueChange={(v) => setPlatform(v as ReportPlatformChoice)}
                  className="grid grid-cols-2 gap-2"
                >
                  <label
                    htmlFor="launch-plat-auto"
                    className="flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-2 text-xs hover:border-cyan-400/50"
                  >
                    <RadioGroupItem id="launch-plat-auto" value="auto" />
                    自动识别（推荐）
                  </label>
                  <label
                    htmlFor="launch-plat-edu"
                    className="flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-2 text-xs hover:border-cyan-400/50"
                  >
                    <RadioGroupItem id="launch-plat-edu" value="edusrc" />
                    EDUSRC 模板
                  </label>
                  <label
                    htmlFor="launch-plat-ent"
                    className="flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-2 text-xs hover:border-cyan-400/50"
                  >
                    <RadioGroupItem id="launch-plat-ent" value="enterprise" />
                    企业 SRC 模板
                  </label>
                  <label
                    htmlFor="launch-plat-bt"
                    className="flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-2 text-xs hover:border-cyan-400/50"
                  >
                    <RadioGroupItem id="launch-plat-bt" value="butian" />
                    补天平台模板
                  </label>
                  <label
                    htmlFor="launch-plat-cnvd"
                    className="col-span-2 flex cursor-pointer items-center gap-2 rounded-lg border px-2.5 py-2 text-xs hover:border-cyan-400/50"
                  >
                    <RadioGroupItem id="launch-plat-cnvd" value="cnvd" />
                    CNVD 通用型 / 组件标准模板
                  </label>
                </RadioGroup>
              </div>

              <div className="space-y-2 rounded-lg border border-border/70 bg-muted/20 p-3">
                <button
                  type="button"
                  onClick={() => setShowCreds((v) => !v)}
                  className="flex w-full items-center justify-between text-xs font-medium"
                >
                  <span className="flex items-center gap-1.5">
                    <KeyRoundIcon className="size-3.5 text-violet-400" />
                    授权测试账号（可选 · 填入可大幅提升越权/逻辑漏洞发现率）
                  </span>
                  <span className="text-[11px] text-muted-foreground">{showCreds ? "收起" : "展开"}</span>
                </button>
                {showCreds && (
                  <div className="grid grid-cols-2 gap-2 pt-1">
                    <Input
                      value={credAUser}
                      onChange={(e) => setCredAUser(e.target.value)}
                      placeholder="账号 A（用户名/手机号）"
                      disabled={submitting}
                    />
                    <Input
                      type="password"
                      value={credAPass}
                      onChange={(e) => setCredAPass(e.target.value)}
                      placeholder="账号 A 密码"
                      disabled={submitting}
                    />
                    <Input
                      value={credBUser}
                      onChange={(e) => setCredBUser(e.target.value)}
                      placeholder="账号 B（越权对照，可选）"
                      disabled={submitting}
                    />
                    <Input
                      type="password"
                      value={credBPass}
                      onChange={(e) => setCredBPass(e.target.value)}
                      placeholder="账号 B 密码"
                      disabled={submitting}
                    />
                  </div>
                )}
              </div>

              <div className="space-y-1.5">
                <Label htmlFor="launcher-note">补充聚焦说明（可选）</Label>
                <Textarea
                  id="launcher-note"
                  rows={2}
                  value={extraNote}
                  onChange={(e) => setExtraNote(e.target.value)}
                  placeholder="例如：重点看教务/科研二级子域，跳过纯静态官网宣传页..."
                  disabled={submitting}
                />
              </div>
            </div>

            <DialogFooter>
              <Button type="button" variant="outline" onClick={() => setSelectedMode(null)} disabled={submitting}>
                取消
              </Button>
              <Button type="submit" disabled={submitting || !host || Boolean(forbiddenError)} className="gap-1.5">
                {submitting ? <Spinner data-icon="inline-start" /> : <RocketIcon className="size-3.5" />}
                {submitting ? "正在创建任务…" : "立即创建并开始评估"}
              </Button>
            </DialogFooter>
          </form>
        </DialogContent>
      </Dialog>
    </>
  );
}
