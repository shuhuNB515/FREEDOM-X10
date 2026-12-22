"use client";

import * as React from "react";

import { useRouter } from "next/navigation";

import {
  ArrowRightIcon,
  Code2Icon,
  CopyIcon,
  CpuIcon,
  DownloadIcon,
  FileCodeIcon,
  FingerprintIcon,
  FlagIcon,
  FolderCodeIcon,
  GitBranchIcon,
  GitCompareArrowsIcon,
  LayersIcon,
  NetworkIcon,
  RadarIcon,
  RefreshCwIcon,
  RocketIcon,
  SearchIcon,
  ShieldAlertIcon,
  SparklesIcon,
  Trash2Icon,
  UploadIcon,
  ZapIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Card, CardContent, CardDescription, CardHeader, CardTitle } from "@/components/ui/card";
import { Checkbox } from "@/components/ui/checkbox";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Spinner } from "@/components/ui/spinner";
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { AssetInterceptRuleInput } from "@/lib/types";
import { cn } from "@/lib/utils";

type SurfaceResult = Awaited<ReturnType<typeof api.workbenchSurfaceScan>>;
type BatchTriageResult = Awaited<ReturnType<typeof api.workbenchBatchTriage>>;
type LabProbeResult = Awaited<ReturnType<typeof api.workbenchLabProbe>>;
type ImportAPIsResult = Awaited<ReturnType<typeof api.workbenchImportAPIs>>;
type AuthDiffResult = Awaited<ReturnType<typeof api.workbenchAuthDiff>>;
type CodeAuditResult = Awaited<ReturnType<typeof api.workbenchCodeAudit>>;
type GitDiffAuditResult = Awaited<ReturnType<typeof api.workbenchGitDiffAudit>>;
type CallGraphVariantResult = Awaited<ReturnType<typeof api.workbenchCallGraphVariant>>;
type AuditRepo = { name: string; rel_path: string; updated_at: string };

const VARIANT_PRESET_OPTIONS = [
  { key: "mybatis_dollar", label: "MyBatis ${} 动态拼接" },
  { key: "file_io_path", label: "文件读写/解压路径" },
  { key: "exec_expr", label: "命令/表达式执行" },
  { key: "deser_parse", label: "反序列化/解析入口" },
  { key: "ssrf_fetch", label: "服务端出站 HTTP" },
  { key: "anon_route", label: "显式匿名放行注解" },
] as const;

const RISK_TAG_STYLES: Record<string, string> = {
  AUTH_ADMIN: "border-rose-500/50 bg-rose-500/15 text-rose-300",
  FILE_IO: "border-amber-500/50 bg-amber-500/15 text-amber-300",
  IDOR_OBJ: "border-violet-500/50 bg-violet-500/15 text-violet-300",
  SSRF_URL: "border-orange-500/50 bg-orange-500/15 text-orange-300",
  QUERY_INJ: "border-red-500/50 bg-red-500/15 text-red-300",
  AUTH_FLOW: "border-cyan-500/50 bg-cyan-500/15 text-cyan-300",
  BUSINESS_API: "border-slate-500/40 bg-slate-500/15 text-slate-300",
};

const TIER_STYLES: Record<string, string> = {
  L3: "border-rose-500/60 bg-rose-500/20 text-rose-200",
  L2: "border-cyan-500/60 bg-cyan-500/20 text-cyan-200",
  L1: "border-amber-500/50 bg-amber-500/15 text-amber-200",
  L0: "border-slate-500/40 bg-slate-500/10 text-slate-400",
};

const SINK_SEV_STYLES: Record<string, string> = {
  critical: "border-rose-500/70 bg-rose-500/20 text-rose-200",
  high: "border-orange-500/60 bg-orange-500/20 text-orange-200",
  medium: "border-amber-500/50 bg-amber-500/15 text-amber-200",
};

function parseHeaderLines(raw: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of raw.split(/\r?\n/)) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const idx = trimmed.indexOf(":");
    if (idx > 0) {
      const k = trimmed.slice(0, idx).trim();
      const v = trimmed.slice(idx + 1).trim();
      if (k && v) out[k] = v;
    } else if (trimmed.includes("=")) {
      // Allow pasting raw Cookie string directly
      out.Cookie = trimmed;
    } else {
      out.Authorization = trimmed;
    }
  }
  return out;
}

function isIPv4(host: string): boolean {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host);
}

function extractRegistrableRoot(raw: string): string {
  const host = raw.trim().toLowerCase().replace(/:\d+$/, "").replace(/\.+$/, "");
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

export default function FreedomWorkbenchPage() {
  const router = useRouter();
  const [activeTab, setActiveTab] = React.useState<"surface" | "diff" | "batch" | "lab" | "audit">("surface");

  // ── Tab 1: Web Surface & Component Fingerprinting ──
  const [targetUrl, setTargetUrl] = React.useState("");
  const [includePassive, setIncludePassive] = React.useState(true);
  const [includeSearch, setIncludeSearch] = React.useState(false);
  const [scanningSurface, setScanningSurface] = React.useState(false);
  const [surfaceData, setSurfaceData] = React.useState<SurfaceResult | null>(null);
  const [selectedRiskTag, setSelectedRiskTag] = React.useState<string>("ALL");
  const [selectedApiUrls, setSelectedApiUrls] = React.useState<Set<string>>(new Set());
  const [dispatchingAI, setDispatchingAI] = React.useState(false);

  // ── Tab 2: Multi-Account Auth Diff & Traffic / HAR / Swagger Import ──
  const [diffRootDomain, setDiffRootDomain] = React.useState("");
  const [diffUrlsText, setDiffUrlsText] = React.useState("");
  const [acctAHeaders, setAcctAHeaders] = React.useState("");
  const [acctBHeaders, setAcctBHeaders] = React.useState("");
  const [trafficHostFilter, setTrafficHostFilter] = React.useState("");
  const [loadingTraffic, setLoadingTraffic] = React.useState(false);
  const [runningDiff, setRunningDiff] = React.useState(false);
  const [diffData, setDiffData] = React.useState<AuthDiffResult | null>(null);
  const [importContent, setImportContent] = React.useState("");
  const [importSwaggerUrl, setImportSwaggerUrl] = React.useState("");
  const [importBaseUrl, setImportBaseUrl] = React.useState("");
  const [importingApis, setImportingApis] = React.useState(false);
  const [importResult, setImportResult] = React.useState<ImportAPIsResult | null>(null);

  // ── Tab 3: Batch Black-Box Triage & Queue Dispatch ──
  const [batchRawText, setBatchRawText] = React.useState("");
  const [runningBatch, setRunningBatch] = React.useState(false);
  const [batchData, setBatchData] = React.useState<BatchTriageResult | null>(null);
  const [batchFilter, setBatchFilter] = React.useState<"all" | "high" | "fp" | "alive">("all");
  const [selectedBatchUrls, setSelectedBatchUrls] = React.useState<Set<string>>(new Set());
  const [batchPlatform, setBatchPlatform] = React.useState<"auto" | "edusrc" | "enterprise" | "butian" | "cnvd">("auto");
  const [dispatchingBatch, setDispatchingBatch] = React.useState(false);

  // ── Tab 4: Authorized Cyber-Range / CTF Lab Connectivity & Launch ──
  const [labEntryUrl, setLabEntryUrl] = React.useState("");
  const [labName, setLabName] = React.useState("");
  const [labPreset, setLabPreset] = React.useState<"single_box" | "local_vulhub" | "ctf_web" | "multi_zone">("single_box");
  const [labRawCidrs, setLabRawCidrs] = React.useState("");
  const [labFlagHint, setLabFlagHint] = React.useState("");
  const [labExtraNote, setLabExtraNote] = React.useState("");
  const [probingLab, setProbingLab] = React.useState(false);
  const [launchingLab, setLaunchingLab] = React.useState(false);
  const [labProbe, setLabProbe] = React.useState<LabProbeResult | null>(null);

  // ── Tab 3: CNVD Generic White-Box Code Audit ──
  const [auditRoot, setAuditRoot] = React.useState("/mnt/extra/audit_targets");
  const [auditRepos, setAuditRepos] = React.useState<AuditRepo[]>([]);
  const [selectedRepo, setSelectedRepo] = React.useState("");
  const [loadingRepos, setLoadingRepos] = React.useState(false);
  const [cloneRepoUrl, setCloneRepoUrl] = React.useState("");
  const [cloneBranch, setCloneBranch] = React.useState("");
  const [cloningRepo, setCloningRepo] = React.useState(false);
  const [deletingRepo, setDeletingRepo] = React.useState<string | null>(null);
  const [runningAudit, setRunningAudit] = React.useState(false);
  const [auditData, setAuditData] = React.useState<CodeAuditResult | null>(null);
  const [sinkCategoryFilter, setSinkCategoryFilter] = React.useState<string>("ALL");

  // Advanced CNVD sub-engines: Git Diff + Cross-File Call Graph + Variant Analysis
  const [diffBaseRef, setDiffBaseRef] = React.useState("");
  const [diffHeadRef, setDiffHeadRef] = React.useState("HEAD");
  const [diffLastN, setDiffLastN] = React.useState("10");
  const [runningGitDiff, setRunningGitDiff] = React.useState(false);
  const [gitDiffData, setGitDiffData] = React.useState<GitDiffAuditResult | null>(null);

  const [variantPreset, setVariantPreset] = React.useState<string>("file_io_path");
  const [variantPattern, setVariantPattern] = React.useState("");
  const [runningCallGraph, setRunningCallGraph] = React.useState(false);
  const [callGraphData, setCallGraphData] = React.useState<CallGraphVariantResult | null>(null);
  const [launchingAutoCNVD, setLaunchingAutoCNVD] = React.useState(false);

  const loadRepos = React.useCallback(async () => {
    setLoadingRepos(true);
    try {
      const r = await api.workbenchAuditRepos();
      setAuditRoot(r.audit_root);
      setAuditRepos(r.repos ?? []);
      if (!selectedRepo && r.repos?.length > 0) {
        setSelectedRepo(r.repos[0].rel_path);
      }
    } catch (e) {
      toast.error(`加载源码审计仓库失败: ${(e as Error).message}`);
    } finally {
      setLoadingRepos(false);
    }
  }, [selectedRepo]);

  React.useEffect(() => {
    void loadRepos();
  }, [loadRepos]);

  // ── Handlers: Tab 1 ──
  async function runSurfaceScan(e: React.FormEvent) {
    e.preventDefault();
    if (!targetUrl.trim() || scanningSurface) return;
    setScanningSurface(true);
    try {
      const res = await api.workbenchSurfaceScan({
        target_url: targetUrl.trim(),
        include_passive: includePassive,
        include_search: includeSearch,
        max_hosts_to_probe: 12,
        max_scripts_per_host: 12,
      });
      setSurfaceData(res);
      setDiffRootDomain(res.root_domain);
      setSelectedRiskTag("ALL");
      const topUrls = res.endpoints.slice(0, 10).map((ep) => ep.url);
      setSelectedApiUrls(new Set(topUrls));
      toast.success(
        `确定性测绘完成（0 LLM Token，耗时 ${res.duration_ms}ms）：发现 ${res.hosts.length} 台主机、${res.fingerprints.length} 个组件指纹、${res.endpoints.length} 条业务接口`,
      );
    } catch (err) {
      toast.error(`测绘失败: ${(err as Error).message}`);
    } finally {
      setScanningSurface(false);
    }
  }

  function sendSelectedToDiff() {
    if (selectedApiUrls.size === 0) {
      toast.error("请先勾选至少 1 条 API 接口");
      return;
    }
    setDiffUrlsText([...selectedApiUrls].join("\n"));
    if (surfaceData?.root_domain) setDiffRootDomain(surfaceData.root_domain);
    setActiveTab("diff");
    toast.success(`已导入 ${selectedApiUrls.size} 条高危候选接口到双账号差分台`);
  }

  async function dispatchSurfaceToAI() {
    if (!surfaceData || dispatchingAI) return;
    const chosen = surfaceData.endpoints.filter((ep) => selectedApiUrls.has(ep.url));
    const list = chosen.length > 0 ? chosen : surfaceData.endpoints.slice(0, 15);
    if (list.length === 0 && surfaceData.hosts.length === 0) {
      toast.error("暂无可派发的高价值目标");
      return;
    }
    setDispatchingAI(true);
    try {
      const root = surfaceData.root_domain;
      const fpLines = surfaceData.fingerprints
        .map(
          (f) =>
            `- ${f.product}${f.version_hint ? ` (版本特征: ${f.version_hint})` : ""} [${f.category}]${f.generic_candidate ? " ★CNVD/通用型组件候选" : ""} (${f.evidence})`,
        )
        .join("\n");
      const epLines = list
        .map((ep) => `- [评分:${ep.priority_score} | ${ep.risk_tags.join(",")}] ${ep.url} -> ${ep.audit_hint}`)
        .join("\n");
      const hostLines = surfaceData.hosts
        .filter((h) => h.tier !== "L0")
        .map((h) => `- [${h.tier}] ${h.url} (HTTP ${h.status}, title=${h.title || "-"}, APIs=${h.apis_count})`)
        .join("\n");

      const nucleiTags = surfaceData.recommended_nuclei_tags ?? [];
      const goal = [
        `对已授权主域 ${root} 立即执行黑盒定向深挖并产出可复现的高价值漏洞报告（无需等待确认参数）：`,
        nucleiTags.length > 0
          ? `1. 善用 freedom-worker:v5 工具链：优先按已识别指纹运行 nuclei 定向标签（${nucleiTags.join(",")}），并结合 katana / ffuf / arjun / WebFetch / auth_diff_probe 验证未授权、越权、文件读写与参数注入（禁用 curl）。`
          : "1. 善用 freedom-worker:v5 工具链（subfinder/httpx/katana/ffuf/arjun/nuclei）与 WebFetch / auth_diff_probe 验证未授权敏感数据读取、越权访问、文件读写/导出与已知高危组件配置缺陷（禁用 curl）。",
        "2. 严格锁面在 " + root + " 及其自有子域内，严禁政军域与越界外域；过滤 CORS/响应头/Swagger空壳/空列表等零危害噪声（身份证泄露须 >3 条有效 18 位号）。",
        "3. 每条确认漏洞必须附带双对照抓包证据并自动脱敏。",
      ].join("\n");

      const smLines = (surfaceData.source_maps ?? [])
        .map((sm) => `- ${sm.map_url} (${sm.source_count} 源文件 · 样本: ${sm.sample_sources.slice(0, 5).join(", ")})`)
        .join("\n");

      const description = [
        `由 FREEDOM-X10 黑盒确定性测绘引擎自动筛选派发 · 主域：${root} · 组件数：${surfaceData.fingerprints.length} · 异步Chunk：${surfaceData.async_chunks_fetched ?? 0} · SourceMap：${surfaceData.source_maps?.length ?? 0} · 定向接口数：${list.length}`,
        surfaceData.suggested_nuclei_cmd ? `\n[推荐 Nuclei 定向命令]\n${surfaceData.suggested_nuclei_cmd}` : "",
        smLines ? `\n[已暴露前端 SourceMap (.js.map)]\n${smLines}` : "",
        surfaceData.api_base_prefixes?.length ? `\n[前端 API 前缀] ${surfaceData.api_base_prefixes.join(", ")}` : "",
        surfaceData.param_hints?.length ? `\n[敏感业务参数线索] ${surfaceData.param_hints.join(", ")}` : "",
        "\n[已识别产品/组件指纹]\n" + (fpLines || "- 暂未匹配到特定商业组件指纹，按自定义业务系统深入核验"),
        "\n[L3/L2 活跃业务主机]\n" + (hostLines || `- ${surfaceData.hosts[0]?.url ?? "https://" + root}`),
        "\n[高危语义 API 候选清单]\n" + (epLines || "- 请围绕活跃主机使用 js_surface_extract 与 auth_diff_probe 继续挖掘接口"),
      ]
        .filter(Boolean)
        .join("\n");

      const rules: AssetInterceptRuleInput[] = [
        {
          enabled: true,
          action: "allow",
          kind: isIPv4(root) ? "exact_ip" : "domain_suffix",
          pattern: root,
          note: "FREEDOM-X10 作战台定向锁面",
        },
      ];

      const created = await api.createTask({
        name: `[定向深挖] ${root} (${list.length} 高危接口 / ${surfaceData.fingerprints.length} 组件)`,
        description,
        goal,
        interceptRules: rules,
        targetGate: true,
        coverageEnabled: true,
      });
      toast.success("已创建 AI 定向深挖任务，正在跳转任务详情");
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`派发失败: ${(err as Error).message}`);
    } finally {
      setDispatchingAI(false);
    }
  }

  // ── Handlers: Tab 2 ──
  async function copyText(text: string, label: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast.success(`已复制${label}`);
    } catch {
      toast.error("复制失败，请手动复制");
    }
  }

  async function handleImportFileUpload(e: React.ChangeEvent<HTMLInputElement>) {
    const file = e.target.files?.[0];
    if (!file) return;
    if (file.size > 7 * 1024 * 1024) {
      toast.error("文件超过 7 MB，请导出精简后的 HAR 或仅勾选 XHR/Fetch 请求");
      return;
    }
    try {
      const text = await file.text();
      setImportContent(text);
      toast.success(`已载入文件 ${file.name}（${Math.round(file.size / 1024)} KB），点击「解析并提取接口与会话」即可`);
    } catch (err) {
      toast.error(`读取文件失败: ${(err as Error).message}`);
    } finally {
      e.target.value = "";
    }
  }

  async function runImportAPIs(e: React.FormEvent) {
    e.preventDefault();
    if (importingApis || (!importContent.trim() && !importSwaggerUrl.trim())) return;
    setImportingApis(true);
    try {
      const res = await api.workbenchImportAPIs({
        content: importContent.trim() || undefined,
        swagger_url: importSwaggerUrl.trim() || undefined,
        base_url: importBaseUrl.trim() || undefined,
        root_domain: diffRootDomain.trim() || undefined,
      });
      setImportResult(res);
      if (res.root_domain && !diffRootDomain.trim()) {
        setDiffRootDomain(res.root_domain);
      }
      const roUrls = res.endpoints.filter((ep) => ep.read_only_safe).slice(0, 25).map((ep) => ep.url);
      const fallbackUrls = roUrls.length > 0 ? roUrls : res.endpoints.slice(0, 25).map((ep) => ep.url);
      if (fallbackUrls.length > 0) {
        setDiffUrlsText(fallbackUrls.join("\n"));
      }
      if (res.auth_profiles.length > 0 && !acctAHeaders.trim()) {
        setAcctAHeaders(res.auth_profiles[0].header_text);
      }
      if (res.auth_profiles.length > 1 && !acctBHeaders.trim()) {
        setAcctBHeaders(res.auth_profiles[1].header_text);
      }
      toast.success(
        `解析完成（${res.detected_format.toUpperCase()}）：提取 ${res.endpoints.length} 条业务接口、${res.auth_profiles.length} 组会话凭证（过滤静态 ${res.skipped_static} / 越界 ${res.skipped_out_of_scope}）`,
      );
    } catch (err) {
      toast.error(`导入解析失败: ${(err as Error).message}`);
    } finally {
      setImportingApis(false);
    }
  }

  async function importFromTraffic() {
    setLoadingTraffic(true);
    try {
      const res = await api.workbenchTrafficAPIs(trafficHostFilter, 60);
      if (!res.enabled && res.endpoints.length === 0) {
        toast.warning("本地录制代理暂无抓包记录，请先在「系统设置」开启抓包并让浏览器走 127.0.0.1:1980 代理浏览业务功能");
        return;
      }
      const urls = res.endpoints.slice(0, 25).map((ep) => ep.url);
      if (urls.length === 0) {
        toast.warning("未匹配到动态业务 API（静态资源已自动过滤）");
        return;
      }
      setDiffUrlsText(urls.join("\n"));
      if (!diffRootDomain && res.endpoints[0]?.host) {
        setDiffRootDomain(res.endpoints[0].host.split(":")[0]);
      }
      toast.success(`已从本地录制代理导入 ${urls.length} 条真实业务 API（已自动剔除静态资源）`);
    } catch (err) {
      toast.error(`导入抓包失败: ${(err as Error).message}`);
    } finally {
      setLoadingTraffic(false);
    }
  }

  async function runAuthDiff(e: React.FormEvent) {
    e.preventDefault();
    const urls = diffUrlsText
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean);
    if (urls.length === 0 || runningDiff) {
      toast.error("请输入或导入至少 1 条只读 API URL");
      return;
    }
    const profiles: Record<string, Record<string, string>> = {};
    const hA = parseHeaderLines(acctAHeaders);
    const hB = parseHeaderLines(acctBHeaders);
    if (Object.keys(hA).length > 0) profiles.account_a = hA;
    if (Object.keys(hB).length > 0) profiles.account_b = hB;

    setRunningDiff(true);
    try {
      const res = await api.workbenchAuthDiff({
        root_domain: diffRootDomain.trim(),
        urls,
        profiles,
      });
      setDiffData(res);
      const hitCount = res.endpoints.filter((ep) => (ep.signals?.length ?? 0) > 0).length;
      toast.success(`差分核验完成（耗时 ${res.duration_ms}ms）：共测 ${res.endpoints.length} 条接口，命中 ${hitCount} 条风险信号`);
    } catch (err) {
      toast.error(`差分失败: ${(err as Error).message}`);
    } finally {
      setRunningDiff(false);
    }
  }

  async function dispatchDiffHitToAI(ep: AuthDiffResult["endpoints"][number]) {
    if (dispatchingAI) return;
    setDispatchingAI(true);
    try {
      const parsed = new URL(ep.url);
      const root = extractRegistrableRoot(diffRootDomain.trim() || parsed.hostname);
      const summaryLines = ep.outcomes
        .map(
          (o) =>
            `- [${o.profile}] HTTP ${o.status}, ${o.bytes}B, keys=[${(o.json_keys ?? []).join(",")}], 脱敏摘要: ${o.masked_snippet || o.error || "-"}`,
        )
        .join("\n");
      const goal = [
        `立即对已授权接口 ${ep.url} 执行越权/未授权深度复核（命中信号：${(ep.signals ?? []).join(" / ") || "人工指定复核"}），无需等待确认参数：`,
        "1. 使用 WebFetch / auth_diff_probe（禁用 curl）复核该接口是否存在真实未授权敏感数据读取或跨账号水平/垂直越权。",
        "2. 核查响应数据是否具备实质危害（身份证泄露须满足 >3 条有效 18 位校验和号），过滤空列表与通用报错。",
        "3. 顺着同一业务对象检查关联导出/附件/详情/批量接口升链，确认有效后绑定抓包并输出脱敏正式报告。",
      ].join("\n");

      const created = await api.createTask({
        name: `[差分复核] ${parsed.pathname} (${(ep.signals ?? ["核验"])[0]})`,
        description: `双账号差分工作台命中高风险接口：${ep.url} · 授权主域：${root}\n\n[前置只读差分快照]\n${summaryLines}`,
        goal,
        interceptRules: [
          {
            enabled: true,
            action: "allow",
            kind: isIPv4(root) ? "exact_ip" : "domain_suffix",
            pattern: root,
            note: "差分复核范围锁面",
          },
        ],
        targetGate: true,
        coverageEnabled: true,
      });
      toast.success("已派发 AI 深度复核任务");
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`派发失败: ${(err as Error).message}`);
    } finally {
      setDispatchingAI(false);
    }
  }

  // ── Handlers: Tab 3 (Batch Black-Box Triage) ──
  async function runBatchTriage(e: React.FormEvent) {
    e.preventDefault();
    if (!batchRawText.trim() || runningBatch) return;
    setRunningBatch(true);
    try {
      const res = await api.workbenchBatchTriage({
        raw_text: batchRawText,
        max_scripts_per_host: 4,
        concurrency: 5,
      });
      setBatchData(res);
      setBatchFilter("all");
      const autoPick = res.items
        .filter((it) => !it.blocked_sensitive && (it.tier === "L3" || it.tier === "L2"))
        .map((it) => it.url);
      setSelectedBatchUrls(new Set(autoPick));
      toast.success(
        `批量黑盒筛选完成（0 Token，${res.duration_ms}ms）：存活 ${res.alive_count}/${res.total_input}，L3/L2 高价值 ${res.high_value_l3_l2} 台${res.blocked_count > 0 ? `，合规拦截 ${res.blocked_count} 台` : ""}`,
      );
    } catch (err) {
      toast.error(`批量筛选失败: ${(err as Error).message}`);
    } finally {
      setRunningBatch(false);
    }
  }

  async function dispatchBatchToAI() {
    if (!batchData || selectedBatchUrls.size === 0 || dispatchingBatch) return;
    const chosen = batchData.items.filter((it) => selectedBatchUrls.has(it.url) && !it.blocked_sensitive);
    if (chosen.length === 0) {
      toast.error("请至少勾选 1 个有效目标");
      return;
    }
    setDispatchingBatch(true);
    let okCount = 0;
    try {
      for (const it of chosen) {
        const root = it.root_domain || extractRegistrableRoot(it.host || it.url);
        const tags = it.recommended_nuclei_tags ?? [];
        const fpDesc = (it.fingerprints ?? []).map((f) => `${f.product}(${f.evidence})`).join("、") || "无特定商业组件指纹";
        const goal = [
          `对已授权目标 ${it.url}（主域 ${root} 及其子域）立即执行深度黑盒安全评估（报告标准：${batchPlatform}）：`,
          tags.length > 0
            ? `1. 善用 freedom-worker:v5 工具链：优先运行 nuclei -t /opt/nuclei-templates -tags ${tags.join(",")} -severity medium,high,critical -rl 15 -duc -jsonl -o + ingest_scan_output，并用 subfinder/httpx/katana/ffuf/arjun 深挖接口与参数。`
            : "1. 善用 freedom-worker:v5 工具链（subfinder/httpx/katana/ffuf/arjun/nuclei）挖掘深层业务接口、未授权数据、越权访问、文件读写与参数注入（禁用 curl）。",
          `2. 严格锁面在 ${root} 及其自有子域内，严禁政军域与关联企业；过滤零危害噪声（身份证泄露须 >3 条有效 18 位号）。`,
        ].join("\n");
        const description = [
          `FREEDOM-X10 批量黑盒雷达派发 · 目标：${it.url} · 分级：${it.tier} (HTTP ${it.status || 0}) · 标题：${it.title || "-"}`,
          `组件指纹：${fpDesc}`,
          tags.length > 0 ? `推荐 Nuclei 标签：${tags.join(", ")}` : "",
          it.sample_apis?.length ? `前置抽取样本 API：\n${it.sample_apis.map((u) => `- ${u}`).join("\n")}` : "",
        ]
          .filter(Boolean)
          .join("\n");
        try {
          await api.createTask({
            name: `[黑盒队列·${it.tier}] ${it.host || root}`,
            description,
            goal,
            interceptRules: [
              {
                enabled: true,
                action: "allow",
                kind: isIPv4(root) ? "exact_ip" : "domain_suffix",
                pattern: root,
                note: "FREEDOM-X10 批量黑盒锁面",
              },
            ],
            targetGate: true,
            coverageEnabled: true,
          });
          okCount++;
        } catch {
          // continue remaining targets
        }
      }
      if (okCount > 0) {
        toast.success(`已为 ${okCount} 个勾选目标创建独立黑盒 AI 任务，正在前往任务队列`);
        router.push("/function/tasks");
      } else {
        toast.error("批量派发失败，请检查任务权限或目标格式");
      }
    } finally {
      setDispatchingBatch(false);
    }
  }

  // ── Handlers: Tab 4 (Authorized Cyber-Range / CTF Lab) ──
  async function runLabProbe(e: React.FormEvent) {
    e.preventDefault();
    if (!labEntryUrl.trim() || probingLab) return;
    setProbingLab(true);
    try {
      const res = await api.workbenchLabProbe({
        entry_url: labEntryUrl.trim(),
        raw_cidrs: labRawCidrs.trim() || undefined,
      });
      setLabProbe(res);
      if (res.tcp_reachable) {
        toast.success(`靶场连通成功（${res.tcp_latency_ms}ms），已生成 ${res.allow_rules.length} 条沙箱白名单规则`);
      } else {
        toast.warning(res.error || "暂未连通目标端口，请按排查建议检查网络与监听地址");
      }
    } catch (err) {
      toast.error(`靶场探测失败: ${(err as Error).message}`);
    } finally {
      setProbingLab(false);
    }
  }

  async function launchLabTask() {
    if (!labEntryUrl.trim() || launchingLab) return;
    setLaunchingLab(true);
    try {
      const prep = await api.workbenchAutoPilotPrepareLab({
        entry_url: labEntryUrl.trim(),
        lab_name: labName.trim() || undefined,
        range_preset: labPreset,
        raw_cidrs: labRawCidrs.trim() || undefined,
        flag_hint: labFlagHint.trim() || undefined,
        extra_note: labExtraNote.trim() || undefined,
      });
      setLabProbe(prep.probe);
      const created = await api.createTask({
        name: prep.task_draft.name,
        description: prep.task_draft.description,
        goal: prep.task_draft.goal,
        interceptRules: prep.task_draft.intercept_rules,
        targetGate: prep.task_draft.target_gate,
        coverageEnabled: prep.task_draft.coverage_enabled,
      });
      toast.success(`授权靶场演练任务已启动（已写入 ${prep.task_draft.intercept_rules.length} 条出口放行规则）`);
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`启动靶场演练失败: ${(err as Error).message}`);
    } finally {
      setLaunchingLab(false);
    }
  }

  // ── Handlers: Tab 5 (Optional White-Box Audit) ──
  async function cloneOpenSourceRepo(e: React.FormEvent) {
    e.preventDefault();
    if (!cloneRepoUrl.trim() || cloningRepo) return;
    setCloningRepo(true);
    try {
      const res = await api.workbenchCloneAuditRepo({
        repo_url: cloneRepoUrl.trim(),
        branch: cloneBranch.trim() || undefined,
      });
      toast.success(`开源仓库 ${res.name} 已浅克隆入库（${res.duration_ms}ms），可直接点击扫描或一键 CNVD 审计`);
      setCloneRepoUrl("");
      setCloneBranch("");
      await loadRepos();
      setSelectedRepo(res.rel_path);
    } catch (err) {
      toast.error(`拉取失败: ${(err as Error).message}`);
    } finally {
      setCloningRepo(false);
    }
  }

  async function deleteAuditRepo(name: string) {
    if (deletingRepo) return;
    setDeletingRepo(name);
    try {
      await api.workbenchDeleteAuditRepo(name);
      toast.success(`已移除本地审计仓库 ${name}`);
      if (selectedRepo === name) setSelectedRepo("");
      await loadRepos();
    } catch (err) {
      toast.error(`删除失败: ${(err as Error).message}`);
    } finally {
      setDeletingRepo(null);
    }
  }

  async function runCodeAudit() {
    if (!selectedRepo || runningAudit) return;
    setRunningAudit(true);
    try {
      const [res, cg] = await Promise.all([
        api.workbenchCodeAudit(selectedRepo, 2500),
        api.workbenchCallGraphVariant({ repo_path: selectedRepo, max_files: 2500 }),
      ]);
      setAuditData(res);
      setCallGraphData(cg);
      setSinkCategoryFilter("ALL");
      toast.success(
        `CNVD 静态扫描 + 跨文件调用链完成（${res.duration_ms + cg.duration_ms}ms）：${res.files_scanned} 文件 · ${cg.reachable_chains} 条路由直达链 · ${res.sinks.length} 高危 Sink`,
      );
    } catch (err) {
      toast.error(`源码审计失败: ${(err as Error).message}`);
    } finally {
      setRunningAudit(false);
    }
  }

  async function runGitDiffScan() {
    if (!selectedRepo || runningGitDiff) return;
    setRunningGitDiff(true);
    try {
      const n = Math.max(1, Math.min(100, Number.parseInt(diffLastN, 10) || 10));
      const res = await api.workbenchGitDiffAudit({
        repo_path: selectedRepo,
        base_ref: diffBaseRef.trim() || undefined,
        head_ref: diffHeadRef.trim() || "HEAD",
        last_n: n,
      });
      setGitDiffData(res);
      if (!res.is_git_repo) {
        toast.warning("该目录不含 .git 历史，仅支持全仓静态扫描、跨文件调用链与变体分析");
      } else {
        toast.success(`Git Diff 增量审计完成（${res.diff_range}）：变更 ${res.changed_files.length} 文件，命中 ${res.findings.length} 条新增风险线索`);
      }
    } catch (err) {
      toast.error(`Git Diff 审计失败: ${(err as Error).message}`);
    } finally {
      setRunningGitDiff(false);
    }
  }

  async function runVariantSearch() {
    if (!selectedRepo || runningCallGraph) return;
    setRunningCallGraph(true);
    try {
      const res = await api.workbenchCallGraphVariant({
        repo_path: selectedRepo,
        variant_preset: variantPattern.trim() ? undefined : variantPreset,
        variant_pattern: variantPattern.trim() || undefined,
        max_files: 2500,
      });
      setCallGraphData(res);
      toast.success(
        `变体分析完成（${res.duration_ms}ms）：共匹配 ${res.variant_matches.length} 处同类代码，其中 ${res.unprotected_variants} 处缺失本地防护`,
      );
    } catch (err) {
      toast.error(`变体分析失败: ${(err as Error).message}`);
    } finally {
      setRunningCallGraph(false);
    }
  }

  async function launchAutoPilotCNVD() {
    if (!selectedRepo || launchingAutoCNVD) return;
    setLaunchingAutoCNVD(true);
    try {
      const prep = await api.workbenchAutoPilotPrepareCNVD({ repo_path: selectedRepo });
      const created = await api.createTask({
        name: prep.task_draft.name,
        description: prep.task_draft.description,
        goal: prep.task_draft.goal,
        interceptRules: prep.task_draft.intercept_rules,
        targetGate: prep.task_draft.target_gate,
        coverageEnabled: prep.task_draft.coverage_enabled,
      });
      toast.success(
        `已启动 CNVD 审计+证伪全自动任务（调用链 ${prep.summary.reachable_chains ?? 0} · 增量 Diff ${prep.summary.git_diff_findings ?? 0} · Sink ${prep.summary.total_sinks}）`,
      );
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`全自动 CNVD 启动失败: ${(err as Error).message}`);
    } finally {
      setLaunchingAutoCNVD(false);
    }
  }

  async function dispatchSinkToAI(sink: CodeAuditResult["sinks"][number]) {
    if (!auditData || dispatchingAI) return;
    setDispatchingAI(true);
    try {
      const repoDir = `${auditRoot}/${auditData.repo_name}`;
      const goal = [
        `对只读源码仓库 ${repoDir} 中的候选落点 ${sink.file}:${sink.line} (${sink.cwe} / ${sink.category}) 立即执行 CNVD 通用型污点链验证与证伪：`,
        `1. 使用 Bash（rg/grep/nl -ba/sed/python3，勿用仅限 /workspace 的 Read 工具）在 ${repoDir} 内追踪外部路由入口 → 全局鉴权过滤器 → Controller → Service → ${sink.file}:${sink.line} 的完整污点路径。`,
        "2. 证伪员强制核验：若存在全局鉴权拦截、白名单校验或预编译参数绑定，一律淘汰；严禁脑补不可达假洞。",
        `3. 若构成真实通用型漏洞，整理精确版本号（参考 ${auditData.manifests.join(", ") || "版本清单文件"}）、完整调用链、最小无害复现步骤与代码级修复 Patch，按 CNVD 标准输出报告。`,
      ].join("\n");

      const description = [
        `CNVD 通用型源码污点验证 · 目标仓库：${auditData.repo_name} · 只读路径：${repoDir}`,
        `候选落点：${sink.title} (${sink.cwe} / ${sink.category}) @ ${sink.file}:${sink.line}`,
        `匹配特征：${sink.matched_text}`,
        `审计指引：${sink.audit_guide}`,
        "\n[代码片段]\n```",
        sink.code_snippet,
        "```",
      ].join("\n");

      const created = await api.createTask({
        name: `[CNVD源码审计] ${auditData.repo_name} · ${sink.category} (${sink.file}:${sink.line})`,
        description,
        goal,
        targetGate: true,
        coverageEnabled: false,
      });
      toast.success("已派发 CNVD 源码污点验证任务");
      router.push(`/function/tasks/detail?id=${encodeURIComponent(created.id)}`);
    } catch (err) {
      toast.error(`派发失败: ${(err as Error).message}`);
    } finally {
      setDispatchingAI(false);
    }
  }

  const filteredEndpoints = React.useMemo(() => {
    if (!surfaceData) return [];
    if (selectedRiskTag === "ALL") return surfaceData.endpoints;
    return surfaceData.endpoints.filter((ep) => ep.risk_tags.includes(selectedRiskTag));
  }, [surfaceData, selectedRiskTag]);

  const filteredBatchItems = React.useMemo(() => {
    if (!batchData) return [];
    if (batchFilter === "high") return batchData.items.filter((it) => it.tier === "L3" || it.tier === "L2");
    if (batchFilter === "fp") return batchData.items.filter((it) => (it.fingerprints?.length ?? 0) > 0);
    if (batchFilter === "alive") return batchData.items.filter((it) => it.status > 0 && !it.blocked_sensitive);
    return batchData.items;
  }, [batchData, batchFilter]);

  const filteredSinks = React.useMemo(() => {
    if (!auditData) return [];
    if (sinkCategoryFilter === "ALL") return auditData.sinks;
    return auditData.sinks.filter((s) => s.category === sinkCategoryFilter);
  }, [auditData, sinkCategoryFilter]);

  return (
    <div className="flex flex-1 flex-col gap-4 pb-8">
      {/* Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex items-center gap-3">
          <div className="flex size-10 items-center justify-center border-2 border-cyan-400/60 bg-cyan-500/15 text-cyan-300 shadow-[3px_3px_0_rgba(0,229,255,0.28)]">
            <CpuIcon className="size-5" />
          </div>
          <div>
            <div className="flex flex-wrap items-center gap-2">
              <h1 className="font-pixel text-lg font-bold tracking-wider text-cyan-200">
                FREEDOM-X10 // 黑盒渗透作战工作台
              </h1>
              <Badge variant="outline" className="font-pixel border-emerald-400/60 bg-emerald-500/15 text-[10px] text-emerald-300">
                BLACK-BOX V5 · FULL ARSENAL
              </Badge>
            </div>
            <p className="text-xs text-muted-foreground">
              面向授权黑盒渗透优先打造：0-Token 深度资产/Webpack Chunk/SourceMap 测绘 → 指纹联动 Nuclei 标签 → HAR/Swagger/多账号越权差分 → 满血沙箱 Worker 一键深挖
            </p>
          </div>
        </div>
      </div>

      <Tabs value={activeTab} onValueChange={(v) => setActiveTab(v as "surface" | "diff" | "batch" | "lab" | "audit")} className="space-y-4">
        <TabsList className="grid w-full grid-cols-1 sm:grid-cols-5 h-auto gap-1 p-1">
          <TabsTrigger value="surface" className="gap-1.5 py-2 text-xs font-medium">
            <RadarIcon className="size-3.5 text-cyan-400" />
            1. 单目标深度测绘
          </TabsTrigger>
          <TabsTrigger value="diff" className="gap-1.5 py-2 text-xs font-medium">
            <GitCompareArrowsIcon className="size-3.5 text-violet-400" />
            2. HAR/Swagger 越权
          </TabsTrigger>
          <TabsTrigger value="batch" className="gap-1.5 py-2 text-xs font-medium">
            <LayersIcon className="size-3.5 text-amber-400" />
            3. 批量黑盒筛选
          </TabsTrigger>
          <TabsTrigger value="lab" className="gap-1.5 py-2 text-xs font-medium">
            <FlagIcon className="size-3.5 text-rose-400" />
            4. 授权靶场 / CTF
          </TabsTrigger>
          <TabsTrigger value="audit" className="gap-1.5 py-2 text-xs font-medium text-muted-foreground">
            <Code2Icon className="size-3.5 text-emerald-400" />
            5. 源码审计（可选）
          </TabsTrigger>
        </TabsList>

        {/* ===================== TAB 1: DETERMINISTIC WEB SURFACE ===================== */}
        <TabsContent value="surface" className="space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-sm">
                <RadarIcon className="size-4 text-cyan-400" />
                零 Token Web 攻击面测绘 + 通用产品/组件指纹引擎
              </CardTitle>
              <CardDescription className="text-xs">
                严格锁死授权主域并自动拦截 .gov/.mil 政军域；自动踢掉 L0 静态/404 壳，识别 30+ 常见产品组件指纹并按高危参数语义排序全部 JS 接口
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={runSurfaceScan} className="flex flex-col gap-3">
                <div className="flex flex-col gap-2 sm:flex-row">
                  <Input
                    value={targetUrl}
                    onChange={(e) => setTargetUrl(e.target.value)}
                    placeholder="输入已授权目标 URL 或主域，例如：https://portal.example.edu.cn 或 http://127.0.0.1:8080"
                    className="flex-1 font-mono text-xs"
                    disabled={scanningSurface}
                  />
                  <Button type="submit" disabled={scanningSurface || !targetUrl.trim()} className="gap-1.5 shrink-0">
                    {scanningSurface ? <Spinner data-icon="inline-start" /> : <RadarIcon className="size-4" />}
                    {scanningSurface ? "测绘分析中…" : "启动零 Token 确定性测绘"}
                  </Button>
                </div>
                <div className="flex flex-wrap items-center gap-5 text-xs text-muted-foreground">
                  <label className="flex cursor-pointer items-center gap-2">
                    <Checkbox checked={includePassive} onCheckedChange={(v) => setIncludePassive(v === true)} />
                    启用无 FOFA 多源被动子域聚合（CertSpotter / HackerTarget / RapidDNS / crt.sh，严格同域）
                  </label>
                  <label className="flex cursor-pointer items-center gap-2">
                    <Checkbox checked={includeSearch} onCheckedChange={(v) => setIncludeSearch(v === true)} />
                    叠加百度 / Bing <code className="font-mono">site:主域</code> 公开索引（遇验证即停）
                  </label>
                </div>
              </form>
            </CardContent>
          </Card>

          {surfaceData && (
            <div className="space-y-4">
              {/* Summary Metrics */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">已探活分级主机</div>
                    <div className="font-pixel text-xl text-cyan-300">{surfaceData.hosts.length}</div>
                    <div className="text-[10px] text-muted-foreground">
                      被动发现子域 {surfaceData.passive_subdomains.length} 个 · {surfaceData.duration_ms}ms
                    </div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">产品 / 组件指纹</div>
                    <div className="font-pixel text-xl text-emerald-300">{surfaceData.fingerprints.length}</div>
                    <div className="text-[10px] text-muted-foreground">
                      通用型候选 {surfaceData.fingerprints.filter((f) => f.generic_candidate).length} 个
                    </div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">提取业务 API 接口</div>
                    <div className="font-pixel text-xl text-violet-300">{surfaceData.endpoints.length}</div>
                    <div className="text-[10px] text-muted-foreground">
                      高危评分 ≥50 共 {surfaceData.endpoints.filter((e) => e.priority_score >= 50).length} 条
                    </div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">异步 Chunk / SourceMap</div>
                    <div className="font-pixel text-xl text-amber-300">
                      {surfaceData.async_chunks_fetched ?? 0} / {surfaceData.source_maps?.length ?? 0}
                    </div>
                    <div className="text-[10px] text-muted-foreground">
                      隐藏路由 {surfaceData.hidden_routes.length} · 敏感参数 {surfaceData.param_hints?.length ?? 0}
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* Fingerprints & Hosts */}
              <div className="grid grid-cols-1 gap-4 lg:grid-cols-2">
                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="flex items-center gap-2 text-sm">
                      <FingerprintIcon className="size-4 text-emerald-400" />
                      组件指纹与 Nuclei 定向模板联动
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-2.5">
                    {surfaceData.fingerprints.length === 0 ? (
                      <p className="text-xs text-muted-foreground">未命中已知商用组件指纹（疑似定制业务系统，优先看下方高危 API 与越权）。</p>
                    ) : (
                      <div className="flex flex-wrap gap-2">
                        {surfaceData.fingerprints.map((fp) => (
                          <div
                            key={fp.product}
                            className="flex flex-wrap items-center gap-1.5 rounded border border-emerald-500/35 bg-emerald-500/10 px-2.5 py-1.5 text-xs"
                          >
                            <span className="font-semibold text-emerald-200">{fp.product}</span>
                            {fp.version_hint && (
                              <Badge variant="outline" className="text-[10px] font-mono">
                                v{fp.version_hint}
                              </Badge>
                            )}
                            {(fp.nuclei_tags ?? []).map((t) => (
                              <Badge key={t} variant="outline" className="border-cyan-400/50 bg-cyan-500/15 font-mono text-[10px] text-cyan-200">
                                #{t}
                              </Badge>
                            ))}
                            <span className="font-mono text-[10px] text-muted-foreground">({fp.evidence})</span>
                          </div>
                        ))}
                      </div>
                    )}
                    {surfaceData.suggested_nuclei_cmd && (
                      <div className="rounded border border-cyan-500/35 bg-cyan-950/20 p-2 space-y-1">
                        <div className="flex items-center justify-between gap-2">
                          <span className="text-[11px] font-medium text-cyan-300">
                            推荐定向 Nuclei 模板命令（freedom-worker:v5 自动携带）
                          </span>
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-6 gap-1 px-2 text-[10px]"
                            onClick={() => void copyText(surfaceData.suggested_nuclei_cmd ?? "", "Nuclei 定向命令")}
                          >
                            <CopyIcon className="size-3" />
                            复制
                          </Button>
                        </div>
                        <code className="block break-all font-mono text-[10px] text-cyan-100/90">
                          {surfaceData.suggested_nuclei_cmd}
                        </code>
                      </div>
                    )}
                  </CardContent>
                </Card>

                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="flex items-center gap-2 text-sm">
                      <LayersIcon className="size-4 text-cyan-400" />
                      主机 L3–L0 价值分级（自动跳过静态/404噪声）
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="max-h-56 space-y-2 overflow-y-auto">
                    {surfaceData.hosts.map((h) => (
                      <div
                        key={h.url}
                        className="flex flex-wrap items-center justify-between gap-2 rounded border border-border/70 bg-background/45 px-2.5 py-1.5 text-xs"
                      >
                        <div className="min-w-0 flex-1">
                          <div className="flex items-center gap-2">
                            <Badge variant="outline" className={cn("font-pixel text-[10px]", TIER_STYLES[h.tier] ?? "")}>
                              {h.tier}
                            </Badge>
                            <span className="truncate font-mono font-medium">{h.url}</span>
                            {h.status > 0 && (
                              <span className="font-mono text-[10px] text-muted-foreground">HTTP {h.status}</span>
                            )}
                          </div>
                          <div className="mt-0.5 truncate text-[11px] text-muted-foreground">
                            {h.title ? `${h.title} · ` : ""}
                            {h.tier_reason}
                          </div>
                        </div>
                        <div className="shrink-0 font-mono text-[10px] text-cyan-300">
                          JS:{h.scripts_count} · API:{h.apis_count}
                        </div>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              </div>

              {/* Exposed SourceMaps + SPA Base Prefixes + Sensitive Param Hints */}
              {((surfaceData.source_maps?.length ?? 0) > 0 ||
                (surfaceData.api_base_prefixes?.length ?? 0) > 0 ||
                (surfaceData.param_hints?.length ?? 0) > 0) && (
                <Card className="border-amber-500/35">
                  <CardHeader className="pb-2">
                    <CardTitle className="flex items-center gap-2 text-sm">
                      <FileCodeIcon className="size-4 text-amber-400" />
                      前端深度逆向线索（SourceMap 暴露 · API 前缀 · 高频业务参数）
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="space-y-3 text-xs">
                    {(surfaceData.source_maps?.length ?? 0) > 0 && (
                      <div className="space-y-1.5">
                        <div className="font-medium text-rose-300">
                          发现公开暴露的 .js.map SourceMap（{surfaceData.source_maps?.length} 个）
                        </div>
                        {surfaceData.source_maps?.map((sm) => (
                          <div key={sm.map_url} className="rounded border border-rose-500/40 bg-rose-950/20 p-2 space-y-1">
                            <div className="flex flex-wrap items-center justify-between gap-2 font-mono text-[11px]">
                              <span className="break-all font-semibold text-rose-200">{sm.map_url}</span>
                              <span className="text-[10px] text-muted-foreground">
                                {sm.source_count} 个源文件 · {Math.round(sm.bytes / 1024)} KB
                              </span>
                            </div>
                            <div className="flex flex-wrap gap-1">
                              {sm.sample_sources.map((src) => (
                                <Badge key={src} variant="outline" className="font-mono text-[10px] text-amber-200 border-amber-500/40">
                                  {src}
                                </Badge>
                              ))}
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                    <div className="grid grid-cols-1 gap-3 md:grid-cols-2">
                      {(surfaceData.api_base_prefixes?.length ?? 0) > 0 && (
                        <div className="space-y-1">
                          <div className="text-[11px] text-muted-foreground">检测到的前端 API 前缀（baseURL）</div>
                          <div className="flex flex-wrap gap-1.5">
                            {surfaceData.api_base_prefixes?.map((p) => (
                              <Badge key={p} variant="outline" className="font-mono text-[10px] text-cyan-200 border-cyan-500/40">
                                {p}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}
                      {(surfaceData.param_hints?.length ?? 0) > 0 && (
                        <div className="space-y-1">
                          <div className="text-[11px] text-muted-foreground">提取的高敏业务参数名（可用于 Arjun / 越权参数替换）</div>
                          <div className="flex flex-wrap gap-1.5">
                            {surfaceData.param_hints?.map((p) => (
                              <Badge key={p} variant="outline" className="font-mono text-[10px] text-violet-200 border-violet-500/40">
                                {p}
                              </Badge>
                            ))}
                          </div>
                        </div>
                      )}
                    </div>
                  </CardContent>
                </Card>
              )}

              {/* Prioritized Semantic API Matrix */}
              <Card>
                <CardHeader className="pb-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div>
                      <CardTitle className="text-sm">高危语义 API 清单（已按影响优先级降序）</CardTitle>
                      <CardDescription className="text-xs">
                        勾选高价值接口后，可直接送入「双账号差分台」或「一键派发 AI 定向深挖」
                      </CardDescription>
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Button variant="outline" size="sm" onClick={sendSelectedToDiff} disabled={selectedApiUrls.size === 0} className="gap-1.5 text-xs">
                        <GitCompareArrowsIcon className="size-3.5 text-violet-400" />
                        送入双账号差分 ({selectedApiUrls.size})
                      </Button>
                      <Button size="sm" onClick={dispatchSurfaceToAI} disabled={dispatchingAI} className="gap-1.5 text-xs">
                        {dispatchingAI ? <Spinner data-icon="inline-start" /> : <RocketIcon className="size-3.5" />}
                        一键派发 AI 定向深挖
                      </Button>
                    </div>
                  </div>
                  {/* Risk tag filter pills */}
                  <div className="flex flex-wrap gap-1.5 pt-2">
                    {["ALL", "AUTH_ADMIN", "FILE_IO", "IDOR_OBJ", "SSRF_URL", "QUERY_INJ", "AUTH_FLOW"].map((tag) => (
                      <button
                        key={tag}
                        type="button"
                        onClick={() => setSelectedRiskTag(tag)}
                        className={cn(
                          "rounded border px-2 py-0.5 font-mono text-[10px] transition-colors",
                          selectedRiskTag === tag
                            ? "border-cyan-400 bg-cyan-500/20 text-cyan-200"
                            : "border-border/60 text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {tag}
                      </button>
                    ))}
                  </div>
                </CardHeader>
                <CardContent className="max-h-96 space-y-1.5 overflow-y-auto">
                  {filteredEndpoints.length === 0 ? (
                    <p className="py-6 text-center text-xs text-muted-foreground">当前筛选条件下暂无接口。</p>
                  ) : (
                    filteredEndpoints.map((ep) => {
                      const checked = selectedApiUrls.has(ep.url);
                      return (
                        <label
                          key={ep.url}
                          className="flex cursor-pointer items-start gap-2.5 rounded border border-border/60 bg-background/40 px-3 py-2 text-xs hover:border-cyan-400/50"
                        >
                          <Checkbox
                            checked={checked}
                            onCheckedChange={(v) => {
                              setSelectedApiUrls((prev) => {
                                const next = new Set(prev);
                                if (v === true) next.add(ep.url);
                                else next.delete(ep.url);
                                return next;
                              });
                            }}
                            className="mt-0.5"
                          />
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge variant="outline" className="font-mono text-[10px] text-cyan-300 border-cyan-500/40">
                                {ep.priority_score}分
                              </Badge>
                              {ep.risk_tags.map((tag) => (
                                <Badge key={tag} variant="outline" className={cn("font-mono text-[10px]", RISK_TAG_STYLES[tag] ?? "")}>
                                  {tag}
                                </Badge>
                              ))}
                              <span className="break-all font-mono text-foreground">{ep.url}</span>
                            </div>
                            <p className="text-[11px] text-muted-foreground">{ep.audit_hint}</p>
                          </div>
                        </label>
                      );
                    })
                  )}
                </CardContent>
              </Card>
            </div>
          )}
        </TabsContent>

        {/* ===================== TAB 2: MULTI-ACCOUNT AUTH DIFF & HAR/SWAGGER IMPORT ===================== */}
        <TabsContent value="diff" className="space-y-4">
          {/* Structured Black-Box Importer: HAR / OpenAPI / Swagger / Burp Raw HTTP / DevTools cURL */}
          <Card className="border-cyan-500/35">
            <CardHeader className="pb-2">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <UploadIcon className="size-4 text-cyan-400" />
                    一键导入 HAR / OpenAPI / Swagger / Burp 原始报文 / DevTools cURL
                  </CardTitle>
                  <CardDescription className="text-xs">
                    直接上传浏览器导出的 <code className="font-mono">.har</code> 或粘贴 Swagger JSON / cURL / 原始请求，自动剔除静态资源与越界外域，提取业务接口并自动抽离登录态 Cookie / Token 供账号 A / B 一键填入
                  </CardDescription>
                </div>
                <label className="inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-cyan-500/50 bg-cyan-500/10 px-2.5 py-1.5 text-xs font-medium text-cyan-200 hover:bg-cyan-500/20">
                  <UploadIcon className="size-3.5" />
                  选择 .har / .json 文件
                  <input
                    type="file"
                    accept=".har,.json,.txt"
                    className="hidden"
                    onChange={(e) => void handleImportFileUpload(e)}
                  />
                </label>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              <form onSubmit={runImportAPIs} className="space-y-2.5">
                <div className="grid grid-cols-1 gap-2 sm:grid-cols-2">
                  <Input
                    value={importSwaggerUrl}
                    onChange={(e) => setImportSwaggerUrl(e.target.value)}
                    placeholder="方式 A：直接输入同域 Swagger / OpenAPI JSON URL（如 https://api.example.com/v2/api-docs）"
                    className="h-8 font-mono text-xs"
                    disabled={importingApis}
                  />
                  <Input
                    value={importBaseUrl}
                    onChange={(e) => setImportBaseUrl(e.target.value)}
                    placeholder="Base URL（可选，Swagger 缺 host 或贴相对路径时填 https://api.example.com）"
                    className="h-8 font-mono text-xs"
                    disabled={importingApis}
                  />
                </div>
                <Textarea
                  rows={3}
                  value={importContent}
                  onChange={(e) => setImportContent(e.target.value)}
                  placeholder={"方式 B：直接粘贴 HAR JSON / Swagger JSON / 浏览器 Copy as cURL / Burp 原始 HTTP 报文（支持自动抽取 Cookie & Authorization 到下方账号框）"}
                  className="font-mono text-xs"
                  disabled={importingApis}
                />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] text-muted-foreground">
                    提示：已填写下方「授权范围主域锁面」时会自动按主域锁面过滤，并强制拦截 .gov / .mil 域名
                  </span>
                  <Button
                    type="submit"
                    size="sm"
                    disabled={importingApis || (!importContent.trim() && !importSwaggerUrl.trim())}
                    className="gap-1.5 text-xs"
                  >
                    {importingApis ? <Spinner data-icon="inline-start" /> : <SparklesIcon className="size-3.5" />}
                    {importingApis ? "解析提取中…" : "解析并提取接口与会话"}
                  </Button>
                </div>
              </form>

              {importResult && (
                <div className="space-y-2.5 rounded border border-border/70 bg-background/50 p-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-2">
                      <Badge variant="outline" className="border-cyan-400/60 bg-cyan-500/15 font-mono text-[10px] text-cyan-200">
                        格式: {importResult.detected_format.toUpperCase()}
                      </Badge>
                      <span className="text-muted-foreground">
                        主域 <code className="font-mono text-foreground">{importResult.root_domain || "-"}</code> · 业务接口{" "}
                        <strong className="text-emerald-300">{importResult.endpoints.length}</strong> 条 · 提取会话{" "}
                        <strong className="text-violet-300">{importResult.auth_profiles.length}</strong> 组（跳过静态 {importResult.skipped_static} / 越界 {importResult.skipped_out_of_scope}）
                      </span>
                    </div>
                  </div>
                  {importResult.auth_profiles.length > 0 && (
                    <div className="space-y-1.5">
                      <div className="text-[11px] font-medium text-violet-300">提取到的登录态凭证（点击一键填入账号 A / B）：</div>
                      <div className="flex flex-wrap gap-2">
                        {importResult.auth_profiles.map((p) => (
                          <div key={p.label} className="flex items-center gap-1.5 rounded border border-violet-500/40 bg-violet-950/20 px-2 py-1 text-[11px]">
                            <span className="font-mono text-violet-200">{p.label}</span>
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="h-5 px-1.5 text-[10px]"
                              onClick={() => {
                                setAcctAHeaders(p.header_text);
                                toast.success(`已将 ${p.label} 填入账号 A`);
                              }}
                            >
                              填入账号 A
                            </Button>
                            <Button
                              type="button"
                              size="sm"
                              variant="outline"
                              className="h-5 px-1.5 text-[10px]"
                              onClick={() => {
                                setAcctBHeaders(p.header_text);
                                toast.success(`已将 ${p.label} 填入账号 B`);
                              }}
                            >
                              填入账号 B
                            </Button>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}
                  {(importResult.warnings?.length ?? 0) > 0 && (
                    <p className="text-[11px] text-amber-300">{importResult.warnings?.join("；")}</p>
                  )}
                </div>
              )}
            </CardContent>
          </Card>

          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <GitCompareArrowsIcon className="size-4 text-violet-400" />
                    匿名 / 账号 A / 账号 B 实时只读越权差分工作台
                  </CardTitle>
                  <CardDescription className="text-xs">
                    支持一键导入浏览器走本地代理（127.0.0.1:1980）抓到的真实业务 API，批量对比不同身份响应并自动检测身份证 &gt;3 门槛与自动脱敏
                  </CardDescription>
                </div>
                <div className="flex items-center gap-2">
                  <Input
                    value={trafficHostFilter}
                    onChange={(e) => setTrafficHostFilter(e.target.value)}
                    placeholder="按 Host 过滤抓包（可选）"
                    className="h-8 w-44 font-mono text-xs"
                  />
                  <Button type="button" variant="outline" size="sm" onClick={importFromTraffic} disabled={loadingTraffic} className="gap-1.5 text-xs">
                    {loadingTraffic ? <Spinner data-icon="inline-start" /> : <DownloadIcon className="size-3.5 text-emerald-400" />}
                    从抓包代理导入真实 API
                  </Button>
                </div>
              </div>
            </CardHeader>
            <CardContent>
              <form onSubmit={runAuthDiff} className="space-y-3">
                <div className="grid grid-cols-1 gap-3 lg:grid-cols-3">
                  <div className="space-y-1.5">
                    <Label htmlFor="diff-root">授权范围主域锁面（可选但强烈建议填）</Label>
                    <Input
                      id="diff-root"
                      value={diffRootDomain}
                      onChange={(e) => setDiffRootDomain(e.target.value)}
                      placeholder="例如：example.edu.cn"
                      className="font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="diff-acct-a">授权账号 A 凭证（Cookie 或 Authorization，可选）</Label>
                    <Textarea
                      id="diff-acct-a"
                      rows={2}
                      value={acctAHeaders}
                      onChange={(e) => setAcctAHeaders(e.target.value)}
                      placeholder={"Cookie: JSESSIONID=xxx\n或 Authorization: Bearer xxx"}
                      className="font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1.5">
                    <Label htmlFor="diff-acct-b">授权账号 B 凭证（用于跨账号水平越权对照，可选）</Label>
                    <Textarea
                      id="diff-acct-b"
                      rows={2}
                      value={acctBHeaders}
                      onChange={(e) => setAcctBHeaders(e.target.value)}
                      placeholder={"Cookie: JSESSIONID=yyy\n或 Authorization: Bearer yyy"}
                      className="font-mono text-xs"
                    />
                  </div>
                </div>
                <div className="space-y-1.5">
                  <Label htmlFor="diff-urls">待差分核验的只读 API URL（每行一条，最多 25 条）</Label>
                  <Textarea
                    id="diff-urls"
                    rows={5}
                    value={diffUrlsText}
                    onChange={(e) => setDiffUrlsText(e.target.value)}
                    placeholder={"https://portal.example.edu.cn/api/v1/student/info?id=1001\nhttps://portal.example.edu.cn/api/v1/export/list"}
                    className="font-mono text-xs"
                  />
                </div>
                <Button type="submit" disabled={runningDiff || !diffUrlsText.trim()} className="gap-1.5">
                  {runningDiff ? <Spinner data-icon="inline-start" /> : <GitCompareArrowsIcon className="size-4" />}
                  {runningDiff ? "执行三身份实时差分中…" : "执行匿名 / 账号 A / 账号 B 实时差分"}
                </Button>
              </form>
            </CardContent>
          </Card>

          {diffData && (
            <Card>
              <CardHeader className="pb-2">
                <CardTitle className="text-sm">
                  差分对照结果（共 {diffData.endpoints.length} 条 · 耗时 {diffData.duration_ms}ms · 响应摘要已自动脱敏）
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3">
                {diffData.endpoints.map((ep) => {
                  const hasSignal = (ep.signals?.length ?? 0) > 0;
                  return (
                    <div
                      key={ep.url}
                      className={cn(
                        "space-y-2 rounded border p-3 text-xs",
                        hasSignal ? "border-rose-500/60 bg-rose-950/20" : "border-border/70 bg-background/40",
                      )}
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div className="flex flex-wrap items-center gap-1.5 min-w-0">
                          <span className="break-all font-mono font-semibold">{ep.url}</span>
                          {(ep.signals ?? []).map((sig) => (
                            <Badge key={sig} variant="outline" className="border-rose-400/70 bg-rose-500/20 font-mono text-[10px] text-rose-200">
                              <ShieldAlertIcon className="mr-1 size-3" />
                              {sig}
                            </Badge>
                          ))}
                        </div>
                        <Button
                          size="sm"
                          variant={hasSignal ? "default" : "outline"}
                          onClick={() => void dispatchDiffHitToAI(ep)}
                          disabled={dispatchingAI}
                          className="h-7 gap-1 text-[11px]"
                        >
                          <SparklesIcon className="size-3" />
                          派发 AI 深度复核
                        </Button>
                      </div>
                      <div className="grid grid-cols-1 gap-2 md:grid-cols-3">
                        {ep.outcomes.map((o) => (
                          <div key={o.profile} className="rounded border border-border/60 bg-background/60 p-2 space-y-1">
                            <div className="flex items-center justify-between font-mono text-[11px]">
                              <span className="font-semibold text-cyan-300">{o.profile}</span>
                              <span>
                                HTTP {o.status || "ERR"} · {o.bytes}B
                              </span>
                            </div>
                            {o.id_card_gate && o.id_card_gate.unique_count > 0 && (
                              <div className={cn("font-mono text-[10px]", o.id_card_gate.passed ? "text-rose-300 font-semibold" : "text-amber-300")}>
                                有效身份证计数：{o.id_card_gate.unique_count}（{o.id_card_gate.passed ? "已过 >3 有效门槛" : "≤3 暂未达门槛"}）
                              </div>
                            )}
                            <pre className="max-h-20 overflow-auto whitespace-pre-wrap break-all rounded bg-muted/40 p-1.5 font-mono text-[10px] text-muted-foreground">
                              {o.error || o.masked_snippet || "(empty body)"}
                            </pre>
                          </div>
                        ))}
                      </div>
                    </div>
                  );
                })}
              </CardContent>
            </Card>
          )}
        </TabsContent>

        {/* ===================== TAB 3: BATCH BLACK-BOX ASSET TRIAGE & QUEUE ===================== */}
        <TabsContent value="batch" className="space-y-4">
          <Card className="border-amber-500/35">
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-sm">
                <LayersIcon className="size-4 text-amber-400" />
                多目标 0-Token 批量黑盒资产筛选雷达（存活 · L3-L0 分级 · 40+ 指纹 · SourceMap）
              </CardTitle>
              <CardDescription className="text-xs">
                批量粘贴授权范围内的域名或 URL（单批最多 30 个），纯 Go 并发只读探测并在秒级把最值得打的 L3/L2 业务系统与命中组件指纹的目标排到最前面，勾选后一键创建 AI 黑盒深挖队列
              </CardDescription>
            </CardHeader>
            <CardContent>
              <form onSubmit={runBatchTriage} className="space-y-3">
                <Textarea
                  rows={5}
                  value={batchRawText}
                  onChange={(e) => setBatchRawText(e.target.value)}
                  placeholder={"每行粘贴一个授权域名或 URL（支持逗号/换行分隔，# 开头为注释，自动硬拦截 .gov/.mil）：\nhttps://portal.example.edu.cn\nhttps://oa.example.com\nhttps://api.example.com:8443"}
                  className="font-mono text-xs"
                  disabled={runningBatch}
                />
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="text-[11px] text-muted-foreground">
                    默认 5 并发低噪只读 GET，自动跳过死站与 404 静态噪声，优先标记 OA / 教务 / 中间件 / Swagger / SourceMap 目标
                  </span>
                  <Button type="submit" disabled={runningBatch || !batchRawText.trim()} className="gap-1.5">
                    {runningBatch ? <Spinner data-icon="inline-start" /> : <LayersIcon className="size-4" />}
                    {runningBatch ? "并发黑盒筛选中…" : "启动 0-Token 批量黑盒筛选"}
                  </Button>
                </div>
              </form>
            </CardContent>
          </Card>

          {batchData && (
            <div className="space-y-4">
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">输入目标 / 耗时</div>
                    <div className="font-pixel text-xl text-cyan-300">{batchData.total_input}</div>
                    <div className="text-[10px] text-muted-foreground">{batchData.duration_ms}ms · 0 LLM Token</div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">存活主机</div>
                    <div className="font-pixel text-xl text-emerald-300">{batchData.alive_count}</div>
                    <div className="text-[10px] text-muted-foreground">HTTP 可达目标</div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">L3 / L2 高价值目标</div>
                    <div className="font-pixel text-xl text-rose-300">{batchData.high_value_l3_l2}</div>
                    <div className="text-[10px] text-muted-foreground">已自动置顶并默认勾选</div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">合规熔断拦截</div>
                    <div className="font-pixel text-xl text-amber-300">{batchData.blocked_count}</div>
                    <div className="text-[10px] text-muted-foreground">.gov / .mil 自动阻断</div>
                  </CardContent>
                </Card>
              </div>

              <Card>
                <CardHeader className="pb-2">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <div className="flex flex-wrap items-center gap-1.5">
                      {(
                        [
                          ["all", `全部 (${batchData.items.length})`],
                          ["high", `仅 L3/L2 高价值 (${batchData.high_value_l3_l2})`],
                          ["fp", `命中组件指纹 (${batchData.items.filter((i) => (i.fingerprints?.length ?? 0) > 0).length})`],
                          ["alive", `存活 (${batchData.alive_count})`],
                        ] as const
                      ).map(([k, lbl]) => (
                        <button
                          key={k}
                          type="button"
                          onClick={() => setBatchFilter(k)}
                          className={cn(
                            "rounded border px-2.5 py-1 text-[11px] transition-colors",
                            batchFilter === k
                              ? "border-cyan-400 bg-cyan-500/20 text-cyan-200"
                              : "border-border/60 text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {lbl}
                        </button>
                      ))}
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <select
                        value={batchPlatform}
                        onChange={(e) => setBatchPlatform(e.target.value as typeof batchPlatform)}
                        className="h-8 rounded border border-input bg-background px-2 text-xs"
                      >
                        <option value="auto">平台：自动识别</option>
                        <option value="edusrc">EDUSRC</option>
                        <option value="enterprise">企业 SRC</option>
                        <option value="butian">补天</option>
                        <option value="cnvd">CNVD 黑盒</option>
                      </select>
                      <Button
                        size="sm"
                        onClick={() => void dispatchBatchToAI()}
                        disabled={dispatchingBatch || selectedBatchUrls.size === 0}
                        className="gap-1.5 text-xs"
                      >
                        {dispatchingBatch ? <Spinner data-icon="inline-start" /> : <RocketIcon className="size-3.5" />}
                        勾选目标一键建队开挖 ({selectedBatchUrls.size})
                      </Button>
                    </div>
                  </div>
                </CardHeader>
                <CardContent className="max-h-[32rem] space-y-2 overflow-y-auto">
                  {filteredBatchItems.map((it) => {
                    const checked = selectedBatchUrls.has(it.url);
                    return (
                      <div
                        key={it.input}
                        className={cn(
                          "flex flex-wrap items-start justify-between gap-2.5 rounded border p-2.5 text-xs",
                          it.blocked_sensitive
                            ? "border-amber-500/50 bg-amber-950/20 opacity-80"
                            : it.tier === "L3"
                              ? "border-rose-500/45 bg-rose-950/15"
                              : "border-border/70 bg-background/45",
                        )}
                      >
                        <div className="flex min-w-0 flex-1 items-start gap-2.5">
                          <Checkbox
                            checked={checked}
                            disabled={Boolean(it.blocked_sensitive)}
                            onCheckedChange={(v) => {
                              setSelectedBatchUrls((prev) => {
                                const next = new Set(prev);
                                if (v === true) next.add(it.url);
                                else next.delete(it.url);
                                return next;
                              });
                            }}
                            className="mt-0.5"
                          />
                          <div className="min-w-0 flex-1 space-y-1">
                            <div className="flex flex-wrap items-center gap-1.5">
                              <Badge variant="outline" className={cn("font-pixel text-[10px]", TIER_STYLES[it.tier] ?? "")}>
                                {it.tier}
                              </Badge>
                              <span className="break-all font-mono font-semibold text-foreground">{it.url}</span>
                              {it.status > 0 && (
                                <Badge variant="outline" className="font-mono text-[10px]">
                                  HTTP {it.status}
                                </Badge>
                              )}
                              {it.source_maps_count > 0 && (
                                <Badge variant="outline" className="border-rose-400/60 bg-rose-500/15 font-mono text-[10px] text-rose-200">
                                  SourceMap ×{it.source_maps_count}
                                </Badge>
                              )}
                              <span className="font-mono text-[10px] text-cyan-300">
                                JS:{it.scripts_count} · API:{it.apis_count} · {it.duration_ms}ms
                              </span>
                            </div>
                            <div className="text-[11px] text-muted-foreground">
                              {it.title ? `${it.title} · ` : ""}
                              {it.tier_reason}
                              {it.error && !it.blocked_sensitive ? ` (${it.error})` : ""}
                            </div>
                            {(it.fingerprints?.length ?? 0) > 0 && (
                              <div className="flex flex-wrap gap-1 pt-0.5">
                                {it.fingerprints?.map((fp) => (
                                  <Badge key={fp.product} variant="outline" className="border-emerald-500/45 bg-emerald-500/10 text-[10px] text-emerald-200">
                                    {fp.product}
                                  </Badge>
                                ))}
                                {(it.recommended_nuclei_tags ?? []).map((t) => (
                                  <Badge key={t} variant="outline" className="border-cyan-500/45 bg-cyan-500/10 font-mono text-[10px] text-cyan-200">
                                    #{t}
                                  </Badge>
                                ))}
                              </div>
                            )}
                          </div>
                        </div>
                        {!it.blocked_sensitive && (
                          <Button
                            type="button"
                            size="sm"
                            variant="outline"
                            className="h-7 shrink-0 gap-1 text-[11px]"
                            onClick={() => {
                              setTargetUrl(it.url);
                              setActiveTab("surface");
                              toast.info(`已填入 ${it.url} 到单目标深度测绘台`);
                            }}
                          >
                            <RadarIcon className="size-3 text-cyan-400" />
                            单站深测
                          </Button>
                        )}
                      </div>
                    );
                  })}
                </CardContent>
              </Card>
            </div>
          )}
        </TabsContent>

        {/* ===================== TAB 4: AUTHORIZED CYBER-RANGE / CTF LAB CONNECTIVITY ===================== */}
        <TabsContent value="lab" className="space-y-4">
          <Card className="border-rose-500/35">
            <CardHeader className="pb-3">
              <CardTitle className="flex items-center gap-2 text-sm">
                <FlagIcon className="size-4 text-rose-400" />
                授权靶场 / CTF 私有网段接入与端到端演练台
              </CardTitle>
              <CardDescription className="text-xs">
                专为本地 Vulhub / DVWA、虚拟机或 OpenVPN/WireGuard 隔离靶场设计：自动检测容器连通性、生成沙箱出口代理所需的私有 IP/CIDR 白名单（默认开放 <code className="font-mono">host.docker.internal</code> 宿主机网桥，仍严格禁止 127.0.0.1 / 云元数据 / 政军域），并按靶场演练模式启动任务。
              </CardDescription>
            </CardHeader>
            <CardContent className="space-y-3">
              <form onSubmit={runLabProbe} className="space-y-3">
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-3">
                  <div className="space-y-1 sm:col-span-2">
                    <Label htmlFor="wb-lab-url" className="text-xs">靶场入口地址（URL 或 IP:端口）*</Label>
                    <Input
                      id="wb-lab-url"
                      value={labEntryUrl}
                      onChange={(e) => setLabEntryUrl(e.target.value)}
                      placeholder="例如：http://host.docker.internal:8080 或 http://10.10.11.20"
                      className="font-mono text-xs"
                      disabled={probingLab || launchingLab}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="wb-lab-preset" className="text-xs">靶场演练模式</Label>
                    <select
                      id="wb-lab-preset"
                      value={labPreset}
                      onChange={(e) => setLabPreset(e.target.value as typeof labPreset)}
                      disabled={probingLab || launchingLab}
                      className="h-9 w-full rounded border border-input bg-background px-2.5 text-xs"
                    >
                      <option value="single_box">单靶机综合演练</option>
                      <option value="local_vulhub">本地 Vulhub / DVWA 靶场</option>
                      <option value="ctf_web">CTF Web 挑战</option>
                      <option value="multi_zone">隔离多网段授权靶场</option>
                    </select>
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="wb-lab-cidrs" className="text-xs">额外授权隔离网段 CIDR（可选，掩码 /16～/32）</Label>
                    <Input
                      id="wb-lab-cidrs"
                      value={labRawCidrs}
                      onChange={(e) => setLabRawCidrs(e.target.value)}
                      placeholder="例如：10.10.11.0/24, 192.168.56.0/24, 172.18.0.0/24"
                      className="font-mono text-xs"
                      disabled={probingLab || launchingLab}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="wb-lab-name" className="text-xs">靶场名称（可选）</Label>
                    <Input
                      id="wb-lab-name"
                      value={labName}
                      onChange={(e) => setLabName(e.target.value)}
                      placeholder="例如：Vulhub-Spring / HTB-Editorial / 本地演练环境"
                      className="text-xs"
                      disabled={probingLab || launchingLab}
                    />
                  </div>
                </div>
                <div className="grid grid-cols-1 gap-2.5 sm:grid-cols-2">
                  <div className="space-y-1">
                    <Label htmlFor="wb-lab-flag" className="text-xs">演练目标 / Flag 格式说明（可选）</Label>
                    <Input
                      id="wb-lab-flag"
                      value={labFlagHint}
                      onChange={(e) => setLabFlagHint(e.target.value)}
                      placeholder="例如：获取 flag{...} / 验证 Web 入口权限缺陷并输出完整复现笔记"
                      className="text-xs"
                      disabled={probingLab || launchingLab}
                    />
                  </div>
                  <div className="space-y-1">
                    <Label htmlFor="wb-lab-note" className="text-xs">补充说明（可选，如靶场测试账号或已知提示）</Label>
                    <Input
                      id="wb-lab-note"
                      value={labExtraNote}
                      onChange={(e) => setLabExtraNote(e.target.value)}
                      placeholder="例如：已知普通用户 demo/demo123，或重点排查 8080/9000 端口"
                      className="text-xs"
                      disabled={probingLab || launchingLab}
                    />
                  </div>
                </div>
                <div className="flex flex-wrap items-center justify-between gap-2 pt-1">
                  <span className="text-[11px] text-muted-foreground">
                    提示：若需给特定靶机域名绑静态解析（如 <code className="font-mono">target.htb:10.10.11.20</code>），可在本地 <code className="font-mono">.env</code> 配置 <code className="font-mono">ARTEX_TASK_EXTRA_HOSTS</code>
                  </span>
                  <div className="flex items-center gap-2">
                    <Button type="submit" variant="outline" disabled={probingLab || launchingLab || !labEntryUrl.trim()} className="gap-1.5 text-xs">
                      {probingLab ? <Spinner data-icon="inline-start" /> : <NetworkIcon className="size-3.5 text-amber-400" />}
                      {probingLab ? "探测连通性中…" : "1. 检测连通性与放行规则"}
                    </Button>
                    <Button
                      type="button"
                      onClick={() => void launchLabTask()}
                      disabled={launchingLab || !labEntryUrl.trim()}
                      className="gap-1.5 bg-rose-500 text-white hover:bg-rose-400 text-xs"
                    >
                      {launchingLab ? <Spinner data-icon="inline-start" /> : <RocketIcon className="size-3.5" />}
                      {launchingLab ? "创建靶场任务中…" : "2. 一键启动靶场演练"}
                    </Button>
                  </div>
                </div>
              </form>

              {labProbe && (
                <div className="space-y-3 rounded border border-border/70 bg-background/50 p-3 text-xs">
                  <div className="flex flex-wrap items-center gap-2">
                    <Badge
                      variant="outline"
                      className={cn(
                        "font-mono text-[10px]",
                        labProbe.tcp_reachable
                          ? "border-emerald-400/60 bg-emerald-500/15 text-emerald-200"
                          : "border-rose-400/60 bg-rose-500/15 text-rose-200",
                      )}
                    >
                      {labProbe.tcp_reachable ? `TCP 已连通 · ${labProbe.tcp_latency_ms}ms` : "TCP 未连通"}
                    </Badge>
                    {labProbe.http_status ? (
                      <Badge variant="outline" className="font-mono text-[10px] text-cyan-200 border-cyan-500/40">
                        HTTP {labProbe.http_status}
                      </Badge>
                    ) : null}
                    <span className="font-mono text-foreground">{labProbe.normalized_url}</span>
                    {labProbe.http_title && <span className="text-muted-foreground">· {labProbe.http_title}</span>}
                  </div>

                  {labProbe.resolved_ips.length > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-muted-foreground">解析 IP：</span>
                      {labProbe.resolved_ips.map((ip) => (
                        <Badge key={ip} variant="outline" className="font-mono text-[10px]">
                          {ip}
                        </Badge>
                      ))}
                    </div>
                  )}

                  {labProbe.allow_rules.length > 0 && (
                    <div className="space-y-1">
                      <div className="text-[11px] font-medium text-emerald-300">
                        将自动注入 artex-egress-proxy 的沙箱白名单规则（{labProbe.allow_rules.length} 条）：
                      </div>
                      <div className="flex flex-wrap gap-1.5">
                        {labProbe.allow_rules.map((r) => (
                          <Badge key={`${r.kind}:${r.pattern}`} variant="outline" className="border-emerald-500/40 bg-emerald-500/10 font-mono text-[10px] text-emerald-200">
                            allow {r.kind}: {r.pattern}
                          </Badge>
                        ))}
                      </div>
                    </div>
                  )}

                  {(labProbe.fingerprints?.length ?? 0) > 0 && (
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-[11px] text-muted-foreground">入口指纹：</span>
                      {labProbe.fingerprints?.map((fp) => (
                        <Badge key={fp.product} variant="outline" className="border-cyan-500/40 bg-cyan-500/10 text-[10px] text-cyan-200">
                          {fp.product}
                        </Badge>
                      ))}
                      {(labProbe.nuclei_tags ?? []).map((t) => (
                        <Badge key={t} variant="outline" className="font-mono text-[10px] text-amber-200 border-amber-500/40">
                          #{t}
                        </Badge>
                      ))}
                    </div>
                  )}

                  {labProbe.error && <div className="text-rose-300">{labProbe.error}</div>}
                  {(labProbe.rejected_cidrs?.length ?? 0) > 0 && (
                    <div className="text-rose-300">已拒绝不合规网段：{labProbe.rejected_cidrs?.join("；")}</div>
                  )}
                  {(labProbe.hints?.length ?? 0) > 0 && (
                    <div className="space-y-0.5 text-[11px] text-amber-200/90">
                      {labProbe.hints?.map((h, idx) => (
                        <div key={idx}>• {h}</div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </CardContent>
          </Card>
        </TabsContent>

        {/* ===================== TAB 5: OPTIONAL WHITE-BOX CODE AUDIT ===================== */}
        <TabsContent value="audit" className="space-y-4">
          <Card>
            <CardHeader className="pb-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div>
                  <CardTitle className="flex items-center gap-2 text-sm">
                    <FolderCodeIcon className="size-4 text-emerald-400" />
                    CNVD 通用型软件 / 组件源码审计引擎（0 LLM Token 静态定位）
                  </CardTitle>
                  <CardDescription className="text-xs">
                    真正的 CNVD 通用型高危漏洞主要来自源码级审计。将开源或已授权源码放入宿主机审计目录（<code className="font-mono text-cyan-300">FREEDOM_HOST_AUDIT_ROOT</code>，默认 <code className="font-mono text-cyan-300">./audit_targets</code>，只读挂载到容器 <code className="font-mono">{auditRoot}</code>），毫秒级定位未鉴权路由与 8 大高危 Sink
                  </CardDescription>
                </div>
                <Button variant="outline" size="sm" onClick={() => void loadRepos()} disabled={loadingRepos} className="gap-1.5 text-xs">
                  <RefreshCwIcon className={cn("size-3.5", loadingRepos && "animate-spin")} />
                  刷新源码列表
                </Button>
              </div>
            </CardHeader>
            <CardContent className="space-y-3">
              {/* 1-Click Open-Source Repo Shallow Clone Bar */}
              <form onSubmit={cloneOpenSourceRepo} className="flex flex-col gap-2 rounded border border-emerald-500/30 bg-emerald-950/15 p-2.5 sm:flex-row">
                <Input
                  value={cloneRepoUrl}
                  onChange={(e) => setCloneRepoUrl(e.target.value)}
                  placeholder="粘贴开源仓库 HTTPS 地址一键入库（如 https://github.com/owner/repo 或 Gitee / GitLab）"
                  className="h-8 flex-1 font-mono text-xs"
                  disabled={cloningRepo}
                />
                <Input
                  value={cloneBranch}
                  onChange={(e) => setCloneBranch(e.target.value)}
                  placeholder="分支/Tag（可选）"
                  className="h-8 w-full font-mono text-xs sm:w-36"
                  disabled={cloningRepo}
                />
                <Button type="submit" size="sm" variant="outline" disabled={cloningRepo || !cloneRepoUrl.trim()} className="h-8 gap-1.5 shrink-0 border-emerald-500/45 text-emerald-300 hover:bg-emerald-500/15 text-xs">
                  {cloningRepo ? <Spinner data-icon="inline-start" /> : <DownloadIcon className="size-3.5" />}
                  {cloningRepo ? "克隆中…" : "一键克隆入库"}
                </Button>
              </form>

              {auditRepos.length === 0 ? (
                <div className="rounded border border-dashed border-cyan-500/40 bg-cyan-950/15 p-4 text-xs text-muted-foreground">
                  当前审计目录下暂无源码项目。你可以直接在上方粘贴 GitHub / Gitee 仓库地址点击「一键克隆入库」，或将本地源码放入宿主机审计目录（<code className="font-mono text-cyan-200">FREEDOM_HOST_AUDIT_ROOT</code>，默认 <code className="font-mono text-cyan-200">./audit_targets/</code>）后点击「刷新源码列表」。
                </div>
              ) : (
                <div className="flex flex-wrap items-center gap-2">
                  <div className="flex flex-wrap gap-1.5">
                    {auditRepos.map((repo) => (
                      <div
                        key={repo.rel_path}
                        className={cn(
                          "flex items-center rounded border font-mono text-xs transition-colors",
                          selectedRepo === repo.rel_path
                            ? "border-emerald-400 bg-emerald-500/20 text-emerald-200"
                            : "border-border/70 bg-background/50 text-muted-foreground hover:text-foreground",
                        )}
                      >
                        <button
                          type="button"
                          onClick={() => setSelectedRepo(repo.rel_path)}
                          className="flex items-center gap-1.5 px-2.5 py-1.5"
                        >
                          <FolderCodeIcon className="size-3.5" />
                          {repo.name}
                        </button>
                        <button
                          type="button"
                          onClick={() => void deleteAuditRepo(repo.rel_path)}
                          disabled={deletingRepo === repo.rel_path}
                          title={`移除本地审计仓库 ${repo.name}`}
                          className="border-l border-border/50 px-1.5 py-1.5 text-muted-foreground hover:text-destructive"
                        >
                          <Trash2Icon className="size-3" />
                        </button>
                      </div>
                    ))}
                  </div>
                  <Button onClick={() => void runCodeAudit()} disabled={!selectedRepo || runningAudit} className="gap-1.5">
                    {runningAudit ? <Spinner data-icon="inline-start" /> : <Code2Icon className="size-4" />}
                    {runningAudit ? "静态扫描中…" : "全仓扫描 + 跨文件调用链"}
                  </Button>
                  <Button
                    variant="secondary"
                    onClick={() => void launchAutoPilotCNVD()}
                    disabled={!selectedRepo || launchingAutoCNVD}
                    className="font-pixel gap-1.5 border border-emerald-400/60 bg-emerald-500/20 text-emerald-200 hover:bg-emerald-500/30"
                  >
                    {launchingAutoCNVD ? <Spinner data-icon="inline-start" /> : <ZapIcon className="size-4" />}
                    一键全自动 CNVD（Diff + 调用链 + 证伪）
                  </Button>
                </div>
              )}

              {/* Sub-controls: Git Diff Incremental Review & Variant Analysis */}
              {selectedRepo && (
                <div className="grid grid-cols-1 gap-3 pt-2 lg:grid-cols-2">
                  {/* Git Diff Incremental Audit Bar */}
                  <div className="space-y-2 rounded border border-cyan-500/30 bg-background/45 p-3">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-cyan-300">
                      <GitBranchIcon className="size-3.5" />
                      Git Diff 增量提交审计（专盯新上线路由与最新风险变更）
                    </div>
                    <div className="flex flex-wrap items-center gap-2">
                      <Input
                        value={diffBaseRef}
                        onChange={(e) => setDiffBaseRef(e.target.value)}
                        placeholder="起始版本/SHA（留空按最近N次）"
                        className="h-8 w-44 font-mono text-xs"
                      />
                      <Input
                        value={diffHeadRef}
                        onChange={(e) => setDiffHeadRef(e.target.value)}
                        placeholder="HEAD"
                        className="h-8 w-24 font-mono text-xs"
                      />
                      <Input
                        value={diffLastN}
                        onChange={(e) => setDiffLastN(e.target.value)}
                        placeholder="最近10次"
                        className="h-8 w-20 font-mono text-xs"
                        title="未填起始版本时检查最近 N 次提交"
                      />
                      <Button size="sm" variant="outline" onClick={() => void runGitDiffScan()} disabled={runningGitDiff} className="h-8 gap-1 text-xs">
                        {runningGitDiff ? <Spinner data-icon="inline-start" /> : <GitBranchIcon className="size-3.5" />}
                        扫描增量 Diff
                      </Button>
                    </div>
                  </div>

                  {/* Variant Analysis Bar */}
                  <div className="space-y-2 rounded border border-emerald-500/30 bg-background/45 p-3">
                    <div className="flex items-center gap-1.5 text-xs font-semibold text-emerald-300">
                      <SearchIcon className="size-3.5" />
                      变体分析（Variant Analysis · 搜全仓同类未修兄弟点）
                    </div>
                    <div className="flex flex-wrap gap-1">
                      {VARIANT_PRESET_OPTIONS.map((p) => (
                        <button
                          key={p.key}
                          type="button"
                          onClick={() => {
                            setVariantPreset(p.key);
                            setVariantPattern("");
                          }}
                          className={cn(
                            "rounded border px-2 py-0.5 font-mono text-[10px]",
                            variantPreset === p.key && !variantPattern
                              ? "border-emerald-400 bg-emerald-500/20 text-emerald-200"
                              : "border-border/60 text-muted-foreground hover:text-foreground",
                          )}
                        >
                          {p.label}
                        </button>
                      ))}
                    </div>
                    <div className="flex items-center gap-2">
                      <Input
                        value={variantPattern}
                        onChange={(e) => setVariantPattern(e.target.value)}
                        placeholder="或输入自定义危险函数名/正则（如 readLocalFile / execSql）"
                        className="h-8 flex-1 font-mono text-xs"
                      />
                      <Button size="sm" variant="outline" onClick={() => void runVariantSearch()} disabled={runningCallGraph} className="h-8 gap-1 text-xs">
                        {runningCallGraph ? <Spinner data-icon="inline-start" /> : <SearchIcon className="size-3.5" />}
                        搜同源变体
                      </Button>
                    </div>
                  </div>
                </div>
              )}
            </CardContent>
          </Card>

          {/* Git Diff Results */}
          {gitDiffData && (
            <Card className="border-cyan-500/35">
              <CardHeader className="pb-2">
                <CardTitle className="flex items-center gap-2 text-sm">
                  <GitBranchIcon className="size-4 text-cyan-400" />
                  Git Diff 增量审计结果（{gitDiffData.diff_range || "非 Git 目录"} · 变更 {gitDiffData.changed_files.length} 文件 · 耗时 {gitDiffData.duration_ms}ms）
                </CardTitle>
              </CardHeader>
              <CardContent className="space-y-3 text-xs">
                {gitDiffData.notes?.map((n) => (
                  <p key={n} className="text-amber-300">{n}</p>
                ))}
                {gitDiffData.commits.length > 0 && (
                  <div className="max-h-32 space-y-1 overflow-y-auto rounded border border-border/60 bg-background/40 p-2 font-mono text-[11px]">
                    {gitDiffData.commits.map((c) => (
                      <div key={c.hash} className="flex items-center gap-2 truncate">
                        <span className="text-cyan-300">{c.hash}</span>
                        <span className="text-muted-foreground">{c.date}</span>
                        <span className="truncate">{c.subject}</span>
                      </div>
                    ))}
                  </div>
                )}
                {gitDiffData.findings.length === 0 ? (
                  <p className="text-muted-foreground">该提交范围内未检测到新增高危路由或危险代码模式。</p>
                ) : (
                  <div className="max-h-72 space-y-2 overflow-y-auto">
                    {gitDiffData.findings.map((f, idx) => (
                      <div key={`${f.file}:${f.line}:${idx}`} className="rounded border border-cyan-500/35 bg-background/50 p-2.5 space-y-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className={cn("font-mono text-[10px] uppercase", SINK_SEV_STYLES[f.severity_hint] ?? "")}>
                            {f.severity_hint}
                          </Badge>
                          <Badge variant="outline" className="font-mono text-[10px] text-cyan-300">{f.kind}</Badge>
                          <span className="font-semibold">{f.title}</span>
                          <span className="font-mono text-[10px] text-emerald-300">{f.file}:{f.line}</span>
                        </div>
                        <pre className="overflow-x-auto rounded bg-slate-950/75 px-2 py-1 font-mono text-[11px] text-emerald-200">+ {f.added_line}</pre>
                        <p className="text-[11px] text-muted-foreground">{f.audit_guide}</p>
                      </div>
                    ))}
                  </div>
                )}
              </CardContent>
            </Card>
          )}

          {/* Cross-File Call Chains + Global Auth Filter Inventory + Variant Matches */}
          {callGraphData && (
            <div className="space-y-4">
              {/* Global Auth / Filter Inventory for Skeptic verification */}
              {callGraphData.global_auth_files.length > 0 && (
                <Card className="border-amber-500/35">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm">
                      全局鉴权 / 拦截器配置清单（证伪员 Skeptic 必读 · 共 {callGraphData.global_auth_files.length} 个文件）
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="flex flex-wrap gap-2 text-xs">
                    {callGraphData.global_auth_files.map((gf) => (
                      <div key={gf.file} className="rounded border border-amber-500/40 bg-amber-500/10 px-2.5 py-1 font-mono text-[11px]">
                        <span className="text-amber-200">{gf.file}</span>
                        <span className="ml-1.5 text-muted-foreground">({gf.role})</span>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}

              {/* Cross-File Call Chains */}
              {callGraphData.call_chains.length > 0 && (
                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm">
                      跨文件调用链追踪（已索引 {callGraphData.symbols_indexed} 个函数 · 路由直达链 {callGraphData.reachable_chains} 条置顶）
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="max-h-96 space-y-2 overflow-y-auto text-xs">
                    {callGraphData.call_chains.slice(0, 30).map((ch) => (
                      <div
                        key={ch.sink_id}
                        className={cn(
                          "space-y-1.5 rounded border p-2.5",
                          ch.reachable_from_route ? "border-rose-500/55 bg-rose-950/20" : "border-border/65 bg-background/45",
                        )}
                      >
                        <div className="flex flex-wrap items-center gap-1.5">
                          <Badge variant="outline" className={cn("font-mono text-[10px] uppercase", SINK_SEV_STYLES[ch.severity_hint] ?? "")}>
                            {ch.severity_hint}
                          </Badge>
                          <Badge variant="outline" className="font-mono text-[10px]">{ch.cwe}</Badge>
                          {ch.reachable_from_route && (
                            <Badge variant="outline" className="border-rose-400/70 bg-rose-500/20 font-mono text-[10px] text-rose-200">
                              ★ 路由直达: {ch.entry_route} ({ch.entry_auth_guard || "none"})
                            </Badge>
                          )}
                          <span className="font-semibold">{ch.title}</span>
                        </div>
                        <div className="flex flex-wrap items-center gap-1 font-mono text-[11px] text-cyan-200">
                          {ch.hops.map((hp, i) => (
                            <React.Fragment key={`${hp.file}:${hp.line}:${i}`}>
                              {i > 0 && <span className="text-muted-foreground">→</span>}
                              <span className="rounded bg-slate-900/80 px-1.5 py-0.5 border border-cyan-500/30">
                                {hp.symbol}@{hp.file}:{hp.line}
                              </span>
                            </React.Fragment>
                          ))}
                        </div>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}

              {/* Variant Analysis Results */}
              {callGraphData.variant_matches.length > 0 && (
                <Card className="border-emerald-500/40">
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm">
                      变体分析结果：{callGraphData.variant_query}（共 {callGraphData.variant_matches.length} 处 · 缺失本地防护 {callGraphData.unprotected_variants} 处置顶）
                    </CardTitle>
                  </CardHeader>
                  <CardContent className="max-h-96 space-y-2 overflow-y-auto text-xs">
                    {callGraphData.variant_matches.map((vm, idx) => (
                      <div
                        key={`${vm.file}:${vm.line}:${idx}`}
                        className={cn(
                          "space-y-1.5 rounded border p-2.5",
                          !vm.has_local_safeguard ? "border-amber-500/55 bg-amber-950/15" : "border-border/60 bg-background/40",
                        )}
                      >
                        <div className="flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                          {!vm.has_local_safeguard ? (
                            <Badge variant="outline" className="border-rose-400/70 bg-rose-500/20 text-[10px] text-rose-200">
                              缺失本地防护
                            </Badge>
                          ) : (
                            <Badge variant="outline" className="border-emerald-400/60 bg-emerald-500/15 text-[10px] text-emerald-200">
                              已含防护: {vm.safeguard_detail}
                            </Badge>
                          )}
                          {vm.reachable_from_route && (
                            <Badge variant="outline" className="border-cyan-400/60 bg-cyan-500/15 text-[10px] text-cyan-200">
                              入口: {vm.entry_route}
                            </Badge>
                          )}
                          <span className="text-emerald-300">{vm.file}:{vm.line}</span>
                          <span className="text-muted-foreground">({vm.enclosing_symbol})</span>
                        </div>
                        <pre className="overflow-x-auto rounded bg-slate-950/75 p-2 font-mono text-[11px] text-slate-200">
                          {vm.snippet}
                        </pre>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}
            </div>
          )}

          {auditData && (
            <div className="space-y-4">
              {/* Audit Summary */}
              <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">已扫描源码文件</div>
                    <div className="font-pixel text-xl text-cyan-300">{auditData.files_scanned}</div>
                    <div className="text-[10px] text-muted-foreground">耗时 {auditData.duration_ms}ms · 0 Token</div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">框架 / 依赖清单</div>
                    <div className="font-pixel text-xl text-emerald-300">{auditData.frameworks.length}</div>
                    <div className="truncate text-[10px] text-muted-foreground">
                      {auditData.frameworks.join(", ") || "通用代码库"}
                    </div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">疑似未鉴权敏感路由</div>
                    <div className="font-pixel text-xl text-amber-300">{auditData.unauth_routes}</div>
                    <div className="text-[10px] text-muted-foreground">总路由 {auditData.routes.length} 条</div>
                  </CardContent>
                </Card>
                <Card className="py-3">
                  <CardContent className="space-y-0.5">
                    <div className="text-[11px] text-muted-foreground">8 类高危 Sink 落点</div>
                    <div className="font-pixel text-xl text-rose-300">{auditData.sinks.length}</div>
                    <div className="text-[10px] text-muted-foreground">
                      Critical {auditData.sinks.filter((s) => s.severity_hint === "critical").length} 条
                    </div>
                  </CardContent>
                </Card>
              </div>

              {/* High-Risk Sinks */}
              <Card>
                <CardHeader className="pb-2">
                  <CardTitle className="text-sm">CNVD 通用型高危 Sink 落点索引</CardTitle>
                  <CardDescription className="text-xs">
                    按 Critical → High → Medium 排序；点右侧按钮即可让 AI 沿完整调用链追踪污点并生成 CNVD 通用型报告
                  </CardDescription>
                  <div className="flex flex-wrap gap-1.5 pt-2">
                    {["ALL", ...Object.keys(auditData.sink_counts).sort()].map((cat) => (
                      <button
                        key={cat}
                        type="button"
                        onClick={() => setSinkCategoryFilter(cat)}
                        className={cn(
                          "rounded border px-2 py-0.5 font-mono text-[10px]",
                          sinkCategoryFilter === cat
                            ? "border-emerald-400 bg-emerald-500/20 text-emerald-200"
                            : "border-border/60 text-muted-foreground hover:text-foreground",
                        )}
                      >
                        {cat} {cat !== "ALL" ? `(${auditData.sink_counts[cat]})` : `(${auditData.sinks.length})`}
                      </button>
                    ))}
                  </div>
                </CardHeader>
                <CardContent className="max-h-[32rem] space-y-2.5 overflow-y-auto">
                  {filteredSinks.length === 0 ? (
                    <p className="py-6 text-center text-xs text-muted-foreground">未命中该分类高危落点。</p>
                  ) : (
                    filteredSinks.map((sink) => (
                      <div key={sink.id} className="space-y-2 rounded border border-border/70 bg-background/50 p-3 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-1.5">
                            <Badge variant="outline" className={cn("font-mono text-[10px] uppercase", SINK_SEV_STYLES[sink.severity_hint] ?? "")}>
                              {sink.severity_hint}
                            </Badge>
                            <Badge variant="outline" className="font-mono text-[10px] text-cyan-300 border-cyan-500/40">
                              {sink.cwe}
                            </Badge>
                            <span className="font-semibold">{sink.title}</span>
                          </div>
                          <Button
                            size="sm"
                            onClick={() => void dispatchSinkToAI(sink)}
                            disabled={dispatchingAI}
                            className="h-7 gap-1 text-[11px]"
                          >
                            <ArrowRightIcon className="size-3" />
                            AI 污点链验证 & CNVD 报告
                          </Button>
                        </div>
                        <div className="font-mono text-[11px] text-emerald-300">
                          {sink.file}:{sink.line}
                        </div>
                        <pre className="overflow-x-auto rounded border border-border/60 bg-slate-950/75 p-2 font-mono text-[11px] leading-relaxed text-slate-200">
                          {sink.code_snippet}
                        </pre>
                        <p className="text-[11px] text-muted-foreground">{sink.audit_guide}</p>
                      </div>
                    ))
                  )}
                </CardContent>
              </Card>

              {/* Route x Auth Matrix */}
              {auditData.routes.length > 0 && (
                <Card>
                  <CardHeader className="pb-2">
                    <CardTitle className="text-sm">路由 × 鉴权注解矩阵（疑似未鉴权敏感路由置顶）</CardTitle>
                  </CardHeader>
                  <CardContent className="max-h-72 space-y-1.5 overflow-y-auto">
                    {auditData.routes.slice(0, 80).map((rt, idx) => (
                      <div
                        key={`${rt.file}:${rt.line}:${idx}`}
                        className={cn(
                          "flex flex-wrap items-center justify-between gap-2 rounded border px-2.5 py-1.5 font-mono text-[11px]",
                          rt.needs_auth_review ? "border-amber-500/50 bg-amber-500/10" : "border-border/60 bg-background/40",
                        )}
                      >
                        <div className="flex flex-wrap items-center gap-2">
                          <Badge variant="outline" className="text-[10px]">{rt.method}</Badge>
                          <span className="font-semibold text-foreground">{rt.route}</span>
                          {rt.needs_auth_review && (
                            <Badge variant="outline" className="border-amber-400/70 bg-amber-500/20 text-[10px] text-amber-200">
                              待核验鉴权 ({rt.auth_guard})
                            </Badge>
                          )}
                        </div>
                        <span className="text-[10px] text-muted-foreground">
                          {rt.file}:{rt.line}
                        </span>
                      </div>
                    ))}
                  </CardContent>
                </Card>
              )}
            </div>
          )}
        </TabsContent>
      </Tabs>
    </div>
  );
}
