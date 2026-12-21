"use client";

import * as React from "react";

import {
  AlertTriangleIcon,
  CheckCircle2Icon,
  ClipboardCheckIcon,
  CopyIcon,
  ShieldCheckIcon,
} from "lucide-react";
import { toast } from "sonner";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogDescription,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";
import { cn } from "@/lib/utils";

type Platform = "auto" | "edusrc" | "enterprise" | "butian" | "cnvd";

const ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2];
const ID_CHECKS = "10X98765432";

function isValidCNID(id: string): boolean {
  if (id.length !== 18) return false;
  const up = id.toUpperCase();
  let sum = 0;
  for (let i = 0; i < 17; i++) {
    const code = up.charCodeAt(i) - 48;
    if (code < 0 || code > 9) return false;
    sum += code * ID_WEIGHTS[i];
  }
  return up[17] === ID_CHECKS[sum % 11];
}

function sanitizeAndAuditPII(text: string): {
  cleaned: string;
  rawIdCount: number;
  rawPhoneCount: number;
  rawSecretCount: number;
} {
  let rawIdCount = 0;
  let rawPhoneCount = 0;
  let rawSecretCount = 0;

  let cleaned = text.replace(
    /(?<![A-Za-z0-9])([1-9]\d{5}(?:18|19|20)\d{2}(?:0[1-9]|1[0-2])(?:0[1-9]|[12]\d|3[01])\d{3}[0-9Xx])(?![A-Za-z0-9])/g,
    (m) => {
      if (!isValidCNID(m)) return m;
      rawIdCount++;
      return `\`${m.slice(0, 6)}********${m.slice(14).toUpperCase()}\``;
    },
  );
  // Protect already-masked IDs like 4408**********5916 from Markdown asterisk swallowing
  cleaned = cleaned.replace(
    /(?<!`)([1-9]\d{3,5}\*{6,10}[0-9Xx]{4})(?!`)/g,
    "`$1`",
  );
  cleaned = cleaned.replace(/(?<!\d)(1[3-9]\d{9})(?!\d)/g, (m) => {
    rawPhoneCount++;
    return `\`${m.slice(0, 3)}****${m.slice(7)}\``;
  });
  cleaned = cleaned.replace(/(Authorization:\s*Bearer\s+)([^\s\r\n]{12,})/gi, (_, pfx) => {
    rawSecretCount++;
    return `${pfx}***REDACTED***`;
  });
  return { cleaned, rawIdCount, rawPhoneCount, rawSecretCount };
}

function resolvePlatform(choice: Platform, hay: string): Exclude<Platform, "auto"> {
  if (choice !== "auto") return choice;
  const low = hay.toLowerCase();
  if (low.includes("cnvd") || low.includes("通用型") || low.includes("源码审计")) return "cnvd";
  if (low.includes("edusrc") || low.includes(".edu.cn") || low.includes(".edu") || low.includes("大学") || low.includes("学院")) {
    return "edusrc";
  }
  if (low.includes("补天") || low.includes("butian")) return "butian";
  return "enterprise";
}

function severityLabelZH(sev: string): string {
  switch (sev.toLowerCase()) {
    case "critical":
      return "严重";
    case "high":
      return "高危";
    case "medium":
      return "中危";
    case "low":
      return "低危";
    default:
      return sev || "待定";
  }
}

function checkDomesticSeverityHint(f: Finding, fullText: string): string | null {
  const cls = (f.vulnclass ?? "").toLowerCase();
  const sev = (f.severity ?? "").toLowerCase();
  const hay = `${f.name ?? ""} ${f.summary ?? ""} ${fullText}`.toLowerCase();

  if (cls.includes("open_redirect") || hay.includes("开放重定向")) {
    if (!/(oauth|sso|ticket|token|cas|接管)/.test(hay)) {
      return "单独开放重定向在国内 EDUSRC / 企业 SRC 通常仅作线索或忽略，不建议单独提交。";
    }
  }
  if ((cls.includes("reflected_xss") || hay.includes("反射型 xss") || hay.includes("反射型xss")) && (sev === "medium" || sev === "high" || sev === "critical")) {
    if (!/(管理员接管|后台接管|窃取管理员|account takeover)/.test(hay)) {
      return "普通反射型 XSS（未实证窃取核心管理员会话）建议定级为【低危（Low）】。";
    }
  }
  if ((sev === "high" || sev === "critical") && /(身份证|资助名单|listfile|xls|excel|未公开文件)/.test(hay) && !/(rce|命令执行|sql注入|sql 注入|后台接管|全库|拖库|数千|上万)/.test(hay)) {
    const nums = [...hay.matchAll(/(\d{1,6})\s*(?:条|个|位|份)/g)].map((m) => Number(m[1]));
    const maxN = nums.length ? Math.max(...nums) : 0;
    if (maxN < 1000) {
      return "百条级未公开敏感文件/身份证泄露在国内 EDUSRC 通常定级为【中危（Medium）】，建议下调避免审核判定虚报等级。";
    }
  }
  return null;
}

function platformRemediation(p: Exclude<Platform, "auto">): string {
  switch (p) {
    case "edusrc":
      return [
        "1. 在受影响业务/组件接口服务端补齐强制登录会话校验与角色权限拦截，禁用非必要的匿名文件列举或导出功能。",
        "2. 清理或脱敏处理已暴露的历史敏感文件与学生个人信息（身份证号、手机号须打码展示）。",
        "3. 排查同校域名下同框架/同组件实例是否存在同类未授权或配置暴露问题。",
        "\n未主张声明：本报告仅基于授权最小证明验证，未执行批量数据导出或任何破坏性操作。",
      ].join("\n");
    case "cnvd":
      return [
        "1. 在受影响源码入口补齐统一鉴权拦截器、参数白名单校验、规范化路径边界检查或参数化 SQL 绑定。",
        "2. 同步排查代码库同源变体（Variant Analysis），并在官方仓库发布安全补丁与升级公告。",
        "\n未主张声明：仅基于授权环境或本地开源源码静态与最小无害验证，未开展未授权在线扫描。",
      ].join("\n");
    case "butian":
      return [
        "1. 修复受影响接口的访问控制与输入校验缺陷，最小化返回字段并实施敏感信息脱敏。",
        "2. 核查并清理历史已暴露附件/接口，更新受影响组件至官方安全版本。",
      ].join("\n");
    default:
      return [
        "1. 在服务端强制实施对象级鉴权（防止未授权与越权访问）及严格输入边界校验。",
        "2. 对外输出敏感个人数据时进行字段最小化与脱敏处理，并纳入自动化安全回归用例。",
        "\n未主张声明：测试严格限定在授权资产范围内，仅验证最小影响证明。",
      ].join("\n");
  }
}

export function SubmissionWorkbenchDialog({
  finding,
  open,
  onOpenChange,
}: {
  finding: Finding | null;
  open: boolean;
  onOpenChange: (open: boolean) => void;
}) {
  const [platform, setPlatform] = React.useState<Platform>("auto");
  const [loading, setLoading] = React.useState(false);
  const [fullReport, setFullReport] = React.useState("");
  const [evidenceText, setEvidenceText] = React.useState("");
  const [trafficCount, setTrafficCount] = React.useState(0);

  React.useEffect(() => {
    if (!open || !finding) return;
    setPlatform("auto");
    setFullReport("");
    setEvidenceText(finding.evidence ?? "");
    setTrafficCount(finding.traffic_count ?? 0);
    if (!finding.finding_id) return;
    let alive = true;
    setLoading(true);
    api
      .getFinding(finding.finding_id)
      .then((detail) => {
        if (!alive) return;
        setFullReport(detail.report ?? "");
        setEvidenceText(detail.evidence ?? finding.evidence ?? "");
        setTrafficCount(detail.traffic_count ?? finding.traffic_count ?? 0);
      })
      .catch(() => {
        // Fallback to list row fields
      })
      .finally(() => {
        if (alive) setLoading(false);
      });
    return () => {
      alive = false;
    };
  }, [open, finding]);

  const resolved = React.useMemo(
    () =>
      resolvePlatform(
        platform,
        `${finding?.name ?? ""} ${finding?.summary ?? ""} ${finding?.task_description ?? ""} ${fullReport}`,
      ),
    [platform, finding, fullReport],
  );

  const summaryAudit = React.useMemo(() => sanitizeAndAuditPII(finding?.summary ?? ""), [finding]);
  const evidenceAudit = React.useMemo(
    () => sanitizeAndAuditPII([evidenceText, fullReport].filter(Boolean).join("\n\n")),
    [evidenceText, fullReport],
  );

  const totalRawPII =
    summaryAudit.rawIdCount +
    summaryAudit.rawPhoneCount +
    summaryAudit.rawSecretCount +
    evidenceAudit.rawIdCount +
    evidenceAudit.rawPhoneCount +
    evidenceAudit.rawSecretCount;

  const sevHint = React.useMemo(
    () => (finding ? checkDomesticSeverityHint(finding, fullReport) : null),
    [finding, fullReport],
  );

  const platformTag =
    resolved === "edusrc" ? "EDUSRC" : resolved === "butian" ? "补天" : resolved === "cnvd" ? "CNVD" : "企业SRC";

  const copyTitle = finding ? `【${severityLabelZH(finding.severity)}】${finding.name || finding.summary.slice(0, 60)}` : "";
  const copySummary = summaryAudit.cleaned || "（待补充漏洞简述与实质危害）";
  const copyEvidence = evidenceAudit.cleaned || "（待补充原始 HTTP 请求/响应复现证据）";
  const copyRemediation = platformRemediation(resolved);
  const fullMarkdown = [
    `# ${copyTitle}（${platformTag} 提交终稿）`,
    "",
    `- **漏洞类型**：${finding?.vulnclass || "待归类"}`,
    `- **建议等级**：${severityLabelZH(finding?.severity ?? "")}`,
    `- **绑定抓包数**：${trafficCount}`,
    "",
    "## 一、漏洞简述与实质危害",
    copySummary,
    "",
    "## 二、最小复现步骤与脱敏证据",
    copyEvidence,
    "",
    "## 三、修复建议与合规声明",
    copyRemediation,
  ].join("\n");

  async function copyText(label: string, text: string) {
    try {
      await navigator.clipboard.writeText(text);
      toast.success(`已复制：${label}`);
    } catch {
      toast.error("剪贴板写入失败，请手动选中复制");
    }
  }

  return (
    <Dialog open={open} onOpenChange={onOpenChange}>
      <DialogContent className="sm:max-w-2xl">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <ClipboardCheckIcon className="size-4 text-emerald-400" />
            交洞终稿体检 &amp; 分栏一键复制
          </DialogTitle>
          <DialogDescription className="text-xs">
            自动执行身份证/手机号/Token 脱敏体检（自动反引号护星号防止 Markdown 吞星）、国内 SRC 定级复核，并按平台分栏一键复制提交。
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <div className="flex items-center justify-center gap-2 py-8 text-xs text-muted-foreground">
            <Spinner /> 正在加载完整证据并执行脱敏体检…
          </div>
        ) : (
          <div className="space-y-3">
            {/* Platform & Hygiene Strip */}
            <div className="flex flex-wrap items-center justify-between gap-2 rounded-lg border border-border/70 bg-muted/20 px-3 py-2">
              <div className="flex flex-wrap items-center gap-2 text-xs">
                <Badge
                  variant="outline"
                  className={cn(
                    "gap-1 font-mono text-[10px]",
                    totalRawPII === 0
                      ? "border-emerald-500/50 bg-emerald-500/15 text-emerald-300"
                      : "border-amber-500/55 bg-amber-500/15 text-amber-200",
                  )}
                >
                  <ShieldCheckIcon className="size-3" />
                  {totalRawPII === 0
                    ? "脱敏体检通过 · 0 处明文残留"
                    : `已自动拦截并脱敏 ${totalRawPII} 处明文敏感信息`}
                </Badge>
                <Badge
                  variant="outline"
                  className={cn(
                    "gap-1 font-mono text-[10px]",
                    trafficCount > 0 || evidenceText.trim()
                      ? "border-cyan-500/50 bg-cyan-500/10 text-cyan-200"
                      : "border-rose-500/50 bg-rose-500/15 text-rose-200",
                  )}
                >
                  <CheckCircle2Icon className="size-3" />
                  绑定抓包 {trafficCount} 条
                </Badge>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="text-[11px] text-muted-foreground">目标平台</span>
                <Select value={platform} onValueChange={(v) => setPlatform(v as Platform)}>
                  <SelectTrigger className="h-7 w-36 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">自动识别 ({platformTag})</SelectItem>
                    <SelectItem value="edusrc">EDUSRC</SelectItem>
                    <SelectItem value="enterprise">企业 SRC</SelectItem>
                    <SelectItem value="butian">补天平台</SelectItem>
                    <SelectItem value="cnvd">CNVD 通用型</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            {sevHint && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/45 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
                <span>国内 SRC 定级复核提示：{sevHint}</span>
              </div>
            )}

            {/* Split Copy Sections */}
            {[
              { label: "1. 漏洞标题", value: copyTitle, rows: "max-h-14" },
              { label: "2. 漏洞简述与实质危害（已脱敏）", value: copySummary, rows: "max-h-24" },
              { label: "3. 最小复现步骤与证据（已脱敏 + 反引号护星号）", value: copyEvidence, rows: "max-h-40" },
              { label: `4. ${platformTag} 修复建议与未主张声明`, value: copyRemediation, rows: "max-h-28" },
            ].map((sec) => (
              <div key={sec.label} className="space-y-1 rounded-lg border border-border/70 bg-background/50 p-2.5">
                <div className="flex items-center justify-between gap-2">
                  <span className="text-xs font-medium text-cyan-200">{sec.label}</span>
                  <Button
                    type="button"
                    size="sm"
                    variant="outline"
                    className="h-6 gap-1 px-2 text-[10px]"
                    onClick={() => void copyText(sec.label, sec.value)}
                  >
                    <CopyIcon className="size-3" />
                    复制
                  </Button>
                </div>
                <pre className={cn("overflow-auto whitespace-pre-wrap break-words rounded bg-muted/35 p-2 font-mono text-[11px] text-foreground/90", sec.rows)}>
                  {sec.value}
                </pre>
              </div>
            ))}
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
          <Button
            type="button"
            disabled={loading || !finding}
            onClick={() => void copyText(`完整 ${platformTag} 终稿 Markdown`, fullMarkdown)}
            className="gap-1.5"
          >
            <CopyIcon className="size-3.5" />
            一键复制完整 {platformTag} 终稿
          </Button>
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
