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
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Select, SelectContent, SelectItem, SelectTrigger, SelectValue } from "@/components/ui/select";
import { Spinner } from "@/components/ui/spinner";
import { Textarea } from "@/components/ui/textarea";
import { api } from "@/lib/api";
import type { Finding } from "@/lib/types";
import { cn } from "@/lib/utils";

type Platform = "auto" | "edusrc" | "enterprise" | "butian" | "cnvd";

const EDUSRC_CATEGORIES = [
  "敏感信息泄露",
  "未授权访问",
  "越权访问",
  "SQL注入",
  "任意文件读取",
  "任意文件上传",
  "XSS跨站脚本",
  "命令执行",
  "代码执行",
  "SSRF",
  "弱口令",
  "逻辑漏洞",
  "URL跳转",
  "组件漏洞",
  "其他漏洞",
] as const;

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
  cleaned = cleaned.replace(/(?<!`)([1-9]\d{3,5}\*{6,10}[0-9Xx]{4})(?!`)/g, "`$1`");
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

/** Strips internal AI/tooling debug jargon so SRC reviewers read clean human prose. */
function cleanForHumanReport(raw: string): string {
  return raw
    .replace(/\r\n/g, "\n")
    .replace(/^Proof\s+basis:.*(?:\n|$)/gim, "")
    .replace(/\(\s*(?:auth_diff_probe\s+)?traffic\s+exchange\s+[0-9-]+\s*\)/gi, "")
    .replace(/auth_diff_probe\([^)]*\)/gi, "未登录匿名请求验证")
    .replace(/\bfact#\d+\b(?:\s*(?:evidence|的|显示|确认|中)?)?[:：]?/gi, "")
    .replace(/\b(?:UNAUTH_DATA_SIGNAL|CROSS_ACCOUNT_SIMILAR|ID_CARD_GATE_PASS|valid_id18=\d+|sample_masked=\[[^\]]*\])\b/g, "")
    .replace(/\bWebFetch\s*[:：]\s*/gi, "")
    .replace(/【(?:枚举|差集|命中|HTTP 证据|HTTP证据|探针|基线)】\s*/g, "")
    .replace(/并标记\s*/g, "")
    .replace(/匿名 200\s*/g, "未登录访问返回 HTTP 200 ")
    .split("\n")
    .filter((line) => {
      const t = line.trim();
      return t !== "evidence:" && t !== "...";
    })
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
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

function severityLabelZH(sev: string): "严重" | "高危" | "中危" | "低危" {
  switch (sev.toLowerCase()) {
    case "critical":
      return "严重";
    case "high":
      return "高危";
    case "medium":
      return "中危";
    default:
      return "低危";
  }
}

function inferEDUSRCCategory(vulnClass: string, title: string, summary: string): string {
  const hay = `${vulnClass} ${title} ${summary}`.toLowerCase();
  if (/(sensitive_data|pii|身份证|泄露|信息泄露|名单|listfile)/.test(hay)) return "敏感信息泄露";
  if (/(sql_injection|sqli|sql注入|sql 注入)/.test(hay)) return "SQL注入";
  if (/(rce|command_injection|命令执行|远程代码执行|代码执行)/.test(hay)) return "命令执行";
  if (/(upload|文件上传|webshell)/.test(hay)) return "任意文件上传";
  if (/(lfi|path_traversal|arbitrary_file_read|任意文件读取|目录遍历|路径穿越)/.test(hay)) return "任意文件读取";
  if (/(xss|跨站)/.test(hay)) return "XSS跨站脚本";
  if (/(ssrf|服务端请求伪造)/.test(hay)) return "SSRF";
  if (/(idor|越权|broken_access)/.test(hay)) return "越权访问";
  if (/(unauth|未授权)/.test(hay)) return "未授权访问";
  if (/(weak_pass|弱口令|默认口令)/.test(hay)) return "弱口令";
  if (/(logic|逻辑|支付|篡改|绕过|接管)/.test(hay)) return "逻辑漏洞";
  if (/(redirect|重定向|跳转)/.test(hay)) return "URL跳转";
  return "其他漏洞";
}

function inferEDUSRCVendor(hay: string): string {
  const low = hay.toLowerCase();
  const list: Array<[string[], string]> = [
    [["ueditor"], "百度 UEditor"],
    [["dedecms", "织梦"], "织梦内容管理系统 (DedeCMS)"],
    [["zfsoft", "jwglxt", "正方"], "正方软件"],
    [["wisedu", "金智", "ehall"], "金智教育"],
    [["qzdatasoft", "jsxsd", "强智"], "强智科技"],
    [["vsbscreen", "博达"], "博达软件"],
    [["sudytech", "webplus", "苏迪"], "苏迪科技"],
    [["ruoyi", "若依"], "若依 (RuoYi)"],
    [["jeecg"], "JeecgBoot"],
    [["weaver", "泛微", "e-cology"], "泛微软件"],
    [["seeyon", "致远"], "致远互联"],
    [["landray", "蓝凌"], "蓝凌软件"],
    [["thinkphp"], "ThinkPHP"],
  ];
  for (const [needles, label] of list) {
    if (needles.some((n) => low.includes(n))) return label;
  }
  return "";
}

function inferUnitName(texts: string[]): string {
  const rx = /([\u4e00-\u9fa5]{2,16}(?:大学|职业技术学院|职业学院|高等专科学校|学院|中学|附属医院))/;
  for (const t of texts) {
    const m = t.match(rx);
    if (m?.[1]) {
      const cleaned = m[1].replace(/^(?:针对|关于|测试|授权|评估|目标)/, "");
      if (cleaned.length >= 4) return cleaned;
    }
  }
  return "";
}

function extractRFC1738URLs(texts: string[]): string[] {
  const joined = texts.join("\n");
  const seen = new Set<string>();
  const out: string[] = [];

  const add = (raw: string) => {
    const trimmed = raw.trim().replace(/[.,;:!?)\]}>"'`，。；：、）】》]+$/, "");
    if (!trimmed) return;
    try {
      const u = new URL(trimmed);
      if (u.protocol !== "http:" && u.protocol !== "https:") return;
      const h = u.hostname.toLowerCase();
      if (h === "github.com" || h === "owasp.org" || h === "cwe.mitre.org" || h === "nvd.nist.gov") return;
      const norm = u.toString();
      if (!seen.has(norm)) {
        seen.add(norm);
        out.push(norm);
      }
    } catch {
      // ignore invalid
    }
  };

  for (const m of joined.matchAll(/https?:\/\/[^\s<>"'`)\]}，。；、）]+/g)) {
    add(m[0]);
  }

  let origin = "";
  if (out.length > 0) {
    try {
      origin = new URL(out[0]).origin;
    } catch {
      // ignore
    }
  } else {
    const hm = joined.match(/\b([a-z0-9-]+(?:\.[a-z0-9-]+)*\.edu(?:\.cn)?)\b/i);
    if (hm?.[1]) origin = `https://${hm[1].toLowerCase()}`;
  }
  if (origin) {
    for (const m of joined.matchAll(/(?:^|[\s(（:：])(\/[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._~:/?#[\]@!$&'*+,;=%-]+)+)/gm)) {
      const p = m[1].replace(/[.,;:!?)\]}>"'`，。；：、）】》]+$/, "");
      if (p.includes("0/100/") || p.length < 4) continue;
      add(`${origin}${p}`);
    }
  }
  return out.slice(0, 12);
}

function checkDomesticSeverityHint(f: Finding, fullText: string): { hint: string | null; suggestedSev: "严重" | "高危" | "中危" | "低危" } {
  const cls = (f.vulnclass ?? "").toLowerCase();
  const sev = (f.severity ?? "").toLowerCase();
  const hay = `${f.name ?? ""} ${f.summary ?? ""} ${fullText}`.toLowerCase();
  const baseSev = severityLabelZH(f.severity ?? "");

  if (cls.includes("open_redirect") || hay.includes("开放重定向")) {
    if (!/(oauth|sso|ticket|token|cas|接管)/.test(hay)) {
      return {
        hint: "单独开放重定向在国内 EDUSRC / 企业 SRC 通常仅作线索或忽略，不建议单独提交。",
        suggestedSev: "低危",
      };
    }
  }
  if ((cls.includes("reflected_xss") || hay.includes("反射型 xss") || hay.includes("反射型xss")) && (sev === "medium" || sev === "high" || sev === "critical")) {
    if (!/(管理员接管|后台接管|窃取管理员|account takeover)/.test(hay)) {
      return {
        hint: "普通反射型 XSS（未实证窃取核心管理员会话）建议定级为【低危】。",
        suggestedSev: "低危",
      };
    }
  }
  if ((sev === "high" || sev === "critical") && /(身份证|资助名单|listfile|xls|excel|未公开文件)/.test(hay) && !/(rce|命令执行|sql注入|sql 注入|后台接管|全库|拖库|数千|上万)/.test(hay)) {
    const nums = [...hay.matchAll(/(\d{1,6})\s*(?:条|个|位|份)/g)].map((m) => Number(m[1]));
    const maxN = nums.length ? Math.max(...nums) : 0;
    if (maxN < 1000) {
      return {
        hint: "百条级未公开敏感文件/身份证泄露在国内 EDUSRC 通常定级为【中危】，已自动为您推荐中危避免虚报。",
        suggestedSev: "中危",
      };
    }
  }
  return { hint: null, suggestedSev: baseSev };
}

function buildEDUSRCContentMarkdown(params: {
  category: string;
  title: string;
  requiresAuth: "否" | "是";
  urls: string[];
  cleanSummary: string;
  cleanProof: string;
}): string {
  const { category, title, requiresAuth, urls, cleanSummary, cleanProof } = params;
  const authDesc = requiresAuth === "否" ? "无需登录账号" : "使用普通权限测试账号登录后";
  const urlBullets = urls.length > 0 ? urls.map((u) => `   - ${u}`).join("\n") : "   - （请补充对应受影响 URL）";

  let fixLines: string[];
  if (category === "敏感信息泄露" || category === "未授权访问") {
    fixLines = [
      "1. 在服务端对受影响接口或文件管理控制器增加强制登录与权限校验，禁用非必要的匿名目录列举和敏感文件直接访问。",
      "2. 立即下线或脱敏清理已暴露的历史敏感文件（身份证号、手机号等个人信息须脱敏处理）。",
      "3. 排查同域名下其他子站及历史上传目录是否存在同类未授权访问问题。",
    ];
  } else if (category === "越权访问") {
    fixLines = [
      "1. 在服务端每次读取或导出业务数据时，强制校验当前登录用户与目标对象的归属权限，禁止仅凭前端参数 ID 返回他人数据。",
      "2. 最小化接口返回字段并对个人敏感信息进行脱敏展示。",
    ];
  } else if (category === "XSS跨站脚本") {
    fixLines = [
      "1. 对所有外部输入参数在输出到 HTML 正文及属性（含单/双引号）位置时进行严格上下文 HTML 实体编码，勿仅依赖黑名单关键字过滤。",
      "2. 升级受影响 CMS/组件至官方安全版本，并配置 HttpOnly 与 CSP 安全响应头。",
    ];
  } else if (category === "SQL注入") {
    fixLines = [
      "1. 将拼接 SQL 的查询统一改造为参数化预编译语句（PreparedStatement / ORM 绑定参数）。",
      "2. 对动态排序字段等参数实行白名单校验，最小化数据库账号权限。",
    ];
  } else {
    fixLines = [
      "1. 在服务端补齐严格的身份认证、权限校验与参数边界校验。",
      "2. 升级受影响组件至官方最新安全版本并排查同类接口。",
    ];
  }

  return [
    "### 一、漏洞描述",
    "",
    cleanSummary || `目标系统存在${category}漏洞（${title}），${authDesc}即可直接触发并造成实质安全影响。`,
    "",
    "### 二、复现步骤",
    "",
    `1. ${authDesc}，通过浏览器或抓包工具访问以下链接：`,
    urlBullets,
    "2. 查看接口返回内容或下载到的文件内容，即可直接复现该漏洞。",
    "",
    "### 三、漏洞证明（已脱敏）",
    "",
    cleanProof || "（请补充关键脱敏响应内容）",
    "",
    "> **[请在提交前于此处粘贴浏览器访问或文件内容的关键脱敏截图]**",
    "",
    "### 四、修复建议",
    "",
    ...fixLines,
  ].join("\n");
}

function platformRemediation(p: Exclude<Platform, "auto">): string {
  if (p === "cnvd") {
    return [
      "1. 在受影响组件/接口入口补齐统一鉴权拦截、参数白名单校验、规范化路径检查或参数化 SQL 绑定。",
      "2. 排查同产品其他模块是否存在同类缺陷，并发布官方安全补丁与升级公告。",
    ].join("\n");
  }
  if (p === "butian") {
    return [
      "1. 修复受影响接口的访问控制与输入校验缺陷，最小化返回字段并实施敏感信息脱敏。",
      "2. 核查并清理历史已暴露附件/接口，更新受影响组件至官方安全版本。",
    ].join("\n");
  }
  return [
    "1. 在服务端强制实施对象级鉴权（防止未授权与越权访问）及严格输入边界校验。",
    "2. 对外输出敏感个人数据时进行字段最小化与脱敏处理，并纳入安全回归测试。",
  ].join("\n");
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

  // Editable 1:1 EDUSRC form fields
  const [eduCategory, setEduCategory] = React.useState<string>("敏感信息泄露");
  const [eduSeverity, setEduSeverity] = React.useState<string>("中危");
  const [eduUnit, setEduUnit] = React.useState<string>("");
  const [eduVendor, setEduVendor] = React.useState<string>("");
  const [eduNetSeg, setEduNetSeg] = React.useState<string>("互联网");
  const [eduRequiresAuth, setEduRequiresAuth] = React.useState<"否" | "是">("否");
  const [eduUrlsText, setEduUrlsText] = React.useState<string>("");
  const [eduContentText, setEduContentText] = React.useState<string>("");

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

  const summaryAudit = React.useMemo(
    () => sanitizeAndAuditPII(cleanForHumanReport(finding?.summary ?? "")),
    [finding],
  );
  const proofAudit = React.useMemo(
    () =>
      sanitizeAndAuditPII(
        cleanForHumanReport(fullReport.trim() ? fullReport : evidenceText),
      ),
    [evidenceText, fullReport],
  );

  const totalRawPII =
    summaryAudit.rawIdCount +
    summaryAudit.rawPhoneCount +
    summaryAudit.rawSecretCount +
    proofAudit.rawIdCount +
    proofAudit.rawPhoneCount +
    proofAudit.rawSecretCount;

  const sevCheck = React.useMemo(
    () =>
      finding
        ? checkDomesticSeverityHint(finding, fullReport)
        : { hint: null, suggestedSev: "低危" as const },
    [finding, fullReport],
  );

  // Sync smart defaults into editable EDUSRC form fields whenever finding detail finishes loading
  React.useEffect(() => {
    if (!finding || loading) return;
    const combined = `${finding.name ?? ""}\n${finding.summary ?? ""}\n${evidenceText}\n${fullReport}`;
    const low = combined.toLowerCase();
    const cat = inferEDUSRCCategory(finding.vulnclass ?? "", finding.name ?? "", finding.summary ?? "");
    const reqAuth: "否" | "是" =
      !/(未授权|匿名|无需登录|免登录|unauth|anon)/.test(low) &&
      /(登录后|普通用户|账号\s*a|学生账号|教师账号|cookie|越权)/.test(low)
        ? "是"
        : "否";
    const urls = extractRFC1738URLs([
      finding.name ?? "",
      finding.summary ?? "",
      evidenceText,
      fullReport,
      finding.task_description ?? "",
    ]);

    setEduCategory(cat);
    setEduSeverity(sevCheck.suggestedSev);
    setEduUnit(inferUnitName([finding.task_description ?? "", finding.name ?? "", finding.summary ?? ""]));
    setEduVendor(inferEDUSRCVendor(combined));
    setEduNetSeg(/(仅校园网|校园内网|需连接校园网)/.test(low) ? "校园网" : "互联网");
    setEduRequiresAuth(reqAuth);
    setEduUrlsText(urls.join("\n"));
    setEduContentText(
      buildEDUSRCContentMarkdown({
        category: cat,
        title: finding.name || finding.summary.slice(0, 60),
        requiresAuth: reqAuth,
        urls,
        cleanSummary: summaryAudit.cleaned,
        cleanProof: proofAudit.cleaned,
      }),
    );
  }, [finding, loading, evidenceText, fullReport, sevCheck.suggestedSev, summaryAudit.cleaned, proofAudit.cleaned]);

  const platformTag =
    resolved === "edusrc" ? "EDUSRC" : resolved === "butian" ? "补天" : resolved === "cnvd" ? "CNVD" : "企业SRC";

  const copyTitle = finding ? `【${sevCheck.suggestedSev}】${finding.name || finding.summary.slice(0, 60)}` : "";
  const copyRemediation = platformRemediation(resolved);
  const nonEduFullMarkdown = [
    `# ${copyTitle}（${platformTag} 提交终稿）`,
    "",
    `- **建议等级**：${sevCheck.suggestedSev}`,
    `- **漏洞类型**：${eduCategory}`,
    eduUrlsText.trim() ? `- **漏洞地址**：\n${eduUrlsText.trim().split("\n").map((u) => `  - ${u}`).join("\n")}` : "",
    "",
    "## 一、漏洞简述与危害",
    summaryAudit.cleaned || "（待补充漏洞简述）",
    "",
    "## 二、复现步骤与脱敏证据",
    proofAudit.cleaned || "（待补充复现步骤与脱敏响应）",
    "",
    "## 三、修复建议",
    copyRemediation,
  ]
    .filter(Boolean)
    .join("\n");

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
      <DialogContent className="sm:max-w-3xl max-h-[90vh] overflow-y-auto">
        <DialogHeader>
          <DialogTitle className="flex items-center gap-2 text-base">
            <ClipboardCheckIcon className="size-4 text-emerald-400" />
            {resolved === "edusrc" ? "EDUSRC 1:1 表单对照生成台" : `${platformTag} 交洞终稿体检 & 分栏复制`}
          </DialogTitle>
          <DialogDescription className="text-xs">
            {resolved === "edusrc"
              ? "严格对齐教育漏洞报告平台（EDUSRC）真实提交表单字段：已自动清洗 AI 内部工具术语、脱敏身份证/手机号并抽取 RFC 1738 漏洞 URL，直接照填或一键复制即可提交。"
              : "自动清洗内部机器日志、执行身份证/手机号/Token 脱敏体检与国内 SRC 定级复核，按平台分栏一键复制提交。"}
          </DialogDescription>
        </DialogHeader>

        {loading ? (
          <div className="flex items-center justify-center gap-2 py-8 text-xs text-muted-foreground">
            <Spinner /> 正在加载证据、清洗术语并生成提交表单…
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
                  className="gap-1 font-mono text-[10px] border-cyan-500/50 bg-cyan-500/10 text-cyan-200"
                >
                  <CheckCircle2Icon className="size-3" />
                  内部术语已自动转人话 · 抓包 {trafficCount} 条
                </Badge>
              </div>
              <div className="flex items-center gap-1.5">
                <span className="text-[11px] text-muted-foreground">提交平台</span>
                <Select value={platform} onValueChange={(v) => setPlatform(v as Platform)}>
                  <SelectTrigger className="h-7 w-36 text-xs">
                    <SelectValue />
                  </SelectTrigger>
                  <SelectContent>
                    <SelectItem value="auto">自动识别 ({platformTag})</SelectItem>
                    <SelectItem value="edusrc">EDUSRC 教育平台</SelectItem>
                    <SelectItem value="enterprise">企业 SRC</SelectItem>
                    <SelectItem value="butian">补天平台</SelectItem>
                    <SelectItem value="cnvd">CNVD 平台</SelectItem>
                  </SelectContent>
                </Select>
              </div>
            </div>

            {sevCheck.hint && (
              <div className="flex items-start gap-2 rounded-lg border border-amber-500/45 bg-amber-500/10 px-3 py-2 text-xs text-amber-200">
                <AlertTriangleIcon className="mt-0.5 size-3.5 shrink-0 text-amber-400" />
                <span>国内 SRC 定级复核提示：{sevCheck.hint}</span>
              </div>
            )}

            {resolved === "edusrc" ? (
              /* ── REAL 1:1 EDUSRC SUBMISSION FORM LAYOUT ── */
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-2.5 rounded-lg border border-cyan-500/30 bg-background/50 p-3 sm:grid-cols-3">
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">分类（EDUSRC 下拉项）</Label>
                    <Select value={eduCategory} onValueChange={setEduCategory}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        {EDUSRC_CATEGORIES.map((c) => (
                          <SelectItem key={c} value={c}>
                            {c}
                          </SelectItem>
                        ))}
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">等级（国内定级校准）</Label>
                    <Select value={eduSeverity} onValueChange={setEduSeverity}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="低危">低危</SelectItem>
                        <SelectItem value="中危">中危</SelectItem>
                        <SelectItem value="高危">高危</SelectItem>
                        <SelectItem value="严重">严重</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">资产所在网段</Label>
                    <Select value={eduNetSeg} onValueChange={setEduNetSeg}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="互联网">互联网</SelectItem>
                        <SelectItem value="校园网">校园网</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">漏洞单位（高校全称）</Label>
                    <Input
                      value={eduUnit}
                      onChange={(e) => setEduUnit(e.target.value)}
                      placeholder="例如：XX大学 / XX职业技术学院"
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">开发方（选填项）</Label>
                    <Input
                      value={eduVendor}
                      onChange={(e) => setEduVendor(e.target.value)}
                      placeholder="选填（如 百度 UEditor / 正方软件）"
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">是否需要账号认证</Label>
                    <Select value={eduRequiresAuth} onValueChange={(v) => setEduRequiresAuth(v as "否" | "是")}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="否">否（未授权/无需登录）</SelectItem>
                        <SelectItem value="是">是（需要账号登录）</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                </div>

                {/* EDUSRC 漏洞URL Box */}
                <div className="space-y-1.5 rounded-lg border border-border/70 bg-background/50 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <span className="text-xs font-medium text-cyan-200">漏洞URL</span>
                      <span className="ml-2 text-[10px] text-muted-foreground">
                        遵循 RFC 1738 格式，一行一个，不要有空行
                      </span>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-6 gap-1 px-2 text-[10px]"
                      onClick={() =>
                        void copyText(
                          "EDUSRC 漏洞URL",
                          eduUrlsText
                            .split(/\r?\n/)
                            .map((s) => s.trim())
                            .filter(Boolean)
                            .join("\n"),
                        )
                      }
                    >
                      <CopyIcon className="size-3" />
                      复制漏洞URL
                    </Button>
                  </div>
                  <Textarea
                    rows={3}
                    value={eduUrlsText}
                    onChange={(e) => setEduUrlsText(e.target.value)}
                    placeholder="https://www.example.edu.cn/path/to/vuln"
                    className="font-mono text-[11px]"
                  />
                </div>

                {/* EDUSRC 内容 (Markdown) Box */}
                <div className="space-y-1.5 rounded-lg border border-emerald-500/35 bg-background/50 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <span className="text-xs font-medium text-emerald-300">内容（直接粘贴到 EDUSRC Markdown 详情框）</span>
                      <span className="ml-2 text-[10px] text-muted-foreground">可直接微调后一键复制，补上脱敏截图即可提交</span>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      className="h-6 gap-1 bg-emerald-500 px-2.5 text-[10px] text-slate-950 hover:bg-emerald-400"
                      onClick={() => void copyText("EDUSRC 内容详情 (Markdown)", eduContentText)}
                    >
                      <CopyIcon className="size-3" />
                      复制内容详情
                    </Button>
                  </div>
                  <Textarea
                    rows={12}
                    value={eduContentText}
                    onChange={(e) => setEduContentText(e.target.value)}
                    className="font-mono text-[11px] leading-relaxed"
                  />
                </div>
              </div>
            ) : (
              /* ── OTHER PLATFORMS (ENTERPRISE / BUTIAN / CNVD) ── */
              <div className="space-y-2.5">
                {[
                  { label: "1. 漏洞标题", value: copyTitle, rows: "max-h-14" },
                  { label: "2. 漏洞URL（一行一个）", value: eduUrlsText || "（请补充完整 URL）", rows: "max-h-20" },
                  { label: "3. 漏洞简述与实质危害（已去术语 + 脱敏）", value: summaryAudit.cleaned || "（待补充）", rows: "max-h-24" },
                  { label: "4. 复现步骤与脱敏证据", value: proofAudit.cleaned || "（待补充）", rows: "max-h-40" },
                  { label: `5. ${platformTag} 修复建议`, value: copyRemediation, rows: "max-h-24" },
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
          </div>
        )}

        <DialogFooter>
          <Button type="button" variant="outline" onClick={() => onOpenChange(false)}>
            关闭
          </Button>
          {resolved === "edusrc" ? (
            <Button
              type="button"
              disabled={loading || !finding}
              onClick={() => void copyText("EDUSRC 内容详情 (Markdown)", eduContentText)}
              className="gap-1.5"
            >
              <CopyIcon className="size-3.5" />
              一键复制 EDUSRC「内容」详情
            </Button>
          ) : (
            <Button
              type="button"
              disabled={loading || !finding}
              onClick={() => void copyText(`完整 ${platformTag} 终稿 Markdown`, nonEduFullMarkdown)}
              className="gap-1.5"
            >
              <CopyIcon className="size-3.5" />
              一键复制完整 {platformTag} 终稿
            </Button>
          )}
        </DialogFooter>
      </DialogContent>
    </Dialog>
  );
}
