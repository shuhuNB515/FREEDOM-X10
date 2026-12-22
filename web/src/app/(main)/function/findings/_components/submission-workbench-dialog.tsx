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

/** Detects legacy English-only report text so Chinese SRC exports prefer Chinese evidence. */
function isMostlyEnglishProse(text: string): boolean {
  const stripped = text.replace(/https?:\/\/[^\s<>"'`)\]}]+/g, "");
  let han = 0;
  let latin = 0;
  for (const ch of stripped) {
    const code = ch.charCodeAt(0);
    if (code >= 0x4e00 && code <= 0x9fff) han++;
    else if ((code >= 65 && code <= 90) || (code >= 97 && code <= 122)) latin++;
  }
  const total = han + latin;
  if (total < 40) return false;
  return latin / total >= 0.75 && han < 25;
}

/** Strips internal AI/tooling debug jargon and stray English labels so SRC reviewers read clean Chinese. */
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
    .replace(/^Request\s*:/gim, "请求报文：")
    .replace(/^Response\s*:/gim, "响应结果：")
    .replace(/body \(decoded\) contains verbatim:/gi, "解码后的响应正文包含原文：")
    .replace(/PoC（/g, "复现验证（")
    .replace(/并标记\s*/g, "")
    .replace(/匿名 200\s*/g, "未登录访问返回状态码 200 ")
    .split("\n")
    .filter((line) => {
      const t = line.trim();
      return t !== "evidence:" && t !== "...";
    })
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trim();
}

function selectChineseProof(reportText: string, evidenceText: string): string {
  const cr = cleanForHumanReport(reportText);
  const ce = cleanForHumanReport(evidenceText);
  if (cr && !isMostlyEnglishProse(cr)) return cr;
  if (ce) return ce;
  return cr;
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

function extractRootDomainFromUrl(rawUrl: string): string {
  try {
    const u = new URL(rawUrl);
    const host = u.hostname.toLowerCase().replace(/\.+$/, "");
    if (!host || /^\d{1,3}(\.\d{1,3}){3}$/.test(host)) return host;
    const parts = host.split(".");
    if (parts.length <= 2) return host;
    const twoLevel = new Set(["edu.cn", "com.cn", "org.cn", "net.cn", "ac.cn", "edu.hk", "com.hk", "co.uk", "ac.uk", "co.jp"]);
    const lastTwo = `${parts[parts.length - 2]}.${parts[parts.length - 1]}`;
    return twoLevel.has(lastTwo) && parts.length >= 3 ? `${parts[parts.length - 3]}.${lastTwo}` : lastTwo;
  } catch {
    return "";
  }
}

function stripURLsForButianBrief(raw: string): string {
  return raw
    .replace(/https?:\/\/[^\s<>"'`)\]}，。；、）]+/g, "目标系统")
    .replace(/(?:^|[\s(（:：])(\/[a-zA-Z0-9._-]+(?:\/[a-zA-Z0-9._~:/?#[\]@!$&'*+,;=%-]+)+)/gm, " 相关接口")
    .replace(/\s+/g, " ")
    .trim();
}

function inferButianIndustry(hay: string): string {
  const low = hay.toLowerCase();
  if (/(\.edu\.cn|\.edu|大学|学院|高校|教务|中学)/.test(low)) return "教育/科研";
  if (/(医院|医疗|医药|健康|卫健)/.test(low)) return "医疗卫生";
  if (/(银行|证券|保险|金融|支付|基金)/.test(low)) return "金融行业";
  if (/(电商|商城|零售|物流|快递)/.test(low)) return "互联网/电子商务";
  if (/(能源|电力|燃气|水务|石油)/.test(low)) return "能源/制造";
  return "请结合 ICP 备案 / 企查查选择所属行业与地区";
}

function buildButianFields(params: {
  unitName: string;
  rootDomain: string;
  category: string;
  cleanSummary: string;
  cleanProof: string;
  urls: string[];
}) {
  const { unitName, rootDomain, category, cleanSummary, cleanProof, urls } = params;
  const cleanSub = category.replace(/漏洞$/, "");
  const titlePrefix = unitName || (rootDomain ? `${rootDomain} 所属单位` : "某单位");
  const title = `${titlePrefix}存在${cleanSub}漏洞`;

  let brief = stripURLsForButianBrief(cleanSummary);
  if (!brief || brief.length < 12) {
    brief = `目标单位的业务系统存在${category}安全风险，攻击者在满足前置条件时可读取未授权敏感信息或越权访问业务数据，对单位数据安全与业务正常运行造成实际影响。`;
  }
  if (brief.length > 220) brief = `${brief.slice(0, 220)}…`;

  const detail = [
    "一、漏洞复现过程与影响范围",
    "",
    urls.length > 0 ? `1. 受影响漏洞链接：\n${urls.map((u) => `   - ${u}`).join("\n")}` : "1. 受影响漏洞链接：（请补充）",
    "",
    `2. 复现说明与影响：\n${cleanSummary || "（请补充复现步骤与影响说明）"}`,
    "",
    "二、漏洞证明与复现验证（已自动脱敏）",
    "",
    cleanProof || "（请补充脱敏请求/响应报文）",
    "",
    "三、补天必传截图检查（请本地上传，勿直接复制粘贴）",
    "1. [请本地上传] 漏洞完整复现过程与脱敏结果截图",
    "2. [请本地上传] 厂商归属证明截图（ICP 备案 / 页脚版权 / 企查查 / 爱站权重截图）",
  ].join("\n");

  const remediation =
    category === "敏感信息泄露" || category === "未授权访问"
      ? [
          "1. 在服务端对受影响接口或文件管理入口增加强制身份认证与权限校验，关闭非必要的匿名列举及直接下载功能。",
          "2. 清理或脱敏处理已暴露的历史敏感文件与用户个人信息。",
          "3. 排查同主域下其他业务系统是否存在同类未授权访问隐患。",
        ].join("\n")
      : category === "越权访问"
        ? [
            "1. 在服务端查询、修改及导出接口强制校验当前登录账号与目标对象的归属关系，禁止仅凭前端传入 ID 返回他人数据。",
            "2. 对接口返回字段做最小化处理并脱敏展示敏感信息。",
          ].join("\n")
        : category === "SQL注入"
          ? [
              "1. 将拼接 SQL 的查询统一改为参数化预编译查询（PreparedStatement / ORM 绑定参数）。",
              "2. 对动态排序字段等参数实行严格白名单校验并遵循数据库最小权限原则。",
            ].join("\n")
          : [
              "1. 在服务端补齐严格的访问控制、权限校验与输入参数白名单验证。",
              "2. 升级受影响组件至官方安全版本并排查同站点同类接口。",
            ].join("\n");

  return { title, brief, detail, remediation };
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

  // Editable 1:1 Butian (补天) form fields
  const [btVendorName, setBtVendorName] = React.useState<string>("");
  const [btRootDomain, setBtRootDomain] = React.useState<string>("");
  const [btVulnClass, setBtVulnClass] = React.useState<string>("Web漏洞");
  const [btTitle, setBtTitle] = React.useState<string>("");
  const [btEventType, setBtEventType] = React.useState<string>("事件型");
  const [btSubType, setBtSubType] = React.useState<string>("敏感信息泄露");
  const [btWeight, setBtWeight] = React.useState<string>("权重≥1");
  const [btSeverity, setBtSeverity] = React.useState<string>("中危");
  const [btBrief, setBtBrief] = React.useState<string>("");
  const [btDetail, setBtDetail] = React.useState<string>("");
  const [btRemediation, setBtRemediation] = React.useState<string>("");
  const [btIndustryHint, setBtIndustryHint] = React.useState<string>("");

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
    () => sanitizeAndAuditPII(selectChineseProof(fullReport, evidenceText)),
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

    const unit = inferUnitName([finding.task_description ?? "", finding.name ?? "", finding.summary ?? ""]);
    const rootDomain = urls.length > 0 ? extractRootDomainFromUrl(urls[0]) : "";

    setEduCategory(cat);
    setEduSeverity(sevCheck.suggestedSev);
    setEduUnit(unit);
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

    const bt = buildButianFields({
      unitName: unit,
      rootDomain,
      category: cat,
      cleanSummary: summaryAudit.cleaned,
      cleanProof: proofAudit.cleaned,
      urls,
    });
    setBtVendorName(unit);
    setBtRootDomain(rootDomain);
    setBtVulnClass("Web漏洞");
    setBtTitle(bt.title);
    setBtEventType(/(通用型|通杀组件)/.test(low) ? "通用型" : "事件型");
    setBtSubType(cat);
    setBtWeight(rootDomain.endsWith(".edu.cn") || rootDomain.endsWith(".edu") ? "权重≥1" : "请以爱站实测为准（权重≥1 或 0）");
    setBtSeverity(sevCheck.suggestedSev);
    setBtBrief(bt.brief);
    setBtDetail(bt.detail);
    setBtRemediation(bt.remediation);
    setBtIndustryHint(inferButianIndustry(`${finding.task_description ?? ""} ${finding.name ?? ""} ${rootDomain}`));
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
            {resolved === "edusrc"
              ? "EDUSRC 1:1 表单对照生成台"
              : resolved === "butian"
                ? "补天平台 1:1 表单对照生成台"
                : `${platformTag} 交洞终稿体检 & 分栏复制`}
          </DialogTitle>
          <DialogDescription className="text-xs">
            {resolved === "edusrc"
              ? "严格对齐教育漏洞报告平台（EDUSRC）真实提交表单字段：已自动清洗 AI 内部工具术语、脱敏身份证/手机号并抽取 RFC 1738 漏洞 URL，直接照填或一键复制即可提交。"
              : resolved === "butian"
                ? "严格对齐补天漏洞响应平台真实提交表单：自动按「单位名称+存在XX漏洞」生成标题、抽取标准主域名、自动剥离「简要描述」中的 URL 避免驳回，并附补天必传截图检查清单。"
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
            ) : resolved === "butian" ? (
              /* ── REAL 1:1 BUTIAN (补天) SUBMISSION FORM LAYOUT ── */
              <div className="space-y-3">
                <div className="grid grid-cols-1 gap-2.5 rounded-lg border border-amber-500/35 bg-background/50 p-3 sm:grid-cols-3">
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">厂商名称（企业/单位全称）</Label>
                    <Input
                      value={btVendorName}
                      onChange={(e) => setBtVendorName(e.target.value)}
                      placeholder="填写准确厂商/企业全称"
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <div className="flex items-center justify-between">
                      <Label className="text-[11px] text-muted-foreground">域名或ip（标准主域名）</Label>
                      {btRootDomain && (
                        <button
                          type="button"
                          onClick={() => void copyText("补天标准主域名", btRootDomain)}
                          className="text-[10px] text-cyan-300 hover:underline"
                        >
                          复制
                        </button>
                      )}
                    </div>
                    <Input
                      value={btRootDomain}
                      onChange={(e) => setBtRootDomain(e.target.value)}
                      placeholder="例如：example.com（标准主域名）"
                      className="h-8 font-mono text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">漏洞类别</Label>
                    <Select value={btVulnClass} onValueChange={setBtVulnClass}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="Web漏洞">Web漏洞（专属SRC统一选此项）</SelectItem>
                        <SelectItem value="IoT漏洞">IoT漏洞</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>

                  <div className="space-y-1 sm:col-span-2">
                    <div className="flex items-center justify-between">
                      <Label className="text-[11px] text-muted-foreground">漏洞标题（补天格式：单位名称+存在XX漏洞）</Label>
                      <button
                        type="button"
                        onClick={() => void copyText("补天漏洞标题", btTitle)}
                        className="text-[10px] text-cyan-300 hover:underline"
                      >
                        复制标题
                      </button>
                    </div>
                    <Input
                      value={btTitle}
                      onChange={(e) => setBtTitle(e.target.value)}
                      className="h-8 text-xs"
                    />
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">漏洞等级</Label>
                    <Select value={btSeverity} onValueChange={setBtSeverity}>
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
                    <Label className="text-[11px] text-muted-foreground">漏洞类型（一级）</Label>
                    <Select value={btEventType} onValueChange={setBtEventType}>
                      <SelectTrigger className="h-8 text-xs">
                        <SelectValue />
                      </SelectTrigger>
                      <SelectContent>
                        <SelectItem value="事件型">事件型</SelectItem>
                        <SelectItem value="通用型">通用型</SelectItem>
                      </SelectContent>
                    </Select>
                  </div>
                  <div className="space-y-1">
                    <Label className="text-[11px] text-muted-foreground">漏洞类型（二级分类）</Label>
                    <Select value={btSubType} onValueChange={setBtSubType}>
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
                    <Label className="text-[11px] text-muted-foreground">漏洞权重提示（以爱站为准）</Label>
                    <Input
                      value={btWeight}
                      onChange={(e) => setBtWeight(e.target.value)}
                      className="h-8 text-[11px]"
                    />
                  </div>
                </div>

                {/* Butian 漏洞URL */}
                <div className="space-y-1.5 rounded-lg border border-border/70 bg-background/50 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <span className="text-xs font-medium text-cyan-200">漏洞URL</span>
                      <span className="ml-2 text-[10px] text-muted-foreground">以 http:// 或 https:// 开头（多条时点补天「+添加URL」逐条填入）</span>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-6 gap-1 px-2 text-[10px]"
                      onClick={() => void copyText("补天漏洞URL", eduUrlsText.trim())}
                    >
                      <CopyIcon className="size-3" />
                      复制 URL
                    </Button>
                  </div>
                  <Textarea
                    rows={2}
                    value={eduUrlsText}
                    onChange={(e) => setEduUrlsText(e.target.value)}
                    className="font-mono text-[11px]"
                  />
                </div>

                {/* Butian 简要描述 (Strictly URL-free!) */}
                <div className="space-y-1.5 rounded-lg border border-amber-500/35 bg-background/50 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <span className="text-xs font-medium text-amber-300">简要描述</span>
                      <span className="ml-2 text-[10px] text-amber-200/80">已按补天规范自动剥离 URL 与路径（请勿在此填具体 URL）</span>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-6 gap-1 px-2 text-[10px]"
                      onClick={() => void copyText("补天简要描述", btBrief)}
                    >
                      <CopyIcon className="size-3" />
                      复制简要描述
                    </Button>
                  </div>
                  <Textarea
                    rows={2}
                    value={btBrief}
                    onChange={(e) => setBtBrief(e.target.value)}
                    className="text-xs leading-relaxed"
                  />
                </div>

                {/* Butian 详细细节 */}
                <div className="space-y-1.5 rounded-lg border border-emerald-500/35 bg-background/50 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <div>
                      <span className="text-xs font-medium text-emerald-300">详细细节</span>
                      <span className="ml-2 text-[10px] text-muted-foreground">记得本地上传「① 复现截图 + ② 厂商归属证明截图」（勿复制粘贴图片）</span>
                    </div>
                    <Button
                      type="button"
                      size="sm"
                      className="h-6 gap-1 bg-emerald-500 px-2.5 text-[10px] text-slate-950 hover:bg-emerald-400"
                      onClick={() => void copyText("补天详细细节", btDetail)}
                    >
                      <CopyIcon className="size-3" />
                      复制详细细节
                    </Button>
                  </div>
                  <Textarea
                    rows={9}
                    value={btDetail}
                    onChange={(e) => setBtDetail(e.target.value)}
                    className="font-mono text-[11px] leading-relaxed"
                  />
                </div>

                {/* Butian 修复方案 & 所属行业 */}
                <div className="space-y-1.5 rounded-lg border border-border/70 bg-background/50 p-2.5">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-xs font-medium text-cyan-200">修复方案（独立框） · 所属行业参考：{btIndustryHint}</span>
                    <Button
                      type="button"
                      size="sm"
                      variant="outline"
                      className="h-6 gap-1 px-2 text-[10px]"
                      onClick={() => void copyText("补天修复方案", btRemediation)}
                    >
                      <CopyIcon className="size-3" />
                      复制修复方案
                    </Button>
                  </div>
                  <Textarea
                    rows={3}
                    value={btRemediation}
                    onChange={(e) => setBtRemediation(e.target.value)}
                    className="text-xs leading-relaxed"
                  />
                </div>
              </div>
            ) : (
              /* ── OTHER PLATFORMS (ENTERPRISE / CNVD) ── */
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
          ) : resolved === "butian" ? (
            <Button
              type="button"
              disabled={loading || !finding}
              onClick={() => void copyText("补天「详细细节」", btDetail)}
              className="gap-1.5"
            >
              <CopyIcon className="size-3.5" />
              一键复制补天「详细细节」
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
