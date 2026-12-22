<div align="center">

<img src="web/public/bg-freedom-pixel-16bit.png" width="760" alt="FREEDOM-X10 16-bit Pixel Mecha Banner" />

# FREEDOM-X10

**AI 自主双引擎授权 SRC 挖掘与 CNVD 源码审计作战平台**

*Autonomous Dual-Engine Security Assessment & CNVD White-Box Audit Workbench (16-bit Pixel Mecha Edition)*

[![License: AGPL v3](https://img.shields.io/badge/License-AGPL_v3-blue.svg)](LICENSE)
[![Upstream: BaaRai/ARTEX](https://img.shields.io/badge/Based%20on-BaaRai%2FARTEX%20v0.7.1-6b34db)](https://github.com/BaaRai/ARTEX)
[![Go](https://img.shields.io/badge/Go-1.24+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Next.js](https://img.shields.io/badge/Next.js-Embedded%20UI-000000?logo=next.js&logoColor=white)](web/package.json)

[核心特性](#核心特性) · [架构与升级亮点](#架构与升级亮点) · [快速部署](#快速部署) · [配置说明](#配置说明) · [开源协议与致谢](#开源协议与致谢) · [合规与免责声明](#合规与免责声明)

</div>

---

> **⚠️ 合法授权声明 / Legal & Authorized Use Only**
>
> 本项目仅面向**已获得明确书面授权**的渗透测试、高校/企业 SRC 合规众测及开源/授权软件安全审计场景。项目在代码层强制内置了 `.gov` / `.gov.cn` / `.mil` / `.mil.cn` 等敏感域名硬拦截，以及范围锁面（Scope Lock）与只读验证守卫。使用者须严格遵守《中华人民共和国网络安全法》及所在司法辖区法律法规，严禁用于任何未经授权的扫描、测试或破坏性活动。

---

## 项目简介

**FREEDOM-X10** 是基于开源多智能体安全评估平台 [BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)（`v0.7.1`，GNU AGPL-3.0）深度二次开发的中文双引擎安全作战工作台。

它保留了 ARTEX 原生的**双图架构（资产图 + 探索图）**、**MITM 真实流量录制存证**与**容器级任务沙箱隔离**，并针对国内 **EDUSRC / 企业 SRC / 补天 / CNVD 通用型软件审计** 实战痛点进行了全链路重构：

- **告别纯黑盒盲扫与低危刷屏**：内建 0-Token 确定性侦察、JS 攻击面提取、越权差分验证、危害性门禁与国内 SRC 五级定级校准，过滤空壳/噪声发现。
- **双引擎一站式作战**：一键选择作战模式（EDUSRC 单校锁面、企业 SRC 业务深挖、补天高危突破、CNVD 开源组件源码审计、Git Diff 增量审计、多通道组合），全程自动化编排与证据留存。
- **开箱即用的中文化 16-bit 像素机甲工作台**：内嵌 Next.js 静态前端，支持 LLM 多渠道余额雷达与本地预算扣减、开源仓库一键浅克隆审计、发现提交就绪度自检与分栏一键复制导出。

---

## 核心特性

### 1. 0-Token 确定性侦察与攻击面引擎
- **4 源并发被动子域发现**（`agent/surface_engine.go`）：整合 `CertSpotter`、`HackerTarget`、`RapidDNS`、`crt.sh` 及目标首页同域解析，按业务高危权重（教务/OA/VPN/SSO/管理后台/API 网关等）自动排序，摆脱 FOFA 依赖并严格锁面。
- **JS 全量攻击面抽取与只读差分探针**（`agent/src_tools.go`）：自动抓取同域前端 JS/chunk 抽取 API 路由、管理入口与疑似凭证线索；支持匿名 vs 多账号只读差分探测与 GB 11643-1999 有效身份证号校验计数（强制严格脱敏）。
- **代码层合规护栏**（`agent/scope_lock.go`）：自动提取可注册根域锁定子域边界，硬拦截政府/军事后缀域名，配合 WAF/429/403 连续触发熔断机制。

### 2. CNVD 通用型源码审计与增量变体引擎
- **0-Token 静态路由 & 8 大高危 Sink 定位**（`agent/code_audit_engine.go`）：支持 Java / Go / PHP / Python / Node.js 等多栈源码扫描，快速定位未鉴权路由与高危函数落点。
- **Git Diff 增量审计 & 跨文件调用链 / 变体分析**（`agent/git_diff_audit.go`、`agent/callgraph_variant.go`）：对照历史提交定位新增风险面与同源变体缺陷。
- **一键开源仓库浅克隆入库**（`server/workbench_repos.go`）：在作战台直接粘贴 GitHub / Gitee / GitLab HTTPS 地址一键浅克隆（`--depth 1`）至审计目录；面板容器仅保留管理权限，AI Worker 沙箱强制 `:ro` 只读挂载，杜绝提示词注入篡改宿主机文件。

### 3. 危害性门禁、国内 SRC 定级校准与交付工作台
- **危害性门禁 & 国内 SRC 五级定级校准**（`report/value_gate.go`、`report/platform_templates.go`）：拦截 Swagger 空壳、纯版本号、CORS、无证据猜测及未达阈值的隐私噪声，自动匹配 EDUSRC / 企业 SRC / 补天 / CNVD 报告结构与严重度口径。
- **提交就绪度自检 & 分栏一键复制**（`submission-workbench-dialog.tsx`）：在发现列表一键打开提交工作台，自动校验「证据抓包 / 目标归属 / 复现步骤 / 敏感脱敏 / 定级合规」5 项就绪度，支持按平台拆栏一键复制标题、影响面、复现报文与修复建议。

### 4. 多渠道 LLM 余额雷达与成本监控
- **统一远程查额 + 本地预算扣减**（`server/llm_balance.go`、`db/secrets.go`）：
  - 原生兼容 DeepSeek、OpenRouter、Moonshot (Kimi)、SiliconFlow、One-API / New-API 及自定义钱包 JSON 查额接口（支持 `Bearer` 与 `Cookie` 模式，凭证 AES 加密落盘）。
  - 对于不支持远程查额的官方通道（OpenAI / Anthropic / Gemini 等），结合本平台实时 Token 消耗自动核算剩余预算。
  - Dashboard 余额雷达支持 2 分钟自动刷新、低余额阈值告警与内联快捷配置。

### 5. 全中文 16-bit 像素机甲驾驶舱 UI
- 深度定制中文界面与可切换的 **16-bit 像素机甲主题**，Dashboard 提供多场景一键作战发射台（AutoPilot）、多模型轮询/故障转移状态与实时探索进度监控。

---

## 架构与升级亮点

| 模块 | 核心实现文件 | 说明 |
| --- | --- | --- |
| 范围锁面与合规守卫 | `agent/scope_lock.go`, `agent/src_tools.go` | 可注册根域归一、政军域硬拦截、只读差分与有效证件脱敏计数 |
| 多源被动资产与 JS 攻击面 | `agent/surface_engine.go` | 4 源并发子域发现、业务优先级评分、JS 路由与敏感模式抽取 |
| CNVD 源码 / Diff / 变体审计 | `agent/code_audit_engine.go`, `agent/git_diff_audit.go`, `agent/callgraph_variant.go` | 静态 Sink 扫描、Git 增量审计、跨文件调用链与变体追踪 |
| 双引擎作战台与仓库管理 | `server/autopilot.go`, `server/workbench_handlers.go`, `server/workbench_repos.go` | 一键任务编排、审计目录管理、安全 HTTPS 浅克隆入库 |
| 危害性门禁与平台报告模板 | `report/value_gate.go`, `report/platform_templates.go` | 国内 SRC 五级定级校准、EDUSRC / 企业 SRC / 补天 / CNVD 模板 |
| LLM 余额雷达与加密配置 | `server/llm_balance.go`, `db/secrets.go` | 官方/中转站多协议查额、本地消耗预算核算、凭证加密持久化 |
| 前端作战台与提交工作台 | `web/src/app/(main)/function/workbench/`, `submission-workbench-dialog.tsx`, `balance-config-dialog.tsx` | 全中文 16-bit 像素机甲工作台、提交就绪度自检、余额配置弹窗 |

---

## 快速部署

### 环境要求
- Docker & Docker Compose v2（macOS / Windows Docker Desktop 或 Linux Docker Engine）
- 若需从源码自行构建二进制与镜像：Go 1.24+、Node.js 20+、`pnpm` / `npm`

### 1. 克隆仓库并准备环境变量

```bash
git clone https://github.com/shuhuNB515/FREEDOM-X10.git
cd FREEDOM-X10
cp .env.example .env
mkdir -p audit_targets
```

编辑 `.env`（**切勿提交 `.env` 到任何公开仓库**），至少配置以下必需项：

```dotenv
POSTGRES_USER=artex
POSTGRES_PASSWORD=请替换为高强度随机密码
POSTGRES_DB=artex
ARTEX_RUNNER_TOKEN=请替换为高强度随机Token

# 宿主机源码审计目录（Docker Desktop 环境请填写绝对路径）
FREEDOM_HOST_AUDIT_ROOT=/absolute/path/to/FREEDOM-X10/audit_targets

# 若宿主机使用 TUN/Fake-IP 代理或自定义 LLM 中转站，请在此放行对应 host:port
# ARTEX_LLM_PRIVATE_ENDPOINTS=your-gateway.example.com:443,api.openai.com:443,api.deepseek.com:443
```

### 2. 编译嵌入式前端与服务镜像

```bash
# 1) 编译带嵌入式前端（-tags embedui）的后端二进制（按宿主机架构选择 linux/arm64 或 linux/amd64）
bash ./build.sh --target linux/arm64

# 2) 构建 FREEDOM-X10 本地服务镜像与满血黑盒 Worker 沙箱镜像
docker build -t artex:edusrc-local .
docker build -f Dockerfile.worker.freedom \
  --build-arg TOOL_SOURCE_IMAGE=artex:edusrc-local \
  -t freedom-worker:v5 .

# 3) 拉取或构建出口代理镜像（若使用 docker-compose.ghcr.yml 预构建镜像可直接 pull）
docker compose -f docker-compose.ghcr.yml --profile build-only pull artex-egress-proxy
```

### 3. 启动服务

**macOS / Windows (Docker Desktop)**：

```bash
docker compose \
  -f docker-compose.ghcr.yml \
  -f docker-compose.desktop.yml \
  -f docker-compose.ports.yml \
  -f docker-compose.edusrc.yml \
  up -d
```

**Linux (Docker Engine)**：去掉 `-f docker-compose.desktop.yml` 即可。

默认访问地址：`http://127.0.0.1:1979`（由 `docker-compose.ports.yml` 映射到容器 `8787`；如需使用默认 `8787` 可省略 `-f docker-compose.ports.yml`）。

### 4. 首次登录初始化

查看面板启动日志获取一次性 `Setup token`：

```bash
docker compose \
  -f docker-compose.ghcr.yml \
  -f docker-compose.desktop.yml \
  -f docker-compose.ports.yml \
  -f docker-compose.edusrc.yml \
  logs artex | grep -i "Setup token"
```

打开 `http://127.0.0.1:1979/setup` 完成管理员密码初始化，然后进入 **系统 → LLM** 添加你的模型 API Key 即可开始使用。

---

## 配置说明

更多底层架构、沙箱安全模型、流量录制证书安装与环境变量说明，请参阅仓库内原有文档：
- [INSTALL.md](INSTALL.md) — 详细安装与常见故障排查
- [SECURITY.md](SECURITY.md) — 安全架构与隔离边界说明
- [.env.example](.env.example) — 完整环境变量模板（含 `FREEDOM_HOST_AUDIT_ROOT`、`ARTEX_LLM_PRIVATE_ENDPOINTS`）
- `custom_skills/edusrc-single-school/` — 内置 EDUSRC 单校锁面实战技能模板

### 运行测试

```bash
# 运行核心新增与改造模块单元测试
go test ./agent ./report ./db ./server

# 前端 TypeScript 类型检查
cd web && npx tsc --noEmit
```

---

## 开源协议与致谢

- 本项目遵循 **[GNU Affero General Public License v3.0 (AGPL-3.0)](LICENSE)** 协议开源。
- 本项目基于 **[BaaRai/ARTEX](https://github.com/BaaRai/ARTEX)**（上游基线版本 `v0.7.1`，commit `5265fc1`）进行二次开发与功能增强。衷心感谢 ARTEX 原作者与开源社区构建了优秀的双图自主安全评估架构与容器沙箱基础设施。
- 根据 GNU AGPL-3.0 第 5 条与第 13 条要求，本仓库完整保留原始 `LICENSE` 声明，并在本说明与提交记录中明确标注了相对上游项目的显著修改与新增模块；任何基于本项目的修改或网络服务部署均须继续遵循 AGPL-3.0 协议条款。

---

## 合规与免责声明

1. **仅限授权测试**：使用者仅可在自己拥有所有权或已取得明确书面授权的目标系统、合法合规 SRC 项目范围内使用本工具。
2. **禁止滥用**：严禁将本项目用于未授权渗透、数据窃取、勒索、拒绝服务或其他任何违法违规行为。
3. **责任自负**：因违反法律法规或未获授权使用本软件产生的一切直接或间接后果，均由使用者自行承担，本项目作者与贡献者不承担任何法律责任。
