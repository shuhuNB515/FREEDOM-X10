# 被动资产发现降级手册（FOFA 不可用时启用）

当 `FOFA` / `Hunter` / `Quake` 无额度或不可用时，使用以下**严格锁面**的被动发现渠道补全目标自有子域与公开入口。

## 一、绝对边界

- **严禁攻击政府/军事单位**：排除一切 `.gov`、`.gov.cn`、`.mil`、`.mil.cn` 等域名，命中即丢弃。
- **EDUSRC 严禁外扩到企业**：只搜 `{目标主域}` 本身，**严禁**拿校名、ICP 备案主体或合作厂商名去反查校办企业/供应商/商业公司域名。
- **企业 SRC 严禁出圈**：仅在授权资产清单内做补充枚举。
- **合规访问**：所有检索请求走 `WebFetch` 并控制频率，**严禁绕过搜索引擎反爬或验证码**；若触发人机验证，切共享浏览器人工看结果或记录为阻塞。

## 二、搜索引擎语法（百度 / Bing / 搜狗 · 严格限定 `site:{主域}`）

1. **基础全量与三级及以上子域剥离**（逐轮排除已发现的常见子域）：
   - `site:{主域}`
   - `site:{主域} -www -news -lib -jw -mail`
2. **高价值业务入口关键词**（用于直接定位 L2/L3 系统）：
   - 登录与认证：`site:{主域} (inurl:login OR inurl:sso OR inurl:cas OR inurl:oauth OR inurl:admin)`
   - 接口与文档：`site:{主域} (inurl:api OR inurl:swagger OR inurl:doc OR inurl:graphql OR inurl:druid OR inurl:actuator)`
   - 高风险叶子操作：`site:{主域} (inurl:upload OR inurl:download OR inurl:export OR inurl:import OR inurl:preview OR inurl:file)`
   - 测试与历史遗留：`site:{主域} (inurl:test OR inurl:dev OR inurl:beta OR inurl:old OR inurl:v1 OR inurl:demo)`
3. **公开敏感附件线索**（**只作存在性与低样本核验，严禁批量下载**）：
   - `site:{主域} (filetype:xls OR filetype:xlsx OR filetype:csv OR filetype:doc OR filetype:pdf) 身份证`
   - 提醒：**身份信息泄露仅认身份证号且 > 3 个（≥ 4 个不同主体）**，命中后最小验证并打码，不批量落盘。

## 三、零额度补充源（仅针对 `{主域}`）

- **证书透明度（CT Logs）**：通过 `WebFetch` 查询公开 `crt.sh`（按 `%.{主域}` 过滤，核验结果全部满足 `host == {主域}` 或 `*.{主域}` 后再纳入台账）。
- **同域响应/JS 抽取**：从已存活主站 HTML、CSS、JS 主包与异步懒加载 chunk、robots.txt、sitemap.xml 中提取同域子域名与 API 路径；**遇到外部商业/第三方域名只记录引用，不入测试队列**。
- **内置子域工具**：结合 ARTEX 内置的 `subfinder` / `bbot`（被动模式）与字典枚举补充（严格保持限速）。
