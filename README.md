# workbuddy-dsh

[中文](#中文说明) | [English](#english)

---

## 中文说明

一个用于 [Cindy](https://cindy.app) 的插件：将 **WorkBuddy** 账号（国内版 CN / 国际版 AI）与积分额度接入 Cindy「设置 → 模型供应商」，并支持在本机 **DeepSeek Harness (`dsh`)** 容器（`--profile acp`）中运行 WorkBuddy 的 DeepSeek-V4.1-Flash、DeepSeek-V4-Pro 等模型。

### 功能特性
- **原生模型供应商接入**：直接出现在 Cindy「设置 → 模型供应商 → WorkBuddy」，支持国内版 / 国际版浏览器 OAuth 登录与 Access Token 导入。
- **总积分上报与防误判**：只向 Cindy 上报合并后的单条总积分窗口（`总积分 remaining/total`），避免子积分包耗尽（例如基础包 `0/500`、奖励包仍有余额）导致调度器误判为「余额不足」。
- **隔离的本地 DSH ACP 桥接**：每次会话自动启动 `127.0.0.1:0` 临时 OpenAI 兼容转发服务（每进程随机 Bearer 密钥），并用临时 `DSH_HOME` 叠加层软链保留你原有的 `acp` profile 插件，**不改写全局 `~/.dsh` 配置**。
- **内置 Agent 工具**：
  - `workbuddy_status` — 查看登录状态、本机 `dsh` 路径与版本号、模型缓存统计
  - `workbuddy_quota` — 实时查询积分余额与今日签到状态
  - `workbuddy_checkin` — 执行每日签到领取免费积分
  - `workbuddy_models` — 列出可用模型、积分倍率、上下文窗口与思考强度档位
  - `workbuddy_dsh_config` — 生成适用于 `dsh` 的 `cordis.patch.yml` 配置片段
- **紧凑设置页**：自适应高度、适配深浅主题，内置总积分进度条、签到、`dsh` 检测、`仅 DeepSeek` 筛选及默认折叠的模型列表与配置片段预览。

### 界面截图
> 以下截图由本插件真实设置页配合脱敏示例数据渲染。

![WorkBuddy 设置页（已连接）](screenshots/settings.png)

![WorkBuddy 设置页（登录入口）](screenshots/settings-login.png)

### 使用要求
- Cindy Desktop `0.1.206+`
- WorkBuddy 账号（`workbuddy.cn` 或 `workbuddy.ai`）
- 本机已安装 DeepSeek Harness (`dsh`) CLI 或 DSH Desktop（支持 macOS / Windows / Linux）

### 隐私与安全
- **零外部 npm 依赖**，仅使用 Node.js 内置模块。
- 登录凭据仅保存在本机插件数据目录（支持 `--cindy-account-dir` 多账号严格隔离），请求仅发往 WorkBuddy 官方接口。
- 已支持同账号远程调用（`--cindy-remote-workspace`）：当本机 `dsh` 支持 `--patch` 与 `--dump-config` 时自动上报 `remoteWorkspace: true`，需用户在插件设置中手动开启「允许被远程调用」；启动时按白名单禁用全部本地文件/命令/代码执行与未知插件并复核，在隔离空目录运行，仅接受 HTTP MCP 服务，并还原 `cindy_exec` 工具名与类型。
- 暂未支持跨账号访客分享（`--cindy-guest-workspace`）与 `hostToolsOnly` 工具限制模式，传入对应参数时会明确拒绝启动。

### 免责声明
- 本项目为**非官方社区开源工具**，与腾讯、WorkBuddy、DeepSeek 或 Cindy 官方无任何隶属、合作或背书关系。
- 本项目不提供、不代售、不共享任何账号、Token 或额度；所有请求均由用户使用自己的官方账号与额度在本地发起。
- 本项目仅供个人学习、研究与自用；请遵守相关服务商的使用条款，因违规使用、共享转卖或高频滥用导致的账号风控或限制风险由使用者自行承担。
- 仓库中涉及的产品名称、品牌标识与图标版权及商标均归各自原权利人所有；如原权利人认为存在不当使用，请联系作者处理或移除。

---

## English

A [Cindy](https://cindy.app) plugin that connects your **WorkBuddy** account (CN / Global) and credits quota to Cindy's **Model Providers**, and runs WorkBuddy models—including **DeepSeek-V4.1-Flash** and **DeepSeek-V4-Pro**—inside your local **DeepSeek Harness (`dsh`)** runtime (`--profile acp`).

### Features
- **Cindy Model Provider Integration**: Appears directly under **Settings → Model Providers → WorkBuddy** with browser OAuth login (CN & Global) and Access Token import.
- **Total Credits Quota Reporting**: Reports a single combined total-credits window (`总积分 remaining/total`) so exhausted sub-packages (such as a `0/500` base plan while bonus credits remain) never block model calls.
- **Isolated Local DSH ACP Bridge**: Launches `dsh --profile acp` via a per-process ephemeral loopback OpenAI-compatible shim (`127.0.0.1:0` with a random bearer key) and a temporary `DSH_HOME` overlay that symlinks your existing `acp` profile plugins without modifying global `~/.dsh` config.
- **Cindy Agent Tools**:
  - `workbuddy_status` — login state, detected `dsh` executable/version, model catalog stats
  - `workbuddy_quota` — live credits balance & daily check-in status
  - `workbuddy_checkin` — claim daily check-in credits
  - `workbuddy_models` — list available models with credit multipliers & reasoning efforts
  - `workbuddy_dsh_config` — generate a `cordis.patch.yml` snippet for `dsh`
- **Compact Settings UI**: Adaptive-height Light/Dark themed settings page with quota progress bar, daily check-in, `dsh` detection, `Only DeepSeek` filter, and collapsible model list & config snippet preview.

### Screenshots
> Rendered from the real plugin settings UI with sanitized sample data.

![WorkBuddy Settings (Connected)](screenshots/settings.png)

![WorkBuddy Settings (Login)](screenshots/settings-login.png)

### Requirements
- Cindy Desktop `0.1.206+`
- WorkBuddy account (`workbuddy.cn` or `workbuddy.ai`)
- Local DeepSeek Harness (`dsh`) CLI or DSH Desktop installation (macOS / Windows / Linux)

### Privacy & Security
- **Zero external npm dependencies** (Node.js built-ins only).
- Credentials are stored locally per account directory (`--cindy-account-dir` supported for strict multi-account isolation) and are sent only to official WorkBuddy endpoints.
- Same-account remote workspace (`--cindy-remote-workspace`) is supported when local `dsh` supports `--patch` and `--dump-config` (opt in via Cindy's **"Allow remote calls"** toggle in plugin settings): disables all non-allowlisted plugins, verifies via `--dump-config`, runs in an isolated empty cwd, accepts HTTP MCP servers only, and restores `cindy_exec` tool names and kinds.
- Cross-account guest sharing (`--cindy-guest-workspace`) and `hostToolsOnly` modes remain refused.

### Disclaimer
- This is an **unofficial community open-source project** and is not affiliated with, endorsed by, or sponsored by Tencent, WorkBuddy, DeepSeek, or Cindy.
- No accounts, tokens, or quotas are provided, sold, or shared; all requests are sent locally using the user's own official account and credits.
- Intended solely for personal learning, research, and self-use. Users are responsible for complying with upstream Terms of Service and accept any risk of rate-limiting or account restriction.
- All product names, trademarks, and brand assets belong to their respective owners. Rights holders may contact the author for removal or modification if needed.

---

## Third-Party Notices / 第三方声明
See [THIRD-PARTY-NOTICES.md](THIRD-PARTY-NOTICES.md). Protocol constants, realm endpoints, upstream compatibility rewrites, and billing normalization are adapted from `sixzjd/dsh-workbuddy-connect` (MIT License).

## License / 开源协议
MIT License — see [LICENSE](LICENSE).
