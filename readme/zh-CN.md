将你的 WorkBuddy 账号（国内版 CN 或国际版 AI）接入 Cindy「设置 → 模型供应商」，并通过本机 DeepSeek Harness（`dsh`）容器运行 DeepSeek-V4.1-Flash、DeepSeek-V4-Pro 等模型。

## 使用条件与隐私说明
- 需要 WorkBuddy 账号（`workbuddy.cn` 或 `workbuddy.ai`）。
- 运行任务需要本机已安装 DeepSeek Harness（`dsh`）或 DSH Desktop（支持 macOS / Windows / Linux）。
- 登录凭据仅保存在本机插件数据目录（支持 `--cindy-account-dir` 多账号隔离），请求仅发往 WorkBuddy 官方接口。
- 当本机 `dsh` 支持 `--patch` 与 `--dump-config` 时，支持同账号远程调用（需在插件设置中手动开启「允许被远程调用」）：远程会话会按白名单禁用全部本地文件、命令和未知插件并复核，在隔离空目录启动，仅接受 HTTP MCP 工具，暂不支持跨账号访客分享与 `hostToolsOnly` 模式。
- 每次启动任务时，插件都会在 `127.0.0.1` 随机端口起一个带临时随机密钥的本地 OpenAI 兼容转发服务，并使用临时 `DSH_HOME` 叠加配置启动 `dsh --profile acp`，不会改写你的全局 DSH 配置。

## 快速开始
1. 打开 **设置 → 模型供应商 → WorkBuddy**（或本插件设置页），选择浏览器 OAuth 登录或手动填写 Access Token。
2. 随时在模型供应商卡片中查看剩余积分，也可以在对话里直接说：“查看我的 WorkBuddy 额度和可用的 DeepSeek 模型”或“帮我执行 WorkBuddy 每日签到”。
3. 在新建任务时选择 **WorkBuddy** 下的 DeepSeek 等模型，即可在本地 `dsh` 容器中运行。
