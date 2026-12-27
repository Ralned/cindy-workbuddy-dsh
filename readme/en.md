Connect your WorkBuddy account (CN or Global) to Cindy's Model Providers and run WorkBuddy models—including DeepSeek-V4.1-Flash and DeepSeek-V4-Pro—inside your local DeepSeek Harness (`dsh`) runtime.

## Requirements & Privacy
- Requires a WorkBuddy account (`workbuddy.cn` or `workbuddy.ai`).
- Running tasks requires a local DeepSeek Harness (`dsh`) CLI or DSH Desktop installation (macOS / Windows / Linux).
- Credentials are stored locally per account directory (`--cindy-account-dir` or your app data folder) and are sent only to official WorkBuddy endpoints.
- Supports same-account remote calls when local `dsh` provides `--patch` and `--dump-config` (opt in via Cindy's **"Allow remote calls"** setting): disables all non-allowlisted local file/command/unknown plugins, verifies the effective tree with `--dump-config`, starts in an isolated empty cwd, and accepts HTTP MCP servers only. Guest sharing and `hostToolsOnly` remain refused.
- Each task starts an isolated loopback OpenAI-compatible shim (`127.0.0.1:0`) protected by a per-process random bearer key and writes a temporary `DSH_HOME` overlay without modifying your global `dsh` config.

## Getting Started
1. Open **Settings → Model Providers → WorkBuddy** (or this plugin's settings page) to sign in via browser OAuth or provide your own access token.
2. Check your credits balance and claim daily check-in credits directly from Cindy or by asking: *"Check my WorkBuddy quota and available DeepSeek models."*
3. Select **WorkBuddy** models in a new Cindy task to run them through your local `dsh --profile acp` container.
