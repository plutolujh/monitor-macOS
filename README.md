# monitor-macOS

macOS agent support for the monitor hub (https://github.com/monitor-probe/monitor).

## Install

```sh
curl -fsSL https://monitor.hao123456.cn/install.sh | sh -s -- \
  --server https://monitor.hao123456.cn --token YOUR_TOKEN

The installer detects macOS (uname -s → Darwin), skips the root
requirement, installs the agent under ~/monitor-agent/, and registers
a launchd job at ~/Library/LaunchAgents/com.monitor.agent.plist.

Files

- src/install.sh — the macOS-aware installer (Darwin branch)
- agents/monitor-agent-aarch64-apple-darwin — Mach-O arm64 binary
