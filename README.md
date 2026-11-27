# monitor-agent-macOS

[monitor](https://github.com/monitor-probe/monitor) 的 macOS agent。采集本机指标，经 WebSocket 上报 hub。

单文件静态二进制，无运行时依赖，常驻内存数 MB。

上游官方 agent 只做 Linux（[issue #129](https://github.com/monitor-probe/monitor/issues/129)：
*「社区正好是一个很好的解决方案，欢迎第三方 agent 实现，像 win agent 那样」）。本仓库是社区实现，
与 [Yeqingky/monitor-agent-win](https://github.com/Yeqingky/monitor-agent-win) 同一路子：**hub 侧不需要任何改动**，
因为 hub 只透传节点上报的 `os` 字段，不校验 agent 跑在什么系统上。

## 与上游 Linux agent 的关系

本 agent 的上报协议、字段名与语义**与上游 Linux agent 完全一致**——hub 用同一套逻辑存、算、画图。
代码基于上游 `monitor-probe/agent`（MIT）改写：采集层从 `/proc`、`/sys` 换成 macOS 的 `sysctl`、
`host_statistics` 与 `getifaddrs`，其余（协议、字段、时序）保持不变。上游版权声明保留在
[LICENSE](LICENSE) 里。

`src/collect.rs` 中的 `Facts` 与 `Metrics` 两个 struct 直接序列化为线上 JSON，是字段的权威定义。

- **`Facts`** 连接时上报一次：主机名、系统、内核、架构、虚拟化类型、CPU 型号与核数、内存与磁盘总量、本机 IPv4 / IPv6
- **`Metrics`** 每 `--interval` 秒上报：CPU、负载、内存、swap、磁盘、网卡收发速率与内核累计计数器、TCP / UDP 连接数、进程数、运行时间

`net_rx_total` / `net_tx_total` 为所计网卡的累计计数器之和，原样上报。macOS 没有 `/proc` 里的
`boot_id`，这里用**启动时间 + 所计网卡集合的摘要**充当：hub 只比较这个字符串是否相等，不等就重新
建立基线，不会把重启导致的计数器归零记成流量。`iface` 回报当前的 `--iface`，供面板显示与预填。

协议说明见文档站的[架构与协议](https://monitor-document.pages.dev/dev/architecture)。

## 安装

在 hub 的面板添加节点，复制生成的命令在目标 Mac 上执行：

```bash
curl -fsSL https://your-hub/install.sh | sh -s -- --server https://your-hub --token <token>
```

安装脚本在 macOS 上走 launchd 分支：

- 二进制装到 `~/monitor-agent/monitor-agent`，token 写入 `~/monitor-agent/agent.env`（0600）
- 作业文件 `~/Library/LaunchAgents/com.monitor.agent.plist`，`launchctl bootstrap gui/$(id -u)/com.monitor.agent` 拉起
- **不需要 sudo**——用 sudo 会把 agent 装成 root 的，hub 面板里看到的是另一台机器
- launchd 用最小环境跑作业，所以 `run.sh` 里的路径在安装时写死成绝对路径

日志在 `~/Library/Logs/monitor-agent.log`。

## 运行

```bash
monitor-agent --server https://your-hub --token <token>
```

| 参数 | 默认 | 说明 |
|---|---|---|
| `--server` | 必填 | hub 地址，也可用 `MONITOR_SERVER` |
| `--token` | 必填 | 节点 token，也可用 `MONITOR_TOKEN` |
| `--interval` | 1 | 上报间隔（秒），1–3600 |
| `--iface` | 空 | 流量统计的网卡，逗号分隔，也可用 `MONITOR_IFACE`；见下 |

### 统计哪些网卡的流量

默认规则与上游 Linux agent 一致：同一份线上的字节只数一次，lo、容器与虚拟机网卡、隧道不计；
bond、网桥、VLAN、macvlan 这类叠在别的网卡上的设备也不计，只计它们底下的那块。
macOS 上按 `getifaddrs` 的接口类型与名字判断，`utun`（VPN）、`bridge`、`llw`、`awdl`、`lo0` 都不计。

转发流量的机器（软路由、桥接了软路由的宿主机）上，同一个包会经过两块真网卡，这时用 `--iface`：

- `--iface en1` 或 `--iface en0:1`：只统计列出的网卡，写全名时内置规则不再生效
- `--iface -en0`：从本来会计入的网卡里去掉一块，排除优先于列出
- 只认完整的网卡名，不支持通配

启动时打印一行 `counting traffic on: ...`，列出此刻计入的网卡。

## 构建

需要 Rust stable。

```bash
cargo build --release
cargo test
cargo clippy --all-targets
```

发布产物为 `aarch64-apple-darwin` 与 `x86_64-apple-darwin` 两个 target 的二进制，推送 `v*` tag 由
`.github/workflows/release.yml` 构建、签名并发布。**签名私钥不对外公开**，hub 用编译进自己二进制里的
公钥验签后才转发，所以 hub 转发的永远是可信的那一份。

## 许可

MIT
