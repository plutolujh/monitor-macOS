# monitor-macOS

The monitor hub (https://github.com/monitor-probe/monitor) with macOS agent
support, and the CI that deploys it to the VPS.

This repository vendors the upstream hub source, so the changes below can be
built and shipped without write access to the upstream repository. The
upstream tree is taken from `monitor-probe/monitor` at `main`
(`2477cef8425d21580eb5ac98c23f03efc7da2a6a`) with the changes below applied
on top.

## What is different from upstream

**The installer knows about macOS.** `install.sh` detects `uname -s` and, on
Darwin, installs the agent for the user running the script rather than for
root under a system service: the files go to `~/monitor-agent/`, the job is
registered at `~/Library/LaunchAgents/com.monitor.agent.plist` and started
with `launchctl bootstrap` in that user's own domain. A macOS install
therefore needs no `sudo` — and must not be given one, since a sudo'd shell
would install the agent for root instead of for the user at the keyboard.

The launchd job's paths are written out absolute at install time rather than
derived from `$HOME` when it runs, because launchd starts a job with a
minimal environment in which `$HOME` may be absent or different.

**The hub relays the macOS agent binary.** There is no upstream release of a
macOS agent to fetch and sign, so the hub reads the binary from its own
`agents/` directory and checks it against the SHA-256 pinned in
`MACOS_AGENT_SHA256` in `src/main.rs` before handing it over. A file swapped
on disk, or a mirror that answered with something else, is refused rather
than relayed. The hash is compiled in, so changing the binary means changing
the hub and redeploying it.

The served installer is compiled into the hub binary
(`include_str!("../install.sh")` in `src/main.rs`), so `https://monitor.hao123456.cn/install.sh`
changes only when the hub binary is rebuilt and redeployed.

## Files

- `install.sh` — the installer, with the macOS branch
- `src/main.rs` — the hub, with the macOS agent relay
- `agents/monitor-agent-aarch64-apple-darwin` — the Mach-O arm64 agent binary
- `.github/workflows/deploy.yml` — builds the hub and deploys it to the VPS

## Deploying

`deploy.yml` builds the hub for `x86_64-unknown-linux-musl` — the static
target the running hub uses, so it starts whatever glibc the host has — and
rsyncs it into place, restarts `monitor-hub` and puts the macOS agent binary
where the hub reads it from. It then fetches the installer and the agent
binary the way a node does and checks that both are right.

It needs the `env` environment on this repository, with the variables
`VPS_HOST` and `VPS_USER` and the secrets `DEPLOY_SSH_KEY` and
`SSH_KNOWN_HOSTS`.

## Installing on macOS

```sh
curl -fsSL https://monitor.hao123456.cn/install.sh | sh -s -- \
  --server https://monitor.hao123456.cn --token YOUR_TOKEN
```

Without `sudo`. The installer detects macOS, skips the root requirement,
installs the agent under `~/monitor-agent/`, and registers a launchd job at
`~/Library/LaunchAgents/com.monitor.agent.plist`.

## License

Upstream's license, kept as it is. See `LICENSE`.
