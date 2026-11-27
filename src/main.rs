//! monitor-agent-macos: reports one macOS host to a monitor hub over
//! WebSocket.
//!
//! The protocol is the Linux agent's, unchanged: a JSON-RPC notification over
//! one long-lived WebSocket. What differs is the collection layer, which
//! `collect` fills from macOS instead of from `/proc`.

mod collect;

use std::time::Duration;

// Shares the clock `tokio::time::timeout` and `sleep` read, so deadline
// arithmetic cannot drift from the timers enforcing it.
use tokio::time::Instant;

use anyhow::{anyhow, bail, Context, Result};
use futures_util::{Sink, SinkExt, StreamExt};
use serde::Deserialize;
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::{Error as WsError, Message};

use collect::{Collector, Facts};

struct Args {
    server: String,
    token: String,
    interval: u64,
    ifaces: collect::Ifaces,
    /// Permits plain HTTP to a hub reached at ip:port with no TLS in front.
    /// Off by default: the token would otherwise travel in the clear.
    insecure: bool,
}

fn usage() -> ! {
    eprintln!(
        "monitor-agent-macos {}\n\n\
         Usage: monitor-agent --server <url> --token <token> [options]\n\n\
         Options:\n  \
           --server <url>       Hub base URL, e.g. https://hub.example.com\n  \
           --token <token>      Node token from the hub panel\n  \
           --interval <secs>    Report interval (default 1)\n  \
           --iface <list>       Count traffic on these interfaces alone, e.g.\n                       \
                                en0. `-name` removes an interface\n                       \
                                from what would be counted. Full names only.\n  \
           --insecure           Allow plain ws:// to a remote hub; the token\n  \
                                travels in the clear. Only for a hub reached\n  \
                                at ip:port with no TLS in front.\n",
        env!("CARGO_PKG_VERSION")
    );
    std::process::exit(2)
}

fn parse_args() -> Result<Args> {
    let (mut server, mut token, mut interval, mut iface, mut insecure) = (None, None, 1u64, None, false);
    let mut it = std::env::args().skip(1);
    while let Some(arg) = it.next() {
        let mut value = || it.next().unwrap_or_else(|| usage());
        match arg.as_str() {
            "--server" => server = Some(value()),
            "--token" => token = Some(value()),
            "--interval" => interval = value().parse().unwrap_or_else(|_| usage()),
            "--iface" => iface = Some(value()),
            "--insecure" => insecure = true,
            "-h" | "--help" => usage(),
            other => bail!("unknown argument: {other}"),
        }
    }
    let server = server.or_else(|| std::env::var("MONITOR_SERVER").ok()).unwrap_or_else(|| usage());
    let token = token.or_else(|| std::env::var("MONITOR_TOKEN").ok()).unwrap_or_else(|| usage());
    let iface = iface.or_else(|| std::env::var("MONITOR_IFACE").ok()).unwrap_or_default();
    let ifaces = collect::Ifaces::parse(&iface).map_err(anyhow::Error::msg)?;
    Ok(Args { server, token, interval: interval.clamp(1, 3600), ifaces, insecure })
}

/// `https://host/path` -> `wss://host/path/api/agent/ws`. The token travels in
/// an Authorization header rather than the query string, keeping it out of
/// reverse-proxy access logs.
fn ws_url(server: &str, insecure: bool) -> Result<String> {
    let base = server.trim_end_matches('/');
    let scheme = if insecure { "ws" } else { "wss" };
    let (given, rest) = base.split_once("://").unwrap_or(("", base));
    let base = match given.to_ascii_lowercase().as_str() {
        "https" => format!("wss://{rest}"),
        "http" => format!("ws://{rest}"),
        ws @ ("wss" | "ws") => format!("{ws}://{rest}"),
        _ => format!("{scheme}://{base}"),
    };
    // RFC 3986 places userinfo before the host, so `127.evil.com:28080@evil.example.com`
    // reads as loopback to any check that splits at the first colon while the
    // connection goes to the name following it. A hub address never needs
    // userinfo, so it is rejected.
    let authority = base.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    if authority.contains('@') {
        bail!("server URL must not contain '@': the host is whatever follows it, not what precedes it");
    }
    if base.starts_with("ws://") && !insecure && !is_loopback(&base) {
        bail!(
            "refusing plaintext ws:// to a remote hub; the token would travel in the clear. \
             Pass --insecure if that hub really has no TLS"
        );
    }
    Ok(format!("{base}/api/agent/ws"))
}

/// Parses the host rather than prefix-matching it: `127.attacker.example`
/// begins with the loopback net but resolves elsewhere.
fn is_loopback(url: &str) -> bool {
    let authority = url.split("://").nth(1).unwrap_or("").split('/').next().unwrap_or("");
    let host = match authority.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => authority.split(':').next().unwrap_or(""),
    };
    host.parse::<std::net::IpAddr>().map_or(host == "localhost", |ip| ip.is_loopback())
}

#[derive(Deserialize)]
struct Rpc {
    method: String,
    #[serde(default)]
    params: serde_json::Value,
}

#[derive(Deserialize, Clone)]
struct PingTask {
    id: i64,
    target: String,
    interval: u64,
}

/// A frame in the shape of a JSON-RPC notification, without the `"jsonrpc"`
/// member: no hub has ever read it, and it is 16 bytes of every report.
fn notify(method: &str, params: serde_json::Value) -> Message {
    Message::Text(serde_json::json!({"method": method, "params": params}).to_string().into())
}

#[derive(Deserialize)]
struct Capabilities {
    #[serde(default)]
    sticky: Vec<String>,
}

/// The report fields the hub has declared it fills in while unchanged, and the
/// value of each as this connection last sent it.
#[derive(Default)]
struct Sticky {
    keys: Vec<String>,
    sent: serde_json::Map<String, serde_json::Value>,
}

impl Sticky {
    fn new(mut keys: Vec<String>) -> Self {
        keys.sort();
        keys.dedup();
        Sticky { keys, ..Sticky::default() }
    }

    fn omit_unchanged(&mut self, report: &mut serde_json::Value) {
        let Some(fields) = report.as_object_mut() else { return };
        for key in &self.keys {
            match fields.get(key) {
                Some(value) if self.sent.get(key) == Some(value) => {
                    fields.remove(key);
                }
                Some(value) => {
                    self.sent.insert(key.clone(), value.clone());
                }
                None => {}
            }
        }
    }
}

/// Writes under a deadline drawn from the remaining silence budget.
async fn send(
    ws: &mut (impl Sink<Message, Error = WsError> + Unpin),
    m: Message,
    budget: Duration,
) -> Result<()> {
    tokio::time::timeout(budget, ws.send(m))
        .await
        .map_err(|_| anyhow!("write stalled for {}s", budget.as_secs()))?
        .context("write")
}

/// An error and its causes joined by `: ` as `{:#}` prints them, skipping a
/// cause whose text the line already ends with.
fn causes(e: &anyhow::Error) -> String {
    let mut line = String::new();
    for cause in e.chain().map(ToString::to_string) {
        if line.ends_with(&cause) {
            continue;
        }
        if !line.is_empty() {
            line.push_str(": ");
        }
        line.push_str(&cause);
    }
    line
}

/// Remaining silence budget, measured from the last sign of life.
fn remaining(last_frame: Instant) -> Duration {
    HUB_SILENCE.saturating_sub(last_frame.elapsed())
}

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    let args = parse_args()?;
    let url = ws_url(&args.server, args.insecure)?;
    let mut collector = Collector::new(args.ifaces);
    // Reported once at startup: an interface summed twice otherwise shows only
    // as a total twice the real one.
    let counted = collector.counted_ifaces();
    eprintln!(
        "counting traffic on: {}",
        if counted.is_empty() { "none".to_owned() } else { counted.join(" ") }
    );
    let mut wait = 0u64;

    loop {
        // Set by `session` once the handshake completes, so a connect that
        // never finished cannot pass its CONNECT_DEADLINE off as a session
        // that ran.
        let mut connected = None;
        if let Err(e) = session(&url, &args.token, &mut collector, args.interval, &mut connected).await {
            eprintln!("session ended: {}", causes(&e));
        }
        wait = reconnect_wait(wait, connected.map_or(Duration::ZERO, |t: Instant| t.elapsed()));
        tokio::time::sleep(Duration::from_secs(wait)).await;
    }
}

/// Backoff before the next connection attempt, derived from the previous wait
/// and the duration of the session that just ended -- measured from the
/// handshake, so a peer that swallows a connect for the whole
/// [`CONNECT_DEADLINE`] earns no credit.
fn reconnect_wait(previous: u64, lasted: Duration) -> u64 {
    if lasted >= Duration::from_secs(30) {
        1
    } else {
        (previous * 2).clamp(1, 60)
    }
}

/// Deadline covering every stage of establishing a connection: resolution,
/// the TCP handshake, the TLS exchange and the HTTP upgrade.
const CONNECT_DEADLINE: Duration = Duration::from_secs(120);

/// How long one of the hub's addresses may take to accept a TCP connection
/// while another remains to be tried: the first SYN and its retransmits at one
/// and three seconds.
const DIAL_FALLBACK: Duration = Duration::from_secs(5);

/// The hub sends one kind of message, a probe list a few hundred bytes long.
/// Tungstenite's 64 MiB default would hand the peer this process's entire
/// memory budget.
const MAX_MESSAGE: usize = 64 * 1024;

/// How long the agent waits for any frame from the hub before giving up.
///
/// The hub pings every 30 seconds and drops an agent silent for 120. Without
/// a matching watchdog, a one-way path failure leaves the agent writing into
/// a socket the kernel retransmits on for fifteen minutes, long after the
/// panel has marked the node offline.
const HUB_SILENCE: Duration = Duration::from_secs(90);

/// How often a session collects its facts again; a change goes out as another
/// hello.
const FACTS_RECHECK: Duration = Duration::from_secs(60);

/// One connection: handshake, then report until the socket closes.
async fn session(
    url: &str,
    token: &str,
    collector: &mut Collector,
    interval: u64,
    connected: &mut Option<Instant>,
) -> Result<()> {
    let request = authorized(url, token)?;
    let config =
        WebSocketConfig::default().max_message_size(Some(MAX_MESSAGE)).max_frame_size(Some(MAX_MESSAGE));
    let uri = request.uri();
    let host = uri
        .host()
        .context("server URL has no host")?
        .trim_start_matches('[')
        .trim_end_matches(']')
        .to_owned();
    let port = uri.port_u16().unwrap_or(if uri.scheme_str() == Some("wss") { 443 } else { 80 });
    // Collected before dialing, as the v4 it reports decides which family is
    // tried first.
    let mut facts = collector.facts();
    let behind_nat = facts.ipv4.parse().is_ok_and(|ip| !collect::is_public(ip));
    let connect = async {
        let stream = dial(&host, port, behind_nat).await?;
        let peer = stream.peer_addr()?;
        let (ws, _) = tokio_tungstenite::client_async_tls_with_config(request, stream, Some(config), None)
            .await
            .context("handshake")?;
        anyhow::Ok((ws, peer))
    };
    let (mut ws, peer) = tokio::time::timeout(CONNECT_DEADLINE, connect)
        .await
        .map_err(|_| anyhow!("no connection after {}s", CONNECT_DEADLINE.as_secs()))??;
    eprintln!("connected to {peer}");
    *connected = Some(Instant::now());
    let glimpse_from = |facts: &Facts| {
        if let Some(v6) = glimpse_family(peer.is_ipv6(), &facts.ipv4, &facts.ipv6) {
            tokio::spawn(glimpse(url.to_owned(), token.to_owned(), host.clone(), port, v6));
        }
    };
    glimpse_from(&facts);
    // The clock starts at the handshake and the hello below draws from it like
    // every other write, so no two writes can each claim a full HUB_SILENCE.
    let mut last_frame = Instant::now();

    let mut hello = serde_json::to_value(&facts)?;
    if let Some(fields) = hello.as_object_mut() {
        fields.extend(collector.capacities().map(|(k, v)| (k.to_owned(), v.into())));
    }
    send(&mut ws, notify("hello", hello), remaining(last_frame)).await?;

    let (result_tx, mut result_rx) = mpsc::channel::<Message>(64);
    let mut ping_tasks: Vec<(PingTask, tokio::task::JoinHandle<()>)> = Vec::new();
    let mut sticky = Sticky::default();
    // The baseline is taken a second before the first report, which then
    // measures CPU and network over that second rather than over nothing.
    collector.collect();
    let mut ticker =
        tokio::time::interval_at(Instant::now() + Duration::from_secs(1), Duration::from_secs(interval));
    ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    let mut recheck = tokio::time::interval_at(Instant::now() + FACTS_RECHECK, FACTS_RECHECK);
    recheck.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);

    let result = loop {
        tokio::select! {
            _ = ticker.tick() => {
                let mut m = serde_json::to_value(collector.collect())?;
                sticky.omit_unchanged(&mut m);
                if let Err(e) = send(&mut ws, notify("report", m), remaining(last_frame)).await { break Err(e); }
            }
            _ = recheck.tick() => {
                let fresh = collector.facts();
                if fresh == facts {
                    continue;
                }
                if (&fresh.ipv4, &fresh.ipv6) != (&facts.ipv4, &facts.ipv6) {
                    glimpse_from(&fresh);
                }
                let hello = notify("hello", serde_json::to_value(&fresh)?);
                if let Err(e) = send(&mut ws, hello, remaining(last_frame)).await { break Err(e); }
                facts = fresh;
            }
            _ = tokio::time::sleep(remaining(last_frame)) => {
                break Err(anyhow!("no frame from the hub in {}s", HUB_SILENCE.as_secs()));
            }
            Some(msg) = result_rx.recv() => {
                if let Err(e) = send(&mut ws, msg, remaining(last_frame)).await { break Err(e); }
            }
            incoming = ws.next() => {
                // Any frame proves the path alive, including the hub's
                // heartbeat ping -- the only one on an otherwise idle link.
                last_frame = Instant::now();
                match incoming {
                    Some(Ok(Message::Text(text))) => {
                        if let Ok(rpc) = serde_json::from_str::<Rpc>(&text) {
                            if rpc.method == "ping.tasks" {
                                if let Ok(tasks) = serde_json::from_value::<Vec<PingTask>>(rpc.params) {
                                    respawn_ping_tasks(&mut ping_tasks, tasks, &result_tx);
                                }
                            } else if rpc.method == "capabilities" {
                                if let Ok(caps) = serde_json::from_value::<Capabilities>(rpc.params) {
                                    sticky = Sticky::new(caps.sticky);
                                }
                            }
                        }
                    }
                    // Ping included: tungstenite queues the pong itself and
                    // sends it on the next read; a manual reply would duplicate it.
                    Some(Ok(_)) => {}
                    Some(Err(e)) => break Err(e.into()),
                    None => break Ok(()),
                }
            }
        }
    };

    for (_, handle) in ping_tasks {
        handle.abort();
    }
    result
}

/// The upgrade request for `url`, carrying the node's token.
fn authorized(url: &str, token: &str) -> Result<tokio_tungstenite::tungstenite::handshake::client::Request> {
    let mut request = url.into_client_request()?;
    request
        .headers_mut()
        .insert("authorization", format!("Bearer {token}").parse().context("token is not header-safe")?);
    Ok(request)
}

/// Which family a second connection is wanted in, as `v6`, given the one the
/// session runs over and the addresses the interfaces hold.
fn glimpse_family(session_v6: bool, ipv4: &str, ipv6: &str) -> Option<bool> {
    let held = if session_v6 { ipv4 } else { ipv6 };
    held.parse::<std::net::IpAddr>().is_ok_and(|ip| !collect::is_public(ip)).then_some(!session_v6)
}

/// How long one attempt of [`glimpse`] may take.
const GLIMPSE_DEADLINE: Duration = Duration::from_secs(15);

/// Attempts of [`glimpse`], and the wait between them.
const GLIMPSE_TRIES: u32 = 3;
const GLIMPSE_RETRY: Duration = Duration::from_secs(30);

/// How an attempt of [`glimpse`] ended once a connection was possible.
enum Glimpse {
    /// The hub took the connection, or has no address in that family.
    Done,
    /// The hub answered the handshake with a refusal.
    Refused(u16),
}

/// The hub's echo route, from the session's URL.
fn echo_url(session: &str) -> Result<String> {
    let base = session.strip_suffix("/ws").context("server URL is not a session route")?;
    Ok(format!("{base}/echo"))
}

/// Connects to the hub's echo route once over one address family, `v6` or v4,
/// and drops the connection once it is upgraded.
async fn glimpse(url: String, token: String, host: String, port: u16, v6: bool) {
    let family = if v6 { "IPv6" } else { "IPv4" };
    for attempt in 1..=GLIMPSE_TRIES {
        match tokio::time::timeout(GLIMPSE_DEADLINE, echo_once(&url, &token, &host, port, v6)).await {
            Ok(Ok(Glimpse::Done)) => return,
            Ok(Ok(Glimpse::Refused(status))) => {
                eprintln!("the hub answered {status} on its echo route over {family}; its exit there is not recorded");
                return;
            }
            Ok(Err(e)) => eprintln!("the hub could not be reached over {family}: {}", causes(&e)),
            Err(_) => eprintln!("the hub could not be reached over {family}: no answer"),
        }
        if attempt < GLIMPSE_TRIES {
            tokio::time::sleep(GLIMPSE_RETRY).await;
        }
    }
}

async fn echo_once(url: &str, token: &str, host: &str, port: u16, v6: bool) -> Result<Glimpse> {
    let addrs: Vec<_> = tokio::net::lookup_host((host, port))
        .await
        .with_context(|| format!("resolve {host}"))?
        .filter(|a| a.is_ipv6() == v6)
        .collect();
    if addrs.is_empty() {
        return Ok(Glimpse::Done);
    }
    let stream = connect_first(&addrs).await?;
    let request = authorized(&echo_url(url)?, token)?;
    match tokio_tungstenite::client_async_tls_with_config(request, stream, None, None).await {
        Ok(_) => Ok(Glimpse::Done),
        Err(tokio_tungstenite::tungstenite::Error::Http(response)) => {
            Ok(Glimpse::Refused(response.status().as_u16()))
        }
        Err(e) => Err(anyhow::Error::new(e).context("handshake")),
    }
}

/// Opens the TCP connection to the hub, trying its addresses in turn.
async fn dial(host: &str, port: u16, prefer_v4: bool) -> Result<TcpStream> {
    let mut addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((host, port)).await.with_context(|| format!("resolve {host}"))?.collect();
    if prefer_v4 {
        addrs.sort_by_key(|a| !a.is_ipv4());
    }
    connect_first(&addrs).await.context("connect")
}

/// The first of `addrs` to accept, each but the last given [`DIAL_FALLBACK`].
async fn connect_first(addrs: &[std::net::SocketAddr]) -> Result<TcpStream> {
    let mut failures = Vec::new();
    for (i, addr) in addrs.iter().enumerate() {
        let attempt = TcpStream::connect(addr);
        let result = if i + 1 < addrs.len() {
            tokio::time::timeout(DIAL_FALLBACK, attempt)
                .await
                .unwrap_or_else(|_| Err(std::io::ErrorKind::TimedOut.into()))
        } else {
            attempt.await
        };
        match result {
            Ok(stream) => return Ok(stream),
            Err(e) => failures.push(format!("{addr}: {e}")),
        }
    }
    if failures.is_empty() {
        bail!("no address");
    }
    bail!("{}", failures.join("; "))
}

/// Ceiling on concurrent probe loops.
const MAX_PING_TASKS: usize = 64;

/// Replaces the running probe loops with the hub's current task list, leaving
/// unchanged tasks in place so their timers survive a push.
fn respawn_ping_tasks(
    running: &mut Vec<(PingTask, tokio::task::JoinHandle<()>)>,
    mut wanted: Vec<PingTask>,
    tx: &mpsc::Sender<Message>,
) {
    if wanted.len() > MAX_PING_TASKS {
        eprintln!("hub asked for {} ping tasks, running {MAX_PING_TASKS}", wanted.len());
        wanted.truncate(MAX_PING_TASKS);
    }
    running.retain(|(task, handle)| {
        let keep =
            wanted.iter().any(|w| w.id == task.id && w.target == task.target && w.interval == task.interval);
        if !keep {
            handle.abort();
        }
        keep
    });
    for task in wanted {
        if running.iter().any(|(t, _)| t.id == task.id) {
            continue;
        }
        let (tx, spawned) = (tx.clone(), task.clone());
        let handle = tokio::spawn(async move {
            let mut ticker = tokio::time::interval(Duration::from_secs(spawned.interval.clamp(5, 3600)));
            ticker.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
            let mut said = false;
            loop {
                ticker.tick().await;
                let Some(latency) = tcp_ping(&spawned.target).await else {
                    if !std::mem::replace(&mut said, true) {
                        eprintln!(
                            "{}: name resolution runs past {}ms, so these rounds report no sample \
                             rather than a loss",
                            spawned.target,
                            HANDSHAKE_DEADLINE.as_millis()
                        );
                    }
                    continue;
                };
                let msg =
                    notify("ping.result", serde_json::json!({"task_id": spawned.id, "latency_ms": latency}));
                if tx.send(msg).await.is_err() {
                    return;
                }
            }
        });
        running.push((task, handle));
    }
}

/// Deadline for one handshake, deliberately under the kernel's first SYN
/// retransmit.
const HANDSHAKE_DEADLINE: Duration = Duration::from_millis(900);

/// How many of a name's addresses one probe attempts.
const MAX_PING_ADDRS: usize = 3;

/// Round-trip time of a TCP handshake in milliseconds; -1 when no address
/// answered within [`HANDSHAKE_DEADLINE`], `None` when the name could not be
/// resolved in that time.
async fn tcp_ping(target: &str) -> Option<i32> {
    let Ok(resolved) = tokio::time::timeout(HANDSHAKE_DEADLINE, tokio::net::lookup_host(target)).await else {
        return None;
    };
    let Ok(addresses) = resolved else { return Some(-1) };
    Some(handshake(addresses).await)
}

/// Round-trip time of the first address that completes a handshake.
async fn handshake(addresses: impl Iterator<Item = std::net::SocketAddr>) -> i32 {
    for address in addresses.take(MAX_PING_ADDRS) {
        let started = std::time::Instant::now();
        if let Ok(Ok(_)) = tokio::time::timeout(HANDSHAKE_DEADLINE, TcpStream::connect(address)).await {
            return started.elapsed().as_millis().min(i32::MAX as u128) as i32;
        }
    }
    -1
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_hub_restart_costs_a_second_while_an_unreachable_one_still_backs_off() {
        let mut wait = 0;
        let climb: Vec<u64> = (0..8)
            .map(|_| {
                wait = reconnect_wait(wait, Duration::ZERO);
                wait
            })
            .collect();
        assert_eq!(climb, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!(reconnect_wait(60, Duration::from_secs(3600)), 1);
        assert_eq!(reconnect_wait(4, Duration::from_secs(29)), 8);
    }

    #[test]
    fn a_second_connection_is_wanted_only_for_a_private_address_in_the_other_family() {
        assert_eq!(glimpse_family(false, "10.0.0.5", "fd00::5"), Some(true));
        assert_eq!(glimpse_family(false, "203.0.113.5", "fd42::1"), Some(true));
        assert_eq!(glimpse_family(false, "10.0.0.5", "2001:db8::5"), None);
        assert_eq!(glimpse_family(false, "10.0.0.5", ""), None);
        assert_eq!(glimpse_family(true, "10.0.0.5", "2001:db8::5"), Some(false));
        assert_eq!(glimpse_family(true, "203.0.113.5", "2001:db8::5"), None);
        assert_eq!(glimpse_family(true, "", "2001:db8::5"), None);
    }

    #[test]
    fn the_echo_route_sits_beside_the_session_route() {
        let session = ws_url("https://hub.example.com/", false).unwrap();
        assert_eq!(echo_url(&session).unwrap(), "wss://hub.example.com/api/agent/echo");
        assert!(echo_url("wss://hub.example.com/other").is_err());
    }

    #[test]
    fn ws_url_upgrades_scheme_and_refuses_plaintext_to_remote() {
        assert_eq!(ws_url("https://hub.example.com/", false).unwrap(), "wss://hub.example.com/api/agent/ws");
        assert_eq!(ws_url("http://127.0.0.1:28080", false).unwrap(), "ws://127.0.0.1:28080/api/agent/ws");
        assert!(ws_url("hub.example.com", false).unwrap().starts_with("wss://"));
        assert!(ws_url("http://hub.example.com", false).is_err());
        assert_eq!(ws_url("http://[::1]:28080", false).unwrap(), "ws://[::1]:28080/api/agent/ws");
        assert_eq!(ws_url("http://localhost:28080", false).unwrap(), "ws://localhost:28080/api/agent/ws");
        assert!(ws_url("http://127.attacker.example/", false).is_err());
        assert!(ws_url("http://[::ffff:127.0.0.1]:28080", false).is_err());
        assert!(ws_url("http://127.0.0.1:28080@evil.example.com/", false).is_err());
        assert!(ws_url("http://127.0.0.1:28080@evil.example.com/", true).is_err());
        assert!(ws_url("https://hub.example.com@evil.example.com/", false).is_err());
        assert!(!ws_url("https://hub.example.com", false).unwrap().contains("token"));
        assert_eq!(ws_url("ws://127.0.0.1:1", false).unwrap(), "ws://127.0.0.1:1/api/agent/ws");
        assert_eq!(ws_url("wss://hub.example.com", false).unwrap(), "wss://hub.example.com/api/agent/ws");
        assert_eq!(ws_url("HTTPS://hub.example.com", false).unwrap(), "wss://hub.example.com/api/agent/ws");
        assert!(ws_url("HTTP://hub.example.com", false).is_err(), "plaintext whatever its case");
    }

    #[test]
    fn insecure_allows_plaintext_to_a_remote_hub_and_stops_upgrading_bare_hosts() {
        assert_eq!(
            ws_url("http://203.0.113.10:28080", true).unwrap(),
            "ws://203.0.113.10:28080/api/agent/ws"
        );
        assert_eq!(ws_url("203.0.113.10:28080", true).unwrap(), "ws://203.0.113.10:28080/api/agent/ws");
        assert_eq!(ws_url("https://hub.example.com", true).unwrap(), "wss://hub.example.com/api/agent/ws");
    }

    #[test]
    fn the_handshake_deadline_stays_under_the_kernels_syn_timer() {
        assert!(
            HANDSHAKE_DEADLINE < Duration::from_secs(1),
            "a deadline at or past the 1s initial RTO lets retransmits be reported as latency"
        );
    }
}
