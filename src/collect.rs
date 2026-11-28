//! macOS collection: the platform layer of the monitor agent.
//!
//! The hub's contract is fixed by the Linux agent's report shape; this module
//! fills the same fields from macOS instead. Every reading is a plain number
//! or a three-element load array, so the hub's validation needs nothing new.

use std::collections::HashMap;
use std::ffi::CStr;
use std::net::IpAddr;
use std::time::Instant;

use serde::Serialize;

/// Facts sent in a `hello`: what the machine is, and where it can be reached.
#[derive(Debug, Serialize, PartialEq)]
pub struct Facts {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub virt: String,
    pub cpu_name: String,
    pub cpu_cores: u32,
    pub agent_version: String,
    pub ipv4: String,
    pub ipv6: String,
}

/// One interval's readings. Field names and meanings match the Linux agent's
/// `Metrics`, so the hub stores them the same way.
#[derive(Debug, Serialize)]
pub struct Metrics {
    /// Names the span over which `net_rx_total` and `net_tx_total` readings are
    /// comparable. The hub only tests it for equality, and a change makes it
    /// re-baseline rather than book the difference. macOS has no boot id in
    /// `/proc`, so this is the boot time plus a digest of the counted
    /// interfaces: a machine that reboots must not have its counter reset
    /// booked as traffic.
    pub boot_id: String,
    pub iface: String,
    pub uptime: u64,
    #[serde(serialize_with = "hundredths")]
    pub cpu: f32,
    #[serde(serialize_with = "hundredths_each")]
    pub load: [f32; 3],
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
    pub net_rx_total: u64,
    pub net_tx_total: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub tcp: u32,
    pub udp: u32,
    pub procs: u32,
}

/// Two decimal places on the wire, as the Linux agent sends: an unrounded
/// `f32` widened to `f64` prints as `0.15000000596046448`.
fn hundredths<S: serde::Serializer>(value: &f32, s: S) -> Result<S::Ok, S::Error> {
    s.serialize_f64(round2(*value))
}

fn hundredths_each<S: serde::Serializer>(values: &[f32; 3], s: S) -> Result<S::Ok, S::Error> {
    values.map(round2).serialize(s)
}

fn round2(value: f32) -> f64 {
    (f64::from(value) * 100.0).round() / 100.0
}

/// The traffic filter set by `--iface`: full interface names, comma-separated.
///
/// A plain entry makes the list the whole answer: nothing unlisted is counted.
/// An entry starting with `-` removes that interface from what is counted
/// otherwise. Exclusions win over inclusions.
#[derive(Default)]
pub struct Ifaces {
    spec: String,
    only: Vec<String>,
    skip: Vec<String>,
}

impl Ifaces {
    pub fn parse(spec: &str) -> Result<Self, String> {
        let entries: Vec<&str> = spec.split(',').map(str::trim).filter(|e| !e.is_empty()).collect();
        let mut ifaces = Self { spec: entries.join(","), ..Self::default() };
        for entry in entries {
            let (list, name) = match entry.strip_prefix('-') {
                Some(name) => (&mut ifaces.skip, name),
                None => (&mut ifaces.only, entry),
            };
            if name.is_empty() || name.starts_with('-') || name.contains(char::is_whitespace) {
                return Err(format!(
                    "--iface: {entry:?} is not an interface name; give full names separated by commas"
                ));
            }
            list.push(name.to_owned());
        }
        Ok(ifaces)
    }

    /// Whether this interface's bytes belong in the totals.
    ///
    /// macOS stacks bytes the way Linux does: a bridge or a bond carries the
    /// bytes of the ports under it, so counting both books every packet twice.
    /// Unlike Linux there is no `uevent` to read a device's type from, so the
    /// stacking is judged by name and by whether the interface is a member of
    /// another one.
    fn counts(&self, name: &str, is_member: bool) -> bool {
        if self.skip.iter().any(|n| n == name) {
            return false;
        }
        if !self.only.is_empty() {
            return self.only.iter().any(|n| n == name);
        }
        !skip_iface(name) && !is_stacked(name) && !is_member
    }
}

/// Interface name prefixes that are not real links: a loopback, a tunnel, a
/// bridge or a virtual device whose bytes are counted on the link under it.
const SKIP_IFACES: &[&str] = &[
    "lo", "utun", "awdl", "llw", "bridge", "vmenet", "vmnet", "anpi", "ap", "gif", "stf", "awq", "llw",
    "bridge",
];

/// Stacked on top of another interface: bridges, bonds and VLAN children.
fn is_stacked(name: &str) -> bool {
    name.contains('.')
        || ["bond", "br", "vlan", "vmbr", "pppoe-", "bridge"].iter().any(|p| name.starts_with(p))
}

fn skip_iface(name: &str) -> bool {
    SKIP_IFACES.iter().any(|p| name.starts_with(p))
}

pub struct Collector {
    ifaces: Ifaces,
    prev_cpu: Option<(u64, u64)>,
    prev_net_at: Option<Instant>,
    prev_net: HashMap<String, (u64, u64)>,
    /// The boot time, fixed for the process's life: it identifies the span the
    /// lifetime counters belong to.
    boot_stamp: String,
}

impl Collector {
    pub fn new(ifaces: Ifaces) -> Self {
        let boot_stamp = boot_stamp();
        Self { ifaces, prev_cpu: None, prev_net_at: None, prev_net: HashMap::new(), boot_stamp }
    }

    pub fn counted_ifaces(&self) -> Vec<String> {
        let counters = net_counters();
        self.counted(&counters).into_iter().map(|(name, ..)| name.to_owned()).collect()
    }

    fn counted<'a>(&self, counters: &'a [(String, u64, u64, bool)]) -> Vec<(&'a str, u64, u64)> {
        counters
            .iter()
            .filter(|(name, .., member)| self.ifaces.counts(name, *member))
            .map(|(name, rx, tx, _)| (name.as_str(), *rx, *tx))
            .collect()
    }

    /// Memory, swap and disk totals as a report carries them, for the first
    /// hello of a session alone.
    pub fn capacities(&self) -> [(&'static str, u64); 3] {
        let (mem_total, _, swap_total, _) = memory();
        [("mem_total", mem_total), ("swap_total", swap_total), ("disk_total", disk_total())]
    }

    pub fn facts(&self) -> Facts {
        let (v4, v6) = addresses();
        let (cpu_name, cpu_cores) = cpu_info();
        Facts {
            hostname: hostname(),
            os: os_pretty_name(),
            kernel: kernel_release(),
            arch: std::env::consts::ARCH.into(),
            virt: virtualization(),
            cpu_name,
            cpu_cores,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            ipv4: v4,
            ipv6: v6,
        }
    }

    pub fn collect(&mut self) -> Metrics {
        let (mem_total, mem_used, swap_total, swap_used) = memory();
        let disk_total = disk_total();
        let disk_used = disk_used();
        let counters = net_counters();
        let counted = self.counted(&counters);
        let (rx_total, tx_total) = totals(&counted);
        let boot_id = epoch(&self.boot_stamp, counted.iter().map(|(name, ..)| *name));
        let (rx, tx) = self.net_rate(&counted, Instant::now());
        let (tcp, udp) = conn_counts();

        Metrics {
            boot_id,
            iface: self.ifaces.spec.clone(),
            uptime: uptime(),
            cpu: self.cpu_percent(),
            load: load_avg(),
            mem_total,
            mem_used,
            swap_total,
            swap_used,
            disk_total,
            disk_used,
            net_rx_total: rx_total,
            net_tx_total: tx_total,
            net_rx: rx,
            net_tx: tx,
            tcp,
            udp,
            procs: proc_count(),
        }
    }

    /// CPU busy share since the previous call. The first call has no baseline
    /// and reports 0 rather than a since-boot average.
    fn cpu_percent(&mut self) -> f32 {
        let Some(now) = cpu_jiffies() else {
            return 0.0;
        };
        let pct = self.prev_cpu.map_or(0.0, |prev| busy_percent(prev, now));
        self.prev_cpu = Some(now);
        pct
    }

    /// Per interface, over those in both samples: one joining brings a
    /// lifetime counter that is not this interval's traffic, and one whose
    /// counter restarted moved backwards.
    fn net_rate(&mut self, counted: &[(&str, u64, u64)], now: Instant) -> (u64, u64) {
        let rate = match self.prev_net_at {
            Some(t) => {
                let secs = now.saturating_duration_since(t).as_secs_f64();
                let (rx, tx) = counted
                    .iter()
                    .filter_map(|(name, rx, tx)| {
                        let (prx, ptx) = self.prev_net.get(*name)?;
                        Some((rx.saturating_sub(*prx), tx.saturating_sub(*ptx)))
                    })
                    .fold((0u64, 0u64), |(a, b), (r, t)| (a.saturating_add(r), b.saturating_add(t)));
                if secs <= 0.0 {
                    (0, 0)
                } else {
                    ((rx as f64 / secs) as u64, (tx as f64 / secs) as u64)
                }
            }
            None => (0, 0),
        };
        self.prev_net_at = Some(now);
        self.prev_net = counted.iter().map(|(n, r, t)| ((*n).to_owned(), (*r, *t))).collect();
        rate
    }
}

/// The span the lifetime counters belong to: the boot time, plus a digest of
/// the interfaces summed. An interface joining the sum within one boot would
/// otherwise have its lifetime bytes booked as traffic.
fn epoch<'a>(boot_stamp: &str, names: impl Iterator<Item = &'a str>) -> String {
    let mut names: Vec<&str> = names.collect();
    names.sort_unstable();
    let digest = names
        .join("\n")
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    format!("{boot_stamp}/{digest:016x}")
}

fn totals(counted: &[(&str, u64, u64)]) -> (u64, u64) {
    counted.iter().fold((0, 0), |(rx, tx), (_, r, t)| (rx.saturating_add(*r), tx.saturating_add(*t)))
}

// ---------------------------------------------------------------- sysctl ---

/// Runs `sysctl -n <name>` and returns its trimmed output.
///
/// `sysctl` is used rather than the `sysctl(3)` C API because the C API takes
/// a name too, but the CLI keeps this file free of an unsafe `libc` call for
/// what is a read of a public, read-only interface.
fn sysctl_str(name: &str) -> Option<String> {
    let out = std::process::Command::new("/usr/sbin/sysctl").args(["-n", name]).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?;
    let s = s.trim().to_owned();
    if s.is_empty() {
        None
    } else {
        Some(s)
    }
}

fn sysctl_u64(name: &str) -> Option<u64> {
    sysctl_str(name)?.parse().ok()
}

/// The model name, as the panel shows it.
fn cpu_info() -> (String, u32) {
    let name = sysctl_str("machdep.cpu.brand_string")
        .or_else(|| sysctl_str("machdep.cpu.model"))
        .unwrap_or_else(|| "Apple Silicon".into());
    let cores = sysctl_u64("hw.ncpu").unwrap_or(1).max(1) as u32;
    (name, cores)
}

/// macOS reports its release as a build version; `kern.osrelease` is the
/// Darwin kernel the panel's "kernel" row shows.
fn kernel_release() -> String {
    sysctl_str("kern.osrelease").unwrap_or_else(|| "unknown".into())
}

/// The product name and version, as "macOS 15.3".
///
/// `sw_vers` takes one field at a time: asked for two, it prints only the
/// version. So the two are fetched separately.
fn os_pretty_name() -> String {
    let field = |flag: &str| -> String {
        let out = std::process::Command::new("/usr/bin/sw_vers").arg(flag).output().ok();
        match out {
            Some(o) => String::from_utf8_lossy(&o.stdout).trim().to_owned(),
            None => String::new(),
        }
    };
    let name = field("-productName");
    let version = field("-productVersion");
    let name = if name.is_empty() { "macOS".to_owned() } else { name };
    if version.is_empty() {
        name
    } else {
        format!("{name} {version}")
    }
}

fn hostname() -> String {
    let mut buf = [0i8; 256];
    // SAFETY: `buf` is a valid writable buffer of the length given, and
    // `gethostname` writes at most that many bytes and NUL-terminates.
    let rc = unsafe { libc::gethostname(buf.as_mut_ptr(), buf.len()) };
    if rc != 0 {
        return "unknown".into();
    }
    // SAFETY: on success `gethostname` NUL-terminates within the buffer, so
    // this stops at the first NUL byte.
    let cstr = unsafe { CStr::from_ptr(buf.as_ptr()) };
    cstr.to_string_lossy().into_owned()
}

/// Apple hardware does not run under a hypervisor, and macOS has no container
/// runtime of its own: always bare metal.
fn virtualization() -> String {
    "none".into()
}

// --------------------------------------------------------------- memory ---

/// `(mem_total, mem_used, swap_total, swap_used)` in bytes.
///
/// macOS's `hw.memsize` is the physical memory. The used figure follows
/// `free(1)`'s: the total less what is available, so the page cache and the
/// inactive file-backed pages count as free rather than as used memory.
fn memory() -> (u64, u64, u64, u64) {
    let total = sysctl_u64("hw.memsize").unwrap_or(0);
    // The VM's page size, needed to turn the page counts below into bytes.
    let page = sysctl_u64("hw.pagesize").unwrap_or(4096);
    let vm = vm_stat();

    let free = vm.get("Pages free").copied().unwrap_or(0);
    let inactive = vm.get("Pages inactive").copied().unwrap_or(0);
    let speculative = vm.get("Pages speculative").copied().unwrap_or(0);
    let purgeable = vm.get("Pages purgeable").copied().unwrap_or(0);
    let file_backed = vm.get("File-backed pages").copied().unwrap_or(0);

    // What the system can hand out without swapping: the free pages, the
    // inactive ones (whose contents are on disk) and the speculative ones
    // (read into memory but not yet touched).
    let available = free
        .saturating_add(inactive)
        .saturating_add(speculative)
        .saturating_add(file_backed.min(purgeable.max(file_backed)));
    let available_bytes = available.saturating_mul(page).min(total);
    let used = total.saturating_sub(available_bytes);

    // Swap: the total is `sysctl vm.swapusage`, whose third field is "used".
    let (swap_total, swap_used) = swap_usage();
    (total, used, swap_total, swap_used)
}

/// `vm_stat`'s page counts, keyed by its field names.
fn vm_stat() -> HashMap<String, u64> {
    let Ok(out) = std::process::Command::new("/usr/bin/vm_stat").output() else {
        return HashMap::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut map = HashMap::new();
    for line in text.lines() {
        let Some((key, rest)) = line.split_once(':') else { continue };
        // "1234." or "1234" -- the trailing dot is vm_stat's own formatting.
        let digits: String = rest.trim().trim_end_matches('.').chars().filter(char::is_ascii_digit).collect();
        if let Ok(v) = digits.parse::<u64>() {
            map.insert(key.trim().to_owned(), v);
        }
    }
    map
}

/// `(swap_total, swap_used)` from `sysctl vm.swapusage`, whose output reads
/// `total = 2048.00M  used = 512.25M  free = ...`.
fn swap_usage() -> (u64, u64) {
    let Some(text) = sysctl_str("vm.swapusage") else {
        return (0, 0);
    };
    let field = |key: &str| -> u64 {
        let Some(rest) = text.split(key).nth(1) else { return 0 };
        let num: String = rest
            .trim_start_matches([' ', '='])
            .chars()
            .take_while(|c| c.is_ascii_digit() || *c == '.')
            .collect();
        let v: f64 = num.parse().unwrap_or(0.0);
        (v * 1024.0 * 1024.0) as u64
    };
    (field("total"), field("used"))
}

// ----------------------------------------------------------------- disk ---

/// The filesystems to count, and their use.
///
/// macOS keeps its volumes under `/Volumes` and the root under `/`. A mounted
/// disk under `/Volumes` counts as its own disk, which is what a user would
/// expect. The volumes APFS mounts inside the root volume do not: they share
/// one container, and the container's capacity is what the root reports.
fn volumes() -> Vec<String> {
    let mut out = vec!["/".to_owned()];
    if let Ok(entries) = std::fs::read_dir("/Volumes") {
        for e in entries.flatten() {
            let path = e.path();
            let Some(name) = path.file_name().and_then(|n| n.to_str()) else { continue };
            if name.starts_with('.') || name.starts_with("Preboot") || name.starts_with("Recovery") {
                continue;
            }
            if path.is_dir() {
                out.push(path.to_string_lossy().into_owned());
            }
        }
    }
    out
}

/// One filesystem's capacity and use, and the device it lives on.
struct Disk {
    /// The device the filesystem is on, `/dev/disk3s1s1` for one. Two paths
    /// on one device are one disk.
    device: String,
    total: u64,
    used: u64,
}

fn statvfs(path: &str) -> Option<Disk> {
    let mut buf: libc::statfs = unsafe { std::mem::zeroed() };
    let c = std::ffi::CString::new(path).ok()?;
    // SAFETY: `buf` is a valid writable `statfs`, and `c` is a valid
    // NUL-terminated path for the duration of the call.
    let rc = unsafe { libc::statfs(c.as_ptr(), &mut buf) };
    if rc != 0 {
        return None;
    }
    // macOS implements statvfs with statfs(2), whose f_bsize is the fragment
    // size the blocks are counted in -- 4096 on APFS.
    let bs = if buf.f_bsize > 0 { buf.f_bsize as u64 } else { 4096 };
    let total = (buf.f_blocks as u64).saturating_mul(bs);
    // f_bfree is what df's "Used" column is total minus. f_bavail leaves out
    // the root reserve, which APFS does not have and other filesystems do.
    let free = (buf.f_bfree as u64).saturating_mul(bs);
    // SAFETY: the kernel filled f_mntfromname with a NUL-terminated string.
    let device =
        unsafe { std::ffi::CStr::from_ptr(buf.f_mntfromname.as_ptr()) }.to_string_lossy().into_owned();
    Some(Disk { device, total, used: total.saturating_sub(free) })
}

/// The disks the paths name, one entry per device.
///
/// Two paths on one device are one disk: `/Volumes/Macintosh HD` is a link to
/// `/`, and counting both reported the root disk at twice its size.
fn disks(paths: &[String]) -> Vec<Disk> {
    let mut out: Vec<Disk> = Vec::new();
    for p in paths {
        let Some(disk) = statvfs(p) else { continue };
        if out.iter().any(|seen| seen.device == disk.device) {
            continue;
        }
        out.push(disk);
    }
    out
}

fn disk_totals() -> (u64, u64) {
    disks(&volumes())
        .iter()
        .fold((0u64, 0u64), |(total, used), d| (total.saturating_add(d.total), used.saturating_add(d.used)))
}

fn disk_total() -> u64 {
    disk_totals().0
}

fn disk_used() -> u64 {
    disk_totals().1
}

// --------------------------------------------------------------- network ---

/// `(name, rx bytes, tx bytes, is_member)` for every interface.
///
/// The byte counters come from `netstat -ibn`, whose "Ibytes"/"Obytes"
/// columns are the interface's lifetime totals. The fourth field marks an
/// interface that is a member of another one -- a port of a bridge -- whose
/// bytes are already counted on the device under it.
///
/// `netstat -ibn` prints one row per interface *per address* -- an interface
/// with an IPv4 and an IPv6 address appears three or four times, each row
/// repeating the same lifetime counters. Only the `<Link#N>` row, which is
/// the interface itself rather than one of its addresses, is kept; summing
/// the rows would multiply the traffic by the number of addresses.
fn net_counters() -> Vec<(String, u64, u64, bool)> {
    let Ok(out) = std::process::Command::new("/usr/sbin/netstat").args(["-ibn"]).output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut rows: Vec<(String, u64, u64)> = Vec::new();
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        // The header names the columns; the rows name the interface first.
        // "Name Mtu Network Address Ipkts Ierrs Ibytes Opkts Oerrs Obytes" --
        // Ibytes is the seventh field, Obytes the tenth.
        if fields.len() < 10 || fields[0] == "Name" {
            continue;
        }
        // The interface's own row is the one whose network column is the
        // link-layer address; the others name the IP network they serve.
        if !fields[2].starts_with("<Link#") {
            continue;
        }
        let (Some(ib), Some(ob)) = (fields[6].parse::<u64>().ok(), fields[9].parse::<u64>().ok()) else {
            continue;
        };
        rows.push((fields[0].to_owned(), ib, ob));
    }
    let members = bridge_members();
    rows.into_iter()
        .map(|(name, rx, tx)| {
            let member = members.contains(&name);
            (name, rx, tx, member)
        })
        .collect()
}

/// The names of the ports under a bridge, which the kernel books twice.
fn bridge_members() -> Vec<String> {
    let mut members = Vec::new();
    let Ok(entries) = std::fs::read_dir("/sys/class/net") else {
        // macOS has no sysfs; fall back to ifconfig's member listing.
        return ifconfig_members();
    };
    for e in entries.flatten() {
        let name = e.file_name().to_string_lossy().into_owned();
        if let Ok(rd) = std::fs::read_dir(e.path()) {
            for f in rd.flatten() {
                if f.file_name().to_string_lossy().starts_with("lower_") {
                    members.push(name.clone());
                    break;
                }
            }
        }
    }
    if members.is_empty() {
        ifconfig_members()
    } else {
        members
    }
}

/// The bridge members `ifconfig` lists, parsed from its bridge lines.
fn ifconfig_members() -> Vec<String> {
    let Ok(out) = std::process::Command::new("/sbin/ifconfig").output() else {
        return Vec::new();
    };
    let text = String::from_utf8_lossy(&out.stdout);
    let mut members = Vec::new();
    let mut in_bridge = false;
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.starts_with("bridge ") || trimmed.starts_with("Bridge ") {
            in_bridge = true;
            continue;
        }
        // A new interface header ends the previous one's block.
        if !trimmed.is_empty() && !trimmed.starts_with('\t') && trimmed.contains(':') {
            in_bridge = false;
            continue;
        }
        if in_bridge {
            if let Some(member) = trimmed.strip_prefix("member: ") {
                members.push(member.split_whitespace().next().unwrap_or("").to_owned());
            }
        }
    }
    members
}

/// One address of each family the machine holds. Behind NAT the v4 is
/// private, which is what the machine actually holds -- no external service
/// is consulted.
fn addresses() -> (String, String) {
    let held: Vec<IpAddr> = if_addrs::get_if_addrs()
        .unwrap_or_default()
        .into_iter()
        .filter(|i| i.is_oper_up() && !is_link_local(i.ip()) && !i.ip().is_loopback())
        .map(|i| i.ip())
        .collect();
    pick(&held)
}

/// Whether an address is link-local: such an address sits on every interface
/// that has IPv6, and would be reported where nothing public outranks it.
fn is_link_local(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => v4.is_link_local(),
        IpAddr::V6(v6) => v6.is_unicast_link_local(),
    }
}

/// A public address before any other. Taking the first address instead would
/// report a ULA or a VPN's TUN address whenever its interface is listed ahead
/// of the one holding the public address.
fn pick(held: &[IpAddr]) -> (String, String) {
    let best = |v6: bool| {
        held.iter()
            .filter(|ip| ip.is_ipv6() == v6)
            .min_by_key(|ip| !is_public(**ip))
            .map_or_else(String::new, ToString::to_string)
    };
    (best(false), best(true))
}

/// Globally routable. The hub applies the same ranges to the addresses this
/// agent reports; the two lists are to be changed together.
pub fn is_public(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let [a, b, c, _] = v4.octets();
            !(v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || a == 0
                || a >= 224
                || (a == 100 && b & 0xc0 == 64)
                || (a == 192 && b == 0 && c == 0)
                || (a == 198 && b & 0xfe == 18))
        }
        IpAddr::V6(v6) => v6.segments()[0] & 0xe000 == 0x2000,
    }
}

// ------------------------------------------------------------------ cpu ---

/// `(total ticks, idle ticks)` from `host_statistics`.
///
/// `HOST_CPU_LOAD_INFO` returns the system-wide tick counters -- user,
/// system, idle and nice -- since boot. The sum of the four is the total CPU
/// time, and idle is the time the CPU did no work, which is the same shape as
/// Linux's `/proc/stat` line this replaces.
fn cpu_jiffies() -> Option<(u64, u64)> {
    // SAFETY: `host_statistics64` writes at most `HOST_CPU_LOAD_INFO_COUNT`
    // integers into the buffer, and the count is passed in as the bound.
    unsafe {
        let mut info = std::mem::zeroed::<libc::host_cpu_load_info>();
        let mut count = libc::HOST_CPU_LOAD_INFO_COUNT;
        let rc = libc::host_statistics64(
            // The deprecated spelling of `mach_host_self`; the replacement
            // lives in the `mach2` crate, which is a dependency this agent
            // does not otherwise need.
            #[allow(deprecated)]
            libc::mach_host_self(),
            libc::HOST_CPU_LOAD_INFO,
            &mut info as *mut libc::host_cpu_load_info as libc::host_info64_t,
            &mut count,
        );
        if rc != 0 {
            return None;
        }
        let ticks = &info.cpu_ticks;
        let user = ticks[libc::CPU_STATE_USER as usize] as u64;
        let system = ticks[libc::CPU_STATE_SYSTEM as usize] as u64;
        let idle = ticks[libc::CPU_STATE_IDLE as usize] as u64;
        let nice = ticks[libc::CPU_STATE_NICE as usize] as u64;
        Some((user.saturating_add(system).saturating_add(idle).saturating_add(nice), idle))
    }
}

/// Busy share between two `(total, idle)` readings.
fn busy_percent(prev: (u64, u64), now: (u64, u64)) -> f32 {
    let ((pt, pi), (total, idle)) = (prev, now);
    if total <= pt {
        return 0.0;
    }
    let dt = (total - pt) as f32;
    let di = idle.saturating_sub(pi) as f32;
    ((dt - di) / dt * 100.0).clamp(0.0, 100.0)
}

/// The load averages, as `getloadavg(3)` returns them.
fn load_avg() -> [f32; 3] {
    let mut buf = [0f64; 3];
    // SAFETY: `buf` is a valid writable array of the length given.
    let rc = unsafe { libc::getloadavg(buf.as_mut_ptr(), 3) };
    if rc != 3 {
        return [0.0; 3];
    }
    [buf[0] as f32, buf[1] as f32, buf[2] as f32]
}

/// Seconds since boot, from `sysctl kern.boottime`.
fn uptime() -> u64 {
    let Some(text) = sysctl_str("kern.boottime") else { return 0 };
    // "{ sec = 1785661200, usec = 0 } Mon Jan ..." -- the seconds are the
    // first number after "sec =".
    let Some(rest) = text.split("sec = ").nth(1) else { return 0 };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    let boot: u64 = digits.parse().unwrap_or(0);
    if boot == 0 {
        return 0;
    }
    let now =
        std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    now.saturating_sub(boot)
}

/// The boot time, as a stamp identifying the span the counters belong to.
///
/// macOS has no boot id in `/proc`, so this is the boot time itself. It
/// changes exactly when the machine reboots, which is what the hub needs to
/// know: a counter that restarted at zero must not be booked as traffic.
fn boot_stamp() -> String {
    let Some(text) = sysctl_str("kern.boottime") else { return "0".into() };
    let Some(rest) = text.split("sec = ").nth(1) else { return "0".into() };
    let digits: String = rest.chars().take_while(char::is_ascii_digit).collect();
    if digits.is_empty() {
        "0".into()
    } else {
        digits
    }
}

// ------------------------------------------------------------ connections ---

/// `(tcp, udp)` connection counts.
///
/// macOS keeps no `sockstat`, and its socket table is not readable from an
/// ordinary process: `netstat -an` shows the Internet section only when the
/// caller inherits the `com.apple.private.network.statistics` entitlement,
/// which a background agent does not. The kernel's own counters are readable
/// from anywhere, though: `net.inet.tcp.pcbcount` and `net.inet.udp.pcbcount`
/// are the numbers of protocol control blocks the kernel holds, which is the
/// same thing `netstat` counts -- one per socket, counting a dual-stack
/// socket once.
fn conn_counts() -> (u32, u32) {
    let count = |name: &str| -> u32 { sysctl_u64(name).unwrap_or(0).min(u32::MAX as u64) as u32 };
    (count("net.inet.tcp.pcbcount"), count("net.inet.udp.pcbcount"))
}

/// The number of processes, from `libproc`'s own count.
fn proc_count() -> u32 {
    // SAFETY: `proc_listallpids` with a null buffer asks for the number of
    // pids the system holds rather than filling one.
    let n = unsafe { libc::proc_listallpids(std::ptr::null_mut(), 0) };
    if n <= 0 {
        return 0;
    }
    n as u32
}

#[cfg(test)]
mod collect_tests {
    use super::*;

    #[test]
    fn the_collector_fills_every_field_the_hub_expects() {
        let mut c = Collector::new(Ifaces::default());
        let facts = c.facts();
        assert!(!facts.hostname.is_empty());
        assert!(!facts.os.is_empty());
        assert!(!facts.kernel.is_empty());
        assert!(facts.cpu_cores >= 1);
        println!("facts: {facts:?}");

        let m = c.collect();
        println!("metrics: {m:?}");
        assert!(m.mem_total > 0, "physical memory must be reported");
        assert!(m.disk_total > 0, "disk total must be reported");
        assert!(m.uptime > 0, "uptime must be reported");
        assert!(!m.boot_id.is_empty());
        assert!(m.load.iter().all(|v| *v >= 0.0));
        assert!((0.0..=100.0).contains(&m.cpu));

        // A second sample, so the rate fields have a baseline to measure.
        let m2 = c.collect();
        println!("metrics2: {m2:?}");
        assert!(m2.net_rx_total >= m.net_rx_total, "lifetime counters never shrink");
    }

    #[test]
    fn the_capacities_match_the_reports_own_figures() {
        let mut c = Collector::new(Ifaces::default());
        let caps = c.capacities();
        let m = c.collect();
        assert_eq!(caps[0].1, m.mem_total);
        assert_eq!(caps[1].1, m.swap_total);
        assert_eq!(caps[2].1, m.disk_total);
    }

    /// The root disk must be counted once, however many paths lead to it.
    ///
    /// `/Volumes/Macintosh HD` is a link to `/`, and the two stat to one
    /// device. Counting both reported the disk at twice its size, which is
    /// what the panel showed.
    #[test]
    fn a_disk_reachable_by_two_paths_is_counted_once() {
        let root = vec!["/".to_owned()];
        let both = vec!["/".to_owned(), "/Volumes/Macintosh HD".to_owned()];
        let once = disks(&root);
        let twice = disks(&both);
        assert_eq!(once.len(), 1, "the root filesystem is one disk");
        assert_eq!(twice.len(), once.len(), "two paths on one device are one disk");
        assert_eq!(twice[0].total, once[0].total, "the disk is not counted twice over");
    }

    /// The reported capacity must be the one the filesystem states, not twice
    /// it and not a multiple of the block size.
    #[test]
    fn the_reported_disk_is_the_one_the_kernel_states() {
        let Some(root) = statvfs("/") else { return };
        let (total, used) = disk_totals();
        assert!(total >= root.total, "the root disk is counted at least once");
        assert!(used <= total, "a disk cannot be used beyond its size");
        // The root disk alone must account for all of it, unless another disk
        // is attached; twice the root would mean it was counted twice.
        assert!(
            total < root.total * 2,
            "the root disk is counted more than once: {total} against {}",
            root.total
        );
    }

    /// The lifetime byte counters must be the interface's own, read from the
    /// right column of `netstat -ibn`: the one before it holds the error
    /// count, which is always zero.
    #[test]
    fn the_byte_counters_are_read_from_the_byte_columns() {
        let m = Collector::new(Ifaces::default()).collect();
        assert!(m.net_rx_total > 0, "received bytes must be reported");
        assert!(m.net_tx_total > 0, "sent bytes must be reported");
    }

    /// The socket counts come from the kernel's own counters, which are
    /// readable from any process; `netstat -an` is not, and its absence
    /// would silently report zero.
    #[test]
    fn the_socket_counts_come_from_the_kernel() {
        let (tcp, udp) = conn_counts();
        assert!(tcp > 0, "tcp sockets must be counted");
        assert!(udp > 0, "udp sockets must be counted");
    }
}
