//! Metric collection shared across platforms: the report shape, the interface
//! filter, the collector's state machine and the address/epoch arithmetic.
//! The actual reading of the machine lives in [`linux`] and [`windows`]; both
//! present the same set of primitives under `platform`.
//! sysinfo is not used: it misreports memory and disk for this purpose.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr};
use std::time::Instant;

use serde::Serialize;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "windows")]
mod windows;

#[cfg(target_os = "linux")]
use linux as platform;
#[cfg(target_os = "windows")]
use windows as platform;

// The Linux collector exposes its mount accounting to `main`, which reports the
// mounts hidden or unreadable under the systemd sandbox at startup. Windows has
// no equivalent: no sandbox hides a drive, and every local drive is counted.
#[cfg(target_os = "linux")]
pub use linux::{hidden_mounts, shadowed_mounts, unreadable_mounts};

#[derive(Serialize, PartialEq)]
pub struct Facts {
    pub hostname: String,
    pub os: String,
    pub kernel: String,
    pub arch: String,
    pub virt: String,
    pub cpu_name: String,
    pub cpu_cores: u32,
    pub agent_version: String,
    /// The host's own addresses, public ones first; see [`pick`]. The hub sees
    /// only the family the agent connected over.
    pub ipv4: String,
    pub ipv6: String,
}

#[derive(Serialize)]
pub struct Metrics {
    /// Names the span over which `net_rx_total` and `net_tx_total` readings
    /// are comparable. The hub only tests it for equality, and a change makes
    /// it re-baseline rather than book the difference. It is the kernel's boot
    /// id, which changes when the counters restart at zero, then `/` and a
    /// digest of the interfaces summed: an interface joining the sum within one
    /// boot -- a reclassified device, a changed `--iface` -- would otherwise
    /// have its lifetime bytes booked as traffic.
    pub boot_id: String,
    /// The `--iface` this agent runs with, empty for the default rules. Shown
    /// by the panel, which reinstalls with it.
    pub iface: String,
    pub uptime: u64,
    pub cpu: f32,
    pub load: [f32; 3],
    pub mem_total: u64,
    pub mem_used: u64,
    pub swap_total: u64,
    pub swap_used: u64,
    pub disk_total: u64,
    pub disk_used: u64,
    /// The counted interfaces' lifetime byte counters, summed. The hub
    /// accumulates these; the agent stores nothing and does not attempt to
    /// survive a reboot.
    pub net_rx_total: u64,
    pub net_tx_total: u64,
    pub net_rx: u64,
    pub net_tx: u64,
    pub tcp: u32,
    pub udp: u32,
    pub procs: u32,
}

/// The traffic filter set by `--iface`: full interface names separated by
/// commas.
///
/// A plain entry makes the list the whole answer: nothing unlisted is counted.
/// Only the machine's owner knows which port faces the provider on a router,
/// where a forwarded byte crosses two real NICs, or whether a Proxmox host's
/// `vmbr0` alone should count. A listed name is counted whatever the built-in
/// rules say, since that is how `vmbr0` or `pppoe-wan` is chosen. An entry
/// starting with `-` removes that interface from what is counted otherwise,
/// which one batch command can apply across machines whose other NICs are named
/// differently. Exclusions win over inclusions.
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
            // Rejected rather than left to match nothing or everything: each
            // would silently change the totals. install-agent.sh and the panel refuse
            // these too, and admit only letters, digits, `.`, `_` and `-`.
            if name.is_empty() || name.starts_with('-') || name.contains(char::is_whitespace) {
                return Err(format!(
                    "--iface: {entry:?} is not an interface name; give full names separated by commas"
                ));
            }
            list.push(name.to_owned());
        }
        Ok(ifaces)
    }

    fn counts(&self, name: &str) -> bool {
        if self.skip.iter().any(|n| n == name) {
            return false;
        }
        if !self.only.is_empty() {
            return self.only.iter().any(|n| n == name);
        }
        platform::iface_counted(name)
    }
}

/// See [`Metrics::boot_id`]. The names are sorted, since /proc/net/dev lists a
/// recreated interface in a new position without the set having changed, and
/// hashed with FNV-1a, whose output no Rust release can alter.
///
/// ponytail: every change of the set costs the hub one interval on every
/// interface, including a freshly created one, whose counter starts at zero and
/// would have added correctly. Where counted interfaces come and go -- pods under
/// names no rule knows, pppN on a VPN server -- each event loses one interval.
/// Per-interface counters in the report, summed by the hub, would remove the
/// loss; an offset kept here would not, as it dies with the process and takes the
/// traffic of the downtime with it.
pub(crate) fn epoch<'a>(boot_id: &str, names: impl Iterator<Item = &'a str>) -> String {
    let mut names: Vec<&str> = names.collect();
    names.sort_unstable();
    // A newline cannot occur in an interface name, so no two sets join alike.
    let digest = names
        .join("\n")
        .bytes()
        .fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ u64::from(b)).wrapping_mul(0x0100_0000_01b3));
    format!("{boot_id}/{digest:016x}")
}

#[derive(Default)]
pub struct Collector {
    ifaces: Ifaces,
    prev_cpu: Option<(u64, u64)>,
    /// When the last sample was taken, and each counted interface's counters.
    prev_net_at: Option<Instant>,
    prev_net: HashMap<String, (u64, u64)>,
}

impl Collector {
    pub fn new(ifaces: Ifaces) -> Self {
        Self { ifaces, ..Self::default() }
    }

    /// The interfaces the traffic totals include at this moment.
    pub fn counted_ifaces(&self) -> Vec<String> {
        platform::net()
            .into_iter()
            .filter(|(name, ..)| self.ifaces.counts(name))
            .map(|(name, ..)| name)
            .collect()
    }

    /// Memory, swap and disk totals as a report carries them, for the first
    /// hello of a session alone. A hub that stores the capacities from the
    /// hello -- one from 1.3 or earlier never takes them from a report --
    /// would otherwise record zeros. They stay out of [`Facts`], which a
    /// session resends whenever it differs, and a total that floats with
    /// writes, as on ZFS, would resend it every minute.
    pub fn capacities(&self) -> [(&'static str, u64); 3] {
        let (mem_total, _) = platform::mem();
        let (swap_total, _) = platform::swap();
        let (disk_total, _) = platform::disk();
        [("mem_total", mem_total), ("swap_total", swap_total), ("disk_total", disk_total)]
    }

    pub fn facts(&self) -> Facts {
        let (v4, v6) = platform::addresses();
        let (cpu_name, cpu_cores) = platform::cpu_info();
        Facts {
            hostname: platform::hostname(),
            os: platform::os_pretty(),
            kernel: platform::kernel(),
            arch: std::env::consts::ARCH.into(),
            virt: platform::virtualization(),
            cpu_name,
            cpu_cores,
            agent_version: env!("CARGO_PKG_VERSION").into(),
            ipv4: v4,
            ipv6: v6,
        }
    }

    pub fn collect(&mut self) -> Metrics {
        let (mem_total, mem_used) = platform::mem();
        let (swap_total, swap_used) = platform::swap();
        let (disk_total, disk_used) = platform::disk();
        let counted: Vec<(String, u64, u64)> =
            platform::net().into_iter().filter(|(name, ..)| self.ifaces.counts(name)).collect();
        let refs: Vec<(&str, u64, u64)> =
            counted.iter().map(|(n, r, t)| (n.as_str(), *r, *t)).collect();
        let (rx_total, tx_total) = totals(&refs);
        let boot_id = epoch(&platform::boot_id(), counted.iter().map(|(name, ..)| name.as_str()));
        let (rx, tx) = self.net_rate(&refs, Instant::now());
        let (tcp, udp) = platform::conns();

        Metrics {
            boot_id,
            iface: self.ifaces.spec.clone(),
            uptime: platform::uptime(),
            cpu: self.cpu_percent(),
            load: platform::load(),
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
            procs: platform::procs(),
        }
    }

    /// CPU busy share since the previous call. The first call has no baseline
    /// and reports 0 rather than a since-boot average.
    fn cpu_percent(&mut self) -> f32 {
        let Some(now) = platform::cpu_jiffies() else {
            return 0.0;
        };
        let pct = self.prev_cpu.map_or(0.0, |prev| busy_percent(prev, now));
        self.prev_cpu = Some(now);
        pct
    }

    /// Per interface, over those in both samples: one joining brings a lifetime
    /// counter that is not this interval's traffic, and one whose counter
    /// restarted moved backwards. Either would otherwise read as a burst in the
    /// history. Kept in memory only.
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

/// Busy share between two `(total, idle)` jiffy readings.
///
/// Split out of [`Collector::cpu_percent`] so the arithmetic can be asserted
/// directly rather than only against a live machine.
pub(crate) fn busy_percent(prev: (u64, u64), now: (u64, u64)) -> f32 {
    let ((pt, pi), (total, idle)) = (prev, now);
    if total <= pt {
        return 0.0;
    }
    let dt = (total - pt) as f32;
    let di = idle.saturating_sub(pi) as f32;
    ((dt - di) / dt * 100.0).clamp(0.0, 100.0)
}

/// A public address before any other, then a stable v6 before a transient
/// one; ties keep the kernel's order. Taking the first address instead would
/// report a ULA or a proxy's TUN address whenever its interface is listed
/// ahead of the one holding the public address: an LXC guest with a ULA on
/// eth0 and its public /128 on eth1 would report the ULA.
pub(crate) fn pick(held: &[IpAddr], transient: &[Ipv6Addr]) -> (String, String) {
    let best = |v6: bool| {
        held.iter()
            .filter(|ip| ip.is_ipv6() == v6)
            .min_by_key(|ip| (!is_public(**ip), matches!(ip, IpAddr::V6(a) if transient.contains(a))))
            .map_or_else(String::new, ToString::to_string)
    };
    (best(false), best(true))
}

/// Globally routable. Excluded on the v4 side: RFC 1918, CGNAT (100.64/10),
/// loopback, link-local, 0/8, 192.0.0/24 (where 464XLAT places its CLAT),
/// 198.18/15 (the fake-IP range TUN-mode proxies such as Clash assign to
/// themselves), multicast and reserved. On the v6 side only 2000::/3 counts,
/// which leaves out ULA (fc00::/7), link-local and loopback.
///
/// The hub applies the same ranges to the addresses this agent reports; the two
/// lists are to be changed together.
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

/// Sums the kernel's lifetime byte counters of the counted interfaces, one
/// count per byte on the wire.
pub(crate) fn totals(counted: &[(&str, u64, u64)]) -> (u64, u64) {
    counted.iter().fold((0, 0), |(rx, tx), (_, r, t)| (rx.saturating_add(*r), tx.saturating_add(*t)))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any change to which interfaces are summed, within one boot, must make the
    /// hub re-baseline rather than book the difference between two sums: a
    /// device the rules reclassify, a changed `--iface`.
    #[test]
    fn the_epoch_changes_whenever_the_summed_set_does() {
        let e = |names: &[&str]| epoch("boot", names.iter().copied());
        assert!(e(&["eth0"]).starts_with("boot/"), "a reboot still changes it");
        assert_ne!(e(&["eth0"]), e(&["eth0", "lxdbr0"]));
        assert_ne!(e(&["eth0"]), e(&["eth1"]));
        assert_ne!(e(&["eth0"]), e(&[]));
        assert_eq!(e(&["eth1", "eth0"]), e(&["eth0", "eth1"]), "listing order is not a different set");
    }

    #[test]
    fn only_globally_routable_addresses_count_as_public() {
        let ip = |s: &str| s.parse::<IpAddr>().unwrap();
        for s in [
            "10.0.0.1",
            "172.16.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "100.127.255.1",
            "127.0.0.1",
            "169.254.1.1",
            "0.0.0.1",
            "192.0.0.4",
            "198.18.0.1",
            "198.19.255.1",
            "224.0.0.1",
            "fd42::1",
            "fc00::1",
            "fe80::1",
            "::1",
        ] {
            assert!(!is_public(ip(s)), "{s}");
        }
        for s in
            ["1.1.1.1", "100.128.0.1", "198.20.0.1", "192.0.1.1", "223.5.5.5", "2401:b60:1c::5", "3fff::1"]
        {
            assert!(is_public(ip(s)), "{s}");
        }
    }

    #[test]
    fn net_rate_counts_each_interface_against_its_own_last_reading() {
        let mut c = Collector::default();
        let t0 = Instant::now();
        let at = |secs| t0 + std::time::Duration::from_secs(secs);
        assert_eq!(c.net_rate(&[("eth0", 1000, 2000)], t0), (0, 0));
        assert_eq!(c.net_rate(&[("eth0", 1200, 2400)], at(2)), (100, 200));
        // Counter restarted: no negative value, no spurious spike.
        assert_eq!(c.net_rate(&[("eth0", 50, 60)], at(4)), (0, 0));
        // An interface joined with its lifetime counter: not a burst of
        // traffic, and the others keep their rate.
        assert_eq!(c.net_rate(&[("eth0", 250, 460), ("eth1", 9_000_000, 9_000_000)], at(6)), (100, 200));
        assert_eq!(c.net_rate(&[("eth0", 450, 860), ("eth1", 9_000_200, 9_000_400)], at(8)), (200, 400));
    }
}
