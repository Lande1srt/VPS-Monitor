//! Windows metric collection, read through the Win32 API. Every primitive the
//! collector drives has a counterpart here; the arithmetic and the report shape
//! are shared with Linux in [`super`].
//!
//! A handful of Linux figures have no direct Windows equivalent and are
//! approximated, each noted where it is produced:
//! - `load` (Linux loadavg) is the CPU usage share, repeated across the three
//!   slots; Windows keeps no run-queue average.
//! - `swap` is the page file, as reported by `GlobalMemoryStatusEx`.
//! - `boot_id` is the boot instant, derived from `GetTickCount64` and the
//!   system clock; it changes on every reboot, which is all the hub needs it
//!   for.

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Mutex, OnceLock};

use windows::core::{PCWSTR, PWSTR};
use windows::Win32::Foundation::{CloseHandle, FILETIME};
use windows::Win32::NetworkManagement::IpHelper::{
    FreeMibTable, GetAdaptersAddresses, GetIfTable2, GetTcpTable2, GetUdpTable,
    IP_ADAPTER_ADDRESSES_LH, MIB_IF_TABLE2, MIB_TCPTABLE2, MIB_UDPTABLE,
    GAA_FLAG_SKIP_ANYCAST, GAA_FLAG_SKIP_MULTICAST, IF_TYPE_SOFTWARE_LOOPBACK, IF_TYPE_TUNNEL,
};
use windows::Win32::Networking::WinSock::{AF_INET, AF_INET6, SOCKADDR_IN, SOCKADDR_IN6};
use windows::Win32::Storage::FileSystem::{GetDiskFreeSpaceExW, GetDriveTypeW, GetLogicalDrives};
use windows::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W, TH32CS_SNAPPROCESS,
};
use windows::Win32::System::Registry::{RegCloseKey, RegOpenKeyExW, RegQueryValueExW, HKEY_LOCAL_MACHINE, KEY_READ};
use windows::Win32::System::SystemInformation::{
    GetComputerNameExW, GetSystemInfo, GetTickCount64, GlobalMemoryStatusEx, ComputerNameDnsHostname,
    MEMORYSTATUSEX, SYSTEM_INFO,
};
use windows::Win32::System::SystemInformation::GetSystemTimeAsFileTime;
use windows::Win32::System::Threading::GetSystemTimes;

use super::busy_percent;

pub(crate) fn hostname() -> String {
    unsafe {
        let mut size = 0u32;
        let _ = GetComputerNameExW(ComputerNameDnsHostname, None, &mut size);
        if size == 0 {
            return "unknown".into();
        }
        let mut buf = vec![0u16; size as usize];
        if GetComputerNameExW(ComputerNameDnsHostname, Some(PWSTR(buf.as_mut_ptr())), &mut size).is_ok() {
            return String::from_utf16_lossy(&buf[..size as usize]);
        }
        "unknown".into()
    }
}

/// `ProductName` from the registry: "Windows 10 Pro", "Windows Server 2022".
pub(crate) fn os_pretty() -> String {
    registry_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "ProductName")
        .unwrap_or_else(|| "Windows".into())
}

/// The kernel build number, which is the part of the version a person can act
/// on and the closest Windows has to `/proc/sys/kernel/osrelease`.
pub(crate) fn kernel() -> String {
    let build = os_build();
    if build == 0 {
        "Windows".into()
    } else {
        format!("Windows build {build}")
    }
}

pub(crate) fn virtualization() -> String {
    // CPUID leaf 0x40000000 names the hypervisor on x86_64, exactly as the
    // Linux collector reads it. aarch64 Windows guests are not probed.
    #[cfg(target_arch = "x86_64")]
    {
        use std::arch::x86_64::__cpuid;
        if __cpuid(1).ecx >> 31 == 0 {
            return "none".into();
        }
        let leaf = __cpuid(0x4000_0000);
        let mut signature = [0; 12];
        for (bytes, reg) in signature.chunks_mut(4).zip([leaf.ebx, leaf.ecx, leaf.edx]) {
            bytes.copy_from_slice(&reg.to_le_bytes());
        }
        return match &signature {
            b"Microsoft Hv" => "hyper-v",
            b"VMwareVMware" => "vmware",
            b"VBoxVBoxVBox" => "virtualbox",
            b"XenVMMXenVMM" => "xen",
            b"KVMKVMKVM\0\0\0" | b"Linux KVM Hv" => "kvm",
            b"TCGTCGTCGTCG" => "qemu",
            b"bhyve bhyve " => "bhyve",
            _ => "vm",
        }
        .into();
    }
    #[cfg(not(target_arch = "x86_64"))]
    {
        "none".into()
    }
}

pub(crate) fn cpu_info() -> (String, u32) {
    let name = registry_string(
        r"HARDWARE\DESCRIPTION\System\CentralProcessor\0",
        "ProcessorNameString",
    )
    .unwrap_or_else(|| "unknown".into());
    let cores = unsafe {
        let mut info = SYSTEM_INFO::default();
        GetSystemInfo(&mut info);
        info.dwNumberOfProcessors
    };
    (name, cores)
}

/// One address of each family, the public one preferred, mirroring the Linux
/// collector's [`super::pick`]. Loopback and link-local addresses are dropped;
/// the rest are handed to `pick` unchanged.
pub(crate) fn addresses() -> (String, String) {
    let held = adapter_addresses();
    super::pick(&held, &[])
}

pub(crate) fn uptime() -> u64 {
    unsafe { GetTickCount64() / 1000 }
}

/// The CPU usage share as a stand-in for loadavg, repeated because Windows
/// keeps no 1/5/15-minute run-queue average. Each call updates a process-local
/// baseline, so the first call after startup reports 0.
pub(crate) fn load() -> [f32; 3] {
    let pct = cpu_usage_now();
    [pct, pct, pct]
}

/// `(total, idle)` in 100 ns ticks from `GetSystemTimes`, so the shared
/// [`super::busy_percent`] computes the CPU share exactly as it does on Linux.
pub(crate) fn cpu_jiffies() -> Option<(u64, u64)> {
    unsafe {
        let mut idle = FILETIME::default();
        let mut kernel = FILETIME::default();
        let mut user = FILETIME::default();
        GetSystemTimes(Some(&mut idle), Some(&mut kernel), Some(&mut user)).ok()?;
        Some((filetime(kernel) + filetime(user), filetime(idle)))
    }
}

pub(crate) fn mem() -> (u64, u64) {
    let m = memory_status();
    (m.ullTotalPhys, m.ullTotalPhys.saturating_sub(m.ullAvailPhys))
}

/// The page file, as `GlobalMemoryStatusEx` reports it: total page-file
/// capacity and its used share, both excluding the physical memory the same
/// structure counts. A machine with no page file reports zero.
pub(crate) fn swap() -> (u64, u64) {
    let m = memory_status();
    let total = m.ullTotalPageFile.saturating_sub(m.ullTotalPhys);
    let avail = m.ullAvailPageFile.saturating_sub(m.ullAvailPhys);
    (total, total.saturating_sub(avail))
}

/// Local fixed drives only, mirroring the Linux rule that excludes removable,
/// optical and network storage from the totals. `DRIVE_FIXED` is the constant 3.
pub(crate) fn disk() -> (u64, u64) {
    let mut total = 0u64;
    let mut used = 0u64;
    unsafe {
        let drives = GetLogicalDrives();
        for i in 0..26 {
            if drives & (1 << i) == 0 {
                continue;
            }
            let root = format!("{}:\\", (b'A' + i as u8) as char);
            let root_wide: Vec<u16> = root.encode_utf16().chain(std::iter::once(0)).collect();
            if GetDriveTypeW(PCWSTR(root_wide.as_ptr())) != 3 {
                continue;
            }
            let (mut free, mut t) = (0u64, 0u64);
            if GetDiskFreeSpaceExW(PCWSTR(root_wide.as_ptr()), Some(&mut free), Some(&mut t), None).is_ok() {
                total = total.saturating_add(t);
                used = used.saturating_add(t.saturating_sub(free));
            }
        }
    }
    (total, used)
}

/// Every interface with its lifetime byte counters, loopback and tunnels
/// already dropped. The `--iface` filter and any name rules are applied by the
/// caller against these names.
pub(crate) fn net() -> Vec<(String, u64, u64)> {
    let mut out = Vec::new();
    unsafe {
        let mut table: *mut MIB_IF_TABLE2 = std::ptr::null_mut();
        if GetIfTable2(&mut table).0 != 0 || table.is_null() {
            return out;
        }
        let num = (*table).NumEntries as usize;
        let rows = (*table).Table.as_ptr();
        for i in 0..num {
            let row = &*rows.add(i);
            if row.Type == IF_TYPE_SOFTWARE_LOOPBACK || row.Type == IF_TYPE_TUNNEL {
                continue;
            }
            let name = utf16_until_nul(&row.Alias);
            out.push((name, row.InOctets, row.OutOctets));
        }
        FreeMibTable(table as *const _);
    }
    out
}

pub(crate) fn conns() -> (u32, u32) {
    unsafe fn tcp_count() -> u32 {
        let mut size = 0u32;
        let _ = GetTcpTable2(None, &mut size, false);
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_TCPTABLE2;
        if GetTcpTable2(Some(table), &mut size, false) == 0 {
            (*table).dwNumEntries
        } else {
            0
        }
    }
    unsafe fn udp_count() -> u32 {
        let mut size = 0u32;
        let _ = GetUdpTable(None, &mut size, false);
        if size == 0 {
            return 0;
        }
        let mut buf = vec![0u8; size as usize];
        let table = buf.as_mut_ptr() as *mut MIB_UDPTABLE;
        if GetUdpTable(Some(table), &mut size, false) == 0 {
            (*table).dwNumEntries
        } else {
            0
        }
    }
    unsafe { (tcp_count(), udp_count()) }
}

pub(crate) fn procs() -> u32 {
    unsafe {
        let snapshot = match CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) {
            Ok(h) => h,
            Err(_) => return 0,
        };
        let mut entry = PROCESSENTRY32W {
            dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
            ..Default::default()
        };
        let mut count = 0u32;
        if Process32FirstW(snapshot, &mut entry).is_ok() {
            loop {
                count += 1;
                if Process32NextW(snapshot, &mut entry).is_err() {
                    break;
                }
            }
        }
        let _ = CloseHandle(snapshot);
        count
    }
}

/// The boot instant as a 100 ns timestamp string. It changes on every reboot,
/// which is what the hub uses `boot_id` for: when the network counters restart
/// at zero it must re-baseline rather than book the difference.
pub(crate) fn boot_id() -> String {
    unsafe {
        let now = filetime(GetSystemTimeAsFileTime());
        let boot = now.saturating_sub(GetTickCount64().saturating_mul(10_000));
        format!("{boot:016x}")
    }
}

/// Windows has no stacked/duplicated interface of the kind Linux sees in
/// bridges and VLANs; those were already dropped by interface type in [`net`].
/// A listed name still counts, and an excluded name still loses, both handled
/// by the caller before this is reached.
pub(crate) fn iface_counted(_name: &str) -> bool {
    true
}

// ---- helpers ---------------------------------------------------------------

fn filetime(ft: FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

fn memory_status() -> MEMORYSTATUSEX {
    unsafe {
        let mut m = MEMORYSTATUSEX {
            dwLength: std::mem::size_of::<MEMORYSTATUSEX>() as u32,
            ..Default::default()
        };
        let _ = GlobalMemoryStatusEx(&mut m);
        m
    }
}

fn os_build() -> u32 {
    registry_string(r"SOFTWARE\Microsoft\Windows NT\CurrentVersion", "CurrentBuildNumber")
        .and_then(|s| s.parse().ok())
        .unwrap_or(0)
}

/// A registry string value under `HKLM`, `None` when the key or value is
/// absent. Only the string types this collector reads (REG_SZ and
/// REG_EXPAND_SZ) are handled; the value type itself is not inspected.
fn registry_string(key: &str, value: &str) -> Option<String> {
    unsafe {
        let key_wide: Vec<u16> = key.encode_utf16().chain(std::iter::once(0)).collect();
        let value_wide: Vec<u16> = value.encode_utf16().chain(std::iter::once(0)).collect();
        let mut hkey = std::mem::zeroed();
        if RegOpenKeyExW(HKEY_LOCAL_MACHINE, PCWSTR(key_wide.as_ptr()), Some(0), KEY_READ, &mut hkey).0 != 0 {
            return None;
        }
        let mut size = 0u32;
        let _ = RegQueryValueExW(hkey, PCWSTR(value_wide.as_ptr()), None, None, None, Some(&mut size));
        if size == 0 {
            let _ = RegCloseKey(hkey);
            return None;
        }
        let mut buf = vec![0u8; size as usize];
        let ok = RegQueryValueExW(
            hkey,
            PCWSTR(value_wide.as_ptr()),
            None,
            None,
            Some(buf.as_mut_ptr()),
            Some(&mut size),
        )
        .0
            == 0;
        let _ = RegCloseKey(hkey);
        if !ok {
            return None;
        }
        let wide: Vec<u16> = buf
            .chunks_exact(2)
            .map(|c| u16::from_le_bytes([c[0], c[1]]))
            .take_while(|&u| u != 0)
            .collect();
        Some(String::from_utf16_lossy(&wide))
    }
}

/// The process-local CPU baseline for [`load`].
fn cpu_usage_now() -> f32 {
    static PREV: OnceLock<Mutex<Option<(u64, u64)>>> = OnceLock::new();
    let Some(now) = cpu_jiffies() else { return 0.0 };
    let mut prev = PREV.get_or_init(|| Mutex::new(None)).lock().unwrap();
    let pct = prev.map_or(0.0, |p| busy_percent(p, now));
    *prev = Some(now);
    pct
}

/// Every unicast IP address the machine holds, loopback and link-local dropped.
fn adapter_addresses() -> Vec<IpAddr> {
    let mut out = Vec::new();
    unsafe {
        let flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST;
        let mut size = 0u32;
        let _ = GetAdaptersAddresses(0, flags, None, None, &mut size);
        if size == 0 {
            return out;
        }
        let mut buf = vec![0u8; size as usize];
        let head = buf.as_mut_ptr() as *mut IP_ADAPTER_ADDRESSES_LH;
        if GetAdaptersAddresses(0, flags, None, Some(head), &mut size) != 0 {
            return out;
        }
        let mut cur = head;
        while !cur.is_null() {
            let mut addr = (*cur).FirstUnicastAddress;
            while !addr.is_null() {
                let sockaddr = (*addr).Address.lpSockaddr;
                let ip = match (*sockaddr).sa_family {
                    AF_INET => {
                        let v4 = &*(sockaddr as *const SOCKADDR_IN);
                        IpAddr::V4(Ipv4Addr::from(u32::from_be(v4.sin_addr.S_un.S_addr)))
                    }
                    AF_INET6 => {
                        let v6 = &*(sockaddr as *const SOCKADDR_IN6);
                        IpAddr::V6(v6.sin6_addr.u.Byte.into())
                    }
                    _ => {
                        addr = (*addr).Next;
                        continue;
                    }
                };
                if !ip.is_loopback() && !ip.is_unspecified() {
                    let link_local = match ip {
                        IpAddr::V4(v4) => v4.is_link_local(),
                        IpAddr::V6(v6) => v6.segments()[0] & 0xffc0 == 0xfe80,
                    };
                    if !link_local {
                        out.push(ip);
                    }
                }
                addr = (*addr).Next;
            }
            cur = (*cur).Next;
        }
    }
    out
}

/// A fixed-size UTF-16 buffer (`[u16; N]`) trimmed at the first NUL.
fn utf16_until_nul(buf: &[u16]) -> String {
    let end = buf.iter().position(|&u| u == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}
