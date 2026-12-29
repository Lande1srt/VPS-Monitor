//! Windows service hosting: a `ServiceMain` registered with the SCM, so
//! `sc create` runs the agent as a proper service and Windows restarts it
//! according to the recovery settings `install-agent.ps1` applies. The work
//! itself is [`crate::run`]; this module only bridges the SCM to it.
//!
//! The configuration lives in `agent.env` next to the executable (or at
//! `PROBE_ENV`), which `main` loads into the environment before entering the
//! dispatcher. The callback re-reads it through [`crate::parse_args`], so the
//! arguments are exactly those of a foreground run.

use std::sync::atomic::{AtomicBool, Ordering};

use windows::core::PWSTR;
use windows::Win32::System::Services::{
    RegisterServiceCtrlHandlerW, SetServiceStatus, StartServiceCtrlDispatcherW,
    SERVICE_ACCEPT_SHUTDOWN, SERVICE_ACCEPT_STOP, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE,
    SERVICE_STATUS_HANDLE, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS,
};

const SERVICE_NAME: &str = "probe-agent";

/// Set by the control handler when the SCM asks the service to stop; the
/// reporting loop checks it between sessions and returns, which is what turns
/// the service's state to stopped without killing a report mid-write.
static STOPPED: AtomicBool = AtomicBool::new(false);

/// Whether the service has been asked to stop.
pub(crate) fn stopped() -> bool {
    STOPPED.load(Ordering::SeqCst)
}

/// Registers with the SCM and blocks until the service stops. The binary is
/// started with `--service` (see `sc create` in `install-agent.ps1`), which
/// routes here from `main`.
pub fn run() -> anyhow::Result<()> {
    unsafe {
        let mut name = wide(SERVICE_NAME);
        let table = [
            SERVICE_TABLE_ENTRYW {
                lpServiceName: PWSTR(name.as_mut_ptr()),
                lpServiceProc: Some(service_main),
            },
            SERVICE_TABLE_ENTRYW { lpServiceName: PWSTR::null(), lpServiceProc: None },
        ];
        StartServiceCtrlDispatcherW(table.as_ptr())?;
    }
    Ok(())
}

/// The SCM calls this on a thread of its own once the dispatcher connects.
unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows::core::PWSTR) {
    let args = match crate::parse_args() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("probe-agent: {e:#}");
            return;
        }
    };
    let mut name = wide(SERVICE_NAME);
    let handle = match RegisterServiceCtrlHandlerW(PWSTR(name.as_mut_ptr()), Some(handler)) {
        Ok(h) => h,
        Err(_) => return,
    };
    report(handle, SERVICE_START_PENDING);
    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(r) => r,
        Err(e) => {
            eprintln!("probe-agent: {e}");
            report(handle, SERVICE_STOPPED);
            return;
        }
    };
    report(handle, SERVICE_RUNNING);
    if let Err(e) = runtime.block_on(crate::run(args)) {
        eprintln!("probe-agent: {e:#}");
    }
    report(handle, SERVICE_STOPPED);
}

/// The control handler: a stop or shutdown request sets the flag the reporting
/// loop reads, and the service finishes the session it is on.
unsafe extern "system" fn handler(control: u32) {
    match control {
        SERVICE_CONTROL_STOP | SERVICE_CONTROL_SHUTDOWN => STOPPED.store(true, Ordering::SeqCst),
        _ => {}
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: SERVICE_STATUS_CURRENT_STATE) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN,
        dwWin32ExitCode: 0,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: 0,
        dwWaitHint: 0,
    };
    unsafe {
        let _ = SetServiceStatus(handle, &status);
    }
}

/// A NUL-terminated UTF-16 copy of a service name.
fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}
