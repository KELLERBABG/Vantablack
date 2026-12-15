use super::*;
use std::os::unix::io::FromRawFd;

/// A4 — Android Dynamic Performance Framework hint (API 33+), best effort.
///
/// ADPF wants the actual work duration per pump iteration so the platform can
/// raise the CPU frequency ahead of a burst instead of after it. The symbols are
/// looked up at runtime: a device below API 33 has no `libandroid` session API,
/// and that must not break the pump.
mod adpf {
    use std::ffi::{c_char, c_void, CString};
    use std::sync::atomic::{AtomicPtr, Ordering};
    use std::sync::OnceLock;

    static SESSION: AtomicPtr<c_void> = AtomicPtr::new(std::ptr::null_mut());

    type GetManager = unsafe extern "C" fn() -> *mut c_void;
    type CreateSession = unsafe extern "C" fn(*mut c_void, *const i32, usize) -> *mut c_void;
    type ReportWork = unsafe extern "C" fn(*mut c_void, i64) -> i32;

    struct Api {
        manager: *mut c_void,
        create: CreateSession,
        report: ReportWork,
    }
    unsafe impl Send for Api {}
    unsafe impl Sync for Api {}

    fn api() -> Option<&'static Api> {
        static API: OnceLock<Option<Api>> = OnceLock::new();
        API.get_or_init(|| unsafe {
            let name = CString::new("libandroid.so").ok()?;
            let lib = libc::dlopen(name.as_ptr(), libc::RTLD_NOW);
            if lib.is_null() {
                return None;
            }
            let get_manager: GetManager = std::mem::transmute(libc::dlsym(
                lib,
                b"APerformanceHint_getManager\0".as_ptr() as *const c_char,
            ));
            let create: CreateSession = std::mem::transmute(libc::dlsym(
                lib,
                b"APerformanceHint_createSession\0".as_ptr() as *const c_char,
            ));
            let report: ReportWork = std::mem::transmute(libc::dlsym(
                lib,
                b"APerformanceHint_reportActualWorkDuration\0".as_ptr() as *const c_char,
            ));
            let manager = get_manager();
            if manager.is_null() {
                return None;
            }
            Some(Api {
                manager,
                create,
                report,
            })
        })
        .as_ref()
    }

    /// Bind the current thread to a hint session, once.
    pub fn attach() {
        if !SESSION.load(Ordering::Acquire).is_null() {
            return;
        }
        let Some(api) = api() else { return };
        let tid = unsafe { libc::gettid() };
        unsafe {
            let session = (api.create)(api.manager, &tid as *const i32, 1);
            if !session.is_null() {
                SESSION.store(session, Ordering::Release);
            }
        }
    }

    /// Report how long the last pump iteration took.
    pub fn report(nanos: i64) {
        let session = SESSION.load(Ordering::Acquire);
        if session.is_null() || nanos <= 0 {
            return;
        }
        if let Some(api) = api() {
            unsafe {
                (api.report)(session, nanos);
            }
        }
    }
}

/// A5 — before the commit, the staged candidate is validated by the first
/// frame that arrives on it. That frame is the reply to the probe sent by
/// `stageSocket`; the session itself never moves, so promoting a working path
/// cannot reorder or replay user data. The probe reply is consumed here and
/// only this one probe can be waiting: nothing else is sent on a staged socket
/// before the commit.
pub(super) fn validate_candidate(core: &mut AndroidCore) {
    if let Some(candidate) = core.pending_sock.lock().clone() {
        let _ = candidate.set_read_timeout(Some(Duration::from_millis(1)));
        let mut probe = [0u8; 2048];
        if let Ok((n, _)) = candidate.recv_from(&mut probe) {
            if n >= MIN_FRAME_SIZE {
                core.handover_validated.store(true, Ordering::Release);
                core.handover.lock().commit();
                alog!("handover: candidate path validated ({} B frame)", n);
            }
        }
    }
}

/// Configure the pump thread once: best-effort priority bump plus an ADPF hint
/// session so the scheduler sees the real work duration.
pub(super) fn configure_pump_thread() {
    static PRIORITY: std::sync::Once = std::sync::Once::new();
    PRIORITY.call_once(|| {
        let rc = unsafe { libc::setpriority(libc::PRIO_PROCESS, 0, -8) };
        if rc == 0 {
            alog!("pump: nice -8 applied; epoll + eventfd readiness active");
        } else {
            alog!(
                "pump: nice -8 refused ({}), default priority kept",
                std::io::Error::last_os_error()
            );
        }
        adpf::attach();
    });
}

pub(super) fn report_pump_work(nanos: i64) {
    adpf::report(nanos);
}

/// A5 — stage a candidate socket without touching the live one.
///
/// Kotlin creates and protects a second UDP socket, detaches its fd and passes
/// it here. Ownership of the fd moves into the core; the primary socket keeps
/// carrying traffic until [`commit_handover`]. A probe is sent immediately so
/// the hub's reply lands on the candidate and proves the new path.
pub(super) fn stage_candidate(core: &mut AndroidCore, fd: i32) -> bool {
    if fd < 0 || core.sock.is_none() {
        return false;
    }
    if core.pending_sock.lock().is_some() {
        return false; // one candidate at a time: two callbacks cannot half-swap
    }
    let sock = unsafe { UdpSocket::from_raw_fd(fd) };
    let _ = sock.set_read_timeout(Some(Duration::from_millis(250)));
    let candidate = Arc::new(sock);
    core.handover_validated.store(false, Ordering::Release);
    core.handover.lock().begin(None, std::time::Instant::now());
    *core.pending_sock.lock() = Some(Arc::clone(&candidate));

    let now = std::time::Instant::now();
    if let (Some(hub), Some(session_key), Some(wire)) = (
        core.hub_addr,
        *core.session_key.lock(),
        core.state.pmtu_validation_probe(now),
    ) {
        let session_hash = *core.session_hash.lock();
        let frame = super::pump::seal_hub_tunnel_frame(core, session_key, session_hash, &wire);
        if let Err(e) = candidate.send_to(&frame, hub) {
            alog!("handover: candidate probe failed to send: {}", e);
        }
    }
    alog!("handover: candidate staged, primary still live");
    true
}

/// A5 — promote the candidate. The old socket closes when its last `Arc` drops.
pub(super) fn commit_handover(core: &mut AndroidCore) -> bool {
    let Some(candidate) = core.pending_sock.lock().take() else {
        return false;
    };
    core.sock = Some(candidate);
    core.handover.lock().commit();
    core.handover_validated.store(false, Ordering::Release);
    HANDOVER_COUNT.fetch_add(1, Ordering::Relaxed);
    alog!("handover: candidate promoted, old socket released");
    true
}

/// A5 — drop the candidate. The primary socket was never replaced.
pub(super) fn rollback_handover(core: &mut AndroidCore) -> bool {
    let had_candidate = core.pending_sock.lock().take().is_some();
    let rolled_back = core.handover.lock().rollback();
    core.handover_validated.store(false, Ordering::Release);
    if had_candidate {
        alog!("handover: candidate rolled back, primary unchanged");
    }
    had_candidate && rolled_back
}
