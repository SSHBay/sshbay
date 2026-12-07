//! Closes live SSH work and fails closed on local automation/MCP sessions when Windows locks,
//! suspends, switches sessions, logs off, or ends the session.
//!
//! Resume events (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`) NEVER unlock local automation
//! on their own; unlock requires an explicit unlock/connect event verified via
//! `WTSQuerySessionInformationW(WTSSessionInfoEx)` (`Level == 1`, `SessionState == WTSActive`,
//! `SessionFlags == WTS_SESSIONSTATE_UNLOCK`) with epoch-ordered race protection.

use crate::state::AppState;

const WM_ENDSESSION: u32 = 0x0016;
const WM_POWERBROADCAST: u32 = 0x0218;
const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
const PBT_APMSUSPEND: usize = 0x0004;
const PBT_APMRESUMESUSPEND: usize = 0x0007;
const PBT_APMRESUMEAUTOMATIC: usize = 0x0012;
const WTS_CONSOLE_CONNECT: usize = 0x0001;
const WTS_CONSOLE_DISCONNECT: usize = 0x0002;
const WTS_REMOTE_CONNECT: usize = 0x0003;
const WTS_REMOTE_DISCONNECT: usize = 0x0004;
const WTS_SESSION_LOGOFF: usize = 0x0006;
const WTS_SESSION_LOCK: usize = 0x0007;
const WTS_SESSION_UNLOCK: usize = 0x0008;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PowerAction {
    LockAndDisconnect(&'static str),
    VerifyUnlock(&'static str),
    Ignore,
}

/// Classifies a Windows power or WTS session message into its fail-closed security action.
/// `PBT_APMRESUMEAUTOMATIC` and `PBT_APMRESUMESUSPEND` intentionally return `Ignore`.
pub fn classify_power_message(msg: u32, wparam: usize) -> PowerAction {
    match (msg, wparam) {
        (WM_ENDSESSION, w) if w != 0 => PowerAction::LockAndDisconnect("endsession"),
        (WM_POWERBROADCAST, PBT_APMSUSPEND) => PowerAction::LockAndDisconnect("suspend"),
        (WM_POWERBROADCAST, PBT_APMRESUMESUSPEND | PBT_APMRESUMEAUTOMATIC) => PowerAction::Ignore,
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) => PowerAction::LockAndDisconnect("lock"),
        (WM_WTSSESSION_CHANGE, WTS_CONSOLE_DISCONNECT) => PowerAction::LockAndDisconnect("console-disconnect"),
        (WM_WTSSESSION_CHANGE, WTS_REMOTE_DISCONNECT) => PowerAction::LockAndDisconnect("remote-disconnect"),
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOGOFF) => PowerAction::LockAndDisconnect("logoff"),
        (WM_WTSSESSION_CHANGE, WTS_SESSION_UNLOCK) => PowerAction::VerifyUnlock("unlock"),
        (WM_WTSSESSION_CHANGE, WTS_CONSOLE_CONNECT) => PowerAction::VerifyUnlock("console-connect"),
        (WM_WTSSESSION_CHANGE, WTS_REMOTE_CONNECT) => PowerAction::VerifyUnlock("remote-connect"),
        _ => PowerAction::Ignore,
    }
}

/// Maps a Windows message to the reason live sessions must be closed, if any.
pub fn disconnect_reason(msg: u32, wparam: usize) -> Option<&'static str> {
    match classify_power_message(msg, wparam) {
        PowerAction::LockAndDisconnect(reason) => Some(reason),
        PowerAction::VerifyUnlock(_) | PowerAction::Ignore => None,
    }
}

/// Applies a classified power/session action to `AppState` with epoch-ordered unlock verification.
pub fn apply_power_action_with_probe(state: &AppState, action: PowerAction, probe_unlocked: impl FnOnce() -> bool) {
    match action {
        PowerAction::LockAndDisconnect(reason) => {
            state.automation.invalidate_lifecycle(Some(state), reason, true);
            disconnect_all_for_power(state, reason);
        }
        PowerAction::VerifyUnlock(_) => {
            let epoch_before = state.automation.lifecycle_epoch();
            let unlocked = probe_unlocked();
            state
                .automation
                .mark_workstation_unlocked_if_epoch(unlocked, epoch_before);
        }
        PowerAction::Ignore => {}
    }
}

fn disconnect_all_for_power(state: &AppState, reason: &'static str) {
    let teardown_reason = if reason == "suspend" { "system-suspend" } else { "power-locked" };
    state.teardown_all_sessions(teardown_reason);
    state.emit("power-locked", serde_json::json!({ "reason": reason }));
}

/// Queries Windows WTS `WTSSessionInfoEx` to verify that `Level == 1`, `SessionState == WTSActive`,
/// and `SessionFlags == WTS_SESSIONSTATE_UNLOCK`. Fails closed (`false`) on any error, unknown
/// level, disconnected session, or locked state.
#[cfg(windows)]
pub fn is_workstation_unlocked() -> bool {
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSActive, WTSFreeMemory, WTSQuerySessionInformationW, WTSSessionInfoEx, WTSINFOEXW,
        WTS_CURRENT_SERVER_HANDLE, WTS_CURRENT_SESSION, WTS_SESSIONSTATE_UNLOCK,
    };

    let mut buf: *mut u16 = std::ptr::null_mut();
    let mut bytes: u32 = 0;
    let ok = unsafe {
        WTSQuerySessionInformationW(
            WTS_CURRENT_SERVER_HANDLE,
            WTS_CURRENT_SESSION,
            WTSSessionInfoEx,
            &mut buf,
            &mut bytes,
        )
    };
    if ok == 0 || buf.is_null() || (bytes as usize) < std::mem::size_of::<WTSINFOEXW>() {
        if !buf.is_null() {
            unsafe { WTSFreeMemory(buf.cast()) };
        }
        return false;
    }
    let unlocked = unsafe {
        let info = &*(buf as *const WTSINFOEXW);
        if info.Level != 1 {
            false
        } else {
            let l1 = info.Data.WTSInfoExLevel1;
            l1.SessionState == WTSActive && l1.SessionFlags == WTS_SESSIONSTATE_UNLOCK as i32
        }
    };
    unsafe { WTSFreeMemory(buf.cast()) };
    unlocked
}

#[cfg(not(windows))]
pub fn is_workstation_unlocked() -> bool {
    true
}

#[cfg(windows)]
mod imp {
    use super::{
        classify_power_message, disconnect_all_for_power, is_workstation_unlocked, AppState,
        PowerAction,
    };
    use std::sync::atomic::{AtomicBool, AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW, GetMessageW,
        PostMessageW, PostQuitMessage, RegisterClassW, TranslateMessage, MSG, WM_CLOSE,
        WM_DESTROY, WNDCLASSW,
    };

    static STATE: OnceLock<Mutex<Option<Arc<AppState>>>> = OnceLock::new();

    fn slot() -> &'static Mutex<Option<Arc<AppState>>> {
        STATE.get_or_init(|| Mutex::new(None))
    }

    pub struct PowerWatcher {
        hwnd: Arc<AtomicIsize>,
        stop_requested: Arc<AtomicBool>,
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        let action = classify_power_message(msg, wparam);
        match action {
            PowerAction::LockAndDisconnect(reason) => {
                let state = slot().lock().ok().and_then(|g| g.clone());
                if let Some(state) = state {
                    // Fail closed immediately on the window thread before any detached teardown.
                    let epoch = state.automation.lock_and_bump_epoch(reason);
                    if reason == "suspend" || reason == "endsession" {
                        state.extensions.notify_automation_lifecycle_invalidated(
                            state.extension_context(),
                            reason,
                            epoch,
                        );
                        disconnect_all_for_power(&state, reason);
                    } else {
                        std::thread::spawn(move || {
                            state.extensions.notify_automation_lifecycle_invalidated(
                                state.extension_context(),
                                reason,
                                epoch,
                            );
                            disconnect_all_for_power(&state, reason);
                        });
                    }
                }
            }
            PowerAction::VerifyUnlock(_) => {
                let state = slot().lock().ok().and_then(|g| g.clone());
                if let Some(state) = state {
                    let epoch_before = state.automation.lifecycle_epoch();
                    std::thread::spawn(move || {
                        let unlocked = is_workstation_unlocked();
                        state
                            .automation
                            .mark_workstation_unlocked_if_epoch(unlocked, epoch_before);
                    });
                }
            }
            PowerAction::Ignore => {
                if msg == WM_DESTROY {
                    WTSUnRegisterSessionNotification(hwnd);
                    PostQuitMessage(0);
                }
            }
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    fn run_message_loop(
        hwnd_out: Arc<AtomicIsize>,
        stop_requested: Arc<AtomicBool>,
        ready_tx: std::sync::mpsc::SyncSender<bool>,
    ) {
        let class_name: Vec<u16> = "SSHBayPowerWatcher\0".encode_utf16().collect();
        unsafe {
            let mut class: WNDCLASSW = std::mem::zeroed();
            class.lpfnWndProc = Some(wnd_proc);
            class.hInstance = GetModuleHandleW(std::ptr::null());
            class.lpszClassName = class_name.as_ptr();
            RegisterClassW(&class);
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                class.hInstance,
                std::ptr::null(),
            );
            if hwnd.is_null() {
                if let Some(state) = slot().lock().ok().and_then(|g| g.clone()) {
                    state.automation.mark_watcher_failed(Some(&state), "Could not create Windows session watcher window.");
                }
                let _ = ready_tx.send(false);
                return;
            }
            if stop_requested.load(Ordering::SeqCst) {
                DestroyWindow(hwnd);
                let _ = ready_tx.send(false);
                return;
            }
            let registered = WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) != 0;
            if !registered {
                eprintln!("[power] WTSRegisterSessionNotification failed; keeping local automation locked.");
                if let Some(state) = slot().lock().ok().and_then(|g| g.clone()) {
                    state.automation.mark_watcher_failed(Some(&state), "WTSRegisterSessionNotification failed.");
                }
            }
            hwnd_out.store(hwnd as isize, Ordering::SeqCst);
            let _ = ready_tx.send(registered);
            if stop_requested.load(Ordering::SeqCst) {
                PostMessageW(hwnd, WM_CLOSE, 0, 0);
            }
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    impl PowerWatcher {
        pub fn start(state: Arc<AppState>) -> (Self, std::sync::mpsc::Receiver<bool>) {
            if let Ok(mut guard) = slot().lock() {
                *guard = Some(state);
            }
            let hwnd = Arc::new(AtomicIsize::new(0));
            let stop_requested = Arc::new(AtomicBool::new(false));
            let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel::<bool>(1);
            let thread_hwnd = hwnd.clone();
            let thread_stop = stop_requested.clone();
            if std::thread::Builder::new()
                .name("sshbay-power-watcher".into())
                .spawn(move || run_message_loop(thread_hwnd, thread_stop, ready_tx))
                .is_err()
            {
                if let Some(st) = slot().lock().ok().and_then(|g| g.clone()) {
                    st.automation.mark_watcher_failed(Some(&st), "Could not spawn Windows session watcher thread.");
                }
            }
            (Self { hwnd, stop_requested }, ready_rx)
        }

        pub fn stop(&self) {
            self.stop_requested.store(true, Ordering::SeqCst);
            if let Ok(mut guard) = slot().lock() {
                *guard = None;
            }
            let hwnd = self.hwnd.swap(0, Ordering::SeqCst);
            if hwnd != 0 {
                unsafe { PostMessageW(hwnd as HWND, WM_CLOSE, 0, 0) };
            }
        }
    }
}

#[cfg(not(windows))]
mod imp {
    use super::AppState;
    use std::sync::Arc;

    pub struct PowerWatcher;

    impl PowerWatcher {
        pub fn start(_state: Arc<AppState>) -> (Self, std::sync::mpsc::Receiver<bool>) {
            let (tx, rx) = std::sync::mpsc::sync_channel(1);
            let _ = tx.send(true);
            (Self, rx)
        }
        pub fn stop(&self) {}
    }
}

pub use imp::PowerWatcher;

#[cfg(test)]
mod tests {
    use super::{classify_power_message, disconnect_reason, PowerAction};

    #[test]
    fn suspend_lock_disconnect_logoff_and_endsession_fail_closed() {
        assert_eq!(disconnect_reason(0x0016, 1), Some("endsession"));
        assert_eq!(disconnect_reason(0x0016, 0), None);
        assert_eq!(disconnect_reason(0x0218, 0x0004), Some("suspend"));
        assert_eq!(disconnect_reason(0x02B1, 0x0007), Some("lock"));
        assert_eq!(disconnect_reason(0x02B1, 0x0002), Some("console-disconnect"));
        assert_eq!(disconnect_reason(0x02B1, 0x0004), Some("remote-disconnect"));
        assert_eq!(disconnect_reason(0x02B1, 0x0006), Some("logoff"));
    }

    #[test]
    fn resume_events_never_unlock_and_unlock_requires_verification() {
        assert_eq!(classify_power_message(0x0218, 0x0007), PowerAction::Ignore);
        assert_eq!(classify_power_message(0x0218, 0x0012), PowerAction::Ignore);
        assert_eq!(classify_power_message(0x02B1, 0x0008), PowerAction::VerifyUnlock("unlock"));
        assert_eq!(classify_power_message(0x02B1, 0x0001), PowerAction::VerifyUnlock("console-connect"));
        assert_eq!(classify_power_message(0x02B1, 0x0003), PowerAction::VerifyUnlock("remote-connect"));
        assert_eq!(disconnect_reason(0x0001, 0x0004), None);
    }
}
