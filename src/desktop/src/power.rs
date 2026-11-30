//! Closes live SSH work when Windows locks the session or suspends.
//!
//! A hidden top-level window (power broadcasts are not delivered to message-only
//! windows) listens for `WM_POWERBROADCAST` / `WM_WTSSESSION_CHANGE`. On lock or
//! suspend it closes terminals, stops tunnels, disconnects observations and
//! emits `power-locked` so the UI can explain what happened.

use crate::state::AppState;

const WM_POWERBROADCAST: u32 = 0x0218;
const WM_WTSSESSION_CHANGE: u32 = 0x02B1;
const PBT_APMSUSPEND: usize = 0x0004;
const WTS_SESSION_LOCK: usize = 0x0007;

/// Maps a Windows message to the reason live sessions must be closed, if any.
pub fn disconnect_reason(msg: u32, wparam: usize) -> Option<&'static str> {
    match (msg, wparam) {
        (WM_POWERBROADCAST, PBT_APMSUSPEND) => Some("suspend"),
        (WM_WTSSESSION_CHANGE, WTS_SESSION_LOCK) => Some("lock"),
        _ => None,
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn disconnect_all_for_power(state: &AppState, reason: &'static str) {
    let teardown_reason = if reason == "suspend" { "system-suspend" } else { "power-locked" };
    state.teardown_all_sessions(teardown_reason);
    state.emit("power-locked", serde_json::json!({ "reason": reason }));
}

#[cfg(windows)]
mod imp {
    use super::{disconnect_all_for_power, disconnect_reason, AppState};
    use std::sync::atomic::{AtomicIsize, Ordering};
    use std::sync::{Arc, Mutex, OnceLock};
    use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, WPARAM};
    use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
    use windows_sys::Win32::System::RemoteDesktop::{
        WTSRegisterSessionNotification, WTSUnRegisterSessionNotification, NOTIFY_FOR_THIS_SESSION,
    };
    use windows_sys::Win32::UI::WindowsAndMessaging::{
        CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW, PostMessageW,
        PostQuitMessage, RegisterClassW, TranslateMessage, MSG, WM_CLOSE, WM_DESTROY, WNDCLASSW,
    };

    static STATE: OnceLock<Mutex<Option<Arc<AppState>>>> = OnceLock::new();

    fn slot() -> &'static Mutex<Option<Arc<AppState>>> {
        STATE.get_or_init(|| Mutex::new(None))
    }

    pub struct PowerWatcher {
        hwnd: Arc<AtomicIsize>,
    }

    unsafe extern "system" fn wnd_proc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        if let Some(reason) = disconnect_reason(msg, wparam) {
            let state = slot().lock().ok().and_then(|g| g.clone());
            if let Some(state) = state {
                if reason == "suspend" {
                    disconnect_all_for_power(&state, reason);
                } else {
                    std::thread::spawn(move || disconnect_all_for_power(&state, reason));
                }
            }
        } else if msg == WM_DESTROY {
            WTSUnRegisterSessionNotification(hwnd);
            PostQuitMessage(0);
        }
        DefWindowProcW(hwnd, msg, wparam, lparam)
    }

    fn run_message_loop(hwnd_out: Arc<AtomicIsize>) {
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
                return;
            }
            WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION);
            hwnd_out.store(hwnd as isize, Ordering::SeqCst);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
    }

    impl PowerWatcher {
        pub fn start(state: Arc<AppState>) -> Self {
            if let Ok(mut guard) = slot().lock() {
                *guard = Some(state);
            }
            let hwnd = Arc::new(AtomicIsize::new(0));
            let thread_hwnd = hwnd.clone();
            let _ = std::thread::Builder::new()
                .name("sshbay-power-watcher".into())
                .spawn(move || run_message_loop(thread_hwnd));
            Self { hwnd }
        }

        pub fn stop(&self) {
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
        pub fn start(_state: Arc<AppState>) -> Self {
            Self
        }

        pub fn stop(&self) {}
    }
}

pub use imp::PowerWatcher;

#[cfg(test)]
mod tests {
    use super::disconnect_reason;

    #[test]
    fn suspend_and_lock_disconnect() {
        assert_eq!(disconnect_reason(0x0218, 0x0004), Some("suspend"));
        assert_eq!(disconnect_reason(0x02B1, 0x0007), Some("lock"));
    }

    #[test]
    fn resume_unlock_and_other_messages_are_ignored() {
        assert_eq!(disconnect_reason(0x0218, 0x0007), None);
        assert_eq!(disconnect_reason(0x0218, 0x0012), None);
        assert_eq!(disconnect_reason(0x02B1, 0x0008), None);
        assert_eq!(disconnect_reason(0x0001, 0x0004), None);
    }
}
