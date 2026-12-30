//! Windows idle time, screen availability and display keepawake requests.

use std::sync::Arc;

use super::IdleSource;

const VK_F13: u32 = 0x7C;
const VK_F24: u32 = 0x87;
const LLKHF_INJECTED: u32 = 0x10;
const IGNORED_TICK_MATCH_WINDOW_MS: u32 = 1000;

fn is_ignored_synthetic_key(vk_code: u32, flags: u32) -> bool {
    (flags & LLKHF_INJECTED) != 0 && (VK_F13..=VK_F24).contains(&vk_code)
}

fn effective_last_input_tick(
    kernel_tick: u32,
    last_real: Option<u32>,
    last_ignored: Option<u32>,
    match_window_ms: u32,
) -> (u32, bool) {
    if let (Some(real), Some(ignored)) = (last_real, last_ignored) {
        if (kernel_tick.wrapping_sub(ignored) as i32).unsigned_abs() <= match_window_ms {
            return (real, false);
        }
    }
    // Trust Windows for input the hooks missed, including touch and elevated windows.
    (kernel_tick, true)
}

fn elapsed_idle_secs(now_tick: u32, last_input_tick: u32) -> u64 {
    // A hook timestamp can lead GetTickCount by a few ms. Signed deltas wrap
    // after 24.8 days, well beyond the 5-minute idle and 45-minute viewing limits.
    let delta = now_tick.wrapping_sub(last_input_tick) as i32;
    if delta <= 0 {
        0
    } else {
        (delta as u32 / 1000) as u64
    }
}

fn kernel_last_input_tick() -> Option<u32> {
    use winapi::um::winuser::{GetLastInputInfo, LASTINPUTINFO};

    let mut info = LASTINPUTINFO {
        cbSize: std::mem::size_of::<LASTINPUTINFO>() as u32,
        dwTime: 0,
    };
    // SAFETY: info is writable and cbSize describes the entire structure.
    (unsafe { GetLastInputInfo(&mut info) } != 0).then_some(info.dwTime)
}

/// 返回 Windows 的来源。
pub(super) fn detect() -> Arc<dyn IdleSource> {
    Arc::new(WindowsIdle)
}

struct WindowsIdle;

impl IdleSource for WindowsIdle {
    fn idle_secs(&self) -> u64 {
        extern "system" {
            fn GetTickCount() -> u32;
        }
        screen_state::ensure_watcher();
        let Some(kernel_tick) = kernel_last_input_tick() else {
            return 0;
        };
        let (effective_tick, should_sync) = effective_last_input_tick(
            kernel_tick,
            screen_state::last_real_input(),
            screen_state::last_ignored_injected(),
            IGNORED_TICK_MATCH_WINDOW_MS,
        );
        if should_sync {
            screen_state::sync_real_input(kernel_tick);
        }
        // SAFETY: GetTickCount has no preconditions.
        let now = unsafe { GetTickCount() };
        elapsed_idle_secs(now, effective_tick)
    }

    /// 息屏与锁屏来自常驻消息窗口线程接收的系统通知
    /// （`GUID_CONSOLE_DISPLAY_STATE` 电源通知 + WTS 会话锁通知），首次调用时
    /// 惰性启动该线程；屏保用 `SPI_GETSCREENSAVERRUNNING` 即时轮询。
    /// 通知注册失败只降级（恒返 false = 回到今天的行为），不影响其它功能。
    fn screen_unavailable(&self) -> bool {
        screen_state::ensure_watcher();
        screen_state::display_off()
            || screen_state::session_locked()
            || screen_state::screensaver_running()
    }

    /// CallNtPowerInformation(SystemExecutionState) 读系统聚合执行态,
    /// 普通权限可用(不需要 powercfg /requests 的管理员位)。ES_DISPLAY_REQUIRED
    /// 位 = 有进程正在申请显示防睡。
    fn display_keepawake_active(&self) -> bool {
        use winapi::um::powerbase::CallNtPowerInformation;
        use winapi::um::winnt::SystemExecutionState;
        const ES_DISPLAY_REQUIRED: u32 = 0x0000_0002;
        let mut state: u32 = 0;
        let rc = unsafe {
            CallNtPowerInformation(
                SystemExecutionState,
                std::ptr::null_mut(),
                0,
                &mut state as *mut u32 as *mut _,
                std::mem::size_of::<u32>() as u32,
            )
        };
        rc == 0 && (state & ES_DISPLAY_REQUIRED) != 0
    }
}

/// One message loop services both screen notifications and low-level input hooks.
mod screen_state {
    use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
    use std::sync::Once;

    use winapi::shared::guiddef::{IsEqualGUID, GUID};
    use winapi::shared::minwindef::{HINSTANCE, LPARAM, LRESULT, UINT, WPARAM};
    use winapi::shared::windef::HWND;
    use winapi::um::libloaderapi::GetModuleHandleW;
    use winapi::um::winuser::{
        CallNextHookEx, CreateWindowExW, DefWindowProcW, DispatchMessageW, GetMessageW,
        RegisterClassW, RegisterPowerSettingNotification, SetWindowsHookExW, SystemParametersInfoW,
        TranslateMessage, UnhookWindowsHookEx, DEVICE_NOTIFY_WINDOW_HANDLE, KBDLLHOOKSTRUCT, MSG,
        MSLLHOOKSTRUCT, PBT_POWERSETTINGCHANGE, POWERBROADCAST_SETTING, SPI_GETSCREENSAVERRUNNING,
        WH_KEYBOARD_LL, WH_MOUSE_LL, WM_POWERBROADCAST, WNDCLASSW,
    };

    /// 显示器电源状态通知的 GUID（winapi 0.3 未导出，值是稳定 ABI）：
    /// GUID_CONSOLE_DISPLAY_STATE = 6FE69556-704A-47A0-8F24-C28D936FDA47
    const GUID_CONSOLE_DISPLAY_STATE: GUID = GUID {
        Data1: 0x6fe6_9556,
        Data2: 0x704a,
        Data3: 0x47a0,
        Data4: [0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47],
    };
    /// 会话变更消息与锁/解锁事件码（WinUser.h，稳定 ABI）。
    const WM_WTSSESSION_CHANGE: UINT = 0x02B1;
    const WTS_SESSION_LOCK: WPARAM = 0x7;
    const WTS_SESSION_UNLOCK: WPARAM = 0x8;
    /// WTSRegisterSessionNotification 的 dwFlags：只关心本会话。
    const NOTIFY_FOR_THIS_SESSION: u32 = 0;

    static DISPLAY_OFF: AtomicBool = AtomicBool::new(false);
    static SESSION_LOCKED: AtomicBool = AtomicBool::new(false);
    static WATCHER: Once = Once::new();
    static HAS_REAL_INPUT: AtomicBool = AtomicBool::new(false);
    static LAST_REAL_INPUT_TICK: AtomicU32 = AtomicU32::new(0);
    static HAS_IGNORED_INJECTED: AtomicBool = AtomicBool::new(false);
    static LAST_IGNORED_INJECTED_TICK: AtomicU32 = AtomicU32::new(0);

    fn record_real_input(tick: u32) {
        LAST_REAL_INPUT_TICK.store(tick, Ordering::Relaxed);
        HAS_REAL_INPUT.store(true, Ordering::Release);
    }

    fn record_ignored_injected(tick: u32) {
        LAST_IGNORED_INJECTED_TICK.store(tick, Ordering::Relaxed);
        HAS_IGNORED_INJECTED.store(true, Ordering::Release);
    }

    pub fn last_real_input() -> Option<u32> {
        HAS_REAL_INPUT
            .load(Ordering::Acquire)
            .then(|| LAST_REAL_INPUT_TICK.load(Ordering::Relaxed))
    }

    pub fn last_ignored_injected() -> Option<u32> {
        HAS_IGNORED_INJECTED
            .load(Ordering::Acquire)
            .then(|| LAST_IGNORED_INJECTED_TICK.load(Ordering::Relaxed))
    }

    pub fn sync_real_input(tick: u32) {
        // A hook may have advanced the tick since GetLastInputInfo or may
        // advance it during this update. Give the hook priority in both cases.
        let last = last_real_input();
        if last.is_some_and(|prev| tick.wrapping_sub(prev) as i32 <= 0) {
            return;
        }
        if LAST_REAL_INPUT_TICK
            .compare_exchange(
                last.unwrap_or(0),
                tick,
                Ordering::Relaxed,
                Ordering::Relaxed,
            )
            .is_ok()
        {
            HAS_REAL_INPUT.store(true, Ordering::Release);
        }
    }

    pub fn display_off() -> bool {
        DISPLAY_OFF.load(Ordering::Relaxed)
    }

    pub fn session_locked() -> bool {
        SESSION_LOCKED.load(Ordering::Relaxed)
    }

    /// 屏保是否正在运行（即时查询，无需通知）。
    pub fn screensaver_running() -> bool {
        let mut running: i32 = 0;
        // SAFETY: Win32 公开 API，SPI_GETSCREENSAVERRUNNING 写入一个 BOOL。
        let ok = unsafe {
            SystemParametersInfoW(
                SPI_GETSCREENSAVERRUNNING,
                0,
                &mut running as *mut i32 as *mut _,
                0,
            )
        };
        ok != 0 && running != 0
    }

    /// 惰性启动通知线程（进程生命周期内常驻，无需回收）。
    pub fn ensure_watcher() {
        WATCHER.call_once(|| {
            std::thread::Builder::new()
                .name("screen-state-watcher".into())
                .spawn(run_message_window)
                .map(|_| ())
                .unwrap_or_else(|e| log::warn!("屏幕状态监听线程启动失败: {e}"));
        });
    }

    fn run_message_window() {
        if last_real_input().is_none() {
            if let Some(tick) = super::kernel_last_input_tick() {
                sync_real_input(tick);
            }
        }

        // SAFETY: The callbacks live for the process lifetime. This thread pumps
        // their messages until the loop exits and removes each installed hook.
        unsafe {
            let hinstance = GetModuleHandleW(std::ptr::null());
            let hwnd = create_message_window(hinstance);
            let keyboard =
                SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), hinstance, 0);
            let mouse = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), hinstance, 0);
            if keyboard.is_null() {
                log::warn!("Screen state watcher could not install the keyboard hook");
            }
            if mouse.is_null() {
                log::warn!("Screen state watcher could not install the mouse hook");
            }
            if hwnd.is_null() && keyboard.is_null() && mouse.is_null() {
                return;
            }

            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
            if !keyboard.is_null() {
                UnhookWindowsHookEx(keyboard);
            }
            if !mouse.is_null() {
                UnhookWindowsHookEx(mouse);
            }
        }
    }

    unsafe extern "system" fn keyboard_hook_proc(
        n_code: i32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT {
        let event = l_param as *const KBDLLHOOKSTRUCT;
        if n_code >= 0 && !event.is_null() {
            // SAFETY: Windows supplies the event for the duration of this callback.
            let k = &*event;
            if super::is_ignored_synthetic_key(k.vkCode, k.flags) {
                record_ignored_injected(k.time);
            } else {
                record_real_input(k.time);
            }
        }
        CallNextHookEx(std::ptr::null_mut(), n_code, w_param, l_param)
    }

    unsafe extern "system" fn mouse_hook_proc(
        n_code: i32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT {
        let event = l_param as *const MSLLHOOKSTRUCT;
        if n_code >= 0 && !event.is_null() {
            // Injected mouse input also counts, including remote desktop control.
            record_real_input((*event).time);
        }
        CallNextHookEx(std::ptr::null_mut(), n_code, w_param, l_param)
    }

    fn create_message_window(hinstance: HINSTANCE) -> HWND {
        // WTSRegisterSessionNotification 在 wtsapi32.dll——winapi 的 wtsapi32
        // feature 未导出此函数，手动声明（稳定导出符号）。
        #[link(name = "wtsapi32")]
        extern "system" {
            fn WTSRegisterSessionNotification(hwnd: HWND, dw_flags: u32) -> i32;
        }
        // HWND_MESSAGE = -3：message-only window 的父句柄哨兵值。
        const HWND_MESSAGE: HWND = -3isize as HWND;

        let class_name: Vec<u16> = "hindsight_screen_state\0".encode_utf16().collect();
        // SAFETY: The name pointers are valid through window creation and
        // wndproc runs on this thread for the lifetime of the window.
        unsafe {
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: hinstance,
                lpszClassName: class_name.as_ptr(),
                ..std::mem::zeroed()
            };
            if RegisterClassW(&wc) == 0 {
                log::warn!("屏幕状态监听: RegisterClassW 失败");
                return std::ptr::null_mut();
            }
            let hwnd = CreateWindowExW(
                0,
                class_name.as_ptr(),
                class_name.as_ptr(),
                0,
                0,
                0,
                0,
                0,
                HWND_MESSAGE,
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null_mut(),
            );
            if hwnd.is_null() {
                log::warn!("屏幕状态监听: CreateWindowExW 失败");
                return hwnd;
            }
            if RegisterPowerSettingNotification(
                hwnd as *mut _,
                &GUID_CONSOLE_DISPLAY_STATE,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            )
            .is_null()
            {
                log::warn!("屏幕状态监听: 显示器电源通知注册失败(息屏检测降级)");
            }
            if WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) == 0 {
                log::warn!("屏幕状态监听: 会话锁通知注册失败(锁屏检测降级)");
            }
            hwnd
        }
    }

    /// 窗口过程：只消费两类消息,其余全部交回 DefWindowProc。
    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_POWERBROADCAST if wparam == PBT_POWERSETTINGCHANGE as WPARAM => {
                let s = &*(lparam as *const POWERBROADCAST_SETTING);
                if IsEqualGUID(&s.PowerSetting, &GUID_CONSOLE_DISPLAY_STATE) {
                    // Data 载荷是一个 DWORD：0=息屏 1=亮屏 2=调暗(仍可看,不算息屏)
                    let state = *(s.Data.as_ptr() as *const u32);
                    DISPLAY_OFF.store(state == 0, Ordering::Relaxed);
                    log::debug!("显示器电源状态变更: {state}");
                }
                1 // TRUE
            }
            WM_WTSSESSION_CHANGE => {
                match wparam {
                    WTS_SESSION_LOCK => SESSION_LOCKED.store(true, Ordering::Relaxed),
                    WTS_SESSION_UNLOCK => SESSION_LOCKED.store(false, Ordering::Relaxed),
                    _ => {}
                }
                0
            }
            _ => DefWindowProcW(hwnd, msg, wparam, lparam),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const VK_F15: u32 = 0x7E;

    #[test]
    fn only_injected_f13_through_f24_are_ignored() {
        assert!(!is_ignored_synthetic_key(VK_F15, 0));
        for key in [VK_F13, VK_F15, VK_F24] {
            assert!(is_ignored_synthetic_key(key, LLKHF_INJECTED));
        }
        assert!(is_ignored_synthetic_key(VK_F15, LLKHF_INJECTED | 0x80));
        for key in [0x41, 0x0D, 0x7B, 0x88] {
            assert!(!is_ignored_synthetic_key(key, LLKHF_INJECTED));
        }
    }

    #[test]
    fn ignored_input_keeps_the_real_tick_within_the_inclusive_window() {
        for kernel in [29_000, 30_000, 31_000] {
            assert_eq!(
                effective_last_input_tick(
                    kernel,
                    Some(0),
                    Some(30_000),
                    IGNORED_TICK_MATCH_WINDOW_MS
                ),
                (0, false)
            );
        }
    }

    #[test]
    fn unobserved_input_syncs_the_kernel_tick() {
        assert_eq!(
            effective_last_input_tick(
                31_001,
                Some(100),
                Some(30_000),
                IGNORED_TICK_MATCH_WINDOW_MS
            ),
            (31_001, true)
        );
    }

    #[test]
    fn missing_hook_history_syncs_the_kernel_tick() {
        for (real, ignored) in [(None, Some(50)), (Some(10), None), (None, None)] {
            assert_eq!(
                effective_last_input_tick(50, real, ignored, IGNORED_TICK_MATCH_WINDOW_MS),
                (50, true)
            );
        }
    }

    #[test]
    fn ignored_input_matches_across_tick_wrap_in_both_directions() {
        let real = u32::MAX - 30_000;
        for (kernel, ignored) in [(5, u32::MAX - 4), (u32::MAX - 4, 5)] {
            assert_eq!(
                effective_last_input_tick(
                    kernel,
                    Some(real),
                    Some(ignored),
                    IGNORED_TICK_MATCH_WINDOW_MS
                ),
                (real, false)
            );
        }
    }

    #[test]
    fn idle_time_counts_whole_seconds_across_tick_wrap() {
        assert_eq!(elapsed_idle_secs(301_999, 1000), 300);
        assert_eq!(elapsed_idle_secs(1999, 1000), 0);
        assert_eq!(elapsed_idle_secs(1500, u32::MAX - 499), 2);
    }

    #[test]
    fn a_slightly_future_input_cannot_trigger_the_idle_limit() {
        assert_eq!(elapsed_idle_secs(1000, 1015), 0);
        assert_eq!(elapsed_idle_secs(1000, 1000), 0);
    }
}
