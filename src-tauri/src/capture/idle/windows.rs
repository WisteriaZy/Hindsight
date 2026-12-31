//! Windows idle time, screen availability and display keepawake requests.

use std::sync::Arc;

use super::IdleSource;

const VK_F13: u32 = 0x7C;
const VK_F24: u32 = 0x87;
const LLKHF_INJECTED: u32 = 0x10;
const IGNORED_TICK_MATCH_WINDOW_MS: u32 = 1000;

const HEALTH_TIMER_ID: usize = 1;
const HEALTH_CHECK_INTERVAL_MS: u32 = 15_000;
const HEALTH_MISS_THRESHOLD: u32 = 2;
const HEALTH_REHOOK_COOLDOWN_MS: u64 = 60_000;
const EVENT_REHOOK_COALESCE_MS: u64 = 2_000;

const REHOOK_REASON_DISPLAY_CHANGE: u32 = 1 << 0;
const REHOOK_REASON_RESUME_AUTOMATIC: u32 = 1 << 1;
const REHOOK_REASON_RESUME_SUSPEND: u32 = 1 << 2;
const REHOOK_REASON_DISPLAY_ON: u32 = 1 << 3;
const REHOOK_REASON_SESSION_UNLOCK: u32 = 1 << 4;
const REHOOK_REASON_HEALTH_CHECK: u32 = 1 << 5;

fn is_ignored_synthetic_key(vk_code: u32, flags: u32) -> bool {
    (flags & LLKHF_INJECTED) != 0 && (VK_F13..=VK_F24).contains(&vk_code)
}

/// Returns `(is_off, woke_from_off)` for `GUID_CONSOLE_DISPLAY_STATE` updates
/// (0 = off, 1 = on, 2 = dimmed).
fn apply_display_state_transition(was_off: bool, new_state: u32) -> (bool, bool) {
    let is_off = new_state == 0;
    (is_off, was_off && !is_off)
}

fn format_rehook_reasons(reasons: u32) -> String {
    let mut parts = Vec::new();
    if (reasons & REHOOK_REASON_DISPLAY_CHANGE) != 0 {
        parts.push("display_change");
    }
    if (reasons & REHOOK_REASON_RESUME_AUTOMATIC) != 0 {
        parts.push("resume_automatic");
    }
    if (reasons & REHOOK_REASON_RESUME_SUSPEND) != 0 {
        parts.push("resume_suspend");
    }
    if (reasons & REHOOK_REASON_DISPLAY_ON) != 0 {
        parts.push("display_on");
    }
    if (reasons & REHOOK_REASON_SESSION_UNLOCK) != 0 {
        parts.push("session_unlock");
    }
    if (reasons & REHOOK_REASON_HEALTH_CHECK) != 0 {
        parts.push("health_check");
    }
    if parts.is_empty() {
        "none".to_string()
    } else {
        parts.join("|")
    }
}

/// Coalesces burst display/power/session notifications so rapid events do not
/// thrash hook re-registration, while retaining trailing bits for one follow-up
/// re-hook once the coalesce window expires.
#[derive(Debug, Clone, Copy)]
struct RehookCoalescer {
    deferred_reasons: u32,
    last_rehook_ms: Option<u64>,
    coalesce_ms: u64,
}

impl RehookCoalescer {
    const fn new(coalesce_ms: u64) -> Self {
        Self {
            deferred_reasons: 0,
            last_rehook_ms: None,
            coalesce_ms,
        }
    }

    fn has_pending(&self) -> bool {
        self.deferred_reasons != 0
    }

    fn take_ready(&mut self, incoming_reasons: u32, now_ms: u64) -> Option<u32> {
        self.deferred_reasons |= incoming_reasons;
        if self.deferred_reasons == 0 {
            return None;
        }
        let ready = self
            .last_rehook_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= self.coalesce_ms);
        if !ready {
            return None;
        }
        let reasons = self.deferred_reasons;
        self.deferred_reasons = 0;
        self.last_rehook_ms = Some(now_ms);
        Some(reasons)
    }
}

/// Detects silent low-level hook death by comparing `GetLastInputInfo().dwTime`
/// advances against hook callback activity. Unchanged `kernel_tick` ticks keep
/// the streak intact so keepalives slower than the poll interval are caught.
#[derive(Debug, Clone, Copy)]
struct HookHealthMonitor {
    last_kernel_tick: Option<u32>,
    last_hook_seq: u64,
    miss_streak: u32,
    last_rehook_ms: Option<u64>,
    miss_threshold: u32,
    cooldown_ms: u64,
}

impl HookHealthMonitor {
    const fn new(miss_threshold: u32, cooldown_ms: u64) -> Self {
        Self {
            last_kernel_tick: None,
            last_hook_seq: 0,
            miss_streak: 0,
            last_rehook_ms: None,
            miss_threshold,
            cooldown_ms,
        }
    }

    fn note_rehook(&mut self, now_ms: u64) {
        self.miss_streak = 0;
        self.last_rehook_ms = Some(now_ms);
    }

    fn on_tick(&mut self, kernel_tick: Option<u32>, hook_seq: u64, now_ms: u64) -> bool {
        let seq_advanced = hook_seq != self.last_hook_seq;
        self.last_hook_seq = hook_seq;

        let Some(kernel_tick) = kernel_tick else {
            if seq_advanced {
                self.miss_streak = 0;
            }
            return false;
        };

        let Some(prev_kernel_tick) = self.last_kernel_tick else {
            self.last_kernel_tick = Some(kernel_tick);
            self.miss_streak = 0;
            return false;
        };
        self.last_kernel_tick = Some(kernel_tick);

        if seq_advanced {
            self.miss_streak = 0;
            return false;
        }

        let delta = kernel_tick.wrapping_sub(prev_kernel_tick) as i32;
        if delta > 0 {
            self.miss_streak = self.miss_streak.saturating_add(1);
        }

        let cooldown_elapsed = self
            .last_rehook_ms
            .is_none_or(|last| now_ms.saturating_sub(last) >= self.cooldown_ms);
        if self.miss_streak >= self.miss_threshold && cooldown_elapsed {
            self.miss_streak = 0;
            self.last_rehook_ms = Some(now_ms);
            return true;
        }
        false
    }
}

fn monotonic_ms() -> u64 {
    extern "system" {
        fn GetTickCount64() -> u64;
    }
    // SAFETY: GetTickCount64 has no preconditions.
    unsafe { GetTickCount64() }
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
        screen_state::drain_watcher_logs();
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
/// All watcher callbacks and loop code stay lock-free and zero-log; diagnostics
/// are recorded in atomics and emitted lazily by `drain_watcher_logs()`.
mod screen_state {
    use std::cell::Cell;
    use std::sync::atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering};
    use std::sync::Once;

    use winapi::shared::guiddef::{IsEqualGUID, GUID};
    use winapi::shared::minwindef::{HINSTANCE, LPARAM, LRESULT, UINT, WPARAM};
    use winapi::shared::windef::{HHOOK, HWND};
    use winapi::um::libloaderapi::GetModuleHandleW;
    use winapi::um::winuser::{
        CallNextHookEx, CreateWindowExW, DefWindowProcW, DestroyWindow, DispatchMessageW,
        GetMessageW, KillTimer, RegisterClassW, RegisterPowerSettingNotification, SetTimer,
        SetWindowsHookExW, SystemParametersInfoW, TranslateMessage, UnhookWindowsHookEx,
        UnregisterPowerSettingNotification, DEVICE_NOTIFY_WINDOW_HANDLE, HPOWERNOTIFY,
        KBDLLHOOKSTRUCT, MSG, MSLLHOOKSTRUCT, PBT_APMRESUMEAUTOMATIC, PBT_APMRESUMESUSPEND,
        PBT_POWERSETTINGCHANGE, POWERBROADCAST_SETTING, SPI_GETSCREENSAVERRUNNING, WH_KEYBOARD_LL,
        WH_MOUSE_LL, WM_DISPLAYCHANGE, WM_POWERBROADCAST, WM_TIMER, WM_WTSSESSION_CHANGE,
        WNDCLASSW, WS_EX_NOACTIVATE, WS_EX_TOOLWINDOW, WS_POPUP, WTS_SESSION_LOCK,
        WTS_SESSION_UNLOCK,
    };

    // wtsapi32.dll exports exist on Vista+; winapi 0.3.9's wtsapi32 module omits them.
    #[link(name = "wtsapi32")]
    extern "system" {
        fn WTSRegisterSessionNotification(hwnd: HWND, dw_flags: u32) -> i32;
        fn WTSUnRegisterSessionNotification(hwnd: HWND) -> i32;
    }

    /// 显示器电源状态通知的 GUID（winapi 0.3 未导出，值是稳定 ABI）：
    /// GUID_CONSOLE_DISPLAY_STATE = 6FE69556-704A-47A0-8F24-C28D936FDA47
    const GUID_CONSOLE_DISPLAY_STATE: GUID = GUID {
        Data1: 0x6fe6_9556,
        Data2: 0x704a,
        Data3: 0x47a0,
        Data4: [0x8f, 0x24, 0xc2, 0x8d, 0x93, 0x6f, 0xda, 0x47],
    };
    /// WTSRegisterSessionNotification 的 dwFlags：只关心本会话。
    const NOTIFY_FOR_THIS_SESSION: u32 = 0;

    const INIT_ERR_REGISTER_CLASS: u32 = 1 << 0;
    const INIT_ERR_CREATE_WINDOW: u32 = 1 << 1;
    const INIT_ERR_POWER_NOTIFY: u32 = 1 << 2;
    const INIT_ERR_SESSION_NOTIFY: u32 = 1 << 3;
    const INIT_ERR_SET_TIMER: u32 = 1 << 4;

    #[derive(Clone, Copy)]
    struct HookState {
        hinstance: HINSTANCE,
        keyboard: HHOOK,
        mouse: HHOOK,
    }

    impl HookState {
        const fn empty() -> Self {
            Self {
                hinstance: std::ptr::null_mut(),
                keyboard: std::ptr::null_mut(),
                mouse: std::ptr::null_mut(),
            }
        }
    }

    struct MessageWindow {
        hwnd: HWND,
        power_notify: HPOWERNOTIFY,
        session_notify_registered: bool,
    }

    impl MessageWindow {
        const fn empty() -> Self {
            Self {
                hwnd: std::ptr::null_mut(),
                power_notify: std::ptr::null_mut(),
                session_notify_registered: false,
            }
        }
    }

    thread_local! {
        // Cell (not RefCell) avoids re-entrancy borrow panics on the message thread.
        static HOOK_STATE: Cell<HookState> = const { Cell::new(HookState::empty()) };
    }

    static DISPLAY_OFF: AtomicBool = AtomicBool::new(false);
    static SESSION_LOCKED: AtomicBool = AtomicBool::new(false);
    static WATCHER: Once = Once::new();
    static HAS_REAL_INPUT: AtomicBool = AtomicBool::new(false);
    static LAST_REAL_INPUT_TICK: AtomicU32 = AtomicU32::new(0);
    static HAS_IGNORED_INJECTED: AtomicBool = AtomicBool::new(false);
    static LAST_IGNORED_INJECTED_TICK: AtomicU32 = AtomicU32::new(0);
    static HOOK_EVENT_SEQ: AtomicU64 = AtomicU64::new(0);
    static PENDING_REHOOK_REASONS: AtomicU32 = AtomicU32::new(0);
    static PENDING_HEALTH_CHECK: AtomicBool = AtomicBool::new(false);
    static INIT_ERROR_FLAGS: AtomicU32 = AtomicU32::new(0);
    static REHOOK_COUNT: AtomicU32 = AtomicU32::new(0);
    static REHOOK_LOG_REASONS: AtomicU32 = AtomicU32::new(0);
    static KEYBOARD_HOOK_FAILURES: AtomicU32 = AtomicU32::new(0);
    static MOUSE_HOOK_FAILURES: AtomicU32 = AtomicU32::new(0);

    fn request_rehook(reason_bit: u32) {
        PENDING_REHOOK_REASONS.fetch_or(reason_bit, Ordering::Release);
    }

    fn record_init_error(flag: u32) {
        INIT_ERROR_FLAGS.fetch_or(flag, Ordering::Release);
    }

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

    /// Emits watcher diagnostics lazily on the `idle_secs()` caller thread so
    /// the hook/message-loop thread never blocks on logger mutexes.
    pub fn drain_watcher_logs() {
        if INIT_ERROR_FLAGS.load(Ordering::Relaxed) == 0
            && REHOOK_COUNT.load(Ordering::Relaxed) == 0
            && REHOOK_LOG_REASONS.load(Ordering::Relaxed) == 0
            && KEYBOARD_HOOK_FAILURES.load(Ordering::Relaxed) == 0
            && MOUSE_HOOK_FAILURES.load(Ordering::Relaxed) == 0
        {
            return;
        }

        let init_errs = INIT_ERROR_FLAGS.swap(0, Ordering::AcqRel);
        if (init_errs & INIT_ERR_REGISTER_CLASS) != 0 {
            log::warn!("屏幕状态监听: RegisterClassW 失败");
        }
        if (init_errs & INIT_ERR_CREATE_WINDOW) != 0 {
            log::warn!("屏幕状态监听: CreateWindowExW 失败");
        }
        if (init_errs & INIT_ERR_POWER_NOTIFY) != 0 {
            log::warn!("屏幕状态监听: 显示器电源通知注册失败(息屏检测降级)");
        }
        if (init_errs & INIT_ERR_SESSION_NOTIFY) != 0 {
            log::warn!("屏幕状态监听: 会话锁通知注册失败(锁屏检测降级)");
        }
        if (init_errs & INIT_ERR_SET_TIMER) != 0 {
            log::warn!("屏幕状态监听: 钩子健康检查定时器创建失败(定期自检降级)");
        }

        // Read REHOOK_COUNT before REHOOK_LOG_REASONS to pair with the Release
        // store order in replace_hooks.
        let rehook_count = REHOOK_COUNT.swap(0, Ordering::AcqRel);
        let reasons = REHOOK_LOG_REASONS.swap(0, Ordering::AcqRel);
        if rehook_count > 0 {
            log::info!(
                "Windows input hooks re-registered (count={rehook_count}, reasons={})",
                super::format_rehook_reasons(reasons)
            );
        }

        let kb_fail = KEYBOARD_HOOK_FAILURES.swap(0, Ordering::AcqRel);
        if kb_fail > 0 {
            log::warn!(
                "Screen state watcher could not install the keyboard hook (failures={kb_fail})"
            );
        }
        let mouse_fail = MOUSE_HOOK_FAILURES.swap(0, Ordering::AcqRel);
        if mouse_fail > 0 {
            log::warn!(
                "Screen state watcher could not install the mouse hook (failures={mouse_fail})"
            );
        }
    }

    unsafe fn unhook_all() {
        let mut state = HOOK_STATE.with(Cell::get);
        let keyboard = state.keyboard;
        let mouse = state.mouse;
        state.keyboard = std::ptr::null_mut();
        state.mouse = std::ptr::null_mut();
        // Clear TLS before unhooking so a re-entrant read never sees stale handles.
        HOOK_STATE.with(|cell| cell.set(state));
        if !keyboard.is_null() {
            UnhookWindowsHookEx(keyboard);
        }
        if !mouse.is_null() {
            UnhookWindowsHookEx(mouse);
        }
    }

    unsafe fn replace_hooks(reason_bits: u32) {
        unhook_all();
        let mut state = HOOK_STATE.with(Cell::get);
        state.keyboard =
            SetWindowsHookExW(WH_KEYBOARD_LL, Some(keyboard_hook_proc), state.hinstance, 0);
        state.mouse = SetWindowsHookExW(WH_MOUSE_LL, Some(mouse_hook_proc), state.hinstance, 0);
        HOOK_STATE.with(|cell| cell.set(state));

        if state.keyboard.is_null() {
            KEYBOARD_HOOK_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        if state.mouse.is_null() {
            MOUSE_HOOK_FAILURES.fetch_add(1, Ordering::Relaxed);
        }
        if reason_bits != 0 {
            // Publish reason bits before incrementing count for drain_watcher_logs().
            REHOOK_LOG_REASONS.fetch_or(reason_bits, Ordering::Release);
            REHOOK_COUNT.fetch_add(1, Ordering::Release);
        }
    }

    fn run_message_window() {
        if last_real_input().is_none() {
            if let Some(tick) = super::kernel_last_input_tick() {
                sync_real_input(tick);
            }
        }

        // SAFETY: The callbacks live for the process lifetime. This thread pumps
        // their messages until the loop exits and cleans up timer, hooks and window.
        unsafe {
            let hinstance = GetModuleHandleW(std::ptr::null());
            HOOK_STATE.with(|cell| {
                cell.set(HookState {
                    hinstance,
                    keyboard: std::ptr::null_mut(),
                    mouse: std::ptr::null_mut(),
                });
            });
            let window = create_message_window(hinstance);
            replace_hooks(0);
            let state = HOOK_STATE.with(Cell::get);
            if window.hwnd.is_null() && state.keyboard.is_null() && state.mouse.is_null() {
                return;
            }

            let timer_installed = if !window.hwnd.is_null() {
                let ok = SetTimer(
                    window.hwnd,
                    super::HEALTH_TIMER_ID,
                    super::HEALTH_CHECK_INTERVAL_MS,
                    None,
                ) != 0;
                if !ok {
                    record_init_error(INIT_ERR_SET_TIMER);
                }
                ok
            } else {
                false
            };

            let mut health_monitor = super::HookHealthMonitor::new(
                super::HEALTH_MISS_THRESHOLD,
                super::HEALTH_REHOOK_COOLDOWN_MS,
            );
            let mut coalescer = super::RehookCoalescer::new(super::EVENT_REHOOK_COALESCE_MS);
            let mut msg: MSG = std::mem::zeroed();
            while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);

                let mut pending_reasons = PENDING_REHOOK_REASONS.swap(0, Ordering::AcqRel);
                let health_tick = PENDING_HEALTH_CHECK.swap(false, Ordering::AcqRel);
                if !health_tick && pending_reasons == 0 && !coalescer.has_pending() {
                    continue;
                }
                let now_ms = super::monotonic_ms();
                if health_tick {
                    let seq = HOOK_EVENT_SEQ.load(Ordering::Acquire);
                    let kernel_tick = super::kernel_last_input_tick();
                    if health_monitor.on_tick(kernel_tick, seq, now_ms) {
                        pending_reasons |= super::REHOOK_REASON_HEALTH_CHECK;
                    }
                }
                if let Some(reasons) = coalescer.take_ready(pending_reasons, now_ms) {
                    replace_hooks(reasons);
                    health_monitor.note_rehook(now_ms);
                }
            }

            if timer_installed && !window.hwnd.is_null() {
                KillTimer(window.hwnd, super::HEALTH_TIMER_ID);
            }
            unhook_all();
            if !window.power_notify.is_null() {
                UnregisterPowerSettingNotification(window.power_notify);
            }
            if window.session_notify_registered && !window.hwnd.is_null() {
                WTSUnRegisterSessionNotification(window.hwnd);
            }
            if !window.hwnd.is_null() {
                DestroyWindow(window.hwnd);
            }
        }
    }

    unsafe extern "system" fn keyboard_hook_proc(
        n_code: i32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT {
        if n_code >= 0 {
            HOOK_EVENT_SEQ.fetch_add(1, Ordering::Release);
            let event = l_param as *const KBDLLHOOKSTRUCT;
            if !event.is_null() {
                // SAFETY: Windows supplies the event for the duration of this callback.
                let k = &*event;
                if super::is_ignored_synthetic_key(k.vkCode, k.flags) {
                    record_ignored_injected(k.time);
                } else {
                    record_real_input(k.time);
                }
            }
        }
        CallNextHookEx(std::ptr::null_mut(), n_code, w_param, l_param)
    }

    unsafe extern "system" fn mouse_hook_proc(
        n_code: i32,
        w_param: WPARAM,
        l_param: LPARAM,
    ) -> LRESULT {
        if n_code >= 0 {
            HOOK_EVENT_SEQ.fetch_add(1, Ordering::Release);
            let event = l_param as *const MSLLHOOKSTRUCT;
            if !event.is_null() {
                // Injected mouse input also counts, including remote desktop control.
                record_real_input((*event).time);
            }
        }
        CallNextHookEx(std::ptr::null_mut(), n_code, w_param, l_param)
    }

    fn create_message_window(hinstance: HINSTANCE) -> MessageWindow {
        let class_name: Vec<u16> = "hindsight_screen_state\0".encode_utf16().collect();
        // SAFETY: The name pointers are valid through window creation and
        // wndproc runs on this thread for the lifetime of the window.
        // Use a hidden top-level WS_POPUP window (never ShowWindow) instead of
        // HWND_MESSAGE so broadcast WM_DISPLAYCHANGE and PBT_APMRESUME* arrive.
        unsafe {
            let wc = WNDCLASSW {
                lpfnWndProc: Some(wndproc),
                hInstance: hinstance,
                lpszClassName: class_name.as_ptr(),
                ..std::mem::zeroed()
            };
            if RegisterClassW(&wc) == 0 {
                record_init_error(INIT_ERR_REGISTER_CLASS);
                return MessageWindow::empty();
            }
            let hwnd = CreateWindowExW(
                WS_EX_TOOLWINDOW | WS_EX_NOACTIVATE,
                class_name.as_ptr(),
                class_name.as_ptr(),
                WS_POPUP,
                0,
                0,
                0,
                0,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                hinstance,
                std::ptr::null_mut(),
            );
            if hwnd.is_null() {
                record_init_error(INIT_ERR_CREATE_WINDOW);
                return MessageWindow::empty();
            }
            let power_notify = RegisterPowerSettingNotification(
                hwnd as *mut _,
                &GUID_CONSOLE_DISPLAY_STATE,
                DEVICE_NOTIFY_WINDOW_HANDLE,
            );
            if power_notify.is_null() {
                record_init_error(INIT_ERR_POWER_NOTIFY);
            }
            let session_notify_registered =
                WTSRegisterSessionNotification(hwnd, NOTIFY_FOR_THIS_SESSION) != 0;
            if !session_notify_registered {
                record_init_error(INIT_ERR_SESSION_NOTIFY);
            }
            MessageWindow {
                hwnd,
                power_notify,
                session_notify_registered,
            }
        }
    }

    /// Strictly lock-free, zero-alloc, zero-log window procedure. Only sets
    /// atomic state; hook re-registration runs after `DispatchMessageW` returns.
    unsafe extern "system" fn wndproc(
        hwnd: HWND,
        msg: UINT,
        wparam: WPARAM,
        lparam: LPARAM,
    ) -> LRESULT {
        match msg {
            WM_DISPLAYCHANGE => {
                request_rehook(super::REHOOK_REASON_DISPLAY_CHANGE);
                DefWindowProcW(hwnd, msg, wparam, lparam)
            }
            WM_POWERBROADCAST => match wparam {
                PBT_POWERSETTINGCHANGE => {
                    if lparam != 0 {
                        let s = &*(lparam as *const POWERBROADCAST_SETTING);
                        if IsEqualGUID(&s.PowerSetting, &GUID_CONSOLE_DISPLAY_STATE)
                            && s.DataLength >= std::mem::size_of::<u32>() as u32
                        {
                            // Data 载荷是一个 DWORD：0=息屏 1=亮屏 2=调暗(仍可看,不算息屏)
                            let state = std::ptr::read_unaligned(s.Data.as_ptr() as *const u32);
                            let was_off = DISPLAY_OFF.load(Ordering::Acquire);
                            let (is_off, woke_from_off) =
                                super::apply_display_state_transition(was_off, state);
                            DISPLAY_OFF.store(is_off, Ordering::Release);
                            if woke_from_off {
                                request_rehook(super::REHOOK_REASON_DISPLAY_ON);
                            }
                        }
                    }
                    1 // TRUE
                }
                PBT_APMRESUMEAUTOMATIC => {
                    request_rehook(super::REHOOK_REASON_RESUME_AUTOMATIC);
                    1 // TRUE
                }
                PBT_APMRESUMESUSPEND => {
                    request_rehook(super::REHOOK_REASON_RESUME_SUSPEND);
                    1 // TRUE
                }
                _ => DefWindowProcW(hwnd, msg, wparam, lparam),
            },
            WM_WTSSESSION_CHANGE => {
                match wparam {
                    WTS_SESSION_LOCK => SESSION_LOCKED.store(true, Ordering::Relaxed),
                    WTS_SESSION_UNLOCK => {
                        SESSION_LOCKED.store(false, Ordering::Relaxed);
                        request_rehook(super::REHOOK_REASON_SESSION_UNLOCK);
                    }
                    _ => {}
                }
                0
            }
            WM_TIMER if wparam == super::HEALTH_TIMER_ID => {
                PENDING_HEALTH_CHECK.store(true, Ordering::Release);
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

    #[test]
    fn health_monitor_requires_two_consecutive_advances_without_callbacks() {
        let mut monitor = HookHealthMonitor::new(HEALTH_MISS_THRESHOLD, HEALTH_REHOOK_COOLDOWN_MS);
        assert!(!monitor.on_tick(Some(1_000), 10, 0));
        assert!(!monitor.on_tick(Some(2_000), 10, 15_000));
        assert!(monitor.on_tick(Some(3_000), 10, 30_000));
    }

    #[test]
    fn health_monitor_resets_streak_when_hook_callback_fires() {
        let mut monitor = HookHealthMonitor::new(HEALTH_MISS_THRESHOLD, HEALTH_REHOOK_COOLDOWN_MS);
        assert!(!monitor.on_tick(Some(1_000), 1, 0));
        assert!(!monitor.on_tick(Some(2_000), 1, 15_000));
        // Hook delivered a callback (real input or ignored synthetic key).
        assert!(!monitor.on_tick(Some(3_000), 2, 30_000));
        assert!(!monitor.on_tick(Some(4_000), 2, 45_000));
        assert!(monitor.on_tick(Some(5_000), 2, 60_000));
    }

    #[test]
    fn health_monitor_detects_keepalive_slower_than_poll_interval() {
        let mut monitor = HookHealthMonitor::new(HEALTH_MISS_THRESHOLD, HEALTH_REHOOK_COOLDOWN_MS);
        assert!(!monitor.on_tick(Some(1_000), 5, 0));
        assert!(!monitor.on_tick(Some(1_000), 5, 15_000));
        // Synthetic VK_F15 arrives every ~30.04s while the timer polls every 15s.
        assert!(!monitor.on_tick(Some(31_040), 5, 30_000));
        assert!(!monitor.on_tick(Some(31_040), 5, 45_000));
        assert!(monitor.on_tick(Some(61_080), 5, 60_000));
    }

    #[test]
    fn health_monitor_handles_tick_wraparound_and_backward_delta() {
        let mut monitor = HookHealthMonitor::new(HEALTH_MISS_THRESHOLD, HEALTH_REHOOK_COOLDOWN_MS);
        assert!(!monitor.on_tick(Some(u32::MAX - 500), 3, 0));
        assert!(!monitor.on_tick(Some(1_000), 3, 15_000));
        // Backward delta does not trigger on its own.
        assert!(!monitor.on_tick(Some(900), 3, 30_000));
        assert!(monitor.on_tick(Some(1_500), 3, 45_000));
    }

    #[test]
    fn health_monitor_respects_cooldown_and_note_rehook() {
        let mut monitor = HookHealthMonitor::new(HEALTH_MISS_THRESHOLD, HEALTH_REHOOK_COOLDOWN_MS);
        assert!(!monitor.on_tick(Some(1_000), 0, 0));
        assert!(!monitor.on_tick(Some(2_000), 0, 15_000));
        assert!(monitor.on_tick(Some(3_000), 0, 30_000));

        // Sustained UIPI/touch input keeps advancing kernel_tick without callbacks.
        assert!(!monitor.on_tick(Some(4_000), 0, 45_000));
        assert!(!monitor.on_tick(Some(5_000), 0, 60_000));
        assert!(!monitor.on_tick(Some(6_000), 0, 75_000));
        assert!(monitor.on_tick(Some(7_000), 0, 90_000));

        // Event-driven re-hook resets both streak and cooldown.
        assert!(!monitor.on_tick(Some(8_000), 0, 105_000));
        monitor.note_rehook(110_000);
        assert!(!monitor.on_tick(Some(9_000), 0, 120_000));
        assert!(!monitor.on_tick(Some(10_000), 0, 135_000));
        assert!(!monitor.on_tick(Some(11_000), 0, 169_999));
        assert!(monitor.on_tick(Some(12_000), 0, 170_000));
    }

    #[test]
    fn health_monitor_ignores_missing_kernel_tick() {
        let mut monitor = HookHealthMonitor::new(HEALTH_MISS_THRESHOLD, HEALTH_REHOOK_COOLDOWN_MS);
        assert!(!monitor.on_tick(Some(1_000), 0, 0));
        assert!(!monitor.on_tick(Some(2_000), 0, 15_000));
        assert!(!monitor.on_tick(None, 0, 30_000));
        assert!(monitor.on_tick(Some(3_000), 0, 45_000));

        // A callback during a missing kernel tick still resets the streak.
        assert!(!monitor.on_tick(Some(4_000), 0, 120_000));
        assert!(!monitor.on_tick(None, 1, 135_000));
        assert!(!monitor.on_tick(Some(5_000), 1, 150_000));
    }

    #[test]
    fn display_state_transition_only_requests_rehook_from_off_to_non_off() {
        assert_eq!(apply_display_state_transition(false, 0), (true, false));
        assert_eq!(apply_display_state_transition(true, 0), (true, false));
        assert_eq!(apply_display_state_transition(true, 1), (false, true));
        assert_eq!(apply_display_state_transition(true, 2), (false, true));
        assert_eq!(apply_display_state_transition(false, 2), (false, false));
        assert_eq!(apply_display_state_transition(false, 1), (false, false));
    }

    #[test]
    fn rehook_coalescer_merges_burst_reasons_without_dropping_them() {
        let mut coalescer = RehookCoalescer::new(EVENT_REHOOK_COALESCE_MS);
        assert_eq!(coalescer.take_ready(0, 0), None);
        assert_eq!(
            coalescer.take_ready(REHOOK_REASON_DISPLAY_CHANGE, 1_000),
            Some(REHOOK_REASON_DISPLAY_CHANGE)
        );
        assert!(!coalescer.has_pending());

        // Burst within coalesce window is deferred and merged into one re-hook.
        assert_eq!(
            coalescer.take_ready(REHOOK_REASON_RESUME_AUTOMATIC, 1_200),
            None
        );
        assert_eq!(
            coalescer.take_ready(
                REHOOK_REASON_RESUME_SUSPEND | REHOOK_REASON_SESSION_UNLOCK,
                1_800
            ),
            None
        );
        assert!(coalescer.has_pending());
        assert_eq!(coalescer.take_ready(0, 2_999), None);
        assert_eq!(
            coalescer.take_ready(REHOOK_REASON_DISPLAY_ON, 3_000),
            Some(
                REHOOK_REASON_RESUME_AUTOMATIC
                    | REHOOK_REASON_RESUME_SUSPEND
                    | REHOOK_REASON_SESSION_UNLOCK
                    | REHOOK_REASON_DISPLAY_ON
            )
        );
        assert!(!coalescer.has_pending());
        assert_eq!(coalescer.take_ready(0, 10_000), None);
    }

    #[test]
    fn format_rehook_reasons_lists_all_set_bits() {
        assert_eq!(format_rehook_reasons(0), "none");
        assert_eq!(
            format_rehook_reasons(REHOOK_REASON_DISPLAY_CHANGE),
            "display_change"
        );
        assert_eq!(
            format_rehook_reasons(
                REHOOK_REASON_DISPLAY_CHANGE
                    | REHOOK_REASON_RESUME_AUTOMATIC
                    | REHOOK_REASON_RESUME_SUSPEND
                    | REHOOK_REASON_DISPLAY_ON
                    | REHOOK_REASON_SESSION_UNLOCK
                    | REHOOK_REASON_HEALTH_CHECK
            ),
            "display_change|resume_automatic|resume_suspend|display_on|session_unlock|health_check"
        );
    }
}
