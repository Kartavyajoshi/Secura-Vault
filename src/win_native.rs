//! Native Windows OS Integration (Zero External Crates)
//! - Background Clipboard Scrubber (works even when browser/app is minimized)
//! - KeePass-Grade Auto-Type via Win32 SendInput Unicode events
//! - Anti-Screenshot Window Affinity (WDA_EXCLUDEFROMCAPTURE)

#[cfg(target_os = "windows")]
mod imp {
    use std::ffi::c_void;
    use std::mem::size_of;
    use std::ptr::{copy_nonoverlapping, null_mut};
    use std::sync::atomic::{AtomicIsize, AtomicU64, Ordering};
    use std::thread;
    use std::time::Duration;
    use zeroize::Zeroize;

    const CF_UNICODETEXT: u32 = 13;
    const GMEM_MOVEABLE: u32 = 0x0002;
    const INPUT_KEYBOARD: u32 = 1;
    const KEYEVENTF_KEYUP: u32 = 0x0002;
    const KEYEVENTF_UNICODE: u32 = 0x0004;
    const VK_TAB: u16 = 0x09;
    const VK_RETURN: u16 = 0x0D;
    const VK_MENU: u16 = 0x12; // Alt key

    const WDA_NONE: u32 = 0x0000_0000;
    const WDA_MONITOR: u32 = 0x0000_0001;
    const WDA_EXCLUDEFROMCAPTURE: u32 = 0x0000_0011;

    static CLIPBOARD_GENERATION: AtomicU64 = AtomicU64::new(0);
    static MAIN_HWND: AtomicIsize = AtomicIsize::new(0);

    #[repr(C)]
    #[derive(Copy, Clone)]
    struct KeybdInput {
        w_vk: u16,
        w_scan: u16,
        dw_flags: u32,
        time: u32,
        dw_extra_info: usize,
    }

    #[repr(C)]
    union InputUnion {
        ki: KeybdInput,
        _mouse_size_pad: [u8; 32],
    }

    #[repr(C)]
    pub struct Input {
        type_: u32,
        u: InputUnion,
    }

    #[link(name = "user32")]
    extern "system" {
        fn OpenClipboard(hwnd_new_owner: *mut c_void) -> i32;
        fn CloseClipboard() -> i32;
        fn EmptyClipboard() -> i32;
        fn SetClipboardData(u_format: u32, h_mem: *mut c_void) -> *mut c_void;
        fn GetClipboardSequenceNumber() -> u32;
        fn SendInput(c_inputs: u32, p_inputs: *const Input, cb_size: i32) -> u32;
        fn SetWindowDisplayAffinity(hwnd: *mut c_void, dw_affinity: u32) -> i32;
    }

    #[link(name = "kernel32")]
    extern "system" {
        fn GlobalAlloc(u_flags: u32, dw_bytes: usize) -> *mut c_void;
        fn GlobalLock(h_mem: *mut c_void) -> *mut c_void;
        fn GlobalUnlock(h_mem: *mut c_void) -> i32;
        fn GlobalFree(h_mem: *mut c_void) -> *mut c_void;
    }

    /// Registers the active desktop window HWND for live screen-capture protection updates.
    pub fn register_main_hwnd(hwnd: isize) {
        MAIN_HWND.store(hwnd, Ordering::SeqCst);
    }

    /// Applies or clears Win32 WDA_EXCLUDEFROMCAPTURE on the registered desktop window.
    pub fn apply_screen_protection(enabled: bool) -> bool {
        let hwnd_val = MAIN_HWND.load(Ordering::SeqCst);
        if hwnd_val == 0 {
            return false;
        }
        let hwnd = hwnd_val as *mut c_void;
        unsafe {
            if enabled {
                if SetWindowDisplayAffinity(hwnd, WDA_EXCLUDEFROMCAPTURE) != 0 {
                    return true;
                }
                // Fallback for pre-Windows 10 2004 builds
                SetWindowDisplayAffinity(hwnd, WDA_MONITOR) != 0
            } else {
                SetWindowDisplayAffinity(hwnd, WDA_NONE) != 0
            }
        }
    }

    /// Copies text to Windows clipboard and spawns an OS-level background thread to scrub it.
    pub fn copy_and_schedule_clear(text: &str, clear_after_secs: u64) -> Result<(), String> {
        let mut utf16: Vec<u16> = text.encode_utf16().chain(Some(0)).collect();
        let byte_len = utf16.len() * 2;

        let seq_after_copy = unsafe {
            let h_mem = GlobalAlloc(GMEM_MOVEABLE, byte_len);
            if h_mem.is_null() {
                utf16.zeroize();
                return Err("GlobalAlloc failed".to_string());
            }

            let ptr = GlobalLock(h_mem);
            if ptr.is_null() {
                GlobalFree(h_mem);
                utf16.zeroize();
                return Err("GlobalLock failed".to_string());
            }

            copy_nonoverlapping(utf16.as_ptr() as *const u8, ptr as *mut u8, byte_len);
            GlobalUnlock(h_mem);
            utf16.zeroize();

            // Retry OpenClipboard briefly if another app holds it
            let mut opened = 0;
            for _ in 0..5 {
                opened = OpenClipboard(null_mut());
                if opened != 0 {
                    break;
                }
                thread::sleep(Duration::from_millis(20));
            }
            if opened == 0 {
                GlobalFree(h_mem);
                return Err("Could not open Windows clipboard".to_string());
            }

            EmptyClipboard();
            let res = SetClipboardData(CF_UNICODETEXT, h_mem);
            CloseClipboard();

            if res.is_null() {
                GlobalFree(h_mem);
                return Err("SetClipboardData failed".to_string());
            }

            GetClipboardSequenceNumber()
        };

        if clear_after_secs > 0 {
            let gen_id = CLIPBOARD_GENERATION.fetch_add(1, Ordering::SeqCst) + 1;
            thread::spawn(move || {
                thread::sleep(Duration::from_secs(clear_after_secs));
                if CLIPBOARD_GENERATION.load(Ordering::SeqCst) != gen_id {
                    return;
                }
                unsafe {
                    if GetClipboardSequenceNumber() == seq_after_copy
                        && OpenClipboard(null_mut()) != 0
                    {
                        EmptyClipboard();
                        CloseClipboard();
                    }
                }
            });
        }

        Ok(())
    }

    fn key_event(vk: u16, scan: u16, flags: u32) -> Input {
        Input {
            type_: INPUT_KEYBOARD,
            u: InputUnion {
                ki: KeybdInput {
                    w_vk: vk,
                    w_scan: scan,
                    dw_flags: flags,
                    time: 0,
                    dw_extra_info: 0,
                },
            },
        }
    }

    fn push_vk(events: &mut Vec<Input>, vk: u16) {
        events.push(key_event(vk, 0, 0));
        events.push(key_event(vk, 0, KEYEVENTF_KEYUP));
    }

    fn push_unicode_str(events: &mut Vec<Input>, s: &str) {
        let mut units: Vec<u16> = s.encode_utf16().collect();
        for &ch in &units {
            events.push(key_event(0, ch, KEYEVENTF_UNICODE));
            events.push(key_event(0, ch, KEYEVENTF_UNICODE | KEYEVENTF_KEYUP));
        }
        units.zeroize();
    }

    fn zeroize_inputs(events: &mut [Input]) {
        for ev in events.iter_mut() {
            unsafe {
                std::ptr::write_volatile(&mut ev.u.ki.w_vk, 0);
                std::ptr::write_volatile(&mut ev.u.ki.w_scan, 0);
            }
        }
    }

    /// Switches to previous foreground window (Alt+Tab) and types credentials using SendInput.
    pub fn perform_auto_type(
        username: &str,
        password: &str,
        press_enter: bool,
    ) -> Result<(), String> {
        unsafe {
            // Switch back to the target browser/app window via Alt+Tab
            let alt_tab = [
                key_event(VK_MENU, 0, 0),
                key_event(VK_TAB, 0, 0),
                key_event(VK_TAB, 0, KEYEVENTF_KEYUP),
                key_event(VK_MENU, 0, KEYEVENTF_KEYUP),
            ];
            let sent = SendInput(
                alt_tab.len() as u32,
                alt_tab.as_ptr(),
                size_of::<Input>() as i32,
            );
            if sent == 0 {
                return Err("Auto-Type blocked by OS UIPI or desktop lock".to_string());
            }
        }

        // Wait for target window focus transition
        thread::sleep(Duration::from_millis(320));

        let mut events: Vec<Input> = Vec::new();
        if !username.is_empty() {
            push_unicode_str(&mut events, username);
            push_vk(&mut events, VK_TAB);
        }
        if !password.is_empty() {
            push_unicode_str(&mut events, password);
        }
        if press_enter {
            push_vk(&mut events, VK_RETURN);
        }

        if events.is_empty() {
            return Err("Nothing to auto-type (both username and password are empty)".to_string());
        }

        let sent = unsafe {
            SendInput(
                events.len() as u32,
                events.as_ptr(),
                size_of::<Input>() as i32,
            )
        };
        zeroize_inputs(&mut events);
        if sent == 0 {
            return Err("SendInput failed to deliver keystrokes".to_string());
        }

        Ok(())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn verify_win32_input_struct_size() {
            #[cfg(target_pointer_width = "64")]
            assert_eq!(size_of::<Input>(), 40);
        }
    }
}

#[cfg(not(target_os = "windows"))]
mod imp {
    pub fn register_main_hwnd(_hwnd: isize) {}

    pub fn apply_screen_protection(_enabled: bool) -> bool {
        false
    }

    pub fn copy_and_schedule_clear(_text: &str, _clear_after_secs: u64) -> Result<(), String> {
        Err("Native Win32 clipboard scrubber is only available on Windows".to_string())
    }

    pub fn perform_auto_type(
        _username: &str,
        _password: &str,
        _press_enter: bool,
    ) -> Result<(), String> {
        Err("Native Win32 Auto-Type is only available on Windows".to_string())
    }
}

pub use imp::{
    apply_screen_protection, copy_and_schedule_clear, perform_auto_type, register_main_hwnd,
};
