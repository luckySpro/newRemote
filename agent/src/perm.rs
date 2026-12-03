//! macOS 系统权限：“辅助功能”（键鼠控制）与“屏幕录制”（远程桌面画面）。
//! 本机页面据此显示状态，并提供“打开设置”按钮：先让系统弹出授权提示（顺便把 rdesk 加进列表），
//! 再直接打开系统设置里对应的页面。其它平台没有这类权限，全部视为已允许。

/// 权限状态：(辅助功能, 屏幕录制)；非 macOS 返回 None
pub fn status() -> Option<(bool, bool)> {
    #[cfg(target_os = "macos")]
    {
        Some((mac::accessibility(), mac::screen()))
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

/// 申请权限并打开系统设置对应页面。kind = "accessibility" | "screen"
pub fn request(kind: &str) -> Result<(), String> {
    #[cfg(target_os = "macos")]
    {
        let pane = match kind {
            "accessibility" => {
                mac::prompt_accessibility();
                "Privacy_Accessibility"
            }
            "screen" => {
                mac::prompt_screen();
                "Privacy_ScreenCapture"
            }
            _ => return Err("未知权限".into()),
        };
        std::process::Command::new("open")
            .arg(format!(
                "x-apple.systempreferences:com.apple.preference.security?{pane}"
            ))
            .spawn()
            .map(|_| ())
            .map_err(|e| format!("打开系统设置失败：{e}"))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = kind;
        Err("本平台不需要授权".into())
    }
}

#[cfg(target_os = "macos")]
mod mac {
    use std::ffi::c_void;

    type CFTypeRef = *const c_void;

    #[link(name = "ApplicationServices", kind = "framework")]
    extern "C" {
        fn AXIsProcessTrusted() -> bool;
        fn AXIsProcessTrustedWithOptions(options: CFTypeRef) -> bool;
        static kAXTrustedCheckOptionPrompt: CFTypeRef;
    }

    #[link(name = "CoreGraphics", kind = "framework")]
    extern "C" {
        fn CGPreflightScreenCaptureAccess() -> bool;
        fn CGRequestScreenCaptureAccess() -> bool;
    }

    #[link(name = "CoreFoundation", kind = "framework")]
    extern "C" {
        static kCFBooleanTrue: CFTypeRef;
        static kCFTypeDictionaryKeyCallBacks: c_void;
        static kCFTypeDictionaryValueCallBacks: c_void;
        fn CFDictionaryCreate(
            allocator: CFTypeRef,
            keys: *const CFTypeRef,
            values: *const CFTypeRef,
            num: isize,
            key_cb: *const c_void,
            value_cb: *const c_void,
        ) -> CFTypeRef;
        fn CFRelease(cf: CFTypeRef);
    }

    pub fn accessibility() -> bool {
        unsafe { AXIsProcessTrusted() }
    }

    pub fn screen() -> bool {
        unsafe { CGPreflightScreenCaptureAccess() }
    }

    /// 弹出“辅助功能”授权提示，并把本程序加入系统设置里的列表
    pub fn prompt_accessibility() {
        unsafe {
            let keys = [kAXTrustedCheckOptionPrompt];
            let values = [kCFBooleanTrue];
            let dict = CFDictionaryCreate(
                std::ptr::null(),
                keys.as_ptr(),
                values.as_ptr(),
                1,
                &kCFTypeDictionaryKeyCallBacks as *const c_void,
                &kCFTypeDictionaryValueCallBacks as *const c_void,
            );
            if !dict.is_null() {
                AXIsProcessTrustedWithOptions(dict);
                CFRelease(dict);
            }
        }
    }

    /// 弹出“屏幕录制”授权提示（每个程序系统只弹一次，之后只能去设置里开）
    pub fn prompt_screen() {
        unsafe {
            CGRequestScreenCaptureAccess();
        }
    }
}
