#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::process;

fn main() {
    #[cfg(target_os = "linux")]
    if should_reexec_with_dmabuf_disabled() {
        reexec_without_dmabuf();
    }

    let args: Vec<String> = std::env::args().collect();
    let profile = parse_arg_value(&args, "--profile");
    let smoke_test = args.iter().any(|a| a == "--smoke-test");
    let ui_bridge_flag_present = has_arg_flag(&args, "--ui-bridge");
    let ui_e2e_flag_present = has_arg_flag(&args, "--ui-e2e");
    let ui_bridge_requested = parse_arg_value(&args, "--ui-bridge");
    let ui_e2e_requested = parse_arg_value(&args, "--ui-e2e");

    // Fail closed: a release binary without `ui-bridge` must refuse `--ui-bridge`
    // (including a bare flag without a listen addr) rather than opening a normal GUI
    // or exposing a headless loopback HTTP IPC bridge in production builds.
    #[cfg(not(any(test, debug_assertions, feature = "ui-bridge")))]
    if ui_bridge_flag_present || ui_bridge_requested.is_some() {
        eprintln!(
            "error: this wpmmcc-desktop build does not include the `ui-bridge` feature; \
             rebuild with `--features ui-bridge` (or use a debug build) to run --ui-bridge"
        );
        process::exit(2);
    }

    #[cfg(any(test, debug_assertions, feature = "ui-bridge"))]
    let _ = ui_bridge_flag_present;
    #[cfg(any(test, debug_assertions, feature = "ui-bridge"))]
    let ui_bridge = ui_bridge_requested;
    #[cfg(not(any(test, debug_assertions, feature = "ui-bridge")))]
    let ui_bridge: Option<String> = None;

    // Fail closed: a release binary without `ui-e2e` must refuse `--ui-e2e`
    // (including a bare flag without a report path) rather than opening a normal GUI forever.
    #[cfg(not(any(test, debug_assertions, feature = "ui-e2e")))]
    if ui_e2e_flag_present || ui_e2e_requested.is_some() {
        eprintln!(
            "error: this wpmmcc-desktop build does not include the `ui-e2e` feature; \
             rebuild with `--features ui-e2e` (or use a debug build) to run --ui-e2e"
        );
        process::exit(2);
    }

    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    let _ = ui_e2e_flag_present;
    #[cfg(any(test, debug_assertions, feature = "ui-e2e"))]
    let ui_e2e = ui_e2e_requested;
    #[cfg(not(any(test, debug_assertions, feature = "ui-e2e")))]
    let ui_e2e: Option<String> = None;

    if smoke_test {
        let code = wpmmcc_desktop_lib::run_smoke_test(profile.as_deref());
        process::exit(code);
    }

    if let Some(listen_addr) = ui_bridge {
        let code = wpmmcc_desktop_lib::run_ui_bridge(profile.as_deref(), &listen_addr);
        process::exit(code);
    }

    wpmmcc_desktop_lib::run_with_options(profile.as_deref(), ui_e2e.as_deref());
}

fn has_arg_flag(args: &[String], flag: &str) -> bool {
    let prefix = format!("{flag}=");
    args.iter().any(|arg| arg == flag || arg.starts_with(&prefix))
}

fn parse_arg_value(args: &[String], flag: &str) -> Option<String> {
    for (idx, arg) in args.iter().enumerate() {
        if arg == flag {
            return args.get(idx + 1).cloned();
        }
        if let Some(val) = arg.strip_prefix(&format!("{flag}=")) {
            return Some(val.to_string());
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::{has_arg_flag, parse_arg_value};

    #[test]
    fn b02_arg_flag_detection_catches_bare_and_valued_test_flags() {
        let bare: Vec<String> = vec!["wpmmcc-desktop".into(), "--ui-e2e".into()];
        assert!(has_arg_flag(&bare, "--ui-e2e"));
        assert_eq!(parse_arg_value(&bare, "--ui-e2e"), None);
        assert!(!has_arg_flag(&bare, "--ui-bridge"));

        let valued: Vec<String> = vec![
            "wpmmcc-desktop".into(),
            "--ui-bridge=127.0.0.1:0".into(),
            "--profile".into(),
            "demo".into(),
        ];
        assert!(has_arg_flag(&valued, "--ui-bridge"));
        assert_eq!(
            parse_arg_value(&valued, "--ui-bridge").as_deref(),
            Some("127.0.0.1:0")
        );
        assert_eq!(parse_arg_value(&valued, "--profile").as_deref(), Some("demo"));
    }
}

#[cfg(target_os = "linux")]
fn should_reexec_with_dmabuf_disabled() -> bool {
    if std::env::var_os("WEBKIT_DISABLE_DMABUF_RENDERER").is_some()
        || std::env::var_os("WPMMCC_WEBKIT_GUARD").is_some()
    {
        return false;
    }
    let is_wayland = std::env::var("XDG_SESSION_TYPE")
        .map(|v| v.eq_ignore_ascii_case("wayland"))
        .unwrap_or(false)
        || std::env::var_os("WAYLAND_DISPLAY").is_some();
    let has_nvidia = std::path::Path::new("/dev/nvidia0").exists()
        || std::path::Path::new("/proc/driver/nvidia/version").exists();
    is_wayland || has_nvidia
}

#[cfg(target_os = "linux")]
fn reexec_without_dmabuf() {
    if let Ok(exe) = std::env::current_exe() {
        let args: Vec<String> = std::env::args().skip(1).collect();
        if let Ok(status) = std::process::Command::new(exe)
            .args(args)
            .env("WEBKIT_DISABLE_DMABUF_RENDERER", "1")
            .env("WPMMCC_WEBKIT_GUARD", "1")
            .status()
        {
            process::exit(status.code().unwrap_or(0));
        }
    }
}
