#![cfg_attr(all(not(debug_assertions), target_os = "windows"), windows_subsystem = "windows")]

mod crypto;
mod db;
mod pqc;
mod server;
mod win_native;

use crate::db::DEFAULT_DB_PATH;
use std::env;
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = env::args().collect();
    let mut port: u16 = 5173;
    let mut open_browser = true;
    let mut dev_mode = false;
    let mut vault_path = DEFAULT_DB_PATH.to_string();

    let mut i = 1;
    while i < args.len() {
        match args[i].as_str() {
            "--port" if i + 1 < args.len() => {
                if let Ok(p) = args[i + 1].parse::<u16>() {
                    port = p;
                }
                i += 2;
            }
            "--vault" if i + 1 < args.len() => {
                vault_path = args[i + 1].clone();
                i += 2;
            }
            "--no-browser" => {
                open_browser = false;
                i += 1;
            }
            "--dev" => {
                dev_mode = true;
                i += 1;
            }
            _ => {
                i += 1;
            }
        }
    }

    #[cfg(target_os = "windows")]
    unsafe {
        #[link(name = "shell32")]
        extern "system" {
            fn SetCurrentProcessExplicitAppUserModelID(app_id: *const u16) -> i32;
        }
        let app_id: Vec<u16> = "kartavya.securavault.rust.v3"
            .encode_utf16()
            .chain(Some(0))
            .collect();
        let _ = SetCurrentProcessExplicitAppUserModelID(app_id.as_ptr());
    }

    let frontend_dir = if dev_mode {
        let exe_dir = env::current_exe()
            .map(|p| p.parent().unwrap_or(&PathBuf::from(".")).to_path_buf())
            .unwrap_or_else(|_| PathBuf::from("."));
        let candidate = exe_dir.join("frontend");
        if candidate.exists() {
            Some(candidate)
        } else if PathBuf::from("frontend").exists() {
            Some(PathBuf::from("frontend"))
        } else {
            None
        }
    } else {
        None
    };

    println!("=================================================================");
    println!("   🛡️  SECURAVAULT 4.0 (RUST FORTRESS — POST-QUANTUM EDITION)");
    println!("=================================================================");
    println!("   [+] Encryption: AES-256-GCM + Argon2id(256MiB) + HKDF + ML-KEM-768/X25519 hybrid");
    println!("   [+] Active Vault File: {}", vault_path);
    println!(
        "   [+] Frontend Assets: {}",
        if frontend_dir.is_some() {
            "Live Dev Directory"
        } else {
            "Embedded Standalone Binary"
        }
    );

    match server::run_api_server("127.0.0.1", port, &vault_path, frontend_dir) {
        Ok((_server, _session, actual_port)) => {
            let app_url = format!("http://127.0.0.1:{}", actual_port);
            println!("   [+] Local Secure Server: {}", app_url);
            println!("   [+] Win32 Native Auto-Type & OS Clipboard Scrubber: ACTIVE");
            println!("=================================================================");

            if open_browser {
                #[cfg(target_os = "windows")]
                {
                    if native_window(&app_url).is_ok() {
                        return; // window closed -> process exits, RAM wiped
                    }
                }
                launch_app_window(&app_url);
            }

            loop {
                std::thread::sleep(std::time::Duration::from_secs(1));
            }
        }
        Err(e) => {
            eprintln!("❌ Fatal error starting SecuraVault: {}", e);
            std::process::exit(1);
        }
    }
}

fn launch_app_window(url: &str) {
    #[cfg(target_os = "windows")]
    {
        let candidates = [
            r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Microsoft\Edge\Application\msedge.exe",
            r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            r"C:\Program Files (x86)\Google\Chrome\Application\chrome.exe",
        ];
        for browser in candidates {
            if std::path::Path::new(browser).exists() {
                if std::process::Command::new(browser)
                    .arg(format!("--app={}", url))
                    .arg("--window-size=1280,820")
                    .spawn()
                    .is_ok()
                {
                    return;
                }
            }
        }
    }
    let _ = open::that(url);
}

#[cfg(target_os = "windows")]
fn native_window(url: &str) -> Result<(), String> {
    use tao::dpi::LogicalSize;
    use tao::event::{Event, WindowEvent};
    use tao::event_loop::{ControlFlow, EventLoop};
    use tao::window::WindowBuilder;
    use wry::WebViewBuilder;

    let event_loop = EventLoop::new();
    let window = WindowBuilder::new()
        .with_title("SecuraVault 4.0 - Post-Quantum Edition")
        .with_inner_size(LogicalSize::new(1280.0, 820.0))
        .with_min_inner_size(LogicalSize::new(900.0, 600.0))
        .build(&event_loop)
        .map_err(|e| e.to_string())?;
    let _webview = WebViewBuilder::new()
        .with_url(url)
        .with_devtools(false)
        .build(&window)
        .map_err(|e| e.to_string())?;

    event_loop.run(move |event, _, control_flow| {
        *control_flow = ControlFlow::Wait;
        if let Event::WindowEvent { event: WindowEvent::CloseRequested, .. } = event {
            *control_flow = ControlFlow::Exit;
        }
    });
}
