//! SmartAudit desktop shell.
//!
//! Starts the analysis sidecar (the same Python service as the web server, in desktop mode,
//! bound to 127.0.0.1) and hands the web view the ports to talk to. The store key for the
//! encrypted result store lives in the OS keychain and is passed to the sidecar through its
//! environment; it is never written to disk by this app.

use base64::Engine as _;
use rand::RngCore;
use serde::Serialize;
use std::net::TcpListener;
use std::sync::Mutex;
use tauri::{Manager, RunEvent};
use tauri_plugin_shell::{process::CommandChild, ShellExt};

const KEYCHAIN_SERVICE: &str = "smartaudit-desktop";
const KEYCHAIN_USER: &str = "store-key";
const MANIFEST_URL: &str = "https://huggingface.co/smartaudit/models/resolve/main/manifest.json";
const CONTRIB_BASE: &str = "https://contrib.smartaudit.example";

#[derive(Clone, Serialize)]
struct Runtime {
    api_port: u16,
    llama_port: u16,
    contrib_base: String,
}

struct Sidecar(Mutex<Option<CommandChild>>);

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .and_then(|l| l.local_addr())
        .map(|a| a.port())
        .unwrap_or(8787)
}

/// The 32-byte store key, created on first run and kept in the OS keychain.
fn store_key() -> Result<String, String> {
    let entry = keyring::Entry::new(KEYCHAIN_SERVICE, KEYCHAIN_USER).map_err(|e| e.to_string())?;
    match entry.get_password() {
        Ok(k) => Ok(k),
        Err(keyring::Error::NoEntry) => {
            let mut bytes = [0u8; 32];
            rand::thread_rng().fill_bytes(&mut bytes);
            let k = base64::engine::general_purpose::STANDARD.encode(bytes);
            entry.set_password(&k).map_err(|e| e.to_string())?;
            Ok(k)
        }
        Err(e) => Err(e.to_string()),
    }
}

#[tauri::command]
fn runtime_info(state: tauri::State<Runtime>) -> Runtime {
    state.inner().clone()
}

pub fn run() {
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .setup(|app| {
            let data_dir = app.path().app_data_dir()?;
            std::fs::create_dir_all(&data_dir)?;
            let key = store_key().map_err(|e| format!("keychain unavailable: {e}"))?;
            let rt = Runtime {
                api_port: free_port(),
                llama_port: free_port(),
                contrib_base: std::env::var("SMARTAUDIT_CONTRIB_BASE").unwrap_or_else(|_| CONTRIB_BASE.into()),
            };
            let llama_bin = app
                .path()
                .resource_dir()
                .map(|d| d.join("llama").join(if cfg!(windows) { "llama-server.exe" } else { "llama-server" }))
                .ok();
            let mut cmd = app
                .shell()
                .sidecar("smartaudit-analysis")?
                .env("SMARTAUDIT_MODE", "desktop")
                // Docker when the tool images are installed, otherwise tools found on PATH
                .env("SMARTAUDIT_SANDBOX", "auto")
                .env("SMARTAUDIT_PORT", rt.api_port.to_string())
                .env("SMARTAUDIT_LLAMA_PORT", rt.llama_port.to_string())
                .env("SMARTAUDIT_DATA_DIR", data_dir.to_string_lossy().to_string())
                .env("SMARTAUDIT_STORE_KEY", key)
                .env("SMARTAUDIT_MANIFEST", MANIFEST_URL)
                .env("SMARTAUDIT_ALLOWED_ORIGINS", "tauri://localhost,http://tauri.localhost,http://localhost:1420");
            if let Some(p) = llama_bin {
                cmd = cmd.env("SMARTAUDIT_LLAMA_BIN", p.to_string_lossy().to_string());
            }
            let (_rx, child) = cmd.spawn()?;
            app.manage(Sidecar(Mutex::new(Some(child))));
            app.manage(rt);
            Ok(())
        })
        .invoke_handler(tauri::generate_handler![runtime_info])
        .build(tauri::generate_context!())
        .expect("error while building SmartAudit");

    app.run(|handle, event| {
        if let RunEvent::Exit = event {
            if let Some(child) = handle.state::<Sidecar>().0.lock().ok().and_then(|mut c| c.take()) {
                let _ = child.kill();
            }
        }
    });
}
