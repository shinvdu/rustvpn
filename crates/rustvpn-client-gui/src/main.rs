//! Tauri 2 shell for the RustVPN desktop client.
//!
//! The tunnel lives in `rustvpn-clientd`; this process is unprivileged and
//! only talks to it over the local Unix socket (Linux) or the local named pipe
//! (Windows).

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use rustvpn_client_ipc::{Client, EngineStatus, EventStream, LogLine, ProfileSpec};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{Emitter, Manager, WindowEvent};

mod daemon_identity;
#[cfg(windows)]
mod windows_platform;

const KEYRING_SERVICE: &str = "rustvpn-client";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum UiLang {
    Zh,
    En,
    Ru,
}

impl UiLang {
    fn parse(tag: &str) -> Self {
        let tag = tag.trim().to_ascii_lowercase();
        if tag.starts_with("zh") {
            Self::Zh
        } else if tag.starts_with("ru") {
            Self::Ru
        } else {
            Self::En
        }
    }

    fn tray_labels(self) -> [&'static str; 3] {
        match self {
            Self::Zh => ["打开 RustVPN", "断开", "退出"],
            Self::En => ["Open RustVPN", "Disconnect", "Quit"],
            Self::Ru => ["Открыть RustVPN", "Отключить", "Выйти"],
        }
    }

    /// Map the low 10 bits of a Windows `LANGID` (the primary language id) to
    /// the supported UI languages.  Chinese and Russian are the only
    /// non-English languages we ship; everything else falls back to English.
    #[cfg_attr(not(windows), allow(dead_code))] // used by Windows + unit tests
    fn from_windows_primary_language(primary: u16) -> Self {
        match primary {
            0x04 => Self::Zh,
            0x19 => Self::Ru,
            _ => Self::En,
        }
    }
}

#[cfg(windows)]
fn initial_language() -> UiLang {
    let langid = windows_platform::user_ui_language();
    UiLang::from_windows_primary_language(langid & 0x03ff)
}

#[cfg(not(windows))]
fn initial_language() -> UiLang {
    ["LC_ALL", "LC_MESSAGES", "LANG"]
        .iter()
        .find_map(|name| std::env::var(name).ok())
        .map(|value| UiLang::parse(&value))
        .unwrap_or(UiLang::En)
}

struct TrayItems {
    show: MenuItem<tauri::Wry>,
    disconnect: MenuItem<tauri::Wry>,
    quit: MenuItem<tauri::Wry>,
}

struct AppState {
    tray_available: Arc<AtomicBool>,
    tray_items: Mutex<Option<TrayItems>>,
    language: Mutex<UiLang>,
    /// Profiles found on disk that could not be parsed.  Kept so the UI can
    /// report them instead of silently hiding the files.
    profile_errors: Mutex<Vec<ProfileLoadError>>,
}

#[derive(Clone, Debug, serde::Serialize)]
struct ProfileLoadError {
    path: String,
    message: String,
}

#[derive(Clone, Debug, serde::Serialize)]
struct ImportedProfile {
    profile: ProfileSpec,
    /// `created`, `updated` or `unchanged`.
    outcome: String,
    /// Name of the profile whose file was replaced, when `outcome=updated`.
    replaced_name: Option<String>,
}

/// Refuse oversized files before the YAML parser allocates anything.
const MAX_IMPORT_BYTES: usize = 256 * 1024;

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[tauri::command]
async fn daemon_info() -> Result<serde_json::Value, String> {
    let endpoint = daemon_endpoint();
    Ok(serde_json::json!({
        // `socket` is kept for older UI builds; it is the pipe path on Windows.
        "socket": endpoint.to_string_lossy(),
        "endpoint": endpoint.to_string_lossy(),
        "endpoint_kind": if cfg!(windows) { "named-pipe" } else { "unix-socket" },
        "platform": if cfg!(windows) { "windows" } else { "unix" },
        "profiles_dir": profiles_dir().to_string_lossy(),
        "min_inner_mtu": min_inner_mtu(),
        "autostart_kind": if cfg!(windows) { "registry" } else { "xdg" },
        "version": env!("CARGO_PKG_VERSION"),
    }))
}

fn daemon_endpoint() -> PathBuf {
    #[cfg(unix)]
    {
        rustvpn_client_ipc::candidate_socket_paths()
            .into_iter()
            .find(|path| path.exists())
            .unwrap_or_else(rustvpn_client_ipc::default_socket_path)
    }
    #[cfg(windows)]
    {
        // `Path::exists` is unreliable for a named pipe: the object exists
        // only while a server instance is listening.  Always show the pipe.
        rustvpn_client_ipc::default_socket_path()
    }
}

#[cfg(windows)]
fn min_inner_mtu() -> usize {
    windows_platform::MIN_INNER_MTU
}

#[cfg(not(windows))]
fn min_inner_mtu() -> usize {
    rustvpn_client_ipc::MIN_TAP_IP_MTU
}

fn describe_endpoint_error(path: &Path, error: &rustvpn_client_ipc::client::ClientError) -> String {
    #[cfg(windows)]
    {
        if let rustvpn_client_ipc::client::ClientError::Io(io_error) = error {
            return windows_platform::describe_connect_error(path, io_error);
        }
    }
    format!("{}: {error}", path.display())
}

#[tauri::command]
async fn get_status() -> Result<EngineStatus, String> {
    let mut client = ipc_client(Duration::from_secs(2)).await?;
    tokio::time::timeout(Duration::from_secs(2), client.status())
        .await
        .map_err(|_| "daemon status timed out".to_string())?
        .map_err(|error| error.to_string())
}

/// Verify the local IPC peer before a passphrase crosses the boundary.
///
/// On Unix `SO_PEERCRED` plus the socket path are the existing trust model.
/// On Windows the pipe DACL only identifies the same user, so the server image
/// and Authenticode publisher are checked as well.
#[cfg(windows)]
fn verify_daemon_before_password(client: &Client) -> Result<(), String> {
    let pid = client
        .server_pid()
        .map_err(|error| format!("read named-pipe server PID: {error}"))?;
    let info = windows_platform::verify_pipe_server(pid)
        .map_err(|error| format!("refusing to send the passphrase: {error}"))?;
    eprintln!(
        "named-pipe server verified: pid={} user={} image={} publisher={:?} trust={}",
        info.pid,
        info.user_sid,
        info.image,
        info.publisher,
        info.trust.as_str()
    );
    Ok(())
}

#[cfg(not(windows))]
#[allow(dead_code)]
fn verify_daemon_before_password(_client: &Client) -> Result<(), String> {
    Ok(())
}

#[tauri::command]
async fn connect(profile: ProfileSpec, password: String) -> Result<(), String> {
    if password.is_empty() {
        return Err("passphrase is empty".into());
    }
    let mut client = ipc_client(Duration::from_secs(3)).await?;
    tokio::time::timeout(
        Duration::from_secs(5),
        client.connect_profile(profile, password),
    )
    .await
    .map_err(|_| "daemon did not answer".to_string())?
    .map_err(|error| error.to_string())
}

#[tauri::command]
async fn disconnect() -> Result<(), String> {
    let mut client = ipc_client(Duration::from_secs(3)).await?;
    tokio::time::timeout(Duration::from_secs(5), client.disconnect())
        .await
        .map_err(|_| "daemon did not answer".to_string())?
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_logs(limit: u32) -> Result<Vec<LogLine>, String> {
    let mut client = ipc_client(Duration::from_secs(2)).await?;
    tokio::time::timeout(Duration::from_secs(3), client.logs(limit))
        .await
        .map_err(|_| "daemon logs timed out".to_string())?
        .map_err(|error| error.to_string())
}

#[tauri::command]
async fn get_password(profile_name: String) -> Result<Option<String>, String> {
    tokio::task::spawn_blocking(move || keyring_get(&profile_name))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn save_password(profile_name: String, password: String) -> Result<(), String> {
    let password = zeroize::Zeroizing::new(password);
    tokio::task::spawn_blocking(move || keyring_save(&profile_name, password.as_str()))
        .await
        .map_err(|error| error.to_string())?
}

#[tauri::command]
async fn delete_password(profile_name: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || keyring_delete(&profile_name))
        .await
        .map_err(|error| error.to_string())?
}

// No plaintext fallback: if the platform store fails the command returns an
// error and the UI keeps prompting for the passphrase.  Windows uses the
// Credential Manager (`windows-native`), Linux keeps Secret Service.
fn keyring_get(profile_name: &str) -> Result<Option<String>, String> {
    match keyring_entry(profile_name)?.get_password() {
        Ok(password) => Ok(Some(password)),
        Err(keyring::Error::NoEntry) => Ok(None),
        Err(error) => Err(error.to_string()),
    }
}

fn keyring_save(profile_name: &str, password: &str) -> Result<(), String> {
    keyring_entry(profile_name)?
        .set_password(password)
        .map_err(|error| error.to_string())
}

fn keyring_delete(profile_name: &str) -> Result<(), String> {
    match keyring_entry(profile_name)?.delete_credential() {
        Ok(()) | Err(keyring::Error::NoEntry) => Ok(()),
        Err(error) => Err(error.to_string()),
    }
}

#[tauri::command]
fn system_language(state: tauri::State<'_, AppState>) -> String {
    match state.language.lock().map(|language| *language) {
        Ok(UiLang::Zh) => "zh".into(),
        Ok(UiLang::Ru) => "ru".into(),
        _ => "en".into(),
    }
}

#[tauri::command]
fn set_ui_language(lang: String, state: tauri::State<'_, AppState>) -> Result<(), String> {
    let language = UiLang::parse(&lang);
    if let Ok(mut current) = state.language.lock() {
        *current = language;
    }
    let [show, disconnect, quit] = language.tray_labels();
    if let Ok(items) = state.tray_items.lock() {
        if let Some(items) = items.as_ref() {
            items
                .show
                .set_text(show)
                .map_err(|error| error.to_string())?;
            items
                .disconnect
                .set_text(disconnect)
                .map_err(|error| error.to_string())?;
            items
                .quit
                .set_text(quit)
                .map_err(|error| error.to_string())?;
        }
    }
    Ok(())
}

fn updater_settings_ready(value: &serde_json::Value) -> bool {
    let endpoints_ready = value
        .get("endpoints")
        .and_then(|endpoints| endpoints.as_array())
        .is_some_and(|endpoints| {
            endpoints.iter().any(|endpoint| {
                endpoint
                    .as_str()
                    .is_some_and(|text| !text.trim().is_empty())
            })
        });
    let pubkey_ready = value
        .get("pubkey")
        .and_then(|key| key.as_str())
        .is_some_and(|text| !text.trim().is_empty());
    endpoints_ready && pubkey_ready
}

#[tauri::command]
fn updater_info(app: tauri::AppHandle) -> serde_json::Value {
    let configured = app
        .config()
        .plugins
        .0
        .get("updater")
        .is_some_and(updater_settings_ready);
    // Windows installs ship as a signed MSI with a LocalSystem service;
    // in-app replacement of service binaries is disabled by design (M5).
    let managed_by_msi = cfg!(windows);
    serde_json::json!({
        "enabled": !managed_by_msi && cfg!(feature = "updater") && configured,
        "managed_by_msi": managed_by_msi,
        "version": env!("CARGO_PKG_VERSION"),
    })
}

#[cfg(feature = "updater")]
#[tauri::command]
async fn check_update(app: tauri::AppHandle) -> Result<serde_json::Value, String> {
    use tauri_plugin_updater::UpdaterExt;
    if cfg!(windows) {
        return Err("in-app updates are disabled on Windows; use a signed MSI".into());
    }
    let update = app
        .updater()
        .map_err(|error| error.to_string())?
        .check()
        .await
        .map_err(|error| error.to_string())?;
    Ok(match update {
        Some(update) => serde_json::json!({
            "available": true,
            "version": update.version,
        }),
        None => serde_json::json!({ "available": false }),
    })
}

#[cfg(not(feature = "updater"))]
#[tauri::command]
async fn check_update() -> Result<serde_json::Value, String> {
    Err("updater is not enabled in this build".into())
}

#[cfg(feature = "updater")]
#[tauri::command]
async fn install_update(app: tauri::AppHandle) -> Result<(), String> {
    use tauri_plugin_updater::UpdaterExt;
    if cfg!(windows) {
        return Err("in-app updates are disabled on Windows; use a signed MSI".into());
    }
    let update = app
        .updater()
        .map_err(|error| error.to_string())?
        .check()
        .await
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "no update available".to_string())?;
    update
        .download_and_install(|_, _| {}, || {})
        .await
        .map_err(|error| error.to_string())
}

#[cfg(not(feature = "updater"))]
#[tauri::command]
async fn install_update() -> Result<(), String> {
    Err("updater is not enabled in this build".into())
}

#[cfg(windows)]
#[tauri::command]
fn autostart_enabled() -> Result<bool, String> {
    windows_platform::autostart_enabled()
}

#[cfg(windows)]
#[tauri::command]
fn set_autostart(enabled: bool) -> Result<(), String> {
    windows_platform::set_autostart(enabled)
}

#[cfg(not(windows))]
#[tauri::command]
fn autostart_enabled() -> bool {
    autostart_path().is_some_and(|path| path.exists())
}

#[cfg(not(windows))]
#[tauri::command]
fn set_autostart(enabled: bool) -> Result<(), String> {
    let path =
        autostart_path().ok_or_else(|| "cannot determine autostart directory".to_string())?;
    if !enabled {
        match std::fs::remove_file(&path) {
            Ok(()) => return Ok(()),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => return Err(error.to_string()),
        }
    }
    let exe = std::env::current_exe().map_err(|error| error.to_string())?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|error| error.to_string())?;
    }
    let exec = exe.to_string_lossy().replace('"', "\\\"");
    let desktop = format!(
        "[Desktop Entry]\nType=Application\nName=RustVPN\nExec=\"{exec}\"\nTerminal=false\nX-GNOME-Autostart-enabled=true\n"
    );
    std::fs::write(path, desktop).map_err(|error| error.to_string())
}

fn keyring_entry(profile_name: &str) -> Result<keyring::Entry, String> {
    keyring::Entry::new(KEYRING_SERVICE, profile_name).map_err(|error| error.to_string())
}

#[cfg(not(windows))]
fn autostart_path() -> Option<PathBuf> {
    let base = if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        PathBuf::from(dir)
    } else {
        PathBuf::from(std::env::var_os("HOME")?).join(".config")
    };
    Some(base.join("autostart").join("rustvpn-client.desktop"))
}

#[tauri::command]
fn list_profiles(state: tauri::State<'_, AppState>) -> Result<Vec<ProfileSpec>, String> {
    let (profiles, errors) = collect_profiles(&profiles_dir())?;
    if let Ok(mut slot) = state.profile_errors.lock() {
        *slot = errors;
    }
    Ok(profiles)
}

/// Return the parse failures recorded by the most recent `list_profiles`.
#[tauri::command]
fn profile_errors(state: tauri::State<'_, AppState>) -> Vec<ProfileLoadError> {
    state
        .profile_errors
        .lock()
        .map(|errors| errors.clone())
        .unwrap_or_default()
}

fn collect_profiles(dir: &Path) -> Result<(Vec<ProfileSpec>, Vec<ProfileLoadError>), String> {
    if !dir.exists() {
        return Ok((Vec::new(), Vec::new()));
    }
    // Tighten a directory written by an older build before listing it.
    let _ = set_dir_private(dir);
    let entries = std::fs::read_dir(dir).map_err(|error| error.to_string())?;
    let mut profiles = Vec::new();
    let mut errors = Vec::new();
    for entry in entries.flatten() {
        let path = entry.path();
        if !matches!(
            path.extension().and_then(|value| value.to_str()),
            Some("yaml" | "yml")
        ) {
            continue;
        }
        let _ = set_file_private(&path);
        match read_profile(&path) {
            Ok(profile) => profiles.push(profile),
            Err(error) => {
                let message = describe_profile_error(&error);
                eprintln!("profile {} not loaded: {message}", path.display());
                errors.push(ProfileLoadError {
                    path: path.display().to_string(),
                    message,
                });
            }
        }
    }
    profiles.sort_by_key(|a| a.name.to_lowercase());
    errors.sort_by(|a, b| a.path.cmp(&b.path));
    Ok((profiles, errors))
}

/// Make legacy `mtu: auto`/`mtu: 0` failures actionable instead of a generic
/// parse error.  These files were valid in older builds but v1 requires a
/// numeric two-sided wire MTU.
fn describe_profile_error(error: &str) -> String {
    if error.contains("mtu: auto") || error.contains("mtu: 0") {
        format!(
            "legacy profile rejected: {error}. Migrate it to the numeric wire MTU shared \
             with the server (for example 1515); see docs/client-ui.md"
        )
    } else {
        error.to_string()
    }
}

#[tauri::command]
async fn save_profile(profile: ProfileSpec, previous_name: Option<String>) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let dir = profiles_dir();
        save_profile_at(&dir, &profile, previous_name.as_deref())?;
        if let Some(previous) = previous_name.as_deref() {
            if previous != profile.name {
                let _ = keyring_delete(previous);
            }
        }
        Ok(())
    })
    .await
    .map_err(|error| error.to_string())?
}

fn validate_profile_fields(profile: &ProfileSpec) -> Result<(), String> {
    if profile.name.trim().is_empty() {
        return Err("profile name is empty".into());
    }
    if profile.remote.trim().is_empty() {
        return Err("remote address is empty".into());
    }
    if profile.verifier.trim().is_empty() {
        return Err("verifier is empty".into());
    }
    // Defense in depth before serializer/file IO: the daemon is still the
    // authoritative validator, but a compromised webview must not persist a
    // non-numeric or out-of-range MTU (and serialization itself rejects 0).
    profile.validate_mtu()
}

fn write_profile_atomic(dir: &Path, file: &Path, profile: &ProfileSpec) -> Result<(), String> {
    let yaml = serde_yaml_ng::to_string(profile).map_err(|error| error.to_string())?;
    let tmp = dir.join(format!(
        ".{}.{}.tmp",
        std::process::id(),
        TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::write(&tmp, yaml).map_err(|error| error.to_string())?;
    if let Err(error) = set_file_private(&tmp) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error);
    }
    if let Err(error) = std::fs::rename(&tmp, file) {
        let _ = std::fs::remove_file(&tmp);
        return Err(error.to_string());
    }
    Ok(())
}

fn save_profile_at(
    dir: &Path,
    profile: &ProfileSpec,
    previous_name: Option<&str>,
) -> Result<(), String> {
    validate_profile_fields(profile)?;
    std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    set_dir_private(dir)?;

    let stem = file_stem(&profile.name)?;
    let file = dir.join(format!("{stem}.yaml"));
    let previous_stem = previous_name.map(file_stem).transpose()?;
    let editing_same_file = previous_stem
        .as_deref()
        .is_some_and(|previous| previous.eq_ignore_ascii_case(&stem));
    if file.exists() && !editing_same_file {
        return match read_profile(&file) {
            Ok(existing) => Err(format!(
                "profile file name collides with existing profile {:?}",
                existing.name
            )),
            Err(_) => Err(format!(
                "profile file {} already exists and cannot be parsed; move it aside first",
                file.display()
            )),
        };
    }

    write_profile_atomic(dir, &file, profile)?;

    if let Some(previous_stem) = previous_stem {
        // NTFS is case-insensitive: `Office.yaml` and `office.yaml` are the
        // same file.  Removing a "different" path would delete the file we
        // just wrote.  Only remove when the sanitized stems really differ.
        if !previous_stem.eq_ignore_ascii_case(&stem) {
            let old = dir.join(format!("{previous_stem}.yaml"));
            let _ = std::fs::remove_file(old);
        }
    }
    Ok(())
}

/// Import a profile YAML chosen in the GUI.
///
/// The webview sends the file contents; this command owns parsing, validation,
/// collision handling and the owner-only atomic write.  A `.pass` file picked
/// alongside the YAML is stored by the UI through `save_password`.  Any old
/// keychain entry is cleared whenever a profile is created or replaced so a
/// passphrase for a previous verifier is never offered again.
#[tauri::command]
async fn import_profile(
    text: String,
    file_name: String,
    overwrite: bool,
) -> Result<ImportedProfile, String> {
    tokio::task::spawn_blocking(move || {
        let dir = profiles_dir();
        let imported = import_profile_at(&dir, &text, &file_name, overwrite)?;
        if imported.outcome != "unchanged" {
            if let Some(replaced) = imported.replaced_name.as_deref() {
                let _ = keyring_delete(replaced);
            }
            let _ = keyring_delete(&imported.profile.name);
        }
        Ok(imported)
    })
    .await
    .map_err(|error| error.to_string())?
}

fn import_profile_at(
    dir: &Path,
    text: &str,
    file_name: &str,
    overwrite: bool,
) -> Result<ImportedProfile, String> {
    if text.len() > MAX_IMPORT_BYTES {
        return Err(format!(
            "profile file is too large (limit {MAX_IMPORT_BYTES} bytes)"
        ));
    }
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut profile: ProfileSpec = serde_yaml_ng::from_str(text)
        .map_err(|error| format!("cannot parse profile YAML: {error}"))?;
    if profile.name.trim().is_empty() {
        let base = file_name
            .trim()
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or(file_name);
        let stem = Path::new(base)
            .file_stem()
            .and_then(|stem| stem.to_str())
            .map(str::trim)
            .filter(|stem| !stem.is_empty())
            .ok_or_else(|| {
                "profile name is empty and the selected file has no usable name".to_string()
            })?;
        profile.name = stem.to_string();
    }
    validate_profile_fields(&profile)?;
    std::fs::create_dir_all(dir).map_err(|error| error.to_string())?;
    set_dir_private(dir)?;

    let stem = file_stem(&profile.name)?;
    let file = dir.join(format!("{stem}.yaml"));
    let mut replaced_name = None;
    let outcome;
    if file.exists() {
        match read_profile(&file) {
            Ok(existing) if existing == profile => {
                return Ok(ImportedProfile {
                    profile,
                    outcome: "unchanged".into(),
                    replaced_name: None,
                });
            }
            Ok(existing) if !overwrite => {
                return Err(format!("PROFILE_EXISTS:{}", existing.name));
            }
            Ok(existing) => {
                replaced_name = Some(existing.name);
                outcome = "updated";
            }
            Err(_) if !overwrite => {
                return Err(format!("PROFILE_EXISTS:{stem}"));
            }
            Err(_) => {
                replaced_name = Some(stem);
                outcome = "updated";
            }
        }
    } else {
        outcome = "created";
    }
    write_profile_atomic(dir, &file, &profile)?;
    Ok(ImportedProfile {
        profile,
        outcome: outcome.into(),
        replaced_name,
    })
}

#[tauri::command]
async fn delete_profile(name: String) -> Result<(), String> {
    tokio::task::spawn_blocking(move || {
        let file = profile_path(&profiles_dir(), &name)?;
        if file.exists() {
            std::fs::remove_file(file).map_err(|error| error.to_string())?;
        }
        let _ = keyring_delete(&name);
        Ok(())
    })
    .await
    .map_err(|error| error.to_string())?
}

fn profile_path(dir: &Path, name: &str) -> Result<PathBuf, String> {
    Ok(dir.join(format!("{}.yaml", file_stem(name)?)))
}

fn read_profile(path: &Path) -> Result<ProfileSpec, String> {
    let text = std::fs::read_to_string(path).map_err(|error| error.to_string())?;
    // Windows editors (including Notepad) may prepend a UTF-8 BOM.  The YAML
    // parser would report "more than one document" and silently hide the
    // profile, so strip it before parsing.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    serde_yaml_ng::from_str(text).map_err(|error| error.to_string())
}

async fn ipc_client(timeout: Duration) -> Result<Client, String> {
    let mut last_error = "client daemon is not reachable".to_string();
    for path in rustvpn_client_ipc::candidate_socket_paths() {
        match tokio::time::timeout(timeout, Client::connect(&path)).await {
            Ok(Ok(client)) => {
                #[cfg(windows)]
                verify_daemon_before_password(&client)?;
                return Ok(client);
            }
            Ok(Err(error)) => last_error = describe_endpoint_error(&path, &error),
            Err(_) => last_error = format!("{}: timed out", path.display()),
        }
    }
    Err(last_error)
}

/// Subscribe only after the same server-identity check used for commands.
async fn subscribe_verified(path: &Path) -> Result<EventStream, String> {
    #[cfg(windows)]
    {
        let stream = tokio::time::timeout(
            Duration::from_secs(2),
            rustvpn_client_ipc::transport::connect(path),
        )
        .await
        .map_err(|_| format!("{}: timed out", path.display()))?
        .map_err(|error| {
            describe_endpoint_error(path, &rustvpn_client_ipc::client::ClientError::Io(error))
        })?;
        let pid = rustvpn_client_ipc::transport::pipe_server_pid(&stream)
            .map_err(|error| format!("read named-pipe server PID: {error}"))?;
        windows_platform::verify_pipe_server(pid)?;
        EventStream::subscribe_stream(stream)
            .await
            .map_err(|error| error.to_string())
    }
    #[cfg(not(windows))]
    {
        EventStream::subscribe(path)
            .await
            .map_err(|error| error.to_string())
    }
}

fn spawn_event_listener(app: tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        loop {
            let mut connected = false;
            for path in rustvpn_client_ipc::candidate_socket_paths() {
                let subscribed =
                    tokio::time::timeout(Duration::from_secs(3), subscribe_verified(&path)).await;
                let Ok(Ok(mut stream)) = subscribed else {
                    continue;
                };
                connected = true;
                eprintln!("daemon event subscription established: {}", path.display());
                let _ = app.emit("daemon-online", ());
                loop {
                    match stream.next().await {
                        Ok(Some(event)) => {
                            if let Err(error) = app.emit("daemon-event", event) {
                                eprintln!("emit daemon event: {error}");
                            }
                        }
                        Ok(None) => {
                            eprintln!("daemon event stream closed");
                            break;
                        }
                        Err(error) => {
                            eprintln!("daemon event stream failed: {error}");
                            break;
                        }
                    }
                }
                break;
            }
            if !connected {
                eprintln!("daemon event subscription failed for all endpoint candidates");
            }
            let _ = app.emit("daemon-offline", ());
            tokio::time::sleep(Duration::from_secs(2)).await;
        }
    });
}

#[cfg(windows)]
fn profiles_dir() -> PathBuf {
    windows_platform::profiles_dir()
}

#[cfg(not(windows))]
fn profiles_dir() -> PathBuf {
    if let Some(dir) = std::env::var_os("XDG_CONFIG_HOME") {
        if !dir.is_empty() {
            return PathBuf::from(dir).join("rustvpn").join("profiles");
        }
    }
    let home = std::env::var_os("HOME").unwrap_or_else(|| "/tmp".into());
    PathBuf::from(home)
        .join(".config")
        .join("rustvpn")
        .join("profiles")
}

fn file_stem(name: &str) -> Result<String, String> {
    let mut stem = String::new();
    for ch in name.trim().chars() {
        if ch.is_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            stem.push(ch);
        } else {
            stem.push('-');
        }
        if stem.len() >= 64 {
            break;
        }
    }
    if stem.is_empty() || stem == "." || stem == ".." {
        return Err("profile name cannot be used as a file name".into());
    }
    #[cfg(windows)]
    {
        // Windows reserved devices are reserved even with an extension
        // (`CON.yaml` opens the console device).
        let base = stem.split('.').next().unwrap_or(&stem);
        const RESERVED: &[&str] = &[
            "CON", "PRN", "AUX", "NUL", "COM1", "COM2", "COM3", "COM4", "COM5", "COM6", "COM7",
            "COM8", "COM9", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5", "LPT6", "LPT7", "LPT8", "LPT9",
        ];
        if RESERVED.iter().any(|name| name.eq_ignore_ascii_case(base)) || stem.ends_with('.') {
            return Err(format!("profile name {stem:?} is reserved on Windows"));
        }
    }
    Ok(stem)
}

fn set_file_private(path: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(path) {
            let mut perms = meta.permissions();
            perms.set_mode(0o600);
            let _ = std::fs::set_permissions(path, perms);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        windows_platform::harden_file(path)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
        Ok(())
    }
}

fn set_dir_private(dir: &Path) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Ok(meta) = std::fs::metadata(dir) {
            let mut perms = meta.permissions();
            perms.set_mode(0o700);
            let _ = std::fs::set_permissions(dir, perms);
        }
        Ok(())
    }
    #[cfg(windows)]
    {
        windows_platform::harden_dir(dir)
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = dir;
        Ok(())
    }
}

fn main() {
    let builder =
        tauri::Builder::default().plugin(tauri_plugin_single_instance::init(|app, _argv, _cwd| {
            show_main(app);
        }));
    #[cfg(feature = "updater")]
    let builder = builder.plugin(tauri_plugin_updater::Builder::new().build());
    builder
        .setup(move |app| {
            let state = AppState {
                tray_available: Arc::new(AtomicBool::new(false)),
                tray_items: Mutex::new(None),
                language: Mutex::new(initial_language()),
                profile_errors: Mutex::new(Vec::new()),
            };
            app.manage(state);
            if let Err(error) = setup_tray(app) {
                eprintln!("tray unavailable: {error}");
            }
            // The HKCU Run entry passes `--minimized`; hide the window only
            // when a tray icon exists so the app stays reachable.
            #[cfg(windows)]
            if windows_platform::start_minimized() {
                let tray = app
                    .state::<AppState>()
                    .tray_available
                    .load(Ordering::Relaxed);
                if tray {
                    if let Some(window) = app.get_webview_window("main") {
                        let _ = window.hide();
                    }
                }
            }
            spawn_event_listener(app.handle().clone());
            Ok(())
        })
        .on_window_event(|window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                let tray = window
                    .app_handle()
                    .state::<AppState>()
                    .tray_available
                    .load(Ordering::Relaxed);
                if tray {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            daemon_info,
            get_status,
            connect,
            disconnect,
            get_logs,
            list_profiles,
            profile_errors,
            save_profile,
            import_profile,
            delete_profile,
            get_password,
            save_password,
            delete_password,
            autostart_enabled,
            set_autostart,
            system_language,
            set_ui_language,
            updater_info,
            check_update,
            install_update
        ])
        .run(tauri::generate_context!())
        .expect("error while running RustVPN client");
}

fn setup_tray(app: &tauri::App) -> tauri::Result<()> {
    let language = app
        .state::<AppState>()
        .language
        .lock()
        .map(|lang| *lang)
        .unwrap_or(UiLang::En);
    let [show_label, disconnect_label, quit_label] = language.tray_labels();
    let show = MenuItem::with_id(app, "show", show_label, true, None::<&str>)?;
    let disconnect = MenuItem::with_id(app, "disconnect", disconnect_label, true, None::<&str>)?;
    let quit = MenuItem::with_id(app, "quit", quit_label, true, None::<&str>)?;
    let menu = Menu::with_items(app, &[&show, &disconnect, &quit])?;
    let Some(icon) = app.default_window_icon().cloned() else {
        return Ok(());
    };
    TrayIconBuilder::with_id("main")
        .icon(icon)
        .tooltip("RustVPN")
        .menu(&menu)
        .on_menu_event(|app, event| match event.id().as_ref() {
            "show" => show_main(app),
            "disconnect" => spawn_disconnect(app),
            "quit" => quit_app(app),
            _ => {}
        })
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show_main(tray.app_handle());
            }
        })
        .build(app)?;
    let state = app.state::<AppState>();
    state.tray_available.store(true, Ordering::Relaxed);
    if let Ok(mut slot) = state.tray_items.lock() {
        *slot = Some(TrayItems {
            show,
            disconnect,
            quit,
        });
    }
    Ok(())
}

fn show_main(app: &tauri::AppHandle) {
    if let Some(window) = app.get_webview_window("main") {
        let _ = window.show();
        let _ = window.unminimize();
        let _ = window.set_focus();
    }
}

fn spawn_disconnect(_app: &tauri::AppHandle) {
    tauri::async_runtime::spawn(async move {
        disconnect_any().await;
    });
}

async fn disconnect_any() {
    if let Ok(mut client) = ipc_client(Duration::from_secs(2)).await {
        let _ = client.disconnect().await;
    }
}

fn quit_app(app: &tauri::AppHandle) {
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        disconnect_any().await;
        app.exit(0);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn locale_tags_map_to_supported_languages() {
        assert_eq!(UiLang::parse("zh_CN.UTF-8"), UiLang::Zh);
        assert_eq!(UiLang::parse("ru-RU"), UiLang::Ru);
        assert_eq!(UiLang::parse("en_GB"), UiLang::En);
        assert_eq!(UiLang::parse("de_DE"), UiLang::En);
    }

    #[test]
    fn windows_primary_language_ids_map_to_ui_languages() {
        // Chinese Simplified/Traditional, Russian, English, German.
        assert_eq!(UiLang::from_windows_primary_language(0x04), UiLang::Zh);
        assert_eq!(UiLang::from_windows_primary_language(0x19), UiLang::Ru);
        assert_eq!(UiLang::from_windows_primary_language(0x09), UiLang::En);
        assert_eq!(UiLang::from_windows_primary_language(0x07), UiLang::En);
        // Full LANGIDs only differ in the sublanguage bits.
        assert_eq!(
            UiLang::from_windows_primary_language(0x0804 & 0x03ff),
            UiLang::Zh
        );
        assert_eq!(
            UiLang::from_windows_primary_language(0x0419 & 0x03ff),
            UiLang::Ru
        );
    }

    #[cfg(windows)]
    #[test]
    #[ignore = "writes a throwaway credential to this user's Windows Credential Manager"]
    fn windows_credential_manager_save_get_delete_roundtrip() {
        let profile = format!("rustvpn-m4-test-{}", std::process::id());
        let secret = format!("throwaway-{}", TEMP_COUNTER.fetch_add(1, Ordering::Relaxed));
        if let Err(error) = keyring_save(&profile, &secret) {
            // A non-interactive SSH/CI logon has no Credential Manager session
            // (ERROR_NO_SUCH_LOGON_SESSION); the GUI still prompts when the
            // backend is unavailable.  Do not leave a partial entry behind.
            if error.contains("NO_SUCH_LOGON_SESSION") || error.contains("platform secure storage")
            {
                eprintln!("skipping Credential Manager roundtrip: {error}");
                return;
            }
            panic!("save to Windows Credential Manager failed: {error}");
        }
        assert_eq!(
            keyring_get(&profile).unwrap().as_deref(),
            Some(secret.as_str())
        );
        keyring_delete(&profile).unwrap();
        assert_eq!(keyring_get(&profile).unwrap(), None);
        // Deleting a missing entry is idempotent.
        keyring_delete(&profile).unwrap();
    }

    #[test]
    fn updater_requires_both_endpoint_and_pubkey() {
        let empty = serde_json::json!({ "endpoints": [], "pubkey": "" });
        assert!(!updater_settings_ready(&empty));
        let endpoint_only =
            serde_json::json!({ "endpoints": ["https://example.test/{{current_version}}"] });
        assert!(!updater_settings_ready(&endpoint_only));
        let ready = serde_json::json!({
            "endpoints": ["https://example.test/{{current_version}}"],
            "pubkey": "RW..."
        });
        assert!(updater_settings_ready(&ready));
    }

    #[test]
    fn every_language_has_tray_labels() {
        for language in [UiLang::Zh, UiLang::En, UiLang::Ru] {
            let labels = language.tray_labels();
            assert!(labels.iter().all(|label| !label.trim().is_empty()));
            assert_ne!(labels[0], labels[2]);
        }
    }

    fn profile(name: &str) -> ProfileSpec {
        ProfileSpec {
            name: name.into(),
            remote: "vpn.example.com:1194".into(),
            verifier: "$argon2d$m=1024,t=4,p=1$AAECAwQFBgcICQoLDA0ODw".into(),
            ..ProfileSpec::default()
        }
    }

    fn temp_dir() -> PathBuf {
        std::env::temp_dir().join(format!(
            "rustvpn-gui-test-{}-{}",
            std::process::id(),
            TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
        ))
    }

    #[test]
    fn rename_with_colliding_stem_keeps_profile() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        save_profile_at(&dir, &profile("office lab"), None).unwrap();
        let renamed = profile("office-lab");
        save_profile_at(&dir, &renamed, Some("office lab")).unwrap();
        let saved = read_profile(&profile_path(&dir, "office-lab").unwrap()).unwrap();
        assert_eq!(saved.name, "office-lab");
        assert!(profile_path(&dir, "office-lab").unwrap().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_collision_with_another_profile() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        save_profile_at(&dir, &profile("other lab"), None).unwrap();
        let error = save_profile_at(&dir, &profile("other-lab"), None).unwrap_err();
        assert!(error.contains("collides"));
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn renaming_onto_another_profile_is_rejected_without_touching_it() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        save_profile_at(&dir, &profile("first"), None).unwrap();
        save_profile_at(&dir, &profile("second"), None).unwrap();
        let second_path = profile_path(&dir, "second").unwrap();
        let before = std::fs::read_to_string(&second_path).unwrap();

        let error = save_profile_at(&dir, &profile("second"), Some("first")).unwrap_err();
        assert!(error.contains("collides"), "unexpected error: {error}");
        assert_eq!(std::fs::read_to_string(&second_path).unwrap(), before);
        assert!(profile_path(&dir, "first").unwrap().exists());
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn unreadable_existing_profile_is_not_overwritten() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let path = profile_path(&dir, "legacy").unwrap();
        std::fs::write(&path, b"mtu: auto\n").unwrap();

        let error = save_profile_at(&dir, &profile("legacy"), None).unwrap_err();
        assert!(
            error.contains("cannot be parsed"),
            "unexpected error: {error}"
        );
        assert_eq!(std::fs::read(&path).unwrap(), b"mtu: auto\n");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[cfg(windows)]
    #[test]
    fn windows_reserved_device_names_are_rejected() {
        for name in ["CON", "con", "PRN", "COM1", "LPT9", "CON.yaml"] {
            assert!(file_stem(name).is_err(), "{name} must be rejected");
        }
        assert!(file_stem("console").is_ok());
    }

    #[test]
    fn saves_a_valid_numeric_mtu_profile() {
        let dir = temp_dir();
        let mut spec = profile("valid");
        spec.mtu = 1515;
        save_profile_at(&dir, &spec, None).unwrap();
        let path = profile_path(&dir, "valid").unwrap();
        let saved = read_profile(&path).unwrap();
        assert_eq!(saved.mtu, 1515);
        let text = std::fs::read_to_string(&path).unwrap();
        assert!(text.contains("mtu: 1515"), "{text}");
        assert!(!text.contains("auto"), "{text}");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_zero_and_out_of_range_mtu_before_writing() {
        let dir = temp_dir();
        for mtu in [0, 67, 9016] {
            let mut spec = profile("bad-mtu");
            spec.mtu = mtu;
            let error = save_profile_at(&dir, &spec, None).unwrap_err();
            assert!(
                error.contains("MTU") || error.contains("mtu"),
                "unexpected error for {mtu}: {error}"
            );
            assert!(
                !profile_path(&dir, "bad-mtu").unwrap().exists(),
                "invalid MTU {mtu} must not be written"
            );
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn rejects_padded_mode_mtu_below_the_mode_minimum() {
        let dir = temp_dir();
        for padded in [true, false] {
            let mut spec = profile("padded");
            spec.noise = padded;
            spec.encless = !padded;
            spec.mtu = 119;
            let error = save_profile_at(&dir, &spec, None).unwrap_err();
            assert!(error.contains("noise"), "unexpected error: {error}");
            assert!(!profile_path(&dir, "padded").unwrap().exists());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn import_profile_derives_name_from_the_file_and_accepts_a_bom() {
        let dir = temp_dir();
        let yaml = serde_yaml_ng::to_string(&profile("")).unwrap();
        let imported =
            import_profile_at(&dir, &format!("\u{feff}{yaml}"), "imported.yaml", false).unwrap();
        assert_eq!(imported.profile.name, "imported");
        assert_eq!(imported.outcome, "created");
        assert!(imported.replaced_name.is_none());
        let saved = read_profile(&profile_path(&dir, "imported").unwrap()).unwrap();
        assert_eq!(saved.name, "imported");

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(profile_path(&dir, "imported").unwrap())
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn import_profile_is_idempotent_for_an_identical_file() {
        let dir = temp_dir();
        let spec = profile("office");
        save_profile_at(&dir, &spec, None).unwrap();
        let path = profile_path(&dir, "office").unwrap();
        let before = std::fs::read_to_string(&path).unwrap();

        let yaml = serde_yaml_ng::to_string(&spec).unwrap();
        let imported = import_profile_at(&dir, &yaml, "office.yaml", false).unwrap();
        assert_eq!(imported.outcome, "unchanged");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn import_profile_requires_explicit_overwrite_and_keeps_the_old_file() {
        let dir = temp_dir();
        let original = profile("office");
        save_profile_at(&dir, &original, None).unwrap();
        let path = profile_path(&dir, "office").unwrap();
        let before = std::fs::read_to_string(&path).unwrap();

        let mut replacement = profile("office");
        replacement.remote = "new.example.com:1194".into();
        let yaml = serde_yaml_ng::to_string(&replacement).unwrap();
        let error = import_profile_at(&dir, &yaml, "office.yaml", false).unwrap_err();
        assert!(error.starts_with("PROFILE_EXISTS:office"), "{error}");
        assert_eq!(std::fs::read_to_string(&path).unwrap(), before);

        let imported = import_profile_at(&dir, &yaml, "office.yaml", true).unwrap();
        assert_eq!(imported.outcome, "updated");
        assert_eq!(imported.replaced_name.as_deref(), Some("office"));
        assert_eq!(read_profile(&path).unwrap().remote, "new.example.com:1194");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn import_profile_rejects_invalid_or_foreign_files() {
        let dir = temp_dir();
        for yaml in [
            "remote: vpn.example.com:1194\nverifier: v\nmtu: auto\n",
            "remote: vpn.example.com:1194\nmtu: 1515\n",
            "",
        ] {
            let error = import_profile_at(&dir, yaml, "bad.yaml", false).unwrap_err();
            assert!(!error.is_empty());
            assert!(!profile_path(&dir, "bad").unwrap().exists());
        }
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn profiles_saved_by_windows_editors_with_a_bom_still_load() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let yaml = serde_yaml_ng::to_string(&profile("bom")).unwrap();
        std::fs::write(dir.join("bom.yaml"), format!("\u{feff}{yaml}")).unwrap();
        let (profiles, errors) = collect_profiles(&dir).unwrap();
        assert!(errors.is_empty(), "{errors:?}");
        assert_eq!(profiles.len(), 1);
        assert_eq!(profiles[0].name, "bom");
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn collect_profiles_reports_legacy_mtu_auto_instead_of_hiding_it() {
        let dir = temp_dir();
        std::fs::create_dir_all(&dir).unwrap();
        let valid = serde_yaml_ng::to_string(&profile("valid")).unwrap();
        std::fs::write(dir.join("valid.yaml"), valid).unwrap();
        for (name, mtu) in [("legacy-auto", "auto"), ("legacy-zero", "0")] {
            let yaml =
                format!("name: {name}\nremote: vpn.example.com:1194\nverifier: v\nmtu: {mtu}\n");
            std::fs::write(dir.join(format!("{name}.yaml")), yaml).unwrap();
        }

        let (profiles, errors) = collect_profiles(&dir).unwrap();
        assert_eq!(profiles.len(), 1);
        assert_eq!(errors.len(), 2);
        for error in &errors {
            assert!(
                error.message.contains("legacy profile rejected"),
                "{}",
                error.message
            );
            assert!(error.message.contains("1515"), "{}", error.message);
        }
        let _ = std::fs::remove_dir_all(dir);
    }
}
