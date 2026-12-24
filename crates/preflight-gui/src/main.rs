#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

use preflight_core::config::AppConfig;
use preflight_core::launcher::{launch_client, LaunchOptions};
use preflight_core::sentinel::run_sentinel_loop;
use preflight_core::state::PersistentState;
use preflight_core::types::{
    ActionMode, LaunchResult, PolicyProfile, PreflightReport, ProgressEvent, SafeSnapshot,
    SentinelAlert, Verdict,
};
use preflight_core::{
    fetch_live_mihomo_groups, manual_close_connections, manual_flush_dns, manual_kill_claude,
    manual_switch_node, run_inspection_only, run_preflight, LiveMihomoGroupsResponse,
};
use serde::Serialize;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use tauri::menu::{Menu, MenuItem};
use tauri::tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent};
use tauri::{AppHandle, Emitter, Manager, State, WindowEvent};

struct SentinelRuntime {
    active: AtomicBool,
    generation: AtomicU64,
    stop_flag: Mutex<Option<Arc<AtomicBool>>>,
    alerts: Mutex<Vec<SentinelAlert>>,
    profile: Mutex<PolicyProfile>,
}

impl Default for SentinelRuntime {
    fn default() -> Self {
        Self {
            active: AtomicBool::new(false),
            generation: AtomicU64::new(0),
            stop_flag: Mutex::new(None),
            alerts: Mutex::new(Vec::new()),
            profile: Mutex::new(PolicyProfile::Strict),
        }
    }
}

#[derive(Debug, Clone, Serialize)]
struct SentinelStatus {
    active: bool,
    profile: PolicyProfile,
    alerts: Vec<SentinelAlert>,
}

#[derive(Debug, Clone, Serialize)]
struct ManualActionResult {
    ok: bool,
    message: String,
}

#[tauri::command]
fn get_config() -> Result<AppConfig, String> {
    AppConfig::load().map_err(|e| e.to_string())
}

#[tauri::command]
fn save_config(mut config: AppConfig) -> Result<AppConfig, String> {
    config.normalize();
    config.save().map_err(|e| e.to_string())?;
    Ok(config)
}

#[tauri::command]
fn get_state() -> Result<PersistentState, String> {
    PersistentState::load().map_err(|e| e.to_string())
}

#[tauri::command]
fn clear_snapshot() -> Result<PersistentState, String> {
    let mut st = PersistentState::load().map_err(|e| e.to_string())?;
    st.last_safe_snapshot = None;
    st.save().map_err(|e| e.to_string())?;
    Ok(st)
}

#[tauri::command]
async fn run_preflight_cmd(
    app: AppHandle,
    action_mode: ActionMode,
    profile: PolicyProfile,
    auto_heal: bool,
    save_safe_if_green: bool,
) -> Result<PreflightReport, String> {
    let cfg = AppConfig::load().map_err(|e| e.to_string())?;
    let mut state = PersistentState::load().map_err(|e| e.to_string())?;

    let app_for_cb = app.clone();
    let cb = Arc::new(move |ev: ProgressEvent| {
        let _ = app_for_cb.emit("preflight-progress", ev);
    });

    let report = if auto_heal {
        run_preflight(&cfg, &state, profile, action_mode, true, Some(cb)).await
    } else {
        run_inspection_only(&cfg, &state, profile, action_mode, Some(cb)).await
    };

    state.record_report(
        &report,
        save_safe_if_green && report.verdict == Verdict::Green,
    );
    let _ = state.save();

    Ok(report)
}

#[tauri::command]
async fn fetch_mihomo_groups_cmd() -> Result<LiveMihomoGroupsResponse, String> {
    let cfg = AppConfig::load().map_err(|e| e.to_string())?;
    fetch_live_mihomo_groups(&cfg)
        .await
        .map_err(|e| e.to_string())
}

#[tauri::command]
async fn manual_switch_node_cmd(group: String, node: String) -> Result<ManualActionResult, String> {
    let cfg = AppConfig::load().map_err(|e| e.to_string())?;
    match manual_switch_node(&cfg, &group, &node, true).await {
        Ok(msg) => Ok(ManualActionResult {
            ok: true,
            message: msg,
        }),
        Err(e) => Ok(ManualActionResult {
            ok: false,
            message: e.to_string(),
        }),
    }
}

#[tauri::command]
fn manual_kill_claude_cmd() -> ManualActionResult {
    let ks = manual_kill_claude();
    let msg = if ks.attempted == 0 {
        "当前没有运行中的残留 Claude 进程。".to_string()
    } else if ks.errors.is_empty() {
        let pid_list = ks
            .pids
            .iter()
            .map(|p| p.to_string())
            .collect::<Vec<_>>()
            .join("、");
        format!(
            "已终止 {} 个残留 Claude 进程（PID：{}）。",
            ks.killed, pid_list
        )
    } else {
        format!(
            "已终止 {}/{} 个进程；失败原因：{}",
            ks.killed,
            ks.attempted,
            ks.errors.join("；")
        )
    };
    ManualActionResult {
        ok: ks.errors.is_empty(),
        message: msg,
    }
}

#[tauri::command]
async fn manual_close_connections_cmd() -> ManualActionResult {
    let cfg = AppConfig::load().unwrap_or_default();
    match manual_close_connections(&cfg).await {
        Ok(cs) => ManualActionResult {
            ok: cs.errors.is_empty(),
            message: format!(
                "已关闭 {}/{} 条活跃的 Anthropic/Claude 连接。",
                cs.closed, cs.matched
            ),
        },
        Err(e) => ManualActionResult {
            ok: false,
            message: e.to_string(),
        },
    }
}

#[tauri::command]
async fn manual_flush_dns_cmd() -> ManualActionResult {
    match manual_flush_dns().await {
        Ok(msg) => ManualActionResult {
            ok: true,
            message: msg,
        },
        Err(e) => ManualActionResult {
            ok: false,
            message: e.to_string(),
        },
    }
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
fn launch_client_cmd(
    app: AppHandle,
    sentinel: State<'_, Arc<SentinelRuntime>>,
    action_mode: ActionMode,
    profile: PolicyProfile,
    workdir: Option<String>,
    extra_args: Vec<String>,
    mixed_port: u16,
    start_sentinel: bool,
    session_snapshot: Option<SafeSnapshot>,
    save_safe_snapshot: bool,
) -> Result<LaunchResult, String> {
    let cfg = AppConfig::load().map_err(|e| e.to_string())?;
    let opts = LaunchOptions {
        workdir_override: workdir,
        extra_args,
        inherit_terminal: false,
        mixed_port,
    };

    let res = launch_client(&cfg, action_mode, &opts);
    if res.launched {
        if save_safe_snapshot {
            if let Some(snap) = session_snapshot.clone() {
                if let Ok(mut st) = PersistentState::load() {
                    st.last_safe_snapshot = Some(snap);
                    let _ = st.save();
                }
            }
        }
        if start_sentinel {
            activate_sentinel(
                &app,
                sentinel.inner().clone(),
                cfg,
                profile,
                session_snapshot,
            );
            if let Some(win) = app.get_webview_window("main") {
                let _ = win.hide();
            }
        }
    }
    Ok(res)
}

#[tauri::command]
fn start_sentinel_cmd(
    app: AppHandle,
    sentinel: State<'_, Arc<SentinelRuntime>>,
    profile: PolicyProfile,
    minimize_to_tray: bool,
    session_snapshot: Option<SafeSnapshot>,
) -> Result<SentinelStatus, String> {
    let cfg = AppConfig::load().map_err(|e| e.to_string())?;
    activate_sentinel(
        &app,
        sentinel.inner().clone(),
        cfg,
        profile,
        session_snapshot,
    );
    if minimize_to_tray {
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.hide();
        }
    }
    Ok(read_sentinel_status(sentinel.inner()))
}

#[tauri::command]
fn stop_sentinel_cmd(app: AppHandle, sentinel: State<'_, Arc<SentinelRuntime>>) -> SentinelStatus {
    deactivate_sentinel(sentinel.inner());
    let status = read_sentinel_status(sentinel.inner());
    let _ = app.emit("sentinel-status", status.clone());
    status
}

#[tauri::command]
fn get_sentinel_status_cmd(sentinel: State<'_, Arc<SentinelRuntime>>) -> SentinelStatus {
    read_sentinel_status(sentinel.inner())
}

#[tauri::command]
fn dismiss_app(app: AppHandle, sentinel: State<'_, Arc<SentinelRuntime>>) {
    if sentinel.active.load(Ordering::Relaxed) {
        if let Some(win) = app.get_webview_window("main") {
            let _ = win.hide();
        }
    } else {
        app.exit(0);
    }
}

fn read_sentinel_status(rt: &SentinelRuntime) -> SentinelStatus {
    SentinelStatus {
        active: rt.active.load(Ordering::Relaxed),
        profile: *rt.profile.lock().unwrap(),
        alerts: rt.alerts.lock().unwrap().clone(),
    }
}

fn deactivate_sentinel(rt: &SentinelRuntime) {
    rt.generation.fetch_add(1, Ordering::SeqCst);
    rt.active.store(false, Ordering::SeqCst);
    if let Some(flag) = rt.stop_flag.lock().unwrap().take() {
        flag.store(true, Ordering::SeqCst);
    }
}

fn activate_sentinel(
    app: &AppHandle,
    rt: Arc<SentinelRuntime>,
    cfg: AppConfig,
    profile: PolicyProfile,
    override_baseline: Option<SafeSnapshot>,
) {
    deactivate_sentinel(&rt);
    let my_gen = rt.generation.fetch_add(1, Ordering::SeqCst) + 1;
    let stop_flag = Arc::new(AtomicBool::new(false));
    *rt.stop_flag.lock().unwrap() = Some(stop_flag.clone());
    *rt.profile.lock().unwrap() = profile;
    rt.active.store(true, Ordering::SeqCst);

    let baseline = override_baseline.or_else(|| {
        PersistentState::load()
            .ok()
            .and_then(|s| s.last_safe_snapshot)
    });

    let status = read_sentinel_status(&rt);
    let _ = app.emit("sentinel-status", status);

    let app_clone = app.clone();
    let rt_clone = rt.clone();
    tauri::async_runtime::spawn(async move {
        let app_cb = app_clone.clone();
        let rt_cb = rt_clone.clone();
        let on_alert = Arc::new(move |alert: SentinelAlert| {
            {
                let mut list = rt_cb.alerts.lock().unwrap();
                list.insert(0, alert.clone());
                if list.len() > 50 {
                    list.truncate(50);
                }
            }
            let _ = app_cb.emit("sentinel-alert", alert);
            let _ = app_cb.emit("sentinel-status", read_sentinel_status(&rt_cb));
        });

        run_sentinel_loop(cfg, profile, baseline, stop_flag, Some(on_alert)).await;
        if rt_clone.generation.load(Ordering::SeqCst) == my_gen {
            rt_clone.active.store(false, Ordering::SeqCst);
            let _ = app_clone.emit("sentinel-status", read_sentinel_status(&rt_clone));
        }
    });
}

fn main() {
    let sentinel_state = Arc::new(SentinelRuntime::default());
    let sentinel_for_close = sentinel_state.clone();
    let sentinel_for_tray = sentinel_state.clone();

    tauri::Builder::default()
        .manage(sentinel_state)
        .setup(move |app| {
            let show_i = MenuItem::with_id(
                app,
                "show",
                "打开 Claude 启动前安全卫士",
                true,
                None::<&str>,
            )?;
            let stop_s =
                MenuItem::with_id(app, "stop_sentinel", "停止持续哨兵", true, None::<&str>)?;
            let quit_i = MenuItem::with_id(app, "quit", "退出", true, None::<&str>)?;
            let menu = Menu::with_items(app, &[&show_i, &stop_s, &quit_i])?;

            let icon = app.default_window_icon().cloned();
            let mut tray_builder = TrayIconBuilder::new()
                .menu(&menu)
                .tooltip("Claude 启动前安全卫士")
                .on_menu_event(move |app, event| match event.id.as_ref() {
                    "show" => {
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                    "stop_sentinel" => {
                        deactivate_sentinel(&sentinel_for_tray);
                        let _ =
                            app.emit("sentinel-status", read_sentinel_status(&sentinel_for_tray));
                    }
                    "quit" => {
                        deactivate_sentinel(&sentinel_for_tray);
                        app.exit(0);
                    }
                    _ => {}
                })
                .on_tray_icon_event(|tray, event| {
                    if let TrayIconEvent::Click {
                        button: MouseButton::Left,
                        button_state: MouseButtonState::Up,
                        ..
                    } = event
                    {
                        let app = tray.app_handle();
                        if let Some(win) = app.get_webview_window("main") {
                            let _ = win.show();
                            let _ = win.unminimize();
                            let _ = win.set_focus();
                        }
                    }
                });

            if let Some(ic) = icon {
                tray_builder = tray_builder.icon(ic);
            }
            let _tray = tray_builder.build(app)?;
            Ok(())
        })
        .on_window_event(move |window, event| {
            if let WindowEvent::CloseRequested { api, .. } = event {
                if sentinel_for_close.active.load(Ordering::Relaxed) {
                    api.prevent_close();
                    let _ = window.hide();
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_config,
            save_config,
            get_state,
            clear_snapshot,
            run_preflight_cmd,
            fetch_mihomo_groups_cmd,
            manual_switch_node_cmd,
            manual_kill_claude_cmd,
            manual_close_connections_cmd,
            manual_flush_dns_cmd,
            launch_client_cmd,
            start_sentinel_cmd,
            stop_sentinel_cmd,
            get_sentinel_status_cmd,
            dismiss_app,
        ])
        .run(tauri::generate_context!())
        .expect("运行 Claude 启动前安全卫士桌面界面失败");
}
