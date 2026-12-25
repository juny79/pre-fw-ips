//! Windows 서비스로 실행하기. (Linux는 systemd가 `run` 명령을 그대로 실행한다)

use endpoint_agent::{config, Result};
use std::ffi::OsString;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, OnceLock};
use std::time::Duration;
use windows_service::service::{
    ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState, ServiceStatus, ServiceType,
};
use windows_service::service_control_handler::{self, ServiceControlHandlerResult};

pub const NAME: &str = "PfwAv";
static DATA_DIR: OnceLock<PathBuf> = OnceLock::new();

windows_service::define_windows_service!(entry, service_main);

pub fn start(dir: PathBuf) -> Result<()> {
    let _ = DATA_DIR.set(dir);
    windows_service::service_dispatcher::start(NAME, entry)
        .map_err(|e| format!("이 명령은 Windows 서비스 관리자가 실행합니다: {e}"))
}

fn service_main(_: Vec<OsString>) {
    let dir = DATA_DIR.get().expect("start에서 정한다");
    if let Err(e) = serve(dir.clone()) {
        // 서비스에는 화면이 없으므로 시작 실패 이유를 파일로 남긴다.
        let _ = config::write_atomic(&dir.join("service-error.txt"), e.as_bytes());
    }
}

fn serve(dir: PathBuf) -> Result<()> {
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    let handle = service_control_handler::register(NAME, move |control| match control {
        ServiceControl::Stop | ServiceControl::Shutdown => {
            signal.store(true, Ordering::Relaxed);
            ServiceControlHandlerResult::NoError
        }
        ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
        _ => ServiceControlHandlerResult::NotImplemented,
    })
    .map_err(|e| e.to_string())?;
    let report = |state, accept, code| {
        handle
            .set_service_status(ServiceStatus {
                service_type: ServiceType::OWN_PROCESS,
                current_state: state,
                controls_accepted: accept,
                exit_code: ServiceExitCode::Win32(code),
                checkpoint: 0,
                wait_hint: Duration::from_secs(if state == ServiceState::StartPending { 60 } else { 0 }),
                process_id: None,
            })
            .map_err(|e| e.to_string())
    };
    report(ServiceState::StartPending, ServiceControlAccept::empty(), 0)?;
    let result = crate::App::open(dir).and_then(|app| {
        report(ServiceState::Running, ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN, 0)?;
        app.protect(&stop)
    });
    // 오류로 끝나면 0이 아닌 코드를 남겨 Windows가 다시 시작하게 한다.
    report(ServiceState::Stopped, ServiceControlAccept::empty(), result.is_err() as u32)?;
    result
}
