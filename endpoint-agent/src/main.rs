#[cfg(windows)]
mod service;

use clap::{Parser, Subcommand};
use endpoint_agent::config::{self, Config, Server};
use endpoint_agent::engine::{scan_tree, Engine, Report, Severity};
use endpoint_agent::logs::Collector;
use endpoint_agent::monitor::{self, Notice};
use endpoint_agent::profile::{Profile, Protection, Targets};
use endpoint_agent::quarantine::Quarantine;
use endpoint_agent::ransomware::Decoys;
use endpoint_agent::report::{Action, Client, Event, Kind, Spool};
use endpoint_agent::{assets, printable, signatures, Result};
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// 엔드포인트 백신 에이전트 (개발판)
#[derive(Parser)]
#[command(name = "pfw-av", version)]
struct Cli {
    /// 설정, 격리 파일, 규칙을 두는 폴더 (기본값: 사용자 폴더의 .pfw-av)
    #[arg(long, global = true)]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Command,
}

#[derive(Subcommand)]
enum Command {
    /// 파일이나 폴더를 검사한다. 종료 코드: 0 정상, 1 악성 발견, 2 검사하지 못한 파일 있음 또는 오류
    Scan {
        #[arg(required = true)]
        paths: Vec<PathBuf>,
        /// 악성으로 확정된 파일을 격리한다. 의심 파일은 격리하지 않는다
        #[arg(long)]
        quarantine: bool,
        /// 동시에 검사할 파일 수
        #[arg(long)]
        threads: Option<usize>,
    },
    /// 폴더를 실시간으로 감시한다 (Ctrl+C로 종료)
    Watch {
        #[arg(required = true)]
        folders: Vec<PathBuf>,
        #[arg(long)]
        quarantine: bool,
        /// 감시 폴더에 랜섬웨어 탐지용 미끼 파일을 둔다. 종료할 때 지운다
        #[arg(long)]
        decoys: bool,
    },
    /// 격리한 파일 목록
    List,
    /// 격리한 파일을 되돌린다
    Restore {
        id: String,
        /// 원래 위치가 아닌 곳에 되돌린다
        #[arg(long)]
        to: Option<PathBuf>,
        /// 앞으로 이 파일을 정상으로 취급한다
        #[arg(long)]
        allow: bool,
    },
    /// 규칙 업데이트를 검증할 공개키를 등록한다
    TrustKey { public_key: String },
    /// 서명된 규칙 업데이트 파일을 설치한다
    Update { file: PathBuf },
    /// 관제 서버에 연결한다. 토큰은 표준 입력으로 받는다
    Connect {
        url: String,
        /// 사설 인증서를 쓰는 서버의 CA 인증서(PEM)
        #[arg(long)]
        ca: Option<PathBuf>,
    },
    /// 서비스로 실행할 때의 보호 방식을 정한다. 설치 프로그램이 사용한다
    Protect {
        #[arg(long, value_enum)]
        profile: Profile,
        /// 악성으로 확정된 파일을 자동 격리한다
        #[arg(long)]
        quarantine: bool,
        /// 운영체제 로그와 설치 프로그램, 열린 포트를 관제 서버로 보낸다
        #[arg(long)]
        collect: bool,
        /// 파일은 검사하지 않고 로그와 자산 정보만 보낸다. 다른 백신을 쓰는 서버용이다
        #[arg(long, conflicts_with_all = ["quarantine", "folder"])]
        collect_only: bool,
        /// 더 감시할 폴더. 여러 번 쓸 수 있다
        #[arg(long)]
        folder: Vec<PathBuf>,
    },
    /// protect로 정한 방식으로 계속 보호한다 (Linux 서비스용)
    Run,
    /// Windows 서비스 관리자가 실행하는 명령
    #[cfg(windows)]
    #[command(hide = true)]
    Service,
    /// 현재 상태
    Status,
}

struct App {
    dir: PathBuf,
    config: Config,
    engine: Engine,
    quarantine: Quarantine,
    /// 관제 서버를 등록했을 때만 있다.
    remote: Option<(Spool, Client)>,
}

impl App {
    fn open(dir: PathBuf) -> Result<Self> {
        config::private_dir(&dir)?;
        let config = Config::load(&dir)?;
        let (bundle, warning) = signatures::load(&dir, config.update_key.as_deref());
        if let Some(warning) = warning {
            eprintln!("경고: {warning}");
        }
        let remote = match &config.server {
            Some(server) => Some((Spool::open(&dir)?, Client::new(server.clone())?)),
            None => None,
        };
        Ok(Self {
            engine: Engine::new(&bundle, &config.allowed_hashes)?,
            quarantine: Quarantine::open(&dir)?,
            dir, config, remote,
        })
    }

    fn report(&self, event: Result<Event>) {
        if let Some((spool, _)) = &self.remote {
            if let Err(e) = event.and_then(|event| spool.push(&event)) {
                eprintln!("경고: 보고를 저장하지 못했습니다: {e}");
            }
        }
    }

    /// 검사 결과를 출력하고, 필요하면 격리하고, 관제 서버에 보고한다.
    fn handle(&self, path: &Path, report: &Report, quarantine: bool) {
        let shown = printable(&path.display().to_string());
        for note in &report.incomplete {
            println!("[일부만 검사] {shown}: {}", printable(note));
        }
        for f in &report.findings {
            let label = if f.severity == Severity::Malicious { "악성" } else { "의심" };
            let inside = f.inside.as_ref().map(|p| format!(" (내부: {})", printable(p))).unwrap_or_default();
            println!("[{label}] {shown}{inside}\n       {} - {}", printable(&f.rule), printable(&f.description));
        }
        let Some(worst) = report.worst() else { return };
        let mut action = Action::None;
        if quarantine && report.is_malicious() {
            action = match self.quarantine.add(path, &report.sha256, &worst.rule) {
                Ok(record) => {
                    println!("       격리했습니다. 되돌리기: pfw-av restore {}", record.id);
                    Action::Quarantined
                }
                Err(e) => {
                    println!("       격리하지 못했습니다: {e}");
                    Action::QuarantineFailed
                }
            };
        }
        self.report(Event::new(Kind::Detection, worst.severity, &worst.rule, &worst.description, path, &report.sha256, action));
    }

    fn ransomware_alert(&self, rule: &str, message: &str, path: &Path) {
        println!("[랜섬웨어 의심] {message}: {}", printable(&path.display().to_string()));
        println!("       네트워크 연결을 끊고 실행 중인 프로그램을 확인하세요. 이 버전은 프로세스를 자동으로 멈추지 못합니다.");
        self.report(Event::new(Kind::Ransomware, Severity::Malicious, rule, message, path, "", Action::None));
    }

    fn flush(&self) {
        if let Some((spool, client)) = &self.remote {
            if let Err(e) = spool.flush(client) {
                eprintln!("경고: {e} (다음에 다시 보냅니다)");
            }
        }
    }

    fn scan(&self, paths: &[PathBuf], quarantine: bool, threads: usize) -> ExitCode {
        let started = Instant::now();
        // 결과 출력과 격리는 한 번에 하나씩 처리한다.
        let counts = Mutex::new((0u64, 0u64));
        let totals = scan_tree(&self.engine, paths, &self.dir, threads, &|path, result| {
            let mut counts = counts.lock().unwrap();
            match result {
                Ok(report) => {
                    match report.worst().map(|f| f.severity) {
                        Some(Severity::Malicious) => counts.0 += 1,
                        Some(Severity::Suspicious) => counts.1 += 1,
                        None => {}
                    }
                    self.handle(path, &report, quarantine);
                }
                Err(e) => eprintln!("[검사 못 함] {}: {e}", printable(&path.display().to_string())),
            }
        });
        let (malicious, suspicious) = counts.into_inner().unwrap();
        println!(
            "\n검사 {}개 ({:.1} MB, {:.1}초) | 악성 {malicious} | 의심 {suspicious} | 일부만 검사 {} | 열지 못함 {} | 클라우드 전용이라 건너뜀 {}",
            totals.files, totals.bytes as f64 / 1048576.0, started.elapsed().as_secs_f64(),
            totals.incomplete, totals.errors, totals.cloud_only
        );
        self.flush();
        ExitCode::from(if malicious > 0 {
            1
        } else if totals.errors + totals.incomplete + totals.cloud_only > 0 {
            2
        } else {
            0
        })
    }

    fn watch(&self, folders: &[PathBuf], quarantine: bool, use_decoys: bool) -> Result<()> {
        let folders: Vec<PathBuf> = folders
            .iter()
            .map(|f| match std::path::absolute(f) {
                Ok(path) if path.is_dir() => Ok(path),
                _ => Err(format!("폴더가 아닙니다: {}", f.display())),
            })
            .collect::<Result<_>>()?;
        let decoys = if use_decoys { folders.clone() } else { Vec::new() };
        let stop = stop_on_signal()?;
        self.monitor(&Targets { folders, decoys }, quarantine, false, &stop)
    }

    /// 서비스 본체. 감시할 폴더가 달라지면(새 사용자 등) 감시를 다시 시작한다.
    fn protect(&self, stop: &AtomicBool) -> Result<()> {
        let protection = self.config.protection.as_ref().ok_or("보호 방식을 먼저 정하세요: pfw-av protect --profile client")?;
        if protection.collect_only {
            if self.remote.is_none() {
                return Err("관제 서버에 먼저 연결하세요: pfw-av connect".into());
            }
            println!("파일은 검사하지 않고 로그와 자산 정보만 보냅니다.");
            std::thread::scope(|scope| {
                // 백신으로 보호하는 상태가 아니므로 실시간 감시 중이라고 보고하지 않는다.
                scope.spawn(|| self.report_loop(stop, None));
                self.collect_loop(stop);
            });
            return Ok(());
        }
        while !stop.load(Ordering::Relaxed) {
            let targets = protection.targets();
            if targets.folders.is_empty() {
                return Err("감시할 폴더가 하나도 없습니다. protect --folder로 지정하세요".into());
            }
            let round = AtomicBool::new(false);
            std::thread::scope(|scope| {
                scope.spawn(|| {
                    let mut next = Instant::now() + RECHECK;
                    while !round.load(Ordering::Relaxed) {
                        let changed = Instant::now() >= next && {
                            next = Instant::now() + RECHECK;
                            protection.targets().folders != targets.folders
                        };
                        if changed || stop.load(Ordering::Relaxed) {
                            round.store(true, Ordering::Relaxed);
                        }
                        std::thread::sleep(Duration::from_millis(200));
                    }
                });
                let result = self.monitor(&targets, protection.quarantine, true, &round);
                round.store(true, Ordering::Relaxed);
                result
            })?;
        }
        Ok(())
    }

    fn monitor(&self, targets: &Targets, quarantine: bool, service: bool, stop: &AtomicBool) -> Result<()> {
        let folders = &targets.folders;
        let ready = AtomicBool::new(false);
        let mut decoys = match Decoys::place(&self.dir, &targets.decoys) {
            _ if targets.decoys.is_empty() => None,
            Ok(decoys) => Some(decoys),
            // 문서 폴더 하나에 미끼를 못 두었다고 서비스 전체가 멈추면 안 된다.
            Err(e) if service => {
                eprintln!("경고: 미끼 없이 감시합니다: {e}");
                None
            }
            Err(e) => return Err(e),
        };
        let result = std::thread::scope(|scope| {
            // 서버가 느리거나 끊겨도 감시가 멈추지 않도록 보고는 따로 돌린다.
            scope.spawn(|| self.report_loop(stop, service.then_some(&ready)));
            // 로그가 많아도 상태 보고가 늦어지지 않게 또 따로 돌린다.
            if service && self.config.protection.as_ref().is_some_and(|p| p.collect) {
                scope.spawn(|| self.collect_loop(stop));
            }
            let result = monitor::watch(
                &self.engine, folders, &self.dir, decoys.as_mut(), stop,
                || {
                    ready.store(true, Ordering::Relaxed);
                    println!("폴더 {}개 감시를 시작했습니다. 규칙 버전 {}", folders.len(), self.engine.version)
                },
                |notice| match notice {
                    Notice::Scanned(path, report) => self.handle(&path, &report, quarantine),
                    Notice::Unreadable(path, e) => {
                        eprintln!("[검사 못 함] {}: {e}", printable(&path.display().to_string()))
                    }
                    Notice::DecoyTouched(path) => {
                        self.ransomware_alert("Ransom_Decoy_Touched", "미끼 파일이 바뀌거나 지워졌습니다", &path)
                    }
                    Notice::MassEncryption { files, last } => self.ransomware_alert(
                        "Ransom_Mass_Encryption", &format!("30초 안에 문서 {files}개가 암호화된 것처럼 바뀌었습니다"), &last,
                    ),
                    Notice::Overflow => eprintln!("변경이 많아 감시 폴더 전체를 다시 확인합니다"),
                },
            );
            stop.store(true, Ordering::Relaxed);
            result
        });
        if let Some(decoys) = &mut decoys {
            decoys.remove();
        }
        result
    }

    /// `service`는 서비스로 실행할 때만 있고, 실제로 감시가 켜진 뒤 참이 된다.
    fn report_loop(&self, stop: &AtomicBool, service: Option<&AtomicBool>) {
        let Some((_, client)) = &self.remote else { return };
        let mut next_heartbeat = Instant::now();
        let mut next_flush = Instant::now();
        while !stop.load(Ordering::Relaxed) {
            let ready = service.is_none_or(|r| r.load(Ordering::Relaxed));
            if ready && Instant::now() >= next_heartbeat {
                if let Err(e) = client.heartbeat(self.engine.version, service.is_some()) {
                    eprintln!("경고: {e}");
                }
                next_heartbeat = Instant::now() + Duration::from_secs(60);
            }
            if Instant::now() >= next_flush {
                self.flush();
                next_flush = Instant::now() + Duration::from_secs(5);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
        self.flush();
    }

    /// 로그는 10초마다, 자산 정보는 켤 때와 1시간마다 보낸다.
    fn collect_loop(&self, stop: &AtomicBool) {
        let Some((_, client)) = &self.remote else { return };
        let mut collector = Collector::open(&self.dir);
        let (mut next_logs, mut next_assets) = (Instant::now(), Instant::now());
        // 우리가 쓴 경고도 로그로 수집되므로 같은 경고를 되풀이하지 않는다.
        let mut shown = Vec::new();
        while !stop.load(Ordering::Relaxed) {
            if Instant::now() >= next_logs {
                let (_, errors) = collector.collect(client);
                if errors != shown {
                    errors.iter().for_each(|e| eprintln!("경고: 로그를 보내지 못했습니다. {}", printable(e)));
                    shown = errors;
                }
                next_logs = Instant::now() + Duration::from_secs(10);
            }
            if Instant::now() >= next_assets {
                let result = assets::collect().and_then(|found| client.inventory(&found));
                let wait = if result.is_ok() { 3600 } else { 300 };
                if let Err(e) = result {
                    eprintln!("경고: 자산 정보를 보내지 못했습니다: {}", printable(&e));
                }
                next_assets = Instant::now() + Duration::from_secs(wait);
            }
            std::thread::sleep(Duration::from_millis(200));
        }
    }

    fn status(&self) -> Result<()> {
        println!("프로그램 {} | 규칙 버전 {}", env!("CARGO_PKG_VERSION"), self.engine.version);
        println!("데이터 폴더: {}", self.dir.display());
        println!("격리 파일: {}개 | 정상으로 인정한 파일: {}개", self.quarantine.list()?.len(), self.config.allowed_hashes.len());
        match &self.remote {
            None => println!("관제 서버: 연결하지 않음"),
            Some((spool, client)) => {
                let state = client.heartbeat(self.engine.version, false).map_or_else(|e| e, |_| "정상".into());
                let url = &self.config.server.as_ref().unwrap().url;
                println!("관제 서버: {url} ({state}) | 보내지 못한 보고 {}개", spool.pending()?.len());
            }
        }
        Ok(())
    }
}

/// 이 간격으로 감시할 폴더가 달라졌는지 확인한다.
const RECHECK: Duration = Duration::from_secs(60);

fn stop_on_signal() -> Result<Arc<AtomicBool>> {
    let stop = Arc::new(AtomicBool::new(false));
    let signal = stop.clone();
    ctrlc::set_handler(move || signal.store(true, Ordering::Relaxed)).map_err(|e| e.to_string())?;
    Ok(stop)
}

fn run(cli: Cli) -> Result<ExitCode> {
    let dir = match cli.data_dir {
        Some(dir) => dir,
        None => config::default_dir()?,
    };
    #[cfg(windows)]
    if matches!(cli.command, Command::Service) {
        return service::start(dir).map(|_| ExitCode::SUCCESS);
    }
    let mut app = App::open(dir)?;
    match cli.command {
        Command::Scan { paths, quarantine, threads } => {
            // 업무에 방해되지 않도록 기본값은 CPU의 절반만 쓴다.
            let half = std::thread::available_parallelism().map_or(1, |n| n.get().div_ceil(2));
            return Ok(app.scan(&paths, quarantine, threads.unwrap_or(half)));
        }
        Command::Watch { folders, quarantine, decoys } => app.watch(&folders, quarantine, decoys)?,
        Command::List => {
            for r in app.quarantine.list()? {
                println!("{}  {}  {}", r.id, printable(&r.rule), printable(&r.original_path.display().to_string()));
            }
        }
        Command::Restore { id, to, allow } => {
            let record = app.quarantine.restore(&id, to.as_deref())?;
            if allow {
                app.config.allowed_hashes.push(record.sha256);
                app.config.save(&app.dir)?;
            }
            println!("되돌렸습니다.");
        }
        Command::TrustKey { public_key } => {
            signatures::parse_key(&public_key)?;
            app.config.update_key = Some(public_key.trim().into());
            app.config.save(&app.dir)?;
            println!("등록했습니다.");
        }
        Command::Update { file } => {
            let version = signatures::install(&app.dir, &file, app.config.update_key.as_deref())?;
            println!("규칙 버전 {version}을 설치했습니다.");
        }
        Command::Connect { url, ca } => {
            eprint!("에이전트 토큰: ");
            let mut token = String::new();
            std::io::stdin().read_line(&mut token).map_err(|e| e.to_string())?;
            let ca_file = ca.map(std::path::absolute).transpose().map_err(|e| e.to_string())?;
            let server = Server { url, token: token.trim().into(), ca_file };
            Client::new(server.clone())?.heartbeat(app.engine.version, false)?;
            app.config.server = Some(server);
            app.config.save(&app.dir)?;
            println!("관제 서버에 연결했습니다.");
        }
        Command::Protect { profile, quarantine, collect, collect_only, folder } => {
            let extra_folders = folder.iter().map(std::path::absolute).collect::<std::io::Result<_>>().map_err(|e| e.to_string())?;
            let protection = Protection { profile, quarantine, collect: collect || collect_only, collect_only, extra_folders };
            if !collect_only {
                for path in protection.targets().folders {
                    println!("감시: {}", printable(&path.display().to_string()));
                }
            }
            app.config.protection = Some(protection);
            app.config.save(&app.dir)?;
        }
        Command::Run => {
            let stop = stop_on_signal()?;
            app.protect(&stop)?
        },
        #[cfg(windows)]
        Command::Service => unreachable!("위에서 처리한다"),
        Command::Status => app.status()?,
    }
    Ok(ExitCode::SUCCESS)
}

fn main() -> ExitCode {
    run(Cli::parse()).unwrap_or_else(|e| {
        eprintln!("오류: {e}");
        ExitCode::from(2)
    })
}
