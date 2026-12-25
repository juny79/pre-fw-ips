//! 실시간 감시: 새로 쓰이거나 바뀐 파일을 검사한다.
//!
//! 파일이 쓰인 "뒤에" 알림을 받는 방식이라 실행 자체를 막지는 못한다. 실행 전 차단에는
//! Windows 미니필터 드라이버와 Linux fanotify 권한 이벤트가 필요하다 (보고서 09).

use crate::engine::{is_cloud_only, is_inside, Engine, Report};
use crate::ransomware::{looks_encrypted, BurstDetector, Decoys, SAMPLE};
use crate::{ctx, Result};
use notify::{event::ModifyKind, EventKind, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, RecvTimeoutError};
use std::time::{Duration, Instant};

/// 쓰기가 멈춘 뒤 이만큼 기다렸다가 검사한다.
const QUIET: Duration = Duration::from_millis(400);
/// 계속 쓰이는 파일도 이 시간이 지나면 한 번 검사한다.
const MAX_DELAY: Duration = Duration::from_secs(5);
const MAX_ATTEMPTS: u32 = 5;

pub enum Notice {
    Scanned(PathBuf, Report),
    /// 여러 번 시도해도 열 수 없어 검사하지 못함
    Unreadable(PathBuf, String),
    DecoyTouched(PathBuf),
    MassEncryption { files: usize, last: PathBuf },
    /// 변경이 너무 많아 알림을 놓쳐서 폴더 전체를 다시 확인함
    Overflow,
}

struct Pending {
    first: Instant,
    last: Instant,
    attempts: u32,
}

pub fn watch(
    engine: &Engine, folders: &[PathBuf], exclude: &Path, mut decoys: Option<&mut Decoys>, stop: &AtomicBool,
    on_ready: impl FnOnce(), mut on_notice: impl FnMut(Notice),
) -> Result<()> {
    let exclude = exclude.canonicalize().map_err(ctx("데이터 폴더"))?;
    let (sender, receiver) = channel();
    let mut watcher = notify::recommended_watcher(sender).map_err(ctx("감시를 시작할 수 없습니다"))?;
    for folder in folders {
        watcher.watch(folder, RecursiveMode::Recursive).map_err(ctx(format!("감시할 수 없습니다 {}", folder.display())))?;
    }
    on_ready();

    let mut session = engine.session();
    let mut burst = BurstDetector::default();
    let mut pending: HashMap<PathBuf, Pending> = HashMap::new();
    while !stop.load(Ordering::Relaxed) {
        let mut changed = Vec::new();
        let mut rescan = false;
        match receiver.recv_timeout(Duration::from_millis(100)) {
            Ok(first) => {
                for event in std::iter::once(first).chain(receiver.try_iter()) {
                    match event {
                        Ok(e) if e.need_rescan() => rescan = true,
                        Ok(e) if !matches!(e.kind, EventKind::Access(_)) => {
                            let appeared = matches!(e.kind, EventKind::Create(_) | EventKind::Modify(ModifyKind::Name(_)));
                            changed.extend(e.paths.into_iter().map(|p| (p, appeared)));
                        }
                        Ok(_) => {}
                        Err(_) => rescan = true,
                    }
                }
            }
            Err(RecvTimeoutError::Timeout) => {}
            Err(RecvTimeoutError::Disconnected) => return Err("파일 감시가 중단됐습니다".into()),
        }
        if !changed.is_empty() || rescan {
            for path in decoys.as_mut().map(|d| d.take_touched()).unwrap_or_default() {
                on_notice(Notice::DecoyTouched(path));
            }
        }
        if rescan {
            on_notice(Notice::Overflow);
            let all = folders.iter().flat_map(walkdir::WalkDir::new).flatten();
            changed.extend(all.filter(|e| e.file_type().is_file()).map(|e| (e.path().to_path_buf(), false)));
        }
        // 다른 곳에서 옮겨 온 폴더는 폴더 하나로만 알려 오므로 안의 파일까지 펼친다.
        let mut files = Vec::new();
        for (path, appeared) in changed {
            match path.symlink_metadata() {
                Ok(m) if m.is_file() => files.push(path),
                Ok(m) if m.is_dir() && appeared => files.extend(
                    walkdir::WalkDir::new(&path).into_iter().flatten()
                        .filter(|e| e.file_type().is_file())
                        .map(|e| e.path().to_path_buf()),
                ),
                _ => {}
            }
        }
        let now = Instant::now();
        for path in files {
            pending.entry(path).or_insert(Pending { first: now, last: now, attempts: 0 }).last = now;
        }

        let ready: Vec<_> = pending
            .iter()
            .filter(|(_, p)| now.duration_since(p.last) >= QUIET || now.duration_since(p.first) >= MAX_DELAY)
            .map(|(path, _)| path.clone())
            .collect();
        for path in ready {
            let mut state = pending.remove(&path).unwrap();
            if is_cloud_only(&path) || is_inside(&path, &exclude) {
                continue;
            }
            match session.scan_file(&path) {
                Ok(report) => {
                    if read_sample(&path).is_some_and(|s| looks_encrypted(&path, &s)) {
                        if let Some(files) = burst.record(&path, Instant::now()) {
                            on_notice(Notice::MassEncryption { files, last: path.clone() });
                        }
                    }
                    on_notice(Notice::Scanned(path, report));
                }
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                Err(e) => {
                    state.attempts += 1;
                    if state.attempts >= MAX_ATTEMPTS {
                        on_notice(Notice::Unreadable(path, e.to_string()));
                    } else {
                        let now = Instant::now();
                        pending.insert(path, Pending { first: now, last: now, attempts: state.attempts });
                    }
                }
            }
        }
    }
    Ok(())
}

fn read_sample(path: &Path) -> Option<Vec<u8>> {
    let mut data = Vec::new();
    std::fs::File::open(path).ok()?.take(SAMPLE as u64).read_to_end(&mut data).ok()?;
    Some(data)
}
