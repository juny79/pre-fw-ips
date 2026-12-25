//! 실시간 감시를 실제 폴더에서 시험한다.

use endpoint_agent::engine::Engine;
use endpoint_agent::monitor::{watch, Notice};
use endpoint_agent::ransomware::Decoys;
use endpoint_agent::signatures::Bundle;
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::channel;
use std::time::{Duration, Instant};

/// 감시를 켜고 `act`를 실행한 뒤, `done`이 참이 될 때까지(최대 20초) 알림을 모은다.
fn observe(act: impl FnOnce(&Path), with_decoys: bool, done: impl Fn(&[Notice]) -> bool) -> Vec<Notice> {
    let root = tempfile::tempdir().unwrap();
    let (docs, data) = (root.path().join("docs"), root.path().join("data"));
    std::fs::create_dir(&docs).unwrap();
    std::fs::create_dir(&data).unwrap();
    let engine = Engine::new(&Bundle::builtin(), &[]).unwrap();
    let mut decoys = with_decoys.then(|| Decoys::place(&data, &[docs.clone()]).unwrap());
    let stop = AtomicBool::new(false);
    let (ready_tx, ready_rx) = channel();
    let (tx, rx) = channel();
    std::thread::scope(|scope| {
        scope.spawn(|| {
            let folders = [docs.clone()];
            watch(&engine, &folders, &data, decoys.as_mut(), &stop, move || ready_tx.send(()).unwrap(), move |n| {
                let _ = tx.send(n);
            })
        });
        ready_rx.recv_timeout(Duration::from_secs(20)).unwrap();
        act(&docs);
        let until = Instant::now() + Duration::from_secs(20);
        let mut notices = Vec::new();
        while !done(&notices) && Instant::now() < until {
            notices.extend(rx.recv_timeout(Duration::from_millis(100)));
        }
        stop.store(true, Ordering::Relaxed);
        notices
    })
}

fn detected(notices: &[Notice], name: &str) -> bool {
    notices.iter().any(|n| matches!(n, Notice::Scanned(p, r) if p.ends_with(name) && r.is_malicious()))
}

const TEST_FILE: &[u8] = b"PFW-AV-HARMLESS-TEST-0001-DETECT-ME";

#[test]
fn new_file_is_detected() {
    let act = |docs: &Path| std::fs::write(docs.join("새 파일.txt"), TEST_FILE).unwrap();
    assert!(detected(&observe(act, false, |n| detected(n, "새 파일.txt")), "새 파일.txt"));
}

#[test]
fn folder_moved_in_is_scanned() {
    let act = |docs: &Path| {
        let outside = docs.parent().unwrap().join("outside");
        std::fs::create_dir_all(outside.join("a/b")).unwrap();
        std::fs::write(outside.join("a/b/t.txt"), TEST_FILE).unwrap();
        std::fs::rename(&outside, docs.join("moved")).unwrap();
    };
    assert!(detected(&observe(act, false, |n| detected(n, "t.txt")), "t.txt"));
}

#[test]
fn mass_encryption_and_decoy_are_reported() {
    let act = |docs: &Path| {
        // 무작위 값으로 덮어써서 랜섬웨어의 결과만 흉내 낸다.
        let mut noise = vec![0u8; 8192];
        getrandom::fill(&mut noise).unwrap();
        for i in 0..15 {
            std::fs::write(docs.join(format!("보고서{i}.docx.locked")), &noise).unwrap();
        }
        for entry in std::fs::read_dir(docs).unwrap().flatten() {
            if entry.file_name().to_string_lossy().contains("미끼") {
                std::fs::write(entry.path(), &noise).unwrap();
            }
        }
    };
    let mass = |n: &[Notice]| n.iter().any(|n| matches!(n, Notice::MassEncryption { .. }));
    let decoy = |n: &[Notice]| n.iter().any(|n| matches!(n, Notice::DecoyTouched(_)));
    let notices = observe(act, true, |n| mass(n) && decoy(n));
    assert!(mass(&notices), "대량 암호화 경보 없음");
    assert!(decoy(&notices), "미끼 경보 없음");
}

#[test]
fn unpacking_many_normal_documents_raises_no_alarm() {
    let act = |docs: &Path| {
        let mut noise = vec![0u8; 8192];
        getrandom::fill(&mut noise).unwrap();
        for i in 0..40 {
            std::fs::write(docs.join(format!("사진{i}.jpg")), [b"\xff\xd8\xff".as_slice(), &noise].concat()).unwrap();
        }
    };
    let scanned = |n: &[Notice]| n.iter().filter(|n| matches!(n, Notice::Scanned(..))).count() >= 40;
    let notices = observe(act, true, scanned);
    assert!(scanned(&notices));
    assert!(!notices.iter().any(|n| matches!(n, Notice::MassEncryption { .. } | Notice::DecoyTouched(_))));
}
