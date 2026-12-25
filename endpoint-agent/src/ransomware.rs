//! 랜섬웨어 징후 탐지. 두 가지를 본다.
//!
//! 1. 미끼 파일: 사용자가 건드릴 일이 없는 파일이 바뀌거나 지워짐
//! 2. 대량 암호화: 짧은 시간에 여러 문서가 형식을 잃고 무작위 값처럼 바뀜

use crate::{config, ctx, Result};
use std::collections::HashMap;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const SAMPLE: usize = 64 << 10;
const MIN_SAMPLE: usize = 1024;
const WINDOW: Duration = Duration::from_secs(30);
const THRESHOLD: usize = 10;

pub fn entropy(data: &[u8]) -> f64 {
    let mut counts = [0usize; 256];
    data.iter().for_each(|&b| counts[b as usize] += 1);
    let total = data.len() as f64;
    counts.iter().filter(|&&c| c > 0).map(|&c| c as f64 / total).map(|p| -p * p.log2()).sum()
}

/// 문서 확장자의 정상적인 첫 바이트. 빈 목록은 "텍스트라서 무작위 값일 수 없음"을 뜻한다.
fn known_format(ext: &str) -> Option<&'static [&'static [u8]]> {
    Some(match ext {
        "pdf" => &[b"%PDF"],
        "docx" | "xlsx" | "pptx" | "hwpx" | "odt" | "ods" | "zip" => &[b"PK"],
        "doc" | "xls" | "ppt" | "hwp" => &[b"\xd0\xcf\x11\xe0"],
        "jpg" | "jpeg" => &[b"\xff\xd8"],
        "png" => &[b"\x89PNG"],
        "txt" | "csv" | "json" | "xml" | "html" | "md" | "sql" | "log" => &[],
        _ => return None,
    })
}

const COMPRESSED: [&[u8]; 6] = [b"PK", b"\x1f\x8b", b"7z\xbc\xaf", b"\xfd7zXZ", b"\x28\xb5\x2f\xfd", b"Rar!"];

/// 문서가 암호화된 것처럼 보이는가. `sample`은 파일의 앞부분이다.
pub fn looks_encrypted(path: &Path, sample: &[u8]) -> bool {
    if sample.len() < MIN_SAMPLE || entropy(sample) < 7.5 {
        return false;
    }
    let name = path.file_name().unwrap_or_default().to_string_lossy().to_lowercase();
    let mut parts = name.rsplit('.');
    let last = parts.next().unwrap_or_default();
    if let Some(magics) = known_format(last) {
        return !magics.iter().any(|m| sample.starts_with(m));
    }
    // 보고서.docx.locked 처럼 문서 이름 뒤에 확장자가 덧붙은 경우
    let renamed = parts.next().and_then(known_format).is_some();
    renamed && !COMPRESSED.iter().any(|m| sample.starts_with(m))
}

/// 최근 30초 동안 암호화된 것처럼 바뀐 서로 다른 파일 수를 센다.
#[derive(Default)]
pub struct BurstDetector {
    recent: HashMap<PathBuf, Instant>,
}

impl BurstDetector {
    /// 기준을 넘으면 파일 수를 돌려주고 처음부터 다시 센다.
    pub fn record(&mut self, path: &Path, now: Instant) -> Option<usize> {
        self.recent.retain(|_, at| now.duration_since(*at) < WINDOW);
        self.recent.insert(path.into(), now);
        let count = self.recent.len();
        (count >= THRESHOLD).then(|| {
            self.recent.clear();
            count
        })
    }
}

/// 폴더 정렬 순서의 맨 앞과 맨 뒤에 오도록 이름을 정했다.
const DECOY_NAMES: [&str; 2] = ["!0_백신 미끼 파일 (지우지 마세요).txt", "힣_백신 미끼 파일 (지우지 마세요).txt"];
const DECOY_BODY: &str = "이 파일은 랜섬웨어를 찾아내기 위해 백신이 만든 미끼입니다.\r\n지우거나 고치면 경보가 울립니다.\r\n";

pub struct Decoys {
    list: PathBuf,
    active: Vec<PathBuf>,
}

impl Decoys {
    /// 폴더마다 미끼를 둔다. 같은 이름의 다른 파일이 있으면 건드리지 않는다.
    pub fn place(data_dir: &Path, folders: &[PathBuf]) -> Result<Self> {
        let list = data_dir.join("decoys.json");
        // 비정상 종료로 남은 이전 미끼를 먼저 치운다.
        if let Ok(data) = fs::read(&list) {
            let old = serde_json::from_slice(&data).map_err(ctx("미끼 목록이 손상됐습니다"))?;
            Self { list: list.clone(), active: old }.remove();
        }
        let paths: Vec<PathBuf> = folders.iter().flat_map(|f| DECOY_NAMES.map(|n| f.join(n))).collect();
        config::write_atomic(&list, &serde_json::to_vec(&paths).map_err(ctx("미끼 목록"))?)?;
        let mut decoys = Self { list, active: Vec::new() };
        for path in paths {
            let made = OpenOptions::new().write(true).create_new(true).open(&path);
            if let Err(e) = made.and_then(|mut f| f.write_all(DECOY_BODY.as_bytes())) {
                decoys.remove();
                return Err(format!("미끼 파일을 만들 수 없습니다 {}: {e}", path.display()));
            }
            decoys.active.push(path);
        }
        Ok(decoys)
    }

    /// 바뀌거나 사라진 미끼. 한 번 알린 미끼는 다시 알리지 않는다.
    pub fn take_touched(&mut self) -> Vec<PathBuf> {
        let (touched, intact) = std::mem::take(&mut self.active).into_iter().partition(|p| !is_intact(p));
        self.active = intact;
        touched
    }

    /// 내용이 그대로인 미끼만 지운다.
    pub fn remove(&mut self) {
        for path in self.active.drain(..).filter(|p| is_intact(p)) {
            let _ = fs::remove_file(path);
        }
        let _ = fs::remove_file(&self.list);
    }
}

fn is_intact(path: &Path) -> bool {
    match fs::read(path) {
        Ok(data) => data == DECOY_BODY.as_bytes(),
        // 다른 프로그램이 잠깐 열어 둔 것과 지워진 것을 구분한다.
        Err(e) => e.kind() != std::io::ErrorKind::NotFound,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn noise(len: usize) -> Vec<u8> {
        let mut v = vec![0; len];
        getrandom::fill(&mut v).unwrap();
        v
    }

    fn with_magic(magic: &[u8]) -> Vec<u8> {
        [magic, &noise(8192)].concat()
    }

    #[test]
    fn encrypted_documents_are_recognised() {
        for name in ["a.docx", "a.pdf", "a.txt", "a.jpg", "a.docx.locked", "보고서.hwp.x7k2"] {
            assert!(looks_encrypted(Path::new(name), &noise(8192)), "{name}");
        }
    }

    #[test]
    fn normal_files_are_not() {
        let text = "정상 문서입니다. normal text\n".repeat(500);
        assert!(!looks_encrypted(Path::new("a.txt"), text.as_bytes()));
        assert!(!looks_encrypted(Path::new("a.docx"), &with_magic(b"PK\x03\x04")));
        assert!(!looks_encrypted(Path::new("a.jpg"), &with_magic(b"\xff\xd8\xff")));
        assert!(!looks_encrypted(Path::new("a.txt.gz"), &with_magic(b"\x1f\x8b")));
        assert!(!looks_encrypted(Path::new("video.mp4"), &noise(8192)));
        assert!(!looks_encrypted(Path::new("a.txt"), &noise(100)));
    }

    #[test]
    fn burst_needs_many_distinct_files_in_window() {
        let start = Instant::now();
        let mut d = BurstDetector::default();
        for _ in 0..50 {
            assert_eq!(d.record(Path::new("same"), start), None);
        }
        let mut slow = BurstDetector::default();
        for i in 0..50 {
            assert_eq!(slow.record(Path::new(&format!("f{i}")), start + Duration::from_secs(4 * i)), None);
        }
        let mut fast = BurstDetector::default();
        let hits: Vec<_> = (0..THRESHOLD).map(|i| fast.record(Path::new(&format!("f{i}")), start)).collect();
        assert_eq!(hits.iter().flatten().count(), 1);
        assert_eq!(hits.last().unwrap(), &Some(THRESHOLD));
    }

    #[test]
    fn decoys_report_changes_once_and_clean_up() {
        let dir = tempfile::tempdir().unwrap();
        let docs = dir.path().join("docs");
        fs::create_dir(&docs).unwrap();
        let mut decoys = Decoys::place(dir.path(), &[docs.clone()]).unwrap();
        assert!(decoys.take_touched().is_empty());
        fs::write(docs.join(DECOY_NAMES[0]), b"changed").unwrap();
        assert_eq!(decoys.take_touched().len(), 1);
        assert!(decoys.take_touched().is_empty());
        decoys.remove();
        // 바뀐 미끼는 증거로 남기고 멀쩡한 것만 지운다.
        assert!(docs.join(DECOY_NAMES[0]).exists());
        assert!(!docs.join(DECOY_NAMES[1]).exists());
    }

    #[test]
    fn existing_user_file_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let mine = dir.path().join(DECOY_NAMES[1]);
        fs::write(&mine, b"mine").unwrap();
        assert!(Decoys::place(dir.path(), &[dir.path().into()]).is_err());
        assert_eq!(fs::read(&mine).unwrap(), b"mine");
        assert!(!dir.path().join(DECOY_NAMES[0]).exists());
    }
}
