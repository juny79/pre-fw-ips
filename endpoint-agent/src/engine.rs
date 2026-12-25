//! 검사 엔진: 해시 → YARA 규칙 → 파일 이름 → 압축 파일 내부 순서로 본다.
//!
//! 끝까지 보지 못한 파일은 `incomplete`에 이유를 남긴다. "검사 못 함"을 "정상"으로 표시하지 않는다.

use crate::{ctx, signatures::Bundle, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{HashMap, HashSet};
use std::fs::File;
use std::io::{Cursor, Read};
use std::path::Path;
use std::sync::Mutex;
use std::time::Duration;
use yara_x::{MetaValue, Scanner};

pub const MAX_CONTENT: u64 = 128 << 20;
const MAX_ARCHIVE_DEPTH: usize = 4;
const MAX_ARCHIVE_ENTRIES: usize = 20_000;
/// 파일 하나에서 풀어 볼 수 있는 압축 해제 총량. 압축 폭탄을 막는다.
const MAX_UNPACKED: u64 = 512 << 20;
/// 7z, rar, gzip, xz, zstd, cab. 내부를 보지 못했다는 사실을 알려야 한다.
const UNSUPPORTED_ARCHIVES: [&[u8]; 6] =
    [b"7z\xbc\xaf\x27\x1c", b"Rar!\x1a\x07", b"\x1f\x8b\x08", b"\xfd7zXZ\0", b"\x28\xb5\x2f\xfd", b"MSCF\0\0\0\0"];
const RULE_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Suspicious,
    Malicious,
}

#[derive(Clone, Debug)]
pub struct Finding {
    pub severity: Severity,
    pub rule: String,
    pub description: String,
    /// 압축 파일 안에서 찾았을 때의 내부 경로
    pub inside: Option<String>,
}

#[derive(Debug, Default)]
pub struct Report {
    pub sha256: String,
    pub size: u64,
    pub findings: Vec<Finding>,
    pub incomplete: Vec<String>,
}

impl Report {
    /// 가장 위험한 탐지 하나
    pub fn worst(&self) -> Option<&Finding> {
        self.findings.iter().max_by_key(|f| f.severity)
    }

    pub fn is_malicious(&self) -> bool {
        self.worst().is_some_and(|f| f.severity == Severity::Malicious)
    }
}

pub struct Engine {
    pub version: u64,
    hashes: HashMap<String, String>,
    rules: yara_x::Rules,
    allowed: HashSet<String>,
}

impl Engine {
    pub fn new(bundle: &Bundle, allowed: &[String]) -> Result<Self> {
        let mut compiler = yara_x::Compiler::new();
        for source in &bundle.rules {
            compiler.add_source(source.as_str()).map_err(ctx("탐지 규칙 오류"))?;
        }
        Ok(Self {
            version: bundle.version,
            hashes: bundle.hashes.iter().map(|(h, n)| (h.to_ascii_lowercase(), n.clone())).collect(),
            rules: compiler.build(),
            allowed: allowed.iter().cloned().collect(),
        })
    }

    /// 스레드마다 하나씩 만들어 쓴다.
    pub fn session(&self) -> Session<'_> {
        let mut scanner = Scanner::new(&self.rules);
        scanner.set_timeout(RULE_TIMEOUT);
        Session { engine: self, scanner }
    }
}

pub struct Session<'e> {
    engine: &'e Engine,
    scanner: Scanner<'e>,
}

impl Session<'_> {
    pub fn scan_file(&mut self, path: &Path) -> std::io::Result<Report> {
        let mut file = File::open(path)?;
        let mut hasher = Sha256::new();
        let mut data = Vec::new();
        (&mut file).take(MAX_CONTENT).read_to_end(&mut data)?;
        hasher.update(&data);
        // 큰 파일도 해시는 전체로 계산한다. 뒤에 쓰레기 값을 붙여 규칙 검사를 피하는 파일은 incomplete로 드러난다.
        let rest = std::io::copy(&mut file, &mut HashWriter(&mut hasher))?;

        let mut report = Report {
            sha256: hex::encode(hasher.finalize()),
            size: data.len() as u64 + rest,
            ..Default::default()
        };
        if self.engine.allowed.contains(&report.sha256) {
            return Ok(report);
        }
        if rest > 0 {
            report.incomplete.push(format!("{}MB가 넘어 앞부분만 검사", MAX_CONTENT >> 20));
            self.check_hash(&report.sha256.clone(), None, &mut report);
        }
        self.scan_named(&path.file_name().unwrap_or_default().to_string_lossy(), &data, &mut report);
        Ok(report)
    }

    /// 메모리에 있는 내용을 검사한다.
    pub fn scan_bytes(&mut self, name: &str, data: &[u8]) -> Report {
        let mut report =
            Report { sha256: hex::encode(Sha256::digest(data)), size: data.len() as u64, ..Default::default() };
        self.scan_named(name, data, &mut report);
        report
    }

    fn scan_named(&mut self, name: &str, data: &[u8], report: &mut Report) {
        let mut budget = MAX_UNPACKED;
        self.scan_level(name, data, None, 0, &mut budget, report);
    }

    fn check_hash(&self, sha256: &str, inside: Option<&str>, report: &mut Report) {
        if let Some(name) = self.engine.hashes.get(sha256) {
            report.findings.push(Finding {
                severity: Severity::Malicious,
                rule: name.clone(),
                description: "알려진 악성 파일과 해시가 같음".into(),
                inside: inside.map(Into::into),
            });
        }
    }

    fn scan_level(
        &mut self, name: &str, data: &[u8], inside: Option<&str>, depth: usize, budget: &mut u64, report: &mut Report,
    ) {
        self.check_hash(&hex::encode(Sha256::digest(data)), inside, report);
        self.check_rules(data, inside, report);
        if (data.starts_with(b"MZ") || data.starts_with(b"\x7fELF")) && disguised_executable(name) {
            report.findings.push(Finding {
                severity: Severity::Suspicious,
                rule: "Name_Disguised_Executable".into(),
                description: "문서처럼 보이는 이름의 실행 파일".into(),
                inside: inside.map(Into::into),
            });
        }
        if data.starts_with(b"PK\x03\x04") {
            if depth >= MAX_ARCHIVE_DEPTH {
                report.incomplete.push(format!("{}: 압축이 너무 여러 겹", inside.unwrap_or(name)));
            } else {
                self.scan_zip(name, data, inside, depth, budget, report);
            }
        } else if UNSUPPORTED_ARCHIVES.iter().any(|magic| data.starts_with(magic)) {
            report.incomplete.push(format!("{}: 아직 열 수 없는 압축 형식", inside.unwrap_or(name)));
        }
    }

    fn check_rules(&mut self, data: &[u8], inside: Option<&str>, report: &mut Report) {
        let results = match self.scanner.scan(data) {
            Ok(results) => results,
            Err(e) => return report.incomplete.push(format!("규칙 검사 실패: {e}")),
        };
        for rule in results.matching_rules() {
            // severity가 없거나 잘못 적힌 규칙은 자동 격리되지 않도록 낮은 등급으로 본다.
            let (mut severity, mut description) = (Severity::Suspicious, String::new());
            for (key, value) in rule.metadata() {
                match (key, value) {
                    ("severity", MetaValue::String("malicious")) => severity = Severity::Malicious,
                    ("description", MetaValue::String(text)) => description = text.into(),
                    _ => {}
                }
            }
            report.findings.push(Finding {
                severity,
                rule: rule.identifier().into(),
                description,
                inside: inside.map(Into::into),
            });
        }
    }

    fn scan_zip(
        &mut self, name: &str, data: &[u8], inside: Option<&str>, depth: usize, budget: &mut u64, report: &mut Report,
    ) {
        let label = inside.unwrap_or(name).to_string();
        let mut archive = match zip::ZipArchive::new(Cursor::new(data)) {
            Ok(archive) => archive,
            Err(e) => return report.incomplete.push(format!("{label}: 압축을 열 수 없음 ({e})")),
        };
        if archive.len() > MAX_ARCHIVE_ENTRIES {
            report.incomplete.push(format!("{label}: 항목이 너무 많아 앞의 {MAX_ARCHIVE_ENTRIES}개만 검사"));
        }
        for i in 0..archive.len().min(MAX_ARCHIVE_ENTRIES) {
            let mut entry = match archive.by_index(i) {
                Ok(entry) => entry,
                Err(e) => {
                    report.incomplete.push(format!("{label}: 항목 {i}을 풀 수 없음 ({e})"));
                    continue;
                }
            };
            if entry.is_dir() {
                continue;
            }
            let entry_name =
                entry.name().map_or_else(|_| String::from_utf8_lossy(entry.name_raw()).into_owned(), |n| n.into_owned());
            let path = match inside {
                Some(parent) => format!("{parent}/{entry_name}"),
                None => entry_name.clone(),
            };
            // 헤더에 적힌 크기는 속일 수 있으므로 실제로 푼 양으로 제한한다.
            let limit = (*budget).min(MAX_CONTENT);
            let mut content = Vec::new();
            let read = (&mut entry).take(limit + 1).read_to_end(&mut content);
            drop(entry);
            *budget = budget.saturating_sub(content.len() as u64);
            if content.len() as u64 > limit {
                report.incomplete.push(format!("{path}: 압축 해제 한도 초과"));
                content.truncate(limit as usize);
            } else if let Err(e) = read {
                report.incomplete.push(format!("{path}: 압축 해제 실패 ({e})"));
            }
            self.scan_level(&entry_name, &content, Some(&path), depth + 1, budget, report);
            if *budget == 0 {
                report.incomplete.push(format!("{label}: 압축 해제 한도에 도달해 나머지는 검사하지 않음"));
                return;
            }
        }
    }
}

struct HashWriter<'a>(&'a mut Sha256);

impl std::io::Write for HashWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.update(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// `견적서.pdf.exe`, 또는 글자 방향을 뒤집는 문자로 확장자를 숨긴 이름
fn disguised_executable(name: &str) -> bool {
    if name.contains('\u{202e}') {
        return true;
    }
    let lower = name.to_lowercase();
    let mut parts = lower.rsplit('.').map(str::trim);
    let last = parts.next().unwrap_or_default();
    let Some(previous) = parts.next() else { return false };
    // zip.exe처럼 이름 자체가 문서 확장자와 같은 정상 프로그램은 제외한다.
    if parts.next().is_none() {
        return false;
    }
    matches!(last, "exe" | "scr" | "com" | "pif")
        && matches!(previous, "pdf" | "doc" | "docx" | "xls" | "xlsx" | "ppt" | "pptx" | "hwp" | "hwpx" | "jpg" | "png" | "txt" | "zip")
}

#[derive(Debug, Default)]
pub struct Totals {
    pub files: u64,
    pub bytes: u64,
    /// 열 수 없었던 파일
    pub errors: u64,
    /// 일부만 검사한 파일
    pub incomplete: u64,
    /// 내려받아야 열 수 있어 건너뛴 클라우드 파일
    pub cloud_only: u64,
}

/// 폴더를 여러 스레드로 검사한다. `on_report`에는 탐지됐거나 끝까지 보지 못한 파일만 전달한다.
pub fn scan_tree(
    engine: &Engine, roots: &[std::path::PathBuf], exclude: &Path, threads: usize,
    on_report: &(dyn Fn(&Path, std::result::Result<Report, String>) + Sync),
) -> Totals {
    let exclude = exclude.canonicalize().ok();
    // 심볼릭 링크는 따라가지 않는다. 직접 지정한 최상위 경로만 예외다.
    let walker = Mutex::new(roots.iter().flat_map(walkdir::WalkDir::new));
    let totals = Mutex::new(Totals::default());
    std::thread::scope(|scope| {
        for _ in 0..threads.max(1) {
            scope.spawn(|| {
                let mut session = engine.session();
                let mut mine = Totals::default();
                loop {
                    let Some(entry) = walker.lock().unwrap().next() else { break };
                    let entry = match entry {
                        Ok(entry) => entry,
                        Err(e) => {
                            mine.errors += 1;
                            on_report(e.path().unwrap_or(Path::new("")), Err(e.to_string()));
                            continue;
                        }
                    };
                    let path = entry.path();
                    let is_file = entry.file_type().is_file() || (entry.depth() == 0 && path.is_file());
                    if !is_file || exclude.as_ref().is_some_and(|dir| is_inside(path, dir)) {
                        continue;
                    }
                    if is_cloud_only(path) {
                        mine.cloud_only += 1;
                        continue;
                    }
                    match session.scan_file(path) {
                        Ok(report) => {
                            mine.files += 1;
                            mine.bytes += report.size;
                            mine.incomplete += !report.incomplete.is_empty() as u64;
                            if !report.findings.is_empty() || !report.incomplete.is_empty() {
                                on_report(path, Ok(report));
                            }
                        }
                        Err(e) => {
                            mine.errors += 1;
                            on_report(path, Err(e.to_string()));
                        }
                    }
                }
                let mut total = totals.lock().unwrap();
                total.files += mine.files;
                total.bytes += mine.bytes;
                total.errors += mine.errors;
                total.incomplete += mine.incomplete;
                total.cloud_only += mine.cloud_only;
            });
        }
    });
    totals.into_inner().unwrap()
}

/// `dir`은 canonicalize된 경로여야 한다.
pub fn is_inside(path: &Path, dir: &Path) -> bool {
    path.parent().and_then(|p| p.canonicalize().ok()).is_some_and(|p| p.starts_with(dir))
}

/// OneDrive처럼 열면 내려받기가 시작되는 파일
#[cfg(windows)]
pub fn is_cloud_only(path: &Path) -> bool {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_ATTRIBUTE_OFFLINE, FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS};
    path.symlink_metadata()
        .is_ok_and(|m| m.file_attributes() & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS) != 0)
}

#[cfg(not(windows))]
pub fn is_cloud_only(_: &Path) -> bool {
    false
}
