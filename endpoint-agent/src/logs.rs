//! 운영체제 로그 수집. Windows 이벤트 로그와 Linux journald에서 새로 생긴 것만 읽어 관제 서버로 보낸다.
//!
//! 어디까지 보냈는지만 기억하고 로그를 따로 쌓지 않는다. 서버와 끊기면 운영체제의 로그가 그대로 대기열이 된다.

use crate::{config, ctx, report::Client, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

const BATCH: usize = 200;
/// 한 번에 너무 오래 붙잡지 않도록 나눠 보낸다. 남은 것은 다음 차례에 이어서 보낸다.
const MAX_BATCHES: usize = 50;

#[derive(Debug, PartialEq, Serialize)]
pub struct Record {
    /// 다시 보내도 서버가 한 번만 저장하도록 구분하는 값
    pub record_id: String,
    pub occurred_at: u64,
    pub source: String,
    pub program: String,
    pub severity: u8,
    pub code: String,
    pub message: String,
}

impl Record {
    fn new(native_id: &str, occurred_at: u64, source: &str, program: &str, severity: u8, code: &str, message: &str) -> Self {
        // Windows는 로그를 지우면 번호가 처음부터 다시 시작할 수 있어 시각까지 섞는다.
        let id = Sha256::digest(format!("{source}\0{native_id}\0{occurred_at}"));
        Self {
            record_id: hex::encode(&id[..16]),
            occurred_at,
            source: cut(source, 128),
            program: cut(program, 128),
            severity: severity.min(7),
            code: cut(code, 16),
            message: cut(message, 4096),
        }
    }
}

fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

/// 로그 종류마다 마지막으로 보낸 위치
#[derive(Default, Serialize, Deserialize)]
struct Cursors(BTreeMap<String, String>);

pub struct Collector {
    file: PathBuf,
    cursors: Cursors,
}

impl Collector {
    pub fn open(data_dir: &Path) -> Self {
        let file = data_dir.join("log-position.json");
        // 위치를 잃어버리면 최근 하루를 다시 보낸다. 같은 로그는 서버가 걸러 낸다.
        let cursors = std::fs::read(&file).ok().and_then(|d| serde_json::from_slice(&d).ok()).unwrap_or_default();
        Self { file, cursors }
    }

    /// 새 로그를 모두 보낸다. 한 종류를 읽지 못해도 나머지는 보내고, 오류는 모아서 돌려준다.
    pub fn collect(&mut self, client: &Client) -> (usize, Vec<String>) {
        let (mut sent, mut errors) = (0, Vec::new());
        for source in os::SOURCES {
            match self.drain(source, client) {
                Ok(count) => sent += count,
                Err(e) => errors.push(format!("{source}: {e}")),
            }
        }
        (sent, errors)
    }

    fn drain(&mut self, source: &str, client: &Client) -> Result<usize> {
        let mut sent = 0;
        for _ in 0..MAX_BATCHES {
            let (records, cursor) = os::read(source, self.cursors.0.get(source).map(String::as_str), BATCH)?;
            let Some(cursor) = cursor else { break };
            if !records.is_empty() {
                client.logs(&records)?;
            }
            // 서버가 받았다고 답한 뒤에만 위치를 옮긴다.
            self.cursors.0.insert(source.into(), cursor);
            config::write_atomic(&self.file, &serde_json::to_vec(&self.cursors).map_err(ctx("로그 위치 저장"))?)?;
            sent += records.len();
            if records.len() < BATCH {
                break;
            }
        }
        Ok(sent)
    }
}

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::io::{BufRead, BufReader};

    pub const SOURCES: &[&str] = &["journal"];

    pub fn read(source: &str, cursor: Option<&str>, limit: usize) -> Result<(Vec<Record>, Option<String>)> {
        let from = cursor.map_or("--since=-1day".into(), |c| format!("--after-cursor={c}"));
        let mut child = Command::new("/usr/bin/journalctl")
            .args(["--output=json", "--no-pager", "--quiet", "--all"])
            .arg("--output-fields=MESSAGE,PRIORITY,SYSLOG_IDENTIFIER,_COMM,_TRANSPORT")
            .arg(from)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(ctx("journalctl을 실행할 수 없습니다"))?;
        let mut last = None;
        let mut records = Vec::new();
        for line in BufReader::new(child.stdout.take().expect("위에서 연결했다")).split(b'\n').take(limit) {
            let line = line.map_err(ctx("로그 읽기"))?;
            if let Some((record, next)) = parse(source, &line) {
                records.push(record);
                last = Some(next);
            }
        }
        // 필요한 만큼 읽었으면 나머지를 다 출력하기 전에 멈춘다.
        let _ = child.kill();
        let _ = child.wait();
        Ok((records, last))
    }

    fn parse(source: &str, line: &[u8]) -> Option<(Record, String)> {
        let entry: serde_json::Value = serde_json::from_slice(line).ok()?;
        // 같은 이름을 여러 번 쓴 항목은 배열, 글자가 아닌 값은 숫자 배열로 나온다.
        let field = |name: &str| match &entry[name] {
            serde_json::Value::String(s) => s.clone(),
            serde_json::Value::Array(a) if a.iter().all(|v| v.is_u64()) => {
                String::from_utf8_lossy(&a.iter().map(|v| v.as_u64().unwrap_or(63) as u8).collect::<Vec<_>>()).into_owned()
            }
            serde_json::Value::Array(a) => a.iter().filter_map(|v| v.as_str()).collect::<Vec<_>>().join(" "),
            _ => String::new(),
        };
        let cursor = field("__CURSOR");
        let time = field("__REALTIME_TIMESTAMP").parse::<u64>().ok()? / 1_000_000;
        // _COMM은 커널이 확인한 이름이다. SYSLOG_IDENTIFIER는 누구나 꾸밀 수 있어 없을 때만 쓴다.
        let program = match (field("_COMM"), field("_TRANSPORT")) {
            (comm, _) if !comm.is_empty() => comm,
            (_, transport) if transport == "kernel" => transport,
            _ => format!("?{}", field("SYSLOG_IDENTIFIER")),
        };
        let severity = field("PRIORITY").parse().unwrap_or(6);
        Some((Record::new(&cursor, time, source, &program, severity, "", &field("MESSAGE")), cursor))
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn journal_lines() {
            let line = br#"{"__CURSOR":"s=1;i=2","__REALTIME_TIMESTAMP":"1798000000123456","PRIORITY":"5","_COMM":"sshd","SYSLOG_IDENTIFIER":"x","MESSAGE":"Failed password"}"#;
            let (r, cursor) = parse("journal", line).unwrap();
            assert_eq!((r.occurred_at, r.program.as_str(), r.severity, r.message.as_str()), (1798000000, "sshd", 5, "Failed password"));
            assert_eq!((cursor.as_str(), r.record_id.len()), ("s=1;i=2", 32));
            // 글자가 아닌 내용, 꾸밀 수 있는 이름
            let line = br#"{"__CURSOR":"c","__REALTIME_TIMESTAMP":"1000000","SYSLOG_IDENTIFIER":"sshd","MESSAGE":[65,255]}"#;
            let (r, _) = parse("journal", line).unwrap();
            assert_eq!((r.program.as_str(), r.message.as_str()), ("?sshd", "A\u{fffd}"));
            assert!(parse("journal", b"not json").is_none());
        }
    }
}

#[cfg(windows)]
mod os {
    use super::*;

    pub const SOURCES: &[&str] = &[
        "Security", "System", "Application", "Microsoft-Windows-PowerShell/Operational",
        "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational",
    ];

    fn query(source: &str, filter: &str, limit: usize, newest_first: bool) -> Result<String> {
        let out = Command::new(system32("wevtutil.exe"))
            .args(["qe", source, "/f:xml", "/uni:true"])
            .arg(format!("/q:{filter}"))
            .arg(format!("/c:{limit}"))
            .arg(format!("/rd:{newest_first}"))
            .stdin(Stdio::null())
            .output()
            .map_err(ctx("wevtutil을 실행할 수 없습니다"))?;
        if !out.status.success() {
            return Err(format!("읽을 수 없습니다 (코드 {})", out.status.code().unwrap_or(-1)));
        }
        let units: Vec<u16> = out.stdout.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
        Ok(String::from_utf16_lossy(&units))
    }

    pub fn read(source: &str, cursor: Option<&str>, limit: usize) -> Result<(Vec<Record>, Option<String>)> {
        let after = cursor.and_then(|c| c.parse::<u64>().ok());
        let filter = match after {
            Some(id) => format!("*[System[EventRecordID>{id}]]"),
            None => "*[System[TimeCreated[timediff(@SystemTime)<=86400000]]]".into(),
        };
        let mut found: Vec<_> = split(&query(source, &filter, limit, false)?).filter_map(|e| parse(source, e)).collect();
        if let (true, Some(after)) = (found.is_empty(), after) {
            // 번호가 되돌아갔으면 로그가 초기화된 것이다. 그대로 두면 새 로그를 영영 보내지 못한다.
            let newest = split(&query(source, "*", 1, true)?).filter_map(|e| parse(source, e)).next();
            if let Some((_, record)) = newest.filter(|(id, _)| *id < after) {
                let message = format!("{source} 로그의 번호가 {after}번에서 되돌아갔습니다. 로그가 초기화됐습니다.");
                let notice = Record::new(source, record.occurred_at, "pfw-av", "pfw-av", 2, "", &message);
                return Ok((vec![notice], Some("0".into())));
            }
        }
        let last = found.last().map(|(id, _)| id.to_string());
        Ok((found.drain(..).map(|(_, r)| r).collect(), last))
    }

    /// 이벤트 안의 값에는 '<'가 그대로 나오지 않으므로(&lt;) 글자만 보고 나눠도 안전하다.
    fn split(xml: &str) -> impl Iterator<Item = &str> {
        xml.split_inclusive("</Event>").filter(|e| e.contains("<Event "))
    }

    fn between<'a>(text: &'a str, start: &str, end: &str) -> Option<&'a str> {
        let rest = &text[text.find(start)? + start.len()..];
        Some(&rest[..rest.find(end)?])
    }

    fn parse(source: &str, event: &str) -> Option<(u64, Record)> {
        // System이 항상 먼저 나오므로 이벤트의 값이 이 항목들을 흉내 낼 수 없다.
        let system = between(event, "<System>", "</System>")?;
        let id: u64 = between(system, "<EventRecordID>", "</EventRecordID>")?.parse().ok()?;
        let time = unix_time(between(system, "SystemTime='", "'")?)?;
        let code = between(system, "<EventID", "</EventID>").and_then(|v| v.split_once('>')).map_or("", |v| v.1);
        let level = match between(system, "<Level>", "</Level>") {
            Some("1") => 2,
            Some("2") => 3,
            Some("3") => 4,
            _ => 6,
        };
        let provider = unescape(between(system, "<Provider Name='", "'").unwrap_or_default());
        let body = event.split_once("</System>").map_or("", |v| v.1);
        Some((id, Record::new(&id.to_string(), time, source, &provider, level, code, &message(body))))
    }

    /// `<Data Name='이름'>값</Data>`를 "이름=값;"으로, 그 밖의 형식은 값만 이어 붙인다.
    fn message(body: &str) -> String {
        let mut out = String::new();
        let mut name = "";
        for part in body.split('<').skip(1) {
            let Some((tag, text)) = part.split_once('>') else { continue };
            if tag.starts_with('/') {
                continue;
            }
            name = between(tag, "Name='", "'").unwrap_or(if tag.starts_with("Data") { "" } else { name });
            let text = unescape(text.trim());
            if !text.is_empty() {
                if !name.is_empty() {
                    out += &format!("{}=", unescape(name));
                }
                out += &format!("{text}; ");
            }
        }
        out.trim_end().into()
    }

    fn unescape(text: &str) -> String {
        let mut out = String::with_capacity(text.len());
        let mut rest = text;
        while let Some(start) = rest.find('&') {
            out += &rest[..start];
            rest = &rest[start..];
            let Some(end) = rest.find(';').filter(|e| *e <= 10) else { break };
            let entity = &rest[1..end];
            let number = entity.strip_prefix("#x").map(|h| u32::from_str_radix(h, 16).ok())
                .or_else(|| entity.strip_prefix('#').map(|d| d.parse().ok()));
            match (entity, number) {
                ("lt", _) => out.push('<'),
                ("gt", _) => out.push('>'),
                ("amp", _) => out.push('&'),
                ("quot", _) => out.push('"'),
                ("apos", _) => out.push('\''),
                (_, Some(n)) => out.push(n.and_then(char::from_u32).unwrap_or('\u{fffd}')),
                _ => out += &rest[..=end],
            }
            rest = &rest[end + 1..];
        }
        out + rest
    }

    /// "2026-12-28T12:14:18.7586289Z" → 초
    fn unix_time(text: &str) -> Option<u64> {
        let part = |a: usize, b: usize| text.get(a..b)?.parse::<i64>().ok();
        let (y, m, d) = (part(0, 4)?, part(5, 7)?, part(8, 10)?);
        let (h, min, s) = (part(11, 13)?, part(14, 16)?, part(17, 19)?);
        // 3월을 한 해의 시작으로 보면 윤일이 맨 뒤에 와서 계산이 간단해진다.
        let (y, m) = if m > 2 { (y, m - 3) } else { (y - 1, m + 9) };
        let days = 365 * y + y / 4 - y / 100 + y / 400 + (153 * m + 2) / 5 + d - 1 - 719468;
        u64::try_from(days * 86400 + h * 3600 + min * 60 + s).ok()
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        const EVENT: &str = "<Event xmlns='x'><System><Provider Name='Microsoft-Windows-Security-Auditing' Guid='{1}'/>\
            <EventID Qualifiers='0'>4625</EventID><Level>0</Level><TimeCreated SystemTime='2026-12-28T12:14:18.7586289Z'/>\
            <EventRecordID>77</EventRecordID></System><EventData><Data Name='TargetUserName'>a&lt;/System&gt;&#x41;&amp;lt;</Data>\
            <Data Name='LogonType'>3</Data><Data Name='Empty'></Data></EventData></Event>";

        #[test]
        fn event_fields() {
            let (id, r) = parse("Security", EVENT).unwrap();
            assert_eq!((id, r.occurred_at, r.code.as_str()), (77, 1798460058, "4625"));
            assert_eq!(r.program, "Microsoft-Windows-Security-Auditing");
            assert_eq!(r.message, "TargetUserName=a</System>A&lt;; LogonType=3;");
            assert_eq!(split(&format!("{EVENT}{EVENT}\r\n")).count(), 2);
        }

        #[test]
        fn plain_data_and_times() {
            assert_eq!(message("<EventData><Data>one</Data><Data>two &unknown; &</Data></EventData>"), "one; two &unknown; &;");
            assert_eq!(unix_time("1970-01-01T00:00:00Z"), Some(0));
            assert_eq!(unix_time("2024-02-29T23:59:59.1Z"), Some(1709251199));
            assert_eq!(unix_time("bad"), None);
        }

        #[test]
        fn reads_this_pc_and_continues() {
            let (first, cursor) = read("System", Some("0"), 3).unwrap();
            assert_eq!(first.len(), 3);
            let (second, _) = read("System", cursor.as_deref(), 3).unwrap();
            assert!(second.iter().all(|r| !first.contains(r)), "이어서 읽을 때 겹치지 않는다");
            // 저장한 번호가 실제보다 크면 로그가 초기화된 것으로 보고 처음부터 다시 읽는다.
            let (notice, cursor) = read("System", Some("99999999999"), 3).unwrap();
            assert_eq!((notice[0].source.as_str(), cursor.as_deref()), ("pfw-av", Some("0")));
        }
    }
}

/// 다른 폴더에 같은 이름의 프로그램을 심어 관리자 권한으로 실행시키지 못하게 전체 경로를 쓴다.
#[cfg(windows)]
pub(crate) fn system32(name: &str) -> PathBuf {
    let root = std::env::var_os("SystemRoot").unwrap_or_else(|| "C:\\Windows".into());
    PathBuf::from(root).join("System32").join(name)
}
