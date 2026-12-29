//! 관제 서버(EMS) 보고. 서버에 연결되지 않으면 디스크에 쌓아 두었다가 다시 보낸다.

use crate::{config, config::Server, ctx, engine::Severity, random_hex, unix_now, Result};
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

const BATCH: usize = 100;
/// 오래 끊겨 있어도 디스크를 채우지 않도록 제한한다.
const MAX_SPOOLED: usize = 10_000;

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Detection,
    Ransomware,
}

#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Action {
    None,
    Quarantined,
    QuarantineFailed,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct Event {
    /// 다시 보내도 서버가 한 번만 저장하도록 구분하는 값
    pub event_id: String,
    pub occurred_at: u64,
    pub kind: Kind,
    pub severity: Severity,
    pub rule: String,
    pub description: String,
    pub path: String,
    pub sha256: String,
    pub action: Action,
}

fn cut(text: &str, max: usize) -> String {
    text.chars().take(max).collect()
}

impl Event {
    pub fn new(
        kind: Kind, severity: Severity, rule: &str, description: &str, path: &Path, sha256: &str, action: Action,
    ) -> Result<Self> {
        Ok(Self {
            event_id: random_hex::<16>()?,
            occurred_at: unix_now(),
            kind,
            severity,
            rule: cut(rule, 128),
            description: cut(description, 512),
            path: cut(&path.to_string_lossy(), 1024),
            sha256: sha256.into(),
            action,
        })
    }
}

pub struct Spool {
    dir: PathBuf,
}

impl Spool {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("spool");
        config::private_dir(&dir)?;
        Ok(Self { dir })
    }

    pub fn push(&self, event: &Event) -> Result<()> {
        if self.pending()?.len() >= MAX_SPOOLED {
            return Err("보내지 못한 보고가 너무 많아 새 보고를 저장하지 않았습니다".into());
        }
        let name = format!("{:012}-{}.json", event.occurred_at, event.event_id);
        config::write_atomic(&self.dir.join(name), &serde_json::to_vec(event).map_err(ctx("보고 변환"))?)
    }

    pub fn pending(&self) -> Result<Vec<PathBuf>> {
        let mut files: Vec<_> = fs::read_dir(&self.dir)
            .map_err(ctx("보고 폴더 읽기"))?
            .filter_map(|e| Some(e.ok()?.path()))
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        files.sort();
        Ok(files)
    }

    /// 쌓인 보고를 보낸다. 서버가 받았다고 답한 것만 지운다.
    pub fn flush(&self, client: &Client) -> Result<usize> {
        let mut sent = 0;
        for files in self.pending()?.chunks(BATCH) {
            let mut events: Vec<Event> = Vec::new();
            for file in files {
                match fs::read(file).ok().and_then(|d| serde_json::from_slice(&d).ok()) {
                    Some(event) => events.push(event),
                    // 읽을 수 없는 보고 하나가 뒤의 보고를 모두 막지 않게 이름만 바꿔 남긴다.
                    None => drop(fs::rename(file, file.with_extension("bad"))),
                }
            }
            client.post("events", &serde_json::json!({ "events": events }))?;
            for file in files {
                let _ = fs::remove_file(file);
            }
            sent += events.len();
        }
        Ok(sent)
    }
}

pub struct Client {
    agent: ureq::Agent,
    server: Server,
}

/// 토큰이 평문으로 나가지 않도록, 같은 PC가 아니면 HTTPS만 허용한다.
pub fn check_url(url: &str) -> Result<()> {
    let uri: ureq::http::Uri = url.parse().map_err(ctx("서버 주소가 잘못됐습니다"))?;
    let local = matches!(uri.host(), Some("127.0.0.1" | "localhost" | "[::1]"));
    match uri.scheme_str() {
        Some("https") => Ok(()),
        Some("http") if local => Ok(()),
        _ => Err("다른 PC의 관제 서버에는 https:// 주소만 쓸 수 있습니다".into()),
    }
}

impl Client {
    pub fn new(server: Server) -> Result<Self> {
        check_url(&server.url)?;
        let mut tls = ureq::tls::TlsConfig::builder();
        if let Some(path) = &server.ca_file {
            let pem = fs::read(path).map_err(ctx(format!("CA 인증서를 읽을 수 없습니다 {}", path.display())))?;
            let cert = ureq::tls::Certificate::from_pem(&pem).map_err(ctx("CA 인증서 형식 오류"))?;
            tls = tls.root_certs(ureq::tls::RootCerts::new_with_certs(&[cert]));
        }
        let agent = ureq::Agent::config_builder()
            .timeout_global(Some(Duration::from_secs(15)))
            // 다른 주소로 넘겨 토큰을 가로채지 못하게 한다.
            .max_redirects(0)
            .max_redirects_will_error(true)
            .tls_config(tls.build())
            .build()
            .into();
        Ok(Self { agent, server })
    }

    fn post(&self, what: &str, body: &serde_json::Value) -> Result<()> {
        let url = format!("{}/api/v1/agent/{what}", self.server.url.trim_end_matches('/'));
        self.agent
            .post(&url)
            .header("Authorization", format!("Bearer {}", self.server.token))
            .send_json(body)
            .map(drop)
            .map_err(|e| match e {
                ureq::Error::StatusCode(401) => "관제 서버가 이 에이전트의 토큰을 거부했습니다".into(),
                e => format!("관제 서버에 보낼 수 없습니다: {e}"),
            })
    }

    pub fn logs(&self, records: &[crate::logs::Record]) -> Result<()> {
        self.post("logs", &serde_json::json!({ "records": records }))
    }

    pub fn inventory(&self, inventory: &crate::assets::Inventory) -> Result<()> {
        self.post("inventory", &serde_json::to_value(inventory).map_err(ctx("자산 정보 변환"))?)
    }

    /// `realtime`은 서비스로 실시간 감시 중일 때만 참이다. 게이트웨이가 이 값으로 통신을 허용한다.
    pub fn heartbeat(&self, signature_version: u64, realtime: bool) -> Result<()> {
        self.post("heartbeat", &serde_json::json!({
            "hostname": cut(&hostname(), 128),
            "os": std::env::consts::OS,
            "agent_version": env!("CARGO_PKG_VERSION"),
            "signature_version": signature_version,
            "realtime": realtime,
        }))
    }
}

fn hostname() -> String {
    std::env::var("COMPUTERNAME")
        .or_else(|_| fs::read_to_string("/etc/hostname").map(|s| s.trim().to_string()))
        .unwrap_or_else(|_| "unknown".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_http_only_for_this_pc() {
        for ok in ["http://127.0.0.1:8090", "http://localhost:8090", "https://ems.example.com"] {
            assert!(check_url(ok).is_ok(), "{ok}");
        }
        for bad in ["http://ems.example.com", "http://127.0.0.1.example.com", "http://127.0.0.1@example.com", "ftp://localhost", "x"] {
            assert!(check_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn unsent_events_stay_on_disk() {
        let dir = tempfile::tempdir().unwrap();
        let spool = Spool::open(dir.path()).unwrap();
        let event = Event::new(Kind::Detection, Severity::Malicious, "R", "d", Path::new("x"), "", Action::None).unwrap();
        spool.push(&event).unwrap();
        let client = Client::new(Server { url: "http://127.0.0.1:1".into(), token: "t".into(), ca_file: None }).unwrap();
        assert!(spool.flush(&client).is_err());
        assert_eq!(spool.pending().unwrap().len(), 1);
    }
}
