//! 서비스 실행 방식(`run`)을 실제 프로그램과 가짜 관제 서버로 시험한다.

use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

const EXE: &str = env!("CARGO_BIN_EXE_pfw-av");

/// 받은 요청의 (경로, 본문)을 넘겨주고 언제나 200으로 답한다.
fn fake_server() -> (String, Receiver<(String, String)>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let url = format!("http://{}", listener.local_addr().unwrap());
    let (tx, rx) = channel();
    std::thread::spawn(move || {
        for stream in listener.incoming().flatten() {
            let mut reader = BufReader::new(stream);
            let (mut head, mut length) = (String::new(), 0);
            loop {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 || line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse().unwrap();
                }
                head.push_str(&line);
            }
            let mut body = vec![0; length];
            let _ = reader.read_exact(&mut body);
            let _ = reader.get_mut().write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
            let path = head.split(' ').nth(1).unwrap_or_default().to_string();
            let _ = tx.send((path, String::from_utf8_lossy(&body).replace([' ', '\n'], "")));
        }
    });
    (url, rx)
}

fn command(data: &Path, args: &[&str]) -> Command {
    let mut c = Command::new(EXE);
    c.arg("--data-dir").arg(data).args(args).stdin(Stdio::piped()).stdout(Stdio::null());
    c
}

struct Running(Child);
impl Drop for Running {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

#[test]
fn service_protects_and_reports_realtime() {
    let root = tempfile::tempdir().unwrap();
    let (data, web) = (root.path().join("data"), root.path().join("web"));
    std::fs::create_dir(&web).unwrap();
    let (url, requests) = fake_server();

    let mut connect = command(&data, &["connect", &url]).spawn().unwrap();
    connect.stdin.take().unwrap().write_all(b"token\n").unwrap();
    assert!(connect.wait().unwrap().success());
    let (_, body) = requests.recv_timeout(Duration::from_secs(10)).unwrap();
    assert!(body.contains("\"realtime\":false"), "연결만 한 것은 보호 중이 아니다: {body}");

    // 보호 방식을 정하기 전에는 실행되지 않는다.
    assert!(!command(&data, &["run"]).status().unwrap().success());

    // 이 PC의 진짜 폴더 대신 임시 폴더만 보게 한다. (Windows는 SystemDrive를 바꿔 기본 위치를 비운다)
    let args = ["protect", "--profile", "server", "--quarantine", "--folder", web.to_str().unwrap()];
    assert!(command(&data, &args).env("SystemDrive", root.path()).status().unwrap().success());
    let _running = Running(command(&data, &["run"]).env("SystemDrive", root.path()).spawn().unwrap());
    let (path, body) = requests.recv_timeout(Duration::from_secs(30)).unwrap();
    assert!(path.ends_with("/heartbeat") && body.contains("\"realtime\":true"), "{path} {body}");

    let bad = web.join("shell.txt");
    std::fs::write(&bad, "PFW-AV-HARMLESS-TEST-0001-DETECT-ME").unwrap();
    let until = Instant::now() + Duration::from_secs(20);
    while bad.exists() && Instant::now() < until {
        std::thread::sleep(Duration::from_millis(50));
    }
    assert!(!bad.exists(), "격리되지 않음");
    let reported = std::iter::from_fn(|| requests.recv_timeout(Duration::from_secs(15)).ok())
        .find(|(path, _)| path.ends_with("/events"))
        .expect("탐지 보고가 오지 않음");
    assert!(reported.1.contains("\"quarantined\""), "{}", reported.1);
}
