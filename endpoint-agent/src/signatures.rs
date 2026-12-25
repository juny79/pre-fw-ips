//! 탐지 규칙 묶음: 기본 내장본과 서명된 업데이트.
//!
//! 업데이트 파일 = 서명(hex 128자) + 줄바꿈 + JSON. 서명이 맞고, 지금보다 새 버전이고,
//! 운영체제 핵심 파일을 악성으로 판정하지 않을 때만 설치한다.

use crate::{config, ctx, engine::Engine, Result};
use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const DOMAIN: &[u8] = b"pfw-av-signatures-v1\n";
const MAX_BUNDLE: u64 = 256 << 20;

#[derive(Debug, Serialize, Deserialize)]
pub struct Bundle {
    pub version: u64,
    /// SHA-256 → 악성코드 이름
    pub hashes: BTreeMap<String, String>,
    /// YARA 규칙 원문
    pub rules: Vec<String>,
}

impl Bundle {
    pub fn builtin() -> Self {
        Self {
            version: 1,
            hashes: parse_hashes(include_str!("../rules/hashes.txt")).expect("내장 해시 목록"),
            rules: vec![include_str!("../rules/core.yar").into()],
        }
    }
}

pub fn parse_hashes(text: &str) -> Result<BTreeMap<String, String>> {
    let mut hashes = BTreeMap::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (hash, name) = line.split_once(char::is_whitespace).unwrap_or((line, "Known-Malware"));
        if hash.len() != 64 || hex::decode(hash).is_err() {
            return Err(format!("{}번째 줄이 SHA-256이 아닙니다", i + 1));
        }
        hashes.insert(hash.to_ascii_lowercase(), name.trim().into());
    }
    Ok(hashes)
}

fn message(json: &[u8]) -> Vec<u8> {
    [DOMAIN, json].concat()
}

pub fn sign(bundle: &Bundle, key: &SigningKey) -> Result<Vec<u8>> {
    let json = serde_json::to_vec(bundle).map_err(ctx("규칙 묶음 변환"))?;
    let signature = hex::encode(key.sign(&message(&json)).to_bytes());
    Ok([signature.as_bytes(), b"\n", &json].concat())
}

pub fn parse_key(text: &str) -> Result<VerifyingKey> {
    let bytes: [u8; 32] =
        hex::decode(text.trim()).ok().and_then(|b| b.try_into().ok()).ok_or("공개키는 64자리 16진수여야 합니다")?;
    VerifyingKey::from_bytes(&bytes).map_err(ctx("잘못된 공개키"))
}

pub fn open(data: &[u8], key: &VerifyingKey) -> Result<Bundle> {
    let bad = || "업데이트 파일의 서명이 맞지 않습니다".to_string();
    if data.len() < 130 || data[128] != b'\n' {
        return Err("업데이트 파일 형식이 아닙니다".into());
    }
    let signature: [u8; 64] = hex::decode(&data[..128]).ok().and_then(|b| b.try_into().ok()).ok_or_else(bad)?;
    let json = &data[129..];
    key.verify_strict(&message(json), &Signature::from_bytes(&signature)).map_err(|_| bad())?;
    serde_json::from_slice(json).map_err(ctx("규칙 묶음 내용이 잘못됐습니다"))
}

fn installed_path(dir: &Path) -> PathBuf {
    dir.join("signatures.bin")
}

fn read_bundle(path: &Path, key: Option<&str>) -> Result<(Vec<u8>, Bundle)> {
    let key = parse_key(key.ok_or("업데이트 공개키가 없습니다. 먼저 trust-key로 등록하세요")?)?;
    let size = path.metadata().map_err(ctx(format!("읽을 수 없습니다 {}", path.display())))?.len();
    if size > MAX_BUNDLE {
        return Err("업데이트 파일이 너무 큽니다".into());
    }
    let data = std::fs::read(path).map_err(ctx("업데이트 파일 읽기"))?;
    let bundle = open(&data, &key)?;
    Ok((data, bundle))
}

/// 쓸 규칙 묶음을 고른다. 설치본에 문제가 있으면 내장본을 쓰고 그 이유를 함께 돌려준다.
pub fn load(dir: &Path, key: Option<&str>) -> (Bundle, Option<String>) {
    let builtin = Bundle::builtin();
    let path = installed_path(dir);
    if !path.exists() {
        return (builtin, None);
    }
    match read_bundle(&path, key) {
        Ok((_, bundle)) if bundle.version > builtin.version => (bundle, None),
        Ok(_) => (builtin, None),
        Err(e) => (builtin, Some(format!("설치된 규칙을 쓸 수 없어 기본 규칙으로 검사합니다: {e}"))),
    }
}

/// 업데이트를 확인하고 설치한다. 새 버전 번호를 돌려준다.
pub fn install(dir: &Path, file: &Path, key: Option<&str>) -> Result<u64> {
    let (data, bundle) = read_bundle(file, key)?;
    let current = load(dir, key).0.version;
    if bundle.version <= current {
        return Err(format!("지금 쓰는 버전({current})보다 새 버전이 아닙니다: {}", bundle.version));
    }
    check_system_files(&Engine::new(&bundle, &[])?, &system_files())?;
    config::private_dir(dir)?;
    config::write_atomic(&installed_path(dir), &data)?;
    Ok(bundle.version)
}

/// 잘못 만든 규칙이 운영체제를 지우는 사고를 막는다. 악성으로 판정되는 파일이 하나라도 있으면 거부한다.
fn check_system_files(engine: &Engine, files: &[PathBuf]) -> Result<()> {
    let mut session = engine.session();
    let mut checked = 0;
    for path in files {
        let Ok(report) = session.scan_file(path) else { continue };
        checked += 1;
        if let Some(f) = report.worst().filter(|_| report.is_malicious()) {
            return Err(format!("정상 시스템 파일을 악성으로 판정해 설치하지 않았습니다: {} ({})", path.display(), f.rule));
        }
    }
    if checked == 0 {
        return Err("비교할 시스템 파일을 읽지 못해 설치하지 않았습니다".into());
    }
    Ok(())
}

fn system_files() -> Vec<PathBuf> {
    let mut files: Vec<PathBuf> = std::env::current_exe().into_iter().collect();
    if cfg!(windows) {
        let root = PathBuf::from(std::env::var_os("SystemRoot").unwrap_or("C:\\Windows".into()));
        files.push(root.join("explorer.exe"));
        for name in [
            "ntdll.dll", "kernel32.dll", "kernelbase.dll", "user32.dll", "cmd.exe", "svchost.exe", "lsass.exe",
            "services.exe", "winlogon.exe", "winload.exe", "notepad.exe", "WindowsPowerShell\\v1.0\\powershell.exe",
        ] {
            files.push(root.join("System32").join(name));
        }
    } else {
        for name in [
            "/bin/sh", "/bin/bash", "/bin/ls", "/usr/bin/env", "/usr/bin/python3", "/usr/sbin/sshd", "/sbin/init",
            "/usr/lib/x86_64-linux-gnu/libc.so.6", "/usr/lib64/libc.so.6",
        ] {
            files.push(name.into());
        }
    }
    files
}

#[cfg(test)]
mod tests {
    use super::*;

    fn bundle(version: u64, rule: &str) -> Bundle {
        Bundle { version, hashes: BTreeMap::new(), rules: vec![rule.into()] }
    }

    const HARMLESS: &str = r#"rule T { meta: severity = "malicious" strings: $a = "zz-unlikely-zz-81723" condition: $a at 0 }"#;

    fn setup() -> (tempfile::TempDir, SigningKey, String) {
        let key = SigningKey::from_bytes(&[7; 32]);
        let public = hex::encode(key.verifying_key().to_bytes());
        (tempfile::tempdir().unwrap(), key, public)
    }

    fn try_install(dir: &Path, data: &[u8], public: &str) -> Result<u64> {
        let file = dir.join("update.bin");
        std::fs::write(&file, data).unwrap();
        install(dir, &file, Some(public))
    }

    #[test]
    fn signed_update_installs_and_loads() {
        let (dir, key, public) = setup();
        assert_eq!(try_install(dir.path(), &sign(&bundle(5, HARMLESS), &key).unwrap(), &public), Ok(5));
        let (loaded, warning) = load(dir.path(), Some(&public));
        assert_eq!((loaded.version, warning), (5, None));
    }

    #[test]
    fn rejects_tampered_wrong_key_and_unsigned() {
        let (dir, key, public) = setup();
        let good = sign(&bundle(5, HARMLESS), &key).unwrap();
        let mut tampered = good.clone();
        let at = tampered.iter().rposition(|&b| b == b'8').unwrap();
        tampered[at] = b'9';
        assert!(try_install(dir.path(), &tampered, &public).unwrap_err().contains("서명"));
        let other = sign(&bundle(5, HARMLESS), &SigningKey::from_bytes(&[8; 32])).unwrap();
        assert!(try_install(dir.path(), &other, &public).unwrap_err().contains("서명"));
        assert!(try_install(dir.path(), b"{}", &public).is_err());
        assert_eq!(load(dir.path(), Some(&public)).0.version, 1);
    }

    #[test]
    fn rejects_rollback() {
        let (dir, key, public) = setup();
        try_install(dir.path(), &sign(&bundle(5, HARMLESS), &key).unwrap(), &public).unwrap();
        for old in [4, 5] {
            assert!(try_install(dir.path(), &sign(&bundle(old, HARMLESS), &key).unwrap(), &public).is_err());
        }
    }

    #[test]
    fn rejects_rule_that_flags_system_files() {
        let (dir, key, public) = setup();
        let bad = r#"rule All { meta: severity = "malicious" condition: uint16(0) == 0x5a4d or uint32(0) == 0x464c457f }"#;
        let err = try_install(dir.path(), &sign(&bundle(9, bad), &key).unwrap(), &public).unwrap_err();
        assert!(err.contains("시스템 파일"), "{err}");
        assert!(!installed_path(dir.path()).exists());
    }

    #[test]
    fn damaged_installed_bundle_falls_back_with_warning() {
        let (dir, _, public) = setup();
        std::fs::write(installed_path(dir.path()), b"broken").unwrap();
        let (loaded, warning) = load(dir.path(), Some(&public));
        assert_eq!(loaded.version, 1);
        assert!(warning.is_some());
    }
}
