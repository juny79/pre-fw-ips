//! 규칙 업데이트를 만들고 서명하는 도구. 규칙을 배포하는 PC에서만 쓰고, 고객 PC에는 설치하지 않는다.

use clap::{Parser, Subcommand};
use ed25519_dalek::SigningKey;
use endpoint_agent::{config::write_atomic, engine::Engine, signatures, Result};
use std::path::PathBuf;

#[derive(Parser)]
#[command(name = "pfw-av-sign", version)]
enum Cli {
    #[command(flatten)]
    Run(Command),
}

#[derive(Subcommand)]
enum Command {
    /// 서명 키를 만들고 공개키를 출력한다. 키 파일은 저장소에 올리면 안 된다
    GenKey { file: PathBuf },
    /// 규칙 폴더(*.yar, hashes.txt)를 하나로 묶어 서명한다
    Bundle {
        #[arg(long)]
        key: PathBuf,
        #[arg(long)]
        rules: PathBuf,
        /// 이전보다 커야 하는 버전 번호
        #[arg(long)]
        version: u64,
        #[arg(long)]
        out: PathBuf,
    },
}

fn run(command: Command) -> Result<()> {
    match command {
        Command::GenKey { file } => {
            if file.exists() {
                return Err("이미 있는 파일입니다. 덮어쓰지 않습니다".into());
            }
            let mut seed = [0u8; 32];
            getrandom::fill(&mut seed).map_err(|e| e.to_string())?;
            write_atomic(&file, hex::encode(seed).as_bytes())?;
            println!("공개키: {}", hex::encode(SigningKey::from_bytes(&seed).verifying_key().to_bytes()));
        }
        Command::Bundle { key, rules, version, out } => {
            let seed: [u8; 32] = std::fs::read_to_string(&key).ok()
                .and_then(|t| hex::decode(t.trim()).ok())
                .and_then(|b| b.try_into().ok())
                .ok_or("서명 키 파일을 읽을 수 없습니다")?;
            let mut files: Vec<PathBuf> = std::fs::read_dir(&rules).map_err(|e| e.to_string())?
                .filter_map(|e| Some(e.ok()?.path()))
                .filter(|p| p.extension().is_some_and(|e| e == "yar"))
                .collect();
            files.sort();
            let read = |p: &PathBuf| std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()));
            let bundle = signatures::Bundle {
                version,
                hashes: signatures::parse_hashes(&read(&rules.join("hashes.txt"))?)?,
                rules: files.iter().map(read).collect::<Result<_>>()?,
            };
            Engine::new(&bundle, &[])?;
            write_atomic(&out, &signatures::sign(&bundle, &SigningKey::from_bytes(&seed))?)?;
            println!("버전 {version}: 규칙 파일 {}개, 해시 {}개", bundle.rules.len(), bundle.hashes.len());
        }
    }
    Ok(())
}

fn main() {
    let Cli::Run(command) = Cli::parse();
    if let Err(e) = run(command) {
        eprintln!("오류: {e}");
        std::process::exit(1);
    }
}
