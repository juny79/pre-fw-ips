//! 엔드포인트 백신 에이전트. 검사, 격리, 실시간 감시, 서명된 탐지 규칙 업데이트, 관제 서버 보고.

pub mod assets;
pub mod config;
pub mod engine;
pub mod logs;
pub mod monitor;
pub mod profile;
pub mod quarantine;
pub mod ransomware;
pub mod report;
pub mod signatures;

pub type Result<T> = std::result::Result<T, String>;

/// 오류에 어떤 작업이었는지 붙인다.
pub(crate) fn ctx<E: std::fmt::Display>(what: impl std::fmt::Display) -> impl FnOnce(E) -> String {
    move |e| format!("{what}: {e}")
}

/// 파일 이름에 든 제어 문자가 터미널을 조작하지 못하게 바꾼다.
pub fn printable(text: &str) -> String {
    text.chars().map(|c| if c.is_control() { '?' } else { c }).collect()
}

pub(crate) fn unix_now() -> u64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map_or(0, |d| d.as_secs())
}

pub(crate) fn random_hex<const N: usize>() -> Result<String> {
    let mut bytes = [0u8; N];
    getrandom::fill(&mut bytes).map_err(ctx("난수를 만들 수 없습니다"))?;
    Ok(hex::encode(bytes))
}
