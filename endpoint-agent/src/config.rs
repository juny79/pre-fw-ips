//! 데이터 폴더와 설정 파일.

use crate::{ctx, Result};
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

#[derive(Default, Serialize, Deserialize)]
pub struct Config {
    /// 규칙 업데이트를 검증할 Ed25519 공개키(hex)
    pub update_key: Option<String>,
    pub server: Option<Server>,
    /// 서비스로 실행할 때의 보호 방식. 설치 프로그램이 정한다.
    pub protection: Option<crate::profile::Protection>,
    /// 사용자가 정상으로 인정한 파일의 SHA-256
    #[serde(default)]
    pub allowed_hashes: Vec<String>,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct Server {
    pub url: String,
    pub token: String,
    /// 사설 인증서를 쓰는 관제 서버의 CA(PEM)
    pub ca_file: Option<PathBuf>,
}

pub fn default_dir() -> Result<PathBuf> {
    if let Some(dir) = std::env::var_os("PFW_AV_DIR") {
        return Ok(dir.into());
    }
    std::env::home_dir().map(|h| h.join(".pfw-av")).ok_or_else(|| "사용자 폴더를 찾을 수 없습니다".into())
}

/// 본인만 접근할 수 있는 폴더를 만든다. (Windows는 사용자 폴더의 권한을 물려받는다)
pub fn private_dir(dir: &Path) -> Result<()> {
    fs::create_dir_all(dir).map_err(ctx(format!("폴더를 만들 수 없습니다 {}", dir.display())))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(dir, fs::Permissions::from_mode(0o700)).map_err(ctx("폴더 권한을 바꿀 수 없습니다"))?;
    }
    Ok(())
}

/// 임시 파일에 쓴 뒤 바꿔치기해서, 도중에 꺼져도 반쪽짜리 파일이 남지 않게 한다.
pub fn write_atomic(path: &Path, data: &[u8]) -> Result<()> {
    let tmp = path.with_extension(format!("{}.tmp", crate::random_hex::<4>()?));
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    std::os::unix::fs::OpenOptionsExt::mode(&mut options, 0o600);
    let written = options.open(&tmp).and_then(|mut f| {
        f.write_all(data)?;
        f.sync_all()
    });
    written.and_then(|_| fs::rename(&tmp, path)).map_err(|e| {
        let _ = fs::remove_file(&tmp);
        format!("저장할 수 없습니다 {}: {e}", path.display())
    })
}

impl Config {
    pub fn load(dir: &Path) -> Result<Self> {
        let path = dir.join("config.json");
        match fs::read(&path) {
            Ok(data) => serde_json::from_slice(&data).map_err(ctx(format!("설정 파일이 잘못됐습니다 {}", path.display()))),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(Self::default()),
            Err(e) => Err(format!("설정 파일을 읽을 수 없습니다 {}: {e}", path.display())),
        }
    }

    pub fn save(&self, dir: &Path) -> Result<()> {
        private_dir(dir)?;
        write_atomic(&dir.join("config.json"), &serde_json::to_vec_pretty(self).map_err(ctx("설정 저장"))?)
    }
}
