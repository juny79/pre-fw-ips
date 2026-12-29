//! 서비스로 실행할 때의 보호 방식. 서버와 PC는 위협도, 허용할 수 있는 조치도 다르다.

use clap::ValueEnum;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, ValueEnum)]
#[serde(rename_all = "snake_case")]
pub enum Profile {
    /// 직원 PC: 사용자 폴더를 감시하고 문서 폴더에 미끼를 둔다
    Client,
    /// 서버: 웹 폴더와 임시 폴더를 감시한다. 미끼는 두지 않는다
    Server,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Protection {
    pub profile: Profile,
    /// 악성으로 확정된 파일을 자동으로 격리한다
    pub quarantine: bool,
    /// 운영체제 로그와 자산 정보를 관제 서버로 보낸다
    #[serde(default)]
    pub collect: bool,
    /// 파일은 검사하지 않고 로그와 자산 정보만 보낸다. 다른 백신을 쓰는 서버용이다
    #[serde(default)]
    pub collect_only: bool,
    /// 기본 위치 말고 더 감시할 폴더
    #[serde(default)]
    pub extra_folders: Vec<PathBuf>,
}

pub struct Targets {
    pub folders: Vec<PathBuf>,
    pub decoys: Vec<PathBuf>,
}

impl Protection {
    /// 지금 있는 폴더만 고른다. 새 사용자나 새 웹 폴더가 생기면 달라지므로 주기적으로 다시 부른다.
    pub fn targets(&self) -> Targets {
        let (mut folders, mut decoys) = (Vec::new(), Vec::new());
        match self.profile {
            Profile::Client => {
                for home in homes() {
                    // OneDrive가 바탕 화면과 문서를 옮겨 둔 경우까지 본다.
                    for base in [home.clone(), home.join("OneDrive")] {
                        folders.extend(["Downloads", "Documents", "Desktop", "문서", "바탕 화면", "다운로드"].map(|n| base.join(n)));
                        decoys.extend(["Documents", "문서"].map(|n| base.join(n)));
                    }
                }
            }
            Profile::Server => folders.extend(server_folders()),
        }
        folders.extend(self.extra_folders.iter().cloned());
        Targets { folders: existing(folders), decoys: existing(decoys) }
    }
}

fn existing(mut paths: Vec<PathBuf>) -> Vec<PathBuf> {
    // 바로가기(링크)를 따라가면 엉뚱한 폴더를 관리자 권한으로 건드릴 수 있어 진짜 폴더만 쓴다.
    paths.retain(|p| p.symlink_metadata().is_ok_and(|m| m.is_dir()));
    paths.sort();
    paths.dedup();
    paths
}

fn children(dir: &Path) -> Vec<PathBuf> {
    std::fs::read_dir(dir).into_iter().flatten().flatten().map(|e| e.path()).collect()
}

#[cfg(windows)]
fn homes() -> Vec<PathBuf> {
    children(&drive().join("Users"))
}

#[cfg(unix)]
fn homes() -> Vec<PathBuf> {
    children(Path::new("/home"))
}

#[cfg(windows)]
fn server_folders() -> Vec<PathBuf> {
    ["inetpub\\wwwroot", "Windows\\Temp", "Users\\Public"].map(|n| drive().join(n)).into()
}

#[cfg(windows)]
fn drive() -> PathBuf {
    // "C:"만으로는 현재 폴더를 뜻하므로 뒤에 \를 붙인다.
    let mut drive = std::env::var_os("SystemDrive").unwrap_or_else(|| "C:".into());
    drive.push("\\");
    drive.into()
}

#[cfg(unix)]
fn server_folders() -> Vec<PathBuf> {
    ["/var/www", "/srv", "/usr/share/nginx/html", "/tmp", "/var/tmp", "/dev/shm"].map(PathBuf::from).into()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_real_folders_are_used_once() {
        let root = tempfile::tempdir().unwrap();
        let web = root.path().join("web");
        std::fs::create_dir(&web).unwrap();
        let file = root.path().join("file");
        std::fs::write(&file, "x").unwrap();
        let extra = vec![web.clone(), web.clone(), file, root.path().join("none")];
        let with = Protection { profile: Profile::Server, quarantine: false, collect: false, collect_only: false, extra_folders: extra }.targets();
        let without = Protection { profile: Profile::Server, quarantine: false, collect: false, collect_only: false, extra_folders: vec![] }.targets();
        assert_eq!(with.folders.iter().filter(|p| **p == web).count(), 1);
        assert_eq!(with.folders.len(), without.folders.len() + 1);
        assert!(with.decoys.is_empty(), "서버에는 미끼를 두지 않는다");
    }
}
