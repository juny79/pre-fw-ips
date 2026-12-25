//! 격리: 파일을 실행할 수 없는 형태로 바꿔 보관하고, 필요하면 되돌린다.
//!
//! 검사한 뒤 파일이 바뀌었을 수 있으므로, 격리할 때 연 파일의 해시가 검사 결과와 같을 때만 지운다.

use crate::{config, ctx, random_hex, unix_now, Result};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};

#[derive(Serialize, Deserialize)]
pub struct Record {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub size: u64,
    pub rule: String,
    pub quarantined_at: u64,
    key: String,
}

pub struct Quarantine {
    dir: PathBuf,
}

impl Quarantine {
    pub fn open(data_dir: &Path) -> Result<Self> {
        let dir = data_dir.join("quarantine");
        config::private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn blob(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.bin"))
    }

    fn meta(&self, id: &str) -> PathBuf {
        self.dir.join(format!("{id}.json"))
    }

    pub fn add(&self, path: &Path, expected_sha256: &str, rule: &str) -> Result<Record> {
        let path = std::path::absolute(path).map_err(ctx("경로 확인"))?;
        if let Some(reason) = protected(&path) {
            return Err(format!("{reason}이라 자동으로 격리하지 않습니다. 직접 확인하세요"));
        }
        let mut source = platform::Source::open(&path).map_err(ctx("파일을 열 수 없습니다"))?;
        let id = random_hex::<8>()?;
        let key = random_hex::<32>()?;
        let blob = self.blob(&id);
        let result = (|| {
            let mut out = OpenOptions::new().write(true).create_new(true).open(&blob).map_err(ctx("격리 파일 생성"))?;
            let copy = copy_masked(source.file(), &mut out, &key)?;
            if copy.input_sha256 != expected_sha256 {
                return Err("검사한 뒤 파일 내용이 바뀌어 격리하지 않았습니다. 다시 검사하세요".into());
            }
            let record = Record {
                id: id.clone(), original_path: path.clone(), sha256: copy.input_sha256, size: copy.size, rule: rule.into(),
                quarantined_at: unix_now(), key: key.clone(),
            };
            // 원본을 지우기 전에 되돌리는 데 필요한 정보를 먼저 저장한다.
            config::write_atomic(&self.meta(&id), &serde_json::to_vec_pretty(&record).map_err(ctx("격리 정보"))?)?;
            source.delete().map_err(ctx("원본을 지울 수 없습니다"))?;
            Ok(record)
        })();
        if result.is_err() {
            let _ = fs::remove_file(&blob);
            let _ = fs::remove_file(self.meta(&id));
        }
        result
    }

    pub fn list(&self) -> Result<Vec<Record>> {
        let mut records = Vec::new();
        for entry in fs::read_dir(&self.dir).map_err(ctx("격리 폴더 읽기"))? {
            let path = entry.map_err(ctx("격리 폴더 읽기"))?.path();
            if path.extension().is_some_and(|e| e == "json") {
                let data = fs::read(&path).map_err(ctx("격리 정보 읽기"))?;
                records.push(serde_json::from_slice(&data).map_err(ctx(format!("손상된 격리 정보 {}", path.display())))?);
            }
        }
        records.sort_by_key(|r: &Record| r.quarantined_at);
        Ok(records)
    }

    /// 원래 위치(또는 `to`)로 되돌린다. 같은 이름의 파일이 있으면 덮어쓰지 않는다.
    pub fn restore(&self, id: &str, to: Option<&Path>) -> Result<Record> {
        let record = self.list()?.into_iter().find(|r| r.id == id).ok_or("그런 격리 항목이 없습니다")?;
        let target = to.unwrap_or(&record.original_path);
        let mut blob = File::open(self.blob(&record.id)).map_err(ctx("격리 파일을 열 수 없습니다"))?;
        let mut out = OpenOptions::new().write(true).create_new(true).open(target)
            .map_err(ctx(format!("되돌릴 수 없습니다 {}", target.display())))?;
        let copied = copy_masked(&mut blob, &mut out, &record.key);
        drop(out);
        let error = match copied {
            Ok(copy) if copy.output_sha256 == record.sha256 => None,
            Ok(_) => Some("격리 파일이 손상돼 되돌리지 않았습니다".into()),
            Err(e) => Some(e),
        };
        if let Some(e) = error {
            let _ = fs::remove_file(target);
            return Err(e);
        }
        drop(blob);
        fs::remove_file(self.meta(&record.id)).map_err(ctx("격리 정보 삭제"))?;
        let _ = fs::remove_file(self.blob(&record.id));
        Ok(record)
    }
}

struct Copied {
    input_sha256: String,
    output_sha256: String,
    size: u64,
}

/// XOR로 내용을 가리며 복사한다. 암호화가 목적이 아니라, 실수로 실행되거나 다른 백신이 다시 탐지하지 않게 한다.
fn copy_masked(input: &mut File, output: &mut File, key: &str) -> Result<Copied> {
    let key = hex::decode(key).ok().filter(|k| !k.is_empty()).ok_or("격리 키가 손상됐습니다")?;
    let (mut before, mut after) = (Sha256::new(), Sha256::new());
    let mut buf = vec![0u8; key.len() << 11];
    let mut size = 0u64;
    loop {
        let n = input.read(&mut buf).map_err(ctx("파일 읽기"))?;
        if n == 0 {
            break;
        }
        before.update(&buf[..n]);
        for (i, b) in buf[..n].iter_mut().enumerate() {
            *b ^= key[(size as usize + i) % key.len()];
        }
        after.update(&buf[..n]);
        output.write_all(&buf[..n]).map_err(ctx("파일 쓰기"))?;
        size += n as u64;
    }
    output.sync_all().map_err(ctx("파일 쓰기"))?;
    Ok(Copied { input_sha256: hex::encode(before.finalize()), output_sha256: hex::encode(after.finalize()), size })
}

/// 운영체제 파일과 에이전트 자신은 지우지 않는다. 오탐 하나로 부팅이 안 되는 사고를 막기 위해서다.
fn protected(path: &Path) -> Option<&'static str> {
    let folder = path.parent()?.canonicalize().ok()?;
    let system: Vec<PathBuf> = if cfg!(windows) {
        vec![std::env::var_os("SystemRoot").unwrap_or("C:\\Windows".into()).into()]
    } else {
        ["/bin", "/sbin", "/lib", "/lib64", "/usr/bin", "/usr/sbin", "/usr/lib", "/usr/lib64", "/boot"].map(PathBuf::from).into()
    };
    if system.iter().filter_map(|d| d.canonicalize().ok()).any(|d| folder.starts_with(d)) {
        return Some("운영체제 폴더의 파일");
    }
    let own = std::env::current_exe().ok()?.canonicalize().ok()?;
    (path.canonicalize().ok()? == own).then_some("백신 프로그램 자신")
}

/// 읽은 파일과 지우는 파일이 같다는 것을 보장한다. 링크 자체는 열지 않는다.
#[cfg(windows)]
mod platform {
    use std::fs::{File, OpenOptions};
    use std::io::{Error, Result};
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use std::path::Path;
    use windows_sys::Win32::Foundation::GENERIC_READ;
    use windows_sys::Win32::Storage::FileSystem::*;

    pub struct Source(File);

    impl Source {
        pub fn open(path: &Path) -> Result<Self> {
            let file = OpenOptions::new()
                .access_mode(GENERIC_READ | DELETE)
                .share_mode(FILE_SHARE_READ)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
                .open(path)?;
            if !file.metadata()?.is_file() {
                return Err(Error::other("일반 파일이 아닙니다"));
            }
            Ok(Self(file))
        }

        pub fn file(&mut self) -> &mut File {
            &mut self.0
        }

        /// 경로가 아니라 열어 둔 핸들로 지운다.
        pub fn delete(self) -> Result<()> {
            let info = FILE_DISPOSITION_INFO_EX {
                Flags: FILE_DISPOSITION_FLAG_DELETE
                    | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
                    | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
            };
            if self.set(FileDispositionInfoEx, &info) {
                return Ok(());
            }
            // FAT32, exFAT USB 등은 확장 방식을 지원하지 않는다.
            if self.set(FileDispositionInfo, &FILE_DISPOSITION_INFO { DeleteFile: 1 }) {
                return Ok(());
            }
            Err(Error::last_os_error())
        }

        fn set<T>(&self, class: FILE_INFO_BY_HANDLE_CLASS, info: &T) -> bool {
            // SAFETY: 핸들은 self가 살아 있는 동안 유효하고, info는 class에 맞는 구조체와 그 크기다.
            unsafe {
                SetFileInformationByHandle(
                    self.0.as_raw_handle(), class, (info as *const T).cast(), std::mem::size_of::<T>() as u32,
                ) != 0
            }
        }
    }
}

#[cfg(unix)]
mod platform {
    use std::fs::{File, OpenOptions};
    use std::io::{Error, Result};
    use std::os::fd::AsRawFd;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
    use std::path::{Path, PathBuf};

    pub struct Source {
        file: File,
        _folder: File,
        /// 열어 둔 폴더를 기준으로 한 경로. 도중에 상위 폴더가 링크로 바뀌어도 영향받지 않는다.
        path: PathBuf,
    }

    impl Source {
        pub fn open(path: &Path) -> Result<Self> {
            let (Some(parent), Some(name)) = (path.parent(), path.file_name()) else {
                return Err(Error::other("파일 경로가 아닙니다"));
            };
            let folder = File::open(parent)?;
            let path = PathBuf::from(format!("/proc/self/fd/{}", folder.as_raw_fd())).join(name);
            let file = OpenOptions::new().read(true).custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK).open(&path)?;
            if !file.metadata()?.is_file() {
                return Err(Error::other("일반 파일이 아닙니다"));
            }
            Ok(Self { file, _folder: folder, path })
        }

        pub fn file(&mut self) -> &mut File {
            &mut self.file
        }

        pub fn delete(self) -> Result<()> {
            let (opened, now) = (self.file.metadata()?, self.path.symlink_metadata()?);
            if (opened.dev(), opened.ino()) != (now.dev(), now.ino()) {
                return Err(Error::other("파일이 다른 파일로 바뀌었습니다"));
            }
            std::fs::remove_file(&self.path)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sha(data: &[u8]) -> String {
        hex::encode(Sha256::digest(data))
    }

    fn setup(data: &[u8]) -> (tempfile::TempDir, Quarantine, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let file = dir.path().join("sample.bin");
        fs::write(&file, data).unwrap();
        let q = Quarantine::open(&dir.path().join("data")).unwrap();
        (dir, q, file)
    }

    #[test]
    fn quarantine_and_restore_round_trip() {
        let data: Vec<u8> = (0..200_001u32).map(|i| (i * 7) as u8).collect();
        let (_dir, q, file) = setup(&data);
        let record = q.add(&file, &sha(&data), "R").unwrap();
        assert!(!file.exists());
        assert_ne!(fs::read(q.blob(&record.id)).unwrap(), data);
        q.restore(&record.id, None).unwrap();
        assert_eq!(fs::read(&file).unwrap(), data);
        assert!(q.list().unwrap().is_empty());
    }

    #[test]
    fn read_only_file_is_quarantined() {
        let (_dir, q, file) = setup(b"x");
        let mut perm = file.metadata().unwrap().permissions();
        perm.set_readonly(true);
        fs::set_permissions(&file, perm).unwrap();
        q.add(&file, &sha(b"x"), "R").unwrap();
        assert!(!file.exists());
    }

    #[test]
    fn changed_file_is_left_alone() {
        let (_dir, q, file) = setup(b"new harmless content");
        assert!(q.add(&file, &sha(b"old malicious content"), "R").is_err());
        assert_eq!(fs::read(&file).unwrap(), b"new harmless content");
        assert!(fs::read_dir(&q.dir).unwrap().next().is_none());
    }

    #[test]
    fn restore_never_overwrites() {
        let (_dir, q, file) = setup(b"bad");
        let record = q.add(&file, &sha(b"bad"), "R").unwrap();
        fs::write(&file, b"user data").unwrap();
        assert!(q.restore(&record.id, None).is_err());
        assert_eq!(fs::read(&file).unwrap(), b"user data");
        assert_eq!(q.list().unwrap().len(), 1);
    }

    #[test]
    fn damaged_blob_is_not_restored() {
        let (_dir, q, file) = setup(b"bad");
        let record = q.add(&file, &sha(b"bad"), "R").unwrap();
        fs::write(q.blob(&record.id), b"???").unwrap();
        assert!(q.restore(&record.id, None).is_err());
        assert!(!file.exists());
    }

    #[test]
    fn system_files_are_protected() {
        let system = if cfg!(windows) {
            PathBuf::from(std::env::var_os("SystemRoot").unwrap()).join("System32\\pfw-no-such-file.dll")
        } else {
            "/usr/bin/pfw-no-such-file".into()
        };
        assert_eq!(protected(&system), Some("운영체제 폴더의 파일"));
        assert_eq!(protected(&std::env::current_exe().unwrap()), Some("백신 프로그램 자신"));
        assert_eq!(protected(&std::env::temp_dir().join("a.exe")), None);
    }
}
