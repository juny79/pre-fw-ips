//! 자산 정보 수집: 운영체제, 주소, 열린 포트, 설치된 프로그램.

use crate::{ctx, Result};
use serde::{Deserialize, Serialize};
use std::process::{Command, Stdio};

#[derive(Debug, Default, Serialize, Deserialize)]
pub struct Inventory {
    pub os_name: String,
    pub kernel: String,
    pub addresses: Vec<String>,
    pub ports: Vec<Port>,
    pub software: Vec<Software>,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Port {
    pub address: String,
    pub port: u16,
    pub program: String,
}

#[derive(Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Software {
    pub name: String,
    pub version: String,
}

/// 일부라도 읽지 못하면 오류를 돌려준다. 빈 목록을 보내면 서버가 모두 지워진 것으로 기록하기 때문이다.
pub fn collect() -> Result<Inventory> {
    let mut found = os::collect()?;
    let cut = |s: &mut String, max: usize| *s = s.trim().chars().take(max).collect();
    cut(&mut found.os_name, 128);
    cut(&mut found.kernel, 128);
    found.addresses.truncate(64);
    for p in &mut found.ports {
        cut(&mut p.address, 64);
        cut(&mut p.program, 128);
    }
    for s in &mut found.software {
        cut(&mut s.name, 256);
        cut(&mut s.version, 128);
    }
    found.ports.sort();
    found.ports.dedup();
    found.ports.truncate(2000);
    found.software.retain(|s| !s.name.is_empty());
    found.software.sort();
    found.software.dedup();
    found.software.truncate(10_000);
    Ok(found)
}

fn output(mut command: Command) -> Result<Vec<u8>> {
    let name = command.get_program().to_string_lossy().into_owned();
    let out = command.stdin(Stdio::null()).output().map_err(ctx(format!("실행할 수 없습니다 {name}")))?;
    if !out.status.success() {
        return Err(format!("{name} 실패: {}", String::from_utf8_lossy(&out.stderr).chars().take(200).collect::<String>()));
    }
    Ok(out.stdout)
}

#[cfg(target_os = "linux")]
mod os {
    use super::*;
    use std::collections::HashMap;
    use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
    use std::path::Path;

    pub fn collect() -> Result<Inventory> {
        let release = std::fs::read_to_string("/etc/os-release").map_err(ctx("/etc/os-release"))?;
        let os_name = release.lines().find_map(|l| l.strip_prefix("PRETTY_NAME=")).unwrap_or("Linux").trim_matches('"').into();
        let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease").map_err(ctx("커널 버전"))?;
        let owners = owners();
        let mut ports = Vec::new();
        for file in ["/proc/net/tcp", "/proc/net/tcp6"] {
            // IPv6를 끈 서버에는 tcp6이 없다.
            let Ok(text) = std::fs::read_to_string(file) else { continue };
            ports.extend(listening(&text).map(|(address, port, inode)| Port {
                address: address.to_string(), port, program: owners.get(inode).cloned().unwrap_or_default(),
            }));
        }
        Ok(Inventory { os_name, kernel, addresses: addresses()?, ports, software: software()? })
    }

    /// 듣고 있는(0A) 소켓의 주소, 포트, inode
    pub fn listening(text: &str) -> impl Iterator<Item = (IpAddr, u16, &str)> {
        text.lines().skip(1).filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            let (address, port) = f.get(1)?.split_once(':')?;
            if *f.get(3)? != "0A" {
                return None;
            }
            // 32비트씩 이 컴퓨터의 바이트 순서로 적혀 있다.
            let mut bytes = Vec::new();
            for i in (0..address.len()).step_by(8) {
                bytes.extend(u32::from_str_radix(address.get(i..i + 8)?, 16).ok()?.to_ne_bytes());
            }
            let ip = match bytes.len() {
                4 => IpAddr::V4(Ipv4Addr::from(<[u8; 4]>::try_from(bytes).ok()?)),
                16 => IpAddr::V6(Ipv6Addr::from(<[u8; 16]>::try_from(bytes).ok()?)).to_canonical(),
                _ => return None,
            };
            Some((ip, u16::from_str_radix(port, 16).ok()?, *f.get(9)?))
        })
    }

    /// 소켓 inode → 프로그램 이름. 관리자 권한이 없으면 자기 것만 보인다.
    fn owners() -> HashMap<String, String> {
        let mut found = HashMap::new();
        for process in std::fs::read_dir("/proc").into_iter().flatten().flatten() {
            let Ok(files) = std::fs::read_dir(process.path().join("fd")) else { continue };
            let mut name = None;
            for file in files.flatten() {
                let Ok(target) = std::fs::read_link(file.path()) else { continue };
                if let Some(inode) = target.to_str().and_then(|t| t.strip_prefix("socket:[")?.strip_suffix(']')) {
                    let name = name.get_or_insert_with(|| std::fs::read_to_string(process.path().join("comm")).unwrap_or_default().trim().to_string());
                    found.insert(inode.into(), name.clone());
                }
            }
        }
        found
    }

    fn addresses() -> Result<Vec<String>> {
        let mut found = Vec::new();
        for entry in std::fs::read_dir("/sys/class/net").map_err(ctx("랜 카드 목록"))?.flatten() {
            let mac = std::fs::read_to_string(entry.path().join("address")).unwrap_or_default();
            if !mac.trim().is_empty() && mac.trim() != "00:00:00:00:00:00" {
                found.push(format!("{} {}", entry.file_name().to_string_lossy(), mac.trim()));
            }
        }
        // 라우팅 표에서 이 컴퓨터의 주소(/32 host LOCAL)를 찾는다.
        let table = std::fs::read_to_string("/proc/net/fib_trie").unwrap_or_default();
        let lines: Vec<&str> = table.lines().map(str::trim).collect();
        for pair in lines.windows(2) {
            if pair[1] == "/32 host LOCAL" {
                if let Some(ip) = pair[0].strip_prefix("|-- ").filter(|ip| !ip.starts_with("127.")) {
                    found.push(ip.into());
                }
            }
        }
        found.sort();
        found.dedup();
        Ok(found)
    }

    fn software() -> Result<Vec<Software>> {
        let mut command;
        if Path::new("/usr/bin/dpkg-query").exists() {
            command = Command::new("/usr/bin/dpkg-query");
            command.args(["-W", "-f", "${Package}\t${Version}\n"]);
        } else {
            command = Command::new("/usr/bin/rpm");
            command.args(["-qa", "--qf", "%{NAME}\t%{VERSION}-%{RELEASE}\n"]);
        }
        let out = output(command)?;
        Ok(String::from_utf8_lossy(&out).lines().filter_map(|l| l.split_once('\t'))
            .map(|(name, version)| Software { name: name.into(), version: version.into() }).collect())
    }

    #[cfg(test)]
    mod tests {
        use super::*;

        #[test]
        fn listening_sockets() {
            let text = "  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode\n\
                0: 0100007F:0016 00000000:0000 0A 00000000:00000000 00:00000000 00000000     0        0 111 1\n\
                1: 0100007F:0017 0100007F:1000 01 00000000:00000000 00:00000000 00000000     0        0 222 1\n\
                2: 00000000000000000000000000000000:01BB 00000000000000000000000000000000:0000 0A 0:0 0:0 0 0 0 333 1\n";
            let found: Vec<_> = listening(text).map(|(a, p, i)| (a.to_string(), p, i)).collect();
            assert_eq!(found, [("127.0.0.1".to_string(), 22, "111"), ("::".to_string(), 443, "333")]);
        }
    }
}

#[cfg(windows)]
mod os {
    use super::*;

    const SCRIPT: &str = r#"
$ErrorActionPreference = 'Stop'
[Console]::OutputEncoding = New-Object Text.UTF8Encoding $false
$os = Get-CimInstance Win32_OperatingSystem
$names = @{}
Get-Process | ForEach-Object { $names[[int]$_.Id] = $_.ProcessName }
# Get-NetTCPConnection은 실행할 때마다 PowerShell 로그에 의심 스크립트 경고를 여러 개 남기므로 쓰지 않는다.
# 상태 이름은 언어마다 다를 수 있어, 듣고 있는 소켓은 상대 주소의 포트가 0인 것으로 찾는다.
$lines = & "$env:SystemRoot\System32\netstat.exe" -ano
if ($LASTEXITCODE -ne 0) { throw 'netstat' }
$ports = @($lines | ForEach-Object {
    if ($_ -match '^\s*TCP\s+(\S+):(\d+)\s+\S+:0\s.*\s(\d+)\s*$') {
        @{ address = $Matches[1].Trim('[', ']'); port = [int]$Matches[2]; program = [string]$names[[int]$Matches[3]] } } })
$addresses = @(Get-CimInstance Win32_NetworkAdapterConfiguration -Filter 'IPEnabled = TRUE' | ForEach-Object {
    ([string]$_.MACAddress).ToLower(); $_.IPAddress })
$keys = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
$software = @(Get-ItemProperty $keys -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName } | ForEach-Object {
    @{ name = [string]$_.DisplayName; version = [string]$_.DisplayVersion } })
@{ os_name = [string]$os.Caption; kernel = [string]$os.Version; addresses = $addresses; ports = $ports; software = $software } |
    ConvertTo-Json -Depth 4 -Compress
"#;

    pub fn collect() -> Result<Inventory> {
        let mut command = Command::new(crate::logs::system32("WindowsPowerShell\\v1.0\\powershell.exe"));
        command.args(["-NoProfile", "-NonInteractive", "-Command", SCRIPT]);
        serde_json::from_slice(&output(command)?).map_err(ctx("자산 정보 형식"))
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn this_pc_has_an_inventory() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let found = super::collect().unwrap();
        assert!(!found.os_name.is_empty() && !found.kernel.is_empty() && !found.addresses.is_empty(), "{found:?}");
        assert!(found.ports.iter().any(|p| p.port == port && !p.program.is_empty()), "듣고 있는 포트와 프로그램 이름");
        assert!(!found.software.is_empty());
    }
}
