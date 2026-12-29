#Requires -Version 5.1
<#
.SYNOPSIS
  백신 에이전트를 Windows 서비스로 설치하거나 새 버전으로 바꾼다. 관리자 PowerShell에서 실행한다.
.EXAMPLE
  .\install.ps1 -Profile Client -Server https://10.77.10.5:8090 -CaFile .\ems-ca.pem
.EXAMPLE
  .\install.ps1 -Profile Server -Folder D:\web
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)][ValidateSet('Client', 'Server')][string]$Profile,
    # 관제 서버 주소. 비우면 연결하지 않는다.
    [string]$Server,
    # 관제 서버의 CA 인증서(PEM)
    [string]$CaFile,
    # 토큰이 든 파일(자동 배포용). 비우면 화면에서 입력받는다.
    [string]$TokenFile,
    # 악성 파일 자동 격리. 정하지 않으면 PC는 켜고 서버는 끈다.
    [Nullable[bool]]$Quarantine,
    # 운영체제 로그, 설치 프로그램, 열린 포트를 관제 서버로 보낸다. 정하지 않으면 서버는 켜고 PC는 끈다.
    # 로그에는 개인정보가 들어갈 수 있으므로 PC에서 켜려면 먼저 직원에게 알린다.
    [Nullable[bool]]$Collect,
    # 파일은 검사하지 않고 로그와 자산 정보만 보낸다. 다른 백신을 쓰는 서버용이다.
    [switch]$CollectOnly,
    # 더 감시할 폴더
    [string[]]$Folder = @(),
    [string]$Source = (Join-Path $PSScriptRoot 'pfw-av.exe')
)
$ErrorActionPreference = 'Stop'
$name = 'PfwAv'
$program = Join-Path $env:ProgramFiles $name
$data = Join-Path $env:ProgramData $name
$exe = Join-Path $program 'pfw-av.exe'
$system = 'S-1-5-18'; $admins = 'S-1-5-32-544'

function Invoke-Checked([string]$What, [scriptblock]$Command) {
    & $Command
    if ($LASTEXITCODE -ne 0) { throw "$What 실패 (코드 $LASTEXITCODE)" }
}

$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '관리자 PowerShell에서 실행하세요.' }
if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) { throw "프로그램이 없습니다: $Source" }
if ((Get-AuthenticodeSignature -LiteralPath $Source).Status -ne 'Valid') {
    Write-Warning '코드 서명이 없는 개발판입니다. 시험용 PC에만 설치하세요.'
}

# 일반 사용자도 ProgramData에 폴더를 만들 수 있다. 미리 심어 둔 설정을 믿지 않도록 주인을 확인한다.
if (Test-Path -LiteralPath $data) {
    $item = Get-Item -LiteralPath $data -Force
    $owner = (Get-Acl -LiteralPath $data).GetOwner([Security.Principal.SecurityIdentifier]).Value
    if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $owner -notin $system, $admins) {
        throw "관리자가 만들지 않은 폴더가 있습니다. 내용을 확인하고 지운 뒤 다시 설치하세요: $data"
    }
} else {
    New-Item -ItemType Directory -Path $data | Out-Null
}
# 토큰과 격리 파일이 들어가므로 SYSTEM과 관리자만 접근하게 한다.
Invoke-Checked '폴더 주인 설정' { icacls.exe $data /setowner "*$admins" /q | Out-Null }
Invoke-Checked '폴더 권한 설정' { icacls.exe $data /inheritance:r /grant:r "*${system}:(OI)(CI)F" "*${admins}:(OI)(CI)F" /q | Out-Null }

$service = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($service -and $service.Status -ne 'Stopped') {
    Stop-Service -Name $name
    $service.WaitForStatus('Stopped', '00:01:00')
}
New-Item -ItemType Directory -Force -Path $program | Out-Null
Copy-Item -LiteralPath $Source -Destination $exe -Force

if ($Server) {
    $connect = @('--data-dir', $data, 'connect', $Server)
    if ($CaFile) {
        Copy-Item -LiteralPath $CaFile -Destination (Join-Path $data 'ems-ca.pem') -Force
        $connect += '--ca', (Join-Path $data 'ems-ca.pem')
    }
    if ($TokenFile) {
        $token = (Get-Content -LiteralPath $TokenFile -Raw).Trim()
    } else {
        $secure = Read-Host '관제 화면에서 받은 에이전트 토큰' -AsSecureString
        $token = (New-Object Net.NetworkCredential('', $secure)).Password
    }
    Invoke-Checked '관제 서버 연결' { $token | & $exe @connect }
    $token = $null
}
if ($null -eq $Quarantine) { $Quarantine = $Profile -eq 'Client' -and -not $CollectOnly }
$protect = @('--data-dir', $data, 'protect', '--profile', $Profile.ToLower())
if ($Quarantine) { $protect += '--quarantine' }
if ($null -eq $Collect) { $Collect = $Profile -eq 'Server' }
if ($CollectOnly) { $protect += '--collect-only' } elseif ($Collect) { $protect += '--collect' }
foreach ($f in $Folder) { $protect += '--folder', $f }
Invoke-Checked '보호 방식 설정' { & $exe @protect }

$command = "`"$exe`" --data-dir `"$data`" service"
if ($service) {
    Set-ItemProperty -LiteralPath "HKLM:\SYSTEM\CurrentControlSet\Services\$name" -Name ImagePath -Value $command
} else {
    New-Service -Name $name -DisplayName 'PFW 백신 에이전트' -BinaryPathName $command -StartupType Automatic `
        -Description '파일을 실시간으로 검사하고 관제 서버에 보고합니다.' | Out-Null
}
# 비정상 종료하면 5초, 5초, 60초 뒤 다시 시작한다.
Invoke-Checked '재시작 설정' { sc.exe failure $name reset= 86400 actions= restart/5000/restart/5000/restart/60000 | Out-Null }
Invoke-Checked '재시작 설정' { sc.exe failureflag $name 1 | Out-Null }

$errorFile = Join-Path $data 'service-error.txt'
Remove-Item -LiteralPath $errorFile -Force -ErrorAction SilentlyContinue
try {
    Start-Service -Name $name
    Start-Sleep -Seconds 3
    if ((Get-Service -Name $name).Status -ne 'Running') { throw '서비스가 곧바로 멈췄습니다.' }
} catch {
    if (Test-Path -LiteralPath $errorFile) { Write-Warning (Get-Content -LiteralPath $errorFile -Raw -Encoding UTF8) }
    throw
}
Write-Host "설치했습니다. 서비스 $name 이(가) 실행 중이며 재부팅해도 자동으로 시작합니다."
