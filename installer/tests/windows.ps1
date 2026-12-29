# 설치 프로그램 시험. 서비스를 실제로 설치하므로 버려도 되는 시험 장비에서만 실행한다.
param([Parameter(Mandatory)][string]$Source)
$ErrorActionPreference = 'Stop'
$installer = Join-Path $PSScriptRoot '..\windows'
$folder = Join-Path $env:SystemDrive ('\pfw-test-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $folder | Out-Null
$data = Join-Path $env:ProgramData 'PfwAv'

function Assert-Quarantined([string]$Name, [string]$Message) {
    $path = Join-Path $folder $Name
    Set-Content -LiteralPath $path -Value 'PFW-AV-HARMLESS-TEST-0001-DETECT-ME' -Encoding ascii
    for ($i = 0; $i -lt 100 -and (Test-Path -LiteralPath $path); $i++) { Start-Sleep -Milliseconds 200 }
    if (Test-Path -LiteralPath $path) { throw $Message }
}

function Assert-Received([string]$Pattern, [string]$Message) {
    for ($i = 0; $i -lt 300; $i++) {
        if ((Test-Path -LiteralPath $received) -and (Select-String -LiteralPath $received -Pattern $Pattern -Quiet)) { return }
        Start-Sleep -Milliseconds 200
    }
    throw $Message
}

$work = Join-Path $env:TEMP ('pfw-ems-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory $work | Out-Null
$received = Join-Path $work 'received'
Set-Content -LiteralPath "$work\token" -Value 'lab-token' -Encoding ascii
$fake = Start-Process python -ArgumentList "`"$PSScriptRoot\fake_ems.py`"", 18099, "`"$received`"" -PassThru -NoNewWindow
Start-Sleep -Seconds 2

& "$installer\install.ps1" -Profile Server -Quarantine $true -Folder $folder -Source $Source -Server 'http://127.0.0.1:18099' -TokenFile "$work\token"
Assert-Received '^/api/v1/agent/inventory .*"software"' '자산 정보가 오지 않음'
# 관리자만 읽을 수 있는 Security 로그까지 서비스 권한으로 읽는지 본다.
Assert-Received '^/api/v1/agent/logs .*"source": *"Security"' '보안 로그가 오지 않음'
Assert-Quarantined 'a.txt' '격리되지 않음'
Stop-Process -Name 'pfw-av' -Force
Start-Sleep -Seconds 12
Assert-Quarantined 'b.txt' '강제 종료 뒤 다시 시작되지 않음'
$others = (Get-Acl -LiteralPath $data).Access | Where-Object {
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18', 'S-1-5-32-544' }
if ($others) { throw '데이터 폴더를 다른 사용자도 볼 수 있음' }
& "$installer\install.ps1" -Profile Server -Quarantine $true -Collect $false -Folder $folder -Source $Source   # 다시 설치(업데이트)
& "$installer\install.ps1" -Profile Server -CollectOnly -Source $Source   # 다른 백신을 쓰는 서버
if (-not (Select-String -LiteralPath (Join-Path $data 'config.json') -Pattern '"collect_only": *true' -Quiet)) { throw '로그만 모으는 방식이 저장되지 않음' }
& "$installer\uninstall.ps1"
if (Get-Service -Name 'PfwAv' -ErrorAction SilentlyContinue) { throw '서비스가 남아 있음' }
if (-not (Test-Path -LiteralPath $data)) { throw '격리한 파일까지 지워짐' }
Remove-Item -LiteralPath $folder -Force
Stop-Process -Id $fake.Id -Force
Remove-Item -LiteralPath $work -Recurse -Force
Write-Host '설치 프로그램 시험 통과'
