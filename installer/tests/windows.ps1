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

& "$installer\install.ps1" -Profile Server -Quarantine $true -Folder $folder -Source $Source
Assert-Quarantined 'a.txt' '격리되지 않음'
Stop-Process -Name 'pfw-av' -Force
Start-Sleep -Seconds 12
Assert-Quarantined 'b.txt' '강제 종료 뒤 다시 시작되지 않음'
$others = (Get-Acl -LiteralPath $data).Access | Where-Object {
    $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -notin 'S-1-5-18', 'S-1-5-32-544' }
if ($others) { throw '데이터 폴더를 다른 사용자도 볼 수 있음' }
& "$installer\install.ps1" -Profile Server -Quarantine $true -Folder $folder -Source $Source   # 다시 설치(업데이트)
& "$installer\uninstall.ps1"
if (Get-Service -Name 'PfwAv' -ErrorAction SilentlyContinue) { throw '서비스가 남아 있음' }
if (-not (Test-Path -LiteralPath $data)) { throw '격리한 파일까지 지워짐' }
Remove-Item -LiteralPath $folder -Force
Write-Host '설치 프로그램 시험 통과'
