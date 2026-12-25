#Requires -Version 5.1
<#
.SYNOPSIS
  백신 에이전트를 제거한다. 격리한 파일과 설정은 남긴다.
#>
[CmdletBinding()]
param(
    # 격리한 파일과 설정까지 지운다. 되돌릴 수 없다.
    [switch]$RemoveData
)
$ErrorActionPreference = 'Stop'
$name = 'PfwAv'
$program = Join-Path $env:ProgramFiles $name
$data = Join-Path $env:ProgramData $name
$me = New-Object Security.Principal.WindowsPrincipal ([Security.Principal.WindowsIdentity]::GetCurrent())
if (-not $me.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw '관리자 PowerShell에서 실행하세요.' }

$service = Get-Service -Name $name -ErrorAction SilentlyContinue
if ($service) {
    if ($service.Status -ne 'Stopped') {
        Stop-Service -Name $name
        $service.WaitForStatus('Stopped', '00:01:00')
    }
    sc.exe delete $name | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "서비스를 지우지 못했습니다 (코드 $LASTEXITCODE)" }
}
if (Test-Path -LiteralPath $program) { Remove-Item -LiteralPath $program -Recurse -Force }
if ($RemoveData -and (Test-Path -LiteralPath $data)) { Remove-Item -LiteralPath $data -Recurse -Force }
Write-Host '제거했습니다.'
if (-not $RemoveData -and (Test-Path -LiteralPath $data)) { Write-Host "격리한 파일과 설정은 남아 있습니다: $data" }
