import "pe"
import "math"

/*
  기본 탐지 규칙. severity가 "malicious"인 규칙만 자동 격리 대상이 된다.
  정상 프로그램에서도 나타날 수 있는 특징은 반드시 "suspicious"로 둔다.
  문자열은 정규식으로 적어서 이 파일 자체가 다른 백신에 탐지되지 않게 한다.
*/

rule PFW_Test_File
{
    meta:
        severity = "malicious"
        description = "동작 확인용 무해한 시험 파일"
    strings:
        $a = /PFW-AV-HARMLESS-TEST-[0-9]{4}-DETECT-ME/
    condition:
        $a at 0 and filesize < 1KB
}

rule Webshell_PHP_Request_Exec
{
    meta:
        severity = "malicious"
        description = "요청 값을 그대로 실행하는 PHP 웹셸"
    strings:
        $tag = /<\?(php|=)/ nocase
        $run = /\b(eval|assert|system|passthru|shell_exec|popen|proc_open)\s{0,20}\(\s{0,20}(base64_decode\s{0,20}\(\s{0,20})?@?\$_(GET|POST|REQUEST|COOKIE)\s{0,5}\[/ nocase
    condition:
        filesize < 1MB and $tag in (0..1024) and $run
}

rule Webshell_JSP_Request_Exec
{
    meta:
        severity = "malicious"
        description = "요청 값을 명령으로 실행하는 JSP 웹셸"
    strings:
        $tag = "<%"
        $run = /getRuntime\(\)\s{0,10}\.\s{0,10}exec\s{0,10}\(\s{0,10}request\s{0,10}\.\s{0,10}getParameter/
    condition:
        filesize < 1MB and $tag in (0..4096) and $run
}

rule Webshell_ASPX_Request_Eval
{
    meta:
        severity = "malicious"
        description = "요청 값을 코드로 실행하는 ASP.NET 웹셸"
    strings:
        $tag = "<%"
        $run = /\beval\s{0,10}\(\s{0,10}Request\s{0,5}(\.\s{0,5}(Item|Form|QueryString))?\s{0,5}[\[(]/ nocase
    condition:
        filesize < 1MB and $tag in (0..4096) and $run
}

rule Backdoor_Linux_BPFDoor_Masquerade
{
    meta:
        severity = "malicious"
        description = "정상 데몬 이름으로 위장하는 BPFDoor 계열 백도어의 특징"
        reference = "https://github.com/elastic/protections-artifacts"
    strings:
        $m1 = /hald-addon-acpi: listening on acpi/
        $m2 = /avahi-daemon: chroot helper/
        $m3 = /\/sbin\/mingetty \/dev\/tty[67]/
        $m4 = /\/sbin\/auditd -n/
        $m5 = /pickup -l -t fifo -u/
        $p1 = /\/var\/run\/haldrund\.pid/
        $p2 = /\/dev\/shm\/kdmtmpflush/
    condition:
        uint32(0) == 0x464c457f and filesize < 5MB and (3 of ($m*) or (any of ($p*) and any of ($m*)))
}

rule Ransom_Recovery_Tamper
{
    meta:
        severity = "suspicious"
        description = "백업과 복구 기능을 끄는 명령이 여러 개 들어 있음"
    strings:
        $a = /vssadmin(\.exe)?\s{1,5}delete\s{1,5}shadows/ nocase ascii wide
        $b = /wbadmin(\.exe)?\s{1,5}delete\s{1,5}(catalog|systemstatebackup)/ nocase ascii wide
        $c = /bcdedit(\.exe)?\s{1,5}\/set.{1,40}recoveryenabled\s{1,5}no/ nocase ascii wide
        $d = /wmic(\.exe)?\s{1,5}shadowcopy\s{1,5}delete/ nocase ascii wide
    condition:
        filesize < 50MB and 2 of them
}

rule Script_PowerShell_Hidden_Download
{
    meta:
        severity = "suspicious"
        description = "창을 숨기고 내려받은 코드를 바로 실행하는 PowerShell 명령"
    strings:
        $hidden = /-w(in(dowstyle)?)?\s{1,5}hidden/ nocase ascii wide
        $get = /(DownloadString|DownloadData|Invoke-WebRequest|\biwr\b)/ nocase ascii wide
        $run = /(\biex\b|Invoke-Expression)/ nocase ascii wide
    condition:
        filesize < 1MB and uint16(0) != 0x5a4d and all of them
}

rule PE_Remote_Thread_Injection
{
    meta:
        severity = "suspicious"
        description = "다른 프로세스에 코드를 넣어 실행하는 함수 조합을 사용"
    condition:
        pe.is_pe and filesize < 50MB and pe.number_of_signatures == 0
        and pe.imports("kernel32.dll", "VirtualAllocEx")
        and pe.imports("kernel32.dll", "WriteProcessMemory")
        and pe.imports("kernel32.dll", "CreateRemoteThread")
}

rule PE_Packed_Executable
{
    meta:
        severity = "suspicious"
        description = "실행 코드가 압축 또는 암호화되어 있고 서명이 없음"
    condition:
        pe.is_pe and filesize < 20MB and pe.number_of_signatures == 0 and pe.number_of_imports < 5
        and for any s in pe.sections : (
            s.characteristics & pe.SECTION_MEM_EXECUTE != 0 and s.raw_data_size > 4096
            and math.entropy(s.raw_data_offset, s.raw_data_size) > 7.4
        )
}
