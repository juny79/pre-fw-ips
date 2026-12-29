# 📑 문서 및 아키텍처 버전 이력 (CHANGELOG)

본 문서는 **차세대 Pre-Firewall S/W IDS/IPS 및 전사 종단간 통합 보안 프로젝트(`pre-fw-ips`)**의 기획서, 상세 기술 아키텍처 설계서, DB/API 명세서, 백엔드 관제 서버 및 전사 마스터플랜의 버전별 개정 이력을 관리합니다.

---

## [Unreleased]

### 🦠 백신 에이전트 (Endpoint Antivirus)
* **`endpoint-agent/`** — 서버와 PC용 백신 첫 버전(`0.1.0`). 파일과 압축 검사, 격리와 복원, 실시간 감시, 랜섬웨어 징후 탐지, 서명된 규칙 업데이트
  * 실행 전 차단과 랜섬웨어 중지는 아직 없음. 기존 백신을 대신할 수 없음
* **`ems-server/endpoints.py`** — 에이전트 등록, 토큰 인증, 탐지 보고 API와 관제 화면 "⑥ 엔드포인트 백신" 추가
* **`ems-server/app.py`** — HTTPS 접속 지원(`EMS_HOST`, `EMS_TLS_CERT`, `EMS_TLS_KEY`, `EMS_ALLOWED_HOSTS`). 인증서 없이는 외부 접속을 열지 않음

### 🌐 보안망 (Security Network)
* **`gateway/`** — 백신이 정상인 장비만 통신시키는 Linux 게이트웨이. 관제 서버와 끊겨도 마지막 정책 유지
  * 2대로 이중화 지원(keepalived). 담당 장비가 고장 나면 대기 장비가 대표 주소를 넘겨받음
  * ufw를 꺼도 설치를 거부하던 문제 수정
* **`ems-server/network.py`** — 장비 등록, 상태 판정, 자동 격리(1시간 5대 제한, 서버는 승인 후), 통신 규칙. 관제 화면 "⑦ 보안망" 추가
* **`installer/`** — 백신을 Windows, Linux 서비스로 설치하는 프로그램. GitHub 자동 시험에서 설치부터 제거까지 확인
* **`endpoint-agent`** — 서비스 실행(`protect`, `run`)과 실시간 감시 상태 보고 추가
* **`gateway/tests/`** — 가상 장비로 차단, 격리, 장애(`lab_test.py`)와 이중화 전환(`ha_lab_test.py`), 실제 설치(`install_test.sh`)를 확인하는 시험 추가

### 🗂️ 로그 보관소와 자산 목록 (Log Vault & Assets)
* **`ems-server/logvault.py`** — 서버와 PC의 운영체제 로그를 별도 파일(`log_vault.db`)에 400일 보관. 묶음마다 서명해 고치거나 지운 흔적을 찾음. `verify-logs`, `accept-logs` 명령 추가
* **`ems-server/timeline.py`** — 로그, 백신 탐지, 자산 변경, 관리자 조치를 합친 사고 시간표. 관제 화면 "⑧ 사고 시간표" 추가
* **`ems-server/assets.py`** — 운영체제, 열린 포트, 설치 프로그램을 자동 수집하고 변경을 기록. 게이트웨이가 본 미등록 장비 표시
  * "③ 자산" 탭의 예시 자산 5건과 `/api/v1/context/assets`를 제거하고 실제 데이터로 교체
* **`endpoint-agent`** — Windows 이벤트 로그, Linux journald, 자산 정보 수집(`protect --collect`) 추가
* **`installer/`** — 서버는 수집을 기본으로 켜고 PC는 끔 (`-Collect`, `--collect`, `--no-collect`)
* **`ems-server/report.py`** — 기간을 정해 확인할 일, 로그 보관 상태, 장비 현황을 담은 점검 보고서(HTML)를 만드는 기능 추가
* **`endpoint-agent`, `installer/`** — 다른 백신을 쓰는 서버에서 파일 검사 없이 로그와 자산 정보만 보내는 방식 추가 (`--collect-only`, `-CollectOnly`)
* **`installer/third_party_notices.py`** — 배포할 때 넣을 오픈소스 고지문 생성

### 🔒 보안 수정 (Security)
* **`ems-server/app.py`, `ems-server/auth.py` — 로그인 추가와 외부 사이트 요청 차단**
  * 로그인하지 않으면 모든 API를 거부하고 로그인 화면(`ems-server/static/login.html`)만 표시
  * 모든 출처를 허용하던 CORS 설정 제거, 다른 출처의 변경 요청과 알 수 없는 Host 거부
  * 로그인 5회 실패 시 60초 잠금, 로그인/로그아웃/실패를 감사 로그에 기록, 감사 로그에 실제 접속 IP 저장
  * **사용 방법 변경:** 처음 실행하기 전에 `python ems-server/app.py set-password`로 관리자 비밀번호를 만들어야 함. API를 직접 호출하던 스크립트도 로그인 필요
* **`ems-server/auth.py` — 관리자 2단계 인증 추가**
  * 비밀번호와 인증 앱의 6자리 코드(TOTP)가 모두 맞아야 로그인. 한 번 쓴 코드는 다시 쓸 수 없고, 코드를 5번 틀리면 그 계정을 15분 잠금
  * 비밀번호는 맞고 코드만 틀린 시도를 감사 로그에 `LOGIN_OTP_FAILED`로 따로 기록 (비밀번호 유출 신호)
  * 코드를 만드는 비밀은 DB에 저장하지 않음. DB만 유출되면 코드를 만들 수 없음
  * **사용 방법 변경:** 기존 관리자는 `pip install -r ems-server/requirements.txt`와 `python ems-server/app.py set-otp`를 실행해 등록해야 로그인할 수 있음
* **`ems-server/tests/test_auth.py`** — 로그인과 요청 출처 검사 자동 테스트 추가
* **`ems-server/audit.py` — 감사 로그 서명 키 분리와 위변조 검사**
  * 소스 코드에 있던 서명 키를 제거하고, 설치할 때마다 새 키를 만들어 사용자 폴더의 `.pre-fw-ips`에 저장 (`EMS_DATA_DIR`로 변경 가능)
  * 모든 항목을 서명에 포함하고, 마지막 기록의 위치를 DB 밖에 저장해 기록 삭제도 탐지
  * 고정 문구이던 "무결성 체인 검증 완료"를 실제 검사 결과로 교체, `verify-audit`와 `accept-audit` 명령 추가
  * 새 DB에 넣던 가짜 감사 기록 2건 제거
  * **주의:** 이전 키는 Git 이력에 남아 있으므로 다시 쓰면 안 됨. 기존 DB는 서버를 처음 실행할 때 자동 전환됨

### ⚙️ 개발 환경 (Tooling)
* **`.github/workflows/test.yml`** — 코드를 올릴 때마다 관제 서버 시험(Linux, Windows)과 Rust 시험(Linux, Windows), 가상 망 시험, 백신 설치 시험을 자동 실행
* **`ems-server/requirements.txt`, `requirements-dev.txt`** — 패키지 버전 고정

### 📝 문서 추가 (Added)
* **`docs/v2.0.0/07_System_Operation_Visual_Guide.md` (`IPS-DOC-2026-V2.0-07`)** — 구성도, 순서도, 실제 화면으로 현재 구동 방식을 설명하는 보고서와 이미지 9개 추가
* **`docs/v2.0.0/08_Integrated_Security_Development_Plan.md` (`IPS-DOC-2026-V2.0-08`)** — 실제 침해사고 원인에서 출발한 종합 대응 솔루션 개발계획서 추가
* **`docs/v2.0.0/09_Endpoint_Antivirus_Feature_Specification.md` (`IPS-DOC-2026-V2.0-09`)** — 공격 유형별 방어 기능 상세도와 백신 개발 명세 추가
* **`docs/v2.0.0/10_Security_Network_Design_and_Build.md` (`IPS-DOC-2026-V2.0-10`)** — 보안망의 물리, 논리 설계와 설치 설명서 추가
* **`docs/v2.0.0/11_Progress_Report.md` (`IPS-DOC-2026-V2.0-11`)** — 진행 과정, 구성 관계도, 시험 결과, 방어 현황을 정리한 진행 보고서(문서 버전 `v1.0`)와 그림 4개 추가. 로그 보관소와 자산 목록을 반영해 `v1.1`로 올림
* **`docs/v2.0.0/12_Log_Vault_and_Asset_Inventory.md` (`IPS-DOC-2026-V2.0-12`)** — 로그 보관소와 자산 목록 사용 설명서 추가

### 🔄 계획 변경 (Changed)
* **개발 순서 변경 (2026-12-25)** — 로그와 자산 관리(`v2.1.0`)를 먼저 개발하고, 실제 패킷 처리 엔진은 3단계(`v2.3.0`)로 이동
  * 보고서 06의 3.2장, 6장, 7장을 새 순서로 개정. 이전 로드맵 표는 6장에 접어서 보존
  * 방화벽 · BGP 연동, ZTNA 정책 집행은 18개월 이후 재검토. 단말 백신 에이전트는 앞당겨 시작
  * 이미 배포된 `v2.0.0`과 겹치지 않도록 새 개발 버전은 `v2.1.0`부터 사용

---

## [v2.0.0] - 2026-11-29 (Enterprise End-to-End 6-Layer Security Master Plan & Maturity Audit)

### 🏛️ 전사 통합 보안 마스터플랜 및 현행 단계 점검 보고서 추가 (Strategic Baseline)
* **`docs/v2.0.0/06_Enterprise_End_to_End_Security_Master_Plan.md` (`IPS-DOC-2026-V2.0-06`)**
  * **전사 통합 보안 아키텍처 큰 그림(6+1 다계층 방어 체계) 수립:** 1차 방어선(Pre-FW S/W IDS/IPS) $\rightarrow$ 2차 경계 방화벽/SSL 가시성(NGFW) $\rightarrow$ 3차 내부망 동-서 NDR 및 세그멘테이션 $\rightarrow$ 4차 서버/클라우드 워크로드(eBPF CWPP & WAF) $\rightarrow$ 5차 신원/제로트러스트 및 데이터 보호(IAM/ZTNA/DLP) $\rightarrow$ **6차 최종 사용자 방어막(`Endpoint Shield`: EDR/RBI/SEG/단말 포스처)** 및 **횡단 통합 관제(SOC XDR/SOAR)** 전체 청사진 정의
  * **현행 단계(`v1.0.0` ~ `v1.1.1`) 성숙도 및 Gap 정밀 진단:** 모듈별 달성률(아키텍처 95%, SOC EMS MVP 80%, XDP/Rust 코어 프로토타입 35~45%) 객관적 평가 및 시뮬레이션에서 실패킷 처리 엔진으로 전환하기 위한 핵심 기술 과제 도출
  * **1단계 실전 완성부터 6단계 최종 사용자 방어막까지의 Stage-Gate 순차 구축 로드맵(`v1.5.0` ~ `v4.0.0`)** 및 위협 시나리오별 연쇄 방어(Kill-Chain Herd Immunity) 작동 매트릭스 수립
* **`docs/v2.0.0/README.md`** — `v2.0.0` 마스터플랜 패키지 인덱스 생성

---

## [v1.1.1] - 2026-11-24 (Physical Equipment Network Topology SVG Visualizer)

### 🎨 시각화 고도화 (Enhanced)
* **`ems-server/static/index.html` (실물 장비 기반 인터랙티브 네트워크 구성도 추가)**
  * STAGE 1(BGP 경계 라우터) ~ STAGE 2(2U COTS Pre-Firewall S/W IDS/IPS) ~ STAGE 3(차세대 방화벽 NGFW) ~ STAGE 4(L3 코어 스위치 & SSL/TAP) ~ STAGE 5(보호 서버군 3단 블레이드 & SIEM/SOAR/CTI) 물리 장비 형상 SVG 구성도 구현
  * 데이터 플레인 인라인 케이블(WAN→IPS→NGFW→Switch→Server) 실시간 패킷 흐름 애니메이션 및 IPS ON/OFF 상태에 따른 케이블 색상·방화벽 세션 게이지 바 실시간 동기화(`syncTopologySvg`)
  * 하단 Out-of-Band 연동 버스(BGP Flowspec Blackhole, East-West TAP 6.4G 미러링, SOC SIEM/SOAR 양방향 XDP 차단 버스) 시각화

---

## [v1.1.0] - 2026-11-21 (Full-Stack SOC EMS Server & Architecture Telemetry Release)

### 🚀 신규 구현 및 문서화 (Added & Enhanced)
* **`ems-server/app.py` (FastAPI + SQLite3 컨트롤 플레인 & 5단계 아키텍처 실시간 텔레메트리 백엔드 서버)**
  * Tier-0 인메모리 eBPF `blacklist_map` (LPM Trie) 실시간 패킷/바이트 카운터 및 SOAR 연동 동적 차단/해제 API 구현
  * Tier-1 SQLite3(`control_plane.db`) 자동 초기화 및 `protected_assets`(CMDB 5개 핵심 서버군), `signature_rules`(차세대 확장 룰셋), `audit_trails`(**체인형 KCMVP HMAC-SHA256 무결성 감사 로그**) 구현
  * 전사 보안 아키텍처 5단계(STAGE 1 BGP 라우터 $\rightarrow$ STAGE 2 Pre-FW IDS/IPS $\rightarrow$ STAGE 3 차세대 방화벽 $\rightarrow$ STAGE 4 코어 스위치/TAP $\rightarrow$ STAGE 5 내부 서버군 & SIEM/SOAR/CTI) 상관 퍼포먼스 계산 엔진 및 32-Core Symmetric RSS 부하 생성기 구현
  * `/api/v1/forensics/pcap/{flow_id}` PCAP 타임머신 16바이트 Hex/ASCII 덤프 및 원본(Raw Wire) vs L7 정규화(Normalized) 페이로드 비교 API 구현
* **`ems-server/static/index.html` (고도화된 실시간 웹 관제 대시보드 UI)**
  * 1초 주기 REST API 폴링 기반 실시간 시계열 캔버스 차트(`WAN 유입` vs `IPS 차단` vs `NGFW 도달`) 및 32-Core NUMA/RSS 히트맵 매트릭스 탑재
  * 5탭 SOC 운영 워크벤치(① 실시간 경보 & PCAP 헥사 포렌식, ② Tier-0 eBPF 실시간 차단 제어기, ③ 보호 서버 자산 CMDB, ④ 확장 시그니처 룰셋, ⑤ KCMVP 체인형 HMAC 감사 로그) 구현
* **`docs/v1.1.0/05_SOC_EMS_Backend_and_Dashboard_Guide.md` (`IPS-DOC-2026-V1.1-05`)**
  * 백엔드 구성 진행 과정(Step 1~4), API 엔드포인트 명세, 웹 대시보드 검증 가이드 버전화 문서 생성

---

## [v1.0.0] - 2026-11-19 (Initial Baseline Release)

### ✨ 신규 작성 (Added)
* **`docs/v1.0.0/01_Master_Plan_Report.md` (종합기획서 v1.0.0)**
  * 방화벽 전단(1차 방어선) 물리 장비 대체 배경 및 TCO 절감 기대 효과 수립
  * 3-Tier 패킷 처리 아키텍처(eBPF/XDP + DPDK/AF_XDP + 비동기 AI) 개념 정의
  * 기업/공공기관 보안팀(SOC) 요구사항(Shadow 모드, Asset Context 연동, PCAP 타임머신) 및 18개월 로드맵 수립
* **`docs/v1.0.0/02_Technical_Architecture_Design.md` (상세 기술 아키텍처 설계서 v1.0.0)**
  * 전사 보안 생태계(NGFW, SIEM, SOAR, CTI, BGP Router) 연동 토폴로지 상세 설계
  * Symmetric RSS, NUMA Locality, 1GB Hugepages 기반 Zero-copy 데이터 플레인 설계
  * 6단계 인라인 DPI 파이프라인(Target-based TCP 재조합, Rust L7 파서, Vectorscan SIMD 매칭, JA3/JA4 암호화 분석) 설계
  * RCU(Read-Copy-Update) 기반 무중단 룰 리로드 및 4단계 Fail-Safe(Hardware Bypass NIC Watchdog) 메커니즘 정의
  * 10G / 40G / 100G 센서별 COTS 하드웨어 사이징 기준표 수립
* **`docs/v1.0.0/03_DB_Schema_Rule_and_API_Spec.md` (데이터베이스 스키마, 룰 문법 및 API 명세서 v1.0.0)**
  * Tier-0(eBPF Map C 구조체), Tier-1(PostgreSQL 16 DDL), Tier-2(ClickHouse MergeTree DDL) 3계층 폴리글랏 저장소 스키마 명세
  * Suricata/Snort 3 호환 차세대 확장 룰 문법(`context.target_tech`, `xdp.offload_block`, `forensic.pcap`, `ai.beacon_score`) 정의
  * SOAR 실시간 차단 위임, SIEM 압축 경보 스트리밍, Shadow 모드 평가 리포트용 OpenAPI 3.0 JSON 스키마 명세
* **`docs/v1.0.0/04_Core_Engine_Prototype_and_Verification_Plan.md` (코어 엔진 프로토타입 및 검증/인증 계획서 v1.0.0)**
  * C(eBPF/XDP) 및 Rust(`ArcSwap` RCU + DPI Worker) 프로토타입 스켈레톤 코드 구현 및 연동 구조 문서화
  * Cisco TRex 기반 성능 벤치마크(Throughput, Latency, CPS, DDoS 생존성) 합격 기준(KPI) 수립
  * Bypass NIC 장애 복구(Fail-Open) 및 Pytbull/우회 공격(Evasion) 방어 테스트 시나리오 정의
  * 국가용 보안요구사항(침입방지시스템 V3.0), 보안기능확인서 및 KCMVP 암호모듈 대응 매핑표 작성
