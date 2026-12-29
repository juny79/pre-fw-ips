# 🛡️ Pre-Firewall Next-Gen S/W IDS/IPS (`pre-fw-ips`)

> **기업 및 공공기관 1차 방어선(Pre-Firewall) 물리 어플라이언스 대체부터 최종 사용자(Endpoint Shield)까지 아우르는 전사 종단간(End-to-End) 다계층 보안 프로젝트**  
> **Current Version:** `v2.0.0` (2026-11-29)

---

## 📌 프로젝트 개요

본 레포지토리는 차세대 방화벽(NGFW) 전단에 배치되는 **1차 방어선(eBPF/XDP 및 Rust 기반 초고속 소프트웨어 IDS/IPS)**을 출발점으로 하여, 경계 방화벽(2차), 내부망 NDR(3차), 서버 워크로드 CWPP(4차), 제로트러스트 데이터 보호(5차), 그리고 **최종 사용자 단말 방어막(6차 Endpoint Shield)**까지 단계적으로 완성해 나가는 **전사 통합 보안 시스템(Enterprise Defense-in-Depth & XDR)**의 설계 보고서, 코어 엔진 프로토타입 및 실시간 SOC 통합 관제 백엔드/웹 대시보드(`ems-server`)를 포함합니다.

---

## 📚 버전별 기술 보고서 및 설계 문서 (`docs/`)

모든 기획 및 기술 설계 보고서는 버전별로 형상 관리되며 [`docs/`](docs) 디렉터리 아래에 체계화되어 있습니다.

* **[변경 이력 (CHANGELOG.md)](docs/CHANGELOG.md)**
* **[최신 릴리스: `v2.0.0` 전사 종단간(1차 IPS ~ 6차 최종 사용자 방어막) 통합 마스터플랜 및 현행 점검 보고서](docs/v2.0.0/README.md)**
  * **[06. 전사 종단간 다계층 방어 체계 종합 설계, 현행 단계 점검 및 최종 사용자 방어막 구축 마스터플랜](docs/v2.0.0/06_Enterprise_End_to_End_Security_Master_Plan.md)** (`IPS-DOC-2026-V2.0-06`)
  * **[07. 그림으로 보는 구동 설명서](docs/v2.0.0/07_System_Operation_Visual_Guide.md)** (`IPS-DOC-2026-V2.0-07`) — 처음 보는 분은 이 문서부터 읽으세요
  * **[08. 침해사고 원인 기반 종합 대응 보안 솔루션 개발계획서](docs/v2.0.0/08_Integrated_Security_Development_Plan.md)** (`IPS-DOC-2026-V2.0-08`) — **현재 개발 순서의 기준 문서.** 다음 작업은 1단계 로그와 자산 관리(`v2.1.0`)
  * **[09. 공격 유형별 방어 기능 상세도와 백신 에이전트 개발 명세](docs/v2.0.0/09_Endpoint_Antivirus_Feature_Specification.md)** (`IPS-DOC-2026-V2.0-09`) — 서버와 PC용 백신의 기능, 사용 방법, 현재 한계
  * **[10. 백신 연동 보안망 설계와 구축](docs/v2.0.0/10_Security_Network_Design_and_Build.md)** (`IPS-DOC-2026-V2.0-10`) — 장비 구성, 구역 분리, 게이트웨이와 백신 설치 방법
  * **[11. 개발 진행 보고서](docs/v2.0.0/11_Progress_Report.md)** (`IPS-DOC-2026-V2.0-11`) — 지금까지 만든 것, 시험 결과, 남은 일을 그림으로 정리
  * **[12. 로그 보관소와 자산 목록 사용 설명서](docs/v2.0.0/12_Log_Vault_and_Asset_Inventory.md)** (`IPS-DOC-2026-V2.0-12`) — 로그 수집과 위변조 검사, 자산 목록, 사고 시간표
* **[이전 릴리스: `v1.1.0 ~ v1.1.1` 풀스택 SOC 관제 백엔드 및 실물 토폴로지 대시보드 구축 보고서](docs/v1.1.0/README.md)**
  * **[05. SOC 통합 보안 관제(EMS) 백엔드 서버 및 웹 대시보드 구축 보고서](docs/v1.1.0/05_SOC_EMS_Backend_and_Dashboard_Guide.md)** (`IPS-DOC-2026-V1.1-05`)
* **[베이스라인 릴리스: `v1.0.0` 보고서 인덱스](docs/v1.0.0/README.md)**
  1. **[01. 종합기획서 (Master Plan Report)](docs/v1.0.0/01_Master_Plan_Report.md)**
     * 개발 배경, 물리 장비 대비 TCO 절감 논리, 3-Tier 패킷 아키텍처 개요, 18개월 로드맵
  2. **[02. 상세 기술 아키텍처 설계서 (Technical Architecture Design)](docs/v1.0.0/02_Technical_Architecture_Design.md)**
     * 전사 보안 시스템(NGFW, SIEM, SOAR, CTI) 연동 토폴로지, XDP/AF_XDP Zero-copy 파이프라인, 6단계 DPI 엔진, RCU 무중단 리로드, 4단계 Fail-Safe(Bypass NIC) 설계
  3. **[03. DB 스키마, 룰 문법 및 API 명세서 (DB Schema, Rules & API Spec)](docs/v1.0.0/03_DB_Schema_Rule_and_API_Spec.md)**
     * Tier-0(eBPF Map), Tier-1(PostgreSQL), Tier-2(ClickHouse) DDL 스키마, 확장 Snort/Suricata 룰 문법, OpenAPI 3.0(SOAR/SIEM/Shadow 모드) 명세
  4. **[04. 코어 엔진 프로토타입 및 검증/인증 계획서 (Core Prototype & Verification Plan)](docs/v1.0.0/04_Core_Engine_Prototype_and_Verification_Plan.md)**
     * C(eBPF/XDP) 및 Rust(AF_XDP + RCU) 코어 스켈레톤 구현 설명, Cisco TRex 기반 10G/40G/100G 성능 벤치마크 기준, 우회 공격(Evasion) 테스트, 국가용 보안요구사항 V3.0(보안기능확인서/KCMVP) 매핑표

---

## 🗂️ 디렉터리 구조 (Repository Layout)

```text
pre-fw-ips/
├── README.md
├── Cargo.toml                                  # Rust Workspace 설정
├── docs/                                       # 버전 관리형 공식 보고서 및 설계 문서
│   ├── CHANGELOG.md                            # 문서 및 아키텍처 버전 이력
│   └── v1.0.0/                                 # v1.0.0 Baseline 보고서 패키지
│       ├── README.md
│       ├── 01_Master_Plan_Report.md
│       ├── 02_Technical_Architecture_Design.md
│       ├── 03_DB_Schema_Rule_and_API_Spec.md
│       └── 04_Core_Engine_Prototype_and_Verification_Plan.md
├── bpf/                                        # [Tier 1] eBPF / XDP 커널 프로그램 (C)
│   ├── include/
│   │   └── common_maps.h                       # 커널-유저 공간 공유 구조체
│   └── xdp_pre_filter.bpf.c                    # XDP 초고속 차단 및 AF_XDP 리다이렉트
├── endpoint-agent/                             # 서버와 PC용 백신 에이전트 (Rust, 개발판)
├── gateway/                                    # 보안 게이트웨이: 구역 분리와 단말 격리, 2대 이중화 (Linux nftables)
├── installer/                                  # 백신 설치 프로그램 (Windows, Linux)
└── ips-core/                                   # [Tier 2] User-space DPI 인라인 엔진 (Rust)
    ├── Cargo.toml
    └── src/
        ├── lib.rs
        └── engine/
            └── rcu_ruleset.rs                  # RCU 무중단 룰셋 및 인라인 DPI 워커
```
