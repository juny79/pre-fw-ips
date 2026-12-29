# 📂 Pre-Firewall S/W IDS/IPS & 전사 통합 보안 체계 마스터플랜 (`v2.0.0`)

| 항목 | 내용 |
| :--- | :--- |
| **문서 버전** | `v2.0.0` (Enterprise End-to-End Defense-in-Depth Grand Master Plan) |
| **작성 일자** | 2026-11-29 |
| **대상 독자** | CISO, 보안아키텍트(Enterprise Security Architect), SOC/CERT 리더, 전사 인프라/보안 개발팀 |
| **문서 상태** | Approved (`v2.0.0` Strategic Roadmap Baseline) |

---

## 📑 `v2.0.0` 보고서 구성 목차

* **[06_Enterprise_End_to_End_Security_Master_Plan.md](./06_Enterprise_End_to_End_Security_Master_Plan.md)** (`IPS-DOC-2026-V2.0-06`)
  * **문서명:** 전사 종단간(End-to-End) 다계층 방어 체계(1단계 Pre-Firewall IDS/IPS ~ 최종 사용자 엔드포인트 방어막) 종합 마스터플랜 및 단계별 이행 점검 보고서
  * **주요 수록 내용:**
    1. **전사 통합 보안 아키텍처 청사진 (Big Picture — 7대 방어 계층 설계):** 외곽 경계 및 1차 방어선(Pre-FW IDS/IPS)부터 2차 방화벽(NGFW), 3차 내부망/마이크로 세그멘테이션(NDR), 4차 서버·클라우드 워크로드(CWPP/WAF), 5차 데이터/인증(ZTNA/IAM/DLP), **6차 최종 사용자 엔드포인트 방어막(EDR/RBI/Zero-Trust Agent)**, 그리고 이를 총괄하는 **횡단 통합 관제 중추(SIEM/SOAR/XDR)**까지의 전체 구조 정의
    2. **현재 진행 단계 정밀 점검 및 성숙도 진단 (`v1.0.0` ~ `v1.1.1` Gap Analysis):** 현재 1차 방어선(Pre-FW S/W IDS/IPS) 및 SOC EMS 컨트롤 플레인의 달성 현황과 실환경 전환을 위해 남아있는 기술 과제(실패킷 AF_XDP 바인딩, 하드웨어 테스트베드 등) 객관적 평가
    3. **1단계(Pre-FW IDS/IPS 완성) $\rightarrow$ 6단계(최종 사용자 방어막 완성) 순차 구축 마스터플랜:** 각 단계별 핵심 개발 모듈, 선행 단계와의 연동 프로토콜(OpenAPI, gRPC, STIX/TAXII, eBPF Agent), 검증 KPI 상세 설계
    4. **위협 시나리오별 종단간 연쇄 방어(Kill-Chain Defense) 작동 매트릭스:** 외부 공격이 최종 사용자 PC나 내부 핵심 DB에 도달하기 전 각 방어막이 어떻게 상호 신호를 주고받으며 차단하는지 시퀀스 정의

* **[07_System_Operation_Visual_Guide.md](./07_System_Operation_Visual_Guide.md)** (`IPS-DOC-2026-V2.0-07`)
  * **문서명:** 그림으로 보는 Pre-Firewall IDS/IPS 구동 설명서
  * **주요 수록 내용:** 현재 구성도, 구동 순서, 관제 화면 읽는 법, 패킷 판정 과정, 시뮬레이션과 실제 동작의 차이, 알려진 한계

* **[08_Integrated_Security_Development_Plan.md](./08_Integrated_Security_Development_Plan.md)** (`IPS-DOC-2026-V2.0-08`)
  * **문서명:** 침해사고 원인 기반 종합 대응 보안 솔루션 개발계획서
  * **주요 수록 내용:** 대형 침해사고의 원인 분석, AI 공격 동향, 모듈 구성, AI 안전장치, 18개월 일정, 사고 재현 시험 기준
  * **현재 개발 순서의 기준 문서입니다.** 보고서 06의 개발 순서를 2026-12-25에 대체했습니다.

* **[09_Endpoint_Antivirus_Feature_Specification.md](./09_Endpoint_Antivirus_Feature_Specification.md)** (`IPS-DOC-2026-V2.0-09`)
  * **문서명:** 공격 유형별 방어 기능 상세도와 백신 에이전트 개발 명세
  * **주요 수록 내용:** V3 · 알약과의 비교, 공격 유형별 방어 현황, 백신 기능 명세, 사용 방법, 우위를 확인하는 기준, 시험 결과와 한계

* **[10_Security_Network_Design_and_Build.md](./10_Security_Network_Design_and_Build.md)** (`IPS-DOC-2026-V2.0-10`)
  * **문서명:** 백신 연동 보안망 설계와 구축
  * **주요 수록 내용:** 물리 장비 사양과 배선, 구역과 통신 규칙, 보안 게이트웨이, 자동 격리, 설치 순서, 가상 망 시험 결과와 한계

* **[11_Progress_Report.md](./11_Progress_Report.md)** (`IPS-DOC-2026-V2.0-11`)
  * **문서명:** 개발 진행 보고서 (문서 버전 `v1.1`, 2026-12-28)
  * **주요 수록 내용:** 진행 과정, 현재 구성 관계도, 구성 요소별 완성도, 시험 결과, 공격 단계별 방어 현황, 계획 대비 진행, 남은 위험

* **[12_Log_Vault_and_Asset_Inventory.md](./12_Log_Vault_and_Asset_Inventory.md)** (`IPS-DOC-2026-V2.0-12`)
  * **문서명:** 로그 보관소와 자산 목록 사용 설명서
  * **주요 수록 내용:** 로그 수집과 위변조 검사, 자산 자동 수집, 미등록 장비 발견, 사고 시간표, 아직 막지 못하는 것

---

## 🔗 하위 버전 문서 참조 링크
* **v1.1.x (풀스택 SOC EMS 백엔드 서버 및 실물 장비 토폴로지 UI):** [`../v1.1.0/README.md`](../v1.1.0/README.md)
* **v1.0.0 (1차 방어선 Pre-Firewall S/W IDS/IPS 코어 아키텍처 및 DB/API 원천 설계):** [`../v1.0.0/README.md`](../v1.0.0/README.md)
