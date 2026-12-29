# 🏛️ [보고서 06] 전사 종단간(End-to-End) 다계층 방어 체계 종합 설계, 현행 단계 점검 및 최종 사용자 방어막 구축 마스터플랜

| 문서 관리 번호 | `IPS-DOC-2026-V2.0-06` | 버전 | `v2.0.0` |
| :--- | :--- | :--- | :--- |
| **작성 일자** | 2026-11-29 | **분류** | 전사 보안 마스터플랜 및 이행 점검 보고서 (Grand Security Architecture & Roadmap) |
| **적용 범위** | 1차 외곽 방어선(Pre-FW IDS/IPS) ~ 내부망/서버 ~ 최종 사용자(Endpoint/ZTNA) 전 구간 | **상태** | Baseline 승인, 개발 순서 개정 (2026-12-25) |

> **개발 순서가 바뀌었습니다 (2026-12-25).** 지금은 로그와 자산 관리부터 개발합니다. 최신 순서는 6장과 [보고서 08](08_Integrated_Security_Development_Plan.md)을 따릅니다. 4장의 Stage 1~6은 방어선별 설계 내용이며, 개발 순서와 기간을 뜻하지 않습니다.

---

## 1. 추진 배경 및 전략적 목표 (Executive Vision)

기업 및 공공기관의 정보보호 체계는 단일 경계 보안 장비(방화벽 또는 IPS 단독)만으로는 지능형 지속 위협(APT), 암호화 C2 통신, 공급망 침투, 피싱을 통한 최종 사용자 단말 감염을 완벽히 방어할 수 없습니다. 반대로, 외곽 1차 방어선이 부실한 상태에서 내부 엔드포인트나 방화벽에만 의존할 경우 대규모 볼륨 공격(DDoS/SYN Flood) 시 방화벽 세션 고갈과 관제 로그 폭주로 인해 전체 보안 시스템이 마비됩니다.

따라서 본 보고서는 다음 세 가지 목적을 달성하기 위해 작성되었습니다.
1. **전사 통합 보안 아키텍처의 큰 그림(7-Layer Defense-in-Depth + Zero Trust) 확립:** 외곽 인터넷 인입점(1차 방어선 Pre-Firewall S/W IDS/IPS)부터 내부 네트워크, 클라우드/서버 워크로드, 데이터 계층을 거쳐 **최종 임직원/사용자 단말(Endpoint Shield)**에 이르는 전 구간 방어 체계와 **횡단 신경망(SOC XDR/SOAR)**을 하나의 유기적 시스템으로 설계합니다.
2. **현재까지 진행된 1단계(`v1.0.0` ~ `v1.1.1`) 구축 성과 및 잔여 과제(Gap) 객관적 점검:** 현재 구현된 방화벽 전단 소프트웨어 IDS/IPS 코어 프로토타입과 SOC EMS 관제 서버가 전체 보안 청사진에서 어디까지 완성되었으며, 실제 상용 망 투입을 위해 무엇이 더 필요한지 정밀 진단합니다.
3. **1단계 완성부터 최종 사용자 방어막(6단계) 구축까지의 단계별 실행 마스터플랜 수립:** 선행 단계에서 확보한 기술 자산(eBPF/XDP, Rust DPI, KCMVP 감사 체인, SOC 제어 버스)을 재활용·확장하여 최종 사용자 단말까지 일관된 보안 정책이 집행되는 종단간(End-to-End) 구축 로드맵을 정의합니다.

---

## 2. 전사 통합 보안 시스템 큰 그림 (The Big Picture: 6+1 다계층 방어 아키텍처)

전체 보안 시스템은 트래픽과 공격의 이동 경로(북-남 인입 $\rightarrow$ 동-서 내부 이동 $\rightarrow$ 서버/데이터 접근 $\rightarrow$ 최종 사용자 단말 실행)를 따라 **6개의 수직 방어선(Defense Lines)**과 이를 실시간으로 묶어주는 **1개의 횡단 지휘 통제소(SOC Control Plane)**로 구성됩니다.

```mermaid
flowchart TB
    subgraph L0["외부 위협 환경 (Untrusted Internet)"]
        ATK["볼륨 공격(DDoS) / 웹 취약점(RCE) / 피싱·악성코드 / C2 서버"]
        ISP["WAN / BGP Edge Router (BGP Flowspec 연동)"]
    end

    subgraph L1["[1차 방어선] 외곽 사전 정화 계층 (현재 구축 중심: Pre-Firewall S/W IDS/IPS)"]
        IPS_T1["Tier 1: eBPF/XDP 초고속 필터 (Bad IP / SYN Flood 소멸 / Elephant Shunt)"]
        IPS_T2["Tier 2: Rust AF_XDP + Vectorscan L7 DPI (Target-OS 재조합 / 자산 컨텍스트 오탐 억제)"]
        IPS_T3["Tier 3: JA4 암호화 지문 & ONNX AI 비콘 탐지 + PCAP 타임머신"]
    end

    subgraph L2["[2차 방어선] 경계 접근통제 및 복호화 계층 (Perimeter Gate)"]
        NGFW["차세대 방화벽 (NGFW: Stateful 세션 제어 / Zone ACL / IPSec·SSL VPN)"]
        SSLV["SSL/TLS 가시성 장비 & SWG (인·아웃바운드 암호화 복호화 및 유해 사이트 차단)"]
    end

    subgraph L3["[3차 방어선] 내부 백본 및 동-서(East-West) 측면이동 방어 계층"]
        CSW["L3 코어 스위치 & 네트워크 TAP / SPAN 미러링"]
        NDR["내부망 NDR & 마이크로 세그멘테이션 (내부 스캐닝, SMB/RDP 측면 이동 차단)"]
    end

    subgraph L4["[4차 방어선] 서버·애플리케이션·클라우드 워크로드 방어 계층"]
        WAF["웹방화벽 (WAF / API Security Gateway)"]
        CWPP["서버 워크로드 보호 (eBPF 기반 Linux/K8s CWPP: 컨테이너 런타임 변조/권한상승 차단)"]
    end

    subgraph L5["[5차 방어선] 신원·인증 및 핵심 데이터 보호 계층 (Zero Trust & Data)"]
        IAM["IAM / MFA / ZTNA 정책 엔진 (최소 권한 원칙 및 지속적 신원 검증)"]
        DLP["DB 암호화 / 접근제어(DBSAFER) & 네트워크/매체 DLP (기밀 유출 차단)"]
    end

    subgraph L6["[6차 방어선 · 최종 목적지] 최종 사용자(End-User) 방어막 계층"]
        EDR["차세대 경량 EDR / XDR 에이전트 (행위 기반 랜섬웨어·메모리 인젝션 차단 및 단말 격리)"]
        RBI["웹 격리(RBI) & 이메일 보안(SEG/사칭방지) & DNS 싱크홀 (사용자 클릭 단계 원천 방어)"]
        ZT_AGENT["Zero-Trust 단말 무결성 포스처(Posture) 에이전트 (패치/백신 미준수 시 망접속 제한)"]
    end

    subgraph SOC["[횡단 신경망] 전사 통합 보안 관제 및 자율 대응 플랫폼 (SOC XDR + SIEM + SOAR + CTI)"]
        EMS["통합 EMS / SIEM (ClickHouse 빅데이터 상관분석 + KCMVP 감사 체인)"]
        SOAR["SOAR 자동화 플레이북 (3.4ms 내 1차 IPS 차단 + 2차 방화벽 ACL + 6차 사용자 PC 격리 동시 집행)"]
    end

    ATK --> ISP --> IPS_T1 --> IPS_T2 --> NGFW --> SSLV --> CSW
    IPS_T2 -.-> IPS_T3
    CSW -->|"DMZ / 서버 트래픽"| WAF --> CWPP --> DLP
    CSW -->|"내부 동-서 미러링"| NDR
    CSW -->|"임직원 업무망 / 원격접속"| IAM --> RBI --> EDR --> ZT_AGENT

    IPS_T3 <==>|"경보 압축 / XDP 즉시 차단"| SOC
    NGFW <==>|"동적 ACL 동기화"| SOC
    NDR <==>|"측면이동 이상징후"| SOC
    CWPP <==>|"시스템콜 이상행위"| SOC
    IAM <==>|"비정상 로그인 위험점수"| SOC
    EDR <==>|"단말 프로세스 트리 & 네트워크 격리"| SOC
    SOC ==>|"BGP Flowspec"| ISP
```

### 2.1 계층별 핵심 역할 및 상호 의존성 (왜 1단계 Pre-FW IDS/IPS부터 시작했는가?)

| 방어 계층 | 핵심 방어 대상 | 선·후행 계층과의 유기적 결합 원리 |
| :--- | :--- | :--- |
| **1차 방어선**<br>*(Pre-FW S/W IDS/IPS)* | 대규모 볼륨 공격(DDoS), 정찰 스캐닝, 알려진 L7 RCE 익스플로잇, 외부 C2 비콘 | **[전사 생존성의 전제 조건]** 1차 방어선이 외부 쓰레기 트래픽의 99%를 커널 진입 전(XDP)에 청소해 주어야만 2차 방화벽(NGFW)의 세션 테이블이 죽지 않고, 통합 SIEM의 라이선스(EPS)가 폭발하지 않음. |
| **2차 방어선**<br>*(NGFW & SSL 가시성)* | 비인가 포트/Zone 접근, 암호화 채널 내부 은닉 악성코드 | 1차 IPS가 정화한 트래픽에 대해 엄격한 Stateful Zone 정책을 적용하며, 복호화된 평문 스트림을 다시 IPS/NDR 센서와 공유하여 심층 검사 정확도를 극대화함. |
| **3차 방어선**<br>*(내부망 NDR & 세그멘테이션)* | 최초 침투에 성공한 공격자의 내부망 동-서(East-West) 확산 (SMB, RDP, Kerberoasting) | 1차 IPS의 **Tier 2/3 엔진(Rust DPI + ONNX AI)**을 그대로 코어 스위치 TAP 포트에 **IDS/NDR 센서 모드**로 배치하여 외곽과 내부망을 단일 엔진/룰셋으로 통합 감시함. |
| **4차 방어선**<br>*(WAF / API GW / eBPF CWPP)* | 비즈니스 로직 악용(API Abuse), 웹쉘 업로드, 컨테이너 탈출 및 커널 권한 상승 | 서버 내부에서 실행되는 **eBPF 기반 CWPP 에이전트**가 프로세스 실행 정보를 수집해 1차 IPS의 `protected_assets` CMDB를 실시간 자동 갱신함으로써 IPS의 오탐(FP)을 0건으로 유지함. |
| **5차 방어선**<br>*(IAM / ZTNA / DB보안 / DLP)* | 계정 탈취(Credential Stuffing), 내부자 정보 유출, 중요 DB 무단 조회 | 최종 사용자가 사내 리소스에 접근할 때 IP 대역이 아닌 **신원(Identity)과 단말 보안 상태(Device Posture)**를 검증하며, 이상 징후 시 세션을 즉각 회수함. |
| **6차 방어선 (최종단)**<br>*(사용자 단말 EDR / RBI / SEG)* | 스피어 피싱 첨부파일, 제로데이 랜섬웨어 실행, 브라우저 드라이브바이 다운로드 | **[최종 사용자 방어막]** 만약 메일이나 USB를 통해 사용자 PC에서 악성코드가 실행되더라도, 단말 EDR이 프로세스를 동결함과 동시에 **SOAR를 통해 3.4ms 만에 1차 외곽 IPS의 eBPF 맵에 외부 C2 IP를 자동 등록**하여 전사 추가 감염을 원천 봉쇄함. |

---

## 3. 현재까지 진행된 단계 정밀 점검 (`v1.0.0` ~ `v1.1.1` 성숙도 및 Gap 진단)

보안시스템 전체 구축 관점에서 현재 프로젝트(`pre-fw-ips`)가 달성한 위치와 실제 운영 환경 투입을 위해 남아있는 과제를 객관적으로 점검합니다.

### 3.1 영역별 달성도 요약표

| 전사 구축 단계 | 세부 모듈 | 현재 상태 (`v1.1.1`) | 달성률 | 구현 산출물 및 점검 결과 |
| :--- | :--- | :--- | :---: | :--- |
| **횡단 아키텍처 & 표준 규격** | 전사 토폴로지, 3계층 DB 스키마, 확장 룰 문법, OpenAPI 규격 | **설계 완료** | **95%** | `docs/v1.0.0/01~04` 문서화 완료. Suricata 호환 확장 문법(`context.*`, `xdp.*`, `ai.*`) 및 PostgreSQL/ClickHouse 스키마 확립. |
| **1단계: Pre-FW S/W IDS/IPS 코어** | Tier 1 eBPF/XDP 커널 필터 (`xdp_pre_filter.bpf.c`) | **프로토타입 스켈레톤** | **45%** | LPM Trie 차단, TCP 비정상 플래그 차단, Elephant Flow 리다이렉트, `AF_XDP` 맵 연동 C 코드 작성 완료. **(잔여 과제: 실제 Linux 커널 빌드·로더 및 SYN Cookie 실구현)** |
| **1단계: Pre-FW S/W IDS/IPS 코어** | Tier 2 Rust DPI 엔진 (`ips-core`) | **프로토타입 스켈레톤** | **35%** | `ArcSwap` 기반 RCU 무중단 룰 스왑 구조 및 자산 컨텍스트 위험도 계산 로직 작성 완료. **(잔여 과제: 실제 `libxdp` UMEM 소켓 바인딩, TCP 재조합기, Vectorscan FFI, Nom L7 파서 본구현)** |
| **1단계: Pre-FW S/W IDS/IPS 코어** | Tier 3 AI 추론 & PCAP 타임머신 | **백엔드 에뮬레이션** | **30%** | 데이터 구조 및 포렌식 Hex/ASCII 뷰어 API 구현 완료. **(잔여 과제: 실제 ONNX Runtime 추론 모델 학습/탑재 및 NVMe Direct I/O 링버퍼 데몬 구현)** |
| **횡단 컨트롤 플레인 (SOC EMS)** | 통합 관제 백엔드 서버 & 실시간 웹 대시보드 (`ems-server`) | **동작 가능한 MVP 완료** | **80%** | FastAPI + SQLite3(`control_plane.db`) + KCMVP 체인형 HMAC 감사 로그 + 실물 장비 SVG 네트워크 구성도 및 5탭 운영 콘솔 실구동 중. **(잔여 과제: 더미 텔레메트리를 실제 센서 gRPC 스트림 및 PostgreSQL/ClickHouse 실DB와 연결)** |
| **2~3단계: 경계/내부망 연동** | NGFW 동적 ACL 연동, BGP Flowspec, 내부망 NDR 확장 | **API 인터페이스 정의** | **15%** | EMS 내 논리 모델링 완료. **(잔여 과제: GoBGP 데몬 연동, 주요 상용 방화벽/오픈소스 방화벽 REST 커넥터 개발)** |
| **4~6단계: 서버 ~ 최종 사용자 방어막** | 서버 CWPP, ZTNA 인증 연동, 최종 사용자 EDR/DNS 싱크홀 에이전트 | **미착수 (차기 단계)** | **0%** | 본 `v2.0.0` 마스터플랜을 통해 아키텍처 및 단계별 개발 명세 최초 수립. |

### 3.2 핵심 진단 결론 (Key Takeaways)
1. **강점 (잘 구축된 기반):** 전체 보안 시스템의 뼈대가 되는 **데이터 모델(3계층 저장소)**, **오탐 제거 알고리즘(자산 컨텍스트 가중치 수식)**, **컴플라이언스 무결성(KCMVP 체인형 HMAC 감사 추적)**, 그리고 **관제사 중심의 전사 시각화 콘솔(EMS UI)**이 초기 단계에서 명확히 확립되어 이후 단계(2~6단계) 모듈들을 플러그인처럼 붙일 수 있는 구조가 완성되었습니다.
2. **현재의 한계점 (반드시 해결할 Gap):** 현재 EMS 화면에 흐르는 트래픽 수치와 패킷 덤프는 시뮬레이션 엔진(`app.py`)이 생성하는 가상 데이터이며, `bpf/`와 `ips-core/`의 실제 패킷 처리 엔진과 아직 IPC/gRPC로 연결되지 않았습니다. 이 엔진을 실제 패킷을 읽고 차단하도록 완성하는 작업은 **개발 3단계**(`v2.3.0`)에서 진행합니다. 지금은 로그와 자산 관리를 진행하고 있습니다 (6장 참고).

---

## 4. 1단계(Pre-FW IDS/IPS 실전 완성) $\rightarrow$ 6단계(최종 사용자 방어막) 순차 구축 종합계획

> 아래 순서는 2026-11-29 기준의 설계입니다. 실제 개발 순서는 6장을 따릅니다.

전사 보안 체계를 무리 없이 완성하기 위해, 핵심 코어 기술을 재사용하며 바깥쪽(1차 방어선)에서 안쪽(최종 사용자 단말)으로 방어막을 좁혀 들어가는 **6단계(Stage-Gate) 순차 구축 계획**을 수립합니다.

---

### 🚀 [Stage 1] 1차 방어선 Pre-Firewall S/W IDS/IPS 실전 엔진 완성 (시뮬레이션 $\rightarrow$ 실패킷 처리 전환)
> **목표:** 현재 스켈레톤 상태인 `bpf/` + `ips-core/`를 실제 리눅스(Linux Kernel 6.x / WSL2 또는 Docker 테스트베드)에서 실제 네트워크 패킷을 인라인 캡처·분석·차단하고 `ems-server`에 실시간 스트리밍하는 상용급 1차 방어선으로 완성합니다.

* **세부 개발 과제:**
  1. **실제 패킷 입출력 바인딩 (`ips-core/src/dataplane`):** Linux `AF_XDP` 소켓(또는 호환 모드용 `libpcap`/`AF_PACKET` 폴백 지원)을 연결하여 실제 NIC로 유입되는 Ethernet/IPv4/IPv6/TCP/UDP 패킷 프레임을 Zero-copy로 수신·전달.
  2. **Target-OS TCP 재조합 및 Rust L7 파서 구현:** `nom` 파서 기반으로 HTTP/1.1, HTTP/2, DNS, TLS Client Hello(**실제 JA3/JA4 해시 추출기**)를 파싱하고 URL/Unicode/Base64 다중 디코딩 정규화기 완성.
  3. **실시간 PCAP 타임머신 & 센서-EMS gRPC 스트리밍:** 시뮬레이션 수치가 아닌 실제 엔진이 처리한 초당 패킷 수(PPS/BPS), 코어별 CPU 점유율, 실제 차단 패킷의 원시 바이트(Hex)를 `ems-server`로 실시간 전송.
  4. **컨테이너 기반 실전 공격/방어 테스트베드 구축 (`docker-compose`):** `[공격자 컨테이너(hping3/curl/sqlmap)]` $\leftrightarrow$ `[Pre-FW IPS 컨테이너]` $\leftrightarrow$ `[방화벽 컨테이너]` $\leftrightarrow$ `[타겟 웹서버]` 가상 토폴로지를 구성하여 실제 공격 차단 시연.
* **완료 검증 기준 (Exit Gate):** 실제 `curl` Log4Shell 공격 패킷 전송 시 IPS가 인라인 차단(`DROP`)하고 0.5초 이내에 EMS 대시보드에 실제 패킷 Hex 덤프와 경보가 표시될 것.

---

### 🔥 [Stage 2] 2차 방어선 경계 방화벽(NGFW)·라우터(BGP Flowspec)·SSL 가시성 자동 연동 구축
> **목표:** 1차 방어선(IPS)과 2차 방어선(방화벽/라우터)을 하나의 능동형 경계 방어 블록으로 통합하여 방화벽 생존성 100%를 보장합니다.

* **세부 개발 과제:**
  1. **BGP Flowspec 스피커 내장 (`GoBGP` 연동):** 대규모 볼륨 공격 탐지 시 상위 라우터(FRRouting / Cisco / Juniper)에 자동으로 Flowspec Rate-limit / Blackhole 라우팅 정책 전파.
  2. **다종 방화벽 동적 차단 어댑터 (NGFW Connector):** 오픈소스 방화벽(`nftables` / `OPNsense` / `pfSense`) 및 상용 NGFW(Palo Alto, Fortinet, 국산 방화벽 REST API)에 확정 위협 IP 및 세션 종료 명령을 동기화하는 플러그인 구현.
  3. **SSL/TLS 복호화 미러링(ICAP / Decrypted TAP) 수신기:** 인바운드 리버스 프록시 또는 SSL 가시성 장비가 복호화한 평문 HTTP 패킷을 IPS Tier 2 엔진으로 인입받아 암호화 은닉 공격까지 완벽 차단.
* **완료 검증 기준 (Exit Gate):** SYN Flood 공격 주입 시 방화벽 컨테이너의 conntrack 세션 테이블 증가율 1% 미만 유지 확인.

---

### 🕸️ [Stage 3] 3차 방어선 내부망 동-서(East-West) NDR 및 마이크로 세그멘테이션 확장
> **목표:** 외곽 방어를 우회하거나 내부자 단말을 통해 유입된 위협이 내부 서버망으로 확산(Lateral Movement)하는 것을 차단합니다.

* **세부 개발 과제:**
  1. **IPS 코어 엔진의 NDR 센서 모드 확장:** Stage 1에서 만든 동일한 `ips-core` 바이너리를 내부 코어 스위치의 SPAN/TAP 미러링 포트에 연결하여 내부 프로토콜(**SMB, RDP, Kerberos, LDAP, SSH, 데이터베이스 프로토콜**) 정밀 감시.
  2. **내부 측면 이동 전용 AI 행위 탐지 모델 탑재:** 평소 통신하지 않던 내부 IP 간 포트 스캐닝, Pass-the-Hash, 비정상 대용량 내부 덤프 전송(데이터 수집 단계)을 ONNX 이상징후 모델로 탐지.
  3. **스위치/SDN 연동 격리:** 감염 의심 내부 호스트 발견 시 L2/L3 스위치(SNMP/NETCONF/802.1X)와 연동하여 해당 포트를 격리 VLAN(Quarantine VLAN)으로 즉시 이동.

---

### ☁️ [Stage 4] 4차 방어선 서버·클라우드 워크로드 보호(eBPF CWPP) 및 API 보안 게이트웨이 구축
> **목표:** 보호 대상인 DMZ/내부 핵심 서버와 쿠버네티스 컨테이너 워크로드 자체에 자가 방어막을 씌우고, 1차 IPS와 실시간 자산 컨텍스트를 자동 동기화합니다.

* **세부 개발 과제:**
  1. **경량 eBPF 서버 보안 에이전트 (`cwpp-agent` 개발):** Stage 1의 eBPF 기술을 서버 커널의 `Tracepoint / LSM (Linux Security Module) / kprobe`로 확장. 웹서버(`nginx`/`java`) 프로세스가 비정상 쉘(`/bin/sh`, `bash`, `curl`)을 실행(Webshell/RCE 실행 성공 징후)하는 순간 커널 레벨에서 즉시 `EPERM` 차단.
  2. **실시간 자동 CMDB 디스커버리 연동:** `cwpp-agent`가 서버의 OS 버전, 실행 중인 리스닝 포트, 로드된 라이브러리(예: `log4j-core-2.14.jar`) 목록을 실시간 수집하여 EMS의 `protected_assets` DB를 자동 갱신 $\rightarrow$ **수동 입력 없이도 1차 Pre-FW IPS의 오탐 보정 정확도 100% 달성.**
  3. **API Security & WAF 통합:** OpenAPI 스키마 검증을 통해 비인가 파라미터 변조 및 과도한 API 스크래핑(BOLA/Broken Auth) 차단.

---

### 🔐 [Stage 5] 5차 방어선 신원 기반 제로트러스트(ZTNA/IAM) 및 핵심 데이터 방어막(DB/DLP) 구축
> **목표:** "내부망에 있다고 해서 신뢰하지 않는다(Never Trust, Always Verify)"는 제로트러스트 원칙을 적용하여 사용자·단말·애플리케이션 간 최소 권한 접근 통제를 완성합니다.

* **세부 개발 과제:**
  1. **지속적 위험도 기반 접근제어 (Continuous Adaptive Trust):** 1차 IPS, 3차 NDR, 6차 단말 에이전트에서 산출한 사용자/단말의 실시간 위험 점수(`Threat Score`)를 IAM/ZTNA 게이트웨이와 연동. 위험 점수 상승 시 진행 중인 업무 세션에 즉각 MFA 재인증을 요구하거나 접근 권한 차단.
  2. **데이터 유출 방지(Network/Endpoint DLP) 및 DB 접근 통제 연동:** 대외비 문서 패턴, 개인정보(주민번호/계좌번호 등 정규식 + 문맥 분석)가 외부 클라우드 스토리지나 비인가 채널로 전송될 때 인라인 차단 및 KCMVP 암호화 감사 기록.

---

### 🛡️ [Stage 6] 최종 목적지: 최종 사용자(End-User) 통합 방어막(Endpoint Shield) 구축
> **목표:** 보안의 가장 취약한 고리인 **최종 사용자(임직원 PC, 노트북, 원격 근무 단말)** 단계에서 악성코드 유입·실행·유출을 방어하고, 외곽 1차 방어선(Pre-FW IPS)과 실시간 양방향 면역 체계를 완성합니다.

* **최종 사용자 방어막 4대 핵심 구성 요소:**
  1. **경량 크로스플랫폼 엔드포인트 방어 에이전트 (`Endpoint Shield / EDR Lite`):**
     * **Windows(ETW + Minifilter 드라이버) 및 macOS(EndpointSecurity) / Linux(eBPF) 지원.**
     * 문서 프로그램(Word/HWP/PDF/Excel)이 파워쉘(`powershell.exe`), 스크립트 엔진(`wscript`, `mshta`)을 자식 프로세스로 생성하거나, 랜섬웨어가 대량 파일 암호화(Canary 파일 변조)를 시도하는 순간 프로세스를 즉시 동결(Suspend/Kill)하고 원본 파일을 자동 복원.
  2. **단말 DNS 싱크홀 & 로컬 마이크로 방화벽:**
     * 재택근무나 출장 등 사내 1차 방어선(Pre-FW IPS) 밖으로 나간 노트북에서도 동일한 CTI/JA4/DGA 차단 정책이 작동하도록 단말 내부에 로컬 패킷/DNS 필터 탑재.
  3. **사용자 클릭 단계 사전 격리 (이메일 SEG & 브라우저 원격 격리 RBI 연동):**
     * 외부에서 수신된 이메일 내 의심 URL이나 미검증 웹사이트 접속 시, 사용자 PC 브라우저에서 직접 렌더링하지 않고 격리된 샌드박스 컨테이너를 통해 안전한 화면 스트림만 전달하여 브라우저 제로데이 감염을 원천 차단.
  4. **단말 보안 태세 검증기 (Device Posture Check) & 1차 IPS 초고속 역연동 (Closed-Loop Immunity):**
     * OS 보안 패치 미적용, 화면보호기 해제, 비인가 USB 마운트 감지 시 사내망(ZTNA) 진입 차단.
     * **[핵심 시너지 — 6차 단말 $\leftrightarrow$ 1차 IPS 역연동]** 만약 한 명의 사용자 PC에서 신종 스피어피싱 악성코드가 실행되어 외부 미지의 IP(`X.X.X.X`)로 접속을 시도하다가 EDR 행위 탐지에 걸리면, **단말 에이전트 $\rightarrow$ SOC SOAR $\rightarrow$ 1차 방어선 Pre-FW IPS(`blacklist_map` eBPF LPM Trie)까지 5ms 이내에 자동 전파**되어, 전사 수천 대의 다른 PC와 서버는 해당 C2 서버와 패킷 한 개도 주고받지 못하도록 즉시 집단 면역(Herd Immunity)이 형성됩니다.

---

## 5. 위협 시나리오별 종단간 연쇄 방어(End-to-End Kill-Chain Defense) 작동 예시

전체 1~6단계가 모두 구축되었을 때 복합 침투 공격이 단계별로 어떻게 저지되는지 보여주는 종합 방어 시나리오입니다.

| 공격자의 침투 단계 (Cyber Kill Chain) | 작동하는 방어선 | 수행되는 자동화 방어 및 계층 간 연동 동작 |
| :--- | :--- | :--- |
| **1. 대규모 연막 DDoS 및 취약점 스캐닝** | **1차 방어선**<br>*(Pre-FW S/W IDS/IPS)* | Tier 1 `xdp_pre_filter.bpf.c`가 초당 수천만 개의 SYN Flood와 스캐닝 패킷을 18ns 내에 소멸시켜 후단 방화벽 세션 보호 + 상위 라우터에 BGP Flowspec 전송. |
| **2. 공개 웹서버 대상 다중 난독화 RCE 시도** | **1차 IPS + 4차 CWPP** | 1차 IPS의 Tier 2 Rust DPI가 인코딩을 해제하고 `cwpp-agent`가 동기화한 서버 스택(Java/Spring)과 대조해 즉시 `DROP`. 설령 제로데이 변종이 통과하더라도 4차 서버 `eBPF CWPP`가 웹서버의 비인가 쉘 실행을 커널에서 차단. |
| **3. 임직원 대상 스피어피싱 메일 유입 및 클릭** | **6차 사용자 방어막**<br>*(SEG / RBI / EDR)* | 이메일 보안 게이트웨이와 웹 격리(RBI)가 1차 필터링. 사용자가 암호 걸린 압축파일을 직접 풀어 악성코드를 실행하더라도 6차 `Endpoint Shield(EDR)`가 메모리 인젝션 행위를 감지해 프로세스 즉시 종료 및 단말 네트워크 격리. |
| **4. 감염 단말의 암호화 C2 비콘 통신 및 내부 확산 시도** | **6차 EDR $\rightarrow$ SOAR $\rightarrow$ 3차 NDR & 1차 IPS** | ① 3차 내부망 `NDR`이 비정상 SMB 스캐닝을 감지해 코어 스위치 포트 격리.<br>② 1차 외곽 IPS의 `JA4 + ONNX AI`가 TLS 1.3 비콘 주기를 포착해 `TCP RST` 차단 및 **Tier-0 eBPF 맵에 C2 IP 영구 등록(전사 집단 면역 완성)**.<br>③ 모든 전후 패킷(PCAP 타임머신)과 단말 프로세스 트리가 통합 EMS 타임라인에 단일 사고 티켓으로 자동 병합됨. |

---

## 6. 중장기 마일스톤 및 버전 릴리스 로드맵 (`v1.x` $\rightarrow$ `v3.0`)

향후 레포지토리(`pre-fw-ips` $\rightarrow$ 전사 통합 보안 플랫폼으로 확장)의 단계별 개발 및 문서 버전화 계획입니다.

**2026-12-25에 개발 순서를 바꿨습니다.** 실제 침해사고의 원인에 맞춰 로그와 자산 관리부터 시작합니다. 이유와 단계별 통과 기준은 [보고서 08](08_Integrated_Security_Development_Plan.md)에 있습니다.

| 목표 버전 | 개발 단계 | 핵심 결과물 | 관련 방어선 | 기간 |
| :--- | :--- | :--- | :--- | :---: |
| `v1.0.0 ~ v1.1.1` | 설계와 프로토타입 | 설계 문서, XDP · Rust 뼈대, 관제 서버와 화면 | 1차, 관제 | 완료 |
| **`v2.1.0`** (진행 중) | **1단계. 기록과 자산** | 통합 로그 보관소, 자산 · 취약점 목록, 격리된 시험 환경 | 관제, 4차 | 1~3개월 |
| `v2.2.0` | 2단계. 계정과 유출 탐지 | 비밀키 검색, 이상 로그인과 API 대량 조회 탐지, 미끼 계정 | 4차, 5차 | 4~7개월 |
| `v2.3.0` | 3단계. 서버와 네트워크 센서 | 서버 센서, 실제 패킷을 처리하는 IPS 엔진 | 1차, 3차, 4차 | 7~11개월 |
| `v2.4.0` | 4단계. AI 분석과 자동 대응 | AI 분석 보조, 승인 절차, 신고 자료 생성 | 관제 | 10~14개월 |
| `v3.0.0` | 5단계. 실증과 인증 준비 | 시범 운영, 외부 모의해킹, 인증 준비 자료 | 전체 | 15~18개월 |
| 병행 | 백신 에이전트 | 서버와 PC용 백신 ([보고서 09](09_Endpoint_Antivirus_Feature_Specification.md)) | 4차, 6차 | 첫 버전 동작 |
| 미정 | 후속 검토 | 방화벽 · BGP 자동 연동(2차), ZTNA 정책 집행(5차) | 2차, 5차 | 18개월 이후 |

`v2.0.0`은 이미 문서 버전으로 배포됐으므로 새 개발은 `v2.1.0`부터 번호를 붙입니다.

<details>
<summary>이전 계획 보기 (2026-11-29 작성, 더 이상 따르지 않음)</summary>

| 목표 릴리스 버전 | 구축 대상 단계 | 핵심 개발 산출물 | 목표 기간 |
| :--- | :--- | :--- | :---: |
| **`v1.0.0 ~ v1.1.1`**<br>*(완료)* | **전사 설계 & 1단계 프로토타입 + SOC EMS MVP** | - 3-Tier IPS 설계서, DB/API 명세서, C(XDP)/Rust(RCU) 스켈레톤<br>- FastAPI + SQLite3(KCMVP 감사체인) 백엔드 및 실물 장비 SVG 관제 콘솔 | **완료 (현재)** |
| **`v1.5.0`**<br>*(차기 즉시 착수)* | **[Stage 1 완성] 실패킷 처리 S/W IDS/IPS & Docker 실전 테스트베드** | - 실제 Linux NIC 패킷 캡처(`AF_XDP`/`libpcap`), TCP 재조합, HTTP/TLS(JA4) 파서 본구현<br>- 실제 시그니처 매칭 및 PCAP 파일 업로드/실시간 스트리밍 연동 (더미 데이터 탈피) | **M+1 ~ M+3** |
| **`v2.0.0`** | **[Stage 2 & 3] NGFW/BGP 자동 연동 & 내부망 NDR 센서 확장** | - GoBGP Flowspec 연동 데몬, 방화벽(`nftables`/OPNsense) 동적 차단 커넥터<br>- 내부망 SMB/RDP/DNS 이상징후 ONNX 추론 모듈 탑재 | **M+4 ~ M+7** |
| **`v3.0.0`** | **[Stage 4 & 5] 서버 eBPF CWPP 에이전트 & ZTNA 위험도 연동** | - 리눅스 서버/컨테이너용 경량 `cwpp-agent` (프로세스/파일 변조 차단 + 자동 CMDB 수집)<br>- ZTNA/IAM 동적 세션 통제 API 연동 | **M+8 ~ M+12** |
| **`v4.0.0`** | **[Stage 6 완성] 최종 사용자 방어막(`Endpoint Shield`) & 통합 XDR 완성** | - Windows/macOS/Linux 사용자 단말 경량 EDR·로컬 DNS 싱크홀·포스처 에이전트<br>- `[6차 단말 ⇄ SOAR ⇄ 1차 Pre-FW IPS]` 5ms 자율 방어(XDR Closed-Loop) 및 보안인증(CC/보안기능확인서) 획득 | **M+13 ~ M+18** |

</details>

---

## 7. 결론 및 직후 실행 권고안 (Immediate Next Actions)

현재 우리는 전체 6단계 다계층 방어 체계 중 **가장 기술적 난이도가 높고 후단 장비들의 생존을 좌우하는 '1차 방어선(Pre-Firewall S/W IDS/IPS)'의 아키텍처와 통합 관제 컨트롤 플레인(`ems-server`) 구축을 성공적으로 마친 상태(`v1.1.1`)**입니다.

지금은 **1단계 기록과 자산**(`v2.1.0`)을 진행하고 있습니다. 로그 보관소와 자산 목록은 만들었습니다([보고서 12](12_Log_Vault_and_Asset_Inventory.md)).

1. **통합 로그 보관소:** 원본 서버와 분리해 1년 이상 보관하고, 기록이 바뀌면 알 수 있게 만듭니다.
2. **자산 · 취약점 목록:** 서버와 소프트웨어를 자동으로 수집하고, 목록에 없는 서버를 찾습니다.

이전에 1순위로 권고했던 실제 패킷 분석 엔진은 3단계(`v2.3.0`)에서 완성합니다. 2순위였던 사용자 단말 에이전트는 백신부터 앞당겨 시작했습니다 ([보고서 09](09_Endpoint_Antivirus_Feature_Specification.md)). 처음 90일의 세부 일정은 [보고서 08](08_Integrated_Security_Development_Plan.md)의 6.1장을 따릅니다.
