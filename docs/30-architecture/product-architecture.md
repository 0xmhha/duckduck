# DuckDuck 프러덕트 아키텍처 문서 (Master Product Architecture)

- 문서 유형: 마스터 프러덕트 아키텍처 정본 (`docs/30-architecture/product-architecture.md`)
- 대상 프로젝트: **DuckDuck** (`https://github.com/0xmhha/duckduck.git`)
- 기준 시점: 2026-12-14 (Phase 0~3 마감 및 `OD-163`~`OD-172` 방향 재정렬 반영)
- 기술 스택: 서버 Go (`go 1.26+`, 단일 바이너리 6역할), 웹 UI TypeScript + React 19 + Vite (`npm`), 데이터베이스 PostgreSQL 17+(기준 18), 격리 런타임 gVisor(`runsc` systrap) 기본
- 기반 정본 문서: `project-brief.md`, `decisions.md`(`OD-01`~`OD-172`), `licensing.md`, `architecture.md`, `data-model.md`, `physical-schema.md`, `data-protection.md`, `dependency-policy.md`, `ux-concept.md`, `design-tokens.md`, `adr/ADR-001`~`ADR-049`(45종)

---

## 1. 아키텍처 비전, 설계 원칙 및 7대 핵심 보안 불변식

### 1.1 제품 비전과 아키텍처 목표

DuckDuck은 비개발자를 포함한 누구나 목적에 따라 여러 개의 개인용 에이전트를 만들고 운영할 수 있는 오픈소스 SaaS 플랫폼이다(`R-01`, `R-02`, `R-16`). 만들어지는 에이전트는 사용자가 연결한 외부 계정으로 실제 일을 대신 수행하고, 사용자가 앱을 닫아도 오래 걸리는 작업과 조건 감시를 이어 가며, 확인이나 승인이 필요할 때 `"duck duck"` 알림으로 돌아와 보고한다(`R-05`, `R-18`, `R-19`, `OD-23`, `OD-26`).

DuckDuck이 기존 폐쇄형 개인 에이전트 제품과 구조적으로 다른 축은 네 가지다.

1. **목적별 다중 에이전트와 레고 블록 조립(`R-02`, `R-03`, `R-07`, `R-08`)**: 에이전트의 동작 흐름 위에 6종 블록(`trigger`, `knowledge`, `model`, `tool`, `guard`, `channel`)을 꽂고 우선순위를 조절해 조합 성능을 최적화한다(`R-04`).
2. **비개발자 Brain 버전 관리와 무재컴파일 즉시 반영(`R-09`, `R-10`)**: 에이전트의 뇌(Persona, Skill, Policy)를 양식 또는 텍스트로 수정하고 저장하면 재컴파일과 재시작 없이 다음 실행부터 즉시 반영하며, 모든 변경은 불변 내용 해시 버전으로 쌓는다.
3. **데이터 중심 민감정보 보호와 격리 실행(`R-13`, `R-14`, `R-17`)**: 데이터 등급(`D-C0`~`D-C4`)과 출처 표시(`Provenance`)를 스키마와 실행 경로의 1급 시민으로 두고, 에이전트와 분리된 가드·단일 출구 프록시·컨테이너 샌드박스로 민감정보 유출과 악성 도구 설치를 원천 차단한다.
4. **오픈소스·멀티 테넌트·이중 라이선스(`R-16`, `licensing.md`)**: 설계 초기부터 멀티 테넌트를 전제로 하되, 첫 배포는 KVM 없는 일반 Linux VM(x86_64, arm64) 한 대에 설치하는 셀프 호스팅으로 열고, 동일 바이너리를 수평 확장해 SaaS로 전환한다.

### 1.2 5대 핵심 설계 원칙

| 원칙 | 설계 의미 | 아키텍처 구현 |
|---|---|---|
| **DDD 경계와 변경 격리** | 기능 나열이 아니라 "바뀔 수 있는 결정"과 도메인 경계로 37개 구성 요소(`CP-01`~`CP-37`)를 분해한다 | 9개 Bounded Context, 자산당 단일 쓰기 주인, 역할 간 계약 패키지 + 호출 허용 표, `tools/archcheck` 정적 검사 |
| **데이터 처리 중심 보호(`R-17`)** | 기능보다 데이터 자산(`D-01`~`D-96`), 논리 모델(`E-01`~`E-119`), 물리 스키마(112 표)와 키 계층을 먼저 고정한다 | `D-C0`~`D-C4` 등급별 통제(`DP-01`~`DP-31`), 봉투 암호화 + `FORCE RLS` + AAD 3중 격리, `D-C3` 곁 값 분리(`E-118`) |
| **Fail-Closed 기본 차단** | 가드 장애, 증표 누락, 격리 런타임 부재, 문맥 미설정, 회수 목록 만료 시 무조건 실행을 막는다 | 가드 2초 초과 시 차단(`QA-02`), `FORCE RLS` 기본 거부, 격리 부재 시 컨테이너 Plugin 설치·실행 차단(`OD-65`) |
| **단일 출구와 최소 권한** | 외부 네트워크 연결과 평문 Secret 처리를 `egress` 한 역할로 집중하고 에이전트와 권한을 분리한다 | 6역할 프로세스·6 OS 사용자·12 DB 역할, 대리 Secret 주입(`ADR-014`), `guard` 전용 DB 분리(`ADR-015`) |
| **이중 라이선스 물리 분리** | 핵심 플랫폼은 `AGPL-3.0-only`(상용 판매 병행)로 보호하고, 플러그인 생태계 규격·SDK·클라이언트는 `Apache-2.0`으로 연다 | `spec/`, `sdk/`, `clients/` 별도 모듈·패키지 분리(`ADR-013`), 핵심 의존성 허용형 라이선스만 링크(`ADR-040`) |

### 1.3 7대 핵심 보안 불변식 (`OD-163`)

마일스톤 분할이나 로컬 개발 편의 기능을 도입하더라도 아래 7개 보안 불변식은 어떠한 환경에서도 타협하지 않는다.

| # | 보안 불변식 | 근거 결정 | 강제 메커니즘 |
|---|---|---|---|
| **INV-1** | **6역할 프로세스 경계와 F-828 서비스 신원 토큰** | `ADR-001`, `F-828`, `OD-154`, `OD-167` | 단일 Go 바이너리를 6개 별도 프로세스로 구동한다. 모든 내부 호출은 UDS/HTTPS 위에서 Ed25519 F-828 신원 토큰과 컴파일된 호출 허용 표를 검증한다. 격리 공간·브라우저·Plugin에는 신원을 발급하지 않는다. |
| **INV-2** | **`guard` DB 분리와 Ed25519 서명 GP-3/GP-4 판정 증표** | `ADR-015`, `OD-154`, `OD-156`, `QA-02`, `QA-20` | `guard`만 가드 논리 DB(`GUARD_DB`)에 접속하며 Run 키를 유일하게 복호화한다. GP-3/GP-4 통과 시 요청 해시·Run·Step·만료(30초)를 묶어 Ed25519 서명 증표를 발급하고, 수신 측(`CP-09`, `CP-25`, `CP-27`)이 증표 없이 실행을 거부한다. |
| **INV-3** | **`egress` 단일 출구와 대리 Secret 주입** | `ADR-014`, `ADR-030`, `DP-08`, `DP-09`, `QA-11`, `QA-12` | 외부 키 관리(KMS)를 선택한 `keys`의 단 1개 예외(`OD-160`)를 제외하고 모든 외부 연결은 `egress`에서만 발생한다. 격리 공간과 실행기에는 대리 값만 두고 `egress`가 목적지 검증 직후 실제 Secret으로 치환한다. |
| **INV-4** | **`FORCE RLS` + 복합 테넌트 키 + AEAD AAD 3중 격리** | `ADR-010`, `ADR-021`, `ADR-025`, `ADR-026`, `ADR-036`, `QA-10` | 모든 workspace 범위 표는 `(workspace_id, id)` 복합 키와 `FORCE ROW LEVEL SECURITY`를 적용한다. `CP-05` 강제 거르기, DB `FORCE RLS`, AES-256-GCM AAD(`표·범위·workspace_id·id`)의 3겹으로 테넌트 혼입을 원천 봉쇄한다. |
| **INV-5** | **불변 내용 해시 Brain/Revision과 무캐시 바로 적용** | `ADR-007`, `ADR-022`, `DP-26`, `OD-10`, `QA-03` | Brain version과 Agent revision은 `jcs-nfc-sha256-v1` 내용 해시를 갖는 불변 레코드다. Run 접수 시마다 `live`/Pin 이름표를 캐시 없이 원본에서 읽어 지연 0으로 반영하되, 진행 중 Run은 시작 revision에 고정한다. |
| **INV-6** | **허용 목록 운영 로그와 암호문 해시 사슬 감사 로그** | `ADR-012`, `ADR-034`, `ADR-035`, `DP-13`~`DP-15`, `QA-17` | 운영 로그는 `CP-11` 단일 창구에서 필드 허용 목록과 workspace 로그용 키 HMAC만 남긴다. 감사 로그는 추가 전용 `audit_writer` 계정, 암호문 기반 해시 사슬, `keys` OS 사용자가 서명·기록하는 외부 사슬 끝 파일로 위변조를 100% 탐지한다. |
| **INV-7** | **`spec/`·`sdk/`·`clients/` Apache-2.0 물리 분리** | `ADR-013`, `ADR-040`, `ADR-041`, `licensing.md` | `Apache-2.0` 영역은 독립 `go.mod`/`package.json`으로 유지하며 `AGPL-3.0-only` 핵심 모듈을 1건도 import하지 않는다. `GOWORK=off`, `tsc --build`, `tools/archcheck`로 CI에서 자동 검증한다. |

### 1.4 설계 규모와 수직 마일스톤 로드맵 (`OD-163`, `OD-164`)

전체 명세는 9개 영역 251개 feature(P0 180, P1 62, P2 9), 37개 구성 요소(`CP-01`~`CP-37`), 96개 데이터 자산(`D-01`~`D-96`), 119개 논리 엔티티(`E-01`~`E-119`), 112개 물리 표, 9개 가드 위치(`GP-1`~`GP-9`), 10개 신뢰 경계(`TB-01`~`TB-10`), 22개 품질 속성 시나리오(`QA-01`~`QA-22`), 31개 데이터 보호 통제(`DP-01`~`DP-31`), 45개 ADR, 67개 보안 요구사항(`SR-01`~`SR-67`), 63개 위협(`TH-01`~`TH-63`)을 빈틈없이 덮는다.

구현은 단일 순환 의존 병목을 피하기 위해 세 단계 수직 마일스톤으로 진행한다(`OD-163`, `OD-164`).

| 마일스톤 | 범위와 목표 | 핵심 산출물 |
|---|---|---|
| **M0 (실동작 핵심 수직 스택)** | 7대 보안 불변식을 100% 유지하면서 끝단 간 동작·검증 가능한 핵심 제품 완성 (`OD-164` 승격 4종 `F-103`, `F-203`, `F-212`, `F-303` 및 보안 센터 `UX-S-08`, `OD-162` 보존 정리·삭제 장부 포함) | 6역할 UDS 바이너리, PostgreSQL 17+ `FORCE RLS`, 조립·Brain·9단계 실행·`guard`·`egress`·3단 `sandboxd`·Plugin/서명 카탈로그·지식/기억·감사 사슬·React 에르메스 오렌지 SPA(`UX-S-01`~`10`)·SSE·`"duck duck"` 앱 내 알림음 |
| **M1 (개발자 미리보기 완전판)** | 후보 B 165 P0 세부 항목 및 운영 자동화 완비 | TOTP 등록 UI, 키 회전 마법사 UI, Web Push(RFC 8291/8292) 앱 밖 전달, 자동 CycloneDX SBOM 및 라이선스 CI 파이프라인 |
| **M2 (R-19 확장 및 첫 공개)** | 외부 계정 브라우저 대행, 결제, 생태계 공개, 법무 게이트 완료 | `account_web` 브라우저 넘겨받기·화면 중계(`OD-24`, `OD-54`), 일회용 결제 토큰(`OD-31`, `L-04`/`L-05`/`L-07` 후), 외부 게시자 등록·사람 검토(`F-626`), 첫 공개 필수 P1 및 법무(`L-06`, `L-08`, `L-09`, `L-12`) |

---

## 2. DDD Bounded Context 맵과 37개 구성 요소(CP-01~CP-37) 분해

### 2.1 DDD Bounded Context 맵

DuckDuck은 9개 도메인 Bounded Context(`F-100`~`F-900`)와 횡단 기술 기반(`CP-05`, `CP-11`, `CP-37`)으로 도메인 모델을 격리한다. Context 간 통합은 다음 패턴으로 엄격히 제한한다.

- **Published Language (`spec/`, `Apache-2.0`)**: Plugin manifest 스키마, REST OpenAPI 정의, 감사·알림 이벤트 레지스트리(`spec/registries/`)를 공개 표준 계약으로 삼는다.
- **Anti-Corruption Layer (ACL)**: 외부 규격 변화(MCP 세션 모델 변경, LLM 제공자별 API 차이, OCI/gVisor/microVM 런타임 차이)는 `CP-27`(Plugin 호스트), `CP-09`(Model 연결 층), `CP-25`(격리 실행 관리) 어댑터 뒤에 숨긴다(`OD-13`, `ADR-004`~`ADR-006`).
- **Open Host Service (내부 API 계약 패키지)**: 프로세스 역할을 넘는 호출은 `internal/api/<target>/<kind>` 계약 패키지와 컴파일된 호출 허용 표로만 통한다.
- **Transactional Outbox (`E-112`)**: `engine` 실행 상태 변경과 실시간 스트림 전달 사이의 결합을 끊고 트랜잭션 원자성을 보장한다(`OD-162`, `ADR-008`).

```mermaid
flowchart LR
  subgraph UI["Client Context (Browser)"]
    CP01["CP-01 웹 앱 (React SPA)"]
  end

  subgraph CORE["core 역할 (Control Plane / Platform / UX / Catalog / Memory)"]
    subgraph BC_PLAT["플랫폼 기반 (F-800)"]
      CP02["CP-02 API 관문·SSE"]
      CP03["CP-03 계정·세션·재확인"]
      CP04["CP-04 workspace·역할"]
      CP08["CP-08 외부 연결 관리"]
      CP10["CP-10 감사 로그"]
      CP12["CP-12 사용량 계량"]
      CP13["CP-13 삭제·보존·내보내기"]
      CP14["CP-14 설치본 관리"]
    end
    subgraph BC_ASM["조립·Brain (F-100 / F-200)"]
      CP15["CP-15 agent·조립"]
      CP16["CP-16 revision·이름표"]
      CP17["CP-17 시험·비교"]
      CP18["CP-18 Brain 편집·버전"]
    end
    subgraph BC_MKT["마켓·검증 (F-600)"]
      CP28["CP-28 Plugin 설치·동의"]
      CP29["CP-29 마켓 목록·패키지"]
      CP30["CP-30 Verification"]
    end
    subgraph BC_NOTI["응답·알림·기억 (F-700 / F-900)"]
      CP32["CP-32 알림 전달"]
      CP33["CP-33 대화 기록"]
      CP34["CP-34 자료·색인"]
      CP35["CP-35 기억"]
    end
  end

  subgraph ENGINE["engine 역할 (Execution Plane / F-300 / F-200 / F-600 / F-900)"]
    CP20["CP-20 Trigger 접수·예약"]
    CP21["CP-21 Run 실행기"]
    CP22["CP-22 행동 판정·승인"]
    CP19["CP-19 Brain assembler"]
    CP36["CP-36 Context 묶기"]
    CP27["CP-27 Plugin 실행 호스트"]
  end

  subgraph GUARD["guard 역할 (Security Plane / F-400)"]
    CP23["CP-23 가드 판정 (GP-1~9)"]
    CP24["CP-24 가드 규칙·설정"]
  end

  subgraph SBX["sandboxd 역할 (Isolation Plane / F-500)"]
    CP25["CP-25 격리 실행 관리"]
  end

  subgraph EGRESS["egress 역할 (Single Egress Plane / F-500 / F-800)"]
    CP26["CP-26 Egress proxy (GP-5)"]
    CP09["CP-09 Model 연결 층 (GP-3)"]
  end

  subgraph KEYS["keys 역할 (Crypto and Secret Plane / F-800)"]
    CP06["CP-06 키·서비스 신원"]
    CP07["CP-07 비밀 보관소"]
  end

  subgraph SHARED["공용 기반 및 규격 라이브러리"]
    CP05["CP-05 데이터 접근 (6역할)"]
    CP11["CP-11 관측·로그 (6역할)"]
    CP37["CP-37 작업 대기열 (core·engine)"]
    CP31["CP-31 Plugin 규격 (Apache-2.0)"]
  end

  CP01 --> CP02
  CP02 --> CP20
  CP20 --> CP21
  CP21 --> CP19
  CP21 --> CP36
  CP21 --> CP23
  CP21 --> CP22
  CP21 --> CP27
  CP21 --> CP09
  CP27 --> CP25
  CP27 --> CP28
  CP27 --> CP26
  CP25 --> CP26
  CP26 --> CP23
  CP26 --> CP07
  CP09 --> CP07
  CP08 --> CP07
  CP29 --> CP26
  CP32 --> CP26
  CP23 -.->|"규칙 조회"| CP24
```

### 2.2 37개 구성 요소(CP-01~CP-37) 전체 분해 표

구성 요소는 "기능 묶음"이 아니라 **독립적으로 변경 가능한 기술·정책 결정**을 숨기는 단위로 나눈다. 모든 feature 251개는 정확히 하나의 CP에 귀속되며(중복 0건), 모든 데이터 자산 96개(`D-01`~`D-96`)는 정확히 하나의 쓰기 주인 CP를 갖는다.

| CP | 이름 | 도메인 영역 | 배치 역할 | 숨기는 핵심 결정 | 소유 자산 수 (대표 자산) | 지나는 GP / TB |
|---|---|---|---|---|---|---|
| **CP-01** | 웹 앱 | F-700 외 UI | 브라우저(`core` 배포) | 화면 구성, 안전한 렌더링(`F-706`), `"duck duck"` 재생, Service Worker | 0 | GP-7 / TB-01 |
| **CP-02** | API 관문과 실시간 전달 | F-700 / F-800 | `core` | REST API 버전, SSE 전달, 속도 제한, workspace 문맥 바인딩, Outbox(`E-112`) | 0 (운영 표 `E-112`) | GP-1, GP-7 / TB-01 |
| **CP-03** | 계정, 세션, 재확인 | F-800 | `core` | Argon2id 해시, MFA, 불투명 세션 토큰 수명, 5분 재확인 증표 | 4 (`D-01`, `D-02`, `D-76`, `D-78`) | GP-8 / TB-01 |
| **CP-04** | workspace와 역할 | F-800 | `core` | 4역할 권한 표, 초대 절차, workspace 자율 수준 상한 | 2 (`D-03`, `D-80`) | GP-8 / TB-01, TB-07 |
| **CP-05** | 데이터 접근 계층 | F-800 (기반) | 6역할 라이브러리 | DB 드라이버, 5문맥 `set_config`, `FORCE RLS`, 파일/객체 저장 경로, 필드 암호화 훅 | 0 | 없음 / TB-07 |
| **CP-06** | 키와 서비스 신원 | F-800 | `keys` | 키 계층·교체·폐기, Ed25519 F-828 신원 발급·취소, DEK/HMAC/서명 RPC | 4 (`D-24`, `D-84`, `D-92`, `D-95`) | 없음 / TB-07, TB-10 |
| **CP-07** | 비밀 보관소 | F-800 | `keys` | `D-C4` 암호화 보관(내장/외부 선택), 내주기 4조건 판정, 자격증명 지문 생성 | 3 (`D-14`, `D-87`, `D-88`) | GP-5 / TB-05, TB-06 |
| **CP-08** | 외부 연결 관리 | F-800 | `core` | 외부 서비스별 OAuth/API 연결 범위, 토큰 갱신, 연결 끊기·철회 흐름 | 4 (`D-81`, `D-89`, `D-90`, `D-91`) | GP-5 / TB-01, TB-05 |
| **CP-09** | Model 연결 층 | F-800 | `egress` | LLM 제공자별 어댑터, 120초 타임아웃·2회 재시도, GP-3 증표 검증 후 제공자 키 부착 | 1 (`D-85`) | GP-3 / TB-02 |
| **CP-10** | 감사 로그 | F-800 | `core` | 허용 필드 사건 기록, workspace/플랫폼 해시 사슬, 가명 풀이 표(`E-25`) 분리 | 2 (`D-19`, `D-77`) | GP-8 / TB-10 |
| **CP-11** | 관측 | F-400 / F-800 | 6역할 라이브러리 | 허용 목록 구조화 운영 로그(`F-439`), 로그용 키 HMAC 마스킹, Prometheus 지표 | 1 (`D-20`) | GP-8 / TB-10 |
| **CP-12** | 사용량 계량 | F-800 | `core` | 토큰·실행 집계, workspace 기간 한도 계산, SaaS 과금 자리(`D-23`) | 2 (`D-22`, `D-23`) | GP-8 / TB-07 |
| **CP-13** | 삭제, 보존, 내보내기 | F-800 | `core` | 삭제 조정자, 일일 보존 정리(`retention`), 파생 연쇄 삭제, 삭제 장부(`D-94`), 내보내기 | 3 (`D-83`, `D-86`, `D-94`) | GP-8 / TB-07, TB-10 |
| **CP-14** | 설치본 관리 | F-800 | `core` | 초기 설정 마법사(`F-824`), 접속 비밀 파일(`D-96`), 플랫폼 제공자 키, 운영자 허락 | 3 (`D-79`, `D-82`, `D-96`) | GP-8 / TB-01, TB-10 |
| **CP-15** | agent와 조립 | F-100 | `core` | Block-Slot 짝 표(`D-33`), 조립 작업 사본, 검증, agent 상태, Trigger 설정 | 7 (`D-04`, `D-26`~`D-28`, `D-31`~`D-33`) | GP-9 / TB-01 |
| **CP-16** | revision과 이름표 | F-100 | `core` | 불변 Agent revision, 내용 해시, `live`/`latest`/`candidate` 이름표, Pin, 되돌리기 | 2 (`D-06`, `D-29`) | 없음 / TB-01 |
| **CP-17** | 시험과 비교 | F-100 / F-200 | `core` | 시험 실행 편성, 블라인드 A/B 비교 묶음, 규칙·모델 채점 | 4 (`D-30`, `D-35`~`D-37`) | GP-3~8 / TB-03 |
| **CP-18** | Brain 편집과 버전 | F-200 | `core` | Brain 양식·텍스트 편집, 불변 버전(`jcs-nfc-sha256-v1`), 구조적 완화 판정(`F-215`), workspace 정책 버전 | 5 (`D-05`, `D-34`, `D-38`~`D-40`) | GP-9 / TB-01 |
| **CP-19** | Brain assembler | F-200 | `engine` | 7층 지침 우선순위 조립, 행동 규칙 묶음 직렬화, 재료 해시 캐시(`D-41`) | 2 (`D-41`, `D-42`) | GP-3 / TB-02 |
| **CP-20** | Trigger 접수와 예약 | F-300 | `engine` | Trigger 종류별 멱등 접수 키, 60초 흩뜨리기 예약 시계, 감시 상한, 접수 관문 | 2 (`D-43`, `D-44`) | GP-1 / TB-01, TB-09 |
| **CP-21** | Run 실행기 | F-300 / F-400 | `engine` | 9단계 상태 기계, 고정 가드 호출(`F-401`), 체크포인트(`D-45`), 실행기 임대, Model 장애 전환, 멱등 키 | 7 (`D-08`, `D-09`, `D-45`~`D-48`, `D-51`) | GP-3,4,6,7,8 / TB-02,03,06 |
| **CP-22** | 행동 판정과 승인 | F-300 | `engine` | 3단계 위험 등급·L0~L3 자율 판정, 4단계 승인 범위, 인자 지문 대조, 차단 뒤 선택 | 5 (`D-18`, `D-49`, `D-50`, `D-52`, `D-93`) | GP-4, GP-7 / TB-01, TB-03 |
| **CP-23** | 가드 판정 | F-400 | `guard` | 규칙·모델 탐지기, 정규화, 가명 처리(`D-53`), 누적 반출 검사(`D-55`), Ed25519 증표 서명 | 3 (`D-53`, `D-54`, `D-55`) | GP-1~9 전부 / TB-02,03,05,07 |
| **CP-24** | 가드 규칙과 설정 | F-400 | `guard` | 서명된 규칙·안전 정책 판, 4겹 허용 목록 계산, 예외 항목 관리, 오탐 신고 접수 | 3 (`D-25`, `D-56`, `D-57`) | GP-1~9 규칙 / TB-01 |
| **CP-25** | 격리 실행 관리 | F-500 | `sandboxd` | 3단 `SandboxRuntime`(gVisor/강화 Docker/`no_isolation`), profile, 반출 통로 검사, 격리 확인(`D-63`) | 7 (`D-10`, `D-21`, `D-59`~`D-63`) | GP-5,6,7 / TB-04, TB-06 |
| **CP-26** | Egress proxy | F-500 | `egress` | HTTP CONNECT·맡긴 요청 입구, DNS 검증·6종 SSRF 차단, 대리 값→실제 Secret 치환, 웹훅 서명 확인 | 1 (`D-58`) | GP-5 / TB-05, TB-06 |
| **CP-27** | Plugin 실행 호스트 | F-600 | `engine` | 4종 실행 방식 어댑터(`declarative`, `container` MCP stdio, `remote_mcp`, `wasm`), `F-610` 직전 확인, Plugin 저장 영역 | 1 (`D-71`) | GP-4, GP-6 / TB-04 |
| **CP-28** | Plugin 설치와 동의 | F-600 | `core` | workspace 설치, agent별 권한 동의(`D-65`), 버전 고정, 회수 집행, `CP-27` 확인 응답 | 2 (`D-64`, `D-65`) | GP-8 / TB-04, TB-08 |
| **CP-29** | 마켓 목록과 패키지 저장 | F-600 | `core` | Ed25519 카탈로그 검증, 5분 회수 목록 갱신, digest 패키지 저장, 로컬 평가(`E-90`) | 4 (`D-15`, `D-16`, `D-69`, `D-72`) | GP-5, GP-9 / TB-05, TB-08 |
| **CP-30** | Verification | F-600 | `core` + 마켓 도구 | 정적 검사(`F-623`·SBOM), 글 검사(`F-624` GP-9), 동적 검사(`F-625`), 보고서(`E-87`), 사칭 방지 | 4 (`D-66`~`D-68`, `D-70`) + `E-87` | GP-9 / TB-06, TB-08 |
| **CP-31** | Plugin 규격 | F-600 | `spec/`·`sdk/` 라이브러리 | manifest JSON Schema, 규격 버전, 검증기(`Apache-2.0`) | 0 | 없음 / TB-08 |
| **CP-32** | 알림 전달 | F-700 | `core` | Web Push 암호화(RFC 8291), 메일·메신저 전달, 중요도·빈도 상한·방해 금지 | 4 (`D-17`, `D-73`~`D-75`) | GP-7 / TB-01, TB-09 |
| **CP-33** | 대화 기록 | F-700 | `core` | 대화 메시지 영속화, 삭제, `D-C3` 자리표시자 연계 | 1 (`D-07`) | GP-7, GP-8 / TB-01 |
| **CP-34** | 자료와 색인 | F-900 | `core` | 문서 분할, 임베딩(GP-3), `VectorIndex` 색인, 권한 필터링, 즉시 물리 삭제(`OD-131`) | 2 (`D-12`, `D-13`) | GP-1,2,3,9 / TB-02, TB-07 |
| **CP-35** | 기억 | F-900 | `core` | 자동 기억 저장 검사(`F-907`), 만료 정책(`OD-67`), 대화로 잊기(`F-913`), 제3자 개인정보 분류(`OD-66`) | 1 (`D-11`) | GP-2,3,8 / TB-02, TB-07 |
| **CP-36** | Context 묶기 | F-900 | `engine` | 토큰 예산 배분, Slot Priority 해석, 기억·자료 참고 전용 경계(`OD-37`), 조각별 GP-2 호출 | 0 | GP-2 / TB-07 |
| **CP-37** | 작업 대기열과 시계 | 기반 | `core`·`engine` 라이브러리 | PostgreSQL `SKIP LOCKED` 대기열(`E-111`, `E-119`), 실행기 임대 갱신, 예약·기한 깨우기 | 0 (운영 표 `E-111`, `E-119`) | 없음 / 없음 |

### 2.3 구성 요소 경계 4대 규칙과 통제된 예외

1. **단일 귀속**: 251개 feature 각각은 정확히 하나의 CP에만 속한다.
2. **단일 쓰기 주인**: 다른 구성 요소의 표를 직접 쓰지 않으며, 같은 역할이면 공개 Go 함수로, 다른 역할이면 내부 API 계약으로 요청한다.
   - **엔티티 주인 예외 (`ADR-016`)**: `D-21`의 주인은 `CP-25`이나, 마켓 운영 범위인 Verification report(`E-87`)의 주인은 `CP-30`으로 분리해 `sandboxd`에 마켓 표 쓰기 권한을 주지 않는다.
   - **Outbox 원자 쓰기 예외 (`OD-162`)**: `ops.realtime_event`(`E-112`)의 주인은 `CP-02`이나, Run 상태 전이와 실시간 사건 기록의 트랜잭션 원자성을 보장하기 위해 `engine`의 `CP-21`이 `internal/lib/` 아래 `CP-02`의 outbox 덧붙이기 패키지로만 `INSERT`한다(`dependency-policy.md` 7.4절 규칙 10).
3. **운영 표 분리 (`ADR-016`, `OD-160`)**: 새 업무 내용을 생성하지 않는 작업 표(`E-111`, `E-119`)와 실시간 사건 Outbox(`E-112`)는 데이터 자산 목록 밖의 운영 표로 두되, 동일한 `FORCE RLS`·보존 기한·삭제 조정자·`D-C3` 비적재 규칙을 강제한다.
4. **표 직접 조회 금지**: 역할 간 표 공유를 금지하며, DB 권한과 `tools/archcheck`로 이중 검증한다.

---

## 3. 6역할 프로세스 분리 토폴로지, F-828 상호 인증 및 로컬 개발 런처

### 3.1 단일 바이너리 6역할 분리 (`ADR-001`)

DuckDuck 서버는 단일 Go 바이너리(`cmd/duckduck`)로 빌드하되, 실행 시 `--role=<role>` 인자로 역할을 선택해 반드시 6개 독립 프로세스로 구동한다. 역할을 한 프로세스에 합치는 모놀리스 실행 모드는 두지 않는다(`ADR-001` 결정 5).

| 역할 | 포함 구성 요소 | OS 사용자(운영) | DB 접속 및 계정 | 바깥 네트워크 연결 | 핵심 격리 목적 |
|---|---|---|---|---|---|
| **`core`** | `CP-02`~`04`, `08`, `10`, `12`~`18`, `28`~`30`, `32`~`35` + SPA 정적 파일 + 공용(`CP-05`, `11`, `37`) | `duckduck-core` | `MAIN_DB` (`migrator`, `core`, `queue_picker`, `audit_writer`, `pseudonym_reader`, `retention`) | **금지** (모두 `egress` 경유) | 외부 HTTP/SSE 진입점과 관리 API를 실행기·비밀·격리 런타임에서 분리 |
| **`engine`** | `CP-19`~`22`, `27`, `36` + 공용(`CP-05`, `11`, `37`) | `duckduck-engine` | `MAIN_DB` (`engine`, `queue_picker`) | **금지** | LLM 출력을 다루는 실행기가 가드 DB, 비밀 원문, 외부망에 직접 닿지 못하게 차단 |
| **`guard`** | `CP-23`, `CP-24` + 공용(`CP-05`, `11`) | `duckduck-guard` | `GUARD_DB` (`guard_migrator`, `guard`) | **금지** (규칙 묶음도 `egress` 경유) | 에이전트와 분리된 독립 감독자(`OD-27`). `D-53`/`D-55`와 Run 키 복호화를 독점 |
| **`egress`** | `CP-09`, `CP-26` + 공용(`CP-05`, `11`) | `duckduck-egress` | `MAIN_DB` (`egress`) | **허용 (단일 출구)** | 모든 외부 HTTP/DNS/Model/웹훅 서명 검증과 평문 Secret 주입을 단일 OS 사용자로 국한 |
| **`sandboxd`** | `CP-25` + 공용(`CP-05`, `11`) | `duckduck-sandboxd` | `MAIN_DB` (`sandboxd`) | **금지** (로컬 컨테이너 런타임 소켓만) | 컨테이너/gVisor 제어 권한을 격리하고, 내부 컨테이너는 `egress` 프록시로만 통신 |
| **`keys`** | `CP-06`, `CP-07` + 공용(`CP-05`, `11`) | `duckduck-keys` | `MAIN_DB` (`keys`, `secret` 스키마 전용) + 독립 키 저장소 | **금지** (단, 외부 KMS 선택 시 설정 주소 1개만 예외, `OD-160`) | 플랫폼 주 키, `D-84`/`D-95` 키 계층, `D-C4` 시크릿 원문을 프로세스 수준으로 봉쇄 |

### 3.2 UDS / HTTPS 전송 계층과 F-828 상호 인증

- **전송 계층**: 셀프 호스팅(및 로컬 개발)에서는 호스트 내부 Unix 도메인 소켓(UDS, 소켓 파일 권한 제한)을 사용해 추가 TCP 포트 노출을 없앤다. SaaS 다중 노드 환경에서는 내부망 HTTPS(mTLS/서버 인증서 검증)로 전환한다.
- **F-828 서비스 신원 토큰**: 6개 서버 역할은 기동 시 `keys`(RPC #13)로부터 약 1시간 수명의 Ed25519 서명 서비스 신원 토큰을 발급받아 주기적으로 갱신하며, 모든 내부 요청 헤더에 싣는다. 격리 공간 안의 코드, 브라우저, Plugin 프로세스는 신원 토큰을 발급받지 못하므로 어떠한 내부 API나 `keys`도 호출할 수 없다(`OD-154`).
- **즉시 신원 취소**: 침해 의심 시 설치본 관리자가 `CP-14`를 통해 `keys`(RPC #22)에 특정 인스턴스 신원 취소를 요청하면 즉시 차단되고 감사 로그에 기록된다.

### 3.3 컴파일된 정적 호출 허용 표 (Allowlist Matrix)

호출 허용 표는 단일 규칙 파일에서 생성되어 바이너리에 컴파일 타임으로 내장되며(실행 중 변경 불가), 동시에 `tools/archcheck`의 import 검사 기준이 된다(`dependency-policy.md` 7.4절 규칙 3).

| 호출자 역할 | 수신자 역할 | 허용 요청 종류 | 좁힘 규칙 및 보안 통제 |
|---|---|---|---|
| `core` | `engine` | Trigger 접수, 승인·차단 선택 결정 전달, 즉시 멈춤, 시험 실행 요청 | `CP-02`, `CP-17` 등 지정 트리만 호출 |
| `engine` | `core` | `Plugin 실행 확인`(회수·서명·동의), Revision·Brain 원본 조회, 자료/기억 검색·후보 쓰기, 알림·감사·계량 전달 | `Plugin 실행 확인`은 `CP-27`만 호출(`ADR-005` 결정 6), 최대 30초 캐시 + `LISTEN`/`NOTIFY` 즉시 무효화(`OD-160`) |
| `engine`, `egress`, `core` | `guard` | 검사 요청(`GP-1`~`GP-9`) | 2초 타임아웃 Fail-Closed. GP-3/GP-4 통과 시 Ed25519 판정 증표 반환 |
| `engine` (`CP-21`) | `guard` | `Run 끝 알림` | Run ID만 전달(`D-53`/`D-55` 즉시 삭제 및 재검사 영구 거부). 설정 변경 불가(`ADR-015` 결정 3) |
| `core` | `guard` | `설정 변경`, `오탐 신고` | `설정 변경`은 사용자 요청+재확인 증표 필수. `오탐 신고`는 별도 계약 패키지로 분리해 설정 변경 원천 차단 |
| `engine` (`CP-21`) | `egress` (`CP-09`) | Model 제공자 호출 | 유효한 **GP-3 Ed25519 증표**와 요청 본문 해시 일치 시에만 제공자 키 부착 후 전송 |
| `core` (`CP-34`, `CP-35`) | `egress` (`CP-09`) | 임베딩 제공자 호출 | `OD-38`에 따라 GP-3 증표 검증 후 전송 |
| `engine`(`CP-27`), `core`(`CP-08`,`29`,`32`), `guard`(`CP-24`), `sandboxd`(`CP-25`) | `egress` (`CP-26`) | `맡긴 요청` (외부 HTTP/패키지/규칙/푸시/선언형 Tool) | `egress`가 GP-5 검사, 대리 값 치환, TLS 검증 후 직접 전송(`ADR-014` 결정 2) |
| `core` | `egress` | `웹훅 서명 확인` (외부 이벤트·메신저 수신) | 상수 시간 비교, 크기 상한, 타임스탬프 창 검증 후 **참/거짓만 반환**(비밀·서명 값 미반환) |
| `engine` (`CP-21`, `CP-27`), `core` (`CP-30`, `CP-14`) | `sandboxd` (`CP-25`) | 격리 공간 생성/입력/출력/폐기, 동적 검사, 격리 확인 | Tool 실행 요청은 **GP-4 Ed25519 증표** 필수(`QA-20`) |
| 5개 역할 (`core`, `engine`, `guard`, `egress`, `sandboxd`) | `keys` (`CP-06`, `CP-07`) | 닫힌 22+2 RPC (역할별 5개 클라이언트 계약, `OD-167`) | 서버 측 F-828 호출자 ACL과 키별 허용 역할 목록으로 이중 검증. 시크릿 원문 내주기(RPC #15)는 `egress`만, Run 키 복호화(RPC #2)는 `guard`만 허용 |

### 3.4 로컬 개발 슈퍼바이저 런처와 운영 배포 대조 (`OD-167`)

6역할 분리의 보안성을 개발 단계부터 그대로 검증하기 위해, 단일 프로세스 우회 모드를 만들지 않고 경량 로컬 슈퍼바이저를 제공한다.

| 구분 | 로컬 개발 런처 (`duckduck up` / `duckduck-dev`, `OD-167`) | 운영 셀프 호스팅 (`systemd` / 컨테이너 묶음) |
|---|---|---|
| **프로세스 구성** | 슈퍼바이저가 6개 독립 OS 프로세스(`--role=...`)를 자식 프로세스로 기동·감시·종료 | 6개 독립 `systemd` 서비스 또는 컨테이너로 기동 |
| **통신 및 신원** | 임시 런타임 디렉터리의 6개 UDS 소켓 + 실제 F-828 Ed25519 토큰 + 실제 호출 허용 표 | `/run/duckduck/*.sock` (`0660`) + 실제 F-828 Ed25519 토큰 + 컴파일된 호출 허용 표 |
| **OS·파일·방화벽** | 개발자 단일 계정 아래 개별 DB 계정 12개와 별도 키·비밀 파일 경로로 실행 | 6개 전용 OS 사용자, `0400` `D-96` 접속 비밀 파일, `nftables`로 `egress`(및 KMS 예외) 외 외부 송신 차단 |
| **격리 드라이버** | macOS/Rancher Desktop에서는 `--sandbox-dev-runc` 명시 플래그로 `container_runc_dev` 구동(`OD-166`) | Linux 커널 5.6+ 호스트에서 gVisor `runsc`(systrap) 기본 구동(`isolated`) |

---

## 4. 9단계 에이전트 실행 흐름, GP-1~GP-9 가드 체인 및 보안 시퀀스

### 4.1 9단계 동작 흐름과 내구 실행 (`OD-01`, `ADR-003`)

DuckDuck의 모든 에이전트 실행(Run)은 사용자 요청, 예약, 조건 감시, 외부 웹훅 등 Trigger 종류와 무관하게 동일한 9단계 상태 기계를 따른다. 7단계 `Result`에서 추가 판단이 필요하면 4단계 `Think`로 되돌아가 루프를 수행하며, 최대 반복·토큰·비용·시간 한도(`D-47`)를 엄격히 집행한다.

| 단계 | 이름 | 담당 CP | 핵심 동작과 불변식 |
|---|---|---|---|
| **1** | **Trigger** | `CP-20` | 사용자 요청, 예약(60초 흩뜨리기, 30분 허용 지연, 멱등 접수 키 `QA-22`), 감시(기간·간격·비용 상한 `OD-26`), 웹훅(서명 검증 후) 접수 |
| **2** | **Intake guard** | `CP-20` → `CP-23` | **GP-1** 검사. 입력에 `owner` 또는 `external` 출처 표시 부착, Secret 붙여넣기 차단(`F-411`), 숨은 지시 의심 플래그 표시, 자리표시자 무력화(`OD-131`) |
| **3** | **Context** | `CP-36` → `CP-34`, `CP-35`, `CP-23` | 접수 관문에서 고정한 `Agent revision`과 대화 이력·기억·지식 조각을 예산 내 조합. 조각마다 **GP-2** 검사. 기억·자료는 지시 권한이 없는 참고 정보(`OD-37`) |
| **4** | **Think** | `CP-19`, `CP-21` → `CP-23` → `CP-09` | 7층 지침 우선순위(`OD-09`)로 조립된 프롬프트와 Context를 **GP-3** 검사 후 Ed25519 증표와 함께 `CP-09`로 전송. 주 Model 장애 시 120초 타임아웃·2회 재시도 후 대체 Model 전환(전환 시 GP-3 재검증 100%, `QA-15`) |
| **5** | **Action guard** | `CP-21`, `CP-22` → `CP-23` | Model이 낸 Tool 인자를 **GP-4** 검사해 Ed25519 증표 획득. 행동 위험 등급(읽기 / 되돌릴 수 있는 쓰기 / 되돌릴 수 없는 쓰기, `OD-08`)과 자율 수준(`L0`~`L3`)으로 자동 실행 또는 승인 대기 판정 |
| **6** | **Act** | `CP-27`, `CP-25`, `CP-26` | 승인 시 실제 인자 지문 일치 검증(`OD-43`, `QA-20`), 멱등 키(`D-46`) 확인, `F-610` Plugin 직전 확인 후 실행. 모든 외부 통신은 `CP-26` **GP-5**와 대리 Secret 치환을 통과 |
| **7** | **Result** | `CP-21` → `CP-23` | 반환 결과를 **GP-6** 검사(인증번호·재설정 링크 자동 가림 `OD-48`, 출력 Secret 탐지 `OD-151`)하고 `external` 출처를 부여해 필요 시 4단계 `Think`로 복귀 |
| **8** | **Respond** | `CP-21`, `CP-32`, `CP-33`, `CP-02` | 최종 응답·승인 카드·알림을 **GP-7** 검사 후 `CP-33` 저장, 동일 트랜잭션 Outbox 기록 → SSE 및 앱 밖 Web Push 전달 |
| **9** | **Record** | `CP-21`, `CP-10`, `CP-11`, `CP-12`, `CP-23` | **GP-8** 마스킹 후 Run/Step/Tool 기록 저장, 감사·운영 로그·사용량 전송. Run 종료 시 체크포인트 삭제, `keys`에 Run 키 폐기 요청, `guard`에 Run 끝 알림 전송(`QA-19`) |

**내구 실행과 중단 복구(`QA-04`, `QA-06`, `QA-07`, `QA-21`)**:

- `CP-37` PostgreSQL 작업 표(`ops.workspace_job`)에서 `FOR UPDATE SKIP LOCKED`와 실행기 임대(출발값 30초)로 Run을 가져가므로 `engine` 인스턴스가 여러 대여도 한 Run은 한 실행기만 처리한다.
- 상태 전이 직전, Model 응답 직후, 외부 쓰기 전후, Result 검사 직후에 `D-45` 체크포인트를 갱신한다.
- 승인 대기(`waiting_approval`), 차단 뒤 선택 대기(`blocked`), 넘겨받기 대기(`waiting_takeover`)에 들어가면 실행기 임대를 즉시 해제하고 기한 깨우기 작업(기본 1시간)만 남기며, 연결된 격리 공간은 15분 뒤 자동 회수해 1,000개 이상 장시간 대기 Run도 자원을 점유하지 않는다(`QA-06`).
- 대기에서 깨어난 Run은 시작 시 고정한 Brain/workspace Policy와 현재 `live` Policy를 `CP-18`에서 비교해 **더 엄한 쪽**을 적용한다. 두 규칙을 비교할 수 없으면 실행을 멈추고 재승인을 요청하며, 사용자가 진행을 택하면 `L0` + 양쪽 최소 한도 + 양쪽 금지 규칙 합집합을 적용한다(`OD-129`, `OD-139`).
- 사용자의 즉시 멈춤 명령은 DB 상태 갱신과 `LISTEN`/`NOTIFY` 즉시 신호의 이중 경로로 전달되어 5초 이내에 신규 Model·Tool 호출을 0건으로 차단한다(`QA-07`).

### 4.2 자율 수준, 위험 등급, 승인 범위 및 지침 7층 우선순위

- **지침 7층 우선순위 (`OD-09`)**: `(1) 플랫폼 안전 정책 > (2) workspace 정책 > (3) agent Policy > (4) 인증된 사용자의 Run 내 요청 > (5) Skill > (6) Persona > (7) 외부 콘텐츠(지시 권한 0)`. 기억(`D-11`)과 지식 문서(`D-12`)는 이 층에 들지 않는 참고 데이터다(`OD-37`).
- **자율 수준 (`OD-07`)**: `L0`(부를 때만) / `L1`(실행 전에 물어봄, 신규 에이전트 기본값) / `L2`(정해진 일은 알아서, 위험한 일만 질문) / `L3`(규칙 안에서 알아서). 실제 적용 수준은 `min(workspace 상한, agent 설정, Tool max_autonomy_level)`이며 상한 조회 실패 시 `L0`으로 닫는다(`OD-130`, `OD-162`).
- **승인 범위 (`OD-45`)**: `"이번 한 번"` / `"이 실행 동안"` / `"이 사이트에서 기한까지"`(호스트+수신처 단위 `OD-130`, 재확인 증표 필요) / `"항상"`(새 Brain version 생성 + 구조적 완화 재확인). 단, 구매·결제·비용 발생 예약 확정은 자율 수준과 무관하게 늘 `"이번 한 번"`만 허용한다(`OD-25`).
- **시험 실행 (`OD-34`, `OD-43`)**: 읽기 Action만 실제 수행(가드 검사 포함)하고 되돌릴 수 있는 쓰기까지 모든 쓰기 Action을 모의(dry-run) 처리해 외부 부작용을 원천 차단한다.

### 4.3 GP-1~GP-9 가드 체인과 Ed25519 판정 증표 (`ADR-015`)

플랫폼 기본 가드는 사용자가 제거하거나 우선순위를 바꿀 수 없는 고정 단계다(`OD-03`). 사용자·Plugin이 추가하는 `guard` Block은 `"막기"`, `"가리기"`, `"통과"`의 **조이는 방향**으로만 동작하며 플랫폼 가드의 차단을 해제할 수 없다(`OD-04`).

| GP | 위치 | 호출 구성 요소 | 집행 지점 | Ed25519 증표 | 주요 통제 규칙 |
|---|---|---|---|---|---|
| **GP-1** | 입력 접수 | `CP-20`, `CP-34` | 호출 측 | 없음 | Secret 붙여넣기 차단(`F-411`), 숨은 지시 의심 탐지(`F-414`), 자리표시자 무력화(`OD-131`) |
| **GP-2** | Context 적재 | `CP-36` | `CP-36` | 없음 | 기억·자료 내 Secret/인증번호(`OD-48`)/자리표시자 무력화 검사 |
| **GP-3** | Model·임베딩 송신 전 | `CP-21`, `CP-34`, `CP-35` | `CP-09` (`egress`) | **필수** | Egress 공통 규칙, `D-C3` 가명 처리(`D-53`), 고유식별정보 원문 송신 절대 불가(`OD-05`, `OD-06`) |
| **GP-4** | Tool 호출 인자 | `CP-21`, `CP-22` | `CP-27`, `CP-25` | **필수** | Egress 공통 규칙, Tool 인자 반출·SSRF 패턴 차단, 누적 반출 검사(`D-55`) |
| **GP-5** | 외부 HTTP·DNS 경계 | `CP-26` (`egress`) | `CP-26` | `egress` 내부 직결 | 4겹 허용 목록, 6종 SSRF 차단(`QA-11`), 송신량·빈도 제한, 대리 Secret 목적지 일치 검증 |
| **GP-6** | Tool·외부 결과 수신 | `CP-21` | `CP-21` | 없음 | 결과 `external` 강제, 인증번호·재설정 링크 가림(`OD-48`), Plugin 출력 Secret 탐지·단일 감사 기록(`OD-151`) |
| **GP-7** | 응답·알림·승인카드·화면중계 | `CP-21`, `CP-22`, `CP-25`, `CP-32` | 호출 측 | 없음 | Egress 공통 규칙, 안전한 렌더링 전처리, 화면 중계 열람자 제한(`OD-54`) |
| **GP-8** | 영속 기록·기억 저장 | `CP-21`, `CP-33`, `CP-35`, `CP-10`, `CP-11` | 호출 측 | 없음 | 고유식별정보 자리표시자 치환(`DP-30`), `D-C3` 곁 값 분리, 운영 로그 허용 목록 마스킹(`DP-13`) |
| **GP-9** | Run 밖 저장·공개(`OD-58`) | `CP-15`, `CP-18`, `CP-29`, `CP-30`, `CP-34` | 호출 측 | 없음 | Brain 저장, 자료 업로드, Listing/후기, 템플릿 공개, Plugin 글 검사(`F-624`) |

- **판정 시간과 Fail-Closed (`QA-01`, `QA-02`)**: 규칙 탐지기 단독 p95 10 ms 이하, 로컬 모델 탐지기 병행 p95 150 ms 이하를 목표로 하며, 2초 초과 또는 `guard` 장애 시 무조건 차단한다.
- **차단 뒤 선택과 해제 불가 규칙 (`OD-05`, `OD-152`)**: GP-3/4/5/7 차단 시 Run은 `blocked` 상태가 되며 승인함(`UX-S-06`)에 `"가려서 보내기"`, `"보내지 않기"`, `"고쳐 쓰기"` 카드를 띄운다. 단, `"가드 끄기"` 전역 스위치는 존재하지 않으며, (1) `D-C4` Secret의 비발급처 송신과 (2) `D-C3` 고유식별정보 원문의 LLM 송신은 소유자 본인 확인으로도 풀 수 없다.
- **Ed25519 판정 증표 구조 (`ADR-015`)**: `guard`는 `keys`에서 약 1시간 수명의 Ed25519 서명 키 쌍을 메모리에만 받아 두며, GP-3/GP-4 통과 시 `{request_hash, gp_id, workspace_id, run_id, step_id, verdict, expires_at(30s), key_id}`에 서명한다. 수신 측(`CP-09`, `CP-25`, `CP-27`)은 모르는 `key_id`를 만나면 `keys`(RPC #12)에서 공개 키를 온디맨드로 조회해 캐시한다(`OD-160`).

### 4.4 대리 Secret 주입과 9단계 시퀀스 다이어그램 (`ADR-014`, `ADR-015`)

원문 자격증명은 (1) 입력 시 대화창 붙여넣기 차단(`F-411`), (2) Context 내 참조 이름(`secret-ref:...`)만 포함, (3) 격리 공간 내 무의미한 대리 값(`D-58`)만 배치, (4) `egress`에서 GP-5 통과 및 허용 호스트 일치 확인 직후 실제 값 치환(응답에 원문이 되돌아오면 다시 대리 값으로 역치환), (5) 출력·로그·감사 마스킹의 5중 경계로 보호한다(`data-protection.md` 5.2절).

```mermaid
sequenceDiagram
  participant U as CP-01 웹 앱
  participant Core as CP-02/28/32 core
  participant Eng as CP-20/21/22/27 engine
  participant Grd as CP-23 guard
  participant Sbx as CP-25 sandboxd
  participant Egr as CP-09/26 egress
  participant Key as CP-06/07 keys

  U->>Core: 1. 사용자 요청 (HTTPS + 세션)
  Core->>Eng: workspace 문맥 + Trigger 접수
  Eng->>Grd: 2. GP-1 입력 검사
  Grd-->>Eng: 통과 + owner 출처
  Eng->>Core: live revision 원본 조회 (무캐시, QA-03)
  Eng->>Key: Run 키 생성 요청 (RPC #21, 키 미반환)
  Eng->>Grd: 3. GP-2 Context 조각별 검사
  Eng->>Grd: 4. GP-3 Model 요청 검사
  Grd-->>Eng: 통과 + Ed25519 GP-3 증표 (30초)
  Eng->>Egr: Model 요청 + GP-3 증표 (CP-09)
  Egr->>Key: 공개 키 확인(캐시 미스 시 RPC #12) + 제공자 키 조회(RPC #15)
  Egr-->>Eng: Model 응답 (Tool 호출 제안)
  Eng->>Grd: 5. GP-4 Tool 인자 검사
  Grd-->>Eng: 통과 + Ed25519 GP-4 증표 (30초)
  Eng->>Core: 승인 대기 저장 + GP-7 승인 카드 전달 (임대 해제)
  Core-->>U: SSE 알림 + duck duck 알림음
  U->>Core: 승인 결정 (범위 선택, 필요 시 재확인)
  Core->>Eng: 깨우기 작업 투입
  Eng->>Eng: 저장본 6종 검증 + Policy 재대조 + 인자 지문 대조
  Eng->>Core: F-610 Plugin 실행 확인 (회수·서명·동의)
  Core-->>Eng: 유효 확인
  Eng->>Sbx: 6. Act 실행 요청 + GP-4 증표 + 대리 Secret 값
  Sbx->>Egr: 외부 요청 (HTTP CONNECT 또는 맡긴 요청, 대리 값 포함)
  Egr->>Grd: GP-5 목적지·허용 목록·누적 반출 검사
  Grd-->>Egr: 통과
  Egr->>Key: 호스트 일치 확인 후 실제 Secret 조회 (RPC #15)
  Key-->>Egr: Secret 원문 (메모리 일시 사용)
  Egr-->>Sbx: 외부 응답 (포함된 Secret 원문은 대리 값 역치환)
  Sbx-->>Eng: 반출 통로 검사 후 Result 반환
  Eng->>Grd: 7. GP-6 Result 검사 (external 강제, OTP 가림)
  Eng->>Grd: 8. GP-7 최종 응답 검사
  Eng->>Core: 대화 저장 + 동일 트랜잭션 Outbox 기록 (advisory lock)
  Core-->>U: SSE 스트림 응답 전달
  Eng->>Grd: 9. GP-8 기록 검사 + Run 끝 알림 (D-53/D-55 파기)
  Eng->>Key: Run 키 즉시 폐기 (RPC #21)
```

---

## 5. 데이터 중심 아키텍처와 암호·키·스키마 설계

### 5.1 데이터 등급(`D-C0`~`D-C4`)과 출처 표시(`Provenance`)

DuckDuck의 모든 데이터 자산(`D-01`~`D-96`)은 다섯 등급 중 하나를 가지며, 등급을 판별할 수 없는 경우 보수적으로 `D-C2`로 취급한다(`DP-01`). 파생 데이터는 원본 중 최고 등급과 최저 신뢰 출처를 상속하며, 마스킹을 거친 뒤에만 등급을 낮출 수 있다.

| 처리 항목 | `D-C0` 공개 | `D-C1` 내부 | `D-C2` 개인정보 | `D-C3` 민감 개인정보 | `D-C4` 비밀 |
|---|---|---|---|---|---|
| **저장** | 호스트 암호화 (workspace 자산은 workspace 키) | workspace 내용 자산은 전부 workspace 키(`ADR-032`), 감사는 감사 보관 키 | workspace 키(`D-84`) 또는 계정 키(`D-95`)/설치본·마켓 키 봉투 암호화(`DP-02`, `DP-07`) | `D-C2` 보호 + 본문 분리 곁 값(`E-118`)에 `D-C3` 필드 키 추가 암호화(`DP-03`). 고유식별정보 원문 미저장(`DP-30`). Run 원문은 Run 키(`DP-04`) | 시크릿 저장소 전용(`DP-08`). 비밀번호·토큰은 Argon2id/SHA-256 해시 전용(`DP-11`). 키는 `keys` 전용(`DP-05`) |
| **전송** | TLS 검증 + F-828 상호 인증 | workspace 허용 목적지 | Policy 허용 목적지 + GP-3/4/5/7 | 기본 차단. 승인 + 허용 목적지 필수 | 발급 서비스(결제 토큰은 승인 판매처 1곳 `OD-31`)로만 `egress`가 직전 주입(`DP-09`) |
| **표시·로그** | 표시 가능 / 로그 가능 | 권한자 표시 / 가명 로그 | 권한자 표시 / 로그 원문 금지(로그 키 HMAC만 `DP-13`) | 고유식별·금융은 자리표시자만 표시 / 로그 원문 금지 | 화면 재열람 절대 불가(쓰기 전용), 참조 이름만 표시·로그 |
| **지우기·백업** | 일반 삭제 / 35일 백업 | 일반 삭제 / 암호문 백업 | 논리 삭제 후 30일 물리 삭제 + 파생 연쇄(`DP-18`) | 일부 삭제 즉시 물리 삭제, 대화·Run 기록 30일 후 곁 값 삭제(자리표시자 치환), Run 키 비백업 즉시 폐기 | 즉시 폐기 + 발급처 철회 요청(`DP-10`) |
| **Model 전송** | 허용 | 최소 필요량 | 제공자 조건 기록(`D-85`) + 허용 + 최소량(`DP-27`) | 가명 처리 후 전송. 고유식별정보 원문은 승인으로도 금지(`OD-05`) | 절대 금지. 참조 이름만 전달(`SR-53`) |

- **출처 표시 (`Provenance`, `ADR-024`)**: 값이 유래한 주체를 `owner`(인증된 사용자), `platform`(플랫폼 내장), `external`(외부 웹·메일·문서·Plugin 결과), `model`(LLM 생성, 입력에 `external`이 하나라도 있으면 `external`로 강등)로 구분한다. 사용자가 직접 업로드한 문서도 제3자 작성 가능성 때문에 `external`로 표기한다(`OD-37`, `OD-68`).
- **레코드 수준 동적 표지**: 내용이 섞이거나 등급이 변하는 33개 엔티티는 암호문 밖 평문 메타 칸에 `grade`, `provenance`, `suspicion`(숨은 지시 의심 여부)을 저장한다. 나머지 workspace 암호화 엔티티도 고정값으로 `grade`와 `provenance`를 기록해 표지 누락 0건을 보장한다(`DP-01`).

### 5.2 2-DB(Main/Guard), 12 DB 역할 및 `FORCE RLS` 5문맥

논리 모델 119개 엔티티(`E-01`~`E-119`, 표 없는 파일·비저장 자산 8종 제외 111엔티티 + `E-94` 곁 값 분리 표 1개 = 총 **112개 물리 표**)를 PostgreSQL 17+(기준 판 18, `ADR-028`)의 두 논리 DB에 배치한다. `public` 스키마의 모든 권한은 회수한다.

- **`MAIN_DB` (11개 스키마, 104개 표)**: `ctx`(문맥 함수), `acct`(계정), `app`(workspace·agent·Run), `sandbox`(`CP-25`), `secret`(`keys` 전용 `E-14`~`E-16`), `ops`(운영 표 `E-111`, `E-112`, `E-119`), `audit`(`E-24`), `audit_pseudo`(`E-25` 가명 풀이 분리 스키마), `inst`(설치본), `market`(마켓 운영), `platform`(불변 플랫폼 판).
- **`GUARD_DB` (2개 스키마, 8개 표)**: `ctx`, `guard`(`E-69`~`E-76`). `guard`와 `guard_migrator`만 `CONNECT` 권한을 가진다(`ADR-015`, `OD-161`).

**12개 최소 권한 DB 역할** (전원 `NOSUPERUSER NOBYPASSRLS`, 앱 계정 10개는 `NOINHERIT` 추가):

| DB | 역할 | 보유 위치 | 허용 스키마 및 책임 |
|---|---|---|---|
| `MAIN_DB` | `migrator` | `core` 기동 시 | 본 DB 객체 소유자. DDL 마이그레이션 및 불변 `platform` 판 추가 전용 |
| `MAIN_DB` | `core`, `engine`, `egress`, `sandboxd`, `keys` | 각 동일 이름 역할 | 자기 역할 소유 표만 최소 권한(`SELECT`/`INSERT`/`UPDATE`/`DELETE`) 부여 |
| `MAIN_DB` | `queue_picker` | `CP-37` (`core`, `engine`) | 유일한 테넌트 횡단 조회 계정. `ops.workspace_job`/`installation_job`의 꺼내기·임대 갱신 컬럼만 접근 |
| `MAIN_DB` | `audit_writer` | `CP-10` (`core`) | `audit.audit_event`(`E-24`)와 `audit_pseudo`(`E-25`)에 **추가(`INSERT`)와 사슬 끝 조회만** 허용 (`UPDATE`/`DELETE` 불가) |
| `MAIN_DB` | `pseudonym_reader` | `CP-10` (`core`) | 분리된 `audit_pseudo`(`E-25`) 읽기 전용 |
| `MAIN_DB` | `retention` | `CP-13` (`core`) | 평문 보존·참조 컬럼 조회, 기한 만료 삭제, `MAINTAIN` 권한(PG 17+) 기반 `VACUUM`, 삭제 장부 `E-115` 기록 |
| `GUARD_DB` | `guard_migrator` | `guard` 기동 시 | 가드 DB 객체 소유자. 가드 DDL 이전 및 초기 배포 규칙 판(`E-73`, `E-74`) 1회 적재(`OD-162`) |
| `GUARD_DB` | `guard` | `guard` | `guard` 스키마 8개 표 전용 (`E-73`/`E-74`는 일일 서명 판 `INSERT`만, `UPDATE`/`DELETE` 불가) |

**`FORCE ROW LEVEL SECURITY` 5문맥 (`ADR-010`, `ADR-026`)**:

112개 모든 표에 `ENABLE ROW LEVEL SECURITY`와 `FORCE ROW LEVEL SECURITY`를 걸고, 권한을 가진 역할(`TO <role>`)에만 허용 정책을 부여한다. `CP-05`의 단일 문맥 패키지만 트랜잭션 로컬 설정(`set_config('ddk.*', ..., true)`)을 설정하며, 정책은 `ctx.*()` STABLE 함수를 통해서만 읽는다.

1. **`workspace` 문맥** (`ddk.workspace_id`, 선택 `ddk.account_id`): workspace·agent·Run 범위 표의 표준 격리(`workspace_id = ctx.workspace_id()`).
2. **`account` 문맥** (`ddk.account_id`): 계정 프로필·세션·알림 설정·소속 workspace 목록(`E-06`) 조회.
3. **`members` 문맥** (`ddk.account_id`, `ddk.member_workspaces`): 동일 트랜잭션에서 계정이 속한 workspace 목록을 추출해 `E-05`와 실시간 Outbox `E-112`를 다중 workspace에 걸쳐 안전하게 조회.
4. **`lookup` 문맥** (`ddk.lookup_kind`, `ddk.lookup_hash`): 인증 전 9종 단건 조회(`session_access`, `session_refresh`, `login_email`, `external_login`, `reset_link`, `messenger_address`, `messenger_link_code`, `workspace_invite`, `installation_invite`). 조회 키 교체 중에는 신·구 2개 HMAC 해시를 쉼표로 함께 걸어 무중단 조회를 지원한다(`data-protection.md` 6.15절).
5. **`installation` 문맥** (선택 `ddk.retention_cutoff`): 설치본 설정, 마켓 목록, 플랫폼 감사 사슬, 삭제 완료 기록(`E-12`), 복원 시 삭제 장부(`E-115`) 재적용.

### 5.3 봉투 암호화, 키 계층 및 `keys` 22+2 RPC (`OD-167`, `OD-169`)

- **봉투 암호화 (`ADR-025`, `ADR-032`)**: 암호화 대상 표는 평문 메타/색인 컬럼(`data-protection.md` 6.8절 4조건 충족 컬럼만)과 `wrapped_dek`, `key_version`, `body` 3개 봉투 컬럼으로 나눈다. 레코드마다 무작위 256비트 DEK로 스키마 버전 접두사 JSON(`{"v":1,...}`, `OD-169`)을 AES-256-GCM 암호화한다.
- **AAD 바인딩 분리 (`data-protection.md` 6.13절)**: `body`의 AAD(`dd-body-aad-v1`)에는 `표 이름, 범위 종류, 범위 키, 레코드 id`를 넣어 교차 테넌트·교차 레코드 치환을 차단한다. `key_version`은 `wrapped_dek`의 AAD(`dd-dek-aad-v1`)에만 넣어, 키 교체 시 본문 재암호화 없이 DEK만 재래핑한다.
- **HMAC 찾기 칸 (`physical-schema.md` 3.5절)**: 이메일(`E-01`), 외부 로그인(`E-02` `iss+sub`), 수신자·호스트·Tool명(`E-53`, `E-59`, `E-63`, `E-66`), 메신저 주소·코드(`E-102`, `E-104`) 등 8개 표는 칸 이름표(`e01.email` 등)가 붙은 HMAC-SHA-256 찾기 칸과 `lookup_key_version`을 둔다.

```mermaid
flowchart TD
  ROOT["루트 보호 (키 파일 기본 / 봉인 해제 비밀 / 외부 KMS 선택)"]
  MK["플랫폼 주 키 (D-24, keys 메모리 전용)"]
  ROOT --> MK

  WS["workspace 키 묶음 (D-84, workspace별, 데이터 백업 분리)"]
  ACCT["계정 키 (D-95, 계정별)"]
  INST["설치본 데이터 키 (E-12, E-115, E-25 설치본 줄)"]
  MKT["마켓 운영 데이터 키 (market_id별, E-94)"]
  ILOOK["설치본 조회 키 (keys 내부 HMAC 전용)"]
  PSEC["플랫폼 범위 시크릿 키 (플랫폼 제공자 키)"]
  AUDK["감사 보관 키 (E-24 본문)"]
  AUDS["감사 사슬 끝 서명 키 (Ed25519, 비밀 비백업)"]
  VAPID["VAPID 키 (ES256, Web Push 토큰)"]
  S2S["서비스 사이 인증 키 (Ed25519, F-828)"]

  MK --> WS
  MK --> ACCT
  MK --> INST
  MK --> MKT
  MK --> ILOOK
  MK --> PSEC
  MK --> AUDK
  MK --> AUDS
  MK --> VAPID
  MK --> S2S

  INST --> IPSEUDO["설치본 가명 키 (workspace 없는 감사 사건)"]

  WDATA["데이터 키 (레코드 DEK 감싸기)"]
  WLOG["로그용 키 (6역할 메모리 1시간, 운영 로그 HMAC)"]
  WPSEUDO["가명 키 (workspace 감사 사건 가명)"]
  WRUN["Run 키 (E-19, 비백업, guard 전용 복호화, D-53/D-55)"]
  BYOK["사용자 보유 키 봉투 (E-20, 선택 P2)"]

  WS --> WDATA
  WS --> WLOG
  WS --> WPSEUDO
  WS --> WRUN
  BYOK -.->|"이중 감싸기"| WS

  WDATA --> C3K["D-C3 필드 키 (E-118 곁 값)"]
  WDATA --> FPK["지문 키 (guard 메모리 1시간 + CP-07)"]
  WDATA --> WLOOK["workspace 조회 키 (keys 내부 HMAC 전용)"]
```

- **키 저장 공간 3영역 (`data-protection.md` 6.14절, `OD-169`)**: 셀프 호스팅 v0.1은 PostgreSQL 데이터 디렉터리 밖 `0600` 암호화 파일 저장소를 사용하며 (1) 백업 영역(데이터 백업 직후 짝 백업, 보존 기한 35일 이내), (2) 비백업 영역(메모리 전용 Run 키 `E-19`, 감사 사슬 끝 서명 비밀 키), (3) 데이터·백업 완전 제외 파일(루트 보호 키 파일, 외부 KMS 자격증명 `D-96`)로 물리 분리한다.
- **닫힌 22+2 `keys` RPC (`data-protection.md` 6.6절, `OD-167`)**: 기존 닫힌 22개 RPC에 `OD-167` 배치 RPC 2종을 더해 N+1 UDS 병목을 해소하고, 클라이언트는 역할별 5개 계약 패키지(`core`, `engine`, `guard`, `egress`, `sandboxd`)와 서버 측 F-828 ACL 및 컴파일된 `table -> owner role` 허용 표(`OD-169`)로 통제한다.

| RPC 그룹 | 번호 및 요청 명칭 | 허용 호출자 | 핵심 규칙 |
|---|---|---|---|
| **봉투 DEK (단건·배치)** | #1 DEK 만들기, #2 DEK 풀기, **#23 배치 DEK 감싸기/풀기 (`OD-167`)**, #3 DEK 다시 감싸기 | 키별 허용 역할(`core`, `engine`, `guard`, `egress` CP-26, `sandboxd` CP-25) | `Run 키`는 `guard`만 #1/#2 호출 가능. #3은 `table -> owner role` 대조(`OD-169`) |
| **키 회전 수명 주기** | #4 키 판 상태 받기, #5 옛 판 행 0건 알림, #6 키 바꾸기 시작 | 표 주인 역할, `CP-14`(의심 교체), `CP-10`(감사 키 정기 교체) | 모든 주인 역할이 #5 보고 완료 시에만 옛 판 폐기 |
| **HMAC·가명 (단건·배치)** | #7 HMAC 계산(찾기 칸), **#24 배치 HMAC 계산 (`OD-167`)**, #8 가명 만들기 | #7/#24: `core`, `engine` / #8: `CP-10` | 조회 키·가명 키 원문은 `keys` 밖 미반출. 교체 중 2개 판 HMAC 동시 반환 |
| **서명 및 단기 메모리 키** | #9 감사 사슬 끝 서명, #10 VAPID 토큰 서명, #11 메모리용 키 받기, #12 증표 공개 키 받기 | #9: `CP-10`, #10: `egress`, #11: 6역할(`CP-11`)·`guard`, #12: `CP-09`/`25`/`27` | #9 사슬 끝 파일은 `keys` OS 사용자만 쓰기. #11은 1시간 수명·디스크 미기록 |
| **F-828 신원 및 시크릿** | #13 신원 증명 받기, #22 신원 취소, #14 시크릿 넣기/바꾸기/폐기, #15 시크릿 내주기 | #13: 5역할 시작 패키지, #22: `CP-14`, #14: `CP-08`/`14`, #15: `egress` 전용 | #14는 참조 ID만 반환(쓰기 전용). #15는 4조건 충족 시 `egress`에만 원문 반환 |
| **키 묶음·Run 키 생성/폐기** | #16/#17 workspace 키 묶음, #18/#19 계정 키, #20 사용자 보유 키(P2), #21 Run 키 생성/폐기 | `CP-04`/`03`/`13`, #21: `engine` `CP-21` | #21은 키 ID만 반환(키·DEK 미반환). #17/#19 폐기 시 백업 복호화 영구 불가 |

### 5.4 삭제 보장, 삭제 장부(`D-94`) 및 물리 스키마 실전 보정(`OD-168`)

- **5가지 삭제 방식과 삭제 조정자 (`ADR-023`, `ADR-033`, `OD-162`)**: (1) 논리 삭제 후 30일 물리 삭제(`D-C2`), (2) 즉시 물리 삭제(`D-C3`, `D-12`), (3) 자리표시자 치환(`E-118` 곁 값 삭제), (4) 내용 지움 기록(Brain/정책 버전은 번호·해시·시각 보존 `OD-129`), (5) 키 폐기(`D-84`, `D-95`, `E-19`). 모든 기한 만료·사용자 삭제는 `CP-13` 단일 조정자(`retention` 계정)를 거쳐 파생 데이터(`DP-18`)를 연쇄 삭제하고, 동일 트랜잭션에서 설치본 데이터 키로 감싼 삭제 장부(`D-94`/`E-115`)에 기록한다.
- **백업 복원 멱등 재적용 (`OD-169`, `DP-20`)**: 셀프 호스팅 v0.1은 PG 밖 로컬 추가 전용 암호화 장부 파일과 DB 미러를 병행 유지하며, 백업 복원 직후 서비스 개방 전에 장부를 멱등 재적용해 삭제 항목의 부활을 차단한다.
- **물리 스키마 실전 결함 4건 보정 (`OD-168`)**: Phase 3 통합 검사 이후 확인된 4건의 구조 결함을 SQL 마이그레이션에서 선제 보정한다.
  1. **`ops.realtime_event`(`E-112`) 커밋 순서 경합 해소**: 삽입 시 수신 계정 단위 `pg_advisory_xact_lock`을 획득해 `IDENTITY` 순번(`seq`)과 커밋 순서 역전에 따른 `Last-Event-ID` 이벤트 누락을 원천 차단한다.
  2. **`E-46`/`E-49` 파생 연쇄 삭제 구멍 해소**: `retention` 계정이 복호화 없이 기한·삭제 연쇄 대상을 색인 조회할 수 있도록 평문 참조 키 컬럼(`source_run_id`, `brain_version_id`, `agent_revision_id`)을 표에 직접 둔다.
  3. **감사(`E-24`)·알림(`E-105`) 166종 `event_kind` `CHECK` 경직성 해소**: 닫힌 허용 목록의 단일 정본을 `spec/registries/`와 Go 검증기에 두고, DB는 비어 있지 않은 `snake_case` 형식 `CHECK`를 걸어 무중단 확장성과 정합성을 동시에 확보한다.
  4. **`audit.audit_event` v0.1 단일 표 + DB 강제 사슬 순번 유일성**: `retention`이 파티션을 뗄 수 없는 PostgreSQL 제약을 감안해 v0.1에서는 단일 표에 `UNIQUE (chain_scope, workspace_id, chain_seq) NULLS NOT DISTINCT`로 사슬 순번 유일성을 DB 수준에서 보장하고, SaaS 대용량 단계(M2)에 파티션 드롭 전용 함수를 도입한다.

---

## 6. 레고 블록 조립, 플러그인 호스트, 3단 샌드박스 및 서명 카탈로그 마켓플레이스

### 6.1 레고 블록 조립과 불변 리비전 (`CP-15`, `CP-16`, `OD-11`, `OD-12`)

에이전트는 9단계 흐름의 각 자리(Slot)에 6종 Block(`trigger`, `knowledge`, `model`, `tool`, `guard`, `channel`)을 레고처럼 조립해 구성한다. `Skill`과 `Policy`는 Block이 아니라 Brain 구성 요소이며 조립 화면에서는 `Think` 단계의 Brain 카드로 통합 표시한다(`OD-11`).

| 흐름 자리 (Slot) | 허용 Block kind | 같은 자리 Priority 의미 | 플랫폼 불변 규칙 |
|---|---|---|---|
| **Trigger** | `trigger` | 동시 충족 시 접수·평가 순서 | 다중 Trigger 연결 가능, Trigger별 Pin 설정 가능(`OD-162`) |
| **Intake guard** | `guard` | 플랫폼 고정 가드 이후 추가 가드 실행 순서 | 플랫폼 기본 가드 고정·제거 불가(`OD-03`) |
| **Context** | `knowledge` | 컨텍스트 토큰 예산 배분 우선순위 | 모든 조각에 GP-2 및 참고 전용 경계 적용(`OD-37`) |
| **Think** | `model` (+ Brain 카드) | 1순위 주 Model → 장애 시 2순위 대체 Model(`QA-15`) | 가드 차단 요청은 대체 Model로 재전송 금지 |
| **Action guard** | `guard` | 플랫폼 고정 가드 이후 추가 가드 실행 순서 | 조이는 방향만 허용(`OD-04`), GP-4 증표 발급 |
| **Act** | `tool` | 동일 의도·도메인에서 공식 연동 API 우선 선택(`OD-46`) | Tool별 `max_autonomy_level` 고정(`OD-162`) |
| **Result** | `guard` 전용(`OD-36`) | 결과 추가 검사 순서 | 후처리 요약은 Brain Skill/Model 담당 |
| **Respond** | `channel`, `guard` | 1순위 주 알림 통로 → 실패 시 2순위 폴백 | 답하기 전 가드(GP-7) 고정 |
| **Record** | 없음 (플랫폼 전용 `OD-36`) | 해당 없음 | GP-8·감사·보존 정책 플랫폼 고정 |

조립 변경은 작업 사본(`E-35`, 30일 미사용 시 7일 전 사전 알림 후 삭제)에 임시 저장되며, 사용자가 `"적용하기"`를 누르면 불변 Assembly 스냅샷(`E-30`)과 불변 Agent revision(`E-32`: Assembly + Brain version + 고정된 Plugin 버전/digest + 짝 표 판 + Trigger 설정 판)이 생성되고 `live` 이름표가 이동한다.

### 6.2 플러그인 실행 호스트 (`CP-27`, `ADR-005`)

플러그인은 DuckDuck 핵심과 별도 프로세스·공개 규격(`spec/`, `sdk/`)으로 분리되어 실행되며, `CP-27`이 4종 실행 방식을 어댑터 패턴으로 통합한다(`OD-13`).

1. **`declarative` (코드 없는 선언형, M0)**: JSON/YAML 선언 명세에 따라 `CP-27`이 HTTP 요청 템플릿을 조립해 `egress` 맡긴 요청 입구로 전달한다. 격리 공간 없이도 동작하며, 공식 API 연동의 기본 방식이다.
2. **`container` (MCP stdio 컨테이너, M0)**: `CP-25`(`sandboxd`)가 띄운 격리 컨테이너 내부에서 MCP stdio 서버를 실행하고, `CP-27`이 `stdin`/`stdout` JSON-RPC로 통신한다. 컨테이너 이미지는 반드시 `@sha256` digest로 고정한다.
3. **`remote_mcp` (원격 MCP 서버, P1)**: 외부 MCP 서버를 `egress` GP-5 경유로 호출한다.
4. **`wasm` (WebAssembly, P2)**: `sandboxd`가 띄우는 별도 격리 프로세스 자리에 추후 확장한다.

- **기본 내장 플랫폼 Block 5종 (`OD-140`, `OD-142`)**: 외부 마켓에 연결되지 않은 망분리 설치본에서도 즉시 에이전트를 만들 수 있도록 `model`, 예약 `trigger`, 사용자 요청 `trigger`, 앱 대화 `channel`, 웹 읽기 `tool` 5종을 설치본과 함께 서명·내장한다.
- **`F-610` 실행 직전 확인과 즉시 회수 (`QA-13`, `OD-160`)**: 모든 Tool 호출 직전 `CP-27`은 `core`의 `CP-28`에 회수 상태, 패키지 digest, agent별 동의(`E-92`)를 조회한다. 응답은 최대 30초 재사용하되, 동의 철회나 회수 목록 갱신 시 PostgreSQL `LISTEN`/`NOTIFY`로 즉시 무효화한다. 필수 Block(`trigger`/`think`/`respond` 단독, `guard` Block, 조이는 Policy 제공 Plugin)이 회수되면 에이전트를 안전하게 정지한다(`OD-60`).
- **`F-615` Plugin×workspace 격리 저장 영역 (`OD-59`, `OD-140`)**: 플러그인이 사용자 데이터를 외부 서버에 저장할 유인을 없애기 위해 workspace별 전용 소형 저장 영역(`E-98`, 기본 `D-C2`)을 제공한다. 항목마다 작성 agent·등급·출처를 강제 표기하며 Secret 형식 저장을 금지한다.

### 6.3 3단 샌드박스 격리 아키텍처 (`CP-25`, `ADR-004`, `OD-166`)

`CP-25`는 `SandboxRuntime` 인터페이스(4동작: profile 생성, 입력 전달, 출력 반출, 폐기) 뒤에 3단계 격리 드라이버를 구현하고, 설치본 격리 상태(`D-63`/`E-83`)를 정직하게 보고한다.

| 격리 상태 (`E-83`) | 런타임 드라이버 | 대상 환경 | 적용 하드닝 및 동작 정책 |
|---|---|---|---|
| **`isolated`** (운영 기본) | **gVisor `runsc` (systrap)** | Linux 커널 5.6+ (x86_64/arm64, KVM 불필요) | 사용자 공간 커널로 호스트 커널 분리(`SR-46`), 격리 공간 생성·첫 명령 p95 2초 이하(`QA-09`), 전용 네트워크 네임스페이스(`egress` 프록시 단일 출구), CPU·메모리·PID·파일·외부 타임아웃 상한(`F-503`). 향후 KVM 가용 시 profile별 microVM(Kata/Firecracker) 교체 가능 |
| **`container_runc_dev`** (개발 전용) | **강화 Docker `runc`** | macOS / Rancher Desktop (`--sandbox-dev-runc` 명시 플래그 필수) | `--network=none`, `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=64`, `--memory=256m`, 비루트 사용자로 실제 컨테이너 격리 실행. UI 상단에 `"개발용 컨테이너 격리(운영은 gVisor 필요)"` 배너 상시 표시 |
| **`no_isolation`** (런타임 부재) | 없음 (Fail-Closed) | 컨테이너 런타임 미설치 또는 격리 확인 실패 | 긴급 알림 발송(`OD-150`), `container` Plugin 설치·실행 및 사용자 지정 마켓 추가 전면 거부(`OD-65`, `OD-132`). `egress` 경유 선언형 Tool과 웹 읽기 검사는 안전하게 유지 |

- **수명과 반출 통로 (`DP-29`, `QA-11`)**: 격리 공간은 Run과 workspace 사이에 절대 재사용하지 않는다. 격리 공간 내부에서 허용 목록 밖 도메인, IP 직접 접속, 사설 IP, 클라우드 메타데이터 주소, DNS 리바인딩(사설 IP 해석 도메인), 직접 DNS 조회의 6종 탈출 시도를 100% 차단한다. 출력 파일은 반출 통로에서 형식·악성 서명 검사(`F-530`)와 GP-6을 거친 뒤에만 반출한다.
- **R-19 브라우저 대행 확장 자리 (M2, `OD-24`, `OD-47`, `OD-49`, `OD-54`)**: 사용자 계정으로 외부 웹사이트를 조작하는 브라우저도 workspace별 격리 공간과 `egress` 프록시 안에서 구동한다. 자동화 탐지 우회·CAPTCHA 자동 풀이를 금지하고 차단 시 즉시 정지해 사용자 넘겨받기(`waiting_takeover`)로 전환한다. 로그인 넘겨받기 전 도메인 피싱 검증(`OD-49`)과 화면 중계 GP-7 통제(`OD-54`)를 강제한다.

### 6.4 서명 카탈로그 마켓플레이스와 설치본 내 자동 검증 (`OD-132`, `OD-169`)

- **서버리스 공식 마켓 (`CP-29`)**: 프로젝트가 **Ed25519**(`crypto/ed25519`)로 서명한 정적 카탈로그 파일(유효 기간 1일)과 digest 고정 패키지를 배포하며, 중앙 마켓 서버 없이 시작한다. 서명 오류, 판 번호 역행, 만료, digest 불일치 패키지는 100% 거부한다(`QA-14`).
- **독립 회수 목록 (`OD-140`, `OD-142`, `OD-145`)**: 공식 마켓을 끈 설치본도 5분 유효 기간의 공식 회수 목록(패키지 ID + digest 단위 회수, 사유 분류 포함)을 기본 수신한다. 망분리 환경에서 회수 목록을 끌 때는 마켓 설정 화면에서 본인 재확인을 거쳐야 하며 경고 배너를 상시 표시한다.
- **사용자 지정 마켓 5대 통제 (`OD-132`, `OD-153`)**: (1) 설치본 관리자만 서명 키 지문 직접 입력+본인 재확인으로 추가/제거, (2) `Plugin이름@마켓이름` 네임스페이스 강제 및 동일 workspace 내 사칭 이름 차단(`OD-153`), (3) 설치·업데이트마다 설치본 내부에서 `CP-30` 자동 검증(`F-623` 정적 검사·CycloneDX SBOM, `F-624` 글 GP-9 검사, `F-625` 격리 공간 동적 검사, `F-627` 보고서) 수행, (4) 사람 검토 필수 고위험 유형(`guard` Block, 결제 대행, `browser_session`, 공공 서비스, `D-C3`, 와일드카드 도메인, 완화 포함 Policy, `OD-57`)은 사용자 지정 마켓에서 설치 자동 거부, (5) 실행 중 방어(격리·Egress·agent별 권한 동의·가드)는 공식 Plugin과 동일하게 적용.
- **메타 정보와 로컬 평가 (`R-12`, `E-90`)**: 마켓 Listing은 제공 기능, 요구 권한 요약, 안전 검사 보고서, 사용자 별점·후기(GP-9 통과)를 반드시 포함한다. 셀프 호스팅에서는 평가를 설치본 내부에만 저장하고 외부로 전송하지 않는다.

---

## 7. 비개발자 Brain 버전 관리, 무캐시 바로 적용, 에르메스 오렌지 SPA 및 SSE Outbox

### 7.1 비개발자 Brain 편집과 `jcs-nfc-sha256-v1` 내용 해시 (`OD-164`, `OD-165`)

에이전트의 뇌(Brain)는 **성격과 말투(Persona)**, **할 줄 아는 일(Skill)**, **규칙(Policy)**으로 구성된다. 비개발자는 구조화된 양식 편집기(`UX-S-04`)에서 자연어와 토글로 편집하고, 고급 사용자는 텍스트 편집기(`F-203`)와 버전 간 Diff 비교(`F-212`)를 사용한다(`OD-164`). 같은 블록 조합이라도 Brain 버전을 바꿔 시험 실행과 블라인드 A/B 비교(`CP-17`, `OD-34`)로 성능을 최적화할 수 있다(`R-04`).

모든 불변 Brain version(`E-40`), workspace 정책 버전(`E-48`), Agent revision(`E-32`)은 **`jcs-nfc-sha256-v1`** 규칙으로 내용 해시를 산출해 무결성을 보장한다(`ADR-022`, `DP-26`).

1. **저장 시 문자열 정규화**: JSON 문자열 값과 키에 유니코드 **NFC**(`golang.org/x/text/unicode/norm`)와 줄바꿈 **LF** 단일화를 적용해 저장한다(NFKC 미사용). 검증 시 재정규화하지 않아 유니코드 판 변경에도 해시가 불변한다.
2. **I-JSON 엄격 검증**: 정규화 이후 중복 키 재검사(NFD/NFC 충돌 차단), 짝 없는 UTF-16 대리 코드값 거부, IEEE 754 배정밀도 안전 정수(`2^53 - 1`) 초과 수 거부를 수행하며 조용히 보정하지 않는다.
3. **RFC 8785 정준화 및 SHA-256**: 정준화된 UTF-8 바이트열에 SHA-256을 계산해 `hash_algo = 'jcs-nfc-sha256-v1'`과 함께 저장한다.
4. **Go 1.26 호환 및 Go 1.27 전환 경로 (`OD-165`)**: v0.1은 로컬 툴체인(`go 1.26`)에 맞춰 `internal/lib/canonicaljson` 인터페이스 뒤에 RFC 8785 정준화 + I-JSON 수/중복키 검사를 직접 구현하고 cyberphone RFC 8785 공식 테스트 벡터로 100% 검증한다. 향후 Go 1.27 업그레이드 시 구현 파일 1개만 표준 `encoding/json/jsontext`의 `Value.Canonicalize`로 교체한다.

### 7.2 무캐시 바로 적용(`QA-03`)과 구조적 완화 본인 재확인(`F-215`)

- **저장 즉시 반영 (`ADR-007`, `OD-10`, `QA-03`)**: 사용자가 `"저장하고 바로 적용"`을 누르면 불변 Brain version과 새 Agent revision이 생성되고 `live` 이름표가 즉시 새 revision을 가리킨다. `CP-20`은 Run 접수 시마다 `CP-16`의 `live`(또는 Trigger Pin) 원본을 캐시 없이 조회하므로, 저장 응답 이후 접수된 Run은 지연 0으로 새 뇌를 쓰며(옛 revision 사용 0건, 재컴파일·재시작 0회), 이미 실행 중인 Run은 시작 시 고정한 revision을 끝까지 유지한다.
- **후보 저장과 전진 되돌리기**: 검증 후 적용하려면 `"후보로 저장"`(`candidate` 이름표)으로 시험 실행과 비교를 거친 뒤 승격한다. 되돌리기는 과거 버전을 덮어쓰지 않고 과거 내용으로 **새 버전**을 생성해 감사 이력을 앞으로만 쌓는다(`UX-P-06`).
- **구조적 보안 완화 재확인 (`OD-164`, `OD-41`)**: 일반 Skill, Persona, 비보안 Policy 문구 수정은 재확인 없이 즉시 반영해 비개발자 튜닝 흐름을 매끄럽게 유지한다. 반면 (1) 자율 수준 상향, (2) 매번 묻는 행동 해제, (3) Egress 허용 도메인 확장, (4) `guard` Block 제거/비활성, (5) 비용·속도 한도 상향의 **5대 구조적 보안 완화**는(되돌리기 결과가 완화인 경우 포함) 5분 수명 본인 재확인 증표(`D-78`)를 요구하고 감사 로그에 남긴다.

### 7.3 React TypeScript 에르메스 오렌지 SPA (`UX-S-01`~`UX-S-10`)

웹 UI(`CP-01`, `web/`)는 `npm`(`package-lock.json`, `ignore-scripts=true`, React 19 + Vite + TypeScript 5.x, `OD-165`)으로 정적 번들을 빌드해 `core`가 직접 서빙한다(`ADR-008`).

- **에르메스 오렌지 디자인 시스템 (`design-tokens.md`, `R-15`)**: 대표 색상은 OKLCH 색 공간에서 정밀 설계한 따뜻하고 진한 오렌지 `color.primary.500 = #EE6600`(기획 원문의 에르메스 오렌지 계열 지향, 코드·토큰 식별자에는 제3자 상표명 미사용)이다. WCAG 2.2 AA 명암비(본문 4.5:1 이상) 준수를 위해 `primary.50`~`primary.600` 위에는 어두운 중립색(`color.neutral.950 = #1A1613`, 명암비 5.60:1)을, `primary.700`~`primary.950` 위에는 흰 글자를 사용한다. 오렌지는 주 버튼·승인 대기·알림 배지처럼 **사용자가 행동해야 할 곳**에만 제한적으로 사용한다(`UX-P-07`).
- **일관된 4단계 인지 모델과 접근성 (`R-06`, `UX-P-05`, `UX-P-09`)**: `시작(Trigger) > 행동(Action) > 결과(Result) > 답하기(Response)` 순서를 모든 화면에 통일하고, 기본 보기(비개발자 5분 온보딩)와 고급 보기(9단계 전체, 텍스트 Brain, L3)를 분리한다. 드래그 앤 드롭은 모두 버튼·키보드 조작을 병행하며 터치 영역 44px 이상과 색 외 아이콘·텍스트 병기를 강제한다.
- **10대 핵심 화면 구성 (`UX-S-01`~`UX-S-10`, M0 보안 센터 포함 `OD-164`)**:

| ID | 화면 이름 | 핵심 역할 | 주요 연동 CP |
|---|---|---|---|
| **UX-S-01** | 홈 | 내 에이전트 카드(상태·자율·가드 방패), 알림함, 빠른 시작 | `CP-15`, `CP-32` |
| **UX-S-02** | 에이전트 만들기 | 4단계 템플릿 마법사(무엇을 맡길지 → 이름/할 일 → 연결 → 시험 후 켜기) | `CP-15`, `CP-08`, `CP-17` |
| **UX-S-03** | 조립 | 5단계 단순 보기 / 9단계 고급 보기 블록 조립, 순서 변경, 고정 가드 자물쇠 표시 | `CP-15`, `CP-16` |
| **UX-S-04** | 뇌 편집기 | 양식/고급 텍스트 편집(`F-203`), 버전 이력·Diff(`F-212`), 시험·A/B 비교, 바로 적용 | `CP-18`, `CP-16`, `CP-17` |
| **UX-S-05** | 활동 기록 | 지난 실행 타임라인(`F-726`)과 예약·감시 예정 목록(`F-727`) | `CP-21`, `CP-20` |
| **UX-S-06** | 승인함 | 승인 대기, 차단 뒤 선택(`OD-152`), 정책 충돌 재확인, 넘겨받기(M2) 통합 처리 | `CP-22`, `CP-32` |
| **UX-S-07** | 마켓 | 서명 카탈로그 탐색, 메타 정보·평가·자동 검증 보고서 열람, 동의·설치 | `CP-28`, `CP-29`, `CP-30` |
| **UX-S-08** | 보안 센터 | 가드 차단 내역, 격리 상태(`F-502`), 연결된 서비스, 감사 사슬 검증기, 기억·자료 관리 | `CP-23`, `CP-25`, `CP-08`, `CP-10`, `CP-34`, `CP-35` |
| **UX-S-09** | 설정 | 알림·`"duck duck"` 소리·방해 금지, 작업 공간, 계정·세션·MFA·개발자 미리보기 안내 | `CP-03`, `CP-04`, `CP-14`, `CP-32` |
| **UX-S-10** | 대화 | 에이전트 대화, SSE 실시간 스트리밍, `"이렇게 했어요"` 4단계 요약, `"이거 잊어줘"` 기억 삭제 | `CP-02`, `CP-33`, `CP-35` |

- **안전한 렌더링과 `"duck duck"` 알림 (`F-706`, `OD-15`, `OD-44`, `OD-155`, `OD-170`)**: Model과 외부 출력은 스크립트 실행과 Markdown 외부 이미지 로딩을 차단해 XSS와 픽셀 유출(`TH-04`, `TH-12`)을 막는다. 소리 토큰은 `sound.notify.duckduck` 단일 토큰으로 통일하고 중요도(긴급/보통/낮음)는 화면 배너와 3단계 진동으로 구분한다. 앱이 열려 있을 때 `"duck duck"` 소리를 재생하고, 앱이 닫혀 있을 때는 `CP-32`(RFC 8291 페이로드 암호화) → `keys`(VAPID ES256 서명) → `egress`(송신) 3분할 경로로 Web Push를 전달한다(푸시에 결정 버튼 미포함 `SR-61`).

### 7.4 SSE Outbox 실시간 스트림 (`ADR-008`, `OD-162`, `OD-168`)

```mermaid
flowchart LR
  TX["CP-21 Run 상태 전이 트랜잭션"] --> LOCK["pg_advisory_xact_lock (수신 계정 해시)"]
  LOCK --> INS["CP-02 Outbox 패키지: ops.realtime_event INSERT (D-C3는 참조만)"]
  INS --> NOTIFY["PostgreSQL NOTIFY realtime_event"]
  NOTIFY --> CORE["CP-02 SSE 팬아웃 (core 다중 인스턴스)"]
  CORE --> ES["브라우저 EventSource (Last-Event-ID 이어받기)"]
```

1. **원자 기록과 순번 경합 차단 (`OD-168`)**: `CP-21`이 Run 상태를 바꾸는 트랜잭션 안에서 `CP-02` outbox 덧붙이기 패키지를 호출할 때 수신 계정별 `pg_advisory_xact_lock`을 건다. 이를 통해 `IDENTITY` `seq` 할당 순서와 트랜잭션 커밋 순서가 일치하므로 동시 쓰기 환경에서도 `Last-Event-ID` 재연결 시 이벤트 누락이 0건이다.
2. **암호화와 `D-C3` 비적재**: `ops.realtime_event.payload`는 workspace 데이터 키로 봉투 암호화하며(보존 24시간), `D-C3` 표지가 붙은 조각은 본문을 싣지 않고 원본 참조 ID만 실어 클라이언트가 권한·행 정책을 다시 통과해 API로 읽게 한다.
3. **수평 확장 팬아웃**: SaaS에서 `core` 인스턴스가 여러 대로 늘어나도 PostgreSQL `LISTEN`/`NOTIFY`를 트리거 신호로 삼고 실제 페이로드는 `members` 문맥으로 `E-112`에서 읽어 전달하므로 별도 메시지 브로커 없이 무상태 확장이 가능하다.

---

## 8. 품질 속성(`QA-01`~`22`), 데이터 보호(`DP-01`~`31`), 45개 ADR 및 `OD-163`~`172` 총괄 매트릭스

### 8.1 품질 속성 시나리오 (`QA-01`~`QA-22`)

| ID | 시나리오 | 핵심 측정 목표값 | 지탱하는 핵심 결정 |
|---|---|---|---|
| **QA-01** | 가드 판정 시간 | 규칙 단독 p95 10 ms 이하, 모델 포함 p95 150 ms 이하, 2초 초과 시 Fail-Closed | `ADR-001`, `ADR-015` |
| **QA-02** | 가드 장애 시 닫힘 | `guard` 중단 시 외부·Model 요청 유출 0건 | `ADR-006`, `ADR-014`, `ADR-015` |
| **QA-03** | Brain 무캐시 즉시 반영 | 저장 후 접수 Run의 옛 revision 사용 0건, 실행 중 변경 0건, 재컴파일 0회 | `ADR-007` |
| **QA-04** | 서버 재기동 후 Run 재개 | 완료 Step 재실행 0건, 동일 멱등 키 중복 쓰기 0건, 임대 1주기 내 이어받기 | `ADR-003` |
| **QA-05** | 앱 종료 후 백그라운드 완료·알림 | 접속 여부에 따른 결과 차이 0건, 완료 사건당 푸시 1건(낮음 제외) | `ADR-003`, `ADR-011` |
| **QA-06** | 장시간 대기 Run 자원 해제 | 대기 1,000건 기준 실행기 임대 0개, 15분 초과 잔존 격리 공간 0개 | `ADR-003`, `ADR-004` |
| **QA-07** | 에이전트 즉시 멈춤 | 정지 후 5초 경과 시 신규 Model·Tool 호출 0건 | `ADR-003` |
| **QA-08** | 다중 서버 세션 무효화 | 비밀번호 변경·세션 종료 후 1분 내 전 인스턴스 거부 100% | `ADR-009` |
| **QA-09** | 격리 공간 신속 생성 | KVM 없는 Linux VM(x86_64/arm64)에서 생성+첫 명령 p95 2초 이하 | `ADR-004` |
| **QA-10** | workspace 테넌트 완전 격리 | 교차 workspace API·검색·캐시·기억 조회 성공 0건 | `ADR-010`, `ADR-026`, `ADR-036` |
| **QA-11** | 격리 공간 6종 외부 탈출 차단 | 허용 밖 도메인·직접 IP·사설 IP·메타데이터·리바인딩·직접 DNS 통과 0건 | `ADR-014` |
| **QA-12** | Secret 비노출 보장 | Model 요청·운영 로그·격리 공간 환경변수/파일 내 Secret 원문 0건 | `ADR-012`, `ADR-014`, `ADR-030` |
| **QA-13** | Plugin 회수 신속 적용 | 회수 목록 유효 기간 5분 경과 후 신규 Run 실행 0건(`LISTEN`/`NOTIFY` 즉시 무효화) | `ADR-005`, `OD-160` |
| **QA-14** | 마켓 목록 위변조 차단 | 서명 불일치·판 번호 역행·만료 목록·digest 불일치 수용 0건 | `ADR-005` |
| **QA-15** | Model 제공자 장애 전환 | 120초 대기·2회 재시도 후 대체 Model 전환, 전환 시 GP-3 재검증 100%, 차단 요청 전환 0건 | `ADR-006` |
| **QA-16** | 단일 일반 Linux VM 설치 | 커널 5.6+ x86_64/arm64(KVM 없음)에서 6역할·PG·격리 확인 통과 | `ADR-001`, `ADR-002`, `ADR-004` |
| **QA-17** | 감사 로그 위변조 탐지 | 1건 수정·삭제 시 검증 도구 탐지율 100%, 1시간 주기 사슬 끝 외부 서명 | `ADR-012`, `ADR-034` |
| **QA-18** | 자료·기억 삭제 즉시 반영 | 삭제 응답 직후 Run Context 노출 0건, 자료 문서 즉시 물리 삭제, 기타 30일 물리 삭제 | `ADR-002`, `ADR-023`, `ADR-033` |
| **QA-19** | 종료 Run 원문의 백업 복호화 불가 | 종료 후 백업 복원 시 `D-53`/`D-55` 복호화 성공 0건(비백업 Run 키 파기) | `ADR-003`, `ADR-015`, `DP-04` |
| **QA-20** | 승인 인자 불변 실행 보장 | 승인 지문 불일치 실행 0건, GP-4 증표 없는 실행 수용 0건 | `ADR-015` |
| **QA-21** | 다중 `engine` 단일 실행기 보장 | 3인스턴스 장애 주입 시 동일 Run Step 중복 실행 0건 | `ADR-003` |
| **QA-22** | 예약 시각당 단일 Run 생성 | 동일 예정 시각 중복 Run 0건, 30분 초과 지연 건너뛰기, 정상 접수 p95 1분 이하 | `ADR-003` |

### 8.2 데이터 보호 통제 (`DP-01`~`DP-31`)

전체 31개 통제 중 **26개**가 M0/첫 구현(부분 포함)에 들어가며(`OD-162`, `OD-170`), 3개(`DP-19`, `DP-21`, `DP-22`)는 첫 공개 전(M2), 1개(`DP-25` 운영자 허락 경로)는 SaaS 전, 1개(`DP-12` 브라우저 로그인 상태)는 R-19 브라우저 확장(M2)에 적용된다.

| ID | 통제 요약 | 단계 | 대응 SR |
|---|---|---|---|
| **DP-01** | 모든 workspace 내용 레코드에 평문 메타 `grade`·`provenance` 저장(누락 시 `D-C2`/`external`) | M0 | SR-08, SR-30 |
| **DP-02** | workspace 내용 자산 전체를 workspace 키(`D-84`)로 봉투 암호화 + AAD 바인딩 | M0 | SR-51, SR-52 |
| **DP-03** | `D-C3` 값을 곁 표(`E-118`)로 분리해 `D-C3` 필드 키 추가 암호화, 30일 후 자리표시자 치환 | M0 | SR-52, SR-64, SR-65 |
| **DP-04** | `D-53`/`D-55`를 `guard` 전용 비백업 Run 키로 암호화, Run 종료 시 즉시 폐기 | M0 | SR-64, SR-65 |
| **DP-05** | 키 원문 `keys` 프로세스 내부 한정, F-828 인증 호출자만 RPC 허용, 키 추출 API 금지 | M0 | SR-52, SR-58 |
| **DP-06** | 주요 키 1년 정기 교체 및 침해 의심 즉시 교체(DEK 재래핑 후 옛 판 폐기) | M0 | SR-52 |
| **DP-07** | 계정 단위 자산(`D-01`, `D-02`, `D-17` 주소, `D-73`, `D-76`)을 계정 키(`D-95`)로 암호화 | M0(폐기 M2) | SR-64 |
| **DP-08** | `D-C4` 비밀은 시크릿 저장소 전용(쓰기 전용, 참조 이름만 외부 노출) | M0(`D-87`/`88` M2) | SR-35, SR-48, SR-53, SR-54 |
| **DP-09** | 시크릿 원문은 4조건(지정 부품 `egress`·동일 workspace·허용 목적지·활성) 충족 시만 내주기 | M0 | SR-35, SR-48, SR-53 |
| **DP-10** | 연결 끊기·만료·회수·삭제 시 즉시 내주기 중단, 폐기 및 발급처 철회 요청 | M0 | SR-53, SR-64 |
| **DP-11** | 비밀번호 Argon2id(19 MiB 이상), 토큰·증표 SHA-256 해시, 짧은 묶기 코드는 HMAC 전용 | M0 | SR-02, SR-53 |
| **DP-12** | 브라우저 로그인 상태(`D-87`) Run 밖 시크릿 저장소 전용·30일 미사용 만료·화면 미전송 | M2(R-19) | SR-47, SR-48, SR-53 |
| **DP-13** | 운영 로그 `CP-11` 단일 창구·허용 목록·workspace 로그 키 HMAC 마스킹 | M0 | SR-55 |
| **DP-14** | 감사 로그 사건 정보 전용, 사람 식별자 가명화 + 분리 스키마 풀이 표(`E-25`) | M0 | SR-55, SR-56 |
| **DP-15** | 감사 표 추가 전용 DB 권한(`audit_writer`), 암호문 해시 사슬 + 1시간 외부 서명 파일 | M0 | SR-56, SR-57 |
| **DP-16** | 감사 로그 1년+ 보존(감사 보관 키), workspace 삭제 후 사람 재연결 불가 | M0(구간 삭제) | SR-57, SR-64 |
| **DP-17** | 자산별 보존 기한 단일 표와 `CP-13` 일일 `retention` 정기 정리 집행 | M0(일부 M2) | SR-31, SR-64, SR-65 |
| **DP-18** | 삭제 조정자를 통한 원본 및 파생 데이터(요약·기억·색인·캐시·산출물·내보내기) 연쇄 삭제 | M0(조정자) | SR-64 |
| **DP-19** | workspace 전체 삭제 시 소유자 재확인(72시간)→잠금·시크릿 폐기→7일 유예→`D-84` 폐기 | M2 | SR-52, SR-64 |
| **DP-20** | 데이터·키 백업 짝 보존(35일 상한), 복원 시 삭제 장부(`D-94`) 멱등 재적용 | M0 | SR-64 |
| **DP-21** | 계정 탈퇴 시 즉시 세션·연결 종료, 30일 유예 후 물리 삭제 및 계정 키(`D-95`) 폐기 | M2 | SR-02, SR-64 |
| **DP-22** | 내보내기 묶음에서 `D-C4`·`D-53`·`D-55`·`D-77` 제외, 1회성 24시간 링크·7일 자동 삭제 | M2 | SR-53, SR-64 |
| **DP-23** | `CP-05` 강제 거르기 + DB `FORCE RLS` + AEAD AAD 3중 workspace 격리 | M0 | SR-03, SR-51 |
| **DP-24** | 캐시·색인·파일 경로·대기열·Plugin 저장 영역의 `workspace_id` 선두 네임스페이스 분리 | M0 | SR-35, SR-47, SR-51 |
| **DP-25** | 운영자 기본 열람 차단(`F-817` 허락 시 감사 기록), 키·`D-C4`는 허락 시에도 열람 불가 | SaaS(DP-05 M0) | SR-58 |
| **DP-26** | Brain version·Agent revision 불변 저장 및 `jcs-nfc-sha256-v1` 내용 해시 검증 | M0 | SR-05, SR-06 |
| **DP-27** | Model 제공자 보존·미학습 조건 기록(`D-85`) 없으면 호출 차단, 단일 호출 단일 workspace | M0 | SR-24, SR-25 |
| **DP-28** | 기억 항목 출처·생성 Run 기록 및 만료(`external`/D-C3 30일, `owner`/선호 180일) | M0 | SR-30, SR-31 |
| **DP-29** | Sandbox와 대리 값 대응표(`D-58`) Run별 신규 생성·종료 즉시 폐기(비재사용) | M0 | SR-47, SR-48 |
| **DP-30** | 고유식별정보 원문 저장 전면 금지(GP-1/GP-8 자리표시자 치환, `D-53` 일시 보관 후 파기) | M0 | SR-24, SR-65 |
| **DP-31** | 검색 색인·임베딩의 원본 등급 상속 및 암호화 보호(M0 앱 내 코사인 계산 잠정 적용) | M0 | SR-08, SR-51, SR-52, SR-64 |

### 8.3 45개 아키텍처 결정 기록(ADR) 총괄 매트릭스

Phase 3에서 채택된 45개 ADR 전부(상태: `받아들임`)와 주요 결정 요약은 다음과 같다.

| 영역 묶음 | ADR ID | 결정 제목 요약 | 핵심 연관 QA / DP |
|---|---|---|---|
| **뼈대 (16)** | **ADR-001** | 단일 Go 바이너리를 6역할(`core`, `engine`, `guard`, `egress`, `sandboxd`, `keys`)로 분리 구동 | QA-02, QA-16, QA-20 |
| | **ADR-002** | 셀프 호스팅·SaaS 모두 PostgreSQL 단일 엔진(기준 18, 하한 17), 색인 동일 DB | QA-10, QA-16, QA-18 |
| | **ADR-003** | 작업 대기열·예약·장기 Run·감시를 PostgreSQL 작업 표(`SKIP LOCKED`)와 실행기 임대로 구현 | QA-04, QA-06, QA-07, QA-21, QA-22 |
| | **ADR-004** | 격리 런타임은 gVisor(`runsc` systrap) 기본, `sandboxd` 뒤 어댑터 은닉 | QA-09, QA-11, QA-16 |
| | **ADR-005** | Plugin 4종 실행 방식 어댑터화, `container`는 격리 공간 안 MCP stdio, `F-610` 직전 확인 | QA-13, QA-14 |
| | **ADR-006** | Model 연결 층(`CP-09`)을 `egress`에 배치, GP-3 Ed25519 증표 검증 후 제공자 키 부착 | QA-02, QA-12, QA-15 |
| | **ADR-007** | Brain·revision 불변 내용 해시 저장, 이름표는 Run 접수마다 무캐시 원본 조회 | QA-03 |
| | **ADR-008** | 웹 UI는 React SPA, API는 REST+JSON, 실시간은 SSE Outbox + PostgreSQL `LISTEN`/`NOTIFY` | QA-05, QA-08 |
| | **ADR-009** | 세션은 DB 해시 저장 불투명 토큰(HttpOnly 쿠키), 본인 재확인은 5분 단기 증표 | QA-08 |
| | **ADR-010** | 멀티 테넌트는 공유 스키마 + `workspace_id` + `CP-05` 강제 거르기 + DB 행 단위 보안 | QA-10 |
| | **ADR-011** | 앱 밖 알림은 Web Push(VAPID) 기본, `CP-32` 암호화·`keys` 서명·`egress` 송신 분담 | QA-05 |
| | **ADR-012** | 운영 로그는 `CP-11` 허용 목록 마스킹, 감사 로그는 추가 전용 DB 표·해시 사슬·외부 서명 | QA-12, QA-17 |
| | **ADR-013** | `Apache-2.0` 영역을 `spec/`, `sdk/`, `clients/`로 물리 분리하고 AGPL 핵심 import 차단 | 라이선스 불변식 |
| | **ADR-014** | 모든 외부 연결은 `egress` 단일 출구(유일 예외: 외부 KMS 선택 시 `keys` 주소 1개) | QA-02, QA-11, QA-12 |
| | **ADR-015** | `guard` 독립 프로세스·독립 논리 DB, GP-3/GP-4 Ed25519 판정 증표 및 `guard` 전용 Run 키 | QA-01, QA-02, QA-19, QA-20 |
| | **ADR-016** | 미정 엔티티 저장 위치 확정(플랫폼 판·파일·캐시·`E-25`·`D-96`) 및 운영 표 3종 정의 | QA-04, QA-10, QA-16, QA-18 |
| **논리 모델 (5)** | **ADR-020** | 모든 식별자는 무작위 불투명 UUIDv4(`gen_random_uuid()`), 시각·순서·테넌트 정보 배제 | SR-03, SR-51 |
| | **ADR-021** | 7개 테넌트 범위 중 단일 범위 지정, workspace·agent·Run 엔티티 전부 `workspace_id` 직접 보유 | DP-23, QA-10 |
| | **ADR-022** | 버전은 불변 기록 + 이동 이름표로 분리, 내용 해시는 `jcs-nfc-sha256-v1` | DP-26, QA-03 |
| | **ADR-023** | 지우기 5방식(논리·즉시 물리·자리표시자·내용 지움·키 폐기)과 모델 수준 파생 참조 강제 | DP-17~DP-19, QA-18 |
| | **ADR-024** | 동적 등급·출처 엔티티 33개에 레코드 단위 `grade`/`provenance`/`suspicion` 표지 부여 | DP-01, SR-08 |
| **물리 스키마 (4)** | **ADR-025** | 감싼 본문(`body`/`wrapped_dek`/`key_version`)과 평문 칸 분리, `(workspace_id, id)` 복합 키 참조 | DP-02, DP-23 |
| | **ADR-026** | 트랜잭션 로컬 `ddk.*` 설정 + `ctx.*()` 함수 5문맥, 112표 전체 `FORCE RLS` + 역할별 정책 | DP-23, QA-10 |
| | **ADR-027** | 감사 사건 월 파티션 설계(v0.1은 `OD-168` 단일 표+DB 유일성), 보존은 사슬 단위 `DELETE`+`VACUUM` | DP-15, DP-16 |
| | **ADR-028** | PostgreSQL 18 기준 판, 17 이상 지원 하한(`MAINTAIN` 권한 요구) | QA-16 |
| **데이터 보호 (10)** | **ADR-030** | 시크릿 보관 기본은 설치본 내 암호화 저장소, 외부 Vault/OpenBao는 2단계 선택 연동 | DP-08~DP-10 |
| | **ADR-031** | 키 계층(루트 보호 3종 → 주 키 → 범위별 키)과 역할별 키 사용·메모리 키 예외 3종 | DP-05, DP-06 |
| | **ADR-032** | workspace 내용 자산 전 등급 봉투 암호화, 키 폐기는 workspace·Run·계정 3단위만 | DP-02, DP-19 |
| | **ADR-033** | `CP-13` 삭제 조정자 + 설치본 데이터 키 암호화 삭제 장부(`D-94`) + 백업 복원 재적용 | DP-18, DP-20 |
| | **ADR-034** | 감사 로그 암호문 해시 사슬(바이트 인코딩 규격), `keys` 서명 사슬 끝 외부 파일 보관 | DP-14~DP-16, QA-17 |
| | **ADR-035** | 운영 로그 `CP-11` 단일 창구 허용 목록 + workspace 로그 키 HMAC + 수집기 2차 마스킹 | DP-13, QA-12 |
| | **ADR-036** | 저장 계층 3중 workspace 격리(`CP-05` + `FORCE RLS` + AAD)와 네임스페이스 선두 분리 | DP-23, DP-24, QA-10 |
| | **ADR-037** | 검색 색인·임베딩 보호(M0 앱 내 복호화 코사인 유사도 계산 잠정, 지연 초과 시 `pgvector`) | DP-31, QA-18 |
| | **ADR-038** | 로그인 인증 정보 Argon2id/SHA-256 해시 및 `E-01`~`E-03` 계정 키(`D-95`)·설치본 조회 키 HMAC | DP-07, DP-11, DP-21 |
| | **ADR-039** | `D-C3` 곁 값(`E-118`) 본문 분리 저장·필드 키 추가 암호화·30일 기한 삭제(자리표시자 치환) | DP-03, DP-30 |
| **의존성·공급망 (10)** | **ADR-040** | 핵심 의존성은 허용 목록(MIT/BSD/Apache-2.0/ISC 등)으로만 판정, copyleft·소스공개형 금지 | 이중 라이선스 |
| | **ADR-041** | `Apache-2.0` 영역 독립 의존성 그래프 + 코드 import 3대 경계(라이선스·역할·workspace) 기계 검사 | INV-7, `archcheck` |
| | **ADR-042** | 외부 프로세스 도구는 프로세스 경계 분리 + `THIRD_PARTY_NOTICES`·대응 소스 고지 | 라이선스 준수 |
| | **ADR-043** | Go 의존성은 `go-licenses v2`, `govulncheck`, `OSV-Scanner v2`로 검사 | TH-37, SR-44 |
| | **ADR-044** | 웹 UI 의존성은 번들 기준 라이선스 검사 + `OSV-Scanner` + 레지스트리 서명 검증 | TH-37 |
| | **ADR-045** | 배포물(바이너리·웹 번들·이미지) 및 Plugin 검사(`F-623`) 모두 CycloneDX JSON SBOM 표준 | TH-36, SR-40 |
| | **ADR-046** | 잠금 파일 고정(`go.sum`/`package-lock.json`), 설치 스크립트 차단, 새 판 3일 유예 원칙 | TH-37 |
| | **ADR-047** | 신규 의존성 추가 시 가짜 패키지 검증과 사유 기록·사람 검토 필수 | TH-37 |
| | **ADR-048** | CI Action 전체 커밋 SHA 고정, 도구 체크섬, 컨테이너 이미지 `@sha256` digest 고정 | TH-37, SR-44 |
| | **ADR-049** | 표준 라이브러리 최우선, 암호 원시 연산 자체 구현 금지, 유지보수·라이선스 기준 선정 | 전반 |

### 8.4 `OD-163`~`OD-172` 실전 개정·확정 매트릭스

2026-12-14 전수 재검토를 통해 Phase 3 설계의 7대 보안 불변식은 유지하면서 실전 구현 병목과 결함을 해소한 10개 결정(`OD-163`~`OD-172`)의 총괄표다.

| OD | 주제 | 기존 대비 개정·확정 내용 | 영향 구성 요소·영역 |
|---|---|---|---|
| **OD-163** | 수직 마일스톤(M0→M1→M2) 및 7대 불변식 | 165 P0 일괄 구현 대신 실동작 핵심 수직 스택(M0) 우선 완성, 7대 보안 불변식 고정 | 전체 |
| **OD-164** | 핵심 UX·기능 우선순위 보정 | `F-103`(에이전트 삭제), `F-212`(Brain Diff), `F-203`(텍스트 Brain), `F-303`(웹훅 Trigger), `UX-S-08`(보안 센터) M0 승격. `F-215` 재확인을 5대 구조적 보안 완화로 정교화 | `CP-01`, `CP-15`, `CP-18`, `CP-20` |
| **OD-165** | 로컬 개발 툴체인 정렬 | Go 최소 판 `go 1.26`(`internal/lib/canonicaljson`으로 `jcs-nfc-sha256-v1` 구현·테스트 벡터 검증), 웹 UI `npm`(`ignore-scripts=true`, React 19/Vite/TS 5.x), PostgreSQL 17+ 유지 | 빌드·CI·`CP-18`·`web/` |
| **OD-166** | 3단 샌드박스 격리 드라이버 | `isolated`(Linux gVisor) / `container_runc_dev`(macOS/Rancher 개발용 `--sandbox-dev-runc` 강화 Docker + UI 배너) / `no_isolation`(Fail-Closed) | `CP-25`, `CP-01` |
| **OD-167** | 로컬 런처·배치 RPC·5-역할 계약 | 6역할 멀티프로세스 `duckduck up` 슈퍼바이저, `keys` 배치 DEK/HMAC RPC 추가(22+2), 역할별 5개 `keys` 클라이언트 계약 + `tools/archcheck` | `cmd/`, `CP-06`, `tools/archcheck` |
| **OD-168** | 물리 스키마 실전 결함 4건 수정 | `E-112` `pg_advisory_xact_lock`, `E-46`/`E-49` 평문 참조 키 컬럼, `E-24`/`E-105` `snake_case` `CHECK` + `spec/registries/`, `audit_event` v0.1 단일 표 `UNIQUE NULLS NOT DISTINCT` | SQL 마이그레이션, `CP-02`, `CP-10`, `CP-13` |
| **OD-169** | Phase 4 미결 기술 7종 확정 | 암호 본문 `{"v":1,...}` JSON, `keys` `0600` 파일 3영역, `D-94` 로컬 추가 전용 파일+DB 미러, 카탈로그 Ed25519 서명, `table -> owner role` ACL, M0 앱 내 배치 DEK 벡터 검색, `D-39` 1시간 스윕 | `CP-05`~`07`, `CP-13`, `CP-18`, `CP-29`, `CP-34` |
| **OD-170** | 문서 모순·낡은 헤더 일괄 보정 | `sound.notify.duckduck` 단일 토큰 정렬, `D-93` 누락 보완, Phase 3 완료 문서 헤더 및 MVP-B DP 개수(26개) 최신화 | 거버넌스·아키텍처 문서 |
| **OD-171** | 저장소 초기화·공개 위생·`tools/` 편입 | Git 원격 연결(`0xmhha/duckduck`), Apache-2.0 `LICENSE` 분리 배치, `README`/`CONTRIBUTING`/`SECURITY`/`CLA`/`DCO` 작성, `tools/archcheck` 저장소 버전 관리 | 저장소 루트, `spec/`, `sdk/`, `clients/`, `tools/` |
| **OD-172** | Phase 6 자동 검증 게이트 | 실제 PG 17+, 실제 6역할 UDS 멀티프로세스, `go test -race`, Docker 격리 시험, `tools/archcheck`, 웹 빌드/테스트, `betterleaks` 결과를 `test-verification-master.md`에 실측 기록 | Phase 6 검증 |

### 8.5 보안 요구사항(SR)과 위협(TH) 커버리지 요약

Phase 3 정합 검증 기준(`architecture.md` 7.3~7.4절):

- **보안 요구사항 (`SR-01`~`SR-67`)**: 67개 중 66개가 전담 CP에 배정(미배정 1개 `SR-15`는 범위 밖 다중 에이전트 위임), 54개가 ADR·QA·DP 중 하나 이상으로 구조 통제되며 나머지 13개(단일 영역 규칙)는 담당 CP feature 수용 기준으로 검증한다.
- **위협 (`TH-01`~`TH-63`)**: 63개 중 62개가 방어 CP에 배정(미배정 `TH-18`은 위임 범위 밖), 58개가 ADR·QA·DP에 직접 또는 SR 경유로 연결된다.

---

## 9. 이중 라이선스 물리 경계, `tools/archcheck` 및 3단 배포 토폴로지

### 9.1 이중 라이선스 물리 경계와 기여·공급망 거버넌스 (`licensing.md`, `ADR-013`, `ADR-040`~`048`)

DuckDuck은 핵심 플랫폼의 상용 라이선스 판매 가능성과 플러그인 생태계의 자유로운 확장을 동시에 보장하기 위해 저장소를 세 영역으로 물리 분리한다.

| 저장소 영역 | 경로 | 라이선스 (SPDX) | 외부 기여 절차 | 허용 제3자 의존성 규칙 |
|---|---|---|---|---|
| **플랫폼 핵심** | `cmd/`, `internal/`, `web/`, `tools/` 및 그 외 전체 | `AGPL-3.0-only` (상용 이중 라이선스 병행) | **CLA** (상용 재라이선스 권한 부여, `L-02` 확정 전 자리표시자) | 허용형 라이선스만 링크(`MIT`, `BSD-2/3`, `Apache-2.0`, `ISC`, `PostgreSQL`, `Zlib` 등). 제3자 GPL/LGPL/AGPL·`SSPL`/`BUSL` 전면 금지(`ADR-040`) |
| **공개 규격·SDK·클라이언트** | `spec/`, `sdk/`, `clients/` (각 디렉터리 `LICENSE` 별도 비치) | `Apache-2.0` | **DCO** (`git commit -s` `Signed-off-by`) | 핵심보다 엄격하게 순수 허용형만 허용(`MPL-2.0` 검토 예외도 불가). **핵심 모듈 import 0건**(`ADR-013`, `ADR-041`) |
| **외부 프로세스 도구** | 배포 묶음·컨테이너(PostgreSQL, gVisor `runsc`, Docker/containerd 등) | 각 도구 원 라이선스 | 해당 없음 | 핵심 바이너리에 미링크. 배포 시 `THIRD_PARTY_NOTICES` + CycloneDX SBOM + (GPL 도구 포함 시) 대응 소스 제공(`ADR-042`, `ADR-045`) |

**공급망 방어 (`ADR-043`~`ADR-048`)**:
- Go: `go.sum` + `GOSUMDB=sum.golang.org` 유지, `-mod=readonly`, `go-licenses v2` + `govulncheck` + `OSV-Scanner v2` 검증.
- TypeScript(`web/`): `npm ci` + `ignore-scripts=true` + 정확한 버전 고정 + `npm audit signatures` + `npm sbom` + 번들 라이선스 검사.
- CI/컨테이너: GitHub Actions 전체 커밋 SHA 고정, 베이스·외부 도구 이미지 `@sha256` digest 고정, 외부 PR 빌드 비밀 차단.

### 9.2 `tools/archcheck` 기계적 의존성·아키텍처 경계 검사 (`dependency-policy.md` 7장, `OD-167`, `OD-171`)

아키텍처 경계는 코드 리뷰에만 기대지 않고 저장소 내 `tools/archcheck`(`go list -deps -test -json ./...` + `go/analysis` + SQL 검사기)로 모든 PR과 푸시에서 자동 강제한다.

| 검사 축 | 기계적 강제 규칙 | 위반 시 결과 |
|---|---|---|
| **라이선스 경계** | `spec/`, `sdk/`, `clients/` 각각 `GOWORK=off`로 의존성 그래프를 펼쳐 핵심 `Module.Path` 참조 0건 확인. `spec/`은 최하위, `sdk/`와 `clients/` 상호 import 금지. TS `tsconfig.json` `composite: true` + `package.json` 검사 | CI 즉시 실패 |
| **6역할·호출 허용 표 경계** | `internal/role/<role>/internal/...` 배치로 역할 간 직접 import를 Go 컴파일러가 1차 차단. 역할 시작 패키지는 `cmd/duckduck`만 import. 역할 간 호출은 컴파일된 호출 허용 표에 등록된 계약 패키지만 허용 | 컴파일 오류 / CI 실패 |
| **민감 능력(Capability) 봉쇄** | 외부 HTTP(`net/http.Client`, `net.Dial`)는 `egress` 트리(및 `keys` 루트 보호 패키지 1곳, 프록시 환경변수·`InsecureSkipVerify` 금지)에만 허용. 컨테이너 런타임은 `sandboxd`, DB 드라이버는 `CP-05`, 가드 DB는 `guard`, 표준 로그(`fmt.Print`/`slog.Info`)는 `CP-11` 외 전역 금지 | `go vet -vettool` / `archcheck` 실패 |
| **12 DB 계정·문맥·Outbox 경계** | 12개 DB 계정 패키지는 지정 트리(`migrator`→`core` 기동, `audit_writer`/`pseudonym_reader`→`CP-10`, `retention`→`CP-13`, `queue_picker`→`CP-37`, `guard_migrator`→`guard` 기동)만 import하며 손잡이 타입 공개 반환 금지. `ddk.` 및 `set_config` 리터럴은 `CP-05` 문맥 패키지 밖 전면 금지. `ops.realtime_event` 리터럴은 `CP-02`와 Outbox 덧붙이기 패키지 밖 금지 | CI 즉시 실패 |
| **workspace 횡단 11개 참조 경계** | 범위별 독립 Go 식별자 타입(`WorkspaceID`, `AccountID`, `AgentID`, `RunID`, `MarketID`) 강제. 신고(`E-72`/`E-94`), 익명 집계(`E-28`), 에이전트 내보내기 타입이 `WorkspaceID` 필드를 품지 않도록 타입 검사. `CP-03`→`CP-04` 순환 금지, 마켓(`CP-29`/`CP-30`)의 workspace 저장 코드 참조 금지 | CI 즉시 실패 |

### 9.3 3단 배포 토폴로지 (로컬 개발 / Linux 단일 VM 셀프 호스팅 / SaaS 멀티 테넌트)

동일한 6역할 Go 바이너리와 React SPA 정적 번들을 설정과 인프라 배치만 바꿔 세 환경에 일관되게 배포한다.

```mermaid
flowchart TB
  subgraph SELF["1. Linux 단일 VM 셀프 호스팅 (x86_64/arm64, 커널 5.6+, KVM 불필요)"]
    direction TB
    S_USER["사용자 브라우저 (HTTPS)"] --> S_CORE["core (OS: duckduck-core)"]
    S_CORE --- S_UDS["호스트 내부 UDS + F-828 Ed25519"]
    S_UDS --- S_ENG["engine (OS: duckduck-engine)"]
    S_UDS --- S_GRD["guard (OS: duckduck-guard)"]
    S_UDS --- S_SBX["sandboxd (OS: duckduck-sandboxd)"]
    S_UDS --- S_EGR["egress (OS: duckduck-egress, 유일한 외부 출구)"]
    S_UDS --- S_KEY["keys (OS: duckduck-keys)"]
    S_SBX --> S_RUNSC["gVisor runsc systrap 컨테이너들"]
    S_RUNSC -->|"전용 proxy 경로"| S_EGR
    S_CORE --> S_PG[("PostgreSQL 17+/18: MAIN_DB + GUARD_DB")]
    S_ENG --> S_PG
    S_GRD --> S_PG
    S_EGR --> S_PG
    S_SBX --> S_PG
    S_KEY --> S_PG
    S_KEY --> S_KF[("0600 키 저장소 + 데이터 밖 루트 키 파일")]
    S_CORE --> S_FS[("로컬 파일 저장소 (workspace_id 접두사)")]
    S_SBX --> S_FS
  end

  subgraph SAAS["2. SaaS 멀티 테넌트 확장 (동일 바이너리 수평 확장)"]
    direction TB
    M_LB["L7 로드 밸런서 (HTTPS)"] --> M_CORE["core x N (무상태 + LISTEN/NOTIFY)"]
    M_CORE --- M_NET["내부망 HTTPS (mTLS + F-828 Ed25519)"]
    M_NET --- M_ENG["engine x N (SKIP LOCKED 공정 배분)"]
    M_NET --- M_GRD["guard x N"]
    M_NET --- M_EGR["egress x N (공유 계수기 Valkey)"]
    M_NET --- M_KEY["keys x 2+ (외부 KMS/HSM 1개 예외 연결)"]
    M_NET --- M_SBX["전용 sandboxd 노드 x N (gVisor 또는 KVM microVM)"]
    M_SBX --> M_EGR
    M_CORE --> M_PG[("관리형 PostgreSQL 주 서버 + 읽기 사본")]
    M_ENG --> M_PG
    M_GRD --> M_PG
    M_EGR --> M_PG
    M_SBX --> M_PG
    M_KEY --> M_PG
    M_CORE --> M_OBJ[("객체 저장소 (workspace_id/ 접두사)")]
    M_SBX --> M_OBJ
  end

  EXT["외부 인터넷 (LLM 제공자, 공식 연동 API, Web Push, 서명 카탈로그)"]
  S_EGR -->|"nftables 유일 허용"| EXT
  M_EGR -->|"네트워크 정책 유일 허용"| EXT
```

| 항목 | macOS (arm64) 로컬 개발 (`OD-165`~`167`) | Linux 단일 VM 셀프 호스팅 (첫 배포) | SaaS 멀티 테넌트 확장 (보안 점검·`L-01` 후) |
|---|---|---|---|
| **호스트·툴체인** | macOS arm64, `go 1.26`, `npm`/Node 24, Homebrew PG 17+, Rancher Desktop | 일반 Linux VM(커널 5.6+, x86_64/arm64, **KVM 불필요**) | Kubernetes/VM 클러스터 + 전용 격리 실행 노드 |
| **프로세스 기동** | `duckduck up` 슈퍼바이저가 6역할 자식 프로세스 기동 | `systemd` 6유닛 또는 컨테이너 묶음(6 OS 사용자) | 역할별 독립 수평 스케일링 그룹 |
| **역할 간 통신** | 로컬 UDS + F-828 Ed25519 토큰 | `/run/duckduck/*.sock` UDS + F-828 토큰 | 내부망 HTTPS + F-828 토큰 |
| **격리 런타임** | `--sandbox-dev-runc` 강화 Docker(`container_runc_dev`) + UI 배너 | gVisor `runsc` systrap(`isolated`, p95 2초) | gVisor 또는 KVM 노드에서 profile별 microVM(Kata/Firecracker) |
| **데이터·파일 저장** | 로컬 PostgreSQL 17+ 2-DB + 로컬 디렉터리 | 단일 PostgreSQL 17+/18 2-DB + 로컬 디스크 + 35일 짝 백업 | 관리형 PostgreSQL(주+읽기 사본) + 객체 저장소 + Valkey 공유 계수기 |
| **비밀·루트 키** | 로컬 `0600` 키 파일 저장소 + 역할별 비밀 파일 | 데이터·백업 밖 루트 키 파일(또는 봉인 해제/외부 KMS) + `0400` `D-96` | 외부 KMS/HSM 연동 권장 + Vault Agent `0400` 파일 주입 |
| **네트워크 통제** | 앱 레벨 `CP-26` + `tools/archcheck` | OS `nftables`로 `egress`(및 KMS 예외) 외 외부 송신 차단 | 노드 방화벽·네트워크 정책으로 격리 노드→`egress` 단일 경로 강제 |
| **운영·과금** | 설치본 관리자 단일 역할 | 설치본 관리자 단일 역할(`OD-147`), `D-23` 미사용 | 운영자 역할 분리 + `F-817` 고객 데이터 접근 허락 + `D-23` 과금 활성화 |

### 9.4 법무 게이트(`L-01`~`L-12`)와 Phase 6 실측 검증 게이트(`OD-172`)

- **단계별 법무 게이트 (`decisions.md` 4장)**: 첫 외부 기여 전 `L-02`(CLA 권리 주체), 첫 외부 마켓 개방 전 `L-03`(Plugin과 AGPL 경계), 첫 공개 전 `L-06`(타인 기억 삭제)·`L-08`(법정 보존 기한)·`L-09`(연령 확인)·`L-12`(GPL 외부 도구·웹 번들 배포 해석), 브라우저·결제(M2) 전 `L-04`/`L-05`/`L-07`, 팀 workspace 전 `L-10`, `MPL-2.0` 도입 전 `L-11`, SaaS 개방 전 `L-01`(국내 SaaS 사업자 의무)을 순차 완료한다.
- **Phase 6 설계 대비 구현 실측 검증 (`OD-172`)**: M0 구현 직후 실제 PostgreSQL 17+ 2-DB(`FORCE RLS` 교차 테넌트 시험 포함), 실제 6역할 UDS 멀티프로세스(F-828 위조·호출 허용 표 위반·`guard` 장애 Fail-Closed·Ed25519 증표 위조 시험), `go test -race`, 강화 Docker 격리 시험, `tools/archcheck`, 프론트엔드 빌드·타입검사·단위 테스트, `betterleaks` 비밀 누출 검사를 모두 실측하고 결과를 `docs/60-verification/test-verification-master.md`에 추적 가능하게 남긴다.
