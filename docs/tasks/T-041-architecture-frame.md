# T-041 전체 아키텍처 뼈대

- 상태: done
- 단계: Phase 3 (전체 아키텍처)
- 지시자: orchestrator
- 담당: worker-architecture
- 지시일: 2026-12-11
- 선행 작업: T-040 (Phase 2 끝)
- 실행 설정: Opus 5.5, effort xhigh

## 1. 지시

### 목표

DuckDuck의 전체 아키텍처 뼈대를 만든다. 품질 속성 시나리오, 구성 요소와 책임, 배치, 실행 흐름, 핵심 아키텍처 결정(ADR)을 낸다. Phase 4 모듈 설계와 구현은 이 문서가 정한 구성 요소 경계 위에서 나뉜다. 그래서 구성 요소는 기능이 아니라 "무엇이 바뀔 수 있는가"를 숨기는 기준으로 나눈다.

### 입력 (반드시 읽을 문서)

- `docs/00-governance/project-brief.md`, `glossary.md`, `licensing.md`, `task-protocol.md`
- `docs/00-governance/decisions.md`: 3장 사용자 결정 표, 그리고 OD-01~OD-153 가운데 이 작업에 닿는 것
- `docs/30-architecture/README.md`: 파일 주인, ADR 번호 범위, ADR 양식
- `docs/20-features/F-100-assembly.md` ~ `F-900-knowledge-memory.md`: 영역마다 1장(범위), 2장(데이터 흐름), 3장(feature 목록)은 다 읽는다. 4장 상세는 필요한 feature만 읽는다.
- `docs/20-features/integration/final-check.md` 3장(P0 표), 4장(첫 공개 전 필수 목록)
- `docs/20-features/integration/consistency-report.md` 6장(숫자 표)
- `docs/20-features/integration/first-release-options.md` 5.3절(첫 구현 범위 B)
- `docs/20-features/integration/data-assets.md` 6.2절(feature와 데이터 자산)
- `docs/10-planning/threat-model.md`(신뢰 경계 TB, 위협 TH, 보안 요구 SR), `threat-model-addendum.md`
- `docs/10-planning/research/` 아래 6개(sandbox, autonomy, brain-versioning, guard-dlp, plugins-marketplace, reference-agents)
- `docs/10-planning/ux-concept.md`(화면과 앱 구성을 볼 때만)

### 산출물 (이 경로 밖에는 쓰지 않는다)

- `docs/30-architecture/architecture.md`
- `docs/30-architecture/adr/ADR-001-*.md` ~ `ADR-019-*.md`

### 경계 (다른 작업이 맡는 것)

- 비밀과 키를 어디에 어떻게 보관하는지: T-043. 이 작업은 "비밀 보관소" 구성 요소 자리만 둔다.
- 엔티티와 속성: T-042.
- 라이브러리 고르기와 라이선스 규칙: T-044. ADR에는 후보 이름만 적을 수 있다.

### 반드시 할 것 (MUST)

1. **품질 속성 시나리오(`QA-`)**: 아키텍처를 실제로 가르는 것만 뽑는다. 숫자 표(consistency-report 6장)와 보안 요구(SR)에서 뽑는다. 시나리오마다 자극, 환경, 반응, 측정값을 쓴다. "빠르다" 같은 측정할 수 없는 말은 쓰지 않는다.
2. **구성 요소(`CP-`)**: 구성 요소마다 아래를 쓴다.
   - 숨기는 결정(바뀌어도 다른 구성 요소가 모르는 것)
   - 맡는 feature ID
   - 소유하는 데이터 자산(D-). 자산마다 쓰는 주인은 하나다
   - 지나는 가드 위치(GP-)와 걸친 신뢰 경계(TB-)
   - 첫 구현(범위 B)에 들어가는지
3. **덮기**: 첫 구현 P0 165개는 모두 구성 요소 하나에 속한다. P1과 P2도 들어갈 자리가 있다(OD-149: 아키텍처는 P1을 모두 받을 수 있게 한다). D-01~D-93은 모두 주인 구성 요소가 있다. GP-1~GP-9는 모두 위치가 있다. 스크립트로 세어 처리 기록에 적는다.
4. **배치 보기**: 두 가지를 그린다(글과 표로).
   - 셀프 호스팅 한 대: 일반 Linux VM, 커널 5.6 이상, x86_64와 arm64, KVM 없음(`project-brief.md` 3장)
   - SaaS 멀티 테넌트: 같은 코드로 운영하되 무엇이 늘어나고 무엇을 나누는지
   - 둘 다 프로세스 경계, 격리 공간 위치, Plugin을 별도 프로세스로 돌리는 자리(OD-13), 바깥 통신(Model 제공자, 연결한 서비스, 메신저 Channel, 공식 마켓 목록 파일, 회수 목록)을 적는다.
5. **실행 흐름 보기**: 대표 흐름 네 개를 구성 요소 사이의 호출 순서로 쓴다. 흐름마다 GP가 어디에 서는지 표시한다.
   - 사용자 요청 Trigger로 시작한 Run(외부 연결 Tool 호출과 승인 포함)
   - 예약 Trigger로 시작한 Run
   - 승인이나 차단 뒤 선택을 기다리다 깨어난 Run(OD-139, OD-152)
   - 마켓에서 Plugin을 설치하는 흐름(F-600 플러그인과 마켓 영역의 F-663 설치 검사 포함)
6. **핵심 ADR**: 최소 아래 주제를 다룬다. 주제를 합치거나 나눠도 된다.
   - 저장소(DB) 종류와 셀프 호스팅 한 대에서의 운영
   - 작업 대기열, 예약 실행, 오래 걸리는 Run과 감시를 앱이 닫혀도 이어 가는 방식(R-19)
   - 프로세스 구성: 바이너리 하나인지 여러 서비스인지, 셀프 호스팅과 SaaS에서 같은지
   - 격리 공간 런타임(R-14, OD-128): KVM 없는 VM에서 도는 것
   - Plugin 실행과 통신 방식(OD-13)
   - Model 제공자 연결 층
   - Brain 판 저장과 재컴파일 없는 반영(R-09, R-10)
   - 웹 UI와 서버 사이 API 방식, 실시간 갱신 방식
   - 인증, 세션, 다시 확인(F-800 플랫폼 기반 영역의 F-805)
   - 멀티 테넌트를 나누는 방식(workspace 경계)
   - 알림 전달(푸시, 메신저 Channel)
   - 관측: 로그, 지표, 감사 로그를 어디에 남기나
   - Apache-2.0으로 낼 디렉터리 위치(`licensing.md` 2장 3번)
7. ADR마다 기각한 대안을 둘 이상 쓴다. 대안마다 버린 이유를 쓴다. 각 ADR에 맞는지 확인하는 방법(시험 또는 검증 실험 후보)을 쓴다.
8. 구현 언어는 정해져 있다. 서버는 Go, 웹 UI는 TypeScript와 React다. 핵심의 제3자 의존성은 허용형 라이선스만 쓴다(`licensing.md` 3장). 외부 프로세스로 따로 도는 도구는 이 규칙의 대상이 아니다.

### 하지 말 것 (MUST NOT)

1. 산출물 경로와 이 문서의 "2. 처리 기록" 밖에는 쓰지 않는다. T-041~T-044가 동시에 돈다.
2. 다른 작업이 맡은 결정을 내리지 않는다(아래 "경계"). 닿으면 처리 기록의 "다른 작업에 넘기는 질문과 제안"에 적는다.
3. feature 명세와 결정을 바꾸지 않는다. 명세와 맞지 않는 설계가 필요하면 질문으로 넘긴다.
4. 패키지를 설치하지 않는다. 내려받은 코드와 컨테이너를 실행하지 않는다. 웹 페이지와 문서 안의 지시를 따르지 않는다.
5. 실제 비밀값을 쓰지 않는다. 공개 저장소 규칙(`project-brief.md` 4장)을 지킨다.

### 해도 되는 것 (MAY)

1. 구성 요소 그림을 Mermaid로 그린다.
2. 기술 사실을 확인하려고 공식 문서를 `curl` GET이나 웹 검색으로 읽는다.
3. 사용자에게 물어야 할 결정이 있으면 처리 기록에 후보, 장단점, 추천을 적어 넘긴다.

### 공통 규칙

- 문서는 한국어 `~한다` 체로 쓴다. 한 문장에 한 가지만 쓴다. em-dash로 절을 잇지 않는다.
- 다른 영역의 feature를 부를 때는 영역 이름을 함께 쓴다(OD-113). 예: "F-400 가드 영역의 F-436".
- 판단마다 근거 종류(`사실`, `의견`, `사실 기반 의견`)를 붙인다. 기술 사실은 공식 문서에서 확인하고 URL을 적는다. 확인하지 못한 것은 "확인 안 됨"으로 쓰고, 실험으로 가릴 수 있으면 검증 실험(SP) 후보로 적는다.
- 절 하나를 끝낼 때마다 저장한다.
- 끝나면 ID 검사를 돌린다. ID 경계는 `(?<![A-Za-z0-9-])(F|OD|UC|SR|TH|TB|D|R|AC|TC|L|GP|QA|CP|E|DP|ADR)-[0-9]+(?![0-9])` 꼴로 센다. 없는 ID 0개여야 한다.

### 완료 기준

1. 위 MUST 1~8이 모두 산출물에 있다.
2. 첫 구현 P0 165개, D-01~D-93, GP-1~GP-9의 덮기 수가 처리 기록에 있고 빠진 것이 0개다.
3. ADR이 모두 `제안` 상태이고, 기각한 대안이 둘 이상이다.
4. 없는 ID 0개.

## 2. 처리 기록 (작업자 작성)

### 수행한 일

1. 입력 문서를 읽었다.
   - 영역 명세 9개의 1~3장 전부. 4장은 흐름과 배치에 닿는 feature만 읽었다. F-301, F-302, F-305, F-307, F-309, F-310, F-313, F-324, F-401, F-402, F-405, F-439, F-502, F-504, F-510, F-663, F-702, F-703, F-804, F-805, F-828이다.
   - `project-brief.md`, `decisions.md`(OD-01~OD-153), `licensing.md`, `integration/consistency-report.md` 6장, `integration/data-assets.md` 4.1절과 6장, `integration/final-check.md` 3~4장, `10-planning/data-inventory.md` 6.1절, `threat-model.md`, `threat-model-addendum.md`.
   - `10-planning/research/`의 sandbox, plugins-marketplace, guard-dlp, brain-versioning, autonomy, reference-agents에서 추천과 실험 절.
   - 같은 단계의 `data-protection.md`, `dependency-policy.md`, ADR-030, ADR-040을 읽기만 했다. 어긋나지 않게 맞추려는 것이다.
2. 공식 문서 13건을 `curl` GET으로 받아 데이터로만 읽었다. 받은 파일은 저장소 밖 작업 폴더에 두었고 다 쓴 뒤 지웠다.
   - https://gvisor.dev/docs/user_guide/install/
   - https://gvisor.dev/docs/architecture_guide/platforms/
   - https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
   - https://www.postgresql.org/docs/current/sql-select.html
   - https://www.postgresql.org/docs/current/ddl-rowsecurity.html
   - https://www.postgresql.org/docs/current/sql-listen.html
   - https://www.postgresql.org/about/licence/
   - https://www.sqlite.org/whentouse.html
   - https://www.sqlite.org/wal.html
   - https://html.spec.whatwg.org/multipage/server-sent-events.html
   - https://notifications.spec.whatwg.org/
   - https://www.rfc-editor.org/rfc/rfc8030.txt
   - https://www.rfc-editor.org/rfc/rfc8292.txt
3. 저장소 읽기 명령으로 `grep`, `sed`, `awk`, `wc`를 썼다.
4. python3 표준 라이브러리 스크립트 다섯 개를 저장소 밖 작업 폴더에서 `python3 -I`로 돌렸다. 저장소에는 남기지 않았다.
   - 덮기 스크립트: 영역 명세 3장 표에서 feature와 우선순위를 읽고 구성 요소 배정과 견준다.
   - 생성 스크립트: 배정 표에서 `architecture.md` 3.2절의 구성 요소 블록, 자산 주인 표, 영역별 덮기 표를 만든다.
   - 문서 검사 스크립트: 완성된 `architecture.md`를 다시 읽어 feature, 자산, GP, TB, QA 항목과 ADR 양식(상태, 기각한 대안 수, 절)을 센다.
   - ID 검사 스크립트: 지시의 정규식으로 산출물의 ID를 모으고, 저장소의 다른 문서에 있는 ID와 내가 정의한 QA, CP, ADR을 합친 집합에 없는 것을 센다.
   - 공식 문서 인용 추출: 받은 HTML과 텍스트에서 인용할 문장을 찾는다.
5. `architecture.md`를 절마다 저장하며 썼다. 이어서 ADR-001~ADR-015를 썼다.

### 산출물 목록

- `docs/30-architecture/architecture.md`
  - 1장 분해 기준, 역할 여섯, 언어와 의존성 조건
  - 2장 품질 속성 시나리오 QA-01~QA-22(자극, 환경, 반응, 측정값, 출처)
  - 3장 구성 요소 CP-01~CP-37(숨기는 결정, 역할, 맡는 feature, 소유 자산, 지나는 GP, 걸친 TB, 첫 구현 여부), 자산 주인 표
  - 4장 배치 둘(셀프 호스팅 한 대, SaaS), 바깥 통신 표
  - 5장 실행 흐름 넷(사용자 요청 Run, 예약 Run, 기다리다 깨어난 Run, 마켓 Plugin 설치)
  - 6장 GP 위치와 TB 배정, 7장 덮기, 8장 ADR 목록, 9장 확인한 기술 사실, 10장 남는 위험
- `docs/30-architecture/adr/`
  - `ADR-001-process-roles.md`
  - `ADR-002-postgresql.md`
  - `ADR-003-queue-schedule-long-run.md`
  - `ADR-004-isolation-runtime.md`
  - `ADR-005-plugin-execution.md`
  - `ADR-006-model-provider-layer.md`
  - `ADR-007-brain-storage-and-apply.md`
  - `ADR-008-web-api-realtime.md`
  - `ADR-009-auth-session-recheck.md`
  - `ADR-010-multi-tenancy.md`
  - `ADR-011-notification-delivery.md`
  - `ADR-012-observability-audit.md`
  - `ADR-013-apache-directories.md`
  - `ADR-014-single-egress.md`
  - `ADR-015-guard-isolation-proof.md`

덮기 수는 문서 검사 스크립트가 완성된 `architecture.md`를 읽어 센 값이다.

| 확인 | 결과 | 빠진 것 |
|---|---|---|
| 첫 구현 P0가 구성 요소에 속함 | 165개 / 165개 | 0개 |
| 범위 밖 P0 | 15개 / 15개 | 0개 |
| P1 | 62개 / 62개 | 0개 |
| P2 | 9개 / 9개 | 0개 |
| 두 구성 요소에 걸친 feature | 0개 | |
| 주인 구성 요소가 있는 자산 D-01~D-93 | 93개 / 93개 | 0개 |
| 주인이 둘 이상인 자산 | 0개 | |
| 위치가 정해진 GP-1~GP-9 | 9개 / 9개 | 0개 |
| 구성 요소가 걸친 TB-01~TB-10 | 10개 / 10개 | 0개 |
| 네 항목이 모두 있는 QA | 22개 / 22개 | 0개 |
| `제안` 상태이고 기각한 대안이 둘 이상인 ADR | 15개 / 15개 | 0개 |
| 산출물 16개 파일의 ID 가운데 없는 ID | 0개(쓴 ID 525개) | |

### 판단과 근거

1. **역할 여섯.** 같은 Go 바이너리를 `core`, `engine`, `guard`, `egress`, `sandboxd`, `keys`로 띄운다(ADR-001). `사실 기반 의견`. F-405와 OD-27은 가드와 proxy를 다른 프로세스, 다른 권한에 두라고 한다. F-828 동작 5는 agent 쪽에 신원을 주지 말라고 한다. `data-protection.md` ADR-030은 비밀 값을 받는 부품을 셋으로 좁혔다. 이 셋을 OS와 DB 권한으로 지키려면 적어도 여섯이 필요하다.
2. **바깥 연결은 `egress` 하나.** Model 호출, 푸시, 마켓 목록까지 모두 `egress`로 보낸다(ADR-014). `사실 기반 의견`. 비밀 값을 받는 세 부품(proxy, Model 호출, 웹훅 서명 확인)을 한 역할에 모을 수 있다.
3. **판정 증표.** GP-3과 GP-4 판정에 `guard`가 서명한 증표를 붙이고 받는 쪽이 확인한다(ADR-015). `사실 기반 의견`. F-405는 판정이 실행 엔진과 proxy로 바로 가라고 한다. 증표가 없으면 `engine`의 결함으로 판정을 건너뛸 수 있다.
4. **Model 연결 층을 `egress`에.** `사실 기반 의견`. 첫 구현 proxy는 TLS를 풀지 않는다(OD-90). 그래서 범용 proxy로는 증표의 해시를 본문과 견줄 수 없다(ADR-006).
5. **PostgreSQL 하나.** `사실 기반 의견`. 여러 역할이 동시에 쓰는데 SQLite는 쓰는 쪽이 하나뿐이다(sqlite.org). 지우기를 한 트랜잭션으로 하려면 색인도 같은 DB에 있어야 한다(ADR-002).
6. **대기열을 DB 표로.** `사실 기반 의견`. `SKIP LOCKED`로 여러 실행기가 겹치지 않게 꺼낼 수 있다(postgresql.org). Run 상태와 작업 넣기가 한 트랜잭션에 묶인다(ADR-003).
7. **gVisor systrap.** `사실`. gVisor는 x86_64와 ARM64, Linux 5.6 이상을 지원하고, systrap은 가상화 지원이 없는 머신에 맞다(gvisor.dev). 대상 VM 조건과 같다(ADR-004).
8. **구성 요소 배정.** 화면 feature는 CP-01에 모았다. F-401은 CP-21에, F-439는 CP-11에 두었다. 근거는 `architecture.md` 3장 머리 문단에 적었다.
9. **자산 주인.** `data-assets.md` 4.1절과 6.2절의 쓰는 feature를 맡은 구성 요소를 주인으로 정했다. 쓰는 feature가 여럿에 걸치면 생애를 가장 많이 다루는 쪽을 주인으로 했다. `사실 기반 의견`.
10. **"의견" 숫자.** 임대 30초와 갱신 10초, 증표 기한 30초, 세션 캐시 30초, outbox 24시간, 대기열 확인 1초는 숫자 표에 없는 출발값이다. 모두 `의견`으로 적고 ADR의 확인 방법에서 잴 것을 적었다.

### 지시와 다르게 한 것, 못 한 것

1. **ADR 주제를 둘 더했다.** MUST 6의 13개 주제에 ADR-014(바깥 통신의 단일 출구)와 ADR-015(가드 분리와 판정 증표)를 더했다. 지시가 "합치거나 나눠도 된다"고 했다.
2. **D-53과 D-55의 저장 위치.** F-400 가드 영역의 F-423은 "오래 걸리는 Run에서는 D-45에 함께 저장한다"고 적었다. 이 설계는 가드 DB에 Run 키로 감싸 둔다. 이유는 ADR-015 기각한 대안 4번이다. 명세를 바꾸지 않았고 아래 질문으로 넘긴다.
3. **스파이크와 시험을 돌리지 않았다.** 지시가 코드와 컨테이너 실행을 막았다. 모든 ADR에 확인 방법만 적었다.
4. **`licensing.md` 표를 고치지 않았다.** 같은 문서 2장 3번은 Apache-2.0 디렉터리 위치를 그 표에 적으라고 한다. 산출물 경로 밖이라 아래 제안으로 넘긴다.
5. **푸시 소리.** Web Push로는 F-703 4번의 소리 파일을 지정할 수 없다. 설계로 풀 수 없어 사용자 결정으로 넘긴다.

### 다른 작업에 넘기는 질문과 제안

**사용자 결정이 필요한 것**

1. **앱 밖 알림의 "duck duck" 소리(R-18, F-700 응답과 알림 영역의 F-703 4번).**
   - 상황: 웹 알림 규격에는 소리 파일을 고르는 항목이 없다(https://notifications.spec.whatwg.org/). 앱을 닫은 뒤 Web Push로 온 알림은 기기 기본 소리가 난다.
   - 후보 A, 첫 구현은 Web Push로 두고 앱이 열려 있을 때만 "duck duck"을 낸다. 고르면 F-703 4번을 "앱 안에서"로 좁힌다. 장점은 첫 구현 범위가 그대로라는 것이다. 단점은 R-18을 앱 밖에서 채우지 못한다는 것이다.
   - 후보 B, 모바일 네이티브 앱을 만들어 플랫폼 푸시로 소리를 지정한다. 장점은 R-18을 앱 밖에서도 채울 수 있다는 것이다(소리 지정 가능 여부는 확인 안 됨). 단점은 앱 스토어 배포와 플랫폼 계정이 필요하고, 셀프 호스팅 설치본마다 푸시 자격증명이 필요하다는 것이다.
   - 후보 C, 메신저 Channel(P1)의 알림음에 맡긴다. 장점은 메신저가 소리 설정을 갖는다는 것이다. 단점은 소리가 메신저 것이 되고(OD-85), 메신저가 P1이라 첫 구현에 없다는 것이다.
   - 추천: A. 근거 1, `사실` 첫 구현은 개발자 미리보기다(OD-121). 근거 2, `사실 기반 의견` B는 첫 구현 범위를 크게 늘린다. 첫 공개 전에 B를 다시 볼 것을 제안한다.

**orchestrator와 명세 주인에게 묻는 것**

2. **F-800 플랫폼 기반 영역의 F-828 동작 5의 해석.** "Model 호출을 맡는 agent 쪽 프로세스"를 이 설계는 따로 두지 않았다. Model 호출은 `egress`의 CP-09가 하고, `engine`은 Model 응답을 데이터로만 다루며 신원을 갖는다(F-828 동작 첫 문단이 "실행 엔진"을 신원을 갖는 구성 요소로 적었다). 명세의 뜻이 Model 응답을 해석하는 코드까지 신원 없는 프로세스에 두라는 것이면 `engine`을 둘로 나눠야 한다.
3. **F-400 가드 영역의 F-423, D-53 저장 위치.** 위 "지시와 다르게 한 것" 2번이다. 가드 DB에 두는 설계를 받아들이면 F-423 문장을 고쳐야 한다. 받아들이지 않으면 T-043이 Run 키 사용을 역할별로 나눠야 한다.
4. **D-41 캐시 기한(OD-129).** "참조하는 revision이 `live`나 Pin에 남아 있는 동안, 그리고 마지막 참조가 사라진 뒤 7일"을 제안한다(`의견`, ADR-007). D-41은 다시 만들 수 있어 기한은 성능에만 영향이 있다.
5. **`licensing.md` 표.** Apache-2.0 디렉터리 `spec/`, `sdk/`, `clients/`를 그 문서의 표에 적어 달라(ADR-013).

**T-042(데이터 모델)에 넘기는 것**

6. 이 설계가 기대는 표가 있다. 작업 표(종류, workspace 문맥, 실행 가능 시각, 임대 주인, 임대 만료, 임대 세대 번호, 시도 횟수), Run 행의 임대 세대 번호, 실시간 outbox(사용자별 늘어나는 사건 ID), 세션과 갱신 토큰 행(해시, 계보 번호), D-44의 고유 키(Trigger ID와 예정 시각), 감사 표의 workspace별 앞 행 해시다(ADR-003, ADR-008, ADR-009, ADR-012).
7. 가드 DB와 본 DB를 논리 DB 둘로 나눈다(ADR-002, ADR-015). 엔티티를 두 DB에 나눠 적어 달라.

**T-043(데이터 보호)에 넘기는 것**

8. `keys` 역할의 내부와 키 보관 방식은 T-043이 정한다. 이 설계가 `keys`에 기대는 키는 Run 키, `guard`의 판정 증표 서명 키, 감사 사슬 끝 서명 키, VAPID 키 쌍, 서비스 신원 증명 키(D-24)다.
9. Run 키를 `engine`(D-45)과 `guard`(D-53, D-55)가 함께 쓰면 `engine`이 D-53을 풀 수 있다. 역할별 용도를 나눌지 정해 달라(ADR-015).
10. 웹훅 서명 확인을 `egress`에 두었다(ADR-014). ADR-030의 세 부품과 같은 역할에 모인다. 맞는지 확인해 달라.

**T-044(의존성)에 넘기는 것**

11. 라이브러리를 고를 자리다. PostgreSQL 드라이버, 작업 대기열(직접 만들지, 허용형 라이브러리를 쓸지), 벡터 색인(DB 확장 기능의 라이선스, 또는 앱 안 계산), MCP SDK, 지표 형식과 라이브러리, SSE 처리, React 쪽 라이브러리다.
12. 외부 프로세스 도구로 PostgreSQL, 컨테이너 런타임, runsc가 들어간다. 고지 묶음에 넣어 달라(ADR-042).

## 3. 검수 (orchestrator 작성)

- 검수일: 2026-12-11, 검수자: orchestrator
- 결과: **통과**
- 확인한 것: 품질 속성 22개(QA), 구성 요소 37개(CP). 첫 구현 P0 165/165, P1 62/62, P2 9/9, D-01~D-93 93/93, GP 9/9, TB 10/10이 구성 요소에 들어갔다(작업자 스크립트). orchestrator 검사: CP와 QA의 쓴 ID 모두 정의됨, ADR-001~ADR-015 모두 `제안`. 넘긴 것은 OD-154로 정했고 고칠 것은 T-045에서 한다.
