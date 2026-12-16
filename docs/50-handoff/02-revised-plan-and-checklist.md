# DuckDuck 방향 재검토 및 수정 반영 작업 계획·체크리스트

- **작성일**: `2026-12-14`
- **인계 대상 세션**: `01f8dc3c-3659-4865-8fa5-c68c7e18389b`
- **저장소**: `https://github.com/0xmhha/duckduck.git`
- **수정 결정 근거**: `docs/00-governance/decisions.md` 2.5절 (`OD-163`~`OD-172`)
- **기준 문서**: `TASK_PROMPT.md`, `docs/00-governance/project-brief.md`, `docs/50-handoff/01-claude-code-status-checklist.md`

이 문서는 `TASK_PROMPT.md`의 최초 목적(`R-01`~`R-19`, `W-01`~`W-03`)과 실제 로컬 개발 환경(macOS arm64, Go 1.26.11, PostgreSQL 17.10, Node 24.21, npm 11.19, Rancher Desktop Docker)을 기준으로 Claude Code 산출물을 정밀 감사한 결과다. 반드시 지킬 핵심 보안 불변식은 온전히 유지하면서, 구현 병목과 명세 결함을 바로잡은 수직 로드맵과 마스터 작업 계획(`T-059`~`T-075`)을 확정한다.

---

## 1. `TASK_PROMPT.md` 최초 의도 대비 Claude Code 산출물 정밀 감사 결과

### 1.1 반드시 유지할 7가지 핵심 강점 (보안 불변식 7가지 포함)

Claude Code 세션이 Phase 0~3에서 정립한 아키텍처와 데이터 보호 체계는 `TASK_PROMPT.md`의 CISO 관점 보안 요구(`R-13`, `R-14`, `R-17`)와 오픈소스 SaaS 전략(`R-16`)을 매우 높은 완성도로 구체화했다. 아래 7가지 강점과 보안 불변식은 구현 전 과정에서 타협 없이 유지한다(`OD-163`).

1. **6역할 프로세스 경계와 `F-828` 서비스 신원 토큰(`ADR-001`, `OD-27`)**: `core`, `engine`, `guard`, `egress`, `sandboxd`, `keys`를 별도 프로세스로 격리하고, 컴파일된 호출 허용 표와 Ed25519 서비스 신원 토큰으로 역할 간 위장을 원천 차단한다.
2. **`guard` DB 물리 분리와 Ed25519 서명 GP-3/GP-4 판정 증표(`ADR-015`, `OD-03`, `OD-04`)**: 가드 판정 DB(`D-53`, `D-55`)를 본 DB와 분리하고, `engine`이 가드를 우회해 `egress`나 `sandboxd`를 호출하지 못하도록 서명된 단기 판정 증표를 강제한다. 플랫폼 기본 가드는 Flow에 고정하며 제3자 `guard` Block은 조이는 방향으로만 동작한다.
3. **단일 출구(`egress`)와 대리 Secret 주입(`ADR-014`, `OD-05`, `OD-25`, `OD-31`)**: 모든 외부 통신을 `egress` 한 곳으로 모아 허용 도메인·6종 SSRF를 차단하고, `D-C4` 자격증명과 결제 토큰은 `egress`가 실행 직전에 대리 주입해 LLM 제공자·로그·화면 노출을 구조적으로 차단한다.
4. **`FORCE RLS` + 복합 테넌트 키 + AEAD AAD 3중 격리와 암호화 삭제(`ADR-010`, `ADR-025`, `ADR-026`, `ADR-032`, `ADR-033`, `ADR-036`)**: 12개 `NOBYPASSRLS` 계정, 112개 표 `FORCE ROW LEVEL SECURITY`, workspace 키 계층 봉투 암호화, 백업 복원 시 멱등 재적용되는 삭제 장부(`D-94`)로 테넌트 격리와 삭제 완결성을 동시에 확보한다.
5. **불변 내용 해시(`jcs-nfc-sha256-v1`) 기반 Brain/Revision과 무캐시 바로 적용(`R-09`, `R-10`, `OD-09`, `OD-10`, `ADR-007`)**: 비개발자가 재컴파일 없이 Skill·Policy·Persona를 고치면 새 불변 버전과 Agent revision을 즉시 `live`에 반영하고, 7계층 지침 우선순위와 Run 시작 시점 고정을 통해 예측 가능성과 프롬프트 주입 방어를 지킨다.
6. **허용 목록 운영 로그와 암호문 해시 사슬 감사 로그(`ADR-012`, `ADR-034`, `ADR-035`)**: 운영 로그에서 본문·비밀을 허용 목록으로 배제하고, 감사 로그는 사람 식별자 가명화(`D-77` 분리 보관)와 SHA-256 해시 사슬로 위변조 탐지를 보장한다.
7. **`spec/`·`sdk/`·`clients/`의 `Apache-2.0` 물리 분리와 핵심 `AGPL-3.0-only` 체계(`R-16`, `ADR-013`, `ADR-040`, `ADR-041`)**: MCP/Agent Skills 표준 어댑터, WCAG 2.2 AA OKLCH 에르메스 오렌지 디자인 토큰(`R-15`), 9단계 동작 흐름(`GP-1`~`GP-9`)과 더불어 플러그인 생태계 개방성과 이중 라이선스 사업 기반을 깔끔히 분리한다.

### 1.2 방향 수정이 필요한 8가지 문제점

| 번호 | 문제점 | 근거 및 진단 결과 | 수정 방향 결정 |
|---|---|---|---|
| 1 | **70,919줄 문서 대비 0 LOC 코드 및 스파이크 0건** | Phase 0~3에서 151개 문서, 70,919줄의 명세가 쌓였으나 실행 코드가 0줄이고 스파이크가 한 번도 돌지 않아 모든 QA 목표치(가드 p95 10ms, 격리 생성 1초 등)가 미검증 출발값에 머물렀다. | `OD-163`, `OD-172` |
| 2 | **165개 P0의 단일 순환 의존망** | `first-release-options.md` 3.3절 분석상 174개 P0/조건부 P0 중 134개가 9개 영역 전체를 관통하는 단일 순환 덩어리(상호 의존 101쌍, 범위 밖 의존 78건)를 이뤄 점진적 구현과 조기 검증이 막혀 있다. | `OD-163` |
| 3 | **로컬 개발 환경 불일치(Go 1.27, pnpm, macOS `runsc`)** | 설계가 `go 1.27`(`encoding/json/jsontext`), `pnpm`, Linux 5.6+ gVisor `runsc`를 전제했으나 실제 개발 환경은 macOS arm64, `go1.26.11`, `npm 11.19.0`(Node 24.21), `postgres 17.10`, Rancher Desktop(`runc`만 제공)이다. | `OD-165`, `OD-166` |
| 4 | **핵심 UX 결손(`F-103`, `F-212`, `F-203`, `F-303`, `UX-S-08`)과 `F-215` 과도한 마찰** | 에이전트 삭제(`F-103`), Brain 버전 비교 Diff(`F-212`), 고급 텍스트 편집(`F-203`), 외부 이벤트 웹훅 Trigger(`F-303`), 보안 센터(`UX-S-08`)가 P1로 빠져 UC-009/011/106/301과 어긋나고 시험 에이전트가 누적된다. 또한 일반 문구 편집까지 재확인(`F-215`) 대상이 되면 R-09의 즉시 튜닝 경험이 망가진다. | `OD-164` |
| 5 | **`design-tokens.md` 소리 토큰 불일치 및 문서 드리프트** | `design-tokens.md`에 낡은 3-소리 토큰이 남아 `OD-15`/`OD-44`의 단일 `sound.notify.duckduck`과 충돌했고, `data-inventory.md` 8.1절의 `D-93` 누락, Phase 3 완료 문서 5종의 `초안`/`제안` 헤더 및 `T-056` 상태 줄 잔존이 확인됐다. | `OD-170` |
| 6 | **물리 스키마 실전 결함 4건** | (a) `E-112`(`ops.realtime_event`) `IDENTITY` 커밋 순서 경합으로 SSE `Last-Event-ID` 이벤트 누락 가능(`physical-schema.md:4836`), (b) `E-46`/`E-49` 암호화 본문 안 참조로 인한 연쇄 삭제 구멍(`physical-schema.md:4846`), (c) 감사(`E-24`)·알림(`E-105`) 166종 `event_kind` 하드코딩 `CHECK`의 스키마 경직성, (d) 파티션으로 인한 `audit.audit_event` 순번 유일성 DB 강제 불가. | `OD-168` |
| 7 | **`keys` 단건 N+1 RPC 팬아웃과 22종 미세 계약** | 레코드마다 단건 DEK 풀기와 단건 HMAC RPC를 호출하면 검색·Action 경로에서 N+1 UDS 병목이 발생하며, 22개 요청을 키 종류별 미세 패키지로 과분할하면 핵심 기능 구현 전 과도한 보일러플레이트가 생긴다. | `OD-167` |
| 8 | **`R-11`/`R-12` 마켓 과설계 및 `R-19` 개인 대행 경험 희석** | 첫 구현에 공식 마켓 서버가 없음에도(`OD-132`) 다중 마켓·분쟁/신고·SBOM 등 거버넌스 스키마가 과도하게 선행된 반면, `TASK_PROMPT.md`가 강조한 레고 블록 조립·즉시 Brain 튜닝·A/B 성능 비교·자율 감시/웹훅 실행의 체감 경로가 후반으로 밀렸다. | `OD-163`, `OD-164` |

---

## 2. 수정 반영 결정 요약 (`OD-163`~`OD-172`)

전체 결정 원문과 상세 근거는 `docs/00-governance/decisions.md` 2.5절에 기록되어 있다.

| ID | 결정 제목 | 핵심 변경 내용 | 보완·대체 대상 | 근거 종류 |
|---|---|---|---|---|
| `OD-163` | 구현 마일스톤 수직 분할(`M0`→`M1`→`M2`)과 보안 불변식 유지 | 165 P0 일괄 구현을 수직 슬라이스(`M0` 실동작 핵심 스택 → `M1` 개발자 미리보기 완전판 → `M2` R-19 확장·첫 공개)로 분할하고, 7가지 핵심 보안 불변식을 전 단계에서 유지한다. | `OD-112`, `OD-121` 보완 | `사실 기반 의견` |
| `OD-164` | 핵심 UX·기능 우선순위 보정 및 `F-215` 재확인 범위 정교화 | `F-103`(삭제), `F-212`(Diff), `F-203`(고급 텍스트), `F-303`(웹훅 Trigger)을 M0/P0로 승격하고, 보안 센터(`UX-S-08`)를 M0에 복원한다. `F-215` 재확인은 구조적 보안 완화로 한정한다. | `OD-138` 대체, `F-215` 보완 | `사실 기반 의견` |
| `OD-165` | 로컬 개발 툴체인 정렬(Go 1.26, npm, PostgreSQL 17+) | 핵심 Go 최소 판을 `go 1.26`으로 완화하고 `internal/lib/canonicaljson` 인터페이스 뒤에 RFC 8785+NFC+I-JSON 검사를 구현한다. 웹 UI는 `npm`(`ignore-scripts=true`), DB는 PostgreSQL 17+로 고정한다. | `OD-159` 완화, `ADR-028` 유지 | `사실` |
| `OD-166` | 샌드박스 격리 드라이버 3단 모델 | `CP-25` `SandboxRuntime` 아래 `isolated`(Linux `runsc`), `container_runc_dev`(macOS/Rancher 개발 전용 강화 Docker, `--sandbox-dev-runc` 및 배너 표시), `no_isolation`(컨테이너 실행 fail-closed) 3단 드라이버를 둔다. | `OD-21`, `ADR-004`, `F-502` 보완 | `사실 기반 의견` |
| `OD-167` | 6역할 로컬 런처 및 `keys` 배치 RPC / 5-역할 클라이언트 계약 | ADR-001 6역할 분리를 유지하되 로컬 개발용 슈퍼바이저(`duckduck-dev`)를 둔다. `keys`에 배치 DEK·배치 HMAC RPC를 추가하고, 5개 역할별 계약 패키지 + `tools/archcheck`로 경계를 강제한다. | `ADR-001`, `data-protection.md` 6.6절, `dependency-policy.md` 7.9절 보완 | `사실 기반 의견` |
| `OD-168` | 물리 스키마 실전 결함 4건 수정 및 단계별 마이그레이션 | (1) `E-112` 계정 단위 `pg_advisory_xact_lock`, (2) `E-46`/`E-49` 평문 참조 키 컬럼 추가, (3) 166종 `event_kind` 정본을 `spec/registries/`와 Go 검증기로 옮기고 DB는 `snake_case` `CHECK`, (4) `audit.audit_event` v0.1 단일 표 + `UNIQUE NULLS NOT DISTINCT` 적용. | `physical-schema.md`, `ADR-027` 보완 | `사실 기반 의견` |
| `OD-169` | Phase 4 미결 기술 결정 확정 | 본문 직렬화 `{"v":1,...}` JSON, `keys` `0600` 암호화 파일 저장소, `D-94` 로컬 추가 전용 파일+DB 미러, Ed25519 카탈로그 서명, `table -> owner role` ACL 대조, `VectorIndex` 인터페이스+앱 내 배치 코사인, `D-39` 1시간 주기 스윕을 확정한다. | `OD-156`, `OD-157`, `phase3-notes.md` 해소 | `사실 기반 의견` |
| `OD-170` | 문서 모순 및 낡은 헤더 일괄 보정 | `design-tokens.md` 단일 `sound.notify.duckduck` 토큰 보정, `data-inventory.md` 8.1절 `D-93` 추가, Phase 3 완료 문서 5종 헤더·`data-protection.md` DP 수·`T-056` 상태 줄을 일괄 정리한다. | `OD-15`, `OD-44`, Phase 3 문서 정리 | `사실` |
| `OD-171` | 저장소 초기화, 공개 위생 및 검증 도구 저장소 편입 | 로컬 git 초기화 및 `origin`(`https://github.com/0xmhha/duckduck.git`) 설정(원격 push는 사용자 확인 후), 루트 공개 문서·`Apache-2.0` 라이선스 배치, `tools/archcheck` 및 스키마 검사기를 저장소 `tools/`에 편입한다. | `OD-17` 보완, `ADR-013` 구현 | `사실` |
| `OD-172` | Phase 6 설계 대비 구현 자동 검증 게이트 | M0 구현 후 실제 로컬 PostgreSQL 17.10, 6역할 UDS 기동, `go test -race`, Docker 격리 시험, `tools/archcheck`, 웹 빌드·타입·단위 테스트, `betterleaks`를 전부 실행하고 `docs/60-verification/test-verification-master.md`에 기록한다. | `W-01` 실측 충족 | `사실 기반 의견` |

---

## 3. 재설계된 수직 마일스톤 로드맵 (`M0` → `M1` → `M2` → `SaaS`)

165개 P0의 순환 의존을 끊고 실제로 동작·검증 가능한 소프트웨어를 최단 경로로 확보하기 위해 아래 4단계 수직 마일스톤으로 재설계한다.

```mermaid
flowchart LR
  M0["M0: 실동작 핵심 수직 스택 (이번 단계 완료)"] --> M1["M1: 개발자 미리보기 완전판"]
  M1 --> M2["M2: R-19 확장 및 첫 공개"]
  M2 --> SAAS["SaaS: 멀티 테넌트 서비스 운영"]
```

| 마일스톤 | 목표 | 포함 범위 | 종료 기준 (Exit Criteria) | 선행 법무·운영 조건 |
|---|---|---|---|---|
| **M0: 실동작 핵심 수직 스택** *(이번 단계 완수)* | 누구나 로컬·셀프 호스팅에서 레고 조립, Brain 즉시 튜닝, 안전 가드·격리 실행, 플러그인 확장, 감시·알림을 끝까지 체험하고 검증한다. | 6역할 Go 바이너리 + PG 17+ `FORCE RLS` + 인증/workspace + 에이전트 CRUD(`F-103` 포함) + 레고 조립·우선순위·리비전 + Brain 양식/고급편집(`F-203`)/Diff(`F-212`)/즉시반영/되돌리기 + 9단계 내구 실행(요청·예약·감시·웹훅 `F-303`·승인범위·시험·A/B 비교·즉시멈춤) + `guard`(GP-1~9, Ed25519 증표, D-53/55) + `egress`(허용목록·6종 SSRF·대리 Secret 주입·Model 전환) + `sandboxd`(3단 드라이버·웹/파일 검사) + Plugin(`declarative`, `container` MCP stdio)·Ed25519 서명 카탈로그·자동검증·평가 + 지식·기억("잊어줘") + 해시 사슬 감사·삭제조정·보존정리(`D-94`) + React 에르메스 오렌지 SPA(`UX-S-01`~`UX-S-10` 보안 센터 포함) + SSE·앱 내 `"duck duck"` 알림음. | `OD-172` 자동 검증 게이트 전부 통과(PG 17.10 실DB, 6역할 UDS, `-race`, Docker 격리·출구 6종, `tools/archcheck`, 웹 빌드/테스트, `betterleaks`), `docs/60-verification/test-verification-master.md` 승인. | 개발자 미리보기 안내(`OD-121`), 로컬 git 초기화(push는 사용자 확인) |
| **M1: 개발자 미리보기 완전판** | `OD-112`/`OD-163` 기준 MVP-B P0의 나머지 세부 운영 기능을 완성한다. | TOTP 2단계 인증 등록 UI, 키 회전 마법사 UI, RFC 8291 Web Push 앱 밖 전달(`SP` 검증 포함), 자동 CycloneDX SBOM·라이선스 검증 CI 파이프라인 완비, 나머지 P0 세목 마감. | MVP-B P0 전체 `AC`/`TC` 100% 추적·통과, 셀프 호스팅 단일 VM 배포 패키지(`systemd`/컨테이너) 실증. | `L-02`(CLA 권리 주체) 첫 외부 기여 전 확정 |
| **M2: R-19 확장 및 첫 공개** | 외부 웹 계정 대행(`R-19`)과 첫 일반 공개에 필요한 법적·보안 요건을 완성한다. | `account_web` 격리 브라우저·넘겨받기(`F-317`)·GP-7 화면 중계, 일회용 결제 토큰(`OD-31`), 외부 게시자 등록·사람 검토(`F-626`), 연령 확인(`F-802`)·첫 공개 필수 P1(사용자 확정 몫), 대용량 감사 파티션 드롭 함수, 모바일 앱 푸시 재검토(`OD-155`). | 첫 공개 보안 점검 통과, `docs/tasks/first-public-review.md` 전 항목 마감. | `L-04`, `L-05`, `L-06`, `L-07`, `L-08`, `L-09`, `L-12` 완료 |
| **SaaS: 멀티 테넌트 서비스** | 동일 코드베이스로 호스팅 SaaS와 중앙 마켓플레이스를 연다. | 중앙 공식 마켓 서버·평가/신고 집계, 운영자 역할 분리(`OD-147`), 팀 workspace(`F-450` 포함), 외부 KMS·고가용성 배치, 과금 및 상용 이중 라이선스 운영. | 외부 보안 감사·침투 시험 통과, 운영 SLA 및 장애 복구 훈련 완료. | `L-01`, `L-03`, `L-10`, `L-11` 완료 |

---

## 4. 수정 반영된 마스터 작업 리스트 및 체크리스트 (`T-059`~`T-075`)

모든 작업은 `docs/00-governance/task-protocol.md`에 따라 충돌 없는 쓰기 범위로 분배하며, 완료된 `T-059` 거버넌스 보정 내역은 `[x]`로 표시한다.

### 4.1 방향 재검토 및 마스터 문서 보정 (`T-059`~`T-060`)

- [x] **`T-059` Claude Code 세션 인계 감사 및 방향 재검토**
  - [x] Claude Code 세션(`01f8dc3c-3659-4865-8fa5-c68c7e18389b`) 트랜스크립트 점검 및 포크 브리핑 수신
  - [x] `docs/00-governance/decisions.md` 2.5절(`OD-163`~`OD-172`) 및 3장 사용자 결정 표 갱신
  - [x] `docs/00-governance/project-brief.md` 저장소 주소(`https://github.com/0xmhha/duckduck.git`) 및 수직 마일스톤 반영
  - [x] `docs/10-planning/design-tokens.md` 단일 `sound.notify.duckduck` 소리 토큰 및 2단계 진동 보정(`OD-170`)
  - [x] `docs/10-planning/data-inventory.md` 8.1절 `D-93` 누락 행 보정(`OD-170`)
  - [x] `docs/50-handoff/01-claude-code-status-checklist.md` 작성
  - [x] `docs/50-handoff/02-revised-plan-and-checklist.md` 작성
  - [x] `docs/tasks/T-059-handoff-direction-review.md` 작성
- [x] **`T-060` Phase 3 완료 문서 헤더·상태 정리 및 작업 대장 동기화**
  - [x] `docs/30-architecture/` 5종 문서(`architecture.md`, `data-model.md`, `data-protection.md`, `dependency-policy.md`, `physical-schema.md`)의 `초안`/`제안` 헤더를 `받아들임(OD-163~OD-172 반영)` 기준으로 갱신
  - [x] `data-protection.md` MVP-B DP 개수(26개) 표기 일치 확인 및 보정(`OD-170`)
  - [x] `docs/tasks/T-056-phase3-arch-fixes.md` 상태 줄(`assigned` → `done`) 및 132줄 낡은 넘길 것 줄 정리
  - [x] `docs/tasks/INDEX.md`에 `T-059`~`T-062` 및 Phase 4~6 완료 상태 반영

### 4.2 Phase 4 모듈별 상세 설계 (`T-060`, `docs/40-modules/M-01`~`M-09`)

기존 9개 묶음(`A`~`I`) 구상에 `OD-163`~`OD-169` 수정 결정을 반영해 9개 모듈 설계서(`M-01`~`M-09`)와 마스터 기획·기능·아키텍처 문서 3종을 작성 완료했다.

- [x] **공통 기반 및 키·신원 모듈 설계 (`M-01`, `M-02`)**
  - [x] `docs/40-modules/M-01-foundation-dal.md`: Go 1.26 모듈 트리, `internal/lib/canonicaljson`(RFC 8785+NFC+I-JSON), `CP-05` PostgreSQL `FORCE RLS` 문맥·계정 패키지, `CP-11` 허용 목록 로그·지표, `CP-37` 대기열·시계, `tools/archcheck` 의존 규칙
  - [x] `docs/40-modules/M-02-keys-identity-secrets.md`: `CP-06`(`keys` 0600 암호화 저장소, 배치 DEK·배치 HMAC RPC, `table -> owner role` ACL, 5-역할 클라이언트 계약), `CP-07`(시크릿 관리), `CP-14`(F-828 Ed25519 서비스 신원·설치본 관리)
- [x] **계정·플랫폼 및 조립·Brain 모듈 설계 (`M-03`, `M-04`)**
  - [x] `docs/40-modules/M-03-core-platform-audit-retention.md`: `CP-02`(HTTP API·SSE·`E-112` `pg_advisory_xact_lock` outbox), `CP-03`/`CP-04`(인증·작업 공간·역할·본인 재확인), `CP-10`(해시 사슬 감사·`D-77` 가명화), `CP-12`(익명 집계), `CP-13`(삭제 조정·보존 정리·`D-94` 복원 재적용·`D-39` 1시간 스윕)
  - [x] `docs/40-modules/M-04-assembly-brain-revision.md`: `CP-15`~`CP-19`(에이전트 CRUD·`F-103` 삭제, 레고 블록 조립·우선순위·리비전, Brain 양식·`F-203` 고급 텍스트·`F-212` Diff·7계층 assembler·`F-215` 구조적 완화 재확인·무캐시 즉시 반영·되돌리기)
- [x] **실행 엔진·가드·격리/출구 모듈 설계 (`M-05`, `M-06`, `M-07`)**
  - [x] `docs/40-modules/M-05-run-engine-approval.md`: `CP-20`~`CP-22`, `CP-27`, `CP-36`(9단계 내구 실행, 요청·예약·감시·`F-303` 웹훅 Trigger, 승인 범위·차단 뒤 선택, 시험 실행·블라인드 A/B 비교, 즉시 멈춤, `E-46`/`E-49` 평문 참조)
  - [x] `docs/40-modules/M-06-guard-engine.md`: `CP-23`, `CP-24`(분리 `guard` DB, `GP-1`~`GP-9`, PII/Secret/프롬프트 주입/자리표시자 무력화, `D-53`/`D-55`, Ed25519 서명 판정 증표, 조이는 방향 사용자 guard Block)
  - [x] `docs/40-modules/M-07-sandbox-egress-models.md`: `CP-25`(`SandboxRuntime` 3단 드라이버 `isolated`/`container_runc_dev`/`no_isolation`, 웹·파일 검사), `CP-26`/`CP-08`/`CP-09`(단일 `egress`, 허용 목록, 6종 SSRF 차단, 대리 Secret 주입, Model 제공자 어댑터·장애 전환)
- [x] **플러그인·마켓 및 웹 UI·알림·지식 모듈 설계 (`M-08`, `M-09`)**
  - [x] `docs/40-modules/M-08-plugins-marketplace.md`: `CP-28`~`CP-31`(`declarative`·`container` MCP stdio 실행 호스트, Ed25519 서명 공식·사용자 지정 카탈로그, 자동 정적·글·동적 검증, 설치본 내 평가, `F-615` 격리 저장 영역, 회수 즉시 중단)
  - [x] `docs/40-modules/M-09-web-notify-knowledge.md`: `CP-01`(React 19+TypeScript+Vite 에르메스 오렌지 SPA, `UX-S-01`~`UX-S-10` 보안 센터 포함, 키보드 대체 조작, WCAG 2.2 AA), `CP-32`/`CP-33`(알림함·SSE·Web Audio `sound.notify.duckduck`), `CP-34`/`CP-35`(지식·기억, `VectorIndex` 앱 내 배치 코사인, 대화로 "잊어줘")

### 4.3 저장소 초기화, SQL 스키마 및 실측 스파이크 (`T-061`)

- [x] **공개 저장소 뼈대, `Apache-2.0` 영역 및 `tools/archcheck` 구축**
  - [x] 로컬 `git init` 및 `origin`(`https://github.com/0xmhha/duckduck.git`) 연결(원격 `push`는 사용자 확인 후 실행)
  - [x] 루트 공개 문서 작성: `README.md`, `CONTRIBUTING.md`(DCO + `L-02` CLA 안내), `SECURITY.md`, `.gitignore`, `Makefile`, `deploy/` 정비
  - [x] `spec/`(레지스트리 `spec/registries/` 포함), `sdk/`, `clients/`에 `Apache-2.0` `LICENSE` 분리 배치(`OD-171`)
  - [x] `go.mod`(`go 1.26`) 및 `tools/archcheck`(`go list` + AST 기반 6역할·계약·DB 계정·SPDX 경계 정적 검사기) 구현
- [x] **PostgreSQL 17+ SQL 마이그레이션 및 실 DB 스키마 검사기 구축**
  - [x] 본 DB(78표, 118 RLS, 10 계정) 및 `guard` DB(8표, 10 RLS, 2 계정) M0 SQL 마이그레이션 작성(`NOBYPASSRLS`, `ENABLE`+`FORCE ROW LEVEL SECURITY`, `ctx.*` 문맥 함수)
  - [x] `OD-168` 실전 결함 4건 반영(`E-112` `pg_advisory_xact_lock`, `E-46`/`E-49` 평문 참조 컬럼, `snake_case` `CHECK` + `spec/registries/` 정본, `audit.audit_event` 단일 표 + `UNIQUE NULLS NOT DISTINCT`)
  - [x] `tools/pgverify/verify.sh` 실 PG 17.10 스키마·RLS·역할·인덱스·`MAINTAIN` 자동 검증기 저장소 편입(`OD-171`)
- [x] **핵심 기술 실측 스파이크 실행 (`SP-01`~`SP-08`)**
  - [x] `SP-01` 봉투 암호화(`1.18ms`/`3.06ms`) 및 `keys` 배치 DEK(`1.96ms/1000` HTTP, `0.153ms` 인프로세스)·HMAC(`0.0625ms`) 실측
  - [x] `SP-02` 앱 내 배치 DEK 풀기 기반 코사인 유사도 벡터 검색 지연 실측(`2.66ms/op`, 200조각)
  - [x] `SP-03` 로컬 PostgreSQL 17.10 실 DB 대상 `FORCE RLS` 우회 시도(0건), 비슈퍼유저 `MAINTAIN VACUUM` 및 `EXPLAIN` `Index Scan using run_ix1` 검증
  - [x] `SP-04` `guard` GP-3/GP-4 정규화+탐지+Ed25519 증표 서명 1,000건 실측(`p50=0.115ms`, `p95=0.159ms`, `p99=0.213ms`; `-race` `p95=2.10ms`)
  - [x] `SP-05` `ops.realtime_event`(`E-112`) `pg_advisory_xact_lock` 기반 단조 순번(`1 < 2 < 3`) 무누락 검증
  - [x] `SP-06` `egress` 6종 SSRF·우회 차단 및 대리 Secret 주입 검증
  - [x] `SP-07` Docker 강화 격리(`--network=none`, `--read-only`, `--cap-drop=ALL`, `--user=65534:65534`) 콜드스타트 평균 `141.9ms` 및 쓰기/외부망 차단 실측
  - [x] `SP-08` RFC 8785 + NFC + I-JSON 정준 해시(`7.97 µs/op`) cyberphone 벡터 통과, `D-94` 복원 재적용(`TC-819-11`), 키 바이트 `clear()` 제로화 검증

### 4.4 Phase 5 구현: Go 6역할 백엔드 + Apache-2.0 SDK + React SPA (`T-061`)

- [x] **Go 6역할 백엔드 기반 구현 (`keys`, `core` 플랫폼·감사·보존, 단일 바이너리 및 로컬 슈퍼바이저)**
  - [x] `keys` 역할 프로세스(UDS 서버, `0600` 암호화 키 저장소, 배치 DEK/HMAC, Ed25519 증표 키 배포, F-828 호출자 ACL)
  - [x] `core` 플랫폼 기반(인증·세션·본인 재확인, workspace·역할, 암호문 해시 사슬 감사·`D-77` 가명화·위변조 검증 API, 삭제 조정·`D-94` 장부·보존 정리·`D-39` 스윕)
  - [x] 단일 바이너리(`cmd/duckduck/main.go`: `--role` 단일 역할 모드, `keygen`, `up` 6역할 로컬 슈퍼바이저) 구현(`OD-167`)
- [x] **Go 보안 경계 구현 (`guard`, `egress`, `sandboxd`)**
  - [x] `guard` 역할 프로세스(분리 DB 스키마, `GP-1`~`GP-9`, PII/Secret/프롬프트 주입/자리표시자 무력화, `D-53`/`D-55`, Ed25519 판정 증표 발급)
  - [x] `egress` 역할 프로세스(단일 출구, 도메인 허용 목록, 6종 SSRF 차단, 대리 Secret 주입, Model 제공자 어댑터 및 장애 전환)
  - [x] `sandboxd` 역할 프로세스(`SandboxRuntime` 3단 드라이버, `F-502` 정직 상태 보고, 웹 읽기·파일 검사·`SR-67` 차단 파이프라인)
- [x] **Go 핵심 도메인 구현 (조립, Brain, 실행 엔진)**
  - [x] 에이전트 CRUD(`F-103` 삭제 포함), 레고 블록 조립·Slot/kind 검증·우선순위·불변 Agent revision·이름표(`live`/`latest`/`candidate`)·Pin
  - [x] Brain 양식·`F-203` 고급 텍스트 편집, `jcs-nfc-sha256-v1` 불변 버전, `F-212` 버전 비교 Diff, 7계층 assembler, 무캐시 바로 반영, 되돌리기, `F-215` 구조적 보안 완화 본인 재확인
  - [x] `engine` 9단계 내구 실행(요청·예약·감시·`F-303` 웹훅 Trigger), 승인 범위·차단 뒤 선택, 시험 실행·블라인드 A/B 비교, 즉시 멈춤
- [x] **`Apache-2.0` 규격·SDK·클라이언트 및 Plugin·마켓·지식/기억 구현**
  - [x] `spec/`(manifest JSON Schema, 166종 감사·69종 알림 레지스트리, OpenAPI v1), `sdk/`(Go Plugin SDK), `clients/go/`(REST/SSE 클라이언트) 구현
  - [x] Plugin 호스트(`declarative`, `container` MCP stdio), Ed25519 서명 공식·사용자 지정 카탈로그, 자동 검증, 설치본 내 평가, 회수 즉시 중단
  - [x] 지식 문서 업로드·조각화·암호화 `VectorIndex` 검색, 자동 기억 쓰기·보기/수정/삭제 및 대화로 "잊어줘"(`F-913`, `F-914`) 구현
- [x] **React + TypeScript 에르메스 오렌지 SPA 구현 (`web/`)**
  - [x] `npm` + React 19 + Vite + TypeScript 5.8 구성 및 OKLCH 에르메스 오렌지(`#EE6600`) 디자인 토큰 CSS 변수 적용(밝은/어두운 테마, WCAG 2.2 AA `5.60:1`)
  - [x] `UX-S-01`~`UX-S-10` 화면 구현: 설치 마법사, 홈 대시보드, 레고 블록 조립 캔버스(단순/고급 보기 + 키보드 대체 조작 `F-171`), Brain 편집·Diff·버전 기록, 대화·Run 타임라인, 승인함, 마켓플레이스, **보안 센터(`UX-S-08`)**, 지식·기억 관리, 설정
  - [x] SSE 실시간 갱신(`Last-Event-ID` 복구) 및 Web Audio API 단일 `"duck duck"`(`sound.notify.duckduck`) 앱 내 알림음·지속 배너·진동 패턴 구현

### 4.5 Phase 6 설계 대비 구현 자동 검증 (`T-062`, `OD-172`)

- [x] **실환경 통합·동시성·아키텍처 경계 자동 검증**
  - [x] 로컬 PostgreSQL 17.10 실 DB 마이그레이션(`tools/pgverify/verify.sh` exit 0) 및 6역할 `0600` UDS 바이너리 전수 시나리오 감사(`51/51 PASS`, 재시작 영속성·F-302/F-303 웹훅·GP-9 카탈로그·긴급 정지 재개·GP-8 기억 차단 포함) + 6역할 종단간 E2E(`internal/integration/e2e_test.go` 7/7) 통과
  - [x] `go test -count=1 -race ./...` + `sdk` + `clients/go` 100% 통과 (데이터 경합 0건)
  - [x] `tools/archcheck` 6역할·계약·Apache-2.0·SQL·SPDX 경계 위반 0건 통과
  - [x] `web/` `tsc --noEmit`, `npm run build`, Vitest `15/15` 통과
- [x] **보안 불변식·격리·저장소 위생 검증**
  - [x] Docker 강화 격리(`container_runc_dev`, Rancher Desktop `~/.rd/bin/docker` 자동 탐색 포함) 및 `egress` 6종 SSRF·우회 차단, `FORCE RLS` 크로스 테넌트 접근 0건 실증
  - [x] 위조·만료 Ed25519 가드 판정 증표 거부, 감사 사슬 변조 탐지, 백업 복원 뒤 `D-94` 삭제 장부 재적용, Secret 비노출 및 GP-8 자동 기억·대화 기록 무오염 검증 통과
  - [x] `betterleaks` 비밀 스캔 `0 leaks found`, 공개 저장소 규칙(`project-brief.md` 4장) 및 `Apache-2.0`/`AGPL-3.0-only` 라이선스 경계 검증 통과
- [x] **최종 검증 보고서 작성 및 M0 완료 판정**
  - [x] `docs/60-verification/test-verification-master.md` 작성 및 M0 심층 하드닝 검증 결과(§7.2) 갱신
  - [x] 사용자 승인 후 원격 저장소(`https://github.com/0xmhha/duckduck.git`) 초기 커밋(`8399291`) 푸시 및 M0 하드닝 로컬 커밋 완료
  - [ ] 첫 외부 기여 수용 전 `L-02` CLA 권리 주체 최종 확정 (`CONTRIBUTING.md` DCO 적용 및 CLA 자리표시자 배치 완료)

### 4.6 M0 162개 전수 검증 및 순차 PR 마감 (`T-063`~`T-068`, `PR-A`~`PR-F`, 2026-12-16)

초기 M0 구현 이후 `docs/50-handoff/03-m0-feature-verification-checklist.md` 기준으로 162개 M0 기능 전체를 명세 `MUST`/`MUST NOT`과 실구동 경로에 대조해 6개 순차 PR(`PR-A`~`PR-F`)로 완전 마감했다.

- [x] **`T-063` PR-A (`#3`, 스쿼시 머지 완료, 누적 `38/162`, `+11`)**: 실제 LLM 모델 제공자 연결(`F-814`), 플러그인 5분 회수 갱신·권한·허용목록 교집합(`F-610`, `F-661`, `F-670`, `F-435`, `F-440`), 감사 Tip·비밀 방출 감사(`F-812`, `F-815`), Brain/조립 핵심 결함(`F-104`, `F-202`, `F-204`, `F-720`).
- [x] **`T-064` PR-B (`#4`, 스쿼시 머지 완료, 누적 `48/162`, `+10`)**: PostgreSQL 17+ `FORCE RLS` 실연결(`F-809`), 워크스페이스 암호화 키 회전(`F-810`), 비동기 내구 Run 상태기계·체크포인트·웹훅 재생 방어(`F-301`, `F-303`, `F-305`~`F-307`, `F-312`, `F-313`), Guard 분리 DB(`F-405`).
- [x] **`T-065` PR-C (`#5`, 스쿼시 머지 완료, 누적 `70/162`, `+22`)**: 예약·조건 감시 트리거·승인 만료·예산·멈춤 조건·반복 감지·멱등 키(`F-302`, `F-304`, `F-308`, `F-310`, `F-314`, `F-318`~`F-321`), 가드 8x6 결정표·GP-2~GP-8·출처 목적지 묶기·구조화 로그 가리기(`F-402`, `F-403`, `F-420`~`F-424`, `F-432`, `F-434`, `F-436`~`F-439`, `F-442`).
- [x] **`T-066` PR-D (`#6`, 스쿼시 머지 완료, 누적 `85/162`, `+15`)**: 샌드박스 프로파일·3단 드라이버·하드닝·수명·Egress CONNECT/대리 시크릿·웹 읽기·파일 검사·컨테이너 플러그인·7단계 반출 통로·D-21 기록(`F-501`~`F-504`, `F-510`, `F-513`, `F-520`, `F-530`, `F-540`, `F-550`~`F-552`, `F-612`), D-94 삭제 조정·일일 보존 정리(`F-819`, `F-821`).
- [x] **`T-067` PR-E (`#7`, 스쿼시 머지 완료, 누적 `115/162`, `+30`)**: 헤드리스 브라우저 격리(`F-521`), 플러그인 매니페스트·도구·권한·선언형·격리 저장·검증·마켓 찾기·설치·동의·제거·업데이트·커스텀 마켓·평가(`F-601`, `F-603`~`F-605`, `F-611`, `F-615`, `F-623`, `F-624`, `F-627`, `F-640`, `F-641`, `F-650`~`F-652`, `F-660`, `F-663`, `F-671`), 초대·TOTP MFA·세션·재확인·워크스페이스/역할·외부 연결·사용량 계량·D-79 초기 설정/호스트 재설정·F-828 서비스 인증(`F-801`, `F-803`~`F-806`, `F-808`, `F-812`, `F-813`, `F-822`, `F-824`, `F-828`).
- [x] **`T-068` PR-F (`#8`, 스쿼시 머지 완료 `307457c`, 누적 `162/162 = 100.0%`, `+47`)**: 조립 초안/삭제/템플릿/슬롯표/작업 사본/12항목 검증/리비전 Diff/Pin/시험/4지선다 블라인드 비교(`F-101`, `F-103`, `F-110`, `F-120`, `F-121`, `F-123`~`F-125`, `F-140`~`F-142`, `F-144`, `F-145`, `F-150`, `F-151`), Brain 작업 사본·글 편집 경계·불변/숨김·조립 Diff·5대 완화/팀 승인 드리프트·저장 전 시험·dry-run 알림 억제(`F-201`, `F-203`, `F-211`, `F-212`, `F-215`, `F-217`, `F-222`, `F-322`), 지식·기억 경계·재색인·2단계 확인 카드 잊어줘·타인 PII 보호(`F-901`, `F-903`~`F-909`, `F-911`~`F-914`), 응답 GP-7·SSE 세션 해제·안전 마크다운·69종 알림·IANA 방해 금지·대화/알림함/활동/URL 라우팅/시스템 테마·200% 글자 크기·보안 센터 가드 귀속(`F-470`, `F-701`, `F-702`, `F-706`, `F-710`, `F-711`, `F-722`, `F-723`, `F-726`, `F-727`, `F-730`, `F-731`).
