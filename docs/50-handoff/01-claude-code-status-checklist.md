# Claude Code 세션 인계 현황 및 남은 작업 체크리스트

- **Claude Code 세션 ID**: `01f8dc3c-3659-4865-8fa5-c68c7e18389b`
- **대상 저장소**: `https://github.com/0xmhha/duckduck.git`
- **인계 일자**: `2026-12-14`
- **인계 방식**: Claude Code 세션 트랜스크립트 직접 점검 및 포크(forked) 라이브 인계 브리핑
- **기준 문서**: `TASK_PROMPT.md`, `docs/tasks/INDEX.md`, `docs/tasks/phase3-notes.md`, `docs/00-governance/project-brief.md`, `docs/00-governance/decisions.md`(OD-01~OD-162 시점 기준)

이 문서는 이전 Claude Code 세션이 Phase 0부터 Phase 3까지 축적한 전체 산출물과 미완료·이관 작업, 그리고 인계 브리핑에서 직접 밝힌 기술 리스크를 원형 그대로 정리한 기준선이다. 인계 이후 방향 재검토와 수정 반영 계획은 `docs/50-handoff/02-revised-plan-and-checklist.md`에 별도로 기록한다.

---

## 1. 전체 계획(Phase 0~6) 및 진행 현황

### 1.1 단계별 진행 현황

| 단계 | 범위 및 주요 내용 | 인계 시점 상태 | 완료 기준 및 산출물 근거 |
|---|---|---|---|
| Phase 0 | 저장소 문서 뼈대, 요구사항 ID(`R-01`~`R-19`, `W-01`~`W-03`), 작업 절차, 용어집, 라이선스 규칙 | 완료 | `docs/00-governance/`, `LICENSE`, `LICENSES/` (orchestrator) |
| Phase 1 | 페르소나·유즈케이스, 데이터 목록·위협 모델, 선행 제품, UX·디자인 토큰, 핵심 기술 조사 5편 | 완료 | `T-001`~`T-009` 검수 통과 9/9 (`docs/10-planning/`) |
| Phase 2 | 9개 영역 feature 명세(`F-100`~`F-900`), 참고 제품 분석(`T-020`), 통합·정합·첫 구현 범위, 결함 보정·최종 검사 | 완료 (`2026-12-11`) | `T-010`~`T-040`, `A-001`~`A-003` (`docs/20-features/`) |
| Phase 3 | 전체 아키텍처, 논리·물리 데이터 스키마, 데이터 보호 설계, 의존성·라이선스 규칙, 통합 검사·결함 보정·재검사 | 완료 (`2026-12-14`) | `T-041`~`T-058`, ADR 45개 전부 `받아들임` (`docs/30-architecture/`) |
| Phase 4 | 모듈별 상세 설계(`docs/40-modules/`) 및 검증 실험(`SP-`) 실행 | 미착수 (대기) | 지시 문서 미작성, 인계 브리핑에 9개 묶음(`A`~`I`) 구상만 존재 |
| Phase 5 | Go 백엔드 + React/TypeScript 웹 UI 구현 (종료 기준: OD-121 개발자 미리보기) | 미착수 (대기) | 구현 코드 0 LOC, 세로 5단계 구현 구상만 존재 |
| Phase 6 | 설계 대비 구현 검증 (AC/TC 추적, QA 측정, 보안 시험, 설계 대조) | 미착수 (대기) | 검증 문서·자동 시험 미작성 |

### 1.2 인계 시점 정량 지표

| 지표 항목 | 인계 시점 수치 | 비고 및 근거 |
|---|---|---|
| 마크다운 문서 수 | 151개 | 루트 `TASK_PROMPT.md` 포함(`docs/` 하위 150개) |
| 문서 총 줄 수 | 70,919줄 | 인계 시점 기준(OD-163~OD-172 추가 전) |
| 구현 소스 코드 | 0 LOC | `go.mod`, `package.json`, SQL 마이그레이션 파일 없음 |
| 유즈케이스(`UC-`) | 50개 | `docs/10-planning/usecases.md` |
| Feature(`F-`) | 251개 (MVP-B P0 165개) | P0 180개(첫 구현 165개, 범위 밖 15개), P1 62개, P2 9개 |
| 수용 기준(`AC-`) | 1,356개 | `docs/20-features/F-*.md` 전체 실측 |
| 테스트 케이스(`TC-`) | 1,861개 | `docs/20-features/F-*.md` 전체 실측 |
| 위협(`TH-`) | 63개 | `TH-01`~`TH-51` + 보충 `TH-52`~`TH-63` (설계 도달 58/63) |
| 보안 요구사항(`SR-`) | 67개 | `SR-01`~`SR-65` + 보충 `SR-66`~`SR-67` (설계 도달 54/67, feature 전용 13개) |
| 신뢰 경계(`TB-`) | 10개 | `architecture.md` 6.2절 전수 매핑(10/10) |
| 데이터 자산(`D-`) | 96개 | `D-01`~`D-96` (전부 단일 주인 CP 배정) |
| 논리 엔티티(`E-`) | 119개 | `data-model.md` (표 보유 111개, DB 밖 저장 8개) |
| 물리 테이블 | 112개 | `physical-schema.md` (본 DB + 가드 DB, CHECK 234개, 분할 자식 표 2개 별도) |
| 행 수준 보안 정책(RLS) | 160개 | 112개 표 전부 `ENABLE` + `FORCE ROW LEVEL SECURITY`, 12개 계정 전부 `NOBYPASSRLS` |
| 아키텍처 구성 요소(`CP-`) | 37개 | 6역할 프로세스 배치, 251/251 feature 단일 CP 소속 |
| 품질 속성(`QA-`) / 데이터 보호 통제(`DP-`) | 22개 / 31개 | `architecture.md` `QA-01`~`QA-22`, `data-protection.md` `DP-01`~`DP-31` |
| 아키텍처 결정 기록(`ADR-`) | 45개 (`받아들임`) | `ADR-001`~`ADR-049` 범위 내 45개(빈 번호 있음), 2026-12-14 전원 채택 |
| orchestrator 결정(`OD-`) | 162개 | `OD-01`~`OD-162` (`decisions.md` 인계 기준), 법무 검토 `L-01`~`L-12` |
| 검증 실험(`SP-`) 실행 건수 | 0건 | OD-17 명령 제한(설치·컨테이너 실행 금지)으로 미실행 |

---

## 2. 완료된 전체 작업 목록 체크리스트

Claude Code 세션에서 완료하고 `docs/tasks/INDEX.md`에 `done`으로 기록된 작업 58건(`T-001`~`T-058`)과 추가 지시 3건(`A-001`~`A-003`)의 전체 목록이다.

### 2.1 Phase 0: 거버넌스 및 프로젝트 뼈대 (orchestrator)

- [x] 프로젝트 이름(`DuckDuck`) 확정 및 요구사항 ID 체계 수립(`docs/00-governance/project-brief.md`, `R-01`~`R-19`, `W-01`~`W-03`)
- [x] 작업 지시·기록 절차 및 ID 접두사 규칙 제정(`docs/00-governance/task-protocol.md`)
- [x] 용어집 초안 및 화면 표기 정리(`docs/00-governance/glossary.md`)
- [x] 이중 라이선스 정책 및 Apache-2.0 분리 범위 수립(`docs/00-governance/licensing.md`, `LICENSE`, `LICENSES/`)
- [x] orchestrator 결정 대장 `OD-01`~`OD-162`, 사용자 결정 대기표, 법무 검토 목록 `L-01`~`L-12` 누적 관리(`docs/00-governance/decisions.md`)

### 2.2 Phase 1: 기획 및 기술 조사 (`T-001`~`T-009`, 검수 통과 9/9)

- [x] `T-001` 페르소나와 유즈케이스 (`docs/10-planning/personas.md`, `docs/10-planning/usecases.md`)
- [x] `T-002` 데이터 목록과 위협 모델 (`docs/10-planning/data-inventory.md`, `docs/10-planning/threat-model.md`)
- [x] `T-003` 선행 제품 분석 (`docs/10-planning/prior-art.md`)
- [x] `T-004` UX 컨셉과 디자인 토큰 (`docs/10-planning/ux-concept.md`, `docs/10-planning/design-tokens.md`)
- [x] `T-005` agent 자율 판단 방식 조사 (`docs/10-planning/research/autonomy.md`)
- [x] `T-006` 샌드박스 격리 조사 (`docs/10-planning/research/sandbox.md`)
- [x] `T-007` Brain 버전 관리와 즉시 반영 조사 (`docs/10-planning/research/brain-versioning.md`)
- [x] `T-008` 플러그인 구조와 마켓플레이스 조사 (`docs/10-planning/research/plugins-marketplace.md`)
- [x] `T-009` 민감정보 가드 기법 조사 (`docs/10-planning/research/guard-dlp.md`)

### 2.3 Phase 2: Feature 명세, 통합 검토 및 결함 보정 (`T-010`~`T-040`, `A-001`~`A-003`)

#### 추가 지시 (`A-001`~`A-003`)
- [x] `A-001` 제품 방향(`R-19`, `OD-23`~`OD-30`)을 `T-010`~`T-018`에 반영
- [x] `A-002` 모델 전환 전 인계 메모 작성 및 `Opus 5.5` xhigh 작업자 이어받기(`T-010`~`T-018`, `T-020`)
- [x] `A-003` 참고 제품 분석의 빈틈(`OD-45`~`OD-56`)을 `T-011`~`T-018`에 반영

#### 9개 영역 명세 및 참고 제품 분석 (`T-010`~`T-018`, `T-020`)
- [x] `T-010` feature 명세: 조립 (`docs/20-features/F-100-assembly.md`)
- [x] `T-011` feature 명세: Brain (`docs/20-features/F-200-brain.md`)
- [x] `T-012` feature 명세: 실행 엔진 (`docs/20-features/F-300-run-engine.md`)
- [x] `T-013` feature 명세: 가드 (`docs/20-features/F-400-guard.md`)
- [x] `T-014` feature 명세: 샌드박스 (`docs/20-features/F-500-sandbox.md`)
- [x] `T-015` feature 명세: 플러그인과 마켓 (`docs/20-features/F-600-plugins-marketplace.md`)
- [x] `T-016` feature 명세: 응답과 알림 (`docs/20-features/F-700-response-notification-ux.md`)
- [x] `T-017` feature 명세: 플랫폼 기반 (`docs/20-features/F-800-platform.md`)
- [x] `T-018` feature 명세: 지식과 기억 (`docs/20-features/F-900-knowledge-memory.md`)
- [x] `T-020` 참고 제품 분석: 대신 일하는 개인 agent (`docs/10-planning/research/reference-agents.md`)

#### 통합 검토 (`T-019`, `T-021`~`T-024`)
- [x] `T-019` 통합: 데이터 자산과 데이터 보호 검토 (`docs/20-features/integration/data-assets.md`, `data-inventory.md` 8장)
- [x] `T-021` 통합: 위협과 보안 요구사항 대응 확인 (`docs/10-planning/threat-model-addendum.md`)
- [x] `T-022` 통합: 유즈케이스, 용어집, UX 개념 맞추기 (`usecases.md`, `glossary.md`, `ux-concept.md`)
- [x] `T-023` 통합: 영역 사이 정합 검토 (`docs/20-features/integration/consistency-report.md`)
- [x] `T-024` 통합: 첫 구현 범위 후보 (`docs/20-features/integration/first-release-options.md`)

#### 영역별·공통 문서 보정 및 최종 정합 검사 (`T-025`~`T-040`)
- [x] `T-025` 영역 고치기: F-100 조립 (`docs/20-features/F-100-assembly.md`)
- [x] `T-026` 영역 고치기: F-200 Brain (`docs/20-features/F-200-brain.md`)
- [x] `T-027` 영역 고치기: F-300 실행 엔진 (`docs/20-features/F-300-run-engine.md`)
- [x] `T-028` 영역 고치기: F-400 가드 (`docs/20-features/F-400-guard.md`)
- [x] `T-029` 영역 고치기: F-500 샌드박스 (`docs/20-features/F-500-sandbox.md`)
- [x] `T-030` 영역 고치기: F-600 플러그인과 마켓 (`docs/20-features/F-600-plugins-marketplace.md`)
- [x] `T-031` 영역 고치기: F-700 응답과 알림 (`docs/20-features/F-700-response-notification-ux.md`)
- [x] `T-032` 영역 고치기: F-800 플랫폼 기반 (`docs/20-features/F-800-platform.md`)
- [x] `T-033` 영역 고치기: F-900 지식과 기억 (`docs/20-features/F-900-knowledge-memory.md`)
- [x] `T-034` 공통 문서 고치기: `data-inventory.md` 1~7장, `usecases.md` UC-904
- [x] `T-035` 영역 사이에 넘긴 것 반영 (`T-025`~`T-034` 작업자 10명 병렬)
- [x] `T-036` 마지막 정합 검사 (`docs/20-features/integration/final-check.md`)
- [x] `T-037` 숫자 표 새로 맞추기와 다시 덮기 검사 (`docs/20-features/integration/consistency-report.md`)
- [x] `T-038` 데이터 자산 표 다시 만들기 (`docs/20-features/integration/data-assets.md`)
- [x] `T-039` 마켓 유즈케이스 다시 판정 (`docs/10-planning/usecases.md`)
- [x] `T-040` 마지막 검사에서 나온 결함 고치기 (파일 담당 작업자 13명 병렬)

### 2.4 Phase 3: 전체 아키텍처, 스키마, 데이터 보호 및 의존 규칙 (`T-041`~`T-058`)

- [x] `T-041` 전체 아키텍처 뼈대 (`docs/30-architecture/architecture.md`, `ADR-001`~`ADR-016`)
- [x] `T-042` 논리 데이터 모델 (`docs/30-architecture/data-model.md`, `ADR-020`~`ADR-024`)
- [x] `T-043` 데이터 보호 설계 (`docs/30-architecture/data-protection.md`, `ADR-030`~`ADR-039`)
- [x] `T-044` 의존성과 라이선스 규칙 (`docs/30-architecture/dependency-policy.md`, `ADR-040`~`ADR-049`)
- [x] `T-045` 아키텍처 뼈대 고치기 (`architecture.md`, `ADR-001`~`ADR-016`)
- [x] `T-046` 데이터 보호 설계 고치기 (`data-protection.md`, `ADR-030`~`ADR-039`)
- [x] `T-047` 경계를 넘는 참조 방향 규칙 (`dependency-policy.md` 7장, `ADR-040`~`ADR-049`)
- [x] `T-048` PostgreSQL 물리 스키마 (`physical-schema.md`, `data-model.md`, `ADR-025`~`ADR-028`)
- [x] `T-049` 데이터 보호 문서에 넘어온 것 반영 (`data-protection.md`, `ADR-030`~`ADR-039`)
- [x] `T-050` 의존 규칙 문서에 넘어온 것 반영 (`dependency-policy.md`, `ADR-040`~`ADR-049`)
- [x] `T-051` 아키텍처를 물리 스키마에 맞추기 (`architecture.md`, `ADR-001`~`ADR-016`)
- [x] `T-052` 데이터 보호를 물리 스키마에 맞추기 (`data-protection.md`, `ADR-030`~`ADR-039`)
- [x] `T-053` 의존 규칙을 물리 스키마에 맞추기 (`dependency-policy.md`, `ADR-040`~`ADR-049`)
- [x] `T-054` 물리 스키마 손보기 (`physical-schema.md`, `data-model.md`, `ADR-020`~`ADR-028`)
- [x] `T-055` Phase 3 통합 검사 (`docs/30-architecture/integration-check.md`, blocker 1 / major 4 / minor 10 도출)
- [x] `T-056` Phase 3 결함 고치기: 아키텍처 문서 (작업자 4명 병렬)
- [x] `T-057` Phase 3에서 나온 명세 고치기 (영역 작업자 9명, 공통 문서 작업자 1명 병렬)
- [x] `T-058` Phase 3 다시 검사 (`integration-check.md` 재검사 장, 남은 결함 `N-1`~`N-14` 도출 후 전원 수정 및 ADR 45개 `받아들임` 전환)

---

## 3. Claude Code 미완료·남은 작업 체크리스트

인계 브리핑 시점(2026-12-14)에 아직 완료되지 않았거나 Phase 4 이후로 이관된 모든 작업을 누락 없이 정리한다.

### 3.1 Phase 3 직후 즉시 정리(Housekeeping) 항목

- [ ] Phase 4 모듈별 지시 문서(`docs/tasks/T-xxx`) 작성 및 모듈 분할·산출물 경로·쓰기 범위 확정
- [ ] `docs/tasks/T-056-phase3-arch-fixes.md` 머리말 및 `worker-data-model` 절에 남은 `- 상태: assigned`를 `done`으로 정리
- [ ] `T-056-phase3-arch-fixes.md` 132줄 근처의 낡은 "넘길 것" 줄(E-73/E-74 INSERT 정책이 `guard`에만 있다는 기술) 닫기 (실제 `physical-schema.md` 4321·4349줄에는 `guard, guard_migrator` 모두 반영됨)
- [ ] Phase 3 완료 문서 5종(`architecture.md`, `data-model.md`, `data-protection.md`, `dependency-policy.md`, `physical-schema.md`)의 낡은 `초안`/`제안` 상태 헤더를 `받아들임` 기준으로 정리
- [ ] `T-058`에서 작업자 보고로만 닫힌 결함(N-7, N-10, N-11, N-13, N-14 외 항목)의 원문 재확인
- [ ] `$TMPDIR/t048/template.md` 물리 스키마 생성기와 `check.py` 검사 스크립트를 저장소 내부 도구 경로로 영구 이관(OD-17 예외 결정 필요)

### 3.2 Phase 4로 이관된 미결 설계·기술 항목 (`phase3-notes.md` 및 Phase 3 문서)

- [ ] (`phase3-notes.md` 17) 설치 안내 문서에 관리자 쪽 비밀 도구 예시 설정의 파일 권한(`perms`)과 `backup` 취급 방법 명시
- [ ] (`phase3-notes.md` 18, `dependency-policy.md` 7.9절) `keys` 계약 패키지를 키 종류 단위로 분리할지 여부 결정
- [ ] (`phase3-notes.md` 21, `dependency-policy.md` 1340줄) `E-27`→`E-28` 집계 시 여러 workspace를 읽는 문맥을 `physical-schema.md` 4.3절에 확정하고, DB 계정 패키지·문맥 패키지 이름·자리 및 자격증명 파일 경로 규칙 확정
- [ ] (`phase3-notes.md` 22) 부하 시험 항목 설계: 조회 15번 GIN 색인의 쓰기 비용과 감사 사건 `DELETE` 보존 비용 실측
- [ ] (`phase3-notes.md` 23, `data-protection.md` 6.13·6.14·7.5절) 암호화 본문 내부 직렬화 형식, 키 저장 매체, 삭제 장부(`D-94`) 복제 수단 확정
- [ ] (`phase3-notes.md` 27) `F-500` 샌드박스 영역 `F-502`에 `physical-schema.md` 3.6절 격리 결과 영어 코드 5종(`isolated`, `no_isolation`, `no_runtime`, `isolation_check_failed`, `no_image`) 반영
- [ ] (`phase3-notes.md` 33, `dependency-policy.md` 1175줄) DEK 다시 감싸기를 요청한 역할이 실제 해당 표의 주인인지 `keys`가 검증하는 방법 확정
- [ ] (`phase3-notes.md` 34, 37) `F-710`, `F-815`, `F-822` 표에 행을 추가할 때 물리 스키마 `E-105`/`E-24`/`E-28` `CHECK`를 함께 갱신한다는 주의 메모 추가
- [ ] (`phase3-notes.md` 40) 완화 승인 요청(`D-39`) 72시간 만료 알림이 하루 주기 정리 작업 때문에 최대 24시간 지연되는 문제 검토(`F-821` 주기 조정)
- [ ] (`OD-157`, `ADR-003`, `ADR-012`) 범주별 최종 라이브러리 확정(대기열, 지표, SSE, Web Push 등) 및 실제 Model 제공자 연동 선정
- [ ] (`OD-156`) Plugin 패키지 및 공식·사용자 지정 마켓 목록의 서명 알고리즘 확정
- [ ] (`dependency-policy.md` 1043줄) 컨테이너 엔진과 TypeScript 패키지 관리자 최종 선택
- [ ] (`ADR-037`, `OD-156`) 벡터 계산을 앱 내부(후보 A)로 유지할지 DB 확장(후보 B)으로 전환할지 확정
- [ ] (`data-protection.md` 898줄) HMAC 찾기 칸의 칸별 정규화 규칙과 판 번호 관리 규칙 확정
- [ ] (`physical-schema.md` 4426줄) outbox(`E-112`)에 `D-C3` 조각을 싣지 않는 조건을 DB가 강제할 수 없으므로 자동 시험으로 검증
- [ ] (`physical-schema.md` 4524줄) 행 정책 조건이 실제 색인을 사용하는지 `EXPLAIN`으로 검증
- [ ] (`architecture.md` 10장 15번) 아키텍처 구조로 강제되지 않고 feature 동작으로만 지키는 SR 13개를 별도 시험 묶음으로 분리
- [ ] (`data-protection.md` 14.1절) 미확인 사항 17건(법무 2건, 기술 15건: OpenBao API 호환성, Model 제공자 캐시 테넌트 분리 여부, Go `crypto/ecdh` RFC 8291 공개키 검증 범위, 키 저장 매체 삭제 바이트 잔존 여부 등) 순차 해소

### 3.3 Phase 4 모듈별 상세 설계 (Claude Code 구상 9개 묶음 `A`~`I`)

각 묶음은 `docs/40-modules/<묶음>.md`에 패키지 트리, Go 공개 인터페이스 계약, 실패 계약, 소유 표와 DB 계정, 준수할 SR·QA·DP와 시험 방법을 정의한다.

- [ ] **묶음 A (기반, 선행 필수)**: `CP-05` 데이터 접근, `CP-11` 관측, `CP-37` 대기열과 시계, Go 모듈 경로·코드 트리·가져오기 규칙 파일·식별자 패키지 (라이브러리, MVP-B P0 2개)
- [ ] **묶음 B (키와 신원)**: `CP-06`, `CP-07`, `CP-14` (`keys`, `core`, P0 4개)
- [ ] **묶음 C (계정과 플랫폼)**: `CP-02`, `CP-03`, `CP-04`, `CP-10`, `CP-12`, `CP-13` (`core`, P0 9개)
- [ ] **묶음 D (조립과 Brain)**: `CP-15`, `CP-16`, `CP-17`, `CP-18`, `CP-19` (`core`, `engine`, P0 30개, 분할 가능)
- [ ] **묶음 E (실행)**: `CP-20`, `CP-21`, `CP-22`, `CP-27`, `CP-36` (`engine`, P0 27개, 실행기·대기열 / 승인·Plugin 호스트로 분할 가능)
- [ ] **묶음 F (가드)**: `CP-23`, `CP-24` (`guard`, P0 24개)
- [ ] **묶음 G (격리와 출구)**: `CP-25`, `CP-26`, `CP-08`, `CP-09` (`sandboxd`, `egress`, `core`, P0 18개)
- [ ] **묶음 H (Plugin과 마켓)**: `CP-28`, `CP-29`, `CP-30`, `CP-31` (`core`, 라이브러리, P0 21개)
- [ ] **묶음 I (화면, 알림, 지식)**: `CP-01`, `CP-32`, `CP-33`, `CP-34`, `CP-35` (브라우저, `core`, P0 30개, 분할 가능)

### 3.4 검증 실험(`SP-`) 후보 목록 (미실행, 총 4묶음)

- [ ] **구조 결정 우선 6종**: `S-1`(Rancher Desktop Lima VM 내 `runsc`), `S-3`(허용 목록 프록시·6종 우회 차단), `S-4`(gVisor 안 headless 브라우저), DP 후보 6(Go 메모리 키 사본 잔존 여부), `ADR-015` 가드 지연(Ed25519 증표 서명 포함 p95 10ms), DP 후보 8(Brain 양식 I-JSON / RFC 8785 정준화 호환성)
- [ ] **격리 스파이크 나머지(`research/sandbox.md` 9장)**: `S-2`(하드닝 설정 전부 적용), `S-5`(gVisor vs `runc` 성능 비용), `S-6`(파일 검사 5종 위협·40종 정상 표본), `S-7`(운영 노드 Kata microVM), `S-8`(개발 장비 중첩 가상화 `/dev/kvm`), `S-9`(추가 격리 점검)
- [ ] **Plugin 스파이크 4건(`plugins-marketplace.md` 12장)**: 첫 응답 1초 목표, 출구 통제, Tool 설명 변조 탐지, 회수 즉시 반영
- [ ] **데이터 보호 스파이크 나머지(`data-protection.md` 14.2절)**: 후보 1(레코드 DEK 봉투 암호화 속도), 후보 2(앱 내 벡터 계산 지연 및 임베딩 원문 복원 위험), 후보 3(PostgreSQL RLS 우회 시도), 후보 4(100만 DEK 키 교체 소요 시간), 후보 5(백업 복원 뒤 삭제 장부 재적용), 후보 7(루트 보호 3종 설치 경험), 후보 9(Action 경로 `keys` HMAC 지연), 후보 10(직접 구현 Web Push RFC 8291 호환성)
- [ ] **성능·DB 스파이크**: `ADR-002`/`ADR-003` 대기열·GIN 색인·감사 `DELETE` 부하 시험, RLS 정책 색인 사용 `EXPLAIN` 검증

### 3.5 Phase 5 구현 (Claude Code 세로 구상)

- [ ] **1단계(뼈대)**: 단일 바이너리 6역할 기동, SQL 마이그레이션, DB 계정 12개, `FORCE RLS` 문맥 5종, `keys` 기본 요청, 감사 해시 사슬 구현
- [ ] **2단계(사용자 요청 Run 한 줄)**: 접수 → Brain assembler → GP 가드 → 승인 → `egress` → Model → SSE 응답 수직 경로 구현
- [ ] **3단계(공식 연동 Plugin 하나)**: gVisor 컨테이너 내 MCP stdio Plugin과 `egress` 단일 출구 통신 구현
- [ ] **4단계(Brain 버전)**: 저장 즉시 다음 Run 반영(`QA-03`), 불변 버전·되돌리기 구현
- [ ] **5단계(기능 확장)**: 예약 Run, 알림("duck duck"), 지식·기억, 마켓 카탈로그·자동 검증, 보존 정리(`F-821`/`F-819`) 구현
- [ ] **코드 품질 및 저장소 위생**: Go 코드 규칙(`-race`, `goleak`, `synctest`), 가져오기 방향 CI 강제(`go-arch-lint` 또는 `depguard` 후보), 커밋 전 `betterleaks` 비밀 검사 및 내부 용어(`T-xxx`, `OD-xxx`) 위생 점검

### 3.6 Phase 6 설계 대비 구현 검증

- [ ] 첫 구현 P0 165개의 전체 `AC`/`TC`와 실제 시험 함수를 잇는 추적표 작성 및 고아 항목 0건 자동 검사
- [ ] 품질 속성 `QA-01`~`QA-22` 실측 시험 구현(가드 p95, 재시작 뒤 Run 이어가기, 즉시 멈춤, 다중 실행기 배타 실행 등)
- [ ] 핵심 보안 시험 5종 실행: 격리 탈출·출구 우회 6종(`S-3`), RLS 우회(DP 후보 3), 감사 사슬 위조 탐지(`QA-17`), 삭제 뒤 백업 복원·장부 재적용(`QA-18`, `QA-19`), Secret 비노출(`QA-12`)
- [ ] 구조로 막히지 않는 SR 13개 전용 검증 묶음 작성 및 통과 확인
- [ ] 설계 대비 구현 대조 감사(구현 기준으로 문서를 거꾸로 고치지 않고 결함 기록 또는 공식 OD 절차 준수) 및 보안 민감 변경 검토

### 3.7 GitHub 저장소 설정, 사용자 미결정 사항 및 법무 검토(`L-01`~`L-12`)

#### 저장소 및 사용자 결정 대기 항목
- [ ] 로컬 git 저장소 초기화 및 원격 저장소(`https://github.com/0xmhha/duckduck.git`) 연결 (인계 시점 미초기화)
- [ ] 공개 저장소에 `docs/` 내부 ID(`T-xxx`, `OD-xxx`) 문서를 포함할지 정책 정리
- [ ] CLA 권리 주체 확정(개인 vs 법인, `L-02` 연계)
- [ ] Phase 4 검증 실험 권한(컨테이너 실행, 이미지 내려받기, Docker 소켓 접근) 확정
- [ ] 미배정 P1 27개의 첫 공개 포함 여부 결정(첫 공개 계획 시점, 기준 `OD-149`)
- [ ] 모바일 앱 푸시 "duck duck" 알림음(`OD-155` 후보 B) 첫 공개 전 재검토
- [ ] 미종료 `decision-interview` 세션(`ready_to_close=false`)의 미룬 주제 정리 및 마감

#### 법무 검토 항목 (`L-01`~`L-12`, 기한별)
- [ ] **첫 외부 기여 전**: `L-02` CLA 문안과 권리 주체
- [ ] **첫 공개 전**: `L-06` 기억 속 타인의 삭제 요구, `L-08` 감사·거래·탈퇴 보존 기한의 법정 의무, `L-09` 연령 확인과 만 14세 미만 처리, `L-12` GPL 외부 도구 프로세스 경계 및 웹 번들 배포 해석
- [ ] **마켓을 열기 전**: `L-03` Plugin과 `AGPL-3.0` 코어의 라이선스 경계
- [ ] **해당 기능을 열기 전**: `L-04` 거래 책임 고지 문구, `L-05` 자동화 금지 약관과 차단 대응 위험, `L-07` 전자금융거래법·정보통신망법·인공지능 기본법·공연법 조항, `L-10` 팀 workspace 탈퇴자 데이터 경계, `L-11` MPL-2.0 의존성의 핵심 포함 가능 여부
- [ ] **SaaS를 열기 전**: `L-01` SaaS 운영자의 국내 개인정보 처리자 의무 및 정보보호 인증 대상 여부

---

## 4. Claude Code가 인계 시 밝힌 핵심 기술 리스크 및 미검증 전제

인계 브리핑 8장에서 Claude Code가 직접 지목한 리스크와 트레이드오프를 요약한다.

| 리스크 영역 | 핵심 문제 및 미검증 전제 | 설계·구현에 미치는 영향 |
|---|---|---|
| **Go 1.27 vs 로컬 Go 1.26.11** | `jcs-nfc-sha256-v1` 내용 해시가 Go 1.27 표준 `encoding/json/jsontext`의 `Canonicalize`를 전제한다(`OD-159`). 인계 세션은 셸 도구 비활성 상태로 로컬 Go 버전을 확인하지 못했다(실제 로컬 설치판은 `go1.26.11`). | Go 1.26의 `GOEXPERIMENT=jsonv2`는 실험 기능이라 동작 변경 시 Brain 버전 해시와 감사 사슬 무결성이 깨질 위험이 있다. |
| **macOS 개발 장비 vs Linux gVisor** | 운영 설계는 Linux 커널 5.6 이상(x86_64/arm64)과 gVisor `runsc`(systrap)를 전제하지만, 로컬 개발 장비는 macOS(Darwin arm64)다. | `sandboxd`, `egress`, gVisor(`runsc`) 시험이 macOS에서 직접 동작하지 않는다. Rancher Desktop Lima VM 내 `runsc` 설치(`S-1`)가 실패하면 별도 Lima VM이나 대체 격리 전략이 필요하다. |
| **첫 구현 범위 무게** | 개발자 미리보기 기준만으로 P0 165개, CP 37개, 역할 프로세스 6개, DB 계정 12개, 물리 테이블 112개, CHECK 234개, 행 정책 160개, `keys` 요청 22종, 감사 사건 코드 166개가 묶여 있다. | P0 내부에 범위 밖 기능을 가리키는 의존 줄이 78건 얽혀 있어 범위를 임의로 줄이기 어렵고, 일괄 구현 시 초기 동작 도달까지 리드타임이 과도하게 길어진다. |
| **스파이크 0건·미검증 출발값** | Phase 1~3 내내 패키지 설치와 컨테이너 실행이 금지되어 검증 실험이 0건이다. | `QA-01` 가드 p95 10ms, 격리 생성 p95 1초, 임대 30초, 증표 기한 30초, 앱 내 벡터 검색 속도, 감사 `DELETE` 비용 등이 모두 미측정 출발값이다. 실험 실패 시 ADR 재개방이 불가피하다. |
| **핵심 구조적 기술 위험** | PostgreSQL 단일 집중(대기열·실시간 알림·색인·기록), 6역할 운영 부담, Go 메모리 내 키 사본 소거 불확실성(DP 후보 6), `guard` 메모리 키 2종 관리, 앱 내 벡터 검색 지연(DP 후보 2), `core`·`engine`의 outbox 공유 패키지, 동일 호스트 부채널(`TH-63`), 라이선스 경계(`L-11`/`L-12`)가 남아 있다. | 메모리 키 소거 실패 시 `keys` 별도 언어 검토, 벡터 검색 지연 초과 시 DB 확장(`ADR-037` 후보 B) 전환 등 구조 변경 여지가 있다. |
| **`$TMPDIR` 도구 소실 및 git 부재** | `physical-schema.md` 생성기 입력(`$TMPDIR/t048/template.md`)과 정합 검사 스크립트(`check.py`)가 OS 임시 폴더에만 존재하고, 작업 디렉터리가 git 저장소로 초기화되어 있지 않다. | 임시 폴더 정리 또는 재부팅 시 스키마 재생성·기계 대조 수단이 영구 소실되며, 7만 줄 규모 문서 변경의 이력 추적과 롤백이 불가능하다. |
