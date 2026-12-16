# 작업 대장 (Task Index)

orchestrator만 고친다. 작업 절차는 `docs/00-governance/task-protocol.md`를 따른다.

## 단계

| 단계 | 내용 | 상태 |
|---|---|---|
| Phase 0 | 저장소 뼈대, 요구사항 ID, 작업 절차, 용어집 초안 | done (orchestrator) |
| Phase 1 | 기획·조사: 유즈케이스, 데이터와 위협, 선행 제품, UX, 기술 조사 | done (검수 통과 9/9) |
| Phase 2 | feature 목록과 상세 명세, 테스트 방법 | done (2026-12-11. 영역 9개, 통합 5개, 영역 고치기 10개, 넘긴 것 반영, 마지막 검사 4개, 결함 고치기 13명: T-010~T-040) |
| Phase 3 | 전체 아키텍처, 데이터 스키마, 데이터 보호 설계 | done 2026-12-14, ADR 45개 받아들임 (뼈대 4개 병렬: T-041~T-044, 이어서 서로 넘긴 것 반영 3개 병렬: T-045~T-047, 이어서 물리 스키마와 넘긴 것 반영 3개 병렬: T-048~T-050, 이어서 스키마에 맞추기 3개 병렬: T-051~T-053, 이어서 물리 스키마 손보기와 통합 검사 병렬: T-054, T-055, 이어서 고치기 14명 병렬: T-056, T-057, 이어서 다시 검사: T-058) |
| Phase 4 | 모듈별 상세 설계와 검증 방법 | done (2026-12-14. 마스터 기획·기능·아키텍처 3종 + 모듈 설계 `M-01`~`M-09` + 실측 스파이크 `SP-01`~`SP-08`: T-059, T-060) |
| Phase 5 | 구현 | done (M0 162/162 전 기능 순차 PR-A~PR-F 완료 2026-12-16: T-061, T-063~T-068. M1/M2 후속) |
| Phase 6 | 설계 대비 구현 검증 | done (M0 162/162 전수 체크리스트, Go 22/22 `-race`, SDK/Clients 3/3, Vitest 41/41, Headless Chrome, 6-UDS 65/65 라이브 감사 PASS 2026-12-16: T-062, T-063~T-068) |

## 작업

| ID | 제목 | 단계 | 담당 | 상태 | 산출물 |
|---|---|---|---|---|---|
| T-001 | 페르소나와 유즈케이스 | 1 | worker-usecases | done | `docs/10-planning/personas.md`, `docs/10-planning/usecases.md` |
| T-002 | 데이터 목록과 위협 모델 | 1 | worker-threat-model | done | `docs/10-planning/data-inventory.md`, `docs/10-planning/threat-model.md` |
| T-003 | 선행 제품 분석 | 1 | worker-prior-art | done | `docs/10-planning/prior-art.md` |
| T-004 | UX 컨셉과 디자인 토큰 | 1 | worker-ux | done | `docs/10-planning/ux-concept.md`, `docs/10-planning/design-tokens.md` |
| T-005 | agent 자율 판단 방식 조사 | 1 | worker-autonomy | done | `docs/10-planning/research/autonomy.md` |
| T-006 | 샌드박스 격리 조사 | 1 | worker-sandbox | done | `docs/10-planning/research/sandbox.md` |
| T-007 | Brain 버전 관리와 즉시 반영 조사 | 1 | worker-brain | done | `docs/10-planning/research/brain-versioning.md` |
| T-008 | 플러그인 구조와 마켓플레이스 조사 | 1 | worker-plugin | done | `docs/10-planning/research/plugins-marketplace.md` |
| T-009 | 민감정보 가드 기법 조사 | 1 | worker-guard | done | `docs/10-planning/research/guard-dlp.md` |
| T-010 | feature 명세: 조립 (F-100) | 2 | worker-f100-assembly → worker-f100-assembly-2 | done | `docs/20-features/F-100-assembly.md` |
| T-011 | feature 명세: Brain (F-200) | 2 | worker-f200-brain → worker-f200-brain-2 | done | `docs/20-features/F-200-brain.md` |
| T-012 | feature 명세: 실행 엔진 (F-300) | 2 | worker-f300-run-engine → worker-f300-run-engine-2 | done | `docs/20-features/F-300-run-engine.md` |
| T-013 | feature 명세: 가드 (F-400) | 2 | worker-f400-guard → worker-f400-guard-2 | done | `docs/20-features/F-400-guard.md` |
| T-014 | feature 명세: 샌드박스 (F-500) | 2 | worker-f500-sandbox → worker-f500-sandbox-2 | done | `docs/20-features/F-500-sandbox.md` |
| T-015 | feature 명세: 플러그인과 마켓 (F-600) | 2 | worker-f600-plugins → worker-f600-plugins-2 | done | `docs/20-features/F-600-plugins-marketplace.md` |
| T-016 | feature 명세: 응답과 알림 (F-700) | 2 | worker-f700-response-ux → worker-f700-response-ux-2 | done | `docs/20-features/F-700-response-notification-ux.md` |
| T-017 | feature 명세: 플랫폼 기반 (F-800) | 2 | worker-f800-platform → worker-f800-platform-2 | done | `docs/20-features/F-800-platform.md` |
| T-018 | feature 명세: 지식과 기억 (F-900) | 2 | worker-f900-knowledge → worker-f900-knowledge-2 | done | `docs/20-features/F-900-knowledge-memory.md` |
| T-020 | 참고 제품 분석: 대신 일하는 개인 agent | 2 | worker-reference-agents → worker-reference-agents-2 | done | `docs/10-planning/research/reference-agents.md` |
| T-019 | 통합: 데이터 자산과 데이터 보호 검토 | 2 | worker-data-integration | done | `docs/20-features/integration/data-assets.md`, `data-inventory.md` 8장 |
| T-021 | 통합: 위협과 보안 요구사항 대응 확인 | 2 | worker-threat-integration | done | `docs/10-planning/threat-model-addendum.md` |
| T-022 | 통합: 유즈케이스, 용어집, UX 개념 맞추기 | 2 | worker-doc-alignment | done | `usecases.md`, `glossary.md`, `ux-concept.md` |
| T-023 | 통합: 영역 사이 정합 검토 | 2 | worker-consistency | done | `docs/20-features/integration/consistency-report.md` |
| T-024 | 통합: 첫 구현 범위 후보 | 2 | worker-first-release | done | `docs/20-features/integration/first-release-options.md` |
| T-025 | 영역 고치기: F-100 조립 | 2 | worker-fix-assembly | done | `docs/20-features/F-100-assembly.md` |
| T-026 | 영역 고치기: F-200 Brain | 2 | worker-fix-brain | done | `docs/20-features/F-200-brain.md` |
| T-027 | 영역 고치기: F-300 실행 엔진 | 2 | worker-fix-run-engine | done | `docs/20-features/F-300-run-engine.md` |
| T-028 | 영역 고치기: F-400 가드 | 2 | worker-fix-guard | done | `docs/20-features/F-400-guard.md` |
| T-029 | 영역 고치기: F-500 샌드박스 | 2 | worker-fix-sandbox | done | `docs/20-features/F-500-sandbox.md` |
| T-030 | 영역 고치기: F-600 플러그인과 마켓 | 2 | worker-fix-plugins | done | `docs/20-features/F-600-plugins-marketplace.md` |
| T-031 | 영역 고치기: F-700 응답과 알림 | 2 | worker-fix-response | done | `docs/20-features/F-700-response-notification-ux.md` |
| T-032 | 영역 고치기: F-800 플랫폼 기반 | 2 | worker-fix-platform | done | `docs/20-features/F-800-platform.md` |
| T-033 | 영역 고치기: F-900 지식과 기억 | 2 | worker-fix-knowledge | done | `docs/20-features/F-900-knowledge-memory.md` |
| T-034 | 공통 문서 고치기: data-inventory 1~7장, UC-904 | 2 | worker-fix-common | done | `data-inventory.md` 1~7장, `usecases.md` UC-904 |
| T-035 | 영역 사이에 넘긴 것 반영 | 2 | T-025~T-034 작업자 10명 | done | 각 작업자의 맡은 파일 |
| T-036 | 마지막 정합 검사 | 2 | worker-final-check | done | `docs/20-features/integration/final-check.md` |
| T-037 | 숫자 표 새로 맞추기와 다시 덮기 검사 | 2 | worker-numbers-coverage | done | `docs/20-features/integration/consistency-report.md` |
| T-038 | 데이터 자산 표 다시 만들기 | 2 | worker-data-assets | done | `docs/20-features/integration/data-assets.md` |
| T-039 | 마켓 유즈케이스 다시 판정 | 2 | worker-usecase-rejudge | done | `docs/10-planning/usecases.md` |
| T-040 | 마지막 검사에서 나온 결함 고치기 | 2 | 파일을 맡았던 작업자 13명 | done | 각 작업자의 맡은 파일 |
| T-041 | 전체 아키텍처 뼈대 | 3 | worker-architecture | done | `docs/30-architecture/architecture.md`, ADR-001~ADR-019 |
| T-042 | 논리 데이터 모델 | 3 | worker-data-model | done | `docs/30-architecture/data-model.md`, ADR-020~ADR-029 |
| T-043 | 데이터 보호 설계 | 3 | worker-data-protection | done | `docs/30-architecture/data-protection.md`, ADR-030~ADR-039 |
| T-044 | 의존성과 라이선스 규칙 | 3 | worker-dependency-policy | done | `docs/30-architecture/dependency-policy.md`, ADR-040~ADR-049 |
| T-045 | 아키텍처 뼈대 고치기 | 3 | worker-architecture | done | `architecture.md`, ADR-001~ADR-019 |
| T-046 | 데이터 보호 설계 고치기 | 3 | worker-data-protection | done | `data-protection.md`, ADR-030~ADR-039 |
| T-047 | 경계를 넘는 참조 방향 규칙 | 3 | worker-dependency-policy | done | `dependency-policy.md`, ADR-040~ADR-049 |
| T-048 | PostgreSQL 물리 스키마 | 3 | worker-data-model | done | `physical-schema.md`, `data-model.md`, ADR-025~ADR-029 |
| T-049 | 데이터 보호 문서에 넘어온 것 반영 | 3 | worker-data-protection | done | `data-protection.md`, ADR-030~ADR-039 |
| T-050 | 의존 규칙 문서에 넘어온 것 반영 | 3 | worker-dependency-policy | done | `dependency-policy.md`, ADR-040~ADR-049 |
| T-051 | 아키텍처를 물리 스키마에 맞추기 | 3 | worker-architecture | done | `architecture.md`, ADR-001~ADR-019 |
| T-052 | 데이터 보호를 물리 스키마에 맞추기 | 3 | worker-data-protection | done | `data-protection.md`, ADR-030~ADR-039 |
| T-053 | 의존 규칙을 물리 스키마에 맞추기 | 3 | worker-dependency-policy | done | `dependency-policy.md`, ADR-040~ADR-049 |
| T-054 | 물리 스키마 손보기 | 3 | worker-data-model | done | `physical-schema.md`, `data-model.md`, ADR-020~ADR-029 |
| T-055 | Phase 3 통합 검사 | 3 | checker-phase3 | done | `integration-check.md` |
| T-056 | Phase 3 결함 고치기 (아키텍처 문서) | 3 | 아키텍처 문서 작업자 4명 | done | 각 작업자의 `docs/30-architecture` 파일 |
| T-057 | Phase 3에서 나온 명세 고치기 | 3 | 영역 작업자 9명, 공통 문서 작업자 1명 | done | 각 작업자의 명세 파일 |
| T-058 | Phase 3 다시 검사 | 3 | checker-phase3-recheck | done (남은 결함 14건 모두 고침) | `integration-check.md` 다시 검사 장 |
| T-059 | Claude Code 세션 인계 감사, 방향 재검토 및 마스터 문서 발행 | 4 | orchestrator + 서브에이전트 4명 | done | `docs/00-governance/decisions.md` (`OD-163`~`OD-172`), `docs/50-handoff/01-claude-code-status-checklist.md`, `docs/50-handoff/02-revised-plan-and-checklist.md`, `docs/10-planning/usecases-master.md`, `docs/20-features/feature-catalog.md`, `docs/30-architecture/product-architecture.md` |
| T-060 | Phase 4 모듈별 상세 설계 (`M-01`~`M-09`) | 4 | orchestrator + 설계 서브에이전트 3명 | done | `docs/40-modules/README.md`, `docs/40-modules/M-01`~`M-09` (5,731줄) |
| T-061 | Phase 5 M0 실동작 핵심 수직 스택 구현 | 5 | orchestrator + 구현 서브에이전트 9명 | done | `spec/`, `sdk/`, `clients/go/`, `migrations/`, `tools/pgverify/`, `tools/archcheck/`, `internal/{contracts,lib,roles,integration}/`, `cmd/duckduck/`, `web/`, `deploy/`, `Makefile` |
| T-062 | Phase 6 설계 대비 구현 자동 검증 및 마스터 보고서 발행 | 6 | orchestrator | done | `docs/60-verification/test-verification-master.md` (`VG-01`~`VG-10`, `SP-01`~`SP-08` 전원 PASS) |
| T-063 | M0 순차 마감 PR-A: 실 LLM 제공자, 플러그인 회수·허용목록 교집합, 감사 Tip·비밀 감사, 조립/Brain 치명 결함 | 5-6 | orchestrator | done (PR #3 머지) | `F-814`, `F-610`, `F-661`, `F-670`, `F-808`, `F-435`, `F-440`, `F-444`, `F-812`, `F-815`, `F-104`, `F-202`, `F-204`, `F-720` (`docs/50-handoff/03-m0-feature-verification-checklist.md`) |
| T-064 | M0 순차 마감 PR-B: PG 17+ FORCE RLS 런타임, 내구 비동기 Run 상태기계·체크포인트, 웹훅 비동기·재생 방어, Guard 분리 DB | 5-6 | orchestrator | done (PR #4 머지) | `F-809`, `F-810`, `F-301`, `F-303`, `F-305`~`F-307`, `F-312`, `F-313`, `F-405` |
| T-065 | M0 순차 마감 PR-C: 엔진 안전 제어(예약·감시·예산·반복·멱등), 가드 8x6 결정표·GP-2~8·로그 가리기(`obs`) | 5-6 | orchestrator | done (PR #5 머지) | `F-302`, `F-304`, `F-308`, `F-310`, `F-314`, `F-318`~`F-321`, `F-402`, `F-403`, `F-420`~`F-424`, `F-432`, `F-434`, `F-436`~`F-439`, `F-442` |
| T-066 | M0 순차 마감 PR-D: 샌드박스 4종 프로파일·3단 드라이버·웹/파일/컨테이너 격리·반출 통로·D-21/D-94 삭제·보존 정리 | 5-6 | orchestrator | done (PR #6 머지) | `F-501`~`F-504`, `F-510`, `F-513`, `F-520`, `F-530`, `F-540`, `F-550`~`F-552`, `F-612`, `F-819`, `F-821` |
| T-067 | M0 순차 마감 PR-E: 헤드리스 브라우저 격리, 플러그인·마켓 전 생애주기, 초대·TOTP MFA·세션·외부 연결·사용량·D-79 초기 설정·F-828 분리 | 5-6 | orchestrator | done (PR #7 머지) | `F-521`, `F-601`, `F-603`~`F-605`, `F-611`, `F-615`, `F-623`, `F-624`, `F-627`, `F-640`, `F-641`, `F-650`~`F-652`, `F-660`, `F-663`, `F-671`, `F-801`, `F-803`~`F-806`, `F-813`, `F-822`, `F-824`, `F-828` |
| T-068 | M0 최종 마감 PR-F: 조립 12항목 검증·작업 사본·Diff/비교, Brain 저장 전 시험·글 편집 분리, 지식·기억·2단계 잊어줘·타인 PII, UX 라우팅·알림·테마 (`162/162`) | 5-6 | orchestrator | done (PR #8 머지) | `F-101`, `F-103`, `F-110`, `F-120`, `F-121`, `F-123`~`F-125`, `F-140`~`F-142`, `F-144`, `F-145`, `F-150`, `F-151`, `F-201`, `F-203`, `F-211`, `F-212`, `F-215`, `F-217`, `F-222`, `F-322`, `F-470`, `F-701`, `F-702`, `F-706`, `F-710`, `F-711`, `F-722`, `F-723`, `F-726`, `F-727`, `F-730`, `F-731`, `F-901`, `F-903`~`F-909`, `F-911`~`F-914` |

## 추가 지시

| ID | 내용 | 대상 | 지시일 |
|---|---|---|---|
| A-001 | 제품 방향(R-19, OD-23~OD-30) 반영 | T-010~T-018 | 2026-12-11 14:46 |
| A-002 | 모델 전환 전 인계 메모를 남기고 멈춤. 14:59부터 Opus 5.5 작업자가 이어서 함 | T-010~T-018, T-020 | 2026-12-11 14:53 |
| A-003 | 참고 제품 분석의 빈틈 반영(OD-45~OD-56) | T-011~T-018 | 2026-12-11 |

## 쓰기 범위 (충돌 방지)

같은 파일을 두 작업이 쓰지 않는다. 위 표의 산출물 경로는 서로 겹치지 않는다. 각 작업자는 자기 지시 문서의 "2. 처리 기록" 절만 추가로 쓴다.

## 공통 문서 (orchestrator 소유)

| 문서 | 내용 |
|---|---|
| `docs/00-governance/project-brief.md` | 요구사항 R-01~R-19, W-01~W-03 |
| `docs/00-governance/task-protocol.md` | 지시·기록 절차, ID 체계, 허용 명령 |
| `docs/30-architecture/README.md` | Phase 3 파일 주인, ADR 번호 범위, ADR 양식 |
| `docs/00-governance/glossary.md` | 용어집 v0.2 |
| `docs/00-governance/decisions.md` | orchestrator 결정 OD-01~OD-172, 법무 검토 목록 L-01~L-12, 사용자 결정 대기 목록 |
| `docs/20-features/README.md` | feature 영역 나누기와 명세 양식 |

## 실행 설정 기록

| 작업 | 작업자 모델 | 노력 수준 | 이유 |
|---|---|---|---|
| T-001~T-009 | 기본값(세션 모델 상속) | 기본값 | |
| T-010~T-018 | Fable 5.2 | xhigh | 사용자 요청: 2026-12-11 14:37부터 14:59까지. A-002로 14:57에 인계하고 멈춤 |
| T-020 | Fable 5.2 | xhigh | 같은 요청. 14:48에 띄우고 A-002로 14:57에 인계 |
| 14:59 이후 모든 서브에이전트 | Opus 5.5 | 기본값 → 15:04부터 xhigh | 사용자 요청: 14:59에 Opus 5.5로 되돌림. 15:04에 "노력 수준을 xHigh로, 설계 작업은 반드시"로 바뀜. 인계받은 작업자는 담당 이름에 `-2`를 붙인다 |
| T-010~T-013, T-016~T-018, T-020 이어받기 | Opus 5.5 | xhigh | 14:59에 기본값으로 띄웠다가 15:04에 멈추고 xhigh로 다시 띄움. 멈출 때까지 쓴 것은 없었다(파일 변경 시각으로 확인). 인계 메모에서 이어 감 |
| T-014 다시 하기 | Opus 5.5 | xhigh (15:04) | 앞선 작업자가 산출물과 인계 메모 없이 14:59까지 돌아 orchestrator가 멈췄다. 처음부터 다시 함 |
| T-015 이어받기 | Opus 5.5 | xhigh (15:04) | 앞선 작업자가 인계 메모 없이 14:59까지 돌아 orchestrator가 멈췄다. 14:58 저장본(F-615까지)에서 이어 감 |
| T-019, T-021~T-024 통합 | Opus 5.5 | xhigh | 2026-12-11 15:55에 띄움. 설계 작업이므로 xhigh |
| T-025~T-034 영역 고치기 | Opus 5.5 | xhigh | 2026-12-11 16:49에 띄움. 설계 문서 고치기이므로 xhigh |
| T-035~T-040 | Opus 5.5 | xhigh | 설계 문서 고치기와 검사. 2026-12-11 |
| T-041~T-044 Phase 3 뼈대 | Opus 5.5 | xhigh | 아키텍처 설계 작업. 2026-12-11 |
