# T-061: Phase 5 M0 실동작 핵심 수직 스택 구현

- **상태**: `done` (`2026-12-14`)
- **단계**: Phase 5 (M0)
- **담당**: orchestrator + 구현 서브에이전트 군 (`Spec/SDK/Clients`, `PG17 Schema`, `Foundation Libs & Archcheck`, `Keys`, `Guard`, `Egress & Sandboxd`, `Engine`, `Core`, `React Hermès-Orange SPA`)
- **근거 문서**: `docs/50-handoff/02-revised-plan-and-checklist.md`, `docs/40-modules/README.md` (`M-01`~`M-09`), `docs/00-governance/decisions.md` (`OD-163`~`OD-171`)

## 1. 작업 범위

`OD-163`~`OD-171` 수정 계획에 따라 DuckDuck M0 실동작 핵심 수직 스택 전체를 구현한다.

1. 공개 저장소 뼈대(`README.md`, `CONTRIBUTING.md`, `SECURITY.md`, `.gitignore`, `Makefile`, `deploy/Dockerfile`, `deploy/docker-compose.yml`) 및 `Apache-2.0` 분리 영역(`spec/`, `sdk/`, `clients/`).
2. PostgreSQL 17+ 본 DB(78표, 118 RLS, 10 `NOBYPASSRLS` 계정) 및 가드 DB(8표, 10 RLS, 2 `NOBYPASSRLS` 계정) SQL 마이그레이션과 `tools/pgverify/verify.sh`.
3. `internal/contracts/` (`serviceauth`, `rpc`, 5개 역할별 `keysclient`), `internal/lib/` (`canonicaljson`, `envelope`, `obs`, `dal`, `queue`, `outboxappend`), `tools/archcheck`.
4. 6개 격리 역할 서버(`keys`, `guard`, `egress`, `sandboxd`, `engine`, `core`)와 단일 바이너리 진입점(`cmd/duckduck/main.go`: 단일 역할 모드 + `keygen` + 6역할 로컬 슈퍼바이저 `up`).
5. React 19 + TypeScript + Vite 에르메스 오렌지(`#EE6600`) WCAG 2.2 AA SPA(`web/`, `UX-S-01`~`UX-S-10`, Web Audio `"duck duck"` 알림음, `SafeMarkdown`).
6. 6역할 실결합 종단간 E2E 테스트(`internal/integration/e2e_test.go`).

## 2. 처리 기록

- `2026-12-14`: 로컬 git 초기화(`main`, `origin = https://github.com/0xmhha/duckduck.git`, 원격 push 보류) 및 공개 저장소 루트 문서·`Apache-2.0` 라이선스 배치 완료.
- `2026-12-14`: `spec/`(JSON Schema, 166종 감사 레지스트리, 69종 알림 레지스트리, OpenAPI v1 72개 경로), `sdk/`(`manifest`, `mcp`), `clients/go/` 구현 및 외부 의존 0건 테스트 통과.
- `2026-12-14`: `migrations/main/{000_roles,001_m0_core}.sql`, `migrations/guard/{000_roles,001_guard}.sql`, `tools/pgverify/verify.sh` 작성 및 로컬 PostgreSQL 17.10 실 DB 검증 통과.
- `2026-12-14`: `internal/contracts/`, `internal/lib/`, `tools/archcheck` 구현 및 `0 violations` 확인.
- `2026-12-14`: 6개 격리 역할(`keys`, `guard`, `egress`, `sandboxd`, `engine`, `core`), `cmd/duckduck/main.go`, `Makefile`, `deploy/` 구현 완료(Go 68파일 47,406 LOC, 100% SPDX 헤더).
- `2026-12-14`: `web/` React 19 + TypeScript 에르메스 오렌지 SPA 구현 완료(31파일 10,263 LOC, Vitest 10/10 PASS, Vite 빌드 완료).
- `2026-12-14`: `internal/integration/e2e_test.go` 6역할 실결합 테스트 작성 중 `guard`↔`keys` `KeyScopeRun` `ScopeID` 불일치 및 `morning-briefing` 기본 템플릿 미동의 공식 블록 문제를 발견해 즉시 수정하고 6/6 `-race` PASS 확인.
