# DuckDuck 차기 세션 실무 인수인계서 (Session Handoff)

- **작성일**: `2026-12-30`
- **인계 기준 커밋**: `main` @ `91f51da` (PR `#1`~`#9` 스쿼시 머지 완료, 작업 트리 깨끗함)
- **대상 저장소**: `https://github.com/0xmhha/duckduck.git`
- **로컬 워크스페이스**: `/Users/wm-it-25_0220/Work/github/agent`
- **필독 배경 문서**: `docs/70-retrospective-and-handoff/01-m0-context-and-product-retrospective.md`

이 문서는 다음 작업자(엔지니어 또는 AI 에이전트 세션)가 컨텍스트 유실 없이 즉시 작업을 이어받아 **실제 사람이 체감하는 핵심 코어 동작 복구 및 프런트엔드 UI 전면 재설계**를 안전하게 수행할 수 있도록 모든 기술·운영·규칙·주의사항을 집약한 인수인계서다.

---

## 1. 최우선 인수인계 요약 (3줄 브리핑)

1. **백엔드 인프라·보안 코어는 완성도가 높다**: Go 6역할(`143`파일, `136,974` LOC), PG 17+ 86표 `FORCE RLS`, Apache-2.0 `spec/`·`sdk/`·`clients/`, `archcheck` 0위반, `go test -race ./...` 22/22 PASS, 6-UDS 라이브 API 감사 65/65 PASS 상태가 `main`(`91f51da`)에 반영되어 있다.
2. **그러나 실제 제품 경험(UX/UI 및 1분 핵심 루프)은 심각한 실패 상태다**: `web/src/`가 `30,071` LOC(UI·CSS `23,537` LOC)의 모놀리식 AI-slop 폼 덩어리가 되었고, 내부 명세 번호(`F-xxx`/`OD-xxx`)가 화면에 노출되며, `make dev` 직후 실제 LLM·실제 도구로 에이전트를 체감하는 경로가 과도한 마찰과 모의(stub) 동작에 막혀 있다.
3. **다음 세션의 최우선 임무**: 임의로 기능을 더 쌓지 말고, **사용자와 먼저 실사용 불만·핵심 코어 화면 구조(IA/UX)를 합의한 뒤**, 7대 보안 불변식은 유지하면서 **프런트엔드 전면 재구축 + 핵심 에이전트 실동작 루프 정교화**를 실제 브라우저 시각 검수와 함께 수행한다.

---

## 2. 절대 타협 불가 규칙 및 워크플로 계약

다음 세션은 아래 규칙을 반드시 준수해야 한다.

### 2.1 Git / PR / 문서 위생 규칙
- **`main` 직접 push 금지**: 모든 변경은 기능/문서 브랜치를 분기해 PR로 올리고, **사용자의 명시적 승인 후에만** 스쿼시 머지 및 로컬 `main` 동기화를 수행한다.
- **DCO 서명 필수**: 모든 커밋은 `git commit -s` (`Signed-off-by`)를 포함한다.
- **영문 PR 필수**: PR 제목과 본문은 **영어**로 작성한다(사용자와 대화·리포 내 기획/인계 문서는 한국어).
- **문서 문체 및 금지 문자**: 한국어 기술 문서는 `~한다` 서술체를 유지하고, 수정·신규 Markdown 문서에 **em-dash(`U+2014`)를 0건**으로 유지한다.
- **라이선스 SPDX 헤더 필수**:
  - `sdk/`, `spec/`, `clients/` 하위 파일: `// SPDX-License-Identifier: Apache-2.0`
  - 그 외 모든 소스 파일: `// SPDX-License-Identifier: AGPL-3.0-only`
- **비밀 유출 스캔 필수**: 커밋 전후 `betterleaks git .` 실행 결과가 **`0 leaks found`**여야 한다. 테스트용 합성 토큰(`sk-`, `ghp_`, `AKIA`, `eyJ` 등)은 반드시 문자열 결합으로 분리한다.
- **정직한 체크리스트 원칙**: JSDOM·단위 테스트만 통과한 상태로 "UX/실동작 완료"라고 보고하지 않는다. UI 변경은 실제 브라우저 렌더링과 종단간 클릭 흐름을 직접 확인한다.

### 2.2 7대 핵심 보안 불변식 (`OD-163`, 절대 후퇴 금지)
UX와 온보딩을 단순화하더라도 아래 7가지는 절대 약화·우회하지 않는다.
1. **6역할 프로세스 격리 및 `F-828` 호출 허용 표**: `core`, `engine`, `guard`, `egress`, `sandboxd`, `keys` 상호 import 0건(`archcheck AC-02`), 공개 HTTP 리스너는 `/internal/v1/*` 404 반환.
2. **`guard` DB 분리 및 Ed25519 판정 증표**: `engine`이 가드 없이 `egress`/`sandboxd`를 호출하지 못하도록 GP-3/GP-4 서명 증표 강제, 플랫폼 기본 가드 고정 및 조이기 전용.
3. **단일 출구(`egress`) 및 대리 Secret 주입**: `egress` 외 아웃바운드 `net/http` 클라이언트 0건(`AC-03`), 6종 SSRF 차단, 시크릿 원문 LLM/로그/UI 비노출.
4. **`FORCE RLS` + 복합 키 + AEAD AAD + `D-94` 삭제 장부**: 86표 `FORCE RLS`, 12 `NOBYPASSRLS` 계정, 백업 복원 재적용 삭제 장부.
5. **불변 Brain/Revision 해시(`jcs-nfc-sha256-v1`) 및 무캐시 Hot Apply**: 저장된 버전 직접 수정 405 거부, 다음 실행 즉시 반영.
6. **허용 목록 운영 로그(`obs`) 및 해시 사슬 감사**: 원문 비밀/PII 로그 0건, Ed25519 Tip 서명 감사 사슬 100% 변조 탐지.
7. **`Apache-2.0` / `AGPL-3.0-only` 물리 분리**: `sdk/`, `spec/`, `clients/` 내부/외부 의존 0건(`AC-01`, `AC-06`).

---

## 3. 현재 코드베이스 구조 및 정밀 인벤토리 (`main` @ `91f51da`)

### 3.1 Go 백엔드 및 계약 (`143` `.go` 파일, `136,974` LOC)

| 경로 | 규모 | 역할 및 핵심 파일 |
| --- | --- | --- |
| `internal/roles/core/` | 49파일, 68,511 LOC | 공개 REST/SSE API 관문, 인증/세션/MFA(`internal/auth`), Brain(`internal/brain`), 지식/기억(`internal/knowledge`), 마켓(`internal/marketplace`), 감사(`internal/audit`), 삭제·보존(`internal/retention`), 조립·리비전(`templates_ops.go`, `assembly_ops.go`, `revision_ops.go`, `brain_ops.go`, `knowledge_ops.go`, `handlers.go`, `intake.go`, `notifications.go`) |
| `internal/roles/engine/` | 17파일, 19,049 LOC | 9단계 내구 실행기(`server.go`, `safety.go`, `persistence.go`), 지침 조립(`internal/assembler`), 컨텍스트 패킹(`internal/ctxpack`), 승인/자율(`internal/approval`), 플러그인 호스트(`internal/pluginhost`, `internal/pluginstorage`) |
| `internal/roles/sandboxd/` | 16파일, 12,195 LOC | 3단 격리 드라이버(`isolated`/`container_runc_dev`/`no_isolation`), 헤드리스 Chrome(`internal/browser`), 파일 검사(`internal/inspect`), 7단계 반출 통로(`internal/exportgate`), D-21 기록(`internal/d21`) |
| `internal/roles/guard/` | 12파일, 7,969 LOC | 5단계 정규화, PII/시크릿/주입 탐지기(`internal/detectors`), 8x6 결정표, D-53 가명표/D-55 반출 추적(`internal/pseudonym`), Ed25519 증표(`internal/proof`) |
| `internal/roles/egress/` | 7파일, 7,211 LOC | 단일 외부 출구, 6종 SSRF 차단(`internal/ssrf`), 대리 시크릿 주입, OpenAI/Anthropic 호환 모델 어댑터(`internal/models`) |
| `internal/roles/keys/` | 6파일, 6,412 LOC | 3-Zone 암호화 키 저장소(`internal/keystore`), 시크릿 볼트(`internal/vault`), 배치 DEK/HMAC RPC, 감사 서명 키 |
| `internal/contracts/`, `internal/lib/`, `internal/integration/`, `cmd/duckduck/`, `tools/` | 27파일 | 5-역할 키 클라이언트 계약, RPC 스키마, F-828 토큰, `canonicaljson`/`envelope`/`dal`/`obs`/`queue`/`outboxappend`, 6역할 E2E(`e2e_test.go`), 단일 바이너리 CLI(`cmd/duckduck/main.go`), 정적 경계 검사기(`tools/archcheck`) |
| `sdk/`, `spec/`, `clients/go/` | `Apache-2.0` | 플러그인 매니페스트·MCP SDK, JSON Schema·166종 감사·69종 알림 레지스트리, Go REST/SSE 클라이언트 |
| `migrations/` + `tools/pgverify/` | SQL 4파일 | 본 DB 78표(118 RLS) + 가드 DB 8표(10 RLS), PG 17+ 실 DB 검증기 |

### 3.2 프런트엔드 Web SPA (`web/src/`, 35파일, `30,071` LOC - 재설계 핵심 대상)
- **진입/상태 모놀리스**: `web/src/App.tsx` (`3,909` LOC), `web/src/lib/api.ts` (`1,721` LOC), `web/src/lib/types.ts` (`1,141` LOC), `web/src/lib/router.ts` (`144` LOC)
- **비대해진 주요 화면**:
  - `AssemblyScreen.tsx` (`2,861` LOC)
  - `MarketScreen.tsx` (`2,555` LOC)
  - `SecurityCenterScreen.tsx` (`2,427` LOC)
  - `SettingsScreen.tsx` (`2,158` LOC)
  - `BrainEditorScreen.tsx` (`1,485` LOC)
  - `ChatScreen.tsx` (`1,033` LOC)
  - `ActivityScreen.tsx` (`835` LOC), `CreateAgentWizard.tsx` (`633` LOC), `HomeScreen.tsx` (`544` LOC), `NotificationsScreen.tsx` (`432` LOC), `ApprovalsScreen.tsx` (`426` LOC)
- **공통 컴포넌트 & 스타일**: `SetupWizard.tsx` (`680` LOC), `LoginScreen.tsx` (`559` LOC), `TopNav.tsx` (`446` LOC), `SafeMarkdown.tsx` (`381` LOC), `global.css` (`1,177` LOC), `tokens.css` (`330` LOC)
- **테스트**: `app.test.tsx`, `pre.test.tsx`, `prf.test.tsx` (Vitest 41개, JSDOM 기반)

### 3.3 주요 문서 위치
- 최초 요구·결정: `TASK_PROMPT.md`, `docs/00-governance/project-brief.md`, `docs/00-governance/decisions.md` (`OD-01`~`OD-172`), `docs/00-governance/glossary.md`
- 기획·기능·아키텍처 마스터: `docs/10-planning/usecases-master.md`, `docs/10-planning/design-tokens.md`, `docs/20-features/feature-catalog.md`, `docs/30-architecture/product-architecture.md`
- 인계·추적·검증: `docs/50-handoff/02-revised-plan-and-checklist.md`, `docs/50-handoff/03-m0-feature-verification-checklist.md`, `docs/tasks/INDEX.md`, `docs/60-verification/test-verification-master.md`
- 본 회고 및 인수인계: `docs/70-retrospective-and-handoff/01-m0-context-and-product-retrospective.md`, `docs/70-retrospective-and-handoff/02-session-handoff.md`

---

## 4. 로컬 개발·검증 환경 특이사항 (필수 숙지)

| 항목 | 현재 환경 사실 및 주의점 |
| --- | --- |
| **호스트 환경** | macOS arm64 (Apple M4), Go `1.26.11`, Node `24.21.0` / npm `11.19.0`, PostgreSQL `17.10` (Homebrew), Rancher Desktop Docker (`~/.rd/bin/docker`), `betterleaks 1.7.3` |
| **로컬 실행 (`make dev`)** | `Makefile`의 `make dev`는 `web-build` + `build` 후 `./bin/duckduck up --listen 127.0.0.1:8080 --data-dir .duckduck-data --static-dir web/dist --sandbox-dev-runc`를 실행한다. |
| **`.duckduck-data/` 상태** | `.gitignore` 대상이며, 현재 로컬 디렉터리에 2026-12-14 생성분 `core_state.enc`가 남아 있어 로그인 화면이 표시된다. 깨끗한 테스트를 원할 때는 실행 중인 `make dev` 중지 후 `rm -rf .duckduck-data && make dev`로 초기화하고, D-79 1회용 초기 설정 코드를 `cat .duckduck-data/core/setup_code.txt`로 확인해 초기 설정 마법사에 입력한다(보안상 로그는 출력하지 않음). |
| **호스트 `admin-reset` CLI** | 기존 계정 비밀번호 재설정이 필요하면 서버 중지 후 `./bin/duckduck admin-reset --data-dir .duckduck-data --email <이메일>`로 1회용 24시간 토큰 발급. |
| **PostgreSQL `pgverify` 주의** | `bash tools/pgverify/verify.sh`는 로컬 macOS의 SysV `SHMMNI`(기본 32개) 포화 시 `shmget: No space left on device`로 실패할 수 있다. PR-E에서 86표/128정책 PASS 검증 완료되었으며, 스키마 변경 시 반드시 `ipcs -m` 확인 후 클린 상태에서 재검증해야 한다. |
| **Headless Chrome (`F-521`)** | `internal/roles/sandboxd/internal/browser/browser.go`에 `--password-store=basic` + `--use-mock-keychain` 플래그가 적용되어 macOS 키체인 팝업 없이 동작한다. |
| **PR-F 핵심 버그 수정 기억 사항** | (1) `engine`이 `run_end`를 호출한 뒤 `core`가 닫힌 `RunID`로 GP-8을 호출하면 `ErrRunEnded`로 자동 기억이 전량 누락되므로, `knowledge_ops.go`의 사후 GP-8 정적 검사는 `RunID`를 비워 호출한다. (2) `SecurityCenterScreen`의 기본값 `= []` prop은 `useEffect` 무한 렌더 루프를 일으키므로 모듈 상수 `EMPTY_SANDBOX_RECORDS`를 사용한다. |

---

## 5. 확인된 핵심 제품·UX 결함 목록 (차기 세션 최우선 개선 대상)

백엔드 테스트가 통과함에도 실제 사용자가 앱을 쓸 때 즉시 막히거나 품질이 낮게 느껴지는 구체적 결함들이다.

1. **초기 온보딩과 실제 LLM 연결 마찰**:
   - 초기 설정 시 1회용 `setup_code.txt` 확인 + D-85 약관/무보존 폼 + 기본 미연결 시 `local_mock` 폴백이 겹쳐, 사용자가 첫 1분 안에 진짜 LLM 기반 에이전트 응답을 받아 보기 어렵다.
   - 개발 모드(`make dev`)나 초기 설정 마법사에서 OpenAI / Anthropic / 로컬 Ollama(또는 OpenAI 호환 엔드포인트)를 최소 입력으로 연결·즉시 시험하는 매끄러운 흐름이 필요하다.
2. **실제 작동하는 핵심 도구의 부재/모의(Stub) 비중**:
   - `morning-briefing`, `mail-schedule` 등 템플릿의 도구 중 다수가 실제 외부 연동 없이 모의 응답을 반환하거나 사전 동의·연결 장벽에 걸린다.
   - M0 코어에서 "당장 써먹을 수 있는 진짜 도구"(실제 웹 읽기 `safe_web_read`, 실제 업로드 문서 검색/요약, 실제 기억 조회/저장, 실제 로컬/HTTP 도구 또는 MCP 연결)가 매끄럽게 동작하도록 정비해야 한다.
3. **23,537줄 모놀리식 AI-slop 프런트엔드 UI**:
   - `App.tsx` (`3,909` LOC) 및 4개 화면(`Assembly` `2,861`, `Market` `2,555`, `SecurityCenter` `2,427`, `Settings` `2,158`)을 도메인별 모듈·서브 라우트로 해체해야 한다.
   - 모든 사용자 노출 카피에서 `(F-801)`, `(F-814 · D-85)`, `(F-913)`, `(OD-126)`, `(OD-69)`, `(GP-4)` 같은 내부 명세 ID를 전량 제거해야 한다.
   - 2단 `TopNav`의 배지 과밀을 정리하고, 에이전트 중심의 차분한 레이아웃(예: 좌측 워크스페이스/에이전트 내비게이션 + 우측 집중 작업 캔버스)과 에르메스 오렌지(`#EE6600` + `#1A1613`, WCAG 2.2 AA) 디자인 토큰의 본래 미학(`docs/10-planning/design-tokens.md`)을 살려야 한다.
   - `AssemblyScreen`을 단순 폼 나열이 아니라 **흐름이 한눈에 읽히는 시각적 블록 조립 스튜디오**로 재설계해야 한다.
4. **에이전트 생성 직후 `paused` 전환 마찰**:
   - `F-101` 안전 원칙("켜기 전 시험 실행 가능")을 지키면서도, 사용자가 에이전트를 만든 직후 자연스럽게 "시험해 보기 -> 바로 켜고 대화하기"로 이어지는 매끄러운 전환 UX가 필요하다.
5. **실제 브라우저 시각·E2E 검수 파이프라인 부재**:
   - Vitest JSDOM만으로는 레이아웃 붕괴, CSS 겹침, 반응형 깨짐, 실제 API 연동 오류를 잡지 못한다. Chrome DevTools MCP 또는 Playwright 기반 실제 브라우저 렌더링·스크린샷 검수를 필수 검증 게이트로 편입해야 한다.

---

## 6. 차기 세션 권장 실행 플레이북

다음 세션이 시작되면 아래 순서로 진행하는 것을 강력히 권장한다.

### Step 1. 사용자와 문제·우선순위 정렬 (코드 수정 전 필수)
- 사용자가 `make dev`에서 직접 겪은 구체적인 고장 지점(안 되었던 동작, 가장 불편했던 화면)을 먼저 확인한다.
- 이번 리빌드의 핵심 목표(예: "핵심 4~5개 화면 전면 UI 재설계 + 실제 LLM/도구 1분 체험 완성")와 제외 범위(M1/M2 고급 운영 화면은 접거나 서브 메뉴로 정리)를 합의한다.

### Step 2. 디자인 시스템 및 정보 구조(IA) 재설계
- `docs/10-planning/design-tokens.md`와 `docs/10-planning/ux-concept.md`의 원래 의도(Editorial Calmness, 단일 주 행동 CTA, 여백과 위계, 비개발자 일상어)로 복귀하는 화면 IA·컴포넌트 설계안을 작성해 사용자 승인을 받는다.
- `App.tsx`의 상태·API 호출을 커스텀 훅/스토어로 분리하고, 화면당 책임을 작게 쪼갠다.

### Step 3. 핵심 코어 루프(실 LLM + 실 도구 + 온보딩) 정교화
- 온보딩에서 실제 LLM(OpenAI/Anthropic/Ollama 등) 연결과 연결 테스트를 최단 동선으로 완결한다.
- 에이전트 생성 -> 즉시 시험/활성화 -> 실제 LLM 추론 + 실제 도구 실행(웹 읽기, 문서 검색, 기억) -> 뇌(Brain) 수정 즉시 반영까지 끊김 없이 동작함을 실제 로컬 환경에서 검증한다.

### Step 4. 실제 브라우저 시각 검수 및 검증 게이트 통과
- 로컬 `make dev`를 띄워 실제 브라우저(데스크톱 + 모바일 뷰포트)에서 전 화면 스크린샷을 확인하고, 레이아웃·여백·대비·버튼 동작·콘솔 오류 0건을 검증한다.
- 기존 필수 검증 게이트를 전부 통과시킨다:
  ```bash
  go run ./tools/archcheck -root .
  go test -count=1 -race ./...
  (cd sdk && GOWORK=off go test -count=1 -race ./...)
  (cd clients/go && GOWORK=off go test -count=1 -race ./...)
  (cd web && npm test -- --run && npx tsc --noEmit && npm run build)
  betterleaks git .
  ```
- 작은 PR 단위로 DCO 서명 커밋·영문 PR을 올리고 사용자 승인을 받아 머지한다.

---

## 7. 미결 의사결정 및 후속 마일스톤 참고

| 항목 | 현재 상태 | 비고 |
| --- | --- | --- |
| **`L-02` CLA 권리 주체 확정** | 미결정 (`[ ]`) | 첫 외부 오픈소스 PR 수용 전 개인/법인 명칭 확정 필요 (`CONTRIBUTING.md` DCO 적용 및 자리표시자 배치 완료) |
| **로컬 리빌드 범위** | 사용자 확인 대기 | UI 전면 재구축 + 핵심 코어 루프 정교화 우선 착수 여부 결정 필요 |
| **M1 (개발자 미리보기 완전판)** | 대기 | PostgreSQL `pgx` 영속 풀 직접 전환, Web Push, GitHub Actions CI + SBOM, Linux `runsc` 벤치마크 |
| **M2 (R-19 확장 및 첫 공개)** | 대기 | `account_web` 대행·넘겨받기(`F-317`), 외부 게시자·사람 검토(`F-626`), 연령 확인(`F-802`), `L-04`~`L-12` 법무 검토 |
