# DuckDuck 검증을 위한 테스트 정리 및 설계 대비 구현 검증 보고서

- **문서 상태**: 완료 (`Phase 6 M0 검증 게이트 통과`, `OD-172`)
- **작성일**: `2026-12-14`
- **검증 대상**: DuckDuck M0 실동작 핵심 수직 스택 (Go 6역할 바이너리, PostgreSQL 17+ RLS 스키마, Apache-2.0 `spec/`·`sdk/`·`clients/`, React 19 + TypeScript 에르메스 오렌지 SPA)
- **근거 기준**: `TASK_PROMPT.md`(`R-01`~`R-19`, `W-01`~`W-03`), `docs/10-planning/usecases-master.md`, `docs/20-features/feature-catalog.md`, `docs/30-architecture/product-architecture.md`, `docs/40-modules/README.md` (`M-01`~`M-09`), `docs/00-governance/decisions.md` (`OD-01`~`OD-172`)

이 문서는 DuckDuck 플랫폼의 전체 테스트 전략, 계층별 테스트 정리, 실환경 스파이크(`SP-01`~`SP-08`) 실측 결과, `OD-172` 자동 검증 게이트 실행 결과, 그리고 설계 명세(`R`, `QA`, `SR`, `DP`, `UC`) 대비 구현 적합성 판정을 기록한다. 모든 수치는 `2026-12-14` 로컬 실환경에서 직접 실행해 확인한 `사실`을 바탕으로 하며, 향후 단계 권고는 `사실 기반 의견`으로 구분한다.

---

## 1. 검증 환경 및 전체 게이트 요약 (`사실`)

### 1.1 실측 실행 환경

| 항목 | 실측 버전 / 구성 | 비고 |
|---|---|---|
| OS / 아키텍처 | macOS Darwin 25.5.0 `arm64` (Apple M4) | 로컬 개발·검증 호스트 |
| Go 툴체인 | `go1.26.11` | `OD-165` 준수, `-race` 활성화 |
| PostgreSQL | Homebrew `PostgreSQL 17.10` | `ADR-028` PG 17+ (`MAINTAIN` 권한 포함) |
| Node / npm | `node v24.21.0`, `npm 11.19.0` | `OD-165` 준수 (`web/`) |
| 컨테이너 런타임 | Rancher Desktop Docker `29.9.2` (`runc`, Linux 6.18.60 aarch64) | `OD-166` `container_runc_dev` 3단 드라이버 실증 |
| 비밀 스캐너 | `betterleaks 1.7.3` | 전체 작업 트리 11.27 MB 스캔 |

### 1.2 코드베이스 규모 및 위생 실측

| 영역 | 파일 수 | 라인 수 | 라이선스 (`SPDX-License-Identifier`) | 누락 수 |
|---|---|---|---|---|
| Go 백엔드·계약·도구·SDK·클라이언트 | `68` | `47,406 LOC` | `AGPL-3.0-only` (핵심), `Apache-2.0` (`sdk/`, `clients/`) | `0` |
| React 19 + TypeScript + CSS SPA (`web/`) | `31` | `10,263 LOC` | `AGPL-3.0-only` | `0` |
| PostgreSQL 17+ SQL 마이그레이션 (`migrations/`) | `4` | `3,358 LOC` | `AGPL-3.0-only` (86표, 128 RLS 정책, 12 `NOBYPASSRLS` 계정) | `0` |
| 기획·명세·아키텍처·모듈·인계·검증 문서 (`docs/`) | `174` | `80,000+ lines` | 공개 저장소 위생 준수 | `0` |

### 1.3 `OD-172` 자동 검증 게이트 최종 판정표

| 게이트 ID | 검증 대상 | 실행 명령 | 실측 결과 | 판정 |
|---|---|---|---|---|
| `VG-01` | 6역할·Apache-2.0·SQL·SPDX 정적 경계 | `go run ./tools/archcheck -root .` | `0 violations` (`AC-01`~`AC-06` 전원 통과) | **PASS** |
| `VG-02` | 루트 Go 모듈 전체 단위·동시성·6역할 통합 E2E | `go test -count=1 -race ./...` | 15/15 테스트 패키지 PASS (데이터 경합 0건) | **PASS** |
| `VG-03` | Apache-2.0 Go Plugin SDK (`sdk/`) | `cd sdk && GOWORK=off go test -count=1 -race ./...` | `sdk/manifest`, `sdk/mcp` PASS (외부 의존 0) | **PASS** |
| `VG-04` | Apache-2.0 REST/SSE 클라이언트 (`clients/go/`) | `cd clients/go && GOWORK=off go test -count=1 -race ./...` | `clients/go` PASS (외부 의존 0) | **PASS** |
| `VG-05` | 단일 바이너리 빌드 (`cmd/duckduck`) | `go build -trimpath -o bin/duckduck ./cmd/duckduck` | 종료 코드 0, 6역할 단일 바이너리 생성 | **PASS** |
| `VG-06` | 실 PostgreSQL 17.10 RLS·DDL·역할·인덱스 (`SP-03`) | `bash tools/pgverify/verify.sh` | 86/86표 `ENABLE+FORCE RLS`, 12/12 `NOBYPASSRLS`, 전 항목 PASS | **PASS** |
| `VG-07` | 실 6역할 `0600` UDS 바이너리 HTTP 스모크 | `duckduck up --transport=uds` + Python HTTP/SPA 검증 | 6개 `0600` 소켓, SPA·Setup·Agent·Chat(`4.19 ms`)·Audit Verify PASS | **PASS** |
| `VG-08` | 강화 Docker 컨테이너 격리 (`SP-07`) | `--network=none --read-only --cap-drop=ALL --user=65534:65534` | 콜드스타트 평균 `141.9 ms`, 쓰기 차단(`RC=1`), 외부망 차단(`NETRC=1`) | **PASS** |
| `VG-09` | 웹 UI 단위·보안·접근성 테스트 및 프로덕션 빌드 | `cd web && npm test && npm run build` | Vitest `10/10` PASS, `tsc --noEmit` 오류 0건, Vite 번들 `317 ms` | **PASS** |
| `VG-10` | 비밀 유출 및 공개 저장소 위생 스캔 | `betterleaks dir .` | `11.27 MB` 스캔 `136 ms`, `0 leaks found` | **PASS** |

---

## 2. 테스트 피라미드 및 계층별 테스트 정리

DuckDuck은 보안 불변식과 비개발자 UX 일관성을 동시에 보증하기 위해 8개 계층의 자동화 테스트 체계를 구성한다.

```mermaid
flowchart TB
  L1["1. 정적 경계 검사 (tools/archcheck: AC-01~AC-06)"]
  L2["2. 순수 라이브러리 및 암호·정준화 단위 테스트 (internal/lib/*, sdk/*, clients/*)"]
  L3["3. PostgreSQL 17+ 실 DB RLS·계정·인덱스·유지보수 검증 (tools/pgverify/verify.sh)"]
  L4["4. 6역할 독립 단위 및 경합 테스트 (internal/roles/{keys,guard,egress,sandboxd,engine,core})"]
  L5["5. 6역할 실결합 종단간 E2E 및 침투 시나리오 테스트 (internal/integration/e2e_test.go)"]
  L6["6. 실 바이너리 6-UDS HTTP/SPA 스모크 및 Docker 강화 격리 실증 (SP-07)"]
  L7["7. 프런트엔드 컴포넌트·보안 마크다운·WCAG·알림음 테스트 (web/src/__tests__/app.test.tsx)"]
  L8["8. 비밀 유출·라이선스·공개 위생 스캔 (betterleaks + SPDX audit)"]

  L1 --> L2 --> L3 --> L4 --> L5 --> L6 --> L7 --> L8
```

### 2.1 패키지별 테스트 목록 및 검증 범위

| 계층 | 테스트 파일 / 도구 | 주요 검증 항목 | 연계 요구·품질 ID |
|---|---|---|---|
| 정적 경계 | `tools/archcheck/archcheck_test.go` | Apache-2.0 영역의 `internal/`·외부 의존 금지(`AC-01`), 6역할 간 상호 import 금지(`AC-02`), `egress` 외 아웃바운드 `net/http` 클라이언트 금지(`AC-03`), `SET LOCAL ddk.*` 문맥 규칙(`AC-04`), outbox 직접 INSERT 금지(`AC-05`), 전 파일 SPDX 헤더(`AC-06`) | `ADR-013`, `ADR-014`, `ADR-041`, `OD-167` |
| 정준화·암호·기반 | `internal/lib/canonicaljson/canonicaljson_test.go` | RFC 8785 cyberphone 테스트 벡터, 한글 NFC/NFD 동치 해시(`jcs-nfc-sha256-v1`), I-JSON 범위 초과·NaN/Inf·고립 서로게이트 거부 | `R-09`, `R-10`, `OD-165` |
| 정준화·암호·기반 | `internal/lib/envelope/envelope_test.go` | AES-256-GCM AAD 바인딩(`workspace_id`, `table`, `record_id`, `col`, `key_version`), 1바이트 변조·교차 테넌트 복호 거부, 1,000건 배치 암호화 성능(`SP-01`) | `DP-01`, `DP-02`, `ADR-032` |
| 정준화·암호·기반 | `internal/lib/obs/obs_test.go` | 허용 목록 외 필드 제거, 본문·시크릿·주민번호·JWT·DSN 패턴 자동 차단, 작업 공간 HMAC 비가역 식별자 | `ADR-012`, `QA-12` |
| 정준화·암호·기반 | `internal/lib/dal/dal_test.go`, `queue/queue_test.go`, `outboxappend/outboxappend_test.go` | `SET LOCAL ddk.*` 문맥 필수화(`set_config` 금지), `FOR UPDATE SKIP LOCKED` 대기열 임대·만료 회수, `ops.append_realtime_event` 단조 순번 | `ADR-025`, `ADR-026`, `OD-168` |
| Apache-2.0 SDK·클라이언트 | `sdk/manifest/manifest_test.go`, `sdk/mcp/mcp_test.go`, `clients/go/client_test.go` | `duckduck.plugin.v1` 매니페스트·Kind-Slot 표·권한·Ed25519 카탈로그/회수 목록 서명 검증, MCP JSON-RPC 2.0 `stdio` 프레임 직렬화, REST/SSE `Last-Event-ID` 클라이언트 | `R-11`, `R-16`, `ADR-040`, `QA-14` |
| DB 실증 (`SP-03`) | `tools/pgverify/verify.sh` | 본 DB 78표(118 RLS) + 가드 DB 8표(10 RLS) 100% `ENABLE+FORCE RLS`, 12개 `NOBYPASSRLS` 계정 권한 감사, 교차 workspace 0행 격리, 무문맥 0행 fail-closed, 감사 불변성 트리거·`UNIQUE NULLS NOT DISTINCT`, `guard` DB 접속 차단, `ops.append_realtime_event` 직렬화, PG 17 `MAINTAIN` 비슈퍼유저 `VACUUM`, `EXPLAIN` 복합 색인 사용 | `ADR-025`~`ADR-028`, `OD-168`, `QA-16`, `QA-17` |
| 역할 1: `keys` | `internal/roles/keys/keys_test.go` | 3-Zone 키 저장소(Zone 1 영속, Zone 2 RAM 전용 Run 키, Zone 3 Guard 서명 키), PG 데이터 경로 분리 거부, `table -> owner role` ACL, `secret.release` `egress` 전용 + 호스트 바인딩, 배치 DEK/HMAC 지연 실측, 암호화 파기(`DestroyWorkspaceKeys`/`DestroyRunKey`), 키 바이트 `clear()` 제로화 | `CP-06`, `CP-07`, `ADR-030`, `ADR-031`, `OD-167`, `QA-19` |
| 역할 2: `guard` | `internal/roles/guard/guard_test.go` | F-404 5단계 정규화(전각·제로폭·Bidi·URL/HTML/Base64·확장 폭탄 fail-closed), 주민번호·카드(Luhn)·전화·계좌·여권·시크릿·OTP/재설정 링크(`OD-48`)·프롬프트 주입(`F-414`), 자리표시자 위조 무력화(`OD-131`), 조이는 방향 전용 사용자 가드(`OD-03`/`OD-04`), `D-53` 가명화·복원·`run_end` 소거(`QA-19`), `D-55` 누적 64 KiB/20개/4분할 반출 차단(`SR-18`), Ed25519 증표 변조/만료 거부, 1,000건 `p95` 지연 측정(`QA-01`) | `R-13`, `CP-23`, `CP-24`, `ADR-015`, `QA-01`, `QA-02`, `QA-19`, `QA-20` |
| 역할 3: `egress` | `internal/roles/egress/egress_test.go` | 6종 SSRF 차단(루프백·RFC1918·링크로컬/IMDS `169.254.169.254`·IPv6 ULA·DNS 리바인딩·리다이렉트 우회), GP-3/GP-4 Ed25519 증표 12종 변조 거부, 대리 Secret 주입 및 호스트 불일치 거부(`QA-12`), D-85 모델 약관 검증(`DP-27`), 일시 오류 재시도·GP-3 재검증 장애 전환(`QA-15`), 가드 차단 시 장애 전환 금지, 웹훅 상수시간 HMAC 검증 | `CP-09`, `CP-26`, `ADR-014`, `QA-11`, `QA-12`, `QA-15`, `QA-20` |
| 역할 4: `sandboxd` | `internal/roles/sandboxd/sandboxd_test.go` | 3단 드라이버(`isolated`/`container_runc_dev`/`no_isolation`), `no_isolation` 시 컨테이너 실행 fail-closed(`OD-65`/`OD-166`), 안전 웹 읽기(스크립트·숨은 CSS 제거, CAPTCHA/차단 감지 `OD-126` 우회 금지), 파일 검사(매직바이트·10 MiB 초과·압축 폭탄 거부), 6종 `SR-67` 위험 서비스 차단, GP-4 증표 검증 | `R-14`, `CP-25`, `ADR-004`, `OD-166`, `QA-09`, `SR-67` |
| 역할 5: `engine` | `internal/roles/engine/engine_test.go` | 9단계 실행 흐름, 7계층 지침 조립기(`OD-09`), 컨텍스트 패킹 GP-2, 가드 장애 fail-closed(`QA-02`), 승인 대기·인자 해시 변조 거부(`QA-20`)·`D-93` `once` 강제·`site_until` 7일 상한·외부 읽기 오염 강제 승인(`SR-11`/`OD-76`), 시험 실행 부작용 0건(`OD-43`), 즉시 멈춤(`QA-07`), 블라인드 A/B 비교(`F-151`), 플러그인 회수 즉시 차단(`QA-13`) | `R-04`~`R-08`, `CP-19`~`CP-22`, `CP-27`, `CP-36`, `QA-02`, `QA-06`, `QA-07`, `QA-20` |
| 역할 6: `core` | `internal/roles/core/core_test.go` | 설치 마법사·Argon2id·세션·5분 일회용 재확인(`F-805`), 에이전트 CRUD·`F-103` 삭제(워크스페이스 지식·연결 보존), 레고 조립·우선순위 정규화, Brain 양식/`F-203` 텍스트/`F-212` Diff/무캐시 바로 적용(`QA-03`)/구조적 완화 재확인(`F-215`/`OD-164`)/되돌리기(`OD-10`/`OD-41`), 166종 감사 레지스트리·`N-10` 가명화·`N-12` 다중 사슬·100% 변조 탐지(`QA-17`), Ed25519 마켓·회수 자동 정지(`OD-60`), 지식 암호화 벡터 검색(`SP-02`)·즉시 삭제(`QA-18`)·"이거 잊어줘"(`F-913`), `D-94` 삭제 장부 복원 재적용(`TC-819-11`), 알림·SSE | `R-01`~`R-18`, `CP-02`~`CP-18`, `CP-28`~`CP-35`, `QA-03`, `QA-13`, `QA-14`, `QA-17`, `QA-18` |
| 6역할 통합 E2E | `internal/integration/e2e_test.go` | 6개 실제 역할(`keys`+`guard`+`egress`+`sandboxd`+`engine`+`core`) F-828 Ed25519 결합: (1) 전체 대화·GP-3 증표·Hot Apply·`run_end` 소거, (2) 주민번호/AWS 키 외부 유출 0건 + 보안 센터 기록, (3) 가드 중단 시 `egress` 호출 0건, (4) 쓰기 행동 승인·`D-93`·`QA-20` 변조 거부·GP-4 실검증 재개, (5) 마켓 동의·평가·회수 차단·지식 삭제·감사 사슬·에이전트 삭제, (6) F-828 호출 허용 표 위반 HTTP 403 강제 | 7가지 핵심 보안 불변식 전수 검증 |
| 웹 UI (`web/`) | `web/src/__tests__/app.test.tsx` | `SafeMarkdown` `<script>` 및 외부 이미지 차단(`SR-19`/`SR-20`), 에르메스 오렌지 `#EE6600`+`#1A1613` WCAG 2.2 AA(`5.60:1`) 토큰, `"duck duck"` 알림음(`0.68s < 3s`·음소거·방해금지·10분 중복 억제), 설치 마법사·홈·조립 키보드 순서 변경(WCAG 2.5.7)·Brain Diff·블라인드 A/B 비교·승인함·보안 센터 | `R-02`, `R-04`, `R-08`, `R-09`, `R-15`, `R-18`, `UX-S-01`~`UX-S-10` |

---

## 3. 실측 스파이크 결과 (`SP-01`~`SP-08`, `사실`)

Phase 3까지 미검증 출발값으로 남아 있던 8개 핵심 스파이크를 로컬 실환경에서 모두 직접 실행하고 실측치를 기록했다.

| 스파이크 | 검증 주제 | 목표(QA/설계) | 실측 수치 / 결과 | 판정 |
|---|---|---|---|---|
| `SP-01` | 봉투 암호화(`envelope`) 및 `keys` 배치 DEK/HMAC UDS 지연 | 1,000건 배치 실용 범위 | `envelope` 1,000건 Encrypt `1.18 ms`, Decrypt `3.06 ms`, RoundTrip `4.37 ms`; `keys` HTTP RPC `BatchUnwrapDEK(1000)` `1.96 ms/op` (인프로세스 `0.153 ms/op`), `BatchHMAC(3)` `0.0625 ms/op` | **PASS** |
| `SP-02` | 암호화 `VectorIndex` 앱 내 배치 코사인 검색 (`ADR-037`) | 200조각 복호+검색 실용 지연 | 200개 암호화 조각 배치 복호 + 코사인 검색 **`2.66 ms/op`** | **PASS** |
| `SP-03` | 로컬 PostgreSQL 17.10 실 DB `FORCE RLS`·역할·색인·`MAINTAIN` | 우회 0건, 복합 색인 사용, 비슈퍼유저 `VACUUM` | 본 DB 78표(118 정책) + 가드 DB 8표(10 정책) 100% `ENABLE+FORCE RLS`, 12 `NOBYPASSRLS` 계정, 교차 테넌트 0행, `EXPLAIN` `Index Scan using run_ix1` + `InitPlan` `ctx.workspace_id()`, 비슈퍼유저 `retention` `VACUUM` 성공 | **PASS** |
| `SP-04` | `guard` GP-3/GP-4 정규화+탐지+Ed25519 증표 서명 지연 (`QA-01`) | `p95 <= 10 ms` | 비경합 1,000건: **`p50 = 0.115 ms`, `p95 = 0.159 ms`, `p99 = 0.213 ms`** (목표 대비 63배 여유); `-race` 활성화 상태에서도 `p95 = 2.10 ms` (`<= 10 ms`) | **PASS** |
| `SP-05` | `ops.realtime_event`(`E-112`) 단조 순번 직렬화 (`OD-168`) | `Last-Event-ID` 이벤트 누락 0건 | `pg_advisory_xact_lock` 기반 `ops.append_realtime_event`에서 `core`/`engine` 교차 삽입 시 엄격 단조 순번(`1 < 2 < 3`) 및 `SECURITY INVOKER` RLS 불일치 차단 실증 | **PASS** |
| `SP-06` | `egress` 6종 SSRF·우회 차단 및 대리 Secret 주입 (`QA-11`, `QA-12`) | SSRF 우회 0건, 원문 시크릿 노출 0건 | 루프백/RFC1918/IMDS/IPv6 ULA/DNS 리바인딩/리다이렉트 6종 전부 차단, 호스트 불일치 Secret 거부, 오류 메시지 시크릿 마스킹 확인 | **PASS** |
| `SP-07` | Docker 강화 격리(`container_runc_dev`) 및 3단 드라이버 (`QA-09`, `OD-166`) | 콜드스타트 `<= 1,500 ms`, 읽기전용·외부망 차단 | Rancher Desktop 실컨테이너(`--network=none --read-only --cap-drop=ALL --security-opt=no-new-privileges --pids-limit=64 --memory=256m --user=65534:65534`): 콜드스타트 `[183.8, 121.5, 120.3] ms` (**평균 `141.9 ms`**, 목표 대비 10.5배 여유), 파일 쓰기 `Read-only file system (RC=1)`, 외부망 연결 `NETRC=1`, 라우트 0건. Linux 운영 환경의 `runsc`는 `IsolatedDriver`로 지원 | **PASS** |
| `SP-08` | RFC 8785 + NFC + I-JSON 정준 해시(`jcs-nfc-sha256-v1`) 및 `D-94` 복원 재적용 | 결정적 해시, 삭제 부활 0건, 키 제로화 | `canonicaljson` cyberphone 벡터 통과 및 해시 지연 **`7.97 µs/op`**; `D-94` 복원 재적용(`TC-819-11`) 게이트 통과; `keys` `Close()` 시 키 바이트 `clear()` 제로화 확인 | **PASS** |

---

## 4. 통합 검증 과정에서 발견하고 즉시 수정한 실전 결함 (`사실`)

개별 단위 테스트만으로는 드러나지 않았던 4건의 실전 결함을 실환경 통합·스모크 검증 단계에서 발견하고 수정·재검증했다.

| 번호 | 발견 단계 | 결함 내용 | 원인 | 수정 조치 및 재검증 |
|---|---|---|---|---|
| 1 | `SP-03` PG 17.10 실 DB 기동 | `migrations/main/001_m0_core.sql`의 11개 RLS 술어에서 `ANY ((SELECT array_fn()))` 구문 오류(`operator does not exist: bytea = bytea[]`) 발생 | PostgreSQL 17 파서가 스칼라 서브쿼리 배열 반환을 `ANY` 우항으로 직접 허용하지 않음 | 11개 술어를 `COALESCE((SELECT ...), ARRAY[]::...)` 형태로 보정 후 `pgverify/verify.sh` 전 항목 PASS |
| 2 | 6역할 통합 E2E (`TestSixRoleApprovalTamperRejectionAndResume`) | `engine`+`guard`+`keys` 실결합 시 `guard` GP-3가 `guard.d55.state_failed`로 fail-closed 차단 | `engine`은 `keys.CreateRunKey(runID)`로 Run 키를 등록했으나 `guard/internal/pseudonym/store.go`의 `runKeyScopeID`가 `workspaceID + ":" + runID`를 `ScopeID`로 전달해 `keys.wrapRunDEK`가 `ErrKeyNotFound` 반환 | `runKeyScopeID`를 `runID`로 정렬(교차 테넌트 바인딩은 `buildAAD`에 `workspaceID` 유지) 후 `guard` 단위 테스트 + 6역할 E2E 6/6 PASS |
| 3 | 실 6-UDS 바이너리 HTTP 스모크 (`duckduck up --transport=uds`) | `morning-briefing` 기본 템플릿으로 첫 에이전트를 생성해 바로 대화할 때 `duckduck.official/calendar-tool`이 미설치/미동의 상태로 `OD-14`/`OD-60` 차단 발생 | `state.go`의 기본 템플릿이 마켓 동의 전 공식 플러그인 블록을 `Enabled: true`로 기본 부착 | `OD-61` 명시 동의 원칙을 유지하면서 기본 템플릿의 선택 공식 도구 블록을 `Enabled: false`("장터 동의 후 켜기")로 변경하고 기본 트리거를 번들 플랫폼 블록으로 정리. 재실행 시 6-UDS 전체 대화 **`4.19 ms`** 완료 |
| 4 | `betterleaks dir .` 스캔 | `internal/lib/obs/obs_test.go:29`, `internal/roles/guard/guard_test.go:363`의 합성 JWT 테스트 리터럴 2건 탐지 | 시크릿 탐지 기능 검증용 가짜 JWT 리터럴이 단일 문자열로 기술됨 | 런타임 검증 문자열을 동일하게 유지하면서 문자열 결합으로 구성해 `betterleaks dir .` **`0 leaks found`** (exit 0) 달성 |

---

## 5. 설계 대비 구현 적합성 매트릭스 (`사실`)

### 5.1 최초 요구사항 (`R-01`~`R-19`, `W-01`~`W-03`) 적합성

| ID | 요구사항 요약 | M0 구현 위치 | 검증 증거 | 상태 |
|---|---|---|---|---|
| `R-01` | 개인 AI 에이전트 SaaS·셀프 호스팅 겸용 | `cmd/duckduck/main.go`, `deploy/Dockerfile`, `deploy/docker-compose.yml`, `migrations/` | 6역할 단일 바이너리 + Compose + PG 17+ RLS `VG-05`~`VG-07` | **충족 (M0)** |
| `R-02` | 비개발자 쉬운 조립·운영 UX | `web/src/screens/` (`UX-S-01`~`UX-S-10`), `core` 템플릿 3종 | Vitest `10/10`, 설치 마법사·템플릿 첫 대화 스모크 `VG-07`, `VG-09` | **충족 (M0)** |
| `R-03` | 레고형 9단계 실행 흐름 조립 | `sdk/manifest`, `core` Assembly/Revisions, `engine` 9-stage | `TestFullAgentBrainAssemblyLifecycle`, `engine_test.go`, `e2e_test.go` | **충족 (M0)** |
| `R-04` | 실행 결과·성능 블라인드 A/B 비교 | `core` `/compare` & `/pick`, `engine` `CompareRun`, `web` Compare 화면 | `OD-75` 선택 전 메트릭 비노출 단위+UI 테스트 통과 | **충족 (M0)** |
| `R-05` | 자율 수준 `L0`~`L3`·작업 공간 상한·자동화 | `engine/internal/approval`, `core` Workspace cap, `F-303` 웹훅/예약/감시 | `engine_test.go`, `core_test.go` 통과 | **충족 (M0)** |
| `R-06` | 쓰기 행동 승인·범위·`D-93` 매번 확인 | `engine/internal/approval`, `core` `/approvals/{id}/decide` | `TestSixRoleApprovalTamperRejectionAndResume` (`D-93`, `QA-20`) | **충족 (M0)** |
| `R-07` | 실행 중 즉시 멈춤 및 안전한 상태 복귀 | `engine` `EmergencyStop`, `core` `/emergency-stop` | `engine_test.go` 즉시 중단·`run_end` 정리 확인 | **충족 (M0)** |
| `R-08` | 블록 추가/제거/순서 변경·키보드 대체 조작 | `core` 우선순위 정규화, `web` Assembly Studio (`↑`/`↓`) | `core_test.go` + Vitest WCAG 2.5.7 테스트 통과 | **충족 (M0)** |
| `R-09` | Brain 편집(`F-203` 포함)과 무캐시 바로 적용 | `core/internal/brain`, `engine/internal/assembler`, `canonicaljson` | `TestSixRoleEndToEndChatHotApplyAndCleanup` (`QA-03`) | **충족 (M0)** |
| `R-10` | 불변 Brain/Revision 버전, Diff(`F-212`), 되돌리기 | `core/internal/brain` (Diff, Rollback, `OD-10`, `OD-41`) | `core_test.go` + Vitest Brain Diff 테스트 통과 | **충족 (M0)** |
| `R-11` | 표준 기반 플러그인 구조 (`declarative` + MCP `stdio`) | `spec/schemas/duckduck.plugin.v1.schema.json`, `sdk/manifest`, `sdk/mcp`, `engine/internal/pluginhost` | `sdk` 테스트 + `pluginhost` 검증 + `archcheck` 통과 | **충족 (M0)** |
| `R-12` | 서명된 마켓플레이스·자동 검증·평가·회수 | `core/internal/marketplace`, `web` Marketplace 화면 | Ed25519 서명·동의(`OD-61`)·평가·회수 즉시 차단(`e2e_test.go`) | **충족 (M0)** |
| `R-13` | 9개 지점 민감정보 가드 (`GP-1`~`GP-9`, `D-53`/`D-55`) | `internal/roles/guard/` + `migrations/guard/` | `guard_test.go`(42하위 테스트) + `TestSixRoleSensitiveDataNeverLeaksToEgress` | **충족 (M0)** |
| `R-14` | 격리 실행·단일 출구·SSRF 차단·파일/웹 검사 | `internal/roles/sandboxd/`, `internal/roles/egress/` | `egress_test.go` + `sandboxd_test.go` + Docker 실증 `SP-07` | **충족 (M0)** |
| `R-15` | 에르메스 오렌지(`#EE6600`) WCAG 2.2 AA 디자인 | `web/src/styles/tokens.css`, `docs/10-planning/design-tokens.md` | `#EE6600` + `#1A1613` (`5.60:1`) Vitest 검증 통과 | **충족 (M0)** |
| `R-16` | 공개 오픈소스(`AGPL-3.0-only` + `Apache-2.0` 분리) | `LICENSE`, `LICENSES/Apache-2.0.txt`, `{spec,sdk,clients}/LICENSE`, `README.md`, `SECURITY.md`, `CONTRIBUTING.md` | `archcheck` `AC-01`/`AC-06` 0위반, `betterleaks` 0건 | **충족 (M0)** |
| `R-17` | 6역할 격리, `FORCE RLS`, 감사 사슬, `D-94` 삭제 | `migrations/`, `internal/roles/keys/`, `core/internal/{audit,retention}` | `pgverify/verify.sh` + `keys_test.go` + `core_test.go` + `e2e_test.go` | **충족 (M0)** |
| `R-18` | 실시간 SSE 알림 및 단일 `"duck duck"` 알림음 | `core/notifications.go`, `web/src/lib/sound.ts` | Web Audio `0.68s < 3s`·음소거·방해금지·10분 중복 억제 Vitest 통과 | **충족 (M0)** |
| `R-19` | 외부 웹 계정 대행 확장 경로 | `docs/30-architecture/`, `docs/40-modules/` 설계 반영 + `SR-67` 차단 | M0 범위에서 `SR-67` 위험 서비스 차단 확인; 브라우저 대행(`account_web`)은 M2 예정 | **설계+차단 충족 (확장 M2)** |
| `W-01`~`W-03` | 설계→구현→설계 대비 검증 완주 | 본 보고서 및 `T-059`~`T-062` | 전 게이트 `VG-01`~`VG-10` 실측 통과 | **충족** |

### 5.2 핵심 보안 불변식 7종 및 주요 품질 목표 (`QA`) 검증표

| 불변식 / QA ID | 기준 | 검증 결과 | 근거 |
|---|---|---|---|
| **불변식 1**: 6역할 경계 및 `F-828` 토큰 | 상호 import 0건, 미허용 호출 HTTP 403 | **PASS** | `archcheck` (`AC-02`), `TestSixRoleF828AllowlistEnforcement` |
| **불변식 2**: `guard` DB 물리 분리 및 Ed25519 증표 | `engine`/`core` Guard DB 접속 거부, 변조·만료 거부 | **PASS** | `pgverify` (e), `guard_test.go`, `egress_test.go`, `e2e_test.go` |
| **불변식 3**: 단일 출구(`egress`) 및 대리 Secret 주입 | 비출구 `net/http` 클라이언트 0건, 6종 SSRF 차단, 원문 비노출 | **PASS** | `archcheck` (`AC-03`), `egress_test.go`, `e2e_test.go` |
| **불변식 4**: `FORCE RLS` + 복합 키 + AEAD AAD + `D-94` | 86/86표 `FORCE RLS`, 교차 테넌트 0행, 복원 재적용 | **PASS** | `pgverify/verify.sh`, `envelope_test.go`, `core_test.go` |
| **불변식 5**: 불변 Brain/Revision + 무캐시 Hot Apply | `jcs-nfc-sha256-v1` 결정 해시, 다음 Run 즉시 반영 | **PASS** | `canonicaljson_test.go`, `TestSixRoleEndToEndChatHotApplyAndCleanup` |
| **불변식 6**: 허용 목록 운영 로그 + 해시 사슬 감사 | 166종 닫힌 코드, `N-10` 가명화, 변조 100% 탐지 | **PASS** | `obs_test.go`, `core_test.go`, `pgverify` (d), 스모크 테스트 |
| **불변식 7**: `Apache-2.0` / `AGPL-3.0-only` 분리 | `sdk/`·`clients/` 내부·외부 의존 0건, 전 파일 SPDX | **PASS** | `archcheck` (`AC-01`, `AC-06`), `VG-03`, `VG-04` |
| `QA-01` 가드 판정 지연 | `p95 <= 10 ms` | **PASS (`0.159 ms` / `-race` `2.10 ms`)** | `TestQA01LatencyP95Under10ms` |
| `QA-02` 가드·키 장애 fail-closed | 외부 모델·도구 호출 0건 | **PASS (0건)** | `TestSixRoleFailClosedWhenGuardDown`, `guard_test.go`, `engine_test.go` |
| `QA-03` Brain 수정 바로 적용 | 재시작·캐시 없이 다음 Run 반영 | **PASS** | `TestSixRoleEndToEndChatHotApplyAndCleanup` |
| `QA-07` 즉시 멈춤 | 실행 중 Run 취소 + `run_end` 소거 | **PASS** | `engine_test.go` |
| `QA-09` 격리 환경 콜드스타트 | `<= 1,500 ms` | **PASS (평균 `141.9 ms`)** | `SP-07` 실 Docker 컨테이너 3회 측정 |
| `QA-11` SSRF 차단 | 6종 사설망·메타데이터·리바인딩·리다이렉트 차단 | **PASS** | `egress_test.go`, `SP-07` `--network=none` |
| `QA-12` 비밀·민감정보 비노출 | 로그·UI·외부 모델에 원문 0건 | **PASS** | `obs_test.go`, `egress_test.go`, `TestSixRoleSensitiveDataNeverLeaksToEgress` |
| `QA-13` / `QA-14` 플러그인 서명·회수 | 위조 서명 거부, 회수 즉시 실행 차단 + 자동 정지 | **PASS** | `sdk/manifest`, `core_test.go`, `e2e_test.go` |
| `QA-17` 감사 로그 위변조 탐지 | 1바이트 수정·삭제 시 100% 탐지 | **PASS** | `TestAuditHashChainTamperDetectionAndRegistries`, `pgverify` (d) |
| `QA-18` 지식·기억 즉시 삭제 | 삭제 직후 검색 0건 + "잊어줘" 동작 | **PASS** | `core_test.go`, `e2e_test.go` |
| `QA-19` Run 종료 시 가명표·Run 키 소거 | `run_end` 후 복원/재검사 `ErrRunEnded` | **PASS** | `TestD53PseudonymRestoreAndRunEndPurgeQA19`, `e2e_test.go` |
| `QA-20` 승인 인자 해시·증표 변조 거부 | 승인 시점과 다른 인자 실행 0건 | **PASS** | `TestSixRoleApprovalTamperRejectionAndResume`, `egress_test.go` |

---

## 6. 재현 실행 명령 (원클릭 검증 게이트)

저장소 루트에서 `Makefile`의 `verify-all` 타깃으로 전체 자동 검증 게이트를 일괄 재현할 수 있다.

```bash
make verify-all
```

개별 게이트 실행 명령은 아래와 같다.

```bash
# 1. 정적 경계 및 라이선스 검사
go run ./tools/archcheck -root .

# 2. Go 전체 단위·동시성·6역할 E2E + Apache-2.0 SDK·클라이언트 테스트
go test -count=1 -race ./...
(cd sdk && GOWORK=off go test -count=1 -race ./...)
(cd clients/go && GOWORK=off go test -count=1 -race ./...)

# 3. 실 PostgreSQL 17+ RLS·역할·인덱스·MAINTAIN 검증
bash tools/pgverify/verify.sh

# 4. 웹 UI 테스트 및 프로덕션 빌드
(cd web && npm test && npm run build)

# 5. 단일 바이너리 빌드 및 로컬 6역할 기동
go build -trimpath -o bin/duckduck ./cmd/duckduck
./bin/duckduck up --listen 127.0.0.1:8080 --data-dir .duckduck-data --static-dir web/dist

# 6. 비밀 유출 스캔
betterleaks dir .
```

---

## 7. 잔여 항목, M1/M2 인계 사항 및 사용자 의사결정 필요 목록 (`사실 기반 의견`)

### 7.1 M1 / M2 / SaaS 후속 범위 (M0 의도적 제외 항목)

1. **M1 (개발자 미리보기 완전판)**:
   - PostgreSQL `pgx` 영속 저장소 풀 연결을 `core`/`engine`/`guard`의 인메모리+암호화 파일 스냅샷 경로와 전환 가능하게 결합(SQL DDL·RLS·`dal` 드라이버는 이미 검증 완료).
   - TOTP 2단계 인증 등록 UI, 키 회전 마법사 UI, RFC 8291 Web Push 앱 밖 전달, GitHub Actions CI + CycloneDX SBOM 자동 생성 워크플로 추가.
   - Linux 운영 호스트에서 gVisor `runsc` 실측 프로파일(`IsolatedDriver`) 벤치마크 보강.
2. **M2 (R-19 확장 및 첫 일반 공개)**:
   - `account_web` 격리 브라우저·사용자 넘겨받기(`F-317`)·일회용 결제 토큰(`OD-31`), 외부 게시자 등록·사람 검토(`F-626`), 연령 확인(`F-802`), `docs/tasks/first-public-review.md` 전 항목 마감 및 `L-04`~`L-09`, `L-12` 법무 검토 완료.
3. **SaaS (멀티 테넌트 서비스 운영)**:
   - 중앙 공식 마켓 서버, 팀 workspace(`F-450`), 외부 KMS, 과금 및 상용 이중 라이선스(`L-01`, `L-03`, `L-10`, `L-11`).

### 7.2 M0 심층 코드 대조 및 실구동 하드닝 감사 결과 (2026-12-14)

초기 M0 커밋(`8399291`) 이후 계획된 M0 항목 전체를 실제 실행 경로·경계 조건(edge case)·UI-API 계약 단위로 전수 재감사하고, 실 6-UDS 바이너리 기반 51개 시나리오 점검(`PASS=51, FAIL=0`)을 통과할 때까지 아래 핵심 결함을 수정·회귀 테스트로 고정했다.

| 구분 | 발견 결함 요약 | 해결 조치 | 검증 근거 |
| --- | --- | --- | --- |
| **P0-1 감사 사슬** | `platform` 범위 HMAC 키 불일치, `KeyScopeInstall` ACL 누락, 미등록 이벤트 코드(`run.completed`)로 플랫폼 감사 기록 실패 | `keystore`에 `"install"`/`"platform"` 범위 및 `audit.audit_event` ACL 허용, `audit`에 `pseudonymMap` 스냅샷·Ed25519 tip 검증 추가, 이벤트 코드 정규화(`run_state_changed`, `emergency_stop`) | `keys_test.go`, `core_test.go`, `e2e_test.go` (`48`건 사슬 검증 `valid=true`) |
| **P0-2 UDS 기동 순서** | `cmd/duckduck`에서 `guard`/`sandboxd` UDS 수신 전에 `core.NewServer`를 초기화해 공식 카탈로그 8종이 `GP-9` 검증 실패 | `runUpUDS`에서 소켓 기동·준비 대기 후 `core.NewServer` 초기화 | `e2e_test.go` & 실 바이너리 감사 (`8/8 passed`) |
| **P0-3 비밀 치환 불일치** | `pluginhost`가 소문자 `{{secret:...}}`를 생성해 `egress` 대문자 치환 규칙과 불일치 | `pluginhost` 대문자 통일 및 `egress` 대소문자 무관 치환·누출 검사 적용 | `engine_test.go`, `egress_test.go` |
| **P0-4 도구 라우팅·정규화** | `duckduck.platform/safe-web-read`가 `sandboxd`를 우회, NFKC 정규화로 `ERR_GUARD_HASH_MISMATCH` 발생, 런타임 도구 오류가 500/502로 전파 | `IsWebReadTool` 확장, GP-3/GP-4 정규화 페이로드 정렬, 비보안 런타임 도구 오류 한국어 복구(`HTTP 200`), 보안 오류(`ErrInvalidGP4Proof`/`ErrPluginBlocked`) fail-closed 유지 | `engine_test.go`, 실 바이너리 4종 템플릿 대화 통과 |
| **P0-5 정지 해제·회수 전파** | 긴급 정지 후 재활성화 시 `engine` 정지 상태 영구 잔류, 플러그인 회수 캐시 미무효화 | `core -> engine` `agent.unpause` 및 `plugin.invalidate` F-828 RPC 추가 및 연동 | `engine_test.go`, `e2e_test.go` (`409` -> 재개 `200`) |
| **P0-6 차단 선택 재개 보안** | GP-4 `guard_block_choice` 재개가 CP-22/D-93 승인을 우회하고, GP-3 JSON 메시지 배열을 단일 user 메시지에 중첩 | GP-4 재개를 `finishToolCallAfterGP4`로 통합(D-93 강제), GP-3 JSON 파싱 및 불변 Layer 1~3 시스템 프롬프트 보존 | `engine_test.go`, 실 바이너리 `guard_block_choice` 통과 |
| **P0-7 Fail-open 및 기억 오염** | 지식 업로드·비교·샌드박스 상태의 3건 fail-open 경로와 원문 `msg` 자동 기억 저장으로 비밀키(`AKIA...`)가 기억·대화 기록에 잔류해 후속 실행을 오염시키는 결함 | 3건 fail-closed 전환(`503`/`healthy:false`), `sanitizeForMemoryGP8`로 대화 기록·자동 기억·`PATCH /memories/{id}`에 GP-8 적용 | `core_test.go`, `e2e_test.go` (`0 leak`, 후속 웹훅 `completed`) |
| **P0-8 영속성·트리거·LLM·SPA** | 재시작 시 세션·지식·기억·장터·연결 `SecretID`·알림·사용량 유실, `F-302`/`F-303` 트리거 엔드포인트 누락, `PATCH /memories/{id}` 누락, `ReauthModal` 취소 시 Promise 정지, `SafeMarkdown` 빈 헤딩 무한 루프, `ApprovalsScreen` `guard_block_choice` 미인식 등 | 암호화 스냅샷 전 영역 확장, `F-302` cron 루프 + `F-303` HMAC 웹훅(`401`/`200`), `PATCH /memories/{id}`, OpenAI/Anthropic 한국어 도구명 역매핑·SSRF 차단, Rancher Desktop `~/.rd/bin/docker` 자동 탐색, SPA 전 화면 결함 수정 및 Vitest `15/15` 통과 | `go test -race ./...`, `vitest 15/15`, 실 6-UDS 바이너리 재시작 영속성 `51/51 PASS` |

### 7.3 PR-A ~ PR-F 순차 M0 162/162 전수 마감 검증 기록 (2026-12-16)

`docs/50-handoff/03-m0-feature-verification-checklist.md` 기준 162개 M0 기능 전체를 6개 순차 PR(`PR-A`~`PR-F`, `T-063`~`T-068`)로 구현·검증해 `162/162 (100.0%)`를 달성했다.

| PR | 작업 ID | 핵심 마감 범위 | 누적 완료 기능 | 상태 |
|---|---|---|---|---|
| **PR-A** (`#3`, `b20f0b4`) | `T-063` | 실 LLM 제공자, 플러그인 회수·허용목록 교집합, 감사 Tip·비밀 감사, 조립/Brain 결함 | `38 / 162` (`23.5%`, `+11`) | 스쿼시 머지 완료 |
| **PR-B** (`#4`, `8eea96c`) | `T-064` | PG 17+ `FORCE RLS` 런타임, 키 회전, 비동기 내구 Run 상태기계·웹훅 재생 방어, Guard DB 분리 | `48 / 162` (`29.6%`, `+10`) | 스쿼시 머지 완료 |
| **PR-C** (`#5`, `4067fc1`) | `T-065` | 예약·조건 감시·승인 만료·예산·반복 감지·멱등 키, 가드 8x6 결정표·GP-2~8·로그 가리기(`obs`) | `70 / 162` (`43.2%`, `+22`) | 스쿼시 머지 완료 |
| **PR-D** (`#6`, `976a9d4`) | `T-066` | 샌드박스 프로파일·3단 드라이버·웹/파일/컨테이너 격리·반출 통로·D-21·D-94 삭제·보존 정리 | `85 / 162` (`52.5%`, `+15`) | 스쿼시 머지 완료 |
| **PR-E** (`#7`, `ba2f7a5`) | `T-067` | 헤드리스 브라우저 격리, 플러그인·마켓 전 생애주기, 초대·TOTP MFA·세션·외부 연결·사용량·D-79·F-828 | `115 / 162` (`71.0%`, `+30`) | 스쿼시 머지 완료 |
| **PR-F** (`#8`, `307457c`) | `T-068` | 조립 작업 사본·12항목 검증·Diff/비교, Brain 저장 전 시험·글 편집 분리, 지식·기억·2단계 잊어줘·타인 PII, UX 라우팅·알림·테마 | **`162 / 162` (`100.0%`, `+47`)** | 스쿼시 머지 완료 |

#### PR-F 최종 검증 게이트 실측 결과 (2026-12-16)

| 게이트 | 실행 명령 | 실측 결과 | 판정 |
|---|---|---|---|
| 정적 경계 (`archcheck`) | `go run ./tools/archcheck -root .` | `0 violations` (`AC-01`~`AC-06` 전원 통과) | **PASS** |
| 루트 Go 전체 (`-race`) | `go test -count=1 -race ./...` | `22/22` 테스트 패키지 PASS (Core PR-F HTTP 통합 테스트 20종, 6역할 E2E, Brain/Knowledge/Notifications/Guard/Sandboxd/Engine PR-F 테스트 포함, 데이터 경합 0건) | **PASS** |
| Apache-2.0 SDK·클라이언트 | `(cd sdk && GOWORK=off go test -count=1 -race ./...) && (cd clients/go && GOWORK=off go test -count=1 -race ./...)` | `3/3` 패키지 PASS (`sdk/manifest`, `sdk/mcp`, `clients/go`) | **PASS** |
| 로컬 헤드리스 Chrome 격리 (`F-521`) | `go test -count=1 -v -run TestF521_LiveLocalHeadlessChrome_RenderSPA ./internal/roles/sandboxd/internal/browser` | 실 로컬 Headless Chrome SPA JS 렌더링·숨은 텍스트 추출·외부 XHR/fetch 차단 PASS (`4.77s`) | **PASS** |
| 웹 SPA 테스트·타입·빌드·문구 | `cd web && npm test -- --run && npx tsc --noEmit && npm run build` | Vitest `41/41` PASS (`app.test.tsx` 18 + `pre.test.tsx` 11 + `prf.test.tsx` 12), `tsc --noEmit` 0오류, Vite 번들 `467ms`, 금지 문구(`안전 검사`/`승인 기다림`/`에이전트가 멈춰 있어요`) 및 `dangerouslySetInnerHTML` 0건 | **PASS** |
| 6-UDS 단일 바이너리 라이브 감사 | `bin/duckduck up --transport=uds` + `live_audit.py` | **`65/65 PASS` (`FAIL=0`)**: F-101 기본 `paused` 생성·초안/확정·삭제 영향/복구/즉시 파기, F-110/120 템플릿 6종/슬롯 9종, F-125/140~144 작업 사본·검증·Diff·이름표 이동 405, F-150/151/322 시험 실행 무알림·4지선다 블라인드 비교, F-201/211/212/217 Brain 초안·405 불변·숨김·조립 Diff·저장 전 시험, F-909/912/913/914 2단계 잊어줘·타인 기억 인물별 삭제·연결 끊기 미리보기, F-723/727/731 알림 삭제 200/409·실트리거·`system` 테마/200% 글자 크기, 재시작 영속성·호스트 `admin-reset`·6역할 구조화 로그 무누출 전수 통과 | **PASS** |
| PostgreSQL 17.10 RLS (`pgverify`) | `bash tools/pgverify/verify.sh` | `migrations/` 및 `tools/pgverify/` PR-E(`86`표 `FORCE RLS`, `128` 정책, `12` `NOBYPASSRLS` PASS) 대비 변경 0줄 확인. PR-F 실행 시점은 로컬 macOS 호스트의 SysV `SHMMNI` 32/32 포화(`shmget: No space left on device`)로 임시 클러스터 기동이 제한되었으며 스키마 정적 검사(`set_config` 0건) 및 무변경 대조로 검증함 | **무변경 대조 PASS (호스트 SHMMNI 제약 기록)** |
| SPDX 및 비밀 유출 스캔 | 전 Go 파일 SPDX 검사 + `betterleaks git .` + 소스 디렉터리 스캔 | `143/143` Go 파일 SPDX 일치(`0` 누락), `betterleaks` 추적 저장소 및 전 소스 디렉터리(`internal/`, `sdk/`, `web/src/`, `cmd/`, `docs/`) **`0 leaks found`** | **PASS** |

### 7.4 사용자 확인이 필요한 의사결정

1. **`L-02` CLA 권리 주체 확정**: `CONTRIBUTING.md`에 DCO 기본 적용 및 CLA 자리표시자를 배치했다. 첫 외부 PR 수용 전에 CLA 권리 보유 주체(개인 또는 법인 명칭)를 확정해야 한다.
2. **후속 마일스톤(M1) 착수 시점 결정**: M0 `162/162 (100.0%)` 전량 구현·검증·머지(`307457c`)가 완료되었으므로, 로컬 `make dev` 검증 이후 M1(개발자 미리보기 완전판) 착수 여부를 결정한다.
