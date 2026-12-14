# Phase 4 상세 모듈 설계 총괄 (Module Design Index)

이 문서는 DuckDuck Phase 4 상세 모듈 설계의 총괄 색인이다. 37개 아키텍처 구성 요소(`CP-01`~`CP-37`)와 6개 프로세스 역할(`core`, `engine`, `guard`, `egress`, `sandboxd`, `keys`)을 9개 구현 모듈(`M-01`~`M-09`)로 묶고, 저장소 Go/TypeScript 패키지 레이아웃, Phase 3 미결 인계 항목 및 `OD-165`~`OD-169` 확정 매트릭스, 검증 스파이크(`SP-01`~`SP-08`) 합격 기준을 정의한다.

- 기준 아키텍처: `docs/30-architecture/architecture.md`, `data-model.md`, `physical-schema.md`, `data-protection.md`, `dependency-policy.md`, `adr/ADR-001`~`ADR-049`
- 기준 결정: `docs/00-governance/decisions.md` (`OD-01`~`OD-172`, 특히 `OD-154`~`OD-172`)
- 기준 모듈 경로: `github.com/0xmhha/duckduck` (`OD-171`)
- 기준 툴체인: Go 1.26+, PostgreSQL 17+(권장 18), Node.js 24+ / `npm` (`OD-165`)
- 구현 마일스톤: `M0`(핵심 수직 스택) -> `M1`(개발자 미리보기 완전판) -> `M2`(R-19 확장 및 첫 공개) (`OD-163`)

---

## 1. 9개 모듈(`M-01`~`M-09`)과 37개 구성 요소(`CP-01`~`CP-37`) 매핑

모든 구성 요소(`CP-01`~`CP-37`)는 정확히 하나의 모듈에 속한다. 각 모듈 설계 문서는 Go 패키지 경로, 공개 인터페이스 시그니처, 오류 계약, 소유 테이블 및 PostgreSQL 역할, RLS 문맥 규칙, `SR`/`QA`/`DP` 추적표, 자동화 시험 시나리오를 포함한다.

| 모듈 ID | 문서 파일 | 담당 구성 요소 (CP) | 배치 프로세스 역할 | 핵심 책임 |
|---|---|---|---|---|
| `M-01` | [M-01-foundation-dal.md](./M-01-foundation-dal.md) | `CP-05`, `CP-11`, `CP-37` | 6역할 공유 라이브러리 (`CP-37`은 `core`·`engine`, `outboxappend`는 `CP-02`·`CP-21`) | 12개 DB 역할 분리 및 5종 `ddk.*` RLS 문맥 래퍼, 다중 workspace 집계 읽기, 허용 목록 `log/slog` 관측기, PG `SKIP LOCKED` 대기열·시계, `canonicaljson`(`jcs-nfc-sha256-v1`), `outboxappend`, `tools/archcheck` |
| `M-02` | [M-02-keys-identity-secrets.md](./M-02-keys-identity-secrets.md) | `CP-06`, `CP-07`, `CP-14` | `keys`(`CP-06`, `CP-07`), `core`(`CP-14`) | 키 계층 및 `0600` 암호화 파일 저장소, 메모리 전용 Run 키, 시간당 Ed25519 감사 끝 해시 서명·기록, 22+2 `keys` RPC 및 5역할 클라이언트 계약, `TableOwnerACL`, F-828 서비스 신원 토큰·허용 표, 4조건 비밀 보관소, 초기 설치 마법사(`F-824`)·`D-79`·`D-96` |
| `M-03` | [M-03-core-platform-audit-retention.md](./M-03-core-platform-audit-retention.md) | `CP-02`, `CP-03`, `CP-04`, `CP-10`, `CP-12`, `CP-13` | `core` | REST API 관문·SSE(`Last-Event-ID`, `pg_advisory_xact_lock`)·SPA 서빙, Argon2id·세션·갱신 토큰 회전·5분 재확인, workspace·4역할 RBAC, 암호문 해시 사슬 감사 로그(`dd-audit-chain-v1`)·가명화·검증기, 사용량 계량(`E-27`->`E-28`), 삭제 조정자·보존 정리·`D-94` 복원 재적용·`D-39` 1시간 스윕 |
| `M-04` | [M-04-assembly-brain-revision.md](./M-04-assembly-brain-revision.md) | `CP-15`, `CP-16`, `CP-17`, `CP-18`, `CP-19` | `core`(`CP-15`~`CP-18`), `engine`(`CP-19`) | 에이전트 CRUD·레고 블록 조립·짝 표(`D-33`), 불변 리비전·무캐시 이름표(`live`/`candidate`/`latest`)·Pin, Brain 양식/고급 텍스트·불변 버전·Diff·구조적 완화 판정(`F-215`), 7계층 지침 Brain assembler(`D-41`), 시험 실행·블라인드 A/B 비교 |
| `M-05` | [M-05-run-engine-approval.md](./M-05-run-engine-approval.md) | `CP-20`, `CP-21`, `CP-22`, `CP-27`, `CP-36` | `engine` | Trigger 접수(요청·예약·감시·웹훅)·접수 관문(`F-305`), 9단계 내구 Run 상태 기계·임대 세대 펜싱·체크포인트(`D-45`)·멱등 키(`D-46`)·즉시 멈춤(`F-324`), 위험 등급·자율 수준 판정·승인 범위(`OD-45`)·실행 직전 인자 지문 검증, Plugin 실행 호스트(`declarative`/`container` MCP stdio/`remote_mcp`, `D-71`), Context 예산·우선순위 묶기(`GP-2`) |
| `M-06` | [M-06-guard-engine.md](./M-06-guard-engine.md) | `CP-23`, `CP-24` | `guard` | 격리 가드 DB(`guard` 스키마), GP-1~GP-9 동기 판정 파이프라인, PII/Secret/프롬프트 주입 탐지, Run 범위 가명 대응표(`D-53`)·누적 상태(`D-55`)·canary(`D-54`), Ed25519 GP-3/GP-4 판정 증표 발급, 4겹 허용 목록 및 설정·오탐 신고 분리 경로 |
| `M-07` | [M-07-sandbox-egress-models.md](./M-07-sandbox-egress-models.md) | `CP-08`, `CP-09`, `CP-25`, `CP-26` | `core`(`CP-08`), `egress`(`CP-09`, `CP-26`), `sandboxd`(`CP-25`) | 외부 서비스 연결 메타·범위 관리(`F-813`), 단일 출구 프록시(6종 SSRF 차단, DNS 검증, 대리 값->실제 Secret 치환, 웹훅 서명 검증), GP-3 증표 검증 Model 연결·2회 재시도·대체 전환, 3단 격리 드라이버(`isolated`/`container_runc_dev`/`no_isolation`)·웹 읽기·파일 검사 |
| `M-08` | [M-08-plugins-marketplace.md](./M-08-plugins-marketplace.md) | `CP-28`, `CP-29`, `CP-30`, `CP-31` | `core`(`CP-28`~`CP-30`), Apache-2.0 라이브러리(`CP-31`) | workspace 설치·agent별 Consent·회수 집행·실행 전 확인 서버(`CP-28`), Ed25519 서명 카탈로그·미러·로컬 평가(`CP-29`), 정적·글·동적 자동 검증 파이프라인(`F-623`~`F-627`, `CP-30`), `spec/`·`sdk/`·`clients/` Apache-2.0 규격·SDK(`CP-31`) |
| `M-09` | [M-09-web-notify-knowledge.md](./M-09-web-notify-knowledge.md) | `CP-01`, `CP-32`, `CP-33`, `CP-34`, `CP-35` | 브라우저(`CP-01`), `core`(`CP-32`~`CP-35`) | 대화 기록(`D-07`) 및 `D-C3` 자리표시자, 자료 업로드·조각·암호화 벡터 색인(`VectorIndex`), 기억 쓰기/검사/만료/"잊어줘"(`F-913`), 알림 중요도·빈도 상한·Web Push RFC 8291, 에르메스 오렌지 React SPA(`UX-S-01`~`UX-S-10`)·`sound.notify.duckduck` |

### 1.1 프로세스 역할별 모듈 및 구성 요소 분포

| 프로세스 역할 | OS 사용자 (운영) | 논리 DB / 주요 DB 역할 | 포함 구성 요소 | 관련 모듈 |
|---|---|---|---|---|
| `core` | `duckduck-core` | 본 DB (`core`, `migrator`, `queue_picker`, `audit_writer`, `pseudonym_reader`, `retention`) | `CP-02`, `CP-03`, `CP-04`, `CP-08`, `CP-10`, `CP-12`, `CP-13`, `CP-14`, `CP-15`, `CP-16`, `CP-17`, `CP-18`, `CP-28`, `CP-29`, `CP-30`, `CP-32`, `CP-33`, `CP-34`, `CP-35` + 공용(`CP-05`, `CP-11`, `CP-37`) | `M-01`, `M-02`, `M-03`, `M-04`, `M-07`, `M-08`, `M-09` |
| `engine` | `duckduck-engine` | 본 DB (`engine`, `queue_picker`) | `CP-19`, `CP-20`, `CP-21`, `CP-22`, `CP-27`, `CP-36` + 공용(`CP-05`, `CP-11`, `CP-37`, `outboxappend`) | `M-01`, `M-04`, `M-05` |
| `guard` | `duckduck-guard` | 가드 DB (`guard`, `guard_migrator`) | `CP-23`, `CP-24` + 공용(`CP-05`, `CP-11`) | `M-01`, `M-06` |
| `egress` | `duckduck-egress` | 본 DB (`egress`) | `CP-09`, `CP-26` + 공용(`CP-05`, `CP-11`) | `M-01`, `M-07` |
| `sandboxd` | `duckduck-sandboxd` | 본 DB (`sandboxd`) | `CP-25` + 공용(`CP-05`, `CP-11`) | `M-01`, `M-07` |
| `keys` | `duckduck-keys` | 본 DB (`keys`) + DB 밖 `0600` 키 파일 저장소 | `CP-06`, `CP-07` + 공용(`CP-05`, `CP-11`) | `M-01`, `M-02` |

---

## 2. 저장소 Go/TypeScript 패키지 레이아웃

핵심 서버와 웹 UI(`AGPL-3.0-only` + 상용 듀얼)와 공개 규격·SDK·클라이언트(`Apache-2.0`)를 최상위 디렉터리와 별도 `go.mod`/`package.json`으로 물리 분리한다(`ADR-013`, `ADR-041`, `OD-171`). 역할 구현은 `internal/roles/<role>/internal/` 아래에 두어 Go 컴파일러가 1차로 역할 간 직접 import를 차단하고, `tools/archcheck`가 2차로 계약·권한·리터럴·타입 경계를 강제한다.

```text
github.com/0xmhha/duckduck/
├── go.mod                                  # AGPL-3.0 핵심 모듈 (go 1.26, OD-165)
├── go.sum
├── LICENSE                                 # AGPL-3.0-only
├── cmd/
│   ├── duckduck/                           # 단일 배포 바이너리 (--role={core|engine|guard|egress|sandboxd|keys}, CLI 명령)
│   └── duckduck-dev/                       # 로컬 6역할 멀티프로세스 슈퍼바이저 (개별 UDS·DB 역할·0400 자격 파일, OD-167)
├── internal/
│   ├── lib/                                # 다중 역할 공유 라이브러리 (역할·계약 import 금지)
│   │   ├── ids/                            # 범위별 강타입 UUID (WorkspaceID, AccountID, AgentID, RunID 등)
│   │   ├── envelope/                       # AES-256-GCM 본문·DEK 봉투 코덱, AAD 직렬화, {"v":1,...} JSON 코덱
│   │   ├── canonicaljson/                  # jcs-nfc-sha256-v1 (RFC 8785 + NFC + I-JSON 검사, Go 1.26 구현)
│   │   ├── obs/                            # CP-11 허용 목록 slog 래퍼, 탐지 마스킹기, 로그용 키 HMAC, Prometheus 지표
│   │   ├── dal/                            # CP-05 데이터 접근 계층 (fail-closed 래퍼, ObjectStore)
│   │   │   ├── ctxset/                     # 유일한 ddk.* set_config 문맥 설정 패키지 (규칙 9)
│   │   │   ├── multiws/                    # 다중 workspace 읽기 전용 (CP-02 SSE, CP-12 집계만 허용, 규칙 5)
│   │   │   └── roles/                      # 12개 DB 역할 전용 자격 파일 로더 및 풀 오픈 패키지 (규칙 8)
│   │   │       ├── migrator/               # core 시작 코드 전용
│   │   │       ├── guardmigrator/          # guard 시작 코드 전용
│   │   │       ├── core/                   # core 역할 트리 전용
│   │   │       ├── engine/                 # engine 역할 트리 전용
│   │   │       ├── egress/                 # egress 역할 트리 전용
│   │   │       ├── sandboxd/               # sandboxd 역할 트리 전용
│   │   │       ├── keys/                   # keys 역할 트리 전용
│   │   │       ├── queuepicker/            # CP-37 전용
│   │   │       ├── auditwriter/            # CP-10 전용
│   │   │       ├── pseudonymreader/        # CP-10 전용
│   │   │       ├── retention/              # CP-13 전용
│   │   │       └── guard/                  # guard 역할 트리 전용
│   │   ├── queue/                          # CP-37 PG SKIP LOCKED 대기열, 30s 임대/10s 갱신, 예약 시계, LISTEN/NOTIFY
│   │   └── outboxappend/                   # CP-02 소유, CP-02·CP-21만 import 허용 (pg_advisory_xact_lock, OD-168)
│   ├── contracts/                          # 역할 간 내부 API 계약 및 전송 계층 (역할 트리 import 금지)
│   │   ├── allowlist/                      # 호출 허용 표 단일 정본 (런타임 검증 + archcheck 공용)
│   │   ├── transport/                      # UDS / 내부망 HTTPS 전송, F-828 Ed25519 신원 토큰 헤더 서명·검증
│   │   ├── keysclient/                     # 5역할 분리 keys 클라이언트 + 시작용 신원 발급 계약 (OD-167)
│   │   │   ├── bootstrap/                  # 요청 #13(신원 발급) 전용, 5역할 시작 패키지만 import
│   │   │   ├── core/                       # core 허용 keys RPC (DEK/배치DEK/HMAC/가명/사슬끝/시크릿저장/키수명/신원취소)
│   │   │   ├── engine/                     # engine 허용 keys RPC (workspace·C3 DEK/배치DEK/HMAC/Run키생성폐기/증표공개키)
│   │   │   ├── guard/                      # guard 허용 keys RPC (workspace·C3·Run DEK/배치DEK/지문키·증표서명키)
│   │   │   ├── egress/                     # egress 허용 keys RPC (workspace DEK(CP-26)/시크릿내주기/VAPID/증표공개키)
│   │   │   └── sandboxd/                   # sandboxd 허용 keys RPC (workspace DEK(CP-25)/증표공개키)
│   │   ├── guardcheck/                     # engine/egress/core -> guard GP-1~GP-9 판정 계약
│   │   ├── guardadmin/                     # core -> guard 설정 변경 계약 (재확인 증표 필수)
│   │   ├── guardreport/                    # core -> guard 오탐 신고 계약 (설정 변경과 물리 분리)
│   │   ├── guardrunend/                    # engine(CP-21) -> guard Run 종료 알림 계약
│   │   ├── egressproxy/                    # 맡긴 요청, Model 호출(GP-3 증표), 웹훅 서명 확인 계약
│   │   ├── sandboxctl/                     # engine/core -> sandboxd 격리 공간·웹·파일·동적검사 계약
│   │   ├── engineintake/                   # core -> engine Trigger 접수, 승인 결정, 즉시 멈춤 계약
│   │   └── coreinternal/                   # engine -> core 내부 API (plugincheck, revision, audit, usage, knowledge, memory, notify)
│   └── roles/                              # 6개 프로세스 역할 구현 트리
│       ├── core/                           # role.go (cmd/duckduck만 import) + internal/
│       │   └── internal/
│       │       ├── migrate/                # 본 DB 마이그레이션 및 플랫폼 판 삽입 (migrator 계정)
│       │       ├── gateway/                # CP-02 REST API 관문, SSE 스트림, 속도 제한, SPA 서빙
│       │       ├── auth/                   # CP-03 가입·로그인·Argon2id·세션·갱신토큰·5분 재확인
│       │       ├── workspace/              # CP-04 workspace 생성·전환·4역할 RBAC·초대
│       │       ├── connection/             # CP-08 외부 서비스 연결 메타·범위·끊기
│       │       ├── audit/                  # CP-10 해시 사슬 기록·조회·가명 풀이·검증기
│       │       ├── usage/                  # CP-12 사용량 계량 및 E-27->E-28 익명 집계
│       │       ├── retention/              # CP-13 삭제 조정자, 일일 보존 정리, D-94 장부, D-39 1시간 스윕
│       │       ├── install/                # CP-14 초기 설정 마법사(F-824), D-79 설정 코드, D-96 검사, 관리자 재설정
│       │       ├── assembly/               # CP-15 에이전트 CRUD·블록 조립·짝 표·템플릿
│       │       ├── revision/               # CP-16 불변 리비전·무캐시 이름표·되돌리기
│       │       ├── eval/                   # CP-17 시험 실행 조율·비교 묶음·채점
│       │       ├── brain/                  # CP-18 Brain 편집·버전·Diff·구조적 완화 판정
│       │       ├── plugininstall/          # CP-28 Plugin 설치·Consent·회수 집행·실행 확인 서버
│       │       ├── marketplace/            # CP-29 Ed25519 카탈로그·미러·패키지 저장·평가
│       │       ├── verification/           # CP-30 정적·글·동적 자동 검증 및 보고서
│       │       ├── notify/                 # CP-32 알림 중요도·빈도 상한·Web Push 암호화
│       │       ├── conversation/           # CP-33 대화 메시지 저장·삭제·D-C3 자리표시자
│       │       ├── knowledge/              # CP-34 문서 업로드·조각·VectorIndex 검색
│       │       └── memory/                 # CP-35 기억 쓰기·저장 검사·만료·"잊어줘"
│       ├── engine/
│       │   └── internal/
│       │       ├── assembler/              # CP-19 7계층 지침 Brain assembler 및 D-41 캐시
│       │       ├── trigger/                # CP-20 Trigger 접수·예약·감시 상한·접수 관문
│       │       ├── runner/                 # CP-21 9단계 Run 실행기·임대 펜싱·체크포인트·멱등 키·즉시 멈춤
│       │       ├── approval/               # CP-22 위험 등급·자율 수준 판정·승인 범위·인자 지문
│       │       ├── pluginhost/             # CP-27 declarative/container(MCP stdio)/remote_mcp 실행·D-71
│       │       └── contextpack/            # CP-36 Context 예산·우선순위 묶기·GP-2 호출
│       ├── guard/
│       │   └── internal/
│       │       ├── migrate/                # 가드 DB 마이그레이션 및 첫 판 규칙 삽입 (guard_migrator 계정)
│       │       ├── engine/                 # CP-23 GP-1~GP-9 판정·탐지기·D-53/D-55·Ed25519 증표 발급
│       │       └── policy/                 # CP-24 4겹 허용 목록·규칙 묶음 갱신·설정 변경·오탐 신고
│       ├── egress/
│       │   └── internal/
│       │       ├── model/                  # CP-09 GP-3 증표 검증·Model 제공자 어댑터·장애 전환
│       │       ├── proxy/                  # CP-26 HTTP/HTTPS 프록시·6종 SSRF 차단·대리 Secret 치환
│       │       └── webhook/                # 웹훅·메신저 서명 확인 (상수 시간 비교, bool 반환)
│       ├── sandboxd/
│       │   └── internal/
│       │       └── runtime/                # CP-25 SandboxRuntime(gVisor/runc_dev/no_isolation)·웹·파일·동적검사
│       └── keys/
│           └── internal/
│               ├── rootprotect/            # 유일한 외부 KMS 연결 허용 패키지 (프록시 환경 변수 무시, TLS 필수)
│               ├── keystore/               # CP-06 키 계층·0600 파일 저장소·메모리 Run 키·사슬 끝 서명·TableOwnerACL
│               ├── identity/               # CP-06 F-828 Ed25519 신원 토큰 발급·취소·검증
│               └── vault/                  # CP-07 4조건 시크릿 보관소·지문 계산·철회 상태 관리
├── migrations/
│   ├── main/                               # 본 DB SQL 마이그레이션 (0001_init.sql ~, OD-168 반영)
│   └── guard/                              # 가드 DB SQL 마이그레이션 (0001_guard_init.sql ~)
├── spec/                                   # Apache-2.0 독립 모듈 (핵심 require 금지)
│   ├── go.mod
│   ├── LICENSE                             # Apache-2.0
│   ├── openapi/                            # /api/v1 OpenAPI 3.1 정의
│   ├── schemas/                            # Plugin manifest JSON Schema
│   └── registries/                         # 닫힌 열거 코드 단일 정본 (OD-168)
│       ├── audit_events.json               # F-815 감사 사건 166종
│       ├── usage_metrics.json              # F-822 익명 지표 19종
│       └── notification_events.json        # F-710 알림 사건 68종 + unlisted_event
├── sdk/                                    # Apache-2.0 독립 모듈 (Plugin SDK: Go & TypeScript, spec만 참조)
├── clients/                                # Apache-2.0 독립 모듈 (공개 REST 클라이언트: Go & TypeScript, spec만 참조)
├── web/                                    # AGPL-3.0 React 19 + Vite + TypeScript SPA (npm, package-lock.json)
└── tools/
    └── archcheck/                          # 경계·라이선스·리터럴·타입 정적 분석기 (별도 go.mod, OD-171)
        ├── go.mod
        ├── rules.yaml                      # 역할·계약·능력·DB 계정·다중 workspace 읽기·타입 규칙 정본
        └── cmd/archcheck/main.go
```

---

## 3. Phase 3 미결 인계 항목 및 `OD-165`~`OD-169` 닫힘 매트릭스

`docs/tasks/phase3-notes.md`가 Phase 4로 넘긴 미결 항목 9건(`#17`, `#18`, `#21`, `#22`, `#23`, `#33`, `#34`, `#37`, `#40`)과 `OD-165`~`OD-169`의 기술 결정을 아래 표로 닫는다.

| 항목 ID | 원천 미결 내용 | Phase 4 확정 설계 | 담당 모듈 및 구현 위치 | 검증 방법 |
|---|---|---|---|---|
| `phase3-notes #17` | 외부 비밀 도구(Vault Agent 등) 예시 설정의 `perms`와 `backup` 관리 | `D-96` 자격 파일 로더가 기동 시 파일 모드 `(mode & 0o077) != 0`이면 즉시 fail-closed 기동 실패한다. Vault Agent 예시에 `perms = "0400"`, `backup = false`를 명시한다 | `M-01`(`dal/roles`), `M-02`(`CP-14`) | `TC-824-19`, 권한 `0644` 파일 기동 거부 단위 시험 |
| `phase3-notes #18`, `OD-167` | `keys` 계약 패키지를 키 종류별로 22개 나눌지 여부 및 N+1 UDS 병목 | 5개 역할별 계약 패키지(`internal/contracts/keysclient/{core,engine,guard,egress,sandboxd}` + `bootstrap`)로 묶고 배치 DEK·배치 HMAC RPC 2종을 추가(22+2)한다. `keys` 서버측 F-828 호출자 ACL과 `archcheck`로 이중 통제한다 | `M-02`(`CP-06`), `M-01`(`tools/archcheck`) | `SP-01`, `TC-828-1`, 역할 밖 키 요청 거부 시험 |
| `phase3-notes #21` | `E-27`->`E-28` 다중 workspace 집계 문맥, 계정/문맥 패키지 위치, 자격증명 파일 경로 규칙 | (1) `internal/lib/dal/multiws`에 `UsageAggregator` 전용 읽기 경로(`ddk.ctx='usage_agg'`, `app.workspace_usage_stat` `SELECT` 전용, 반환 타입에 `WorkspaceID`/`AccountID` 금지)와 기본 workspace별 팬아웃 집계 병행. (2) 계정 패키지 `internal/lib/dal/roles/<role>`, 문맥 패키지 `internal/lib/dal/ctxset`. (3) 자격증명 경로 `<cred_dir>/<process_role>/<db_role>.cred` (`0400`) | `M-01`(`CP-05`), `M-03`(`CP-12`) | `SP-03`, `archcheck` 타입·import 검사, 교차 접근 시험 |
| `phase3-notes #22` | 조회 15번 GIN 색인 쓰기 비용과 감사 사건 `DELETE` 보존 비용 측정 | `SP-06` 정량 임계치로 검증한다(GIN 쓰기 오버헤드 `<= 15%`, 1개월치 감사 `DELETE`+`VACUUM` `<= 60s`). 임계치 초과 시 GIN 색인 제거·스캔 전환 및 M2 파티션 드롭 전용 경로를 발동한다 | `M-03`(`CP-10`, `CP-13`), `README` (`SP-06`) | `SP-06` 부하 벤치마크 |
| `phase3-notes #23`, `OD-169` | 암호화 `body` 내부 직렬화 꼴, `keys` 저장 매체, `D-94` 복제 수단 | (1) `body` 내부는 스키마 버전 접두 JSON(`{"v":1,...}`). (2) `keys` 저장 매체는 PG 밖 `0600` 암호화 파일 저장소(활성 키 영역 + 메모리 전용 비백업 Run 키 + 사슬 끝 파일 영역). (3) `D-94`는 PG 밖 로컬 추가 전용 암호화 파일 + `inst.deletion_ledger` DB 미러, 기동/복원 시 멱등 재적용 | `M-01`(`envelope`), `M-02`(`keystore`), `M-03`(`retention`) | `SP-04`, `TC-819-11` |
| `phase3-notes #33`, `OD-169` | DEK 다시 감싸기 요청 역할의 표 주인 확인 방법 및 규칙 6 동기화 | `keys` 내부에 컴파일 고정된 `TableOwnerACL`(`schema.table -> ownerRole`)을 두고 F-828 호출자 신원과 요청 표 이름을 실행 시 대조한다. `tools/archcheck/rules.yaml`을 22+2 `keys` 요청 표와 단일 정본으로 맞춘다 | `M-02`(`CP-06`), `M-01`(`tools/archcheck`) | 타 역할 표 `RewrapDEK` 거부 시험, `archcheck` 음성 시험 |
| `phase3-notes #34`, `#37`, `OD-168` | `E-24` `event_kind`(166종), `E-28` `metric`(19종), `E-105` `event_kind`(69종) `CHECK` 동기화 및 경직성 | 닫힌 허용 목록의 단일 정본을 `spec/registries/{audit_events,usage_metrics,notification_events}.json`으로 두고 Go 검증기가 기동 시 적재·강제한다. DB는 `snake_case` 형식 `CHECK`를 유지하고, CI 시험이 명세 표와 레지스트리 JSON의 100% 일치를 검증한다 | `M-03`(`CP-10`, `CP-12`), `M-09`(`CP-32`) | `TC-815-9`, `TC-822-9`, 레지스트리 스키마 일치 시험 |
| `phase3-notes #40`, `OD-169` | `D-39` 완화 승인 요청 72시간 만료 알림의 일일 정리 최대 24시간 지연 | `CP-13`에 경량 1시간 주기 스윕 작업(`d39_expiry_sweep`)을 추가해 `app.relax_approval_request` 만료 상태 전이와 알림 발송의 최대 지연을 1시간 이하로 줄인다 | `M-03`(`CP-13`) | 가상 시계 72h+1h 경계 단위·통합 시험 |
| `OD-165` | Go 1.26 로컬 툴체인 정렬 및 `jcs-nfc-sha256-v1` 구현 | `go 1.26` 고정, `internal/lib/canonicaljson` 인터페이스 뒤에 RFC 8785 정준화 + `x/text/unicode/norm` NFC + I-JSON 수/중복키 검사를 직접 구현해 Go 1.27 전환 시 구현체만 교체 가능하게 분리한다. 웹은 `npm` + `package-lock.json` + `ignore-scripts=true`를 쓴다 | `M-01`(`canonicaljson`), `M-09`(`web/`) | `SP-05` cyberphone RFC 8785 벡터 100% |
| `OD-166` | 샌드박스 격리 드라이버 3단 모델 | `SandboxRuntime` 아래 `isolated`(gVisor `runsc`), `container_runc_dev`(명시 플래그 강화 Docker), `no_isolation`(컨테이너 실행 거부 fail-closed) 3단을 구현하고 `F-502`로 정직 보고한다 | `M-07`(`CP-25`) | `SP-08`, `TC-824-7` |
| `OD-168` (1·2·4) | `ops.realtime_event` 커밋 경합, `E-46`/`E-49` 연쇄 삭제 구멍, `audit.audit_event` 단일 표 `UNIQUE` | (1) `outboxappend`가 `pg_advisory_xact_lock(recipient_account_id)`로 `seq`와 커밋 순서를 일치시킨다. (2) `E-46`(`source_run_id`), `E-49`(`brain_version_id`, `agent_revision_id`) 평문 참조 컬럼 추가. (3) v0.1 `audit.audit_event` 단일 표 + `UNIQUE (chain_scope, workspace_id, chain_seq) NULLS NOT DISTINCT` | `M-01`(`outboxappend`), `M-03`(`CP-02`, `CP-10`), `M-04`(`CP-18`, `CP-19`) | `SP-06`, `TC-815-1`, `Last-Event-ID` 동시성 시험 |

---

## 4. 검증 스파이크 카탈로그 (`SP-01`~`SP-08`)

Phase 1~3 문서의 "확인 안 됨" 및 `SP` 후보(`data-protection.md` 14.2절, `dependency-policy.md` 6.1절, `phase3-notes.md` 22번, `ADR-002`·`ADR-004`·`ADR-015`·`ADR-037`)를 8개 실행 검증 스파이크로 통합한다. 모든 스파이크는 `M0` 완료 전 로컬 실측(PostgreSQL 17+, 6역할 UDS, Docker/gVisor)으로 판정한다(`OD-172`).

| SP ID | 검증 질문 | 측정 조건 및 방법 | 합격(Pass) 기준 | 불합격(Fail) 시 대응 경로 |
|---|---|---|---|---|
| `SP-01` | 배치 DEK/HMAC UDS RPC가 봉투 암호화 및 Action 경로 지연을 충족하는가 | 6역할 UDS 실기동 환경에서 (a) 대화 메시지 1,000건 배치 `UnwrapDEKBatch`, (b) Action 1건 `ComputeHMACBatch`(3건: `E-59`, `E-63`, `E-66`) 각 1,000회 반복 측정 | (a) 평문 대비 추가 지연 p95 `<= 25 ms`, (b) 배치 HMAC 왕복 p95 `<= 5 ms` | 배치 청크 크기 조정(50~200건) 또는 UDS 커넥션 풀·파이프라이닝 확대 |
| `SP-02` | 암호화 벡터(`ADR-037`)의 앱 내 코사인 유사도 검색이 목표 지연 안에 드는가 | workspace 1개에 1,536차원 float32 조각 100,000건 적재 후 배치 DEK 복호 + 병렬 코사인 유사도 Top-K(20) 검색 100회 측정 | 검색 p95 `<= 250 ms`, 메모리 피크 `<= 512 MiB` | `VectorIndex` 인터페이스를 `pgvector` HNSW 구현체로 교체하고 35일 백업 위험 고지 활성화(`ADR-037`) |
| `SP-03` | PostgreSQL 17+ `FORCE RLS`와 12개 역할 분리가 우회·환경변수 누출 없이 동작하는가 | 10개 앱/좁은 역할로 (a) 문맥 미설정 조회, (b) 타 workspace 조회, (c) `SET ROLE`/`RESET ROLE`/`ALTER TABLE`, (d) 잘못된 `PGPASSWORD`/`PGHOST` 환경 변수 주입 시험 | 타 workspace/무문맥 반환 행 `0건`, 권한 상승 성공 `0건`, `PG*` 환경 변수 영향 `0건` | DDL `REVOKE`/정책 `TO` 수정 및 `dal/roles` `pgconn.Config` 직접 필드 덮어쓰기 보강 |
| `SP-04` | 대용량 DEK 다시 감싸기와 백업 복원 후 `D-94` 삭제 장부 재적용이 무결하게 도는가 | (a) 1,000,000 DEK 배치 `RewrapDEKBatch` 처리 속도 및 `body` 바이트 불변 확인, (b) 백업 후 100건 삭제 -> DB 백업 복원 -> 기동 시 장부 재적용(`TC-819-11`), (c) 장부 파일 손실 시 기동 차단 | (a) 처리량 `>= 10,000 DEK/s` 및 `body` 변경 `0건`, (b) 되살아난 행 `0건`, (c) 손실 시 서비스 오픈 `0건`(fail-closed) | re-wrap 워커 병렬도 조정 및 교체 주기 1년 -> 2년(NIST SP 800-57 상한 내) 재검토 |
| `SP-05` | Go 1.26 `canonicaljson`(`jcs-nfc-sha256-v1`)이 RFC 8785와 I-JSON 규칙을 100% 만족하는가 | cyberphone RFC 8785 공식 테스트 벡터 전체, ES6 숫자 경계, NFD/NFC 키 충돌, 중복 키, `> 2^53-1` 정수, Brain 양식 견본 50종 입력 시험 | 공식 벡터 바이트 일치 `100%`, 금지 입력 거부 `100%`, Brain 견본 거부 `0건` | `canonicaljson` 파서·ES6 숫자 포맷터 보정, Brain 숫자 필드 문자열화 규칙 보완 |
| `SP-06` | 조회 15번 GIN 색인, 감사 `DELETE`/`VACUUM`, `ops.realtime_event` 동시 쓰기가 부하를 견디는가 | (a) `source_connection_ids` GIN 색인 유무별 100,000행 삽입 비교, (b) 감사 1,000,000행 중 1개월치(83,000행) `retention_cut`+`DELETE`+`VACUUM`, (c) 50 고루틴 동시 outbox 쓰기 + SSE `Last-Event-ID` 재연결 100회 | (a) 쓰기 오버헤드 `<= 15%`, (b) 완료 `<= 60 s` 및 사슬 검증 `100%` 통과, (c) SSE 누락/중복 사건 `0건` | (a) 초과 시 GIN 제거 후 workspace 스캔, (b) 초과 시 청크 `DELETE`(5,000행 단위) 적용 |
| `SP-07` | `guard` UDS 판정 + Ed25519 증표 서명/검증이 `QA-01` 지연을 만족하는가 | 6역할 실기동에서 GP-3/GP-4/GP-5 규칙 탐지 + `guard` Ed25519 증표 발급 + `egress`/`sandboxd` 공개키 검증 5,000회 측정 및 `guard` 강제 종료 시험 | 규칙 판정+증표 합계 p95 `<= 10 ms`, 2초 초과 타임아웃 fail-closed `100%`, `guard` 종료 시 외부 전송 `0건` | 정규식 컴파일 캐시(RE2 DFA) 및 지문 키 메모리 캐시 적중률 튜닝 |
| `SP-08` | 3단 샌드박스 격리 기동, Egress 6종 SSRF 차단, Web Push RFC 8291 벡터가 통과하는가 | (a) gVisor(`runsc` systrap, Linux) 및 `container_runc_dev`(Docker) 각 50회 기동 측정, (b) 6종 SSRF·DNS 우회 공격 자동화 시험, (c) RFC 8291 부록 A 테스트 벡터 암호화 비교 | (a) gVisor p95 `<= 2.0 s` (`runc_dev` p95 `<= 1.5 s`), (b) 6종 우회 통과 `0건`, (c) RFC 8291 벡터 일치 `100%` | 컨테이너 이미지 경량화·사전 풀링, Egress `Control` 다이얼러 소켓 수준 IP 재검증 강화 |
