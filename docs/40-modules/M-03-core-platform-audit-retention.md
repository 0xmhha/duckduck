# M-03 상세 모듈 설계: 코어 플랫폼, API 관문·SSE, 인증·RBAC, 감사 로그, 사용량 및 삭제·보존

이 문서는 `core` 프로세스 역할의 플랫폼 핵심 기능을 맡는 `M-03` 모듈(`CP-02`, `CP-03`, `CP-04`, `CP-10`, `CP-12`, `CP-13`)의 상세 설계를 정의한다. REST API 관문 및 `pg_advisory_xact_lock` 기반 SSE 실시간 전달, Argon2id·회전 갱신 토큰·5분 재확인 인증, 4역할 RBAC 및 테넌트 문맥 주입, 암호문 해시 사슬 감사 로그(`dd-audit-chain-v1`)·가명화·검증기, 사용량 계량·익명 집계, 삭제 조정자·일일 보존 정리·`D-94` 복원 재적용·`D-39` 1시간 만료 스윕을 명세한다.

- 담당 구성 요소: `CP-02`, `CP-03`, `CP-04`, `CP-10`, `CP-12`, `CP-13`
- 배치 역할: `core`
- 근거 결정: `ADR-008`, `ADR-009`, `ADR-010`, `ADR-012`, `ADR-026`, `ADR-027`, `ADR-033`, `ADR-034`, `ADR-038`, `ADR-039`, `OD-154`~`OD-172`
- 닫는 인계 항목: `phase3-notes.md` `#21`(`E-27`->`E-28`), `#22`(감사 `DELETE` 부하 `SP-06`), `#23`(`D-94` 복제), `#34`/`#37`(레지스트리 정본), `#40`(`D-39` 1시간 스윕), `OD-168`(1·2·3·4번), `OD-169`

---

## 1. Go 패키지 구성 및 내부 의존 방향

`core` 역할 내부의 6개 구성 요소는 `internal/roles/core/internal/<pkg>` 아래에 둔다. `CP-03`(인증)은 순환 의존을 막기 위해 `CP-04`(workspace)를 절대 import하지 않으며, 요청 단위 구성원 확인과 문맥 결합은 `CP-02`(API 관문)가 수행한다(`dependency-policy.md` 7.5절 표 4번).

| 패키지 경로 (`github.com/0xmhha/duckduck/...`) | 구성 요소 | 사용하는 DB 역할 (`dal/roles/...`) | 비고 |
|---|---|---|---|
| `internal/roles/core/internal/gateway` | `CP-02` | `core` (+ `dal/multiws`, `outboxappend`) | `/api/v1` REST, SSE, CSRF·속도 제한, SPA 정적 서빙 |
| `internal/roles/core/internal/auth` | `CP-03` | `core` | Argon2id, 계정 키 봉투, 회전 세션/갱신 토큰, 5분 재확인 |
| `internal/roles/core/internal/workspace` | `CP-04` | `core` | workspace CRUD, 4역할 RBAC, 초대, 테넌트 문맥 판정 |
| `internal/roles/core/internal/audit` | `CP-10` | `core`(읽기), `audit_writer`, `pseudonym_reader` | `dd-audit-chain-v1` 기록, 가명화, `spec/registries/audit_events.json` 검증, 위변조 검증기 |
| `internal/roles/core/internal/usage` | `CP-12` | `core` (+ `dal/multiws` 집계 패키지 단독) | 사용량 기록(`E-27`), 기간 한도 80%/100%, `E-27`->`E-28` 익명 집계 |
| `internal/roles/core/internal/retention` | `CP-13` | `core`(장부·완료 기록), `retention`(전 표 정리·`VACUUM`) | 삭제 조정자, 일일 보존 정리, `D-94` 추가 전용 암호화 파일·복원 재적용, `D-39` 1시간 스윕 |

---

## 2. `CP-02` API 관문과 SSE 실시간 전달 (`internal/roles/core/internal/gateway`)

### 2.1 HTTP 미들웨어 체인 및 보안 통제

1. **요청 ID 및 크기 제한**: 모든 요청에 UUIDv4 `request_id`를 부여하고 본문 상한(일반 JSON `2 MiB`, 문서 업로드 엔드포인트 `50 MiB`)을 `http.MaxBytesReader`로 강제한다.
2. **속도 제한 (Rate Limiter)**: 토큰 버킷으로 IP별 로그인/가입(`10 req/min`), 인증된 계정별 일반 API(`120 req/min`), SSE 동시 연결 수(계정당 최대 `8`)를 제한하며 초과 시 `429 Too Many Requests` + `Retry-After`를 반환한다.
3. **CSRF 및 보안 헤더**: 쿠키 기반 상태 변경 요청(`POST`, `PUT`, `PATCH`, `DELETE`)은 `Origin`/`Sec-Fetch-Site` 동일 출처 검사와 Double-Submit CSRF 토큰(`X-DuckDuck-CSRF`)을 이중 검증한다(`ADR-009` 결정 4). 모든 응답에 `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, 엄격한 `Content-Security-Policy`(`img-src 'self' data:; connect-src 'self'; default-src 'self'`로 Markdown 외부 유출 `SR-19` 2차 차단)를 부여한다.
4. **인증·테넌트 문맥 주입**: `CP-03.AuthenticateCookie`로 `AuthPrincipal`(30초 캐시)을 확정한 뒤, workspace 경로(`/api/v1/workspaces/{ws_id}/...`)에서는 `CP-04.ResolveMembership(ctx, principal.AccountID, wsID)`로 소속과 역할을 검증해 서버 확정 `RequestTenantContext`를 `context.Context`에 주입한다. 비구성원 조회는 존재하지 않는 ID와 동일한 `404 Not Found` 본문으로 응답한다(`TC-806-4`).
5. **SPA 정적 파일 서빙**: `web/dist`를 내장(`embed.FS`) 또는 지정 경로에서 서빙하며 `/api/` 접두사가 아닌 `GET` 경로는 `index.html`로 폴백한다.

### 2.2 SSE 실시간 전달 (`GET /api/v1/events/stream`, `OD-168` 1번)

- **커밋 순서 보장**: 쓰기 경로(`CP-02` 및 `CP-21`)가 모두 `internal/lib/outboxappend.AppendTx`의 `pg_advisory_xact_lock(recipient_account_id)`를 거치므로 `ops.realtime_event.seq`는 커밋 순서와 100% 단조 일치한다.
- **`Last-Event-ID` 이어받기**: 브라우저 `EventSource` 재연결 시 `Last-Event-ID` 헤더를 파싱해 `multiws.WithMembersTx(ctx, db, acctID, ...)` 안에서 `SELECT id, workspace_id, seq, kind, source_ref, grade, wrapped_dek, key_version, body FROM ops.realtime_event WHERE recipient_account_id = $1 AND seq > $2 ORDER BY seq ASC LIMIT 200`을 실행한다. 탈퇴/제외된 workspace의 행은 `members` RLS 정책이 자동 제외한다.
- **24시간 창 초과 처리**: 요청한 `Last-Event-ID`가 outbox 보관 기한(24시간)보다 오래돼 유실 가능성이 있으면 `event: resync_required\ndata: {"reason":"outbox_window_exceeded"}\n\n`을 보내 클라이언트가 목록을 재조회하게 한다.
- **다중 인스턴스 전파**: 전용 `LISTEN dd_realtime` 연결이 수신 계정 ID 신호를 받으면 해당 계정의 열린 SSE 채널에 즉시 알리고, 신호 유실 대비 `1s` 폴백 폴링과 `25s` `: keepalive\n\n` 핑을 병행한다.

### 2.3 Go 인터페이스 시그니처 (`gateway`)

```go
package gateway // github.com/0xmhha/duckduck/internal/roles/core/internal/gateway

import (
	"context"
	"net/http"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type RequestContext struct {
	RequestID   string
	AccountID   ids.AccountID
	SessionID   ids.SessionID
	WorkspaceID *ids.WorkspaceID
	Role        string // owner|admin|member|viewer
	IsInstAdmin bool
}

type SSEBroker interface {
	// ServeStream은 Last-Event-ID 재개, members RLS 조회, LISTEN 팬아웃을 처리한다.
	ServeStream(w http.ResponseWriter, r *http.Request, acctID ids.AccountID)
	// StartListener는 dd_realtime, dd_session_revoked NOTIFY 채널을 구독한다.
	StartListener(ctx context.Context) error
}

type Server interface {
	Handler() http.Handler
	RegisterRoutes(registrar func(mux *http.ServeMux))
}
```

---

## 3. `CP-03` 계정, 세션, 재확인 (`internal/roles/core/internal/auth`)

### 3.1 소유 테이블 및 암호화 규칙

| 테이블 | 엔티티 | 암호화 키 | 핵심 불변식 |
|---|---|---|---|
| `acct.account` | `E-01` | 계정 키 (`D-95`) | `email_lookup` = 설치본 조회 키 HMAC(`e01.email`, `lookup_key_version`), 본문에 `display_name`, `email`, `phone`, `language`, `timezone`, `status`, `age_check` |
| `acct.login_credential` | `E-02` | 계정 키 (`D-95`) | `secret_value`(Argon2id 해시, TOTP 비밀, 복구 코드 해시)를 계정 키로 추가 암호화(`DP-07`, `DP-11`). `external_login`은 `e02.external_subject`(길이 접두 `iss\|\|sub`) HMAC + 부분 고유 색인 `login_credential_ux1`, `reset_link`는 키 없는 SHA-256 |
| `acct.login_session` | `E-03` | 계정 키 (`D-95`) | `access_token_hash`(32B SHA-256) 평문, `device_label`만 암호화. 접근 토큰 수명 `15m` |
| `acct.refresh_token` | `E-113` | 없음(해시 전용) | `token_hash`(32B SHA-256), `lineage`(계보 번호), `used_at`, 수명 최대 `14d` |
| `acct.reauth_token` | `E-04` | 없음(해시 전용) | `token_hash`(32B SHA-256), `session_id`, `workspace_id`, `bound_change` JSON, `expires_at`(`5m`), `used_at` |

### 3.2 인증·세션 회전·재확인 알고리즘

1. **비밀번호 해시 (`Argon2id`)**: 매개변수 하한 `memory = 19456 KiB` (권장 기본 `64 MiB` 설정 가능, 하한 미만 거부), `time = 2`, `threads = 1`, 16B CSPRNG salt, 32B 키 길이. DB 덤프 오프라인 공격을 차단하기 위해 해시 문자열을 `acct.login_credential.body` 안에 계정 키(`D-95`)로 봉투 암호화한다(`data-protection.md` 6.7절).
2. **시간 균등 로그인**: 존재하지 않는 이메일로 로그인 시에도 `keys`에 더미 DEK 풀기와 동일한 Argon2id 해시 연산을 수행해 응답 본문과 소요 시간 차이를 없앤다(`TC-801-4`). 조회 키 교체 중에는 `ComputeHMAC`이 반환한 최대 2개 판의 해시를 `WithLookupTx(LookupLoginEmail, hashes, ...)`에 함께 전달한다.
3. **회전 갱신 토큰 및 재사용 탐지 (`F-804`, `ADR-009`)**:
   - 갱신 요청 시 `WithLookupTx(LookupSessionRefresh, [sha256(token)], ...)`로 행을 찾고 `ElevateToAccount(acctID)`로 승격한다.
   - `UPDATE acct.refresh_token SET used_at = now() WHERE id = $1 AND used_at IS NULL AND expires_at > now() RETURNING lineage, session_id`를 실행한다.
   - 이미 `used_at IS NOT NULL`인 토큰이 재제출되면 **탈취 재사용**으로 판정해 동일 트랜잭션에서 해당 계정의 모든 `acct.login_session`과 `acct.refresh_token`을 삭제하고, `pg_notify('dd_session_revoked', acctID)`를 발송하며 플랫폼 감사 사슬에 `refresh_token_reused`를 남긴다(`TC-804-4`).
   - 정상 회전 시 동일 `lineage`로 새 접근 토큰(`15m`)과 새 갱신 토큰(잔여 `14d`)을 발급하고 기존 "쓴 것" 행은 계보 종료까지 유지한다.
4. **세션 캐시 및 1분 내 전역 폐기 (`QA-08`)**: `core` 메모리에 `access_token_hash -> SessionSnapshot`을 최대 `30s` 캐시한다. 비밀번호 변경·로그아웃·재사용 탐지·관리자 재설정 시 DB 행 삭제 + `NOTIFY dd_session_revoked`로 타 `core` 인스턴스 캐시를 즉시 비운다(신호 유실 시에도 `30s <= 60s`).
5. **5분 단일 사용 재확인 증표 (`F-805`, `SR-04`)**:
   - 구조적 보안 완화(`OD-164`), 기한 있는 사이트 허락(`OD-45`), 연결 범위 확장, workspace 삭제, 감사 로그 다운로드, 키 의심 교체, 공식 회수 목록 끄기(`OD-142`) 시 요구한다.
   - 비밀번호(및 MFA 활성 시 TOTP 코드; 외부 연결·결제가 있는 workspace 소유자는 MFA 필수 `OD-42`)를 검증한 뒤 `(session_id, workspace_id, change_kind, target_digest)`에 묶인 256비트 토큰을 발급하고 `SHA-256` 해시만 `acct.reauth_token`에 `now + 5m` 만료로 저장한다.
   - 소비 시 `UPDATE acct.reauth_token SET used_at = now() WHERE token_hash = $1 AND session_id = $2 AND used_at IS NULL AND expires_at > now() AND bound_change = $3`가 정확히 1행 갱신될 때만 통과한다(`TC-805-1`, `TC-805-4`, `TC-805-7`).

### 3.3 Go 인터페이스 시그니처 (`auth`)

```go
package auth // github.com/0xmhha/duckduck/internal/roles/core/internal/auth

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type BoundChange struct {
	Kind         string `json:"kind"`          // 예: "policy_relax", "site_grant", "workspace_delete", "key_rotate"
	TargetID     string `json:"target_id"`     // 대상 객체 ID
	ParamsDigest string `json:"params_digest"` // canonicaljson SHA-256 hex
}

type SessionTokens struct {
	SessionID    ids.SessionID
	AccountID    ids.AccountID
	AccessToken  string    // HttpOnly Secure 쿠키로만 전달, 로그 금지
	RefreshToken string    // HttpOnly Secure 쿠키로만 전달, 로그 금지
	AccessExp    time.Time // +15m
	RefreshExp   time.Time // <= +14d
}

type Service interface {
	SignUpByInvite(ctx context.Context, inviteToken, email, password, displayName string) (ids.AccountID, []string, error)
	SignIn(ctx context.Context, email, password, totpCode, deviceLabel string) (SessionTokens, error)
	AuthenticateAccessToken(ctx context.Context, rawAccessToken string) (ids.AccountID, ids.SessionID, error)
	RotateRefreshToken(ctx context.Context, rawRefreshToken string) (SessionTokens, error)
	RevokeAllSessions(ctx context.Context, acctID ids.AccountID, reason string) error
	IssueReauthToken(ctx context.Context, acctID ids.AccountID, sessID ids.SessionID, wsID *ids.WorkspaceID, password, totpCode string, bound BoundChange) (rawToken string, expiresAt time.Time, err error)
	ConsumeReauthToken(ctx context.Context, acctID ids.AccountID, sessID ids.SessionID, wsID *ids.WorkspaceID, rawToken string, expected BoundChange) error
	InvalidateCache(acctID ids.AccountID)
}
```

---

## 4. `CP-04` workspace와 역할 (`internal/roles/core/internal/workspace`)

### 4.1 소유 테이블 및 4역할 RBAC 권한 표

소유 테이블은 `app.workspace`(`E-05`), `app.workspace_member`(`E-06`), `app.workspace_invite`(`E-07`), `inst.installation_invite`(`E-08`)다.

| 권한 범주 (`Permission`) | `owner` | `admin` | `member` | `viewer` | 추가 조건 |
|---|---|---|---|---|---|
| 에이전트·Brain·대화·기억·자료 조회 | 허용 | 허용 | 허용(접근 범위 내) | 허용(읽기 전용) | `SR-03` 객체 소속 확인 |
| 에이전트 조립·Brain 편집·Run 실행·승인 | 허용 | 허용 | 허용 | 거부 | 구조적 완화 시 `F-215` 재확인 |
| 외부 서비스 연결·Plugin 설치·Consent | 허용 | 허용 | 거부 | 거부 | 소유자/관리자 MFA 필수(`OD-42`) |
| 구성원 초대·내보내기·역할 변경 | 허용 | 허용(`owner` 부여·제거 불가) | 거부 | 거부 | 팀 관리자 MFA 필수(`AC-803-1`) |
| workspace 정책 상한·보존 기한·감사 조회·내려받기 | 허용 | 조회만(다운로드 불가) | 거부 | 거부 | 감사 내려받기·전체 삭제는 `owner`+재확인 필수 |
| workspace 전체 삭제·소유권 이전 | 허용 | 삭제 요청만(72h 소유자 승인) | 거부 | 거부 | `F-805` 72h 소유자 재확인(`OD-146`) |
| 사용자 지정 마켓 추가/제거·설치본 키 교체 | 거부 | 거부 | 거부 | 거부 | **설치본 관리자 전용**(`TC-808-7`), workspace 역할과 분리(`TC-808-4`) |

### 4.2 Go 인터페이스 시그니처 (`workspace`)

```go
package workspace // github.com/0xmhha/duckduck/internal/roles/core/internal/workspace

import (
	"context"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type Role string

const (
	RoleOwner  Role = "owner"
	RoleAdmin  Role = "admin"
	RoleMember Role = "member"
	RoleViewer Role = "viewer"
)

type Permission string

type Membership struct {
	WorkspaceID ids.WorkspaceID
	AccountID   ids.AccountID
	Role        Role
	Status      string // "active" | "deleting"
}

type Service interface {
	// CreateWorkspace는 D-84 키 묶음 생성 실패 시 workspace 행을 롤백한다(TC-806-2).
	CreateWorkspace(ctx context.Context, ownerID ids.AccountID, name string, kind string) (ids.WorkspaceID, error)
	ResolveMembership(ctx context.Context, acctID ids.AccountID, wsID ids.WorkspaceID) (Membership, error)
	Authorize(ctx context.Context, m Membership, perm Permission) error // 표 외 권한은 기본 거부(TC-808-1)
	ListAccountWorkspaces(ctx context.Context, acctID ids.AccountID) ([]Membership, error)
	CreateInvite(ctx context.Context, wsID ids.WorkspaceID, actorID ids.AccountID, email string, role Role) (rawToken string, err error)
	AcceptInvite(ctx context.Context, acctID ids.AccountID, acctEmail string, rawToken string) (ids.WorkspaceID, error)
	RemoveMember(ctx context.Context, wsID ids.WorkspaceID, actorID, targetID ids.AccountID) error
}
```

---

## 5. `CP-10` 감사 로그 (`internal/roles/core/internal/audit`)

### 5.1 v0.1 단일 표 스키마(`OD-168` 4번) 및 좁은 DB 역할

`OD-168` 4번에 따라 v0.1에서는 `audit.audit_event`(`E-24`)를 파티션 없는 단일 표로 두고 DB 수준 순번 유일성 제약을 강제한다(M2 대용량 단계에서 파티션 전환). `audit_event_no_update`·`audit_event_no_truncate` 트리거가 주인의 실수 변경도 차단한다.

```sql
-- migrations/main/ (OD-168 3·4번 반영 핵심 제약)
CREATE TABLE audit.audit_event (
  id uuid NOT NULL,
  chain_scope text NOT NULL CHECK (chain_scope IN ('workspace', 'platform')),
  workspace_id uuid,
  event_kind text NOT NULL CHECK (event_kind ~ '^[a-z][a-z0-9_]{1,63}$'),
  actor_pseudonym bytea CHECK (actor_pseudonym IS NULL OR octet_length(actor_pseudonym) = 32),
  occurred_at timestamptz NOT NULL,
  prev_hash bytea NOT NULL CHECK (octet_length(prev_hash) = 32),
  entry_hash bytea NOT NULL CHECK (octet_length(entry_hash) = 32),
  chain_seq bigint NOT NULL CHECK (chain_seq > 0),
  created_at timestamptz NOT NULL DEFAULT now(),
  wrapped_dek bytea NOT NULL,
  key_version integer NOT NULL,
  body bytea NOT NULL,
  CONSTRAINT audit_event_pk PRIMARY KEY (id),
  CONSTRAINT audit_event_scope_ck CHECK ((chain_scope = 'workspace') = (workspace_id IS NOT NULL)),
  CONSTRAINT audit_event_chain_uk UNIQUE NULLS NOT DISTINCT (chain_scope, workspace_id, chain_seq)
);
```

- `audit_writer`: `E-24` `INSERT` + `(chain_scope, workspace_id, chain_seq, entry_hash)` `SELECT`만, `E-25` `INSERT`만. `UPDATE`/`DELETE` 0개.
- `pseudonym_reader`: `audit_pseudo.pseudonym_map`(`E-25`) `SELECT` 전용(`F-816` 감사 화면·다운로드 시에만 사용).
- `core`: `E-24` `SELECT` 전용(본인 workspace 사슬, 또는 `installation` 문맥에서 플랫폼 사슬과 삭제 완료 workspace 사슬).
- `retention`: `E-24` `retention_cut` `INSERT` + `occurred_at < ctx.retention_cutoff() AND ctx.retention_cutoff() <= now() - interval '365 days'` `DELETE` + `MAINTAIN`.

### 5.2 이진 SHA-256 암호문 해시 사슬 (`dd-audit-chain-v1`)

`entry_hash`는 아래 9개 필드를 각각 `uint16` big-endian 길이 접두사와 함께 정확히 이어 붙여 `SHA-256`을 계산한다(`data-protection.md` 8.4절, `physical-schema.md` 9.6절).

| 순서 | 필드 | 이진 인코딩 규격 | 길이(바이트) |
|---|---|---|---|
| 1 | 형식 이름표 | ASCII `"dd-audit-chain-v1"` | 17 |
| 2 | `prev_hash` | 앞 행의 `entry_hash` (`chain_seq == 1`이면 `0x00` 32바이트) | 32 |
| 3 | `chain_seq` | `int64` big-endian | 8 |
| 4 | `id` | `CP-10`이 선 생성한 UUIDv4 원시 바이트 | 16 |
| 5 | `workspace_id` | workspace 사슬은 UUID 16바이트, 플랫폼 사슬은 길이 `0` | 16 또는 0 |
| 6 | `event_kind` | `spec/registries/audit_events.json` 코드 UTF-8(ASCII) 바이트 | 가변 |
| 7 | `actor_pseudonym` | 사람 행위자는 32바이트 HMAC 가명, agent/Plugin/플랫폼은 길이 `0` | 32 또는 0 |
| 8 | `occurred_at` | `occurredAt.UTC().Truncate(time.Microsecond).UnixMicro()` `int64` big-endian | 8 |
| 9 | `SHA-256(body)` | 암호문 `body` 바이트열의 `SHA-256` (평문·`wrapped_dek`·`key_version`·`created_at` 제외) | 32 |

### 5.3 사람 대상 가명화(`N-10`), `"범위"` 이중 사슬(`N-12`), 닫힌 레지스트리

1. **닫힌 허용 목록(`spec/registries/audit_events.json`, `OD-168` 3번)**: F-815 동작 12 표의 166종 사건 코드를 JSON 레지스트리에 단일 정본으로 보관하고 각 항목에 `code`, `chain_policy`(`workspace_only` | `platform_only` | `both` | `scoped`), `severity`(`heavy` | `light`), `allowed_result_keys`를 선언한다. 미등록 `event_kind`나 허용 목록 외 본문 필드는 `ErrInvalidAuditEvent`로 즉시 거부한다(`TC-815-4`, `TC-815-9`).
2. **사람 대상 참조 가명화(`N-10`, `TC-815-12`)**: `TargetRef.Kind == "account"`인 항목은 기록 전 반드시 해당 사슬의 가명 키(`workspace` 사슬은 workspace 가명 키, `platform` 사슬은 설치본 가명 키)로 `keysclient/core.ComputePseudonym`을 호출해 `target_pseudonym_hex`로 치환하고, 역매핑 줄을 `audit_pseudo.pseudonym_map`(`E-25`, 플랫폼 사슬은 `workspace_id = NULL` + 설치본 데이터 키 암호화)에 `ON CONFLICT DO NOTHING`으로 기록한다. 평문 `account_id`가 `body.target_refs`에 남으면 직렬화 전 검사기가 `ErrPlaintextPersonRef`로 거부한다.
3. **다중 workspace `"범위"` / `"둘 다"` 원자적 다중 사슬 기록(`N-12`, `TC-815-13`, `TC-815-14`)**: `emergency_stop`, `pause_lifted`처럼 `chain_policy == "scoped"` 사건이 복수 workspace에 걸치거나 `"both"`인 경우, `AppendMultiChain`은 단일 `audit_writer` 트랜잭션 안에서 사슬 키 목록을 결정적으로 정렬(`"platform"` 먼저, 이후 `workspace_id` 오름차순)해 `pg_advisory_xact_lock`을 순서대로 획득하고(교착 원천 차단), 사슬마다 해당 사슬 문맥과 해당 사슬 가명 키로 행을 덧붙인다. 어느 한 사슬이라도 실패하면 전체 트랜잭션을 롤백한다.
4. **무거운 사건 vs 가벼운 사건(`TC-815-2`)**: `severity == "heavy"`(Secret 내주기, 승인, 구조적 완화, 키 교체/폐기, 운영자 열람, 신원 취소, 삭제)는 동기 쓰기 실패 시 오류를 반환해 호출자 동작을 중단시킨다(fail-closed). `severity == "light"`는 유한 메모리/디스크 재시도 버퍼에 적재해 재시도한다.
5. **위변조 검증기(`VerifyChain`, `QA-17`)**: 감사 보관 키 없이(`body` 복호화 불필요) `core` 조회 결과와 `keys`가 기록한 `<audit_tips_dir>` Ed25519 서명 사슬 끝 파일을 대조해 (a) `chain_seq` 연속성(또는 `retention_cut` 경계 해시 일치), (b) `prev_hash` 연쇄, (c) `dd-audit-chain-v1` 재계산 해시, (d) 사슬 끝 Ed25519 서명을 모두 검증하고 끊긴 `chain_seq`를 정확히 보고한다.

### 5.4 Go 인터페이스 시그니처 (`audit`)

```go
package audit // github.com/0xmhha/duckduck/internal/roles/core/internal/audit

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type ActorKind string

const (
	ActorPerson   ActorKind = "person"
	ActorAgent    ActorKind = "agent"
	ActorPlugin   ActorKind = "plugin"
	ActorPlatform ActorKind = "platform"
)

type TargetRef struct {
	Kind      string // "account" | "workspace" | "agent" | "run" | "step" | "secret_ref" | "plugin_version" | ...
	ID        string // Kind == "account"이면 CP-10이 자동으로 사슬별 가명으로 치환(N-10)
}

type EventRequest struct {
	EventKind      string            // spec/registries/audit_events.json 166종 중 1개
	WorkspaceIDs   []ids.WorkspaceID // scoped/multi-workspace 시 복수 전달 (N-12)
	IncludePlatform bool
	ActorKind      ActorKind
	ActorAccountID *ids.AccountID    // ActorPerson일 때 필수
	ActorRef       string            // ActorAgent/ActorPlugin일 때만
	TargetRefs     []TargetRef
	RunID          *ids.RunID
	Result         map[string]string // 사건별 허용 키만 통과 (값 원문·금액·비밀 금지)
}

type ChainVerifyReport struct {
	Scope            string
	WorkspaceID      *ids.WorkspaceID
	VerifiedCount    int64
	TipSignatureOK   bool
	Intact           bool
	FirstBrokenSeq   *int64
	FailureReason    string
}

type Writer interface {
	Record(ctx context.Context, req EventRequest) error
}

type ReaderVerifier interface {
	QueryWorkspace(ctx context.Context, wsID ids.WorkspaceID, filter QueryFilter, resolvePseudonyms bool) ([]AuditView, error)
	VerifyChain(ctx context.Context, scope string, wsID *ids.WorkspaceID, tipFilePath string) (ChainVerifyReport, error)
	ExportSignedTips(ctx context.Context, wsID ids.WorkspaceID, ownerID ids.AccountID, reauthToken string) ([]byte, error)
}
```

---

## 6. `CP-12` 사용량 계량 (`internal/roles/core/internal/usage`)

- **소유 테이블**: `app.workspace_usage_stat`(`E-27`, `D-C1`, workspace 데이터 키 암호화, 보존 1년) 및 `inst.anonymous_usage_stat`(`E-28`, 평문 `D-C0`, 영구 익명 집계). SaaS 과금(`D-23`)은 `OD-83`에 따라 인터페이스 자리만 유지한다.
- **닫힌 19종 지표 레지스트리(`spec/registries/usage_metrics.json`, `OD-168` 3번)**: `run_count`, `model_token_count`, `model_cost`, `sandbox_seconds`, `external_request_count`, `install_count`, `active_workspace_count`, `tool_call_count`, `tool_call_failure_count`, `tool_call_duration_p50_ms`, `egress_request_count`, `egress_blocked_count`, `remote_server_no_response_count`, `search_count`, `guard_verdict_count`, `guard_block_count`, `guard_release_count`, `false_positive_report_count`, `guard_failure_count` 19종만 수용한다(`TC-822-9`).
- **기간 한도 판정**: `engine`이 넘긴 사용 사건을 기록하면서 workspace 기간 한도의 `80%` 도달 시 `CP-32`에 "한도의 80%에 닿음" 알림을, `100%` 도달 시 "한도에 닿아 멈춤" 알림과 `usage_limit_reached` 감사 사건을 발생시킨다(`OD-147`). 한도 확인 저장소 장애 시 fail-closed로 신규 Run 접수를 막는다.
- **`E-27` -> `E-28` 익명 집계(`phase3-notes.md` `#21`)**: 기본은 각 workspace 일일 작업에서 익명 델타(`multiws.AnonUsageDelta`)를 산출해 `WithInstallationTx`로 `E-28`에 적재하고, 설치본 보정 재집계는 `core/internal/usage/aggregator` 패키지만이 `internal/lib/dal/multiws.WithUsageAggTx`를 호출한다.

```go
package usage // github.com/0xmhha/duckduck/internal/roles/core/internal/usage

import (
	"context"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type QuotaVerdict struct {
	Allowed       bool
	PercentUsed   int
	ThresholdHit  string // "" | "80_pct" | "100_pct"
}

type Meter interface {
	RecordUsage(ctx context.Context, wsID ids.WorkspaceID, metric string, value string, agentID *ids.AgentID, runID *ids.RunID) (QuotaVerdict, error)
	CheckWorkspaceQuota(ctx context.Context, wsID ids.WorkspaceID) (QuotaVerdict, error)
	RollupWorkspaceToAnonymous(ctx context.Context, wsID ids.WorkspaceID, periodBucket string) error
	ReconcileAllAnonymous(ctx context.Context, periodBucket string) error // aggregator 하위 패키지 위임
}
```

---

## 7. `CP-13` 삭제 조정자, 일일 보존 정리, `D-94` 복원 재적용 및 `D-39` 1시간 스윕

### 7.1 삭제 조정자 (`Coordinator`)와 `D-94` 추가 전용 암호화 장부 (`OD-169`)

`CP-13`은 `dal/roles/retention`을 독점 소유하며, 시간 기한 삭제·사용자 항목 삭제·연결 끊기 삭제·workspace 전체 삭제·계정 탈퇴를 **단일 경로**로 조정한다(`ADR-033`, `OD-162`).

1. **자식·파생 우선 삭제**: 모든 참조 제약이 `NO ACTION`이므로 평문 참조 컬럼(`R`, `Q15`, `Q16`, `Q30` 및 `OD-168` 2번으로 평문화한 `E-46.source_run_id`, `E-49.brain_version_id`/`agent_revision_id`)으로 파생 행과 파일(`ObjectStore`)을 먼저 지운다.
2. **이중 장부 기록 (`D-94`)**:
   - 동일 DB 트랜잭션 안에서 삭제 대상마다 `inst.deletion_ledger`(`E-115`)에 설치본 데이터 키로 암호화한 `{"v":1,"asset_kind":"...","record_id":"...","table":"..."}` 줄을 삽입한다(평문은 `workspace_id`, `deleted_at`뿐).
   - 커밋 직후(완료 알림 발송 전) PostgreSQL 밖 로컬 추가 전용 파일 `<ledger_dir>/deletion_ledger.enc.jsonl`(`0600`, `O_APPEND|O_WRONLY|O_CREATE` + `fsync`)에 동일한 암호문 줄을 덧붙인다. 파일 기록에 실패하면 삭제 완료 보고를 보류하고 재시도한다(`ADR-033` 시험).
3. **기동·백업 복원 재적용 게이트 (`ReplayLedgerBeforeServe`, `TC-819-11`)**:
   - `core` 기동 시 HTTP API 리스너를 열기 전에 `ReplayLedgerBeforeServe`를 반드시 실행한다.
   - `<ledger_dir>/deletion_ledger.enc.jsonl`이 예상 마커 대비 소실·손상되었으면 서비스를 열지 않고 즉시 치명적 경보로 기동을 중단한다(fail-closed).
   - DB 장부(`E-115`)와 외부 추가 전용 파일의 합집합을 읽어 복원 기준 시각 이후의 모든 줄을 설치본 데이터 키로 복호화하고, 각 `(workspace_id, table, record_id)`에 대해 `retention` 계정으로 멱등 물리 삭제(이미 삭제된 행은 `0 rows` 정상 통과) + 파일 저장소 삭제를 완료한 뒤에만 HTTP 서버를 개방한다.
   - 35일(백업 보존 기한)이 지난 장부 줄은 DB와 외부 파일 로테이션에서 제거하며, 이때 `D-94` 자신의 만료 삭제는 `D-94`에 다시 기록하지 않는다(`OD-162`).

### 7.2 일일 보존 정리 작업 및 `D-C3` 30일 자리표시자 (`OD-162`)

- **일일 workspace 정리 (`ops.workspace_job` `kind='cleanup'`)**: `retention` 계정 + `WithRetentionTx(ctx, &wsID, cutoff, ...)`로 `data-protection.md` 7.4절 표의 모든 기한 만료 자산(`D-07` 1년, `D-08`/`D-09`/`D-18`/`D-21` Run 산출물/`D-44`/`D-46`/`D-49`/`D-50` 90일, `D-11` external·C3 30일 / owner·선호 180일, `D-28`/`D-34` 30일, `D-30` 90일, `D-37` 1년, `D-41` 미참조 7일, `E-111` 완료 7일, `E-112` 24시간 등)을 삭제 조정자 길로 삭제한다.
- **`D-C3` 30일 자리표시자 바꾸기 (`ADR-039`, `OD-109`, `OD-162`)**: `app.c3_side_value`(`E-118`)에서 `delete_after <= now()`인 행을 `retention` 계정으로 물리 삭제한다. 원본 본문(`E-100`, `E-56`, `E-57` 등)은 재암호화하지 않으며, 본문 속 자리표시자가 부재한 곁 값을 가리킬 때 조회기가 자동으로 `[만료로 삭제된 민감정보]`로 렌더링한다.
- **감사 로그 구간 삭제 (`ADR-027`, `TC-815-8`)**: `cutoff <= now() - interval '365 days'` 조건 하에 사슬별로 먼저 `retention_cut` 경계 행(지우는 구간의 최초/최종 `chain_seq`·`entry_hash` 수록)을 `retention` 계정으로 덧붙이고, 이어서 `occurred_at < cutoff` 행을 청크(5,000행 단위) `DELETE`한다.
- **죽은 행 정리 (`VACUUM`, `MAINTAIN`)**: 삭제가 발생한 테이블 목록을 모아 트랜잭션 밖에서 `VACUUM <schema>.<table>`을 24시간 내에 수행하고 건너뛴 표가 `0`인지 검증한다(`data-protection.md` 7.6절).

### 7.3 `D-39` 완화 승인 요청 1시간 주기 만료 스윕 (`OD-169`, `phase3-notes.md` `#40`)

`app.relax_approval_request`(`E-47`, `D-39`)는 72시간 내 소유자 재확인 승인이 없으면 만료된다(`OD-162`). 일일 정리 작업(최대 24시간 지연)과 별도로 `CP-13`은 `ops.workspace_job`에 1시간 주기 경량 스윕(`d39_expiry_sweep`)을 스케줄링해 `status = 'waiting' AND expires_at <= now()`인 행을 `expired`로 전이하고 `CP-32`로 만료 알림을 발송하며 `owner_approval_expired` 감사 사건을 기록한다. 이로써 만료 알림 최대 지연은 `<= 1시간`으로 단축된다.

### 7.4 Go 인터페이스 시그니처 (`retention`)

```go
package retention // github.com/0xmhha/duckduck/internal/roles/core/internal/retention

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type DeleteTarget struct {
	WorkspaceID ids.WorkspaceID
	AssetKind   string // 예: "D-08", "D-11", "D-12", "D-21", "E-118"
	Table       string
	RecordID    [16]byte
	ObjectKeys  []string // 삭제할 파일 저장소 키 목록
}

type DomainDeleteHandler func(ctx context.Context, wsID ids.WorkspaceID, target DeleteTarget) ([]DeleteTarget, error)

type Coordinator interface {
	RegisterHandler(assetKind string, h DomainDeleteHandler)
	// DeleteItem은 파생 데이터 -> 원본 -> E-115 DB 장부 -> 외부 추가 전용 장부 파일(fsync) 순으로 삭제한다.
	DeleteItem(ctx context.Context, target DeleteTarget, immediateVacuum bool) error
	// RunWorkspaceDailyRetention은 해당 workspace의 만료 자산, E-118 C3 30일 곁 값, 감사 retention_cut을 집행한다.
	RunWorkspaceDailyRetention(ctx context.Context, wsID ids.WorkspaceID, now time.Time) (RetentionSummary, error)
	// SweepExpiredRelaxRequests는 D-39 72시간 만료 건을 1시간 주기로 정리·알림한다(phase3-notes #40).
	SweepExpiredRelaxRequests(ctx context.Context, wsID ids.WorkspaceID, now time.Time) (int64, error)
	// ReplayLedgerBeforeServe는 기동/복원 시 HTTP 개방 전 D-94 합집합을 멱등 재적용한다(TC-819-11).
	ReplayLedgerBeforeServe(ctx context.Context, backupTimestamp *time.Time) (replayed int64, err error)
	// ScheduleWorkspaceFullDelete는 72h 소유자 승인 -> 잠금/시크릿 폐기 -> 7d 유예 -> D-84 폐기 흐름을 구동한다.
	ScheduleWorkspaceFullDelete(ctx context.Context, wsID ids.WorkspaceID, ownerID ids.AccountID, reauthToken string) error
}
```

---

## 8. `SR` / `QA` / `DP` 추적표 및 자동화 시험 계획

### 8.1 추적표

| 요구 ID | 충족 설계 메커니즘 | 검증 시험 ID |
|---|---|---|
| `SR-01`, `SR-02`, `SR-04`, `QA-08`, `DP-07`, `DP-11` | `CP-03` Argon2id + 계정 키 봉투, 회전 갱신 토큰 재사용 탐지, `30s` 캐시+`NOTIFY`, 5분 단일 사용 재확인 | `TC-801-4`, `TC-804-1`~`6`, `TC-805-1`~`9` |
| `SR-03`, `QA-10` | `CP-04` 4역할 RBAC 표 + `CP-02` 서버측 구성원 검증 + 비구성원 404 통일 | `TC-806-1`~`6`, `TC-808-1`~`7` |
| `SR-19`, `QA-05`, `ADR-008`, `OD-168` | `CP-02` 엄격 CSP + `outboxappend` 권고 잠금 SSE + `Last-Event-ID` 24h 재개 | `SP-06`, `M03-GW-01`~`03` |
| `SR-56`, `SR-57`, `QA-17`, `DP-14`~`DP-16`, `N-10`, `N-12` | `CP-10` `audit_writer`/`pseudonym_reader` 분리, `dd-audit-chain-v1` 단일 표 `UNIQUE`, 사람 대상 가명화, `"범위"` 이중 사슬, `audit_events.json`, `VerifyChain` | `TC-815-1`~`14`, `SP-06` |
| `SR-64`, `SR-65`, `QA-18`, `DP-03`, `DP-17`~`DP-21` | `CP-13` 삭제 조정자, `E-118` 30일 자리표시자, `D-94` 외부 추가 전용 장부+복원 재적용, `MAINTAIN` `VACUUM`, `D-39` 1시간 스윕 | `TC-819-8`, `TC-819-11`, `TC-821-5`, `TC-821-6`, `SP-04` |
| `F-822`, `phase3-notes #21` | `CP-12` 19종 지표 레지스트리, 80%/100% 한도 알림, `E-27`->`E-28` 무식별자 익명 집계 | `TC-822-9`, `M03-US-01`~`02` |

### 8.2 자동화 시험 케이스

| 시험 ID | 수준 | 시나리오 | 통과 조건 |
|---|---|---|---|
| `M03-GW-01` (`ADR-008`) | 통합 | `core` 2개 인스턴스에 붙은 두 기기에서 `outboxappend` 동시 50건 삽입 후 연결을 끊고 `Last-Event-ID`로 재연결한다 | 전파 p95 `<= 1s`, 누락·중복 `0건`, 탈퇴 workspace 사건 노출 `0건` |
| `M03-AUTH-01` (`TC-804-3`, `4`, `QA-08`) | 보안 | (a) 비밀번호 변경 후 `core` 3인스턴스에 옛 접근 토큰 요청, (b) 이미 쓴 갱신 토큰을 복사해 재제출 | (a) 1분 이내 전 인스턴스 `401`, (b) 2번째 제출 즉시 전 세션 폐기 + `refresh_token_reused` 기록 |
| `M03-AUTH-02` (`TC-805-1`, `4`, `7`) | 보안 | 5분 재확인 증표를 (a) 5분 1초 뒤, (b) 타 `change_kind`/`target_id`, (c) 이미 1회 소비 뒤 재전송한다 | 3종 모두 거부 100% |
| `M03-RBAC-01` (`TC-808-1`, `4`, `7`) | 보안 | 4역할 × 전체 API 매트릭스와 설치본 관리자 계정으로 비소속 workspace API 호출을 실행한다 | 표 외 권한 전부 `403`, 비소속 workspace 조회 전부 `404` 통일 |
| `M03-AUD-01` (`TC-815-1`, `3`, `8`, `QA-17`) | 보안 | 감사 행 100건 적재 -> Ed25519 사슬 끝 서명 -> (a) 중간 1행 변조, (b) 1행 삭제, (c) 365일 경과 후 `retention_cut` + `DELETE` 수행 후 키 없이 `VerifyChain` 실행 | (a)·(b) 끊긴 `chain_seq` 100% 탐지, (c) `Intact == true` 및 `audit_writer`의 `UPDATE`/`DELETE` DB 거부 |
| `M03-AUD-02` (`TC-815-11`, `12`, `13`, `14`) | 보안 | (a) `role_changed`와 `account_suspended`에 사람 대상 `target_refs` 전달, (b) 복수 workspace `emergency_stop`/`pause_lifted` 기록 | (a) 본문 평문 계정 ID `0건` + 사슬별 가명 일치, (b) 플랫폼+각 workspace 사슬 원자 기록 및 역순 동시 호출 교착 `0건` |
| `M03-AUD-03` (`TC-815-4`, `9`) | 단위 | 레지스트리 밖 `event_kind`와 카드번호가 든 미허용 결과 키를 전달하고, 전체 코드베이스 `EventKind` 상수와 `spec/registries/audit_events.json`을 대조한다 | 미등록/미허용 즉시 거부, 미일치 코드 `0건` |
| `M03-RET-01` (`TC-819-11`, `SP-04`) | 통합 | Run 기록 1건과 기억 1건 저장 -> `pg_dump` 백업 -> `CP-13` 삭제(외부 장부 `fsync` 확인) -> 백업 복원 -> `ReplayLedgerBeforeServe` 실행 후 조회 | 복원 직후 두 레코드 모두 `0건`(되살아남 없음), 외부 장부 파일 삭제 상태에서 기동 시 HTTP 미개방(fail-closed) |
| `M03-RET-02` (`TC-821-6`, `OD-109`) | 통합 | `D-C3` 곁 값(`E-118`)의 `delete_after`를 30일 경과로 설정하고 일일 보존 정리를 돌린 뒤 원본 대화 메시지를 복호화한다 | `E-118` 물리 삭제 완료, 원본 `body` 바이트 변경 없이 자리표시자만 렌더링 |
| `M03-RET-03` (`#40`, `OD-169`) | 단위 | 가상 시계로 `D-39` 완화 승인 요청 생성 후 `+72h 10m` 시점에 `SweepExpiredRelaxRequests`를 실행한다 | 상태 `expired` 전이, `owner_approval_expired` 감사 기록, 만료 알림 발송(지연 `<= 1h`) |
| `M03-US-01` (`TC-822-9`, `#21`) | 통합 | 2개 workspace에 `E-27` 기록 후 `RollupWorkspaceToAnonymous` 및 `ReconcileAllAnonymous` 실행 | `E-28` 합계 정확, `E-28` 행 및 Go 타입 내 `WorkspaceID`/`AccountID` `0건`, 미등록 지표 코드 거부 |
