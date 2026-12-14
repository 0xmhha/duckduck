# M-02 상세 모듈 설계: 키 계층, 서비스 신원, 비밀 보관소 및 설치본 관리

이 문서는 DuckDuck의 신뢰 루트를 담당하는 `M-02` 모듈(`CP-06`, `CP-07`, `CP-14`)의 상세 설계를 정의한다. `keys` 프로세스 역할의 키 계층·`0600` 암호화 파일 저장소·메모리 전용 Run 키·시간당 Ed25519 감사 끝 해시 기록기·22+2 RPC와 5역할 클라이언트 계약·`TableOwnerACL`·F-828 서비스 신원 검증·4조건 비밀 보관소, 그리고 `core` 역할의 초기 설치 마법사(`F-824`)·`D-79` 설정 코드·`D-96` 자격증명 파일 관리를 명세한다.

- 담당 구성 요소: `CP-06`(키와 서비스 신원), `CP-07`(비밀 보관소), `CP-14`(설치본 관리)
- 배치 역할: `keys`(`CP-06`, `CP-07`), `core`(`CP-14`)
- 근거 결정: `ADR-001`, `ADR-012`, `ADR-014`, `ADR-015`, `ADR-016`, `ADR-030`, `ADR-031`, `ADR-032`, `ADR-034`, `OD-154`~`OD-172`
- 닫는 인계 항목: `phase3-notes.md` `#17`(Vault Agent `perms`/`backup`), `#18`(5역할 `keys` 계약), `#23`(키 저장 매체), `#33`(`TableOwnerACL`), `OD-167`(22+2 배치 RPC), `OD-169`

---

## 1. Go 패키지 구성 및 경계

| 패키지 경로 (`github.com/0xmhha/duckduck/...`) | 담당 | 핵심 역할 |
|---|---|---|
| `internal/roles/keys` | `keys` 시작 패키지 | `cmd/duckduck --role=keys` 진입점, 루트 키 해제, UDS/내부 HTTPS 서버 기동 |
| `internal/roles/keys/internal/rootprotect` | 루트 보호 | 기본 `0400` 키 파일, 봉인 해제 비밀, 선택 외부 KMS(유일한 `egress` 밖 바깥 연결 허용 패키지, `HTTP_PROXY` 무시·TLS 필수) |
| `internal/roles/keys/internal/keystore` | `CP-06` 핵심 | 키 나무, `0600` 암호화 파일 저장소, 메모리 전용 Run 키, 2^31 감싸기 횟수 상한, `TableOwnerACL`, 시간당 Ed25519 사슬 끝 파일 기록기 |
| `internal/roles/keys/internal/identity` | `CP-06` F-828 | Ed25519 서비스 신원 토큰 발급·검증·취소(`RevokeIdentity`), 시계 오차 검사, 거부 급증 경보 |
| `internal/roles/keys/internal/vault` | `CP-07` 핵심 | `secret.*` 쓰기 전용 저장, 지문 계산·재계산, 4조건 내주기 게이트(`egress` 전용), 감사 연동 fail-closed |
| `internal/contracts/allowlist` | 공용 허용 표 | `tools/archcheck/rules.yaml`에서 생성된 `(callerRole, targetRole, opCode)` 컴파일 고정 표 |
| `internal/contracts/transport` | 내부 RPC 전송 | UDS/내부 HTTPS 클라이언트·서버 미들웨어, F-828 토큰 헤더 주입 및 검증 |
| `internal/contracts/keysclient/bootstrap` | `#13` 전용 | F-828 신원 토큰 발급 전용 클라이언트 (5개 역할 시작 패키지만 import, `transport` 순환 방지) |
| `internal/contracts/keysclient/{core,engine,guard,egress,sandboxd}` | 5역할 계약 | 각 프로세스 역할에 허용된 `keys` RPC만 노출하는 역할별 타입 안전 클라이언트 (`OD-167`) |
| `internal/roles/core/internal/install` | `CP-14` 핵심 | `F-824` 초기 설정 마법사, `D-79` 일회용 설정 코드, `D-96` 검증, fail-closed 설정 검사기, 호스트 전용 관리자 재설정 CLI |

---

## 2. `CP-06` 키와 서비스 신원 (`keys` 역할)

### 2.1 키 계층 및 3영역 저장 매체 (`OD-169`)

모든 키는 용도당 1개 독립 무작위 256비트 키(서명 키는 Ed25519/P-256)로 생성하며 HKDF 파생으로 독립 폐기 키를 만들지 않는다(`ADR-031` 결정 2). 키 감싸기는 Go 표준 `crypto/aes`+`crypto/cipher`의 `AES-256-GCM`(96비트 `crypto/rand` nonce)을 쓰고, 키 판당 감싸기 횟수가 `2^31`에 도달하면 정기 주기를 기다리지 않고 즉시 회전을 시작한다(`data-protection.md` 6.11절).

| 저장 영역 | 물리 경로 (`duckduck-keys` 소유) | 권한 | 백업 포함 여부 | 보관 키 목록 |
|---|---|---|---|---|
| **영역 1: 백업 영역** | `<keys_dir>/store/keystore.enc` (임시 파일 + `fsync` + 원자적 `rename`) | `0600` | 키 백업 묶음에 포함 (데이터 백업 직후 짝 생성, 최대 35일) | 플랫폼 주 키 봉투(`D-24`), 설치본 데이터 키, 설치본 가명 키(`OD-162`), 설치본 조회 키, 마켓 운영 데이터 키, 플랫폼 시크릿 키, 감사 보관 키, 서비스 신원 인증 키, VAPID 비밀/공개 키(`RFC 8292` 예외), 서명 공개 키들, `D-84` workspace 키 묶음(데이터·C3필드·지문·조회·로그·가명 키), `D-95` 계정 키, `D-92` 사용자 보유 키 봉투(P2) |
| **영역 2: 비백업·휘발 영역** | Run 키: 프로세스 RAM 전용 (`sync.Map`, 디스크 기록 0)<br>감사 사슬 끝 서명 비밀키: `<keys_dir>/ephemeral/audit_tip_ed25519.enc` | RAM / `0600` | **모든 백업에서 영구 제외** | Run 키(`E-19`, Run 종료·재시작 즉시 소멸, `DP-04`, `QA-19`), 감사 사슬 끝 Ed25519 비밀키(`ADR-031` 결정 10). 가드 판정 증표 키 쌍은 `guard` RAM 전용으로 `keys` 디스크에 저장하지 않음 |
| **영역 3: 데이터 밖 파일** | `<root_dir>/master_root.key` (기본 루트 보호)<br>`<cred_dir>/keys/kms.cred` (외부 KMS 선택 시) | `0400` | **데이터·키 백업 모두 제외** (관리자 별도 매체 보관) | 루트 보호 키 파일, 외부 KMS 접속 자격증명(`D-96`) |
| **감사 사슬 끝 출력 영역** | `<audit_tips_dir>/<scope>_<id_or_platform>.tips.jsonl` | 디렉터리 `0750`, 파일 `0640` (`duckduck-keys:duckduck-auditread`) | 별도 소장·소유자 내려받기 대상 | 시간당 서명된 사슬 끝 레코드(`chain_scope`, `workspace_id`, `chain_seq`, `entry_hash`, `signed_at`, `kid`, `ed25519_sig`). `core`는 읽기 전용(`ADR-012` 결정 6) |

루트 보호 3종 드라이버(`internal/roles/keys/internal/rootprotect`):
1. `FileRootProtector` (기본값): `<root_dir>/master_root.key`의 권한이 `(mode & 0o077) != 0`이면 기동 실패한다. 데이터 디렉터리와 동일 경로 하위인지 검사해 실수 배치를 차단한다.
2. `UnsealRootProtector` (선택): 기동 시 봉인(sealed) 상태로 대기하며 관리자 CLI/로컬 소켓으로 봉인 해제 비밀을 입력받아 주 키를 RAM에만 언랩한다.
3. `ExternalKMSRootProtector` (선택, `OD-160`, `ADR-014` 결정 7): `http.Transport{Proxy: nil, TLSClientConfig: &tls.Config{MinVersion: tls.VersionTLS13, InsecureSkipVerify: false}}` 전용 클라이언트로 설치 설정의 단일 KMS 주소에만 접속해 `WrapMaster`/`UnwrapMaster` 2개 연산만 수행한다. `tools/archcheck` `AC-03`이 `DefaultTransport`/`ProxyFromEnvironment`/`InsecureSkipVerify` 사용을 컴파일 전 차단한다.

### 2.2 22+2 `keys` 닫힌 RPC 카탈로그 (`OD-167`)

`data-protection.md` 6.6절의 22개 닫힌 요청 표에 N+1 UDS 병목을 해소하는 배치 RPC 2종(`#23`, `#24`)을 추가한다(`OD-167`). 목록 밖 요청이나 허용 역할 외 호출은 `ErrForbiddenRPC`로 거부하고 `access_denied` 감사 사건을 남긴다.

| # | RPC 메서드 | 허용 호출 역할 (구성 요소) | 대상 키 | 반환값 |
|---|---|---|---|---|
| 1 | `CreateDEK` | `core`, `engine`, `guard`, `egress`(`CP-26`), `sandboxd`(`CP-25`) (키별 ACL 검증) | workspace 데이터, C3 필드, 계정, 설치본 데이터, 마켓 운영, 감사 보관, Run(`guard`만) | `PlaintextDEK`(32B), `WrappedDEK`, `KeyVersion` |
| 2 | `UnwrapDEK` | 1번과 동일 (Run 키는 `guard` 단독, 계정 키는 `CP-03`/`CP-32`만, 감사 보관 키는 `CP-10`만) | 1번과 동일 | `PlaintextDEK`(32B) |
| 3 | `RewrapDEK` (+배치) | 해당 `ref.Table`의 컴파일된 주인 역할(`TableOwnerACL` 검증, Run 키 제외) | 1번에서 Run 키 제외 | 새 `KeyVersion`으로 다시 감싼 `WrappedDEK` (`body` 무변경) |
| 4 | `GetKeyVersionState` | 3·7·8번 주인 역할 정리 작업(`core`, `engine`, `guard`, `egress`, `sandboxd`, `CP-10`) | 회전 중인 키 | `ActiveVersion`, `RetiringVersions[]`, `State` |
| 5 | `ReportOldVersionDrained` | 4번과 동일 (`CP-10` 설치본 가명 키 포함) | 회전 중인 키 | `Destroyed bool` (모든 주인 보고 완료 시 옛 판 즉시 폐기) |
| 6 | `StartKeyRotation` | `keys` 내부 스케줄러, `core`(`CP-14` 의심 교체, `CP-10` 감사 보관·서명 키 정기 교체) | 6.3절 표 대상 키 | `NewVersion int32` |
| 7 | `ComputeHMAC` | `core`, `engine` | workspace 조회 키, 설치본 조회 키 | 활성 판(교체 중 최대 2개)별 `[]VersionedHMAC` |
| 8 | `ComputePseudonym` | `core`(`CP-10`만) | workspace 가명 키, 설치본 가명 키(`OD-162`) | 32B `Pseudonym` + `KeyVersion` |
| 9 | `SignAuditChainTip` | `core`(`CP-10`만) | 감사 사슬 끝 Ed25519 키 | `SignedTip` (동시에 `keys`가 사슬 끝 파일에 append) |
| 10 | `SignVAPIDToken` | `egress` | VAPID ES256 키 | 64B raw R\|\|S JWS 토큰 (`exp <= 24h`) |
| 11 | `GetEphemeralKey` | 6역할(`CP-11` 로그용 키), `guard`(지문 키, 증표 서명 Ed25519 키 쌍) | 로그용, 지문, 가드 증표 서명 키 | 키 원문 (`TTL = 1h`, RAM 전용, `D-84` 예외 3종) |
| 12 | `GetVerdictVerifyKey` | `egress`(`CP-09`), `sandboxd`(`CP-25`), `engine`(`CP-27`) | 가드 판정 증표 공개키 | `KeyID`, 32B Ed25519 공개키, `ExpiresAt` (수신측 요청 풀 방식, `OD-160`) |
| 13 | `IssueIdentity` | 5개 역할 시작 패키지 (`keysclient/bootstrap`) | 서비스 신원 인증 키 | F-828 Ed25519 신원 토큰 (`TTL = 1h`) |
| 14 | `PutOrRevokeSecret` | `core`(`CP-08` 연결 자격, `CP-14` 플랫폼 제공자 키) | 시크릿 감싸기 키 | 불투명 `SecretRefID` (평문 절대 미반환) |
| 15 | `ReleaseSecret` | `egress`(`CP-26`, `CP-09`, 웹훅 검증기) | 시크릿 감싸기 키 | 4조건+감사 기록 통과 시 평문 비밀 |
| 16 | `CreateWorkspaceKeyBundle` | `core`(`CP-04`) | `D-84` | `BundleID` |
| 17 | `DestroyWorkspaceKeyBundle` | `core`(`CP-13`, 유예 종료 후) | `D-84` | `DestroyedAt` (암호문 값 즉시 영구 소거) |
| 18 | `CreateAccountKey` | `core`(`CP-03`) | `D-95` | `KeyID` |
| 19 | `DestroyAccountKey` | `core`(`CP-13`, 탈퇴 유예 종료 후) | `D-95` | `DestroyedAt` |
| 20 | `CustomerKeyWrapUnwrap` | `core`(P2 `F-827`, v0.1 비활성) | `D-92` | `ErrNotEnabledInV01` (v0.1 거부) |
| 21 | `ManageRunKey` (Create/Destroy) | `engine`(`CP-21`만) | `E-19` Run 키 | `KeyID`만 반환 (평문/DEK 절대 미반환, `OD-156`) |
| 22 | `RevokeIdentity` | `core`(`CP-14` 관리자 요청) | 발급된 서비스 신원 | `RevokedAt` (즉시 거부 목록 등재 + `NOTIFY`) |
| **23** | **`BatchDEK`** (`CreateBatch` / `UnwrapBatch` / `RewrapBatch`) | 1·2·3번과 동일한 역할별·키별 ACL + 최대 256건/호출 | 1·2·3번과 동일 | `[]BatchDEKResult` (항목별 AAD·ACL 독립 검증, `OD-167`, `SP-01`) |
| **24** | **`ComputeHMACBatch`** | `core`, `engine` (최대 128건/호출) | workspace 조회 키, 설치본 조회 키 | `[]BatchHMACResult` (Action 1건당 `E-59`/`E-63`/`E-66` 일괄 처리, `OD-167`, `SP-01`) |

### 2.3 컴파일 고정 `TableOwnerACL` (`phase3-notes.md` `#33`, `OD-169`)

`RewrapDEK`, `BatchDEK(Rewrap)`, `GetKeyVersionState`, `ReportOldVersionDrained` 요청 시 `keys`는 F-828 토큰에서 추출한 호출자 역할(`callerRole`)이 요청한 `ref.Table`의 실제 주인 역할인지 컴파일 내장 맵 `TableOwnerACL`로 검증한다.

```go
package keystore // github.com/0xmhha/duckduck/internal/roles/keys/internal/keystore

// TableOwnerACL은 physical-schema.md 10.1절 정본을 코드 생성으로 컴파일 고정한다.
// 키: "schema.table", 값: 해당 표의 DEK 다시 감싸기를 허가받은 프로세스 역할 집합.
var TableOwnerACL = map[string][]string{
	// core 소유 workspace/account/inst/audit 표
	"acct.account":                    {"core"},
	"acct.login_credential":           {"core"},
	"acct.login_session":              {"core"},
	"acct.notification_address":       {"core"},
	"acct.user_preference":            {"core"},
	"app.workspace":                   {"core"},
	"app.workspace_member":            {"core"},
	"app.workspace_invite":            {"core"},
	"app.external_connection":         {"core"},
	"app.workspace_usage_stat":        {"core"},
	"app.agent":                       {"core"},
	"app.brain_version":               {"core"},
	"app.message":                     {"core"},
	"app.document":                    {"core"},
	"app.index_chunk":                 {"core"},
	"app.memory_item":                 {"core"},
	"ops.realtime_event":              {"core"}, // 주인은 CP-02(core) 단독
	"audit.audit_event":               {"core"},
	"audit_pseudo.pseudonym_map":      {"core"},
	"inst.deletion_ledger":            {"core"},
	"inst.workspace_deletion_record":  {"core"},
	"inst.installation_invite":        {"core"},
	"inst.rating_manipulation_signal": {"core"},
	// engine 소유 표
	"app.assembly_cache":              {"engine"},
	"app.run":                         {"engine"},
	"app.run_step":                    {"engine"},
	"app.tool_call":                   {"engine"},
	"app.run_checkpoint":              {"engine"},
	"app.idempotency_record":          {"engine"},
	"app.approval_request":            {"engine"},
	"app.approved_recipient":          {"engine"},
	"app.site_grant":                  {"engine"},
	"app.guard_verdict":               {"engine"},
	"app.plugin_storage_item":         {"engine"},
	// core/engine 공용 D-C3 곁 값 표 (C3OwnerTbl로 2차 검증)
	"app.c3_side_value":               {"core", "engine"},
	// egress 소유 표
	"app.proxy_value_map":             {"egress"},
	// sandboxd 소유 표
	"sandbox.sandbox_record":          {"sandboxd"},
	"sandbox.isolation_scan":          {"sandboxd"},
	"sandbox.export_artifact":         {"sandboxd"},
	// guard 소유 표 (가드 DB)
	"guard.workspace_guard_rule":      {"guard"},
	"guard.exception_entry":           {"guard"},
	// keys 내부 소유 표
	"secret.credential":               {"keys"},
	"secret.browser_login_state":      {"keys"},
	"secret.payment_token":            {"keys"},
}
```

`app.c3_side_value`는 `ref.C3OwnerTbl`을 `TableOwnerACL`에서 재조회해 해당 원본 표의 주인 역할과 일치할 때만 통과시킨다. 일치하지 않으면 `ErrTableOwnerMismatch`를 반환하고 플랫폼 감사 사슬에 `access_denied`를 기록한다.

### 2.4 5역할 분리 Go 클라이언트 인터페이스 (`internal/contracts/keysclient/...`)

```go
// github.com/0xmhha/duckduck/internal/contracts/keysclient/bootstrap
package bootstrap

type IdentityClient interface {
	IssueIdentity(ctx context.Context, role string, instanceID string, bootProof []byte) (SignedIdentityToken, error)
}

// github.com/0xmhha/duckduck/internal/contracts/keysclient/core
package corekeys

type Client interface {
	CreateDEK(ctx context.Context, keyClass CoreKeyClass, ref envelope.RecordRef) (envelope.DEKMaterial, error)
	UnwrapDEK(ctx context.Context, keyClass CoreKeyClass, ref envelope.RecordRef, wrapped []byte, ver int32) ([]byte, error)
	BatchDEK(ctx context.Context, op BatchOp, keyClass CoreKeyClass, items []BatchItem) ([]BatchResult, error)
	RewrapDEKBatch(ctx context.Context, keyClass CoreKeyClass, items []RewrapItem) ([]RewrapResult, error)
	GetKeyVersionState(ctx context.Context, keyClass CoreKeyClass, scopeKey []byte) (KeyVersionState, error)
	ReportOldVersionDrained(ctx context.Context, keyClass CoreKeyClass, scopeKey []byte, oldVer int32) (bool, error)
	StartKeyRotation(ctx context.Context, req RotateKeyRequest) (int32, error) // CP-14 또는 CP-10(감사 키만)
	ComputeHMACBatch(ctx context.Context, scope LookupScope, wsID *ids.WorkspaceID, items []HMACInput) ([]HMACOutput, error)
	ComputePseudonym(ctx context.Context, wsID *ids.WorkspaceID, acctID ids.AccountID) (PseudonymResult, error) // CP-10
	SignAuditChainTip(ctx context.Context, req AuditTipSignRequest) (SignedAuditTip, error)                     // CP-10
	GetLogKey(ctx context.Context, wsID ids.WorkspaceID) (EphemeralKey, error)
	PutSecret(ctx context.Context, req PutSecretRequest) (ids.SecretRefID, error)                               // CP-08, CP-14
	RevokeSecret(ctx context.Context, wsID *ids.WorkspaceID, refID ids.SecretRefID) error                       // CP-08, CP-14
	CreateWorkspaceKeyBundle(ctx context.Context, wsID ids.WorkspaceID) (ids.KeyID, error)                      // CP-04
	DestroyWorkspaceKeyBundle(ctx context.Context, wsID ids.WorkspaceID) error                                  // CP-13
	CreateAccountKey(ctx context.Context, acctID ids.AccountID) (ids.KeyID, error)                              // CP-03
	DestroyAccountKey(ctx context.Context, acctID ids.AccountID) error                                          // CP-13
	RevokeIdentity(ctx context.Context, targetRole string, instanceID string, reason string) error              // CP-14
}

// github.com/0xmhha/duckduck/internal/contracts/keysclient/engine
package enginekeys

type Client interface {
	CreateDEK(ctx context.Context, keyClass EngineKeyClass, ref envelope.RecordRef) (envelope.DEKMaterial, error) // workspace, c3_field만
	UnwrapDEK(ctx context.Context, keyClass EngineKeyClass, ref envelope.RecordRef, wrapped []byte, ver int32) ([]byte, error)
	BatchDEK(ctx context.Context, op BatchOp, keyClass EngineKeyClass, items []BatchItem) ([]BatchResult, error)
	RewrapDEKBatch(ctx context.Context, keyClass EngineKeyClass, items []RewrapItem) ([]RewrapResult, error)
	GetKeyVersionState(ctx context.Context, keyClass EngineKeyClass, wsID ids.WorkspaceID) (KeyVersionState, error)
	ReportOldVersionDrained(ctx context.Context, keyClass EngineKeyClass, wsID ids.WorkspaceID, oldVer int32) (bool, error)
	ComputeHMACBatch(ctx context.Context, wsID ids.WorkspaceID, items []HMACInput) ([]HMACOutput, error)
	CreateRunKey(ctx context.Context, wsID ids.WorkspaceID, runID ids.RunID) (ids.KeyID, error) // 키 원문·DEK 미반환 (OD-156)
	DestroyRunKey(ctx context.Context, wsID ids.WorkspaceID, runID ids.RunID) error
	GetVerdictVerifyKey(ctx context.Context, keyID string) (VerdictPublicKey, error)            // CP-27
	GetLogKey(ctx context.Context, wsID ids.WorkspaceID) (EphemeralKey, error)
}

// github.com/0xmhha/duckduck/internal/contracts/keysclient/guard
package guardkeys

type Client interface {
	CreateDEK(ctx context.Context, keyClass GuardKeyClass, ref envelope.RecordRef) (envelope.DEKMaterial, error) // workspace, c3_field, run_key
	UnwrapDEK(ctx context.Context, keyClass GuardKeyClass, ref envelope.RecordRef, wrapped []byte, ver int32) ([]byte, error)
	BatchDEK(ctx context.Context, op BatchOp, keyClass GuardKeyClass, items []BatchItem) ([]BatchResult, error)
	RewrapDEKBatch(ctx context.Context, keyClass GuardKeyClass, items []RewrapItem) ([]RewrapResult, error)
	GetFingerprintKey(ctx context.Context, wsID ids.WorkspaceID) (FingerprintKeyBundle, error) // 활성+이전 판 (1h RAM 캐시)
	GetVerdictSigningKeyPair(ctx context.Context, instanceID string) (VerdictSigningKey, error) // 1h RAM 전용 Ed25519 키 쌍
	GetLogKey(ctx context.Context, wsID ids.WorkspaceID) (EphemeralKey, error)
}

// github.com/0xmhha/duckduck/internal/contracts/keysclient/egress
package egresskeys

type Client interface {
	CreateWorkspaceDEK(ctx context.Context, ref envelope.RecordRef) (envelope.DEKMaterial, error) // CP-26 E-80만
	UnwrapWorkspaceDEK(ctx context.Context, ref envelope.RecordRef, wrapped []byte, ver int32) ([]byte, error)
	RewrapWorkspaceDEKBatch(ctx context.Context, items []RewrapItem) ([]RewrapResult, error)
	ReleaseSecret(ctx context.Context, req ReleaseSecretRequest) (ReleasedSecret, error)          // 4조건 게이트
	SignVAPIDToken(ctx context.Context, audience string, subject string, ttl time.Duration) (string, error)
	GetVerdictVerifyKey(ctx context.Context, keyID string) (VerdictPublicKey, error)              // CP-09
	GetLogKey(ctx context.Context, wsID ids.WorkspaceID) (EphemeralKey, error)
}

// github.com/0xmhha/duckduck/internal/contracts/keysclient/sandboxd
package sandboxdkeys

type Client interface {
	CreateWorkspaceDEK(ctx context.Context, ref envelope.RecordRef) (envelope.DEKMaterial, error) // CP-25 E-77~E-79만
	UnwrapWorkspaceDEK(ctx context.Context, ref envelope.RecordRef, wrapped []byte, ver int32) ([]byte, error)
	RewrapWorkspaceDEKBatch(ctx context.Context, items []RewrapItem) ([]RewrapResult, error)
	GetVerdictVerifyKey(ctx context.Context, keyID string) (VerdictPublicKey, error)              // CP-25
	GetLogKey(ctx context.Context, wsID ids.WorkspaceID) (EphemeralKey, error)
}
```

### 2.5 F-828 Ed25519 서비스 신원 토큰 및 호출 허용 표

- **토큰 형식**: `v1.<base64url(json_claims)>.<base64url(ed25519_sig)>`. `claims`에는 `role`, `instance_id`, `peer_socket_uid`(셀프 호스팅 UDS `SO_PEERCRED` 대조용), `kid`, `iat`, `exp`(`iat + 3600s`), `jti`를 포함한다.
- **검증 절차(`internal/contracts/transport`)**:
  1. 수신측 서버 미들웨어는 모든 내부 RPC에서 `X-DuckDuck-Service-Identity` 헤더를 요구한다(누락 시 즉시 `401`).
  2. `keys`의 활성/이전 공개키로 Ed25519 서명을 검증한다(키 교체 중 1시간 중첩 허용, `TC-828-6`).
  3. 시계 오차 검사: `|now - iat|` 또는 `exp` 검증에서 허용 스큐 `2m`을 초과하면 즉시 거부하고 `service_clock_skew` 운영 사건을 기록한다(`TC-828-8` 10분 오차 거부).
  4. 취소 목록 대조: `RevokeIdentity`로 등록된 `(role, instance_id)` 또는 `jti`는 즉시 거부한다(`TC-828-9`).
  5. UDS 바인딩 검사(셀프 호스팅): 커널 `SO_PEERCRED` UID가 토큰의 `role`에 배정된 OS UID와 다르면 토큰 복제 공격으로 판정하고 거부한다(`TC-828-5`). SaaS 내부망 HTTPS에서는 mTLS 클라이언트 인증서 SAN과 `instance_id`를 대조한다.
  6. 허용 표 대조: `allowlist.IsAllowed(callerRole, targetRole, opCode)`가 거짓이면 `403`을 반환한다(`TC-828-1`).
  7. 거부 급증 탐지: 1분 창에서 동일 출처 또는 전체 신원 거부가 임계치(출발값 20건/분)를 넘으면 `service_auth_rejections_spiked` 감사 사건을 플랫폼 사슬에 올린다.

---

## 3. `CP-07` 비밀 보관소 (`internal/roles/keys/internal/vault`)

### 3.1 소유 테이블 및 PG 역할

`CP-07`은 본 DB의 `secret` 스키마 3개 표를 `keys` DB 역할로 단독 소유한다. `retention`을 포함한 어떤 타 역할도 `secret.*`에 접근하지 못한다.

| 테이블 | 엔티티 | 암호화 키 | 평문 컬럼 | 암호화 `body` 속성 |
|---|---|---|---|---|
| `secret.credential` | `E-14` | workspace 데이터 키 (`E-18`) | `id`, `workspace_id`, `connection_id`, `plugin_install_id`, `grade`('D-C4'), `provenance`, `created_at` | `ref_name`, `kind`, `value`, `bound_hosts`, `status` |
| `secret.browser_login_state` | `E-15` | workspace 데이터 키 (`E-18`) | `id`, `workspace_id`, `connection_id`, `last_used_at`, `grade`('D-C4'), `provenance`, `created_at` | `ref_name`, `cookies_and_tokens`, `bound_hosts`, `fingerprint` |
| `secret.payment_token` | `E-16` | workspace 데이터 키 (`E-18`) | `id`, `workspace_id`, `approval_id`, `expires_at`, `grade`('D-C4'), `provenance`, `created_at` | `ref_name`, `token`, `merchant`, `amount_cap`, `used` |

플랫폼 범위 Model 제공자 키(`D-24`의 플랫폼 제공자 키)는 `workspace_id`가 없으므로 `keys` 암호화 파일 저장소의 플랫폼 시크릿 영역에 플랫폼 시크릿 키로 봉투 암호화해 저장한다(`ADR-030` 결정 1).

### 3.2 4조건 엄격 내주기 게이트 (`ReleaseSecret`, `F-812` 동작 4)

`CP-07`은 아래 4조건과 무거운 감사 기록이 **모두** 통과할 때만 평문 비밀을 `egress` 메모리에 전달한다. 어느 하나라도 불일치하면 `ErrSecretReleaseDenied`를 반환하고 값을 내주지 않는다(`TC-812-1`~`TC-812-5`).

1. **조건 1 (호출자 신원·부품 일치)**: F-828 검증 완료된 역할이 반드시 `egress`이며, 요청의 `Consumer`가 비밀 종류별 허용 부품과 일치해야 한다(`egress_proxy` -> 연결/브라우저/결제/Plugin Secret, `model_caller` -> Model 제공자 키, `webhook_verifier` -> 웹훅·메신저 서명 비밀). `core`, `engine`, `guard`, `sandboxd`의 내주기 요청은 무조건 거부한다.
2. **조건 2 (workspace 문맥 일치)**: 요청 `WorkspaceID`와 비밀 레코드의 `workspace_id`가 정확히 일치해야 한다(플랫폼 제공자 키는 `Scope == platform`일 때만). 또한 `workspace`가 `deleting` 상태가 아니어야 한다(`AC-819-2`).
3. **조건 3 (목적지·한도 일치)**: 요청 `TargetHost`(정규화된 소문자 호스트+포트)가 비밀의 `bound_hosts` 허용 목록에 정확히 일치해야 한다(`TC-812-5`). `D-88` 결제 토큰은 추가로 `Merchant == req.Merchant`, `req.Amount <= amount_cap`, `used == false`, `now < expires_at`을 원자적으로 검사하고 즉시 `used = true`로 마킹한다(`OD-31`).
4. **조건 4 (비밀 활성 상태)**: 비밀의 `status == "active"`여야 한다(`revoking`, `revoked`, `expired` 상태는 즉시 차단, `TC-812-7`).
5. **무거운 감사 선결합**: 4조건 통과 직후 `core`(`CP-10`)에 `secret_released`(참조 이름, 받은 부품, 목적지 호스트, 시각; 값 원문 0B) 기록을 동기 요청한다. 감사 기록이 실패하면 비밀 반환을 중단(fail-closed)한다(`ADR-034`).

### 3.3 Go 인터페이스 시그니처 (`vault`)

```go
package vault // github.com/0xmhha/duckduck/internal/roles/keys/internal/vault

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type ConsumerKind string

const (
	ConsumerEgressProxy     ConsumerKind = "egress_proxy"
	ConsumerModelCaller     ConsumerKind = "model_caller"
	ConsumerWebhookVerifier ConsumerKind = "webhook_verifier"
)

type PutRequest struct {
	Scope           string           // "workspace" | "platform"
	WorkspaceID     *ids.WorkspaceID
	ConnectionID    *ids.ConnectionID
	PluginInstallID *ids.PluginInstallID
	Kind            string           // "oauth_token" | "api_key" | "provider_key" | "webhook_secret" | "plugin_secret" | "publisher_test"
	RefName         string
	PlaintextValue  []byte           // 저장 직후 Zeroize
	BoundHosts      []string         // 정규화 호스트 목록 (와일드카드 금지)
}

type ReleaseRequest struct {
	CallerRole  string           // F-828 검증 값 (반드시 "egress")
	Consumer    ConsumerKind
	WorkspaceID *ids.WorkspaceID
	SecretRefID ids.SecretRefID
	TargetHost  string
	Merchant    string           // D-88 전용
	Amount      string           // D-88 전용 (정밀 문자열)
}

type ReleaseResponse struct {
	SecretRefID ids.SecretRefID
	RefName     string
	Plaintext   []byte           // egress 전송 완료 직후 Zeroize
	ExpiresAt   *time.Time
}

type Service interface {
	Put(ctx context.Context, req PutRequest) (ids.SecretRefID, error)
	MarkRevoking(ctx context.Context, wsID *ids.WorkspaceID, refID ids.SecretRefID) error
	Destroy(ctx context.Context, wsID *ids.WorkspaceID, refID ids.SecretRefID) error
	Release(ctx context.Context, req ReleaseRequest) (ReleaseResponse, error)
	// RecomputeFingerprints는 지문 키 회전 시 CP-07 내부에서 모든 활성 비밀 지문을 재계산한다(ADR-030 결정 7).
	RecomputeFingerprints(ctx context.Context, wsID ids.WorkspaceID) (int64, error)
}
```

---

## 4. `CP-14` 설치본 관리 (`internal/roles/core/internal/install`)

`CP-14`는 최초 설치 마법사(`F-824`), 일회용 초기 설정 코드(`D-79`), 역할별 접속 비밀(`D-96`), 안전 기본값 기동 검사, 호스트 전용 관리자 계정 재설정(`OD-135`), 그리고 P1 운영자 접근 허락(`F-817`, `E-10`) 자리를 소유한다.

### 4.1 `F-824` 초기 설정 마법사 상태 기계 및 `D-79` 설정 코드

1. **부트스트랩 검사 (`BootValidator`)**: 서버 기동 시 설정 파일을 검사해 필수 가드, 감사 로그, 샌드박스 격리 검사를 끄려는 플래그가 하나라도 있으면 즉시 종료한다(`TC-824-5`, fail-closed). 메일 Channel 미설정 상태에서 `open_signup=true`이면 거부하고 초대 가입으로 강제한다(`TC-824-10`).
2. **`D-79` 초기 설정 코드 생성**: 설치본에 관리자 계정이 0명일 때만 160비트 CSPRNG 코드(`dd-setup-...`)를 생성해 `<state_dir>/setup.code`에 권한 `0400`으로 기록하고, 메모리·설치본 상태 행에는 `SHA-256(code)`와 만료 시각(`now + 1h`)만 보관한다. 운영 로그·감사 로그·오류 메시지·백업에 원문을 절대 남기지 않는다(`TC-824-4`).
3. **마법사 단계**:
   - 단계 1 (`preview_notice`): 개발자 미리보기 안내(`OD-121`, "보존 기한 정리가 아직 없다" 문장 제거 확인 `OD-162`/`TC-824-13`) 명시적 동의 필수(`TC-824-9`).
   - 단계 2 (`verify_setup_code`): `subtle.ConstantTimeCompare`로 해시 검증 + 1시간 TTL 확인 + 단일 사용 잠금(`TC-824-1`).
   - 단계 3 (`create_admin`): 첫 설치본 관리자 계정(`D-01`/`D-02`/`D-95`)과 개인 workspace(`D-03`/`D-84`) 생성. 별도 운영자 계정을 만들지 않는다(`OD-147`, `TC-824-6`).
   - 단계 4 (`isolation_check`): `sandboxd`에 격리 확인을 호출해 `D-63` 결과를 표시한다. `no_isolation`이면 컨테이너 Plugin 설치와 외부 웹 탐색을 자동 비활성화한다(`TC-824-2`, `TC-824-7`).
   - 단계 5 (`market_choice`): 공식 마켓 연결은 명시 선택(기본 꺼짐), 공식 회수 목록 받기는 기본 켜짐으로 설정한다(`OD-142`, `TC-824-16`). 망 단절 환경에서는 실패 사실과 마켓 설정 경로만 알리고 기본 플랫폼 Block 5종으로 진행을 허용한다(`OD-145`, `TC-824-18`).
   - 단계 6 (`finalize`): `<state_dir>/setup.code` 파일을 `os.Remove`로 삭제하고 `os.Stat`으로 부재를 확인한다. 파일 삭제 실패 시 설정 완료를 거부한다(`TC-824-8`). 완료 즉시 설정 마법사 라우트(`/api/v1/setup/*`)를 영구 폐쇄(`404`/`410`, `TC-824-3`)하고 플랫폼 감사 사슬에 `installation_setup_completed`를 남긴다.

### 4.2 `D-96` 설치본 접속 비밀 관리 (`phase3-notes.md` `#17`)

- 각 프로세스 역할은 `<cred_dir>/<process_role>/<db_role>.cred` 및 `keys/kms.cred` 파일만 읽으며 환경 변수(`DUCKDUCK_DB_PASSWORD`, `PGPASSWORD` 등)를 일체 받지 않는다(`TC-824-19`).
- 외부 비밀 관리자(Vault Agent 등) 연동 설치 안내의 필수 템플릿 계약:
  ```hcl
  template {
    source      = "/etc/duckduck/templates/core.cred.ctmpl"
    destination = "/run/duckduck/secrets/core/core.cred"
    perms       = "0400"
    backup      = false
  }
  ```
- 기동 시 `CP-14` 상태 점검기와 `dal/roles/*` 로더가 대상 파일 및 동일 디렉터리 내 `.bak`/백업 사본 파일의 권한(`0400` 초과 시 실패)을 검사한다.

### 4.3 Go 인터페이스 시그니처 (`install`)

```go
package install // github.com/0xmhha/duckduck/internal/roles/core/internal/install

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type BootConfig struct {
	MandatoryGuardEnabled bool
	AuditLogEnabled       bool
	SandboxCheckEnabled   bool
	OpenSignupEnabled     bool
	MailChannelConfigured bool
	CredDir               string
	SetupCodeFile         string
}

type SetupWizardRequest struct {
	SetupCode              string
	PreviewNoticeAccepted  bool
	AdminEmail             string
	AdminPassword          string
	AdminDisplayName       string
	EnableOfficialMarket   bool
	OfficialMarketMirror   string
}

type Service interface {
	ValidateBootConfig(cfg BootConfig) error // 위반 시 기동 거부 (TC-824-5, TC-824-10)
	SetupStatus(ctx context.Context) (completed bool, previewRequired bool, err error)
	CompleteSetup(ctx context.Context, req SetupWizardRequest) (ids.AccountID, ids.WorkspaceID, error)
	RunIsolationCheck(ctx context.Context, adminID ids.AccountID) (IsolationReport, error)
	// TriggerSuspicionRotation은 설치본 관리자 재확인 후 keys RPC #6을 호출한다.
	TriggerSuspicionRotation(ctx context.Context, adminID ids.AccountID, reauthToken string, targetKey string) (int32, error)
	// RevokeServiceIdentity는 설치본 관리자 재확인 후 keys RPC #22를 호출한다.
	RevokeServiceIdentity(ctx context.Context, adminID ids.AccountID, reauthToken string, role string, instanceID string) error
	// ResetAdminAccountLocal은 설치 호스트 CLI(UDS 로컬 명령)에서만 실행되며 네트워크 노출 금지(OD-135).
	ResetAdminAccountLocal(ctx context.Context, adminEmail string) (oneTimeResetLink string, err error)
}
```

---

## 5. `SR` / `QA` / `DP` 추적표 및 자동화 시험 계획

### 5.1 추적표

| 요구 ID | 충족 설계 메커니즘 | 검증 시험 ID |
|---|---|---|
| `SR-52`, `DP-02`, `DP-04`, `DP-05`, `DP-06`, `DP-07`, `QA-19` | `CP-06` 3영역 키 저장소, RAM 전용 Run 키, `2^31` GCM 상한, `TableOwnerACL` | `TC-810-1`~`TC-810-11`, `SP-01`, `SP-04` |
| `SR-35`, `SR-48`, `SR-53`, `SR-54`, `QA-12`, `DP-08`~`DP-10` | `CP-07` 쓰기 전용 보관, 4조건 내주기 게이트(`egress` 단독), 감사 선결합 fail-closed | `TC-812-1`~`TC-812-8`, `TC-813-5` |
| `F-828`, `TH-32`, `TH-37`, `QA-02` | F-828 Ed25519 신원 토큰, `SO_PEERCRED` UID 바인딩, 2분 시계 스큐 제한, 컴파일 허용 표, 즉시 취소 | `TC-828-1`~`TC-828-9` |
| `TH-62`, `SR-58`, `QA-16`, `F-824` | `CP-14` `D-79` 일회용 설정 코드+파일 삭제, `D-96` `0400` 검증, fail-closed 부트 검사, 호스트 전용 재설정 | `TC-824-1`~`TC-824-19` |

### 5.2 자동화 시험 케이스

| 시험 ID | 수준 | 시나리오 | 통과 조건 |
|---|---|---|---|
| `M02-KEY-01` (`TC-810-8`) | 보안 | Run 키 생성 -> `guard`가 `D-53` 봉투 암호화 -> 키 백업 실행 -> Run 종료(`DestroyRunKey`) -> 백업 파일 및 복원 시 Run 키 탐색 | 키 백업 내 Run 키 `0건`, 종료 후 `UnwrapDEK` 실패 100%, `engine`의 Run 키 `UnwrapDEK` 요청 거부 및 `access_denied` 기록 |
| `M02-KEY-02` (`#33`) | 보안 | `engine` 신원으로 `app.message`(`core` 소유)에 `RewrapDEK`를, `sandboxd` 신원으로 `app.run`(`engine` 소유)에 `RewrapDEK`를 요청한다 | `TableOwnerACL` 불일치로 모두 `ErrTableOwnerMismatch` 거부 + 감사 사건 기록 |
| `M02-KEY-03` (`SP-01`) | 성능 | `BatchDEK` 256건 풀기와 `ComputeHMACBatch` 3건(`E-59`/`E-63`/`E-66`)을 UDS로 1,000회 측정한다 | 1,000건 배치 DEK 추가 지연 p95 `<= 25 ms`, 배치 HMAC p95 `<= 5 ms` |
| `M02-KEY-04` (`ADR-031`) | 보안 | 외부 KMS 모드에서 `HTTPS_PROXY=http://127.0.0.1:<trap>`을 설정하고 `keys`를 기동한다 | 트랩 프록시 수신 연결 `0건`, 자가서명/오류 인증서 KMS 주소 시 기동 실패 |
| `M02-ID-01` (`TC-828-1`, `5`, `8`, `9`) | 보안 | 허용 표 외 호출, 타 OS UID에서의 토큰 재사용, 10분 시계 오차 토큰, `RevokeIdentity` 호출 후 재요청을 시험한다 | 4종 모두 거부 100%, 20건/분 초과 시 `service_auth_rejections_spiked` 기록 |
| `M02-SEC-01` (`TC-812-1`, `5`) | 보안 | `ReleaseSecret`에 대해 (a) `core`/`engine` 호출, (b) 타 `workspace_id`, (c) `bound_hosts` 외 호스트, (d) `revoking` 상태, (e) 감사 창구 중단을 조합 시험한다 | 5종 모두 평문 미반환(fail-closed), 4조건+감사 정상 시에만 `egress`에 반환 |
| `M02-SEC-02` (`OD-31`) | 단위 | `D-88` 결제 토큰에 대해 판매처 불일치, 금액 상한 초과, 이미 사용된 토큰 재요청을 시험한다 | 모두 거부, 최초 1회 정상 통과 직후 `used=true` 원자 갱신 |
| `M02-INS-01` (`TC-824-1`, `3`, `5`, `8`, `19`) | 통합 | 필수 가드 off 설정 기동 -> 차단 확인, 정상 기동 -> `D-79`로 마법사 완료 -> `setup.code` 삭제 및 `/api/v1/setup/*` 폐쇄 확인 -> 환경 변수·로그에서 `D-79`/`D-96` 검색 | 차단 100%, 파일 잔존 `0건`, 재진입 거부 100%, 환경 변수/로그 비밀 `0건` |
| `M02-INS-02` (`TC-824-12`) | 보안 | 네트워크 HTTP API로 관리자 재설정 경로를 호출하고, 설치 호스트 로컬 CLI로 재설정을 실행한다 | 네트워크 호출 닿지 않음(라우트 부재), 로컬 CLI 실행 시 세션 전부 폐기+MFA 재등록 강제+플랫폼 감사 기록 |
