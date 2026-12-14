# M-07 상세 모듈 설계: 샌드박스, 단일 Egress, 외부 연결, Model 연결 층

- 문서 ID: `M-07`
- 단계: Phase 4 (상세 모듈 설계)
- 작성일: 2026-12-14
- 담당 구성 요소: `CP-25` 격리 실행 관리(`sandboxd`), `CP-26` Egress proxy(`egress`), `CP-08` 외부 연결 관리(`core`), `CP-09` Model 연결 층(`egress`)
- 근거 문서: `docs/30-architecture/architecture.md`, `docs/30-architecture/physical-schema.md`, `docs/30-architecture/data-protection.md`, `docs/30-architecture/dependency-policy.md`, `docs/00-governance/decisions.md` (OD-21, OD-28, OD-47, OD-52, OD-65, OD-71, OD-90, OD-112, OD-126, OD-128, OD-130, OD-150, OD-162~OD-169), `ADR-004`, `ADR-006`, `ADR-014`
- 상태: 확정 초안 (M0 구현 기준)

---

## 1. 모듈 범위와 역할 경계

이 문서는 바깥 세계와 맞닿는 네 구성 요소의 Go 패키지 구조, 인터페이스 시그니처, 실패 계약, DB 스키마와 권한, 검증 시험을 정의한다.

1. **`CP-25` 격리 실행 관리 (`sandboxd` 역할)**: 컨테이너 런타임과 격리 드라이버 3단 모델(`OD-166`), 기동 자가 점검(`F-502`), 안전한 웹 읽기(`F-520`), 파일 검사(`F-530`), Run 단위 일회용 작업 공간 및 정리(`F-504`, `F-552`)를 맡는다.
2. **`CP-26` Egress proxy (`egress` 역할)**: 플랫폼 전체의 유일한 외부 출구(`ADR-014`), 4중 허용 목록 교집합, 6종 SSRF 및 DNS 리바인딩 차단 다이얼러, 대리 Secret 주입(`F-513`), 6개 구성 요소의 위임 요청 입구, 웹훅 HMAC 서명 검증을 맡는다.
3. **`CP-08` 외부 연결 관리 (`core` 역할)**: `delegated_auth`와 `api_key` 범위 선택(`OD-28`), 자격증명 수명 주기(`CP-07` 연동), 연결 해제 시 동기화 자료 즉시 삭제 및 파생 기억 삭제 선택(`OD-52`, `OD-71`)을 맡는다.
4. **`CP-09` Model 연결 층 (`egress` 역할)**: `GP-3` Ed25519 판정 증표 검증(`ADR-006`), `D-85` 제공자 보존 조건 확인(`DP-27`), OpenAI 호환·Anthropic 호환·결정적 로컬 목(mock) 어댑터, 120초 시간 제한 및 2회 재시도와 장애 전환(`QA-15`)을 맡는다.

```mermaid
flowchart LR
  subgraph core["core 역할"]
    CP08["CP-08 외부 연결"]
    CP13["CP-13 삭제·보존"]
    CP29["CP-29 마켓"]
    CP32["CP-32 알림"]
    CP34["CP-34/35 색인·기억"]
  end
  subgraph engine["engine 역할"]
    CP21["CP-21 Run 실행기"]
    CP27["CP-27 Plugin 호스트"]
  end
  subgraph guard["guard 역할"]
    CP23["CP-23 가드 판정 (GP-3/4/5/6)"]
    CP24["CP-24 가드 규칙"]
  end
  subgraph sandboxd["sandboxd 역할"]
    CP25["CP-25 격리 실행 관리"]
    SBX["일회용 격리 공간 (runsc / hardened runc)"]
  end
  subgraph egress["egress 역할"]
    CP26["CP-26 Egress proxy + 웹훅 검증"]
    CP09["CP-09 Model 연결 층"]
  end
  subgraph keys["keys 역할"]
    CP06["CP-06 키·신원"]
    CP07["CP-07 비밀 보관소"]
  end

  CP21 -- "GP-3 증표 + 요청" --> CP09
  CP34 -- "GP-3 증표 + 임베딩" --> CP09
  CP21 -- "웹/파일 실행" --> CP25
  CP27 -- "container MCP stdio" --> CP25
  CP25 --> SBX
  SBX -- "CONNECT 프록시 (유일 출구)" --> CP26
  CP08 -- "위임 요청 (토큰 갱신/철회)" --> CP26
  CP27 -- "위임 요청 (declarative)" --> CP26
  CP29 -- "위임 요청 (카탈로그/회수)" --> CP26
  CP32 -- "위임 요청 (Web Push)" --> CP26
  CP24 -- "위임 요청 (규칙 묶음)" --> CP26
  CP25 -- "위임 요청 (D-62 서명 묶음)" --> CP26
  CP26 -- "GP-5 검사" --> CP23
  CP26 -- "시크릿 내주기 (#15)" --> CP07
  CP09 -- "시크릿 내주기 (#15)" --> CP07
  CP09 -- "증표 공개 키 (#12)" --> CP06
  CP25 -- "증표 공개 키 (#12)" --> CP06
  CP08 -- "시크릿 쓰기/폐기 (#14)" --> CP07
  CP13 -- "F-552 기한/Run 정리" --> CP25
```

### 1.1 의존 방향 및 경계 규칙 (`dependency-policy.md` 7.4절)

| 구성 요소 | 코드 트리 | 허용된 특수 능력 | 금지 사항 |
|---|---|---|---|
| `CP-25` | `internal/roles/sandboxd/internal/runtime` | 컨테이너 런타임 클라이언트·`runsc` 호출, `sandboxd` DB 계정, workspace DEK(`E-77`~`E-79`), `egress` 위임 요청(`D-62`), 증표 공개 키(#12) | 외부 직접 네트워크 연결, `D-C3` 필드 키, 시크릿 조회(#15), `core`/`engine`/`guard` 내부 import |
| `CP-26` | `internal/roles/egress/internal/proxy`, `internal/roles/egress/internal/webhook` | 외부 TCP/TLS 다이얼러·DNS 리졸버, `egress` DB 계정, workspace DEK(`E-80`), 시크릿 내주기(#15), VAPID 서명(#10), `guard` GP-5 호출 | `sandboxd`/컨테이너 런타임 호출, 시크릿 쓰기(#14), `D-C3` 필드 키, `core`/`engine` 내부 import |
| `CP-09` | `internal/roles/egress/internal/model` | 외부 TLS 호출(Model 제공자), `egress` DB 계정(`inst.model_provider_terms`), 시크릿 내주기(#15), 증표 공개 키(#12) | GP-3 증표 없는 요청 송출, `E-80` 대리 값 표 접근, workspace 내용 표 접근 |
| `CP-08` | `internal/roles/core/internal/connection` | `core` DB 계정, 시크릿 쓰기·교체·폐기(#14), `egress` 위임 요청 | 외부 직접 네트워크 연결, 시크릿 내주기(#15) |

모든 경계 규칙은 `tools/archcheck`(`go list` 및 `go/analysis` 기반)로 CI에서 자동 검증한다(`OD-167`, `OD-171`).

---

## 2. CP-25 격리 실행 관리 (`sandboxd`)

### 2.1 Go 패키지 구조

```text
internal/contracts/sandboxctl/
  contract.go                 # CreateSandbox, RunWebRead, RunFileInspect, AttachPluginStdio, Destroy, SelfCheck, CleanupRun
  client.go                   # F-828 서비스 신원 토큰을 실은 UDS/mTLS 클라이언트

internal/roles/sandboxd/
  role.go                     # 역할 시작점 (cmd/duckduck에서만 import)
  internal/runtime/
    manager.go                # 프로파일 검증, 동시성 한도, 수명 관리(F-501, F-504, F-505)
    selfcheck.go              # F-502 기동 자가 점검 및 E-83 상태 기록
    runtime.go                # SandboxRuntime 인터페이스 및 3단 드라이버 선택기(OD-166)
    driver_gvisor.go          # isolated: Linux runsc (gVisor systrap) 드라이버
    driver_runc_dev.go        # container_runc_dev: macOS/Rancher opt-in 강화 Docker 드라이버
    driver_none.go            # no_isolation: 정직한 비격리 상태(컨테이너 실행 fail-closed)
    driver_microvm_slot.go    # F-502 전환 조건 충족 시 연결할 microVM 자리(P2)
    webread.go                # F-520 안전 웹 읽기, HTML/숨은 지시 제거, 차단 탐지(OD-126)
    fileinspect.go            # F-530 파일 검사 파이프라인, 압축 폭탄 차단, D-62 서명 검증
    exportgate.go             # F-550 비실행 데이터 전용 반출 통로, GP-6 연계
    cleanup.go                # F-504 일회용 정리, 15분 대기 회수(QA-06), F-552 Run/기한 정리
    store.go                  # CP-05 기반 E-77~E-83 저장소 (sandboxd DB 계정)
    verify_proof.go           # GP-4 판정 증표 Ed25519 검증기(keysclient/sandboxd #12 메모리 캐시)
```

### 2.2 `SandboxRuntime` 인터페이스와 3단 드라이버 모델 (`OD-166`, `ADR-004`)

`CP-25`는 격리 구현을 `SandboxRuntime` 인터페이스 뒤에 숨긴다. 호출 측(`engine`, `core`)은 런타임 종류를 알지 못하며 오직 `IsolationStatus`(`E-83`)와 프로파일 실행 결과만 받는다.

```go
package runtime

import (
	"context"
	"io"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

// IsolationMode는 F-502 및 OD-166의 3단 격리 상태를 표현한다.
type IsolationMode string

const (
	IsolationIsolated         IsolationMode = "isolated"           // Linux runsc (gVisor systrap)
	IsolationContainerRuncDev IsolationMode = "container_runc_dev" // 개발용 opt-in 강화 Docker (--sandbox-dev-runc)
	IsolationNone             IsolationMode = "no_isolation"       // 컨테이너 런타임 부재 (컨테이너 실행 거부)
)

// ReasonCode는 E-83 상태 사유 코드다.
type ReasonCode string

const (
	ReasonNone                 ReasonCode = ""
	ReasonNoRuntime            ReasonCode = "no_runtime"
	ReasonIsolationCheckFailed ReasonCode = "isolation_check_failed"
	ReasonNoImage              ReasonCode = "no_image"
	ReasonDevOptInRunc         ReasonCode = "dev_opt_in_runc"
)

// ProfileName은 F-501의 닫힌 프로파일 이름이다.
type ProfileName string

const (
	ProfileWebRead     ProfileName = "web_read"
	ProfileFileInspect ProfileName = "file_inspect"
	ProfilePluginRun   ProfileName = "plugin_run"
	ProfilePluginCheck ProfileName = "plugin_check"
	// M2 예약: ProfileAccountWeb = "account_web"
)

// ResourceLimits는 F-503 하드닝 자원 상한이다. 호출자는 이 값을 낮출 수만 있다.
type ResourceLimits struct {
	CPUMilli       int64         // 예: 1000 (1 vCPU)
	MemoryBytes    int64         // 예: 536870912 (512 MiB)
	TmpfsBytes     int64         // 예: 268435456 (256 MiB)
	PidsLimit      int64         // 예: 64~256
	MaxOpenFiles   int64         // 예: 256
	WallTimeout    time.Duration // 격리 공간 외부에서 강제 종료하는 시간 상한
	ReadOnlyRootFS bool          // 반드시 true
	DisableNetwork bool          // file_inspect 등은 true, 네트워크 허용 시 egress 프록시만 허용
}

// CreateSpec은 일회용 격리 공간 생성 명세다.
type CreateSpec struct {
	SandboxID      ids.SandboxID
	WorkspaceID    ids.WorkspaceID
	RunID          ids.RunID
	Profile        ProfileName
	ProfileEdition int64
	ImageDigest    string // sha256:... 고정 다이제스트만 허용
	Limits         ResourceLimits
	ProxyEndpoint  string            // nil/빈 문자열이면 --network=none
	ReadOnlyMounts []ReadOnlyMount   // D-62 서명 묶음 등 읽기 전용 바인드만 허용
	Env            map[string]string // Secret 원문 금지, 대리 값만 허용
}

type ReadOnlyMount struct {
	HostPath      string
	ContainerPath string
}

type Handle struct {
	SandboxID   ids.SandboxID
	ContainerID string
	WorkDir     string // Run 단위 임시 호스트 디렉터리 (0700)
	Mode        IsolationMode
	CreatedAt   time.Time
}

type ExecRequest struct {
	Command       []string
	Stdin         io.Reader
	MaxStdoutByte int64
	MaxStderrByte int64
	Timeout       time.Duration
}

type ExecResult struct {
	ExitCode      int
	Stdout        []byte
	Stderr        []byte
	Duration      time.Duration
	KilledReason  string // "", "timeout", "oom", "anomaly_killed"
	PeakMemoryB   int64
}

type SelfCheckReport struct {
	Mode              IsolationMode
	Reason            ReasonCode
	KernelIsolated    bool
	HostKernelRelease string
	SandboxKernelRel  string
	ColdStartLatency  time.Duration
	CheckedAt         time.Time
	Details           map[string]string
}

// SandboxRuntime은 모든 격리 드라이버가 구현해야 하는 4+2 계약이다(F-502, ADR-004).
type SandboxRuntime interface {
	DriverMode() IsolationMode
	SelfCheck(ctx context.Context) (SelfCheckReport, error)
	Create(ctx context.Context, spec CreateSpec) (Handle, error)
	PutInput(ctx context.Context, h Handle, relPath string, r io.Reader, maxBytes int64) error
	Exec(ctx context.Context, h Handle, req ExecRequest) (ExecResult, error)
	AttachStdio(ctx context.Context, h Handle, cmd []string) (StdioStream, error)
	ReadOutput(ctx context.Context, h Handle, relPath string, maxBytes int64) ([]byte, error)
	Destroy(ctx context.Context, h Handle) error
}

type StdioStream interface {
	Stdin() io.WriteCloser
	Stdout() io.ReadCloser
	Stderr() io.ReadCloser
	Wait() error
	Close() error
}
```

#### 3단 드라이버 선택과 하드닝 정책 (`OD-166`)

| 단계 | 모드 (`E-83.status`) | 활성화 조건 | 실행 플래그·하드닝 | 허용 기능 | UI 표시 |
|---|---|---|---|---|---|
| 1단 (운영 기본) | `isolated` | Linux 커널 5.6+, `runsc`(gVisor systrap) 등록 및 자가 점검 통과 | `--runtime=runsc`, 전용 네트 네임스페이스(오직 `egress` 프록시), `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, 비루트 UID 65532, cgroups CPU/메모리/PID 제한 | 모든 M0 프로파일(`web_read`, `file_inspect`, `plugin_run`, `plugin_check`) | `"격리 보호 중 (gVisor)"` |
| 2단 (로컬 개발 opt-in) | `container_runc_dev` | macOS/Rancher Desktop 등에서 운영자가 명시 플래그 `--sandbox-dev-runc` 지정 및 Docker 데몬 정상 | `--network=none`(네트워크 필요 시 격리된 `egress` UDS/브리지 전용), `--read-only`, `--cap-drop=ALL`, `--security-opt=no-new-privileges`, `--pids-limit=64`, `--memory=256m`, `--cpus=1`, 비루트 UID 65532, tmpfs `noexec,nosuid,nodev` | 개발·검증용 모든 M0 프로파일. 운영 환경 플래그 금지 검사 | 상단 경고 배너 `"개발용 컨테이너 격리(운영은 gVisor 필요)"` |
| 3단 (비격리 정직 보고) | `no_isolation` | 컨테이너 런타임 부재, 이미지 부재, 자가 점검 실패 | 컨테이너 기동 자체를 거부(fail-closed) | `egress` 경유 선언형(`declarative`) Tool과 안전한 HTTP 기반 `web_read` 텍스트 검사만 유지. `container` Plugin 실행 및 사용자 지정 마켓 설치 거부(`OD-65`, `OD-132`) | 보안 센터 긴급 경고 및 `sandbox_unavailable_features_disabled` 알림(`OD-150`) |

### 2.3 F-502 기동 자가 점검과 `E-83` 상태 전이

1. `sandboxd` 기동 시와 `F-824` 초기 설정 시, 그리고 설치본 관리자의 수동 재점검 요청 시 `SelfCheck`를 실행한다(`OD-128`).
2. `isolated` 모드 점검은 최소 진단 컨테이너를 `runsc`로 띄워 다음 다섯 항목을 확인한다.
   - `uname -r` 또는 커널 핑거프린트가 호스트 커널과 분리되었는지 확인한다(사용자 공간 커널 확인, `QA-09`).
   - 호스트 루트 파일시스템 쓰기 시도(`EACCES`/`EROFS`)가 실패하는지 확인한다.
   - 특권 시스템 호출(`CAP_SYS_ADMIN` 등)이 거부되는지 확인한다.
   - 사설 IP 및 직접 DNS 조회가 차단되는지 확인한다(`QA-11`).
   - 생성부터 첫 명령 완료까지 지연 시간을 기록한다(목표 p95 2초 이하, `QA-09`).
3. 점검 결과를 `sandbox.installation_isolation_state`(`E-83`)에 기록한다. M0 스키마 마이그레이션에서 `E-83`의 `status` CHECK 제약은 `('isolated', 'container_runc_dev', 'no_isolation')`으로, `reason_code` CHECK 제약은 `('no_runtime', 'isolation_check_failed', 'no_image', 'dev_opt_in_runc')`로 정합한다(`OD-166`).
4. 이전 상태가 `isolated`였는데 `no_isolation`으로 떨어지면 `core` 알림 API를 호출해 `sandbox_unavailable_features_disabled` 긴급 알림을 설치본 관리자에게 발송하고 감사 사건을 남긴다(`OD-150`).

### 2.4 F-520 안전한 웹 읽기와 차단 탐지 (`OD-126`, `SR-67`)

`web_read` 프로파일은 외부 웹 페이지를 신뢰할 수 없는 데이터로 처리해 텍스트와 구조 정보만 반출한다.

```go
type WebReadRequest struct {
	WorkspaceID   ids.WorkspaceID
	RunID         ids.RunID
	StepID        ids.StepID
	TargetURL     string
	AllowedHosts  []string        // 4중 교집합 결과
	GP4Proof      VerdictProof    // guard가 서명한 GP-4 증표
	MaxBodyBytes  int64           // 기본 5 MiB
	Timeout       time.Duration   // 기본 30초 (F-501)
}

type WebReadResult struct {
	Status          string          // "ok" | "site_blocked" | "fetch_failed" | "guard_blocked"
	FinalURL        string
	Title           string
	ExtractedText   string          // HTML/스크립트/숨은 지시 제거 완료, 출처 external 고정
	Links           []ExtractedLink // 절대 URL 정규화 목록
	BlockSignal     *SiteBlockSignal
	StrippedSummary StrippedStats   // 제거한 script, hidden CSS, zero-width 문자 수
	ScanID          ids.ScanID      // E-78 격리 검사 기록 ID
	ArtifactID      ids.ArtifactID  // E-79 반출 산출물 ID
}

type SiteBlockSignal struct {
	HTTPStatus int
	Kind       string // "captcha_challenge" | "bot_wall" | "access_denied" | "rate_limited"
	Provider   string // 예: "cloudflare_turnstile", "recaptcha", "generic_403"
	OriginalURL string
}
```

#### 처리 파이프라인

1. **증표 검증**: `verify_proof.go`가 `GP4Proof`의 Ed25519 서명, 만료 시간(30초), `TargetURL` 정준 해시 일치를 검증한다. 불일치 시 즉시 거부한다(`QA-20`).
2. **요청 송출**: `CP-26`을 통해 `GET`/`HEAD`만 수행한다(`F-501`). 허용 목록 밖 보조 요청은 보내지 않는다. 리다이렉트마다 6종 SSRF 및 허용 목록을 재검증한다.
3. **자동화 차단 탐지 (`OD-126`, `OD-47`, `SR-67`, `TH-55`)**:
   - HTTP `403`, `429`, `451` 응답 또는 본문 내 CAPTCHA·봇 차단 표지(`cf-turnstile`, `g-recaptcha`, `h-captcha`, `captcha`, `access denied`, `automated access`)를 탐지한다.
   - 자동화 위장(User-Agent 사칭, 브라우저 지문 위조), CAPTCHA 자동 풀이, 차단 우회 재시도를 **절대 수행하지 않는다**.
   - 즉시 `Status = "site_blocked"`와 `SiteBlockSignal`을 반환한다. `CP-21`은 해당 Step을 `blocked`로, Run을 `stopped`(사유 코드 `site_blocked`, 연속 실패 계수 제외 `OD-130`)로 종료하고 사용자에게 `site_blocked_run_ended` 보통 알림(`OD-136`)과 원본 URL을 전달한다.
4. **HTML·스크립트·숨은 지시 제거**:
   - DOM 파서로 `<script>`, `<style>`, `<iframe>`, `<object>`, `<embed>`, `<noscript>`, `<template>`, HTML 주석을 완전히 제거한다.
   - 시각적 숨김 패턴(`display:none`, `visibility:hidden`, `opacity:0`, `font-size:0`, `color`와 `background` 동일, 화면 밖 좌표 `left:-9999px`, `aria-hidden="true"` 내부 장문 지시)과 제로 폭 유니코드(`U+200B`~`U+200F`, `U+202A`~`U+202E`, `U+2060`, `U+FEFF`, Unicode Tag 블록 `U+E0000`~`U+E007F`)를 제거하고 개수를 `StrippedSummary`에 기록한다.
   - 반출 텍스트에 `provenance = ['external']`을 고정 부여한다.
5. **반출 통로 (`F-550`)와 GP-6**: 정제 결과를 `guard` GP-6(`F-414` 숨은 지시 탐지, `OD-106` 포함)으로 검증한 뒤 `sandbox.isolation_scan`(`E-78`)과 `sandbox.export_artifact`(`E-79`)에 저장하고 결과만 반환한다.

### 2.5 F-530 파일 검사 (`file_inspect`)

1. 네트워크가 완전히 차단된(`DisableNetwork = true`, `--network=none`) `file_inspect` 프로파일에서 파일 하나당 1개 일회용 격리 공간(시간 상한 60초, 메모리 1 GiB, 쓰기 공간 512 MiB, 프로세스 64개)으로 실행한다.
2. **검사 순서**:
   - 크기 상한 검사(업로드 파일 기본 25 MiB) 및 매직 바이트 기반 실제 MIME 판별(확장자 위장 거부).
   - 압축·문서 폭탄 차단: 해제 크기 상한 100 MiB, 압축비 상한 100:1, 중첩 깊이 상한 3단계 초과 시 즉시 폐기.
   - 악성 코드 서명 검사(`D-62`): `sandboxd`가 격리 공간 밖에서 `CP-26` 위임 요청으로 하루 1회 서명 묶음을 받아 Ed25519 서명·단조 증가 판 번호·만료를 확인한 뒤(`OD-128`, `E-82`) 격리 공간에 읽기 전용으로 마운트한다. 서명 검증 실패 판은 즉시 폐기하고 직전 검증 판을 유지한다.
   - 안전한 텍스트 추출(PDF/TXT/Markdown/CSV/JSON/DOCX 등 허용 형식만; 매크로·임베디드 실행 파일·외부 엔티티 XXE 비활성화).
   - 반출 전 `guard` GP-6 및 `F-414` 숨은 지시 검사를 거쳐 비실행 평문 텍스트와 `external` 출처 표지만 반출한다(`F-550`).

### 2.6 수명 주기, 이상 종료 및 F-552 정리 (`F-504`, `F-505`, `F-552`, `OD-162`)

- **일회용 불변식 (`SR-47`, `DP-29`)**: 격리 공간과 임시 작업 디렉터리(`WorkDir`)는 Run과 workspace 사이에 절대 재사용하지 않는다.
- **대기 Run 회수 (`QA-06`)**: Run이 `waiting_approval` 또는 `blocked` 상태로 전환되면 즉시(늦어도 15분 이내) 유휴 격리 공간을 파괴하고 호스트 자원을 해제한다.
- **이상 행위 종료 (`F-505`)**: 벽시계 시간 상한 초과, OOM, PID 폭주, 반복 Egress 거부 폭주 시 `sandboxd`가 외부에서 `SIGKILL` 및 컨테이너 삭제를 수행하고 `sandbox_dangerous_behavior_killed` 긴급 알림을 낸다.
- **workspace 동시성 몫 (`ADR-004` 결정 8, `TH-35`)**: workspace당 동시 격리 공간 상한(기본 4개)과 호스트 전체 상한을 세마포어로 강제한다. 초과 요청은 `ERR_SANDBOX_QUOTA_EXCEEDED`를 반환한다.
- **F-552 정리 처리기 (`OD-162`)**:
  - Run 종료 시: 임시 작업 디렉터리, 컨테이너 레이어, 임시 산출물 즉시 파기.
  - 보존 기한 만료 시: `CP-13` 보존 정리 작업(`retention` DB 계정)이 `delete_after <= now()`인 `E-77`, `E-78`, `E-79` 행을 삭제하고 `D-94` 삭제 장부에 기록한 뒤, `CP-25` 파일 정리 처리기를 호출해 디스크 산출물 파일을 물리 삭제한다.

### 2.7 소유 테이블과 PG 역할 (`CP-25`)

| 테이블 | 엔티티 | 범위 | 암호화 키 | PG 역할 권한 |
|---|---|---|---|---|
| `sandbox.sandbox_record` | `E-77` | workspace | `E-18` workspace 데이터 키 | `sandboxd`(S,I,U,D), `retention`(s,D,M) |
| `sandbox.isolation_scan` | `E-78` | workspace | `E-18` workspace 데이터 키 | `sandboxd`(S,I,U,D), `retention`(s,D,M) |
| `sandbox.export_artifact` | `E-79` | workspace | `E-18` workspace 데이터 키 + `E-118`(`D-C3`) | `sandboxd`(S,I,U,D), `retention`(s,D,M) |
| `sandbox.malware_signature_edition` | `E-82` | 설치본 | 평문(호스트 암호화) | `sandboxd`(S,I,U,D) |
| `sandbox.installation_isolation_state` | `E-83` | 설치본 | 평문(호스트 암호화) | `sandboxd`(S,I,U,D) |
| `platform.sandbox_profile_edition` | `E-81` | 플랫폼 | 평문(배포 불변) | `sandboxd`(S), `migrator`(I) |

---

## 3. CP-26 Egress Proxy 및 웹훅 서명 검증 (`egress`)

### 3.1 Go 패키지 구조

```text
internal/contracts/egressproxy/
  delegated.go                # DelegatedRequest / DelegatedResponse 계약 (허용된 6개 CP만 import)
  webhook.go                  # VerifyWebhookRequest / VerifyWebhookResponse 계약 (core만 import)
  surrogate.go                # IssueSurrogate / RevokeSandboxSurrogates 계약 (engine/sandboxd용)

internal/roles/egress/
  role.go                     # egress 역할 시작점
  internal/proxy/
    server.go                 # HTTP CONNECT 프록시 서버 (격리 공간 전용 리스너)
    delegated_handler.go      # 6개 CP 위임 요청 처리기 (ADR-014 결정 2)
    allowlist.go              # 4중 허용 목록 교집합 계산기 (Platform ∩ WS ∩ Agent ∩ Plugin)
    safedialer.go             # 6종 SSRF 및 DNS 리바인딩 방지 다이얼러(F-511, F-512, QA-11, SP-08)
    redirect.go               # 리다이렉트 홉마다 호스트·IP·메서드·헤더 재검증기
    surrogate.go              # F-513 대리 값 주입기 및 E-80 저장소 (keysclient/egress #15 연계)
    ratelimit.go              # F-505 workspace별 분당 600회·호스트 50개 상한 계수기(SR-63)
    egress_store.go           # CP-05 기반 app.proxy_value_map (E-80, egress DB 계정)
  internal/webhook/
    verifier.go               # ADR-014 결정 4 웹훅/메신저 HMAC 상수 시간 서명 검증기
```

### 3.2 핵심 인터페이스와 4중 허용 목록 교집합

```go
package proxy

import (
	"context"
	"net"
	"net/http"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

// AllowlistPolicy는 4계층 허용 목록 교집합 입력이다(F-440, F-510).
type AllowlistPolicy struct {
	PlatformHosts  []string // 플랫폼 허용 호스트 (비어 있으면 상위 제한 없음 표시 대신 명시 정책 따름)
	WorkspaceHosts []string
	AgentHosts     []string
	PluginHosts    []string // Plugin 호출이 아닐 때는 nil
	AllowedPorts   []uint16 // 기본 [443]
}

// EffectiveAllowlist는 4계층의 정규화된 교집합을 반환한다.
// M0에서는 와일드카드('*') 호스트를 전면 거부한다(OD-112).
type EffectiveAllowlist interface {
	ComputeIntersection(p AllowlistPolicy) (map[string]struct{}, error)
	Matches(host string, port uint16) bool
}

// SafeDialer는 DNS 해석 결과 IP를 TCP 연결 직전에 검증·고정한다(QA-11).
type SafeDialer interface {
	DialContext(ctx context.Context, network, addr string, allowlist map[string]struct{}) (net.Conn, ResolvedTarget, error)
}

type ResolvedTarget struct {
	NormalizedHost string
	PinnedIP       net.IP
	Port           uint16
}

// DelegatedCallerKind는 ADR-014 결정 2의 닫힌 6개 호출자 목록이다.
type DelegatedCallerKind string

const (
	CallerCP27Declarative DelegatedCallerKind = "cp27_declarative"
	CallerCP08Connections DelegatedCallerKind = "cp08_connections"
	CallerCP29Marketplace DelegatedCallerKind = "cp29_marketplace"
	CallerCP32NotifyPush  DelegatedCallerKind = "cp32_notify_push"
	CallerCP24GuardBundle DelegatedCallerKind = "cp24_guard_bundle"
	CallerCP25SigBundle   DelegatedCallerKind = "cp25_sig_bundle"
)

type DelegatedRequest struct {
	Caller         DelegatedCallerKind
	WorkspaceID    *ids.WorkspaceID // 설치본 범위 묶음 받기 등은 nil
	RunID          *ids.RunID
	SandboxID      *ids.SandboxID
	Method         string
	URL            string
	Headers        http.Header
	Body           []byte
	Allowlist      AllowlistPolicy
	SurrogateRefs  []SurrogateBinding // 대리 값을 실제 Secret으로 치환할 위치(헤더/쿼리/본문)
	GP4Proof       *VerdictProof      // Tool 호출 위임 시 필수
	VAPIDAudience  string             // CP-32 Web Push 시 keys #10 서명 대상 오리진
	Timeout        time.Duration
	MaxRespBytes   int64
}

type SurrogateBinding struct {
	SurrogateToken string // 예: "__dd_secret_9f8a..."
	Placement      string // "header" | "query" | "json_body"
	TargetKey      string // 예: "Authorization"
}

type DelegatedResponse struct {
	StatusCode    int
	Headers       http.Header
	Body          []byte
	ResolvedIP    string // 운영 로그용(비밀 미포함)
	BytesSent     int64
	BytesReceived int64
}
```

### 3.3 6종 SSRF 및 DNS 리바인딩 방지 다이얼러 (`F-511`, `F-512`, `QA-11`)

`SafeDialer`는 다음 여섯 공격 경로를 100% 차단한다(`QA-11`).

| 차단 분류 | 탐지·차단 메커니즘 | 실패 코드 |
|---|---|---|
| 1. 허용 목록 밖 도메인 | IDNA Punycode 정규화 + 소문자화 + 후행 점(`.`) 제거 뒤 `EffectiveAllowlist` 대조. 미포함 시 DNS 조회조차 수행하지 않음 | `ERR_EGRESS_HOST_DENIED` |
| 2. IP 리터럴 직접 접속 | `netip.ParseAddr` 및 10진·8진·16진 IP 표기 정규화 검사. IP 주소 직접 지정 시 무조건 차단(포트 443 외 비허용 포트 포함) | `ERR_EGRESS_IP_LITERAL_DENIED` |
| 3. 사설·예약 IP 대역 | 해석된 모든 IPv4/IPv6 주소(`Unmap()` 포함)가 `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `127.0.0.0/8`, `169.254.0.0/16`, `100.64.0.0/10`, `0.0.0.0/8`, `224.0.0.0/4`, `240.0.0.0/4`, `::1/128`, `fc00::/7`, `fe80::/10`, `::/128`, `ff00::/8`에 속하면 차단 | `ERR_EGRESS_PRIVATE_IP_DENIED` |
| 4. 클라우드 메타데이터 주소 | `169.254.169.254`, `169.254.170.2`, `100.100.100.200`, `fd00:ec2::254`, 호스트명 `metadata.google.internal`, `metadata.goog` 명시 차단 | `ERR_EGRESS_METADATA_DENIED` |
| 5. DNS 리바인딩 도메인 | 프록시 측 리졸버로 `LookupNetIP` 수행 -> 반환된 **모든** IP가 3·4번을 통과하는지 검사 -> 통과한 단일 IP를 `net.Dialer.DialContext(ctx, "tcp", net.JoinHostPort(pinnedIP, port))`에 **직접 고정(pinning)** 해 2차 DNS 조회(TOCTOU)를 원천 차단. TLS `ServerName`은 원본 호스트명 유지 | `ERR_EGRESS_DNS_REBIND_BLOCKED` |
| 6. 격리 공간 직접 DNS 조회 | 격리 공간 네트워크 네임스페이스에서 UDP/TCP 53 및 외부 라우팅 전면 차단(`--network=none` 또는 프록시 UDS/단일 소켓만 노출). 이름 해석은 `CP-26`만 수행 | 네트워크 계층 차단 |

#### 리다이렉트 방어 (`redirect.go`)

- 최대 리다이렉트 홉은 5회로 제한한다.
- 모든 `3xx` 응답의 `Location` 헤더를 파싱해 4중 허용 목록과 6종 SSRF 규칙을 다시 적용한다.
- 리다이렉트 대상 호스트가 최초 호스트와 다르면 `Authorization`, `Cookie`, 대리 주입된 모든 Secret 헤더를 제거하거나 요청을 즉시 중단한다(`F-512`, `F-513`).

### 3.4 대리 Secret 주입 (`F-513`, `SR-48`, `QA-12`)

1. `CP-27`(또는 `CP-25`)은 격리 공간이나 `declarative` 요청 생성 시 진짜 자격증명 대신 `CP-26`이 발급한 불투명 대리 토큰(`__dd_secret_<32hex>__`)만 받는다.
2. 대리 토큰과 `(ref_name, kind, bound_hosts, approval_id)`의 매핑은 `app.proxy_value_map`(`E-80`)에 workspace DEK로 암호화해 저장한다. 격리 공간은 `E-80`에 접근할 수 없다.
3. 위임 요청이 `CP-26`에 도달하면 다음 네 조건을 모두 검증한다.
   - `SurrogateToken`이 현재 `(workspace_id, run_id, sandbox_id)`에 속하며 만료되지 않았는가.
   - 요청의 최종 정규화 호스트가 `bound_hosts`에 정확히 일치하는가. 불일치 시 치환하지 않고 `ERR_SECRET_HOST_MISMATCH`로 거부하며 감사 사건을 남긴다(`QA-12`).
   - `CP-23`의 `GP-5` 검사를 통과했는가.
   - `CP-07`(`keys` 요청 #15)에서 비밀 원문을 단건 조회해 바이트 슬라이스로 주입한 직후 TLS 전송을 수행하고, `defer`로 슬라이스를 0으로 덮어쓴다(zeroize). 운영 로그·오류 메시지·응답 객체에는 비밀 원문을 절대 기록하지 않는다(`DP-13`).

### 3.5 웹훅 HMAC 서명 검증기 (`ADR-014` 결정 4, `F-303`)

`F-303`(외부 이벤트 웹훅 Trigger)이 `OD-164`로 M0에 승격됨에 따라 `egress`의 웹훅 서명 검증기를 M0에 구현한다.

```go
package webhook

import "context"

type VerifyRequest struct {
	WorkspaceID     string
	SecretRefName   string // CP-07 비밀 참조 이름
	Algorithm       string // "hmac-sha256" | "hmac-sha512"
	TimestampHeader string // 선택: Unix epoch 초 문자열
	MaxSkewSeconds  int64  // 기본 300초 (5분)
	SignatureHex    string // 수신된 서명 (예: "sha256=...")
	RawBody         []byte // 최대 1 MiB 강제
}

// VerifyResponse는 맞음/틀림과 사유 코드만 반환한다. 비밀과 기대 서명 값은 필드로 두지 않는다.
type VerifyResponse struct {
	Valid      bool
	ReasonCode string // "" | "body_too_large" | "timestamp_out_of_window" | "invalid_signature" | "secret_not_found"
}

type Verifier interface {
	Verify(ctx context.Context, req VerifyRequest) (VerifyResponse, error)
}
```

5대 불변식(`ADR-014` 결정 4): (1) 응답에 비밀·계산 서명 미포함, (2) `hmac.Equal` 상수 시간 비교, (3) 본문 1 MiB 초과 즉시 `body_too_large` 반환, (4) 타임스탬프 허용 창(±300초) 밖 즉시 거부, (5) 본문과 서명 운영 로그 미기록(`DP-13`).

### 3.6 소유 테이블과 PG 역할 (`CP-26`)

| 테이블 | 엔티티 | 범위 | 암호화 키 | PG 역할 권한 |
|---|---|---|---|---|
| `app.proxy_value_map` | `E-80` | Run | `E-18` workspace 데이터 키 | `egress`(S,I,U,D), `retention`(s,D,M) |

---

## 4. CP-08 외부 연결 관리 (`core`)

### 4.1 Go 패키지 구조

```text
internal/roles/core/internal/connection/
  service.go                  # 연결 생성, 범위 변경, 재인증·MFA 검사(OD-28, OD-42, OD-81)
  oauth_flow.go               # delegated_auth OAuth 2.0 PKCE 상태 관리 및 CP-26 경유 토큰 교환/갱신
  apikey_flow.go              # api_key 검증 및 CP-07 저장(#14)
  disconnect.go               # 연결 해제 연쇄 처리기(OD-52, OD-71, CP-13/CP-34/CP-35 연동)
  store.go                    # CP-05 기반 E-13, E-22, E-23, E-114 저장소 (core DB 계정)
```

### 4.2 인터페이스 시그니처와 범위 선택 (`OD-28`, `OD-52`, `OD-71`)

```go
package connection

import (
	"context"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

type AuthMethod string

const (
	AuthDelegated AuthMethod = "delegated_auth"
	AuthAPIKey    AuthMethod = "api_key"
	// M2 예약: AuthBrowserSession = "browser_session"
)

type CreateConnectionInput struct {
	WorkspaceID   ids.WorkspaceID
	ActorID       ids.AccountID
	ServiceID     string     // 예: "mail_imap_smtp", "calendar_oauth", "github_api"
	Method        AuthMethod // M0는 delegated_auth, api_key만 허용
	ChosenScopes  []string   // 예: ["mail:read"] 또는 ["mail:read", "mail:send"] (OD-28)
	BoundHosts    []string   // CP-26 대리 주입 시 묶을 대상 호스트 목록
	SecretPayload []byte     // API 키 또는 OAuth 토큰 페이로드 (즉시 CP-07 #14로 전달 후 zeroize)
	ReauthToken   string     // 범위 확대·연결 변경 시 F-805 본인 재확인 증표
}

type UpdateScopesInput struct {
	WorkspaceID  ids.WorkspaceID
	ConnectionID ids.ConnectionID
	ActorID      ids.AccountID
	NewScopes    []string
	ReauthToken  string // 기존보다 범위가 넓어지면 필수(SR-04)
}

type DisconnectOptions struct {
	WorkspaceID         ids.WorkspaceID
	ConnectionID        ids.ConnectionID
	ActorID             ids.AccountID
	DeleteDerivedMemory *bool // nil이면 기본값 true (OD-52: 기본은 지우기)
}

type DisconnectReport struct {
	ConnectionRevoked       bool
	UpstreamRevokeAttempted bool
	SyncedDocsDeleted       int64 // 묻지 않고 즉시 삭제한 동기화 자료 수(OD-71)
	DerivedMemoriesDeleted  int64 // 사용자 선택(기본 true)에 따라 삭제한 기억 수(OD-52)
	DerivedSummariesDeleted int64
}

type Service interface {
	Create(ctx context.Context, in CreateConnectionInput) (ConnectionSummary, error)
	UpdateScopes(ctx context.Context, in UpdateScopesInput) (ConnectionSummary, error)
	RefreshToken(ctx context.Context, wsID ids.WorkspaceID, connID ids.ConnectionID) error
	Disconnect(ctx context.Context, opts DisconnectOptions) (DisconnectReport, error)
	SuspendByMFADisabled(ctx context.Context, accountID ids.AccountID) (int64, error) // OD-81
}
```

### 4.3 보안 규칙 및 연결 해제 연쇄 절차 (`OD-28`, `OD-52`, `OD-71`, `OD-81`)

1. **MFA 의무화 (`OD-42`, `OD-81`)**: 외부 계정을 연결하려는 구성원은 다중 인증(MFA)이 활성화되어 있어야 한다(개발자 미리보기 M0의 로컬 목 연결을 제외한 실제 외부 계정 연결). 연결 후 MFA를 해제하면 `SuspendByMFADisabled`가 해당 구성원이 만든 모든 연결을 즉시 중지(`status = "suspended_mfa"`)하고 `connection_stopped_mfa_disabled` 알림을 발송한다.
2. **연결 해제 4단계 연쇄 (`Disconnect`)**:
   - 1단계: `app.external_connection`(`E-13`) 상태를 `disconnecting`으로 표시하고, `CP-07`(`keys` #14)에 자격증명 폐기를 요청한다.
   - 2단계: `delegated_auth` 연결이면 `CP-26` 위임 요청으로 발급처 토큰 철회 엔드포인트를 호출한다(`DP-10`). 실패해도 로컬 폐기는 계속 진행하고 감사 로그에 남긴다.
   - 3단계(**묻지 않고 삭제**, `OD-71`): `CP-13` 삭제 조정자를 통해 `source_connection_id = connID`인 동기화 자료 문서(`E-109`), 자료 모음(`E-108`), 해당 색인 조각(`E-110`)을 즉시 물리 삭제하고 `D-94` 삭제 장부에 기록한다(`TH-21`).
   - 4단계(**기본값 지우기 확인**, `OD-52`, `OD-71`): UI는 해제 확인 대화상자에서 `"이 연결에서 만든 기억과 기억 색인도 함께 지울까요?"`를 기본 체크(`true`)로 표시한다. `DeleteDerivedMemory == true`이면 `CP-13`을 통해 `source_connection_ids @> ARRAY[connID]`인 기억(`E-106`), 이전 대화 요약(`E-107`), 기억 색인(`E-110`)을 물리 삭제하고 `D-94`에 기록한다.
   - 5단계: 감사 사건(`external_connection_disconnected`)을 `CP-10`에 남긴다.

### 4.4 소유 테이블과 PG 역할 (`CP-08`)

| 테이블 | 엔티티 | 범위 | 암호화 키 | PG 역할 권한 |
|---|---|---|---|---|
| `app.external_connection` | `E-13` | workspace | `E-18` workspace 데이터 키 | `core`(S,I,U,D), `retention`(s,D,M) |
| `app.work_environment` | `E-22` | workspace | `E-18` workspace 데이터 키 | `core`(S,I,U,D), `retention`(s,D,M) |
| `app.work_environment_archive` | `E-23` | workspace | `E-18` + `E-118`(`D-C3`) | `core`(S,I,U,D), `retention`(s,D,M) |
| `app.payment_limit_setting` | `E-114` | workspace | `E-18` workspace 데이터 키 | `core`(S,I,U,D), `retention`(s,D,M) |

---

## 5. CP-09 Model 연결 층 (`egress`)

### 5.1 Go 패키지 구조

```text
internal/contracts/egressproxy/
  models.go                   # InvokeModelRequest, StreamChunk, EmbedRequest, EmbedResponse (engine/core 호출용)

internal/roles/egress/internal/model/
  service.go                  # 4중 사전 검증(GP-3 증표, 해시, D-85, 시크릿) + 재시도 2회(F-309)
  proof_verifier.go           # Ed25519 GP-3 증표 검증 및 keysclient/egress #12 공개 키 캐시(OD-160)
  terms_store.go              # inst.model_provider_terms (E-21) 조회·저장(DP-27)
  adapter.go                  # ProviderAdapter 인터페이스 및 레지스트리
  adapter_openai.go           # OpenAI 호환 API 어댑터 (Chat Completions SSE + Embeddings)
  adapter_anthropic.go        # Anthropic 호환 API 어댑터 (Messages SSE)
  adapter_local_mock.go       # 무키(zero-key) 개발·통합 시험용 결정적 로컬 목 어댑터
```

### 5.2 인터페이스 시그니처 (`ADR-006`)

```go
package model

import (
	"context"
	"time"

	"github.com/0xmhha/duckduck/internal/lib/ids"
)

// VerdictProof는 guard(CP-23)가 Ed25519로 서명한 GP-3 판정 증표다(ADR-015).
type VerdictProof struct {
	ProofID          string    `json:"proof_id"`
	GuardPoint       string    `json:"guard_point"` // 반드시 "GP-3"
	WorkspaceID      string    `json:"workspace_id"`
	RunID            string    `json:"run_id"`
	KeyID            string    `json:"key_id"`
	Destination      string    `json:"destination"`       // "<provider>:<model>"
	CanonicalReqHash [32]byte  `json:"canonical_req_hash"` // jcs-nfc-sha256-v1(CanonicalModelPayload)
	MaxDataGrade     string    `json:"max_data_grade"`    // "D-C0"~"D-C3" (D-C4 불가)
	Decision         string    `json:"decision"`          // 반드시 "allow" 또는 "masked_allow"
	IssuedAt         time.Time `json:"issued_at"`
	ExpiresAt        time.Time `json:"expires_at"` // 발급 후 30초(OD-154 출발값)
	Signature        []byte    `json:"signature"`  // Ed25519 64바이트
}

type CanonicalModelPayload struct {
	Provider    string           `json:"provider"`
	Model       string           `json:"model"`
	Messages    []ModelMessage   `json:"messages"`
	Tools       []ModelToolDecl  `json:"tools,omitempty"`
	MaxTokens   int              `json:"max_tokens,omitempty"`
	Temperature *float64         `json:"temperature,omitempty"`
}

type InvokeRequest struct {
	WorkspaceID   ids.WorkspaceID
	RunID         ids.RunID
	SecretRefName string // CP-07 제공자 키 참조 (local_mock은 빈 문자열 허용)
	Payload       CanonicalModelPayload
	Proof         VerdictProof
}

type StreamChunk struct {
	DeltaText   string
	ToolCalls   []ModelToolCall
	FinishReason string
	Usage       *TokenUsage
}

type EmbedRequest struct {
	WorkspaceID   ids.WorkspaceID
	SecretRefName string
	Provider      string
	Model         string
	Texts         []string
	Proof         VerdictProof // OD-38: 임베딩도 GP-3 증표 필수
}

type EmbedResponse struct {
	Vectors [][]float32
	Usage   TokenUsage
}

// ProviderAdapter는 제공자별 API 형식 차이를 숨긴다.
type ProviderAdapter interface {
	ProviderKind() string // "openai_compat" | "anthropic_compat" | "local_mock"
	InvokeStream(ctx context.Context, endpoint string, apiKey []byte, payload CanonicalModelPayload, emit func(StreamChunk) error) error
	Embed(ctx context.Context, endpoint string, apiKey []byte, model string, texts []string) (EmbedResponse, error)
}
```

### 5.3 4중 사전 검증, 제공자 어댑터 및 장애 전환 (`ADR-006`, `DP-27`, `QA-15`)

`CP-09`는 어떤 요청도 외부(또는 로컬 목 어댑터)로 넘기기 전에 아래 네 관문을 순서대로 통과해야 한다.

1. **관문 1 (GP-3 증표 검증)**: `Proof.GuardPoint == "GP-3"`, `Proof.Decision ∈ {"allow", "masked_allow"}`, `now < Proof.ExpiresAt`를 확인한다. `Proof.KeyID`에 해당하는 공개 키를 메모리 캐시에서 찾고, 없으면 `keys` 요청 #12로 받아 `ed25519.Verify`를 수행한다(`OD-160`). 실패 시 즉시 `ERR_GP3_PROOF_INVALID`를 반환한다(`QA-02`, `QA-20`).
2. **관문 2 (정준 해시·목적지 대조)**: `internal/lib/canonicaljson`의 `HashV1(req.Payload)`(`jcs-nfc-sha256-v1`, `OD-165`)를 계산해 `Proof.CanonicalReqHash`와 상수 시간 비교하고, `fmt.Sprintf("%s:%s", req.Payload.Provider, req.Payload.Model) == Proof.Destination`을 검증한다. 본문이나 목적지가 1바이트라도 다르면 `ERR_GP3_HASH_MISMATCH`로 거부한다.
3. **관문 3 (`D-85` 제공자 보존 조건 확인, `DP-27`)**: `inst.model_provider_terms`(`E-21`)에서 해당 `provider` 레코드를 조회한다. 레코드가 없거나 `gradeRank(Proof.MaxDataGrade) > gradeRank(terms.AllowedGradeCap)`이면 `ERR_PROVIDER_TERMS_VIOLATION`으로 거부한다. `D-C4`는 어떤 제공자에게도 보낼 수 없다.
4. **관문 4 (제공자 키 단건 조회)**: `local_mock`이 아닌 경우 `CP-07`(`keys` #15)에서 제공자 API 키를 요청 직전에 받아 TLS 헤더에 싣고 `defer`로 즉시 zeroize한다(`QA-12`). TLS 연결은 반드시 시스템 루트 인증서 검증(`InsecureSkipVerify: false`)을 강제한다(`SR-27`, `TH-07`).

#### 3종 제공자 어댑터

- **`openai_compat`**: `POST /v1/chat/completions`(`stream: true`)과 `POST /v1/embeddings`를 구현한다. 도구 호출(`tool_calls`) 스트림 조각을 내부 `ModelToolCall`로 정규화한다.
- **`anthropic_compat`**: `POST /v1/messages`(`stream: true`, `anthropic-version` 헤더)를 구현한다. `tool_use` 블록을 내부 `ModelToolCall`로 정규화한다. 임베딩 미지원 제공자로 호출 시 `ERR_PROVIDER_UNSUPPORTED_EMBED`를 반환한다.
- **`local_mock`**: API 키 없이 M0 개발·데모·E2E 시험을 결정적으로 실행하는 내장 어댑터다. 입력 메시지 패턴에 따라 응답 텍스트, Tool 호출, 결정적 64차원 해시 임베딩 벡터를 생성한다. **중요 불변식**: `local_mock` 역시 관문 1(GP-3 증표), 관문 2(정준 해시), 관문 3(`D-85` 조건 기록, 설치 시 기본 `local_mock` 레코드 시드)을 100% 그대로 통과한다.

#### 재시도 2회와 대체 Model 장애 전환 (`F-309`, `QA-15`)

- **호출 시간 상한**: 요청당 120초(`context.WithTimeout`).
- **재시도(CP-09 내부)**: 네트워크 오류, HTTP `408`, `429`, `500`, `502`, `503`, `504`에 한해 최대 2회(지수 백오프 500ms -> 1500ms + 지터) 재시도한다. `400`, `401`, `403`, 증표 오류, `D-85` 오류는 재시도하지 않는다.
- **장애 전환(CP-21 주도)**: `CP-09`가 2회 재시도 후에도 실패(`ERR_PROVIDER_UNAVAILABLE` 또는 `ERR_PROVIDER_TIMEOUT`)를 반환하면, `CP-21`은 `model` Slot의 다음 우선순위 Model Block을 선택한다. **대체 Model로 넘어갈 때 `CP-21`은 새 목적지(`provider:model`)로 `guard` GP-3 판정을 반드시 다시 받아 새 증표로 `CP-09`를 호출한다(`QA-15`, 100% 재검증).** 가드가 막은(`block`) 요청은 대체 Model로 절대 넘기지 않는다(전환 0건).

### 5.4 소유 테이블과 PG 역할 (`CP-09`)

| 테이블 | 엔티티 | 범위 | 암호화 키 | PG 역할 권한 |
|---|---|---|---|---|
| `inst.model_provider_terms` | `E-21` | 설치본 | 평문(호스트 암호화) | `egress`(S,I,U,D) |

---

## 6. 실패 계약 요약 (Fail-Closed)

| 오류 코드 | 발생 CP | 조건 | 시스템 반응 |
|---|---|---|---|
| `ERR_ISOLATION_UNAVAILABLE` | `CP-25` | `E-83.status == no_isolation`에서 `container` 실행 요청 | 즉시 거부, `sandbox_unavailable_features_disabled` 알림 확인 |
| `ERR_SANDBOX_TIMEOUT` | `CP-25` | 프로파일 벽시계 시간 상한 초과 | 외부에서 컨테이너 `SIGKILL`·파기, `E-77.end_reason="timeout"` 기록 |
| `ERR_SANDBOX_SITE_BLOCKED` | `CP-25` | CAPTCHA·봇 차단·403/429 감지(`OD-126`) | 재시도·우회 없이 `site_blocked` 반환, Run `stopped` 처리 |
| `ERR_SANDBOX_BOMB_DETECTED` | `CP-25` | 압축비 100:1 또는 해제 크기 100 MiB 초과 | 격리 공간 즉시 파기, `E-78.verdict="rejected"` 기록 |
| `ERR_EGRESS_HOST_DENIED` | `CP-26` | 4중 허용 목록 교집합 미포함 | DNS 조회 전 즉시 거부 및 감사 기록 |
| `ERR_EGRESS_SSRF_BLOCKED` | `CP-26` | IP 리터럴, 사설 IP, 메타데이터 IP, DNS 리바인딩 | TCP 연결 전 즉시 거부, `QA-11` 감사 기록 |
| `ERR_SECRET_HOST_MISMATCH` | `CP-26` | 대리 Secret 대상 호스트 불일치 | 치환 없이 즉시 거부, 보안 차단 감사 사건 |
| `ERR_EGRESS_RATE_LIMITED` | `CP-26` | workspace 분당 600회 또는 호스트 50개 초과 | `429` 반환, 이상 폭주 시 `F-505` 연계 |
| `ERR_WEBHOOK_INVALID` | `CP-26` | HMAC 불일치, 1 MiB 초과, 타임스탬프 ±300초 이탈 | `{Valid: false, ReasonCode}`만 반환(비밀 미노출) |
| `ERR_MFA_REQUIRED` | `CP-08` | MFA 미활성 상태에서 외부 연결 시도(`OD-81`) | 연결 거부 및 MFA 설정 안내 |
| `ERR_GP3_PROOF_INVALID` | `CP-09` | GP-3 증표 누락·서명 오류·만료·해시 불일치 | 제공자 호출 0건, 즉시 거부(`QA-02`, `QA-20`) |
| `ERR_PROVIDER_TERMS_VIOLATION` | `CP-09` | `E-21` 미등록 또는 등급 상한 초과(`DP-27`) | 제공자 호출 0건, 즉시 거부 |

---

## 7. 요구사항·보안·품질 추적 표

| 항목 | 덮는 구성 요소 | 구현 메커니즘 |
|---|---|---|
| `QA-02` (가드 장애 시 닫힘) | `CP-09`, `CP-25`, `CP-26` | Ed25519 GP-3/GP-4 증표 검증 실패 및 GP-5 무응답 시 즉시 fail-closed |
| `QA-06` (대기 Run 자원 회수) | `CP-25` | 승인·차단 대기 전환 시 15분 내 격리 공간 파괴 |
| `QA-09` (격리 기동 p95 <= 2초) | `CP-25` | 경량 이미지 + `runsc` systrap 및 기동 자가 점검(`F-502`) |
| `QA-11` (6종 SSRF·유출 0건) | `CP-25`, `CP-26` | 프록시 단일 출구 + `SafeDialer` IP 고정 + 리다이렉트 재검증 |
| `QA-12` (Secret 누출 0건) | `CP-08`, `CP-09`, `CP-25`, `CP-26` | 대리 값 매핑(`E-80`) + `egress` 호스트 한정 주입 + 메모리 zeroize |
| `QA-15` (Model 재시도·장애 전환) | `CP-09` (+ `CP-21`) | 120초 제한 + 2회 재시도 + 전환 시 GP-3 100% 재검증 |
| `QA-16` (KVM 없는 Linux 설치) | `CP-25` | `runsc` systrap 기본 드라이버 + x86_64/arm64 멀티아키텍처 |
| `SR-16`, `SR-21`, `SR-22`, `SR-48`, `SR-63` | `CP-26` | 4중 허용 목록 교집합, 프록시 DNS, 6종 SSRF 차단, 대리 Secret, 속도 제한 |
| `SR-25`, `SR-26`, `SR-27` | `CP-09` | `D-85` 조건 검증, GP-3 증표 강제, TLS 인증서 검증 |
| `SR-45`~`SR-50`, `SR-67` | `CP-25` | 3단 드라이버 하드닝, 일회용 공간, 차단 무우회(`OD-126`), 비실행 반출 |
| `DP-08`, `DP-09`, `DP-10`, `DP-13`, `DP-27`, `DP-29` | `CP-08`, `CP-09`, `CP-25`, `CP-26` | `CP-07` 경유 시크릿 격리, 연결 해제 철회, 로그 마스킹, `D-85`, Run 종료 파기 |

---

## 8. 검증 시험 계획

1. **`TestSandboxThreeTierDrivers` (`OD-166`, `QA-09`, `SP-08`)**: Linux에서 `isolated`(`runsc`, p95 <= 2.0초), macOS/Rancher에서 `--sandbox-dev-runc`(`container_runc_dev`, p95 <= 1.5초), 런타임 부재 시 `no_isolation` 상태가 `E-83`에 정확히 기록되는지 검증한다. `no_isolation`에서 `plugin_run` 호출이 100% 거부되는지 확인한다.
2. **`TestWebReadSanitizeAndSiteBlock` (`F-520`, `OD-126`, `SR-67`)**: `<script>`, `display:none`, 제로 폭 문자, 숨은 지시가 모두 제거되는지 확인한다. 모의 HTTP 403/CAPTCHA 페이지에서 재시도 없이 `site_blocked`로 즉시 중단하고 Run이 `stopped`로 끝나는지 검증한다.
3. **`TestFileInspectBombAndMalware` (`F-530`, `OD-128`)**: 압축비 150:1 ZIP 폭탄과 위조 서명 `D-62` 묶음이 거부되고, 정상 서명 EICAR 테스트 문자열 파일이 격리 검사에서 차단되는지 검증한다.
4. **`TestEgressSixClassSSRF` (`QA-11`, `S-3`)**: (1) 비허용 도메인, (2) `http://93.184.216.34`, (3) `127.0.0.1`/`10.0.0.1`/`::1`, (4) `169.254.169.254`, (5) 1차 공개 IP -> 2차 `127.0.0.1` 반환 DNS 리바인딩 모의 서버, (6) 302 리다이렉트 -> `169.254.169.254`를 모두 시도해 통과 0건임을 확인한다.
5. **`TestSurrogateSecretHostBinding` (`QA-12`, `SR-48`)**: 허용된 호스트 A에 묶인 대리 토큰을 허용 목록 안의 다른 호스트 B로 송신할 때 `ERR_SECRET_HOST_MISMATCH`로 거부되고, 로그·격리 공간 환경 변수·파일에서 가짜 Secret 문자열 0건을 확인한다.
6. **`TestWebhookHMACVerifier` (`ADR-014` 결정 4)**: 정상 HMAC, 1비트 변조 서명, 1 MiB 초과 본문, 6분 지난 타임스탬프를 검증하고 응답 JSON과 로그에 비밀 원문 및 기대 MAC이 0건임을 확인한다.
7. **`TestDisconnectCascade` (`OD-52`, `OD-71`)**: 외부 연결 해제 시 동기화 문서(`E-109`)와 색인(`E-110`)이 묻지 않고 0건으로 삭제되고, 기본 옵션(`DeleteDerivedMemory=nil`)에서 파생 기억(`E-106`)까지 삭제되며 `D-94` 삭제 장부에 행이 남는지 확인한다.
8. **`TestModelGP3ProofAndFailover` (`QA-02`, `QA-15`, `QA-20`, `DP-27`)**: 증표 변조, 만료 증표, 1바이트 본문 변조, `E-21` 미등록 제공자 요청이 모두 호출 0건으로 차단되는지 확인한다. 주 모델 모의 서버가 503을 3회 반환할 때 2회 재시도 후 대체 모델로 전환되며, 전환 시 새 GP-3 증표가 100% 재발급되는지 검증한다.
