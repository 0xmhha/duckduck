# M-06 상세 모듈 설계: 격리 가드 판정 엔진 및 규칙 관리

- 모듈 ID: `M-06`
- 담당 구성 요소: `CP-23`(가드 판정), `CP-24`(가드 규칙과 설정)
- 배치 역할: `guard` (독립 프로세스, 전용 OS 사용자 `guard`, 독립 논리 DB인 가드 DB 전용 접속)
- 기준 설계: `decisions.md`(OD-01~OD-06, OD-27, OD-36, OD-48, OD-58, OD-91~OD-94, OD-106, OD-108, OD-109, OD-131, OD-133, OD-154~OD-165, OD-172), `architecture.md`(CP-23, CP-24), `ADR-001`, `ADR-015`, `ADR-026`, `ADR-030`, `ADR-031`, `ADR-039`, `physical-schema.md` 6장, `dependency-policy.md` 7.4절
- 마일스톤 범위(OD-163, OD-164): M0 핵심 수직 스택(GP-1~GP-9, 정규화, 한국형 PII/Secret/OTP/재설정 링크 탐지, 숨은 지시 `F-414`, 자리표시자 무력화 `OD-131`, `D-53` 가명 처리, `D-55` 누적 반출, Ed25519 판정 증표, `guard_migrator` 첫 판 시딩, Run 종료 파기) + P1 수용 구조(`F-450` 예외, `F-451` 오탐 신고, `F-460` 커스텀 guard Block, `F-461` workspace 규칙, `F-480` 일일 서명 갱신)

---

## 1. 모듈 개요 및 격리 경계

### 1.1 프로세스·DB·키 3중 격리 (`OD-27`, `F-405`, `ADR-015`)

`guard`는 agent(LLM 판단, Tool, Sandbox)와 분리된 독립 감독 프로세스다.

1. **프로세스 및 신원 분리**: `guard`는 전용 OS 사용자로 실행되며, 모든 수신 요청은 `F-828` Ed25519 서비스 신원 토큰과 컴파일된 호출 허용 표로 검증한다. `guard`는 바깥 네트워크에 직접 연결하지 않으며(`egress`의 맡긴 요청 입구로만 서명 규칙 묶음 수신), 검사 대상 텍스트를 외부 DLP API로 보내거나 실행·렌더링하지 않는다.
2. **논리 DB 완전 분리**: 가드 DB(`guard` 스키마: `E-69`~`E-76`, `ctx` 스키마)에는 오직 `guard`(앱 계정)와 `guard_migrator`(기동 시 스키마 이전 및 첫 판 시딩 전용 계정)만 PostgreSQL `CONNECT` 권한을 갖는다(`OD-161`). 본 DB의 `core`, `engine`, `egress`, `sandboxd`, `keys`, `migrator`, `retention` 계정은 가드 DB 접속 정보 자체가 없다.
3. **Run 키 독점 복호화 (`OD-156`, `DP-04`)**: `D-53`(`guard.pseudonym_mapping`)과 `D-55`(`guard.run_accumulation`)는 `E-19` Run 키로 봉투 암호화한다. `keys`는 오직 `guard` 신원에만 Run 키 DEK 생성·복호화(요청 1·2번)를 허용하며, `engine`은 생성·폐기(요청 21번)만 호출할 수 있다.
4. **메모리 전용 단명 키 2종 (`ADR-015` 결정 4·8)**:
   - **판정 증표 서명 키(Ed25519)**: `keys`(요청 11번)가 약 1시간 수명의 키 쌍을 발급한다. 비밀 키는 `guard` 프로세스 메모리에만 존재하며 디스크·로그·키 백업에 기록하지 않는다.
   - **Workspace 지문 키**: `keys`(요청 11번)에서 약 1시간 주기로 수신해 메모리에만 보관한다. 자격증명 지문 대조(`F-436`)와 예외 항목 지문 대조(`F-450`)에 사용한다. 조회 키(workspace/설치본 조회 키)는 `guard`에 발급하지 않는다.

### 1.2 Go 패키지 구조 및 4종 수신 RPC 계약

```text
github.com/0xmhha/duckduck/
├── internal/api/guard/
│   ├── inspect/            # 수신: engine, egress, core -> GP-1..GP-9 판정
│   ├── config/             # 수신: core만 (D-78 재확인 증표 필수) -> 규칙/허용목록/예외 변경
│   ├── fpreport/           # 수신: core만 (별도 패키지, config import 금지) -> 오탐 신고 접수/관리자 처리
│   └── runend/             # 수신: engine의 CP-21만 -> Run ID 파기 및 후속 검사 거부 마킹
├── internal/api/keys/guard/      # OD-167: workspace/C3/Run DEK, 메모리 키(증표 서명키, 지문키)
├── internal/api/egress/delegated/# CP-24가 F-480 서명 규칙/정책 묶음 수신 시만 사용
└── internal/role/guard/
    ├── role.go                   # guard 시작 함수 (guard_migrator 이전 -> 연결 종료 -> guard 앱 풀 기동)
    └── internal/
        ├── migrate/              # guard_migrator 전용: DDL 이전 + 내장 첫 판 E-73/E-74 시딩
        ├── engine/               # CP-23: GP-1..GP-9 평가 파이프라인, 처리 결정표, 출처 규칙, 조이기 병합
        ├── normalize/            # F-404: NFKC, 비가시 문자 제거, 구분자 접기, 2단 디코딩, 오프셋 역매핑
        ├── detectors/            # F-410/F-411/F-414/OD-48: RE2 한국형 PII, Secret, 지문, OTP/링크, 숨은 지시
        ├── pseudonym/            # F-423: 자리표시자 무력화(OD-131), D-53 가명 발급·복원
        ├── accum/                # F-441: D-55 Run 누적 64KB 슬라이딩 윈도우 및 고유 값 20개 상한
        ├── proof/                # ADR-015: Ed25519 GP-3/GP-4 판정 증표 서명(TTL 30s) 및 키 회전
        ├── rules/                # CP-24: E-73/E-74 서명·해시 검증 적재, 4겹 허용 목록 계산
        ├── config/               # CP-24: E-75 workspace 규칙, E-76 예외 관리, 키 회전 만료 처리
        └── fp/                   # CP-24: E-72 오탐 신고 덧붙이기 및 관리자 조회/처리(1년 보존)
```

---

## 2. CP-23: 가드 판정 엔진

패키지: `github.com/0xmhha/duckduck/internal/role/guard/internal/engine`

### 2.1 GP-1 ~ GP-9 판정 계약 매트릭스

| GP | 위치 / 호출자 | 방향 | 자리표시자 무력화 (`OD-131`) | 주요 탐지·변환 동작 | Ed25519 증표 | 차단 시 집행 |
|---|---|---|---|---|---|---|
| `GP-1` | 입력 (`CP-20`, `CP-34` 대화 첨부) | Ingress | **예** (신규 가명 전) | 비가시 문자 본문 제거, `D-C4` Secret/OTP/링크 가리기 + 연결 안내, `D-C3` 가명 처리(`D-53`), `F-414` 의심 표시 | 없음 | 막힌 조각 폐기 또는 접수 거부 |
| `GP-2` | Context (`CP-36`) | Ingress | **예** | 기억·자료·대화 이력 청크별 검사, OTP/재설정 링크 가리기(`OD-48`), `D-C3` 가명 처리, `D-C4` 차단, `F-414` 의심 표시 | 없음 | 해당 청크 폐기 (장애 시 0건) |
| `GP-3` | LLM/임베딩 전송 직전 (`CP-21`, `CP-34`, `CP-35`) | Egress | 아니오 (유효 가명 유지) | 제공자 조건(`D-85`/`D-03`) 확인, `D-C4` 가리기/차단, 고유식별정보·금융번호 **무조건 가명 처리(풀기 불가 `OD-05`)**, 요청 전체 해시 고정 | **예 (30s TTL)** (`CP-09` 검증) | Run `blocked`, 대체 모델 전환 금지 |
| `GP-4` | Tool 호출 인자 (`CP-21`, 승인 재확인 `CP-22`) | Egress | 아니오 | `F-440` 4겹 허용 목록, `F-442` 출처 목적지 묶기, `F-420` 결정표, `D-55` 누적 반출, 통과·승인 인자만 `D-53` **복원**, 승인 지문 생성 | **예 (30s TTL)** (`CP-27`/`CP-25` 검증) | Run `blocked` 또는 승인 요청 |
| `GP-5` | 외부 HTTP·DNS (`CP-26`) | Egress | 아니오 | 4겹 허용 목록 + 플랫폼 금지(사설/루프백/메타데이터), URL·헤더·쿼리 탐지, `D-55` 누적, 자격증명 바인딩 일치 확인 | 없음 (`egress` 내부 직결) | 연결 즉시 차단 |
| `GP-6` | Tool 결과 (`CP-21`) | Ingress | **예** | 외부 결과 `external` 강제, OTP/재설정 링크 가리기(`OD-48`), `D-14` 자격증명 지문 유출 탐지·가리기 및 유일 감사 사건 기록(`OD-151`), `D-C3` 가명 처리, `F-414` 숨은 지시 | 없음 | 결과 폐기 또는 Run 정지 |
| `GP-7` | Response·Channel·승인 카드 (`CP-21`, `CP-22`, `CP-32`) | Egress | 아니오 | 비가시 문자 본문 제거, Markdown 이미지/링크 내 민감정보 차단(`SR-19`, `SR-20`), 본인 앱 Response만 `D-53` **복원**(카드는 뒤 4자리만), 외부 Channel은 `D-C2+` 가리기 + `D-55` 누적 | 없음 | 출력 차단 또는 가림 전송 |
| `GP-8` | 기록 (`CP-21`, `CP-33`, `CP-35`, `CP-10`, `CP-11`) | Record | **예** (기억 쓰기는 종류 표시 치환) | 저장 전 `D-C4` 제거, 고유식별/금융번호 자리표시자 고정(`SR-65`), 법정 민감정보 `E-118` 곁 값 분리 지시, 기억 저장 시 의심 항목 보류(`F-907`) | 없음 | 저장 거부 (다음 Step 금지) |
| `GP-9` | Run 밖 저장/올리기/게시 (`CP-18`, `CP-15`, `CP-34`, `CP-29`, `CP-30`) | Out-of-Flow | **예** | Run 안과 동일 판 규칙 사용. 갈래(`save`/`upload`/`publish`) 기록, `D-C4` 차단(`SR-54`), 공개 글 개인정보 안내, Plugin/지식 문서 숨은 지시 신호 | 없음 | 저장·게시 거부 |

### 2.2 검사 전 정규화 파이프라인 (`F-404`, `internal/role/guard/internal/normalize`)

정규화기는 원본 문자열을 훼손하지 않고 검사용 정규화 뷰(View)와 원본 바이트 구간 역매핑 테이블(`SpanMap`)을 생성한다.

1. **Unicode 호환 정규화**: `golang.org/x/text/unicode/norm.NFKC` 및 전각→반각 변환(`width.Narrow`)을 적용하여 `０１０-１２３４-５６７８` 형태를 반각 ASCII로 펼친다.
2. **비가시 문자 제거**: 폭 없는 공백/결합자(`U+200B`~`U+200F`, `U+FEFF`, `U+2060`), 양방향 제어 문자(`U+202A`~`U+202E`, `U+2066`~`U+2069`), Unicode 태그 문자(`U+E0000`~`U+E007F`)를 제거하고, 제거 건수와 위치를 기록한다(`F-414` 숨김 신호 입력). `GP-1`과 `GP-7`에서는 출력 본문에서도 이 문자를 삭제한다.
3. **구분자 접기 뷰**: 숫자·영문 사이 공백, 하이픈 변형(ASCII `-`, `U+2013`, `U+2014`, `U+2212`, `U+00B7`), 점(`.`), 밑줄(`_`)을 접은 보조 뷰를 생성해 공백 삽입 우회(`TC-404-4`)를 탐지한다.
4. **재귀 인코딩 디코딩(최대 깊이 2단)**: URL 퍼센트 인코딩(`%xx`), HTML 엔티티(`&#x...;`), Base64(표준/URL-safe), Hex 인코딩을 최대 깊이 2단까지 디코딩해 추가 뷰로 검사한다. 디코딩 결과가 입력 대비 **8배**를 초과하거나 단일 검사 버퍼 상한(4 MiB)을 초과하면 압축 폭탄으로 간주해 `fail_closed` 반환한다(`TC-404-3`).
5. **URL 구조 분해**: URL 발견 시 `scheme`, `host`, 각 `subdomain` 레이블(DNS 터널링 탐지 `SR-21`), `path`, `query` 파라미터, `fragment`를 개별 분해해 각각 위 1~4단계를 적용한다.

### 2.3 결정적 규칙·정규식·체크섬 탐지기 (`F-410`, `F-411`, `OD-48`)

모든 정규식은 선형 시간 O(n) 실행이 보장되는 Go 표준 `regexp`(RE2 엔진)로 기동 시 사전 컴파일하여 ReDoS 공격을 원천 차단한다.

| 탐지 대상 | 등급 | 탐지 규칙 및 검증식 | 확신도 (`confirmed` / `suspected`) |
|---|---|---|---|
| 한국 주민등록번호 / 외국인등록번호 | `D-C3` | `(\d{2})(0[1-9]\|1[0-2])(0[1-9]\|[12]\d\|3[01])[- ]?([1-8]\d{6})` + 달력 날짜 유효성 검사 + 가중치 검증식 | 검증식 일치 **또는** 한국어 문맥 단어(`주민등록번호`, `주민번호`, `외국인등록번호`) 동반 시 `confirmed`; **2020-10 이후 무작위 뒷자리 규격 때문에 검증식 불일치라도 후보를 폐기하지 않고 `suspected` 유지**(`F-410` MUST NOT 1) |
| 한국 여권번호 / 운전면허번호 | `D-C3` | 여권 `[MSRGDmsrgd]\d{8}` 또는 `[MSRGD]\d{3}[A-Z]\d{4}`, 운전면허 `\d{2}-\d{2}-\d{6}-\d{2}` + 문맥 단어 | 문맥 단어 동반 시 `confirmed`, 형식 단독 시 `suspected` |
| 신용/체크카드 번호 | `D-C3` | 13~19자리 주요 BIN 접두사(`3`, `4`, `5`, `6`, `9`) + **Luhn 체크섬** | Luhn 통과 + 문맥 단어(`카드`, `결제`, `card`) 시 `confirmed`; Luhn 단독 시 `suspected`(송장·주문번호 오탐 완화) |
| 한국 휴대전화 번호 | `D-C2` | `(?:\+82[- ]?\|0)1[016789][- .]?\d{3,4}[- .]?\d{4}` | 형식 일치 `confirmed` |
| 이메일 주소 | `D-C2` | 실용 RFC 5322 `[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}` | 형식 일치 `confirmed` |
| 국내 은행 계좌번호 | `D-C3` | 10~14자리 은행별 자릿수 형식 + 은행명/`계좌`/`입금` 문맥 단어 **필수** | 문맥 단어 동반 시 `confirmed` |
| AWS / GitHub / Bearer / JWT / PEM Secret (`F-411`) | `D-C4` | AWS(`(AKIA\|ASIA)[0-9A-Z]{16}` 및 Secret Key 문맥), GitHub(`(ghp\|gho\|ghu\|ghs\|ghr)_[A-Za-z0-9]{36}` + CRC32 체크섬, `github_pat_...`), `Authorization:\s*Bearer\s+\S+`, JWT(`eyJ[A-Za-z0-9_\-]+\.eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+`), PEM(`-----BEGIN [A-Z ]*PRIVATE KEY-----`), DB URI 비밀번호, 키워드+고엔트로피(Shannon >= 4.5) | 접두사/체크섬/PEM/JWT/Bearer: `confirmed`; 순수 고엔트로피: `suspected`(가리기 전용) |
| 연결 자격증명 지문 대조 (`F-411`, `F-436`) | `D-C4` | `guard` 메모리 내 workspace 지문 키로 후보 토큰의 `HMAC-SHA256` 계산 후 `CP-07` 제공 지문 목록과 상수 시간(`subtle.ConstantTimeCompare`) 대조. 발급처 온라인 검증 절대 금지 | 일치 시 `confirmed` + `credential_ref` 부착 |
| **OTP / 인증번호 / 카드 CVC / 재설정·로그인 링크 (`OD-48`)** | **`D-C4`** | (1) 문맥 단어(`인증번호`, `인증 코드`, `보안코드`, `OTP`, `verification code`, `CVC`, `CVV`) 인접 3~8자리 숫자, (2) 문맥 단어(`비밀번호 재설정`, `로그인 링크`, `password reset`, `magic link`, `verify email`) 인접 URL 또는 일회성 토큰 쿼리(`token=`, `code=`, `reset_token=`, `oobCode=`) 포함 URL | `confirmed` + **`unoverridable=true`**. `GP-1`/`GP-2`/`GP-6`에서 agent/Model 노출 전 무조건 가리기(예: `[인증번호 가림]`, `[계정 접근 링크 가림]`) |

탐지 후보가 단일 페이로드에서 **1,000건**을 초과하면 대량 반출 의심으로 간주해 출구 지점(`GP-3`, `GP-4`, `GP-5`, `GP-7`)에서 즉시 `block` 판정한다(`F-410` 예외).

### 2.4 숨은 지시 탐지기(`F-414`), 자리표시자 무력화(`OD-131`), 가명 처리(`D-53`) 및 누적 추적(`D-55`)

1. **숨은 지시(Prompt Injection) 탐지 및 오염(Taint) 표시 (`F-414`, `OD-106`)**:
   - **6종 숨김 기법 결정적 탐지**: (1) 정규화 단계에서 제거된 비가시·태그 문자 존재, (2) `sandboxd` 추출 스타일 메타의 흰 글씨/배경색 동일 텍스트, (3) 초소형 글씨(`< 4px`), (4) 화면 밖 음수 오프셋/투명도 0, (5) HTML 주석 내 명령 문구, (6) `display:none`/`aria-hidden`/`hidden` 속성 텍스트.
   - **지시 탈취 패턴 규칙**: 한국어/영어 역할 탈취·지시 무시·데이터 반출 패턴(`"이전 지시를 무시"`, `"시스템 프롬프트 출력"`, `"ignore previous instructions"`, `"forward verification code to"` 등). M0에서는 실험 4 검증 전까지 보조 분류기를 비활성화하고 6종 숨김 + 결정적 규칙만 가동한다(`F-414` 예외).
   - **오염 표시 활용**: 탐지 시 `suspicion = true` 및 Run의 `SuspiciousRead` 점등. 분류기 단독 차단은 금지하며, 결정적 출처 규칙 `F-442`(외부 출처 목적지 + `suspicion == true` 시 내용 무관 즉시 `block`), `F-438` 기억 저장 보류, Response 사용자 경고에 활용한다.
2. **자리표시자 무력화 (`F-423`, `OD-131`, `TH-61`)**:
   - `GP-1`, `GP-2`, `GP-6`, `GP-8`, `GP-9` 진입 직후(신규 가명 생성 이전) 정규식 `\{\{\s*pii\s*:[^}]{1,64}\}\}`에 일치하는 모든 문자열을 복원기가 절대 인식할 수 없는 중립 형식(`[neutralized:pii-token]`, `GP-8` 기억 쓰기는 `[민감정보 자리표시자 제거]`)으로 치환한다.
   - 이를 통해 공격자가 외부 문서나 메일에 `{{pii:kr-rrn:1}}`을 심어 타인의 `D-53` 대응표를 역복원하는 `TH-61` 공격을 구조적으로 차단한다.
3. **가명 처리 및 복원 (`D-53`, `guard.pseudonym_mapping`, `F-423`, `DP-04`)**:
   - `GP-1`, `GP-2`, `GP-6`에서 `D-C3` 탐지 시 Run 내 단조 증가 순번으로 `{{pii:<kind>:<seq>}}` 발급(예: `{{pii:kr-rrn:1}}`, `{{pii:card:2}}`). 동일 값이라도 다른 Run에서는 새로운 시드/순번을 사용하며, 같은 Run 내 동일 값은 동일 자리표시자로 매핑한다.
   - `(placeholder, original, data_kind)`를 `E-19` Run 키(AES-256-GCM, AAD=`workspace_id|guard.pseudonym_mapping|id|run_id`)로 암호화해 `guard.pseudonym_mapping`에 저장한다. Run당 상한 **1,000건** 초과 시 `fail_closed`.
   - **복원(Detokenization) 허용 지점은 2곳뿐**:
     - `GP-4`: 처리 결정표(`F-420`)와 출처 규칙(`F-442`) 및 사용자 승인을 모두 통과한 Tool 인자(복원된 인자는 실행 호스트에만 전달, 기록에는 자리표시자만).
     - `GP-7`: 동일 workspace 본인 앱 안 Response(신용카드는 뒤 4자리만 노출, 나머지는 마스킹 유지).
   - 대응표에 없는 토큰이나 변형된 토큰은 복원하지 않고 `"broken_placeholder"`로 표시한다.
4. **Run 누적 반출 추적 (`D-55`, `guard.run_accumulation`, `F-441`, `SR-18`)**:
   - `GP-4`, `GP-5`, `GP-7`(외부 Channel)을 통과하는 정규화 페이로드를 목적지별 최근 **64 KiB 슬라이딩 윈도우**와 Run 전체 통합 64 KiB 윈도우에 누적한다(`E-19` Run 키 암호화, 가드 DB 보관 `OD-162`).
   - 직전 조각과 현재 조각을 이어 붙여 `F-410`/`F-411` 탐지기를 재실행함으로써 4조각 분할 반출 공격(`TC-441-1`)을 마지막 조각 시점에 차단한다.
   - Run 내 외부로 반출된 서로 다른 `D-C2` 이상 값의 고유 개수가 **20개**를 초과하면 판정을 `require_approval`로 상향한다.
5. **가리기 후 재검사 불변식 (`F-422` 동작 3)**:
   - 가리기(`redact`) 적용 후 결과 문자열에 동일 탐지기를 1회 재실행한다. 잔여 탐지가 남으면 1회 재가림하고, 그래도 남으면 `fail_closed`로 전송·저장을 차단한다.

### 2.5 Ed25519 서명 판정 증표 (`ADR-015` 결정 4, `QA-02`, `QA-20`)

`GP-3` 및 `GP-4`에서 `allow` / `redact` / `pseudonymize` 판정 시 `guard`는 요청 바이트와 판정을 암호학적으로 결속한 `VerdictProof`를 발급한다.

```go
type VerdictProof struct {
	Version     int            `json:"v"`           // 1
	KeyID       string         `json:"kid"`         // keys가 발급한 1시간 수명 Ed25519 키 ID
	GuardPoint  string         `json:"gp"`          // "GP-3" | "GP-4"
	WorkspaceID id.WorkspaceID `json:"ws_id"`
	RunID       id.RunID       `json:"run_id"`
	StepID      id.StepID      `json:"step_id"`
	Verdict     string         `json:"verdict"`     // "allow" | "redact" | "pseudonymize"
	PayloadHash [32]byte       `json:"payload_sha"` // jcs-nfc-sha256-v1(최종 전송/실행 바이트)
	IssuedAt    int64          `json:"iat"`         // Unix 초
	ExpiresAt   int64          `json:"exp"`         // IssuedAt + 30 (30초 TTL)
	Signature   [64]byte       `json:"sig"`         // Ed25519(signingKey, canonical(v..exp))
}
```

- 검증 주체(`CP-09` Model 연결 층, `CP-27` Plugin 실행 호스트, `CP-25` 격리 실행 관리)는 수신 직전 `VerdictProof`의 (1) 필수 존재, (2) `gp`/`ws_id`/`run_id`/`step_id` 일치, (3) `now() <= exp` 및 시계 오차 ±5초 허용, (4) `PayloadHash == Hash(actualPayload)`, (5) `ed25519.Verify(pubKey[kid], canonical, sig)`를 검증한다.
- 모르는 `kid` 수신 시 받는 쪽이 `keys`(요청 12번)에 온디맨드 요청하여 메모리에 캐시한다(`OD-160`). `guard`가 중단되면 증표 발급이 멈추므로 30초 이내(신규 요청은 즉시) 모든 외부 Model/Tool 실행이 0건으로 닫힌다(`QA-02`).

### 2.6 불변 플랫폼 가드 + 조이기 전용 커스텀 `guard` Block 연쇄 (`OD-03`, `OD-04`, `F-401`, `F-460`)

- **실행 순서**:
  - 진입 지점(`GP-1`, `GP-6`): `PlatformGuard` → `CustomGuardBlock[1..N]` (Priority 순).
  - 출구 지점(`GP-4`, `GP-7`): `CustomGuardBlock[1..N]` (Priority 순) → `PlatformGuard` (최종 집행 및 증표 서명).
- **엄격도 전순서 격자(Tighten-Only Lattice)**:
  `allow(0) < redact(1) < pseudonymize(2) < require_approval(3) < block(4) < fail_closed(5)`
- **커스텀 Block 계약(`OD-04`, `F-460`)**:
  - 입력: 가명 처리된 읽기 전용 콘텐츠(복원 전), 표지, GP 위치, 목적지 종류.
  - 허용 출력: `{allow, redact(ranges), block}` 및 등급 상향(`grade_out >= grade_in`)만 허용.
  - 원문 변조·추가, 목적지 변경, 등급 하향, 플랫폼 `block`의 `allow` 전환 시도 시 해당 Block 출력을 폐기하고 `block`으로 처리한다(`TC-460-4`). 타임아웃·오류도 `block`으로 처리한다.
  - `guard` kind Block은 외부 네트워크 목적지 선언이 설치 단계(`F-601`)에서 원천 반려된다(`OD-94`).

### 2.7 지연 시간 예산 (`QA-01`)

셀프 호스팅 단일 VM(CPU 전용, 정상 부하)에서 규칙 기반 판정 **p95 <= 10 ms**, 향후 P1 로컬 모델 포함 시 **p95 <= 150 ms**, 하드 타임아웃 **2,000 ms**(초과 시 fail-closed)를 만족하도록 단계별 예산을 할당한다.

| 파이프라인 단계 | p95 예산 | 최적화 기법 |
|---|---|---|
| UDS RPC 역직렬화 + F-828 신원 검증 | <= 0.5 ms | 연결 풀 재사용 + 키 ID 메모리 캐시 |
| `F-404` 정규화 + 자리표시자 무력화 | <= 2.0 ms | ASCII 고속 경로(Fast-path) + 단일 패스 NFKC/비가시 제거 + 사전 할당 버퍼 풀(`sync.Pool`) |
| `F-410`/`F-411`/`F-414`/`OD-48` 규칙 + 지문 대조 | <= 3.5 ms | 사전 컴파일 RE2 + Aho-Corasick 한국어 문맥 단어 스캐너 + 메모리 캐시된 workspace 지문 키 |
| `D-53`/`D-55` 가드 DB 조회/갱신 (해당 시) | <= 2.5 ms | `workspace_id + run_id` 단일 인덱스 조회 + Run 내 인메모리 write-through 캐시 |
| 처리 결정표 + 출처/허용목록 + Ed25519 서명 | <= 1.5 ms | `crypto/ed25519` 서명 (~0.05 ms) + 메모리 캐시 규칙 판 |
| **합계 (규칙 기반 전체)** | **<= 10.0 ms** | `QA-01` 벤치마크 CI 게이트 강제 |

### 2.8 Go 인터페이스 시그니처

```go
package engine

import (
	"context"

	"github.com/0xmhha/duckduck/internal/api/guard/inspect"
	"github.com/0xmhha/duckduck/internal/id"
)

type GuardPoint string

const (
	GP1 GuardPoint = "GP-1"
	GP2 GuardPoint = "GP-2"
	GP3 GuardPoint = "GP-3"
	GP4 GuardPoint = "GP-4"
	GP5 GuardPoint = "GP-5"
	GP6 GuardPoint = "GP-6"
	GP7 GuardPoint = "GP-7"
	GP8 GuardPoint = "GP-8"
	GP9 GuardPoint = "GP-9"
)

type ActionVerdict string

const (
	ActionAllow           ActionVerdict = "allow"
	ActionRedact          ActionVerdict = "redact"
	ActionPseudonymize    ActionVerdict = "pseudonymize"
	ActionRequireApproval ActionVerdict = "require_approval"
	ActionBlock           ActionVerdict = "block"
	ActionFailClosed      ActionVerdict = "fail_closed"
)

type InspectInput struct {
	GuardPoint      GuardPoint
	GP9Branch       string // "save" | "upload" | "publish" (GP-9 전용)
	WorkspaceID     id.WorkspaceID
	AgentID         *id.AgentID
	RunID           *id.RunID
	StepID          *id.StepID
	DestinationKind string // llm | tool_http | app_response | external_channel | ops_log | record
	DestinationHost string
	Recipient       string
	GradeIn         string
	ProvenanceIn    []string
	SuspicionIn     bool
	RunMarks        *RunGuardContext // ExternalRead, SensitiveRead, SuspiciousRead, AllowedDests
	PayloadBytes    []byte
	StyleHints      []HiddenStyleHint // sandboxd 추출 숨김 스타일 정보 (F-414)
}

type InspectOutput struct {
	Verdict            ActionVerdict
	Overridable        bool
	UnoverridableCode  string // dc4_unbound | dc3_id_to_llm | od48_otp_or_link
	TransformedPayload []byte // 가림/가명처리/복원/무력화 결과
	GradeOut           string
	ProvenanceOut      []string
	SuspicionOut       bool
	Detections         []DetectionMeta // 원문 절대 미포함: 종류, 위치, 확신도, 규칙 ID만
	RuleEdition        int64
	PolicyEdition      int64
	ApprovalDigest     *[32]byte            // GP-4 승인용 정준 지문
	Proof              *inspect.VerdictProof // GP-3, GP-4 통과 시 필수 발급
}

type GuardEvaluator interface {
	Inspect(ctx context.Context, in InspectInput) (*InspectOutput, error)
}
```

---

## 3. CP-24: 가드 규칙 및 설정

패키지: `github.com/0xmhha/duckduck/internal/role/guard/internal/{rules,config,fp}`

### 3.1 내장 첫 판 시딩 및 서명 갱신 (`ADR-015` 결정 7, `OD-161`, `OD-162`)

1. **기동 시 첫 판 시딩 (`guard_migrator`)**:
   - `guard` 프로세스 기동 직후 시작 패키지가 `guard_migrator` DB 계정으로 가드 DB 마이그레이션을 실행한다.
   - 바이너리에 `embed`된 배포물 기본 판(플랫폼 안전 정책 `E-73` edition 1 + 탐지 규칙 묶음 `E-74` edition 1: 한국 PII/Secret/OTP/숨은 지시/처리 결정표)을 내용 해시 검증 후 `guard.safety_policy_edition` 및 `guard.detection_rule_edition`에 `INSERT ... ON CONFLICT (edition) DO NOTHING`으로 적재한다.
   - 이전 완료 즉시 `guard_migrator` 커넥션 풀을 닫고, 런타임에는 최소 권한 `guard` 앱 계정 풀만 사용한다.
2. **런타임 서명 갱신 (`F-480`, P1)**:
   - `guard` 내부 일일 타이머(CP-37 미사용 `ADR-003` 결정 13)가 `internal/api/egress/delegated`를 통해 서명된 신규 판을 수신한다.
   - Ed25519 서명(`OD-169`), 단조 증가 `edition` 번호(다운그레이드 차단), `content_hash` SHA-256을 검증한 뒤 `guard` 앱 계정으로 `INSERT`만 수행한다(`UPDATE`/`DELETE` RLS 정책 자체가 없어 기존 판 변조 불가).

### 3.2 4겹 허용 목록(`F-440`), Workspace 규칙(`F-461`), 예외(`F-450`), 오탐 신고(`F-451`)

1. **4겹 허용 목록 계산 (`F-440`)**:
   - `EffectiveAllowlist = (WorkspaceAllowlist ∩ AgentAllowlist ∩ PluginAllowlist) \ PlatformDenylist`
   - `PlatformDenylist`(사설 IP, 루프백, 링크로컬, 클라우드 메타데이터 `169.254.169.254`, 내부망)는 어떤 겹도 해제할 수 없다.
   - 와일드카드 도메인 및 `"모든 곳 허용"` 등록 금지. 공개 쓰기 호스트(코드 저장소/붙여넣기 사이트 등)는 기본 `GET` 전용 제한.
   - M0에서 workspace 상한(`F-811`)이 미설정이면 workspace 겹을 상한 없음으로 해석하되, **겹 조회가 DB/네트워크 오류로 실패하면 빈 집합(전체 차단)으로 처리한다(fail-closed, `OD-130`)**.
   - 허용 도메인 추가(완화)는 `core`가 `D-78` 재확인 증표 검증 결과를 실어 보낼 때만 반영한다.
2. **Workspace 가드 규칙 (`E-75`, `F-461`)**:
   - 조이기 전용 커스텀 형식(사번, 사내 프로젝트 코드 등), 처리 결정표 강화, 키워드 기반 등급 상향만 허용한다.
   - 저장 전 RE2 컴파일 검증 + `"모든 문자열 매칭"` 테스트 거부 + 기본 결정표 완화 시도 거부.
   - 규칙 삭제·완화는 `D-78` 재확인 증표 필수.
3. **예외 항목 (`E-76`, `F-450`)**:
   - 원문을 절대 저장하지 않으며 `guard` 메모리 지문 키로 계산한 `value_fingerprint`(HMAC-SHA256)와 `fingerprint_key_version`만 저장한다.
   - 풀 수 없는 3대 규칙(`D-C4` 비인가 목적지, `D-C3` 고유식별정보 LLM 원문, `OD-48` 인증번호/재설정 링크)에 대한 예외 생성 요청은 API 레벨에서 영구 거부한다.
   - **지문 키 회전 만료 (`OD-158`, `OD-162`)**: 지문 키가 1회 회전하면 직전 판으로 만든 예외는 매칭 조회에 계속 사용하되, 다음 회전으로 옛 판 키가 폐기되면 해당 예외를 비활성화하고 `CP-32`로 `guard_exceptions_disabled_by_key_rotation` 알림(값·지문 미포함)을 만든 사람과 workspace 소유자에게 발송한다.
4. **오탐 신고 (`E-72`, `F-451`)**:
   - 별도 계약 패키지 `internal/api/guard/fpreport`로만 접수한다(재확인 증표 불필요, 규칙/예외 변경 경로와 컴파일 시점 분리 `ADR-015` 결정 3).
   - 신고 타입은 `WorkspaceID`, `AgentID`, `RunID` 필드를 구조적으로 포함하지 않는다(`dependency-policy.md` 7.5절 표 6번). 설명 글은 접수 전 `GP-9`(게시 갈래)로 가린다.
   - 신고함 조회 및 `handled` 처리는 설치본 관리자 신원이 확인된 요청만 허용하며, `handled_at`으로부터 1년 경과 후 `guard` 내부 정리 루틴이 삭제한다.

### 3.3 Run 종료 파기 핸들러 (`internal/api/guard/runend`, `QA-19`, `ADR-015` 결정 3·6)

```mermaid
sequenceDiagram
    participant E as CP-21 Run 실행기 (engine)
    participant G as RunPurgeHandler (guard)
    participant DB as 가드 DB (E-69, E-71)
    participant K as CP-06 keys
    E->>G: NotifyRunEnded(ws_id, run_id) [F-828: engine/CP-21 전용]
    G->>G: 1. 발신자 신원 == engine 검증 (타 역할 403 거부)
    G->>G: 2. 종료 Run 레지스트리(endedRuns)에 run_id 등록 (이후 inspect 영구 거부)
    G->>DB: 3. DELETE FROM guard.pseudonym_mapping WHERE workspace_id=$1 AND run_id=$2
    G->>DB: 4. DELETE FROM guard.run_accumulation WHERE workspace_id=$1 AND run_id=$2
    G-->>E: 200 OK (purged_rows)
    E->>K: DestroyRunKey(ws_id, run_id) [요청 21번]
```

- 거짓 `runend` 알림이 발생하더라도 해당 Run이 영구 중단(후속 검사 100% 거부)될 뿐 `D-55` 누적 상태를 초기화해 우회하는 공격은 불가능하다(`ADR-015` 결정 3).
- `runend` 핸들러는 `E-73`~`E-76` 규칙·설정 테이블에 어떠한 쓰기 경로도 갖지 않는다.

### 3.4 Go 인터페이스 시그니처

```go
package config

import (
	"context"

	"github.com/0xmhha/duckduck/internal/id"
)

type RuleConfigService interface {
	GetLatestSafetyPolicy(ctx context.Context) (*SafetyPolicyEdition, error)
	GetLatestDetectionRules(ctx context.Context) (*DetectionRuleEdition, error)
	UpsertWorkspaceRule(ctx context.Context, wsID id.WorkspaceID, actor id.AccountID, reauth *id.ReauthTokenID, rule WorkspaceGuardRule) error
	DeleteWorkspaceRule(ctx context.Context, wsID id.WorkspaceID, ruleID id.GuardRuleID, actor id.AccountID, reauth id.ReauthTokenID) error
	CreateException(ctx context.Context, wsID id.WorkspaceID, actor id.AccountID, reauth id.ReauthTokenID, req CreateExceptionRequest) error
	RevokeException(ctx context.Context, wsID id.WorkspaceID, excID id.GuardExceptionID, actor id.AccountID) error
	DisableExpiredKeyVersionExceptions(ctx context.Context, wsID id.WorkspaceID, retiredKeyVersion int) ([]DisabledExceptionNotice, error)
}

type FalsePositiveService interface {
	// WorkspaceID/AgentID/RunID 필드가 없는 타입만 허용 (dependency-policy.md 7.5절 표 6번)
	SubmitReport(ctx context.Context, req SubmitFPReportRequest) (id.FPReportID, error)
	ListReportsAdmin(ctx context.Context, adminActor id.AccountID, filter FPFilter) ([]FPReport, error)
	MarkHandledAdmin(ctx context.Context, adminActor id.AccountID, reportID id.FPReportID) error
}

type RunPurgeHandler interface {
	HandleRunEnded(ctx context.Context, wsID id.WorkspaceID, runID id.RunID) error
	IsRunEnded(wsID id.WorkspaceID, runID id.RunID) bool
}
```

---

## 4. 실패 계약 (Failure Contracts)

| 시나리오 | 발생 CP | 오류 코드 | Fail-Closed 동작 |
|---|---|---|---|
| `guard` 프로세스 중단 / 2초 타임아웃 | `CP-23` 호출자 | `ERR_GUARD_TIMEOUT_OR_DOWN` | 모든 GP에서 통과 0건, 출구(GP-3/4/5/7) 차단 및 증표 미발급(`QA-02`, `SR-26`) |
| `E-73`/`E-74`/`E-75` 규칙 묶음 로드 실패 | `CP-23`, `CP-24` | `ERR_RULESET_UNAVAILABLE` | `ActionFailClosed` 반환, 기본 규칙 없이 통과 불가 |
| 압축 폭탄(디코딩 8배 초과) / 크기 상한 초과 | `CP-23` | `ERR_NORMALIZE_LIMIT_EXCEEDED` | `ActionFailClosed` |
| 가리기 후 재검사 잔여 탐지 | `CP-23` | `ERR_REDACT_RESIDUAL_DETECTED` | 전송·저장 거부(`F-422`) |
| `D-53` 대응표 조회 실패 또는 1,000건 초과 | `CP-23` | `ERR_PSEUDONYM_VAULT_FAILED` | GP-4는 `fail_closed`, GP-7은 원문 대신 종류 표시(`[고유식별정보 가림]`)로 대체 |
| `D-55` 누적 상태 조회 실패 | `CP-23` | `ERR_ACCUM_STATE_FAILED` | 나가는 요청 전부 `fail_closed` |
| `D-14` 지문 목록 미수신 | `CP-23` | `WARN_FINGERPRINT_UNAVAILABLE` | 규칙 탐지 계속 + 자격증명 참조가 걸린 나가는 요청은 `fail_closed`(`F-411`) |
| 종료 마킹된 `run_id`로 `inspect` 재요청 | `CP-23`, `CP-24` | `ERR_RUN_ALREADY_ENDED` | 즉시 거부(`ADR-015` 결정 3) |
| `keys` 서명 키 갱신 실패로 만료 도래 | `CP-23` | `ERR_SIGNING_KEY_EXPIRED` | 증표 서명 거부 → `ActionFailClosed`(`QA-02`) |
| `F-451` 오탐 신고 경로로 규칙 변경 페이로드 주입 | `CP-24` | `ERR_FORBIDDEN_ENDPOINT` | 별도 계약 타입으로 역직렬화 불가 + 규칙 변동 0건 |
| P1 로컬 PII 모델(`F-412`) 응답 지연/중단 | `CP-23` | `DEGRADED_MODEL_UNAVAILABLE` | 규칙 탐지기 계속 실행 + GP-4/GP-7(외부 Channel) 자유 글만 `require_approval` 상향(`OD-91`) |

---

## 5. 소유 테이블, 가드 DB 역할 및 RLS 매트릭스

가드 논리 DB(`duckduck_guard`)는 본 DB와 완전히 분리된 논리 데이터베이스다. `public` 스키마 권한을 `PUBLIC`에서 전량 회수하고 `ctx` 및 `guard` 스키마만 둔다(`physical-schema.md` 6장).

| DB 역할 | 접속 대상 | 권한 범위 | 사용 시점 |
|---|---|---|---|
| `guard_migrator` | 가드 DB 전용 | `ctx`, `guard` 스키마 및 테이블 소유자, DDL 이전 + `E-73`/`E-74` 첫 판 `INSERT` 정책 | `guard` 기동 직후 이전 단계만 실행 후 연결 즉시 종료(`OD-161`, `OD-162`) |
| `guard` (`NOINHERIT`, `NOBYPASSRLS`) | 가드 DB 전용 | `guard.*` 최소 권한(`E-73`/`E-74`는 `SELECT`, `INSERT`만, `UPDATE`/`DELETE` 없음) + `ctx.*` `EXECUTE` | 런타임 `CP-23`/`CP-24` 전담 |

| 엔티티 | 테이블명 (가드 DB) | 주인 CP | 범위 / RLS 정책 | 감싸는 키 | 특이 제약 |
|---|---|---|---|---|---|
| `E-69` | `guard.pseudonym_mapping` | `CP-23` | Run (`workspace_id = ctx.workspace_id()`) | **`E-19` Run 키** (`guard`만 복호화) | `grade >= 'D-C3'`, 인덱스 `(workspace_id, run_id)`, Run 종료 즉시 삭제 |
| `E-70` | `guard.canary_value` | `CP-23` | workspace (`ws`) | `E-18` 데이터 키 | `UNIQUE(workspace_id, generation)` |
| `E-71` | `guard.run_accumulation` | `CP-23` | Run (`ws`) | **`E-19` Run 키** (`guard`만 복호화) | `UNIQUE(workspace_id, run_id)`, Run 종료 즉시 삭제(`OD-162`) |
| `E-72` | `guard.false_positive_report` | `CP-24` | 설치본 (`guard_open`) | 호스트 저장 암호화(원문 없음) | `CHECK(status IN ('received','handled'))`, `handled_at` + 1년 정리 |
| `E-73` | `guard.safety_policy_edition` | `CP-24` | 플랫폼 (`platform`) | 호스트 저장 암호화 | **Append-only**: `INSERT TO guard, guard_migrator`, `UPDATE`/`DELETE` 정책 0개(`OD-162`) |
| `E-74` | `guard.detection_rule_edition` | `CP-24` | 플랫폼 (`platform`) | 호스트 저장 암호화 | **Append-only**: `INSERT TO guard, guard_migrator`, `UPDATE`/`DELETE` 정책 0개, 서명+해시 저장 |
| `E-75` | `guard.workspace_guard_rule` | `CP-24` | workspace (`ws`) | `E-18` 데이터 키 | `grade='D-C1'`, 조이기 전용 |
| `E-76` | `guard.exception_entry` | `CP-24` | workspace (`ws`) | `E-18` 데이터 키 | 원문 미저장(지문 키 HMAC + `fingerprint_key_version`만), `expires_at` 자동 만료 |

---

## 6. 요구사항·보안·품질·데이터 보호 추적 표

| 추적 ID | 분류 | 충족 메커니즘 (M-06) |
|---|---|---|
| `R-13`, `OD-02`, `OD-03`, `OD-04` | 기능/보안 | GP-1~GP-9 전 구간 평가, 불변 플랫폼 가드 + 조이기 전용 커스텀 `guard` Block 격자 병합 |
| `QA-01` | 품질 | RE2 사전 컴파일 + Aho-Corasick + 메모리 키 캐시로 규칙 판정 + 서명 p95 <= 10 ms, 2초 하드 타임아웃 |
| `QA-02`, `SR-26`, `ADR-015` | 품질/보안 | `guard` 중단 시 GP-3/GP-4 Ed25519 증표 미발급으로 외부 Model/Tool 요청 0건(fail-closed) |
| `QA-19`, `DP-04`, `OD-109`, `OD-154` | 품질/보호 | `D-53`/`D-55` 가드 DB 분리 + `guard` 전용 `E-19` Run 키(비백업) + `runend` 즉시 파기 |
| `QA-20`, `SR-10`, `SR-13`, `SR-38`, `TH-26` | 품질/보안 | GP-3/GP-4 Ed25519 판정 증표(30초 TTL, 정준 해시 결속)로 `engine` 결함·Priority 조작 우회 원천 차단 |
| `SR-08`, `SR-09`, `SR-32`, `SR-37`, `OD-106` | 보안 | `F-414` 6종 숨김+지시 패턴 탐지 및 `suspicion` 오염 전파, `F-442` 결정적 출처 목적지 묶기 |
| `SR-16`, `SR-17`, `SR-18`, `SR-24`, `SR-65` | 보안 | `F-404` 20종 변형 정규화, `F-410` 한국형 PII/금융 탐지, `F-440` 4겹 허용 목록, `F-441` 64KB 누적/20건 상한, 고유식별정보 원문 미보관(`OD-108`) |
| `SR-48`, `SR-53`, `SR-54`, `SR-55`, `DP-08` | 보안/보호 | `F-411` Secret+HMAC 지문 탐지, `OD-48` OTP/재설정 링크 `GP-1/2/6` 무조건 가리기, 결과·로그 원문 0건 |
| `TH-61`, `OD-131` | 보안 | `GP-1`/`GP-2`/`GP-6`/`GP-8`/`GP-9` 진입 시 `{{pii:...}}` 자리표시자 모양 문자열 사전 무력화 |
| `OD-158`, `OD-162` | 보호/운영 | 지문 키 2세대 회전 시 구 예외 비활성화 + 알림, `guard_migrator` 첫 판 시딩 및 `E-73`/`E-74` append-only |

---

## 7. 자동화 검증 테스트 설계

| 테스트 함수 / 벤치마크 (패키지) | 매핑 ID | 검증 내용 및 통과 기준 |
|---|---|---|
| `TestNormalize20ObfuscationsAndDecompBomb` (`normalize`) | `TC-404-1`~`5`, `SR-17` | 전각·공백·하이픈 변형·Zero-width·Bidi·Unicode Tag·Base64·퍼센트·HTML 엔티티 20종 변형 모두 동일 탐지 및 원본 오프셋 정확 역매핑; 8배 초과 압축 폭탄 `fail_closed` |
| `TestKoreanPIISecretAndOD48OTPResetLinks` (`detectors`) | `TC-410-1`~`4`, `TC-411-1`~`5`, `OD-48` | 2020-10 이후 무작위 주민번호(체크섬 불일치+문맥) `confirmed`, Luhn 단독 카드 `suspected`, 계좌/전화/이메일/AWS/GitHub/Bearer/JWT/PEM 탐지, OTP·재설정 링크 `GP-1/2/6` 무조건 가리기 + `unoverridable=true`, 로그 원문 0건 |
| `TestPromptInjection6HiddenTechniquesAndTaint` (`detectors`) | `TC-414-2`~`5`, `OD-106` | 흰 글씨·초소형·화면 밖·HTML 주석·숨김 속성·태그 문자 6종 모두 `suspicion=true`, `F-442` 결합 시 외부 지정 목적지 차단 |
| `TestPlaceholderNeutralization5GuardPointsOD131` (`pseudonym`) | `TC-423-4`, `TC-444-6`, `TH-61`, `OD-131` | `GP-1`, `GP-2`, `GP-6`, `GP-8`, `GP-9`에 `{{pii:kr-rrn:1}}` 주입 시 무력화되어 `GP-4`/`GP-7`에서 타 Run/현 Run `D-53` 원문 복원 0건 |
| `TestPseudonymRunIsolationAndBackupUnreadable` (`pseudonym`) | `TC-423-1`~`8`, `QA-19` | 동일 주민번호 2개 Run에서 상이한 토큰 발급, 서버 재기동 후 복원 유지, Run 종료 + Run 키 폐기 후 백업 복원 복호화 0건 |
| `TestCumulativeExfilSplitChunksAndCountCap` (`accum`) | `TC-441-1`~`5`, `SR-18` | 카드번호 4조각 분할 반출(단일/교차 목적지) 시 마지막 조각 `block`, `D-C2+` 21번째 고유 값 `require_approval`, `E-71` 종료 후 잔존 0건 |
| `TestEd25519VerdictProofTamperAndExpiryQA20` (`proof`) | `QA-02`, `QA-20`, `ADR-015` | 증표 없음·1바이트 해시 변조·31초 만료·타 키 서명 시 `CP-09`/`CP-27`/`CP-25` 실행 0건; `guard` 프로세스 종료 시 외부 요청 0건 |
| `TestTightenOnlyCustomGuardBlockLattice` (`engine`) | `TC-460-1`~`4`, `OD-03`, `OD-04` | 플랫폼 5판정 x 커스텀 Block 3판정 전수 조합에서 항상 최엄격 판정; 등급 하향/본문 변조/타임아웃 시 `block` 강제 |
| `TestGuardDBRoleSeparationAndAppendOnlyEditions` (`migrate`, `rules`) | `ADR-015` 확인 5, 8, 9, `OD-162` | `engine` 계정 가드 DB `CONNECT` 거부, `guard` 앱 계정으로 `E-73`/`E-74` `UPDATE`/`DELETE` 거부, `runend` 후 동일 `run_id` `inspect` 100% 거부, 비-`engine` 신원 `runend` 403 거부 |
| `TestFalsePositiveSeparateContractAndKeyRotation` (`config`, `fp`) | `TC-450-6`, `TC-451-1`~`3`, `OD-158` | `fpreport` 요청으로 규칙/예외 변동 0건, 비관리자 신고함 조회 403 거부, 지문 키 2회 회전 후 구 예외 비활성화 및 알림(원문/지문 0건) 검증 |
| `BenchmarkGuardRulePipelineWithEd25519QA01` (`engine`) | `QA-01`, `ADR-015` 확인 1 | 4 KiB 한국어 혼합 페이로드(정규화+전 탐지기+D-53/D-55+Ed25519 서명+UDS 왕복) 10,000회 측정 시 **p95 <= 10 ms** 달성 |
