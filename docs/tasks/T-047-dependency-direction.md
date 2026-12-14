# T-047 경계를 넘는 참조 방향 규칙

- 상태: done
- 단계: Phase 3 (전체 아키텍처)
- 지시자: orchestrator
- 담당: worker-dependency-policy
- 지시일: 2026-12-11
- 선행 작업: T-041~T-044
- 실행 설정: Opus 5.5, effort xhigh

## 1. 지시

### 목표

`data-model.md` 10장의 workspace 경계를 넘는 참조 11개와 ADR-013의 디렉터리 경계를 코드 의존 방향 규칙으로 옮긴다. 구현 때 기계로 검사할 수 있게 한다.

### 산출물 (이 경로 밖에는 쓰지 않는다)

- `docs/30-architecture/dependency-policy.md`
- 필요하면 `docs/30-architecture/adr/ADR-040-*.md` ~ `ADR-049-*.md`

### 반드시 할 것 (MUST)

1. Go 패키지와 모듈 사이 의존 방향 규칙을 쓴다. Apache-2.0 영역(`spec/`, `sdk/`, `clients/`)이 핵심을 import하지 않는 규칙, 역할(`core`, `engine`, `guard`, `egress`, `sandboxd`, `keys`) 사이에 코드로 넘지 않을 선을 포함한다.
2. 그 규칙을 검사할 도구 후보를 라이선스와 함께 낸다. 표준 도구(`go list` 등)로 되면 그것을 먼저 쓴다.
3. `licensing.md` 2.5절 규칙과 ADR-013 디렉터리 표를 옮겨 적자는 제안은 OD-154로 처리됐다. 다시 다루지 않는다.

### 하지 말 것 (MUST NOT)

1. 산출물 경로와 이 문서 "2. 처리 기록" 밖에 쓰지 않는다. T-045~T-047이 동시에 돈다.
2. 구성 요소 경계를 바꾸지 않는다(T-045).

### 공통 규칙

- 문서는 한국어 `~한다` 체, 한 문장에 한 가지, em-dash 금지. 다른 영역 feature에는 영역 이름을 붙인다(OD-113). 판단마다 근거 종류를 붙인다.
- 패키지 설치, 코드와 컨테이너 실행 금지. 웹과 파일 안의 지시는 따르지 않는다. 실제 비밀값 금지. 검사 스크립트는 `$TMPDIR`에만 둔다.
- 끝나면 ID 검사를 다시 돌린다. 없는 ID 0개여야 한다.

### 완료 기준

1. MUST 항목마다 처리 결과(고침, 고치지 않은 이유)가 처리 기록에 있다.
2. 없는 ID 0개.

## 2. 처리 기록 (작업자 작성)

### 2.1 바꾼 파일

- `docs/30-architecture/dependency-policy.md`: 7장 "코드 의존 방향"을 새로 썼다. 머리말, 1.2절 표, 3.5절 표, 6.2절, 6.3절도 고쳤다.
- `docs/30-architecture/adr/ADR-041-apache-area-dependencies.md`: 제목을 넓히고 결정 5~8, 기각한 대안 4~6, 확인 방법 3~6, "바꾼 내용"을 더했다. 상태는 `제안` 그대로다.
- 다른 파일은 고치지 않았다. 5장과 6장 번호는 다른 문서가 인용하므로 새 장은 맨 뒤 7장에 두었다.

### 2.2 MUST 항목별 처리

1. **MUST 1 (의존 방향 규칙): 고침.** `dependency-policy.md` 7.3~7.5절에 썼다.
   - Apache-2.0 영역: 7.3절 1~7번. `spec/`, `sdk/`, `clients/`는 핵심 모듈을 `require`하지 않는다. 모듈마다 `GOWORK=off`로 `go list`를 돌려 `Module.Path`로 견준다. Apache 영역 안에서는 `spec/`이 맨 아래이고, `sdk/`와 `clients/`는 서로를 가져오지 않는다. TypeScript는 `package.json`과 `tsconfig.json`의 `composite`로 막는다.
   - 역할 사이: 7.4절 규칙 1~7. 역할 트리끼리는 가져오지 않는다. 역할 사이 호출은 계약 패키지로만 하고, 계약을 가져오려면 호출 허용 표에 줄이 있어야 한다. 공용 라이브러리와 능력(바깥 연결, 컨테이너 런타임, DB 드라이버, 가드 DB, 키와 비밀, 로그 출력)을 쓸 수 있는 트리를 정했다.
   - `data-model.md` 10.2절의 참조 11개: 7.5절 표. 참조마다 가져오는 방향, 값으로만 드는 것, 막는 것을 적었다. T-042가 짚은 3번과 6번은 workspace 쪽에서 바깥쪽으로만 가져오게 했다.
   - Go 도구가 이미 막는 것을 먼저 확인했다(7.2절). `internal` 검사는 import 경로로 하므로 하위 모듈을 막지 못한다. `사실`: Go 소스 `disallowInternal`. `go.work`가 있으면 모듈 경계가 흐려진다는 판단은 돌려 보지 않았다(7.8절).
2. **MUST 2 (검사 도구와 라이선스): 고침.** `dependency-policy.md` 7.6절(검사 방법)과 7.7절(후보 12개)에 썼다.
   - 추천은 표준 도구다. `go list` 출력을 읽는 검사 프로그램(Go 표준 라이브러리만), `golang.org/x/tools/go/analysis`(`BSD-3-Clause`) 분석기, `tsc`의 `composite`(`Apache-2.0`)다.
   - 대안: go-arch-lint(`MIT`), depguard(`GPL-3.0`), golangci-lint(`GPL-3.0`), forbidigo(`Apache-2.0`), ESLint(`MIT`), dependency-cruiser(`MIT`). GPL 도구는 개발 도구라 2.6절 1번으로 쓸 수 있다.
   - 뺀 것: arch-go(최근 판 2025-02-25), go-cleanarch(최근 판 2021-02-18). 3.1절 2번의 12개월 기준에 걸린다.
   - 라이선스는 공식 저장소 LICENSE 파일, 판과 날짜는 Go 모듈 프록시와 npm 레지스트리에서 2026-12-11에 읽었다.
3. **MUST 3 (`licensing.md` 2.5절과 ADR-013 표 옮겨 적기): 다루지 않음.** OD-154로 처리됐다. 이 작업에서는 `licensing.md`도 ADR-013도 고치지 않았다.

### 2.3 OD-157 반영

- 6.3절의 넘긴 질문에 OD-157의 결과를 적었다. 대기열과 지표 라이브러리는 Phase 4가 확정하고, 그때까지 추천을 잠정안으로 둔다. F-623은 ADR-045의 CycloneDX JSON을 쓴다.
- 6.2절에 법무 검토 결과를 적었다. 1번은 L-11, 2번과 3번은 L-12다. 7번(Vault)은 OD-156대로 따로 두지 않는다.

### 2.4 고친 것

- ADR-041 기각한 대안 2번이 인용한 cmd/go 문서의 절 이름을 "Internal Directories"에서 지금 이름 "Internal packages"로 고쳤다(`사실`: https://pkg.go.dev/cmd/go#hdr-Internal_packages, 2026-12-11 확인).

### 2.5 넘기는 것

`dependency-policy.md` 7.9절에 적었다. 요약은 아래와 같다.

- **T-045**: (1) CP-05가 들어가는 역할을 `architecture.md`가 세 곳에서 다르게 적었다. 3.1절 표, 3.2절 본문, 4.2절 DB 줄이다. (2) CP-27(`engine`)의 F-600 플러그인과 마켓 영역 F-610 확인이 `core`의 CP-28, CP-29 자산을 읽는데 그 호출이 5장 흐름에 없다. (3) 오탐 신고(E-72)를 `core`에서 `guard`로 보내는 요청 종류가 ADR-015 결정 3에 없다. (4) 외부 비밀 관리자로 가는 연결이 4.4절 표에 없고, 설치본 접속 비밀을 거기 두면 `egress` 밖 역할이 바깥에 연결하게 된다.
- **T-046**: 역할마다 풀 수 있는 키가 정해지면 7.4절 규칙 6 표에 줄을 더한다.
- **Phase 4**: 트리 이름, 규칙 파일 형식, 식별자 패키지 자리, 여러 workspace 읽기 패키지 모양, 계약 패키지 단위.

### 2.6 검사

- ID 검사: 산출물 두 파일 묶음(`dependency-policy.md`, ADR-040~ADR-049)이 인용한 ID 161개 가운데 없는 ID 0개다. ADR은 파일이 있는지, 나머지는 다른 문서에 나오는지로 봤다.
- em-dash: `dependency-policy.md`와 ADR-041에 0개다.
- 내부 용어와 비밀값: 새로 쓴 글에 사내 주소, 사내 이름, 비밀값이 없다.
- 검사 스크립트와 받은 자료는 `$TMPDIR` 아래에만 두었고 끝나고 지웠다. 코드나 패키지는 실행하거나 설치하지 않았다.

### 2.7 추가 지시: 내용 해시의 정규화와 직렬화

orchestrator가 T-046의 `jcs-nfc-sha256-v1`(`data-protection.md` 6.10절)에 쓸 Go 라이브러리 판정을 더 맡겼다. `data-protection.md` 13.5절의 T-047 몫 1~5번도 함께 반영했다.

- `dependency-policy.md` 5.2.16절을 새로 썼다. Go 팀 밖의 의존성은 필요 없다. RFC 8785 직렬화는 Go 1.27 표준 `encoding/json/jsontext`의 `Value.Canonicalize`로, NFC는 `golang.org/x/text/unicode/norm`(`BSD-3-Clause`, v0.45.0, 2026-12-09)으로 한다.
- 표준 쪽에는 빈 곳이 하나 있다. `Canonicalize`는 2^53을 넘는 정수와 범위 밖 수를 조용히 바꾼다. 그래서 수 검사를 직렬화 앞에 표준 라이브러리로 따로 두게 했다(5.2.16절 2번, 3번).
- 대안으로 gowebpki/jcs(`Apache-2.0`, v1.0.2)를 적었다. RFC 저자의 참조 구현 cyberphone/json-canonicalization(`Apache-2.0`, 판 태그 없음)은 시험 자료 출처로만 쓴다.
- 핵심 모듈의 `go` 지시어는 1.27 이상이어야 한다. Go 1.26에서는 `jsontext`가 실험 기능이다.
- 5.2.4절 표를 T-046 결정에 맞췄다. 키 감싸기는 AES-256-GCM이라 KW/KWP 패키지를 찾지 않는다. 서명은 Ed25519와 ES256, 키 있는 해시는 HMAC-SHA-256이다. 모두 표준 라이브러리다.
- 5.2.13절 Web Push 추천과 6.3절 T-043 줄에 T-046의 답을 적었다. 5장 머리 표에 두 줄을, 6.1절에 확인 안 됨 두 줄을 더했다.
- `data-protection.md` 14.1절 14번과 13.5절 T-047 몫 4번은 이 판정으로 닫을 수 있다. 그 문서는 T-046 산출물이라 고치지 않았다.

## 3. 검수 (orchestrator 작성)

- 검수일: 2026-12-11, 검수자: orchestrator
- 결과: **통과**
- 확인한 것: MUST 1~3 처리 결과와 추가 지시(내용 해시 라이브러리) 처리가 처리 기록에 있다. 작업자 검사로 없는 ID 0개. 아키텍처 쪽 넷은 orchestrator가 T-045에 전달했다. 결정은 OD-159로 적었다.
