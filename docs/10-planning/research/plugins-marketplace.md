# 플러그인 구조와 마켓플레이스 조사

- 작업: T-008
- 작성: worker-plugin
- 작성일: 2026-12-11
- 근거 요구사항: R-03, R-07, R-08, R-11, R-12, R-13, R-14, R-16
- 상태: Phase 1 조사 결과 (초안)

이 문서는 Block을 Plugin으로 붙이고 떼는 방법을 조사한다. 같은 Slot에서 Priority가 무슨 뜻인지 정리한다. Marketplace에서 Plugin을 검증하고 평가하는 방법도 조사한다.

사실 문장 끝의 `[번호]`는 13장 출처 목록의 번호다. 출처는 모두 2026-12-11에 확인했다. 출처 없이 내린 판단에는 `의견`을 붙인다. 확인한 사실에서 끌어낸 판단에는 `사실 기반 의견`을 붙인다.

---

## 0. 요약

- **실행 방식**: Plugin 내용물을 세 갈래로 나누는 방식을 추천한다. 코드가 없는 선언형, 플랫폼이 Sandbox에서 실행하는 코드형, 외부 서버에 연결하는 원격 연결형이다. 코드형은 MCP로 말하고, 격리는 플랫폼이 강제한다. WebAssembly 컴포넌트는 2단계로 둔다. (11장)
- **manifest**: DuckDuck이 자체로 정의한다. MCP의 `server.json`은 코드형 Plugin의 실행 정보로만 담는다. 권한은 "선언하지 않으면 없음"이 기본이다. (3장)
- **Priority의 뜻**: Slot마다 다르다. Guard Slot은 모두 실행하고 하나라도 막으면 막는다. Model Slot은 하나만 쓰고 나머지는 장애 때 대체할 순번이다. (9장)
- **충돌 규칙**: 첫 줄은 "거부가 허용을 이긴다"이다. 플랫폼이 기본으로 두는 Guard는 사용자가 순서를 바꿀 수 없다. (9장)
- **신뢰 장치**: 이름공간 소유를 확인하고, 서명과 출처 증명을 보고, 등록 전에 검사하고, 실행할 때 권한을 강제하고, 문제가 생기면 즉시 회수한다. 모두 다섯 겹이다. (5~7장)
- **평가**: 실제로 설치해서 실행한 사람만 남긴다. 마켓이 직접 잰 지표를 평가 옆에 함께 보인다. (8장)

---

## 1. 조사 범위와 가정

가정:

- DuckDuck은 SaaS로 운영한다(R-16). Plugin 코드는 사용자 장비가 아니라 플랫폼 서버에서 실행한다고 가정한다. 자체 호스팅과 로컬 실행은 이 문서에서 다루지 않는다.
- Block kind는 용어집 초안의 8종을 따른다. `trigger`, `knowledge`, `model`, `skill`, `policy`, `tool`, `guard`, `channel`이다.
- Data class 등급 이름은 T-002가 정한다. 이 문서는 등급 이름 자리에 `<Data class>`를 쓴다.
- 격리 런타임(gVisor, Firecracker 등)끼리의 비교는 T-006이 맡는다. 이 문서는 Plugin 쪽에서 필요한 조건만 적는다.

DuckDuck이 바꿀 수 있는 것은 manifest 형식, 실행 방식, 검증 절차, 평가 규칙이다. 외부 Plugin author가 올리는 코드와 원격 서버가 실제로 하는 일은 관찰만 할 수 있다.

---

## 2. Plugin 실행 방식 비교

### 방식별로 확인한 사실

**플랫폼 프로세스 안에서 실행 (in-process)**

- VS Code 확장은 Extension Host에서 실행된다. 문서는 "Extension Host는 VS Code와 같은 권한을 가진다"고 적는다[13].
- 확장은 파일을 읽고 쓰고, 네트워크에 접속하고, 외부 프로세스를 실행할 수 있다[13].
- 이 방식에서 Plugin은 플랫폼과 같은 권한을 쓴다. Plugin 하나가 다른 Workspace의 데이터에 닿을 수 있다. (사실 기반 의견: [13])

**별도 프로세스 (자체 RPC)**

- HashiCorp go-plugin은 Plugin을 하위 프로세스로 띄우고 RPC로 통신한다[47].
- Plugin이 멈춰도 호스트는 멈추지 않는다[47]. gRPC를 쓰면 어떤 언어로든 Plugin을 쓸 수 있다[47].
- 체크섬 검증과 TLS는 선택 사항이다[47]. 이 문서는 Plugin을 sandbox에 가두는지 말하지 않는다[47].
- 운영체제 프로세스는 실행한 사용자의 권한을 물려받는다[41]. 프로세스를 나누기만 해서는 권한이 줄지 않는다.

**MCP 서버, stdio**

- 클라이언트가 MCP 서버를 하위 프로세스로 띄운다. 둘은 표준 입출력으로 줄 단위 JSON-RPC 메시지를 주고받는다[3].
- MCP 공식 안내서는 "stdio 전송은 sandbox가 아니다"라고 적는다[5].
- 클라이언트와 stdio 서버는 같은 신뢰 영역에 있다. 격리는 호스트 애플리케이션이 책임진다[5].
- 설정한 서버들은 같은 모델 문맥을 공유한다. 그래서 악성 서버 하나가 다른 서버의 tool 사용에 영향을 줄 수 있다[5].

**MCP 서버, Streamable HTTP**

- 서버는 독립 프로세스로 돈다. 클라이언트는 메시지마다 HTTP POST를 보낸다[4].
- 2026-07-28 판에서는 protocol 수준의 세션이 없어졌다[4].
- 서버는 `Origin` 헤더를 반드시 검사해야 한다(MUST). 로컬에서는 localhost에만 묶어야 하고(SHOULD), 모든 연결에 인증을 둬야 한다(SHOULD)[4].
- 안내서는 원격 서버가 사용자 장비에서 코드를 실행하지 않는다고 적는다[5]. 대신 tool 인자로 보낸 데이터는 서버 운영자에게 넘어간다. (사실 기반 의견: [4]의 메시지 흐름)

**WebAssembly 컴포넌트**

- WASI 모듈과 컴포넌트는 바깥에 접근하지 못한 채 시작한다. 호스트가 명시적으로 허락한 일만 한다[41].
- 파일 시스템 import가 없는 컴포넌트는 파일을 읽을 수 없다. 네트워크 import가 없으면 소켓을 열 수 없다[41].
- 컴포넌트는 import를 호출하고 export를 호출받는 방식으로만 바깥과 주고받는다. 인터페이스는 WIT로 적는다[39].
- 컴포넌트 도구가 문서화된 언어는 C/C++, C#, Dart, Go, JavaScript, Python, Rust, MoonBit이다. 언어마다 지원 수준이 다르다[40].
- Wasmtime은 SpiderMonkey.wasm의 인스턴스 생성 시간을 약 2밀리초에서 5마이크로초로 줄였다고 밝혔다[42]. 네이티브와 견준 실행 성능 수치는 그 글에 없다[42].
- Extism manifest의 `allowed_hosts`는 빈 목록이면 아무 호스트도 허락하지 않는다. `null`이면 모든 호스트를 허락한다[38]. 기본값을 잘못 두면 열려 버릴 수 있다.
- Microsoft Wassette는 WebAssembly 컴포넌트를 MCP tool로 노출하는 런타임이다[43]. 권한은 기본 거부이고, 네트워크 접근은 도메인마다 사용자 승인을 받는다[43].

**컨테이너**

- MCP 안내서는 제3자 서버를 컨테이너 안에서, 필요한 볼륨만 연결해 돌리라고 권한다[5].
- 안내서는 컨테이너가 뚫리지 않는 경계는 아니라고 적는다. 다만 환경 변수, 파일, 키체인에 대한 기본 접근을 없앤다[5].
- Docker MCP Toolkit은 MCP tool을 자기 컨테이너에서 실행하고 CPU 1개, 메모리 2GB로 제한한다[44]. 기본으로 호스트 파일 시스템에 접근하지 못한다[44].
- 컨테이너 이미지를 digest로 고정하면 의존성 전체가 고정된다[5].

### 같은 기준으로 비교

표의 등급은 위 사실에서 끌어낸 판단이다(사실 기반 의견). 성능은 직접 재지 않았다.

| 방식 | 격리 강도 | 작성 언어의 자유 | 성능 | 배포 난이도 (author 기준) |
|---|---|---|---|---|
| 플랫폼 프로세스 안 | 없음. 플랫폼 권한을 그대로 씀[13] | 플랫폼 언어에 묶임 | 가장 빠름. 함수 호출 수준 | 쉬움 |
| 별도 프로세스 (자체 RPC) | 약함. 장애는 나뉘지만 권한은 그대로[41][47] | 자유[47] | 프로세스끼리 통신하는 비용 | 보통. 플랫폼 전용 계약을 배워야 함 |
| MCP stdio | 약함. 그 자체로는 sandbox가 아님[5] | 자유 | 프로세스 시작과 JSON 변환 비용 | 쉬움. 기존 MCP 서버를 다시 씀 |
| MCP Streamable HTTP (외부 운영) | 플랫폼과는 네트워크로 나뉨. 데이터는 운영자에게 감[4][5] | 자유 | 네트워크 왕복 비용 | 쉬움. author가 서버를 운영 |
| WebAssembly 컴포넌트 | 강함. 기본 거부, import로만 접근[41] | 제한적. 언어마다 지원 수준이 다름[40] | 인스턴스 생성이 매우 빠름[42] | 어려움. 새 도구 사슬이 필요 |
| 컨테이너 (+gVisor 등) | 강함. 설정에 따라 달라짐[5][44] | 자유 | 시작 비용이 가장 큼 (확인 안 됨, T-006) | 보통. OCI 이미지로 배포 |

### 비교에서 나온 관찰

- MCP는 인터페이스이지 격리 수단이 아니다. MCP 서버를 컨테이너나 WebAssembly 안에서 돌릴 수 있다[5][43]. 그래서 "어떤 계약으로 말하는가"와 "어디에 가두는가"를 따로 정해야 한다. (사실 기반 의견)
- 설정에 적은 허용 목록은 협조하는 서버에게만 통하는 경계다[5]. 격리 계층이 강제하지 않으면 악성 서버는 무시한다[5]. 그러니 DuckDuck은 manifest 권한을 Sandbox와 egress 프록시로 강제해야 한다. (사실 기반 의견)
- `skill`, `policy`, `knowledge` 설정은 코드 없이 글과 데이터만으로 만들 수 있다. 이런 Plugin은 실행을 격리할 필요가 없다. 대신 그 글이 모델에게 지시로 읽히므로 prompt 주입을 검사해야 한다. (사실 기반 의견: MCP의 tool poisoning 사례[5])

---

## 3. manifest 항목

### 선례에서 확인한 것

- MCP Registry의 `server.json`은 서버 이름, 위치, 실행 방법, 설명을 담는다[7]. 위치는 패키지 이름이나 원격 URL이고, 실행 방법은 인자와 환경 변수다[7].
- 서버 이름은 `io.github.user/server-name` 같은 역도메인 형식이다[7].
- MCPB manifest의 필수 항목은 `manifest_version`, `name`, `version`, `description`, `author`, `server`다[12].
- MCPB는 `compatibility`에 플랫폼, 런타임, 클라이언트 버전 범위를 적는다[12].
- MCPB `user_config`의 `sensitive` 값은 입력을 가리고 안전하게 저장하라는 표시다[12].
- MCPB는 사용자 데이터를 다루는 외부 서비스에 접속하면 `privacy_policies`를 요구한다[12].
- Figma Plugin manifest의 `networkAccess.allowedDomains`는 접근할 도메인 목록이다. 목록 밖 도메인 접근은 막힌다[45].
- Figma는 이 도메인 목록을 Plugin 소개 페이지에 공개한다. `*`나 로컬 서버를 허용하려면 `reasoning`이 필수다[45].
- Chrome은 경고가 붙는 권한을 설치할 때 사용자에게 보이고 허락을 받는다[18].

### DuckDuck manifest 필드 목록 (제안)

필수 여부는 "필수", "조건부", "선택"으로 적는다. 아래 표는 위 선례를 조합한 제안이다(사실 기반 의견). 코드가 아니라 필드 목록과 설명이다.

**식별**

| 필드 | 필수 | 설명 |
|---|---|---|
| `manifest_version` | 필수 | manifest 형식의 판이다. 플랫폼이 어떤 규칙으로 읽을지 정한다. |
| `id` | 필수 | 전역에서 유일한 식별자다. 역도메인 이름공간을 쓴다. 예: `io.github.<계정>/<이름>`, `com.example/<이름>`. 이름공간 소유는 등록할 때 검증한다[7][11]. |
| `version` | 필수 | SemVer를 쓴다. 게시한 버전은 고치지 않는다. 바뀐 내용은 새 버전으로만 낸다[10]. |
| `author` | 필수 | `name`은 필수, `url`은 선택이다. 개인 연락처 대신 지원 페이지 URL을 쓴다. 검증 배지는 author가 아니라 마켓이 붙인다. |
| `license` | 필수 | SPDX 라이선스 식별자를 쓴다. |
| `source` | 조건부 | 소스 저장소 URL이다. 코드형이면 필수다. 출처 증명과 맞춰 본다(5장). |

**설명 (R-12)**

| 필드 | 필수 | 설명 |
|---|---|---|
| `display_name` | 필수 | Listing에 보일 이름이다. |
| `summary` | 필수 | 한 줄 소개다. 글자 수 상한을 둔다[7]. |
| `description` | 필수 | 무엇을 하는지, 무엇을 하지 않는지 적는다. |
| `examples` | 필수 | 사용 예시를 하나 이상 적는다. 예시마다 입력, 기대 결과, 쓰는 권한을 함께 적는다. 동적 검사의 시험 입력으로도 쓴다(6장). |
| `categories`, `keywords` | 선택 | 검색에 쓴다. |
| `privacy_policy_url` | 조건부 | 외부 서비스로 사용자 데이터를 보내면 필수다[12]. |
| `changelog` | 선택 | 버전별 변경점이다. 권한 변화는 author가 적지 않아도 마켓이 계산해서 보인다. |

**내용물**

| 필드 | 필수 | 설명 |
|---|---|---|
| `runtime` | 필수 | 실행 방식이다. `declarative`(코드 없음), `container`(OCI 이미지), `remote_mcp`(외부 MCP 서버)에서 고른다. 2단계에 `wasm`을 더한다. |
| `blocks[]` | 필수 | 제공하는 Block 목록이다. 항목마다 `block_id`, `kind`, `slots`, `inputs`, `outputs`, `provides`를 적는다. |
| `blocks[].kind` | 필수 | 용어집의 Block kind 중 하나다. |
| `blocks[].slots` | 필수 | 이 Block을 꽂을 수 있는 Slot 목록이다. |
| `blocks[].inputs`, `outputs` | 필수 | 주고받는 데이터의 형식을 설명한다. |
| `blocks[].provides` | 선택 | 제공하는 기능의 이름이다. 같은 기능을 내는 Block이 둘이면 설치할 때 충돌로 알린다(9장). |
| `artifact` | 조건부 | 코드형이면 필수다. 내려받을 위치와 SHA-256 digest를 적는다. digest가 없으면 등록하지 않는다[5][8]. |
| `mcp` | 조건부 | MCP 서버면 필수다. 전송 방식, 지원하는 protocol 판, 원격 URL을 적는다. `server.json` 내용을 그대로 담을 수 있다[7]. |
| `content` | 조건부 | 선언형이면 필수다. skill 글, policy 글, knowledge 설정 파일의 경로와 digest를 적는다. |

**권한 (적지 않으면 모두 "없음")**

| 필드 | 필수 | 설명 |
|---|---|---|
| `permissions.network` | 선택 | 접속할 도메인 패턴과 이유를 적는다. 비어 있으면 외부에 접속하지 않는다. 와일드카드는 이유가 필수이고 사람 검토로 보낸다[45]. Extism의 `null`처럼 "모두 허용"을 뜻하는 값은 두지 않는다[38]. |
| `permissions.data` | 선택 | 읽는 `<Data class>`와 이유를 적는다. 쓰는 대상(기억, 지식)도 적는다. |
| `permissions.secrets` | 선택 | 필요한 Secret의 이름, 용도, 범위를 적는다. 범위의 예는 "읽기 전용 토큰"이다. 값은 manifest에 넣지 않는다. 설치할 때 사용자가 시크릿 저장소에 넣는다[12]. |
| `permissions.actions` | 선택 | 바깥에 영향을 주는 Action의 종류다. 메일 발송, 결제, 일정 변경 같은 것이다. Autonomy level과 Approval 판단에 쓴다. |
| `permissions.resources` | 선택 | CPU, 메모리, 실행 시간의 요청값이다. 플랫폼 상한을 넘으면 상한으로 줄인다[44]. |

**호환**

| 필드 | 필수 | 설명 |
|---|---|---|
| `compatibility.platform` | 필수 | 지원하는 DuckDuck Plugin API 판의 범위다. SemVer 범위로 적는다[12]. |
| `compatibility.flow` | 선택 | 기대하는 Flow와 Slot 정의의 판이다. |
| `compatibility.mcp_protocol` | 조건부 | MCP 서버면 지원하는 protocol 판 목록을 적는다[4]. |
| `dependencies` | 선택 | 다른 Plugin에 기대면 그 `id`와 버전 범위를 적는다. |

서명, 출처 증명, SBOM, 검증 결과, 평가는 manifest 밖에 둔다. author가 적지 않고 마켓이 따로 기록해 붙인다. author가 스스로 "안전함"을 적을 수 없게 하려는 것이다. (의견)

---

## 4. 설치할 때 권한에 동의받는 방식

### 사례

- Chrome은 경고가 붙는 권한을 설치 대화상자에 보이고 허락을 받는다[18].
- Chrome은 업데이트가 경고 붙는 권한을 새로 요구하면 확장을 끈다. 사용자가 받아들여야 다시 켠다[18].
- Chrome은 기능을 쓸 때 권한을 요청하는 방식(optional permissions)을 권한다[18].
- Android는 영향이 작은 권한은 설치할 때 자동으로 준다. 위험한 권한은 실행 중에 묻는다[46].
- Android는 권한이 필요한 동작 직전에 요청하라고 권한다[46]. 무엇에 접근하는지, 왜 필요한지, 거절하면 무엇이 안 되는지 밝히라고 권한다[46].
- Figma는 Plugin이 접속할 도메인 목록을 소개 페이지에 공개한다[45].
- VS Code는 1.97부터 제3자 publisher의 확장을 설치할 때 그 publisher를 신뢰하는지 묻는다[13].
- MCP 명세는 호스트가 tool을 호출하기 전에 사용자 동의를 받아야 한다고 적는다[1]. 명세는 이 원칙을 protocol이 강제하지 못하고 구현이 지켜야 한다고 적는다[1].
- SEP-1024는 MCP 서버를 한 번에 설치하는 클라이언트에 요구한다. 실행할 명령과 모든 인자를 자르지 않고 보이고, 명시적 승인을 받아야 한다[6].
- MCP 서버는 승인을 받은 뒤에도 tool 설명을 조용히 바꿀 수 있다(rug pull). 한 번의 동의와 버전 고정으로는 막지 못한다[5].
- MCP 안내서는 tool 정의가 바뀌면 다시 묻는 클라이언트를 고르라고 권한다[5].

### DuckDuck 제안 (사실 기반 의견: 위 사례)

사용자는 동의를 세 번 만날 수 있다.

1. **Listing에서 미리 보기.** 설치 전에 권한을 사람 말로 보인다. 예: "이 Plugin은 `calendar.example.com`에 접속한다. 일정 데이터를 읽는다." Figma처럼 도메인 목록을 공개한다[45].
2. **agent에 꽂을 때 동의.** Plugin을 agent의 Slot에 꽂을 때 권한마다 동의를 받는다. Secret도 이때 입력받는다. 선택 권한은 꺼 둔 채로 설치할 수 있게 한다[18][46].
3. **실행 중 Approval.** `permissions.actions`에 적은 Action은 agent의 Autonomy level에 따라 실행 직전에 Approval을 받는다[46].

다시 동의를 받는 경우:

- 새 버전이 권한을 늘리면 자동 업데이트를 멈춘다. agent는 이전 버전으로 계속 돈다. 사용자가 동의하면 새 버전으로 바꾼다. Chrome은 확장을 끄지만[18], agent가 갑자기 멈추지 않게 이전 버전을 유지하는 쪽을 제안한다. (의견)
- tool 설명, skill 글, policy 글이 바뀌면 권한이 같아도 바뀐 부분을 보이고 다시 묻는다[5].
- 같은 Plugin을 다른 agent에 꽂으면 그 agent 기준으로 다시 묻는다. agent마다 목적과 다루는 데이터가 다르기 때문이다(R-02). (의견)

비개발자도 판단할 수 있어야 한다(R-01). 권한 문구는 위험한 것부터 보인다. 기술 용어 대신 "무엇을 읽고 어디로 보내는가"로 적는다. 화면 설계는 T-004에 넘긴다.

---

## 5. 서명과 출처 증명

### 사례

- **Sigstore**: cosign은 서명 도구, Fulcio는 인증서 발급 기관, Rekor는 투명성 로그다[24].
- Sigstore에서 서명자는 OIDC 신원 토큰을 내고 짧게 쓰는 인증서를 받는다. 개인 키는 한 번 서명하고 버린다[24].
- Sigstore 서명 기록은 공개 로그에 남아 누구나 감사할 수 있다[24].
- **SLSA Build L1**은 출처 증명이 있지만 위조하기 쉽다[25].
- **SLSA Build L2**는 호스팅된 빌드 플랫폼이 출처 증명에 서명한다[25].
- **SLSA Build L3**는 빌드끼리 영향을 못 주게 한다. 서명 비밀을 사용자가 정의한 빌드 단계에서 떼어 놓는다[25].
- SLSA의 현재 판은 v1.2다. Build 트랙과 Source 트랙을 정의한다[26].
- **npm provenance**는 GitHub Actions와 GitLab CI/CD의 클라우드 러너에서 만든다[27]. Sigstore 공용 서버로 서명하고 투명성 로그에 남긴다[27].
- npm 사용자는 `npm audit signatures`로 출처 증명을 확인한다[27]. npm은 출처 증명이 있어도 악성 코드가 없다는 보장은 아니라고 적는다[27].
- **npm trusted publishing**은 OIDC로 짧게 쓰는 토큰을 받아 게시한다. 오래 쓰는 토큰이 필요 없다[28].
- npm은 trusted publishing을 설정한 뒤 토큰 게시를 막으라고 강하게 권한다[28].
- **VS Code Marketplace**는 게시하는 모든 확장에 서명한다. VS Code는 설치할 때 그 서명을 확인한다[13].
- VS Code의 publisher 인증 표시는 도메인 소유를 증명했다는 뜻이다[13].
- **MCP Registry**는 이름공간을 GitHub 로그인, GitHub OIDC, DNS, HTTP로 검증한다[11].
- MCP Registry는 패키지 안의 표시로 패키지 소유를 확인한다[8]. npm은 `package.json`의 `mcpName`, PyPI는 README의 `mcp-name:`, OCI 이미지는 라벨을 본다[8].
- MCPB 패키지는 `fileSha256`이 필수다. 해시 검증은 Registry가 아니라 클라이언트가 한다[8].
- **TUF**는 업데이트 시스템을 노리는 공격을 다룬다. 같은 파일만 계속 주는 동결(freeze), 옛 버전을 새것처럼 주는 되돌리기(rollback), 서명 키 탈취가 대상이다[29].
- TUF는 역할을 root, targets, snapshot, timestamp로 나눈다. 역할마다 서명 개수 하한(threshold)과 만료일을 둔다[30].

### DuckDuck 제안 (사실 기반 의견: 위 사례)

1. **이름공간 검증.** `id`의 이름공간을 GitHub 계정이나 도메인(DNS, HTTP)으로 검증한다[11]. 유명한 이름을 흉내 낸 등록은 막는다[13].
2. **author 서명.** 코드형 Plugin의 산출물은 Sigstore 방식으로 서명하고 투명성 로그에 남긴다[24]. 오래 쓰는 게시 토큰 대신 CI의 OIDC를 쓰게 한다[28].
3. **출처 증명의 등급.** 등록하려면 SLSA Build L2 이상의 출처 증명을 내야 한다[25]. L3이거나 플랫폼이 소스에서 다시 빌드한 Plugin에는 더 높은 검증 표시를 준다.
4. **출처 증명은 검사를 대신하지 못한다.** 출처 증명은 악성이 아님을 보장하지 않는다[27]. 6장의 검사를 그대로 거친다.
5. **마켓 서명.** 검증을 통과한 산출물과 manifest에 마켓이 다시 서명한다[13]. 실행기는 마켓 서명과 digest가 맞는 것만 실행한다.
6. **업데이트 색인 보호.** 마켓 색인에 만료일을 두고, 버전 번호는 늘기만 하게 한다. 실행기가 동결과 되돌리기 공격을 알아챌 수 있게 하려는 것이다[29][30].

---

## 6. 등록하기 전에 검증하는 절차

### 사례

- **VS Code Marketplace**는 새 확장과 모든 업데이트를 여러 백신 엔진으로 검사한다[13]. 샌드박스에서 실행해 보는 동적 검사도 한다[13].
- VS Code Marketplace는 공식 publisher와 인기 확장의 이름을 남이 쓰지 못하게 막는다[13].
- **Chrome Web Store**는 자동 검토와 수동 검토를 섞는다[17]. 넓은 호스트 권한, 민감한 권한, 읽기 어려운 코드는 검토를 늦춘다[17].
- Chrome Web Store는 난독화를 금지하고 압축(minify)은 허용한다[17]. 이미 게시한 항목도 주기적으로 다시 검토한다[17].
- Chrome Manifest V3부터 확장은 실행할 코드를 모두 자기 안에 담아야 한다[19].
- **Firefox 부가기능**은 난독화를 금지한다. 압축했다면 원본 소스를 따로 낸다[22]. 원격 코드를 받아 실행하는 것도 금지다[22].
- **Open VSX**는 2026-01-28 글에서 게시 전 검사를 예고했다[16]. 이름공간 사칭 감지, 실수로 올린 Secret 감지, 알려진 악성 패턴 검사, 의심 업로드의 격리 대기가 들어간다[16].
- Open VSX는 경계에 있는 사례를 사람이 검토한다고 적었다[16]. 3월 강제 적용이 목표였으나, 실제로 적용됐는지는 확인 안 됨.
- **MCP Registry**는 게시할 때와 매일 한 번 OSV.dev로 악성 패키지 검사를 한다[11]. 코드 보안 검사는 패키지 저장소와 하위 aggregator에 맡긴다[7].
- **OpenSSF Package Analysis**는 패키지를 gVisor 컨테이너에서 실행하고 strace와 패킷을 기록한다[31]. 어떤 파일을 읽었는지, 어디에 접속했는지, 무슨 명령을 실행했는지를 본다[31].
- **OpenSSF Malicious Packages**는 악성 패키지 보고를 OSV 형식으로 모은 공개 데이터다[32].
- **SBOM 형식**: SPDX는 ISO/IEC 5962:2021로 나왔다[33]. CycloneDX는 ECMA-424다[34].
- **의존성 취약점**: OSV-Scanner는 프로젝트의 의존성 목록을 OSV 데이터베이스와 맞춰 본다[35].
- **Secret 노출**: GitHub push protection은 Secret이 담긴 push를 저장소에 닿기 전에 막는다[36].
- **한계**: MCP 안내서는 어떤 검사도 서버가 무엇을 할지 증명하지 못한다고 적는다[5]. 서명, SBOM, 큐레이션은 누구를 믿는지 알려 줄 뿐이다[5].

### DuckDuck 검증 절차 (제안)

등록 요청은 아래 순서로 지나간다. 앞 단계에서 실패하면 뒤 단계로 가지 않는다. 이 순서는 위 사례를 조합한 것이다(사실 기반 의견).

1. **접수 검사.** manifest 형식을 검사한다. 이름공간 소유를 확인한다. 기존 Plugin과 이름이 비슷하면 사칭 후보로 표시한다[13][16].
2. **출처 검사.** 서명과 출처 증명을 확인한다. 산출물의 digest가 manifest와 같은지 본다(5장).
3. **정적 검사.**
   - 플랫폼이 산출물에서 SBOM을 직접 만든다. author가 낸 SBOM은 참고만 한다[5].
   - SBOM의 의존성을 취약점 DB와 악성 패키지 DB에 맞춰 본다[32][35].
   - Secret이 들어 있는지 찾는다[16][36].
   - 여러 백신 엔진과 악성 패턴 규칙으로 검사한다[13]. 도구는 T-006의 파일 검사 조사와 맞춘다.
   - 난독화된 코드와 실행 중에 원격 코드를 받아 오는 구조는 거부한다[17][19][22].
4. **선언과 대조.** 코드와 설정에 나오는 도메인과 API를 manifest 권한과 맞춰 본다. 선언하지 않은 접속 흔적이 있으면 사람 검토로 보낸다. (의견)
5. **글 검사.** tool 설명, skill 글, policy 글에 숨은 지시가 있는지 검사한다[5]. 검사 기법은 T-009와 맞춘다.
6. **동적 검사.**
   - Sandbox(T-006)에서 `examples`와 기본 시험을 실행한다.
   - 네트워크는 manifest의 도메인만 통과시키는 프록시를 거치게 한다.
   - 파일 접근, 프로세스 실행, DNS 질의, 접속 시도를 모두 기록한다[31].
   - 선언하지 않은 도메인에 접속을 시도하면 탈락이다.
7. **사람 검토.** 아래 경우에만 사람이 본다[16][17].
   - 와일드카드 도메인을 요구한다.
   - 민감한 Data class를 읽는다.
   - 결제처럼 되돌릴 수 없는 Action을 쓴다.
   - kind가 `guard`다.
   - 사칭 후보로 표시됐다.
   - 동적 검사에서 이상한 기록이 나왔다.
8. **격리 대기 후 공개.** 통과한 버전도 바로 모두에게 열지 않는다. 정한 시간 동안 격리 대기를 거친다[16][37].
9. **게시 후 재검사.** 게시한 버전도 매일 악성 DB와 취약점 DB에 다시 맞춰 본다[11][17]. 새 문제가 나오면 7장의 회수 절차를 탄다.

이 절차로도 Plugin의 행동을 증명하지는 못한다[5]. 그래서 실행할 때 Sandbox와 egress 프록시가 manifest 권한을 계속 강제해야 한다(R-13, R-14).

---

## 7. 업데이트와 회수

### 사례

- **자동 업데이트와 지연.** VS Code는 확장을 자동으로 업데이트한다. `extensions.autoUpdateDelay`의 기본값은 12시간이다[14].
- VS Code는 확장마다 자동 업데이트를 끄거나 다른 버전을 설치할 수 있게 한다[14].
- **설치 대기 기간.** pnpm `minimumReleaseAge`는 게시 뒤 정한 시간(분)이 지나야 설치한다. 기본값은 1440분이다[37].
- pnpm 문서는 대부분의 악성 릴리스가 한 시간 안에 발견되어 지워진다고 적는다[37].
- **고정의 범위.** `npx`나 `uvx`로 버전을 고정해도 하위 의존성은 설치할 때 새로 풀린다[5]. 컨테이너 이미지를 digest로 고정해야 전체가 고정된다[5].
- MCP 안내서는 고정한 버전에 보안 공지가 나오면 고정이 취약한 상태를 유지시킨다고 경고한다[5].
- **권한 증가.** Chrome은 권한이 늘어난 업데이트를 사용자가 받아들일 때까지 확장을 끈다[18].
- **즉시 차단.** Chrome은 악성코드가 발견된 확장을 사용자 장비에서 끄고 다시 켤 수 없게 한다[17].
- VS Code는 악성 확장을 차단 목록에 넣고, 이미 설치된 것도 자동으로 지운다[13].
- Firefox는 차단한 부가기능을 끄고, 사용자가 이 차단을 무를 수 없다[23]. 문제가 있는 버전만 골라 막을 수도 있다[23].
- **상태 값.** MCP Registry는 메타데이터를 고치지 않고 `status`만 바꾼다. 값으로 `deprecated`, `deleted` 등을 쓴다[10].
- MCP Registry는 삭제한 서버의 메타데이터도 API로 계속 읽을 수 있게 둔다[9].
- **사고 대응.** MCP 안내서는 널리 쓰는 서버에 문제가 생기면 쓰는 곳을 모두 찾으라고 적는다[5]. 그 서버의 egress를 막고, 그 서버에 준 자격증명을 모두 바꾸라고 적는다[5].

### DuckDuck 제안

**버전 고정 (사실 기반 의견: [5], 용어집의 Agent revision 정의)**

- Agent revision은 Plugin의 정확한 버전과 digest를 담는다. 같은 Agent revision은 언제나 같은 Plugin으로 돈다(R-04).
- Plugin을 업데이트하면 새 Agent revision이 생긴다. 문제가 생기면 이전 revision으로 되돌린다.

**자동 업데이트의 기본값 (의견)**

- 패치 버전만 자동으로 올린다. 게시 뒤 대기 기간(예: 24시간)이 지나야 올린다[37].
- 권한, tool 설명, skill 글, policy 글이 바뀌면 자동으로 올리지 않는다. 4장 방식으로 동의를 받는다.
- 마이너 버전과 메이저 버전은 사용자가 고른다.
- 새 버전은 일부 Workspace에 먼저 내보낸다. 오류율을 본 뒤 넓힌다.

**회수 단계 (사실 기반 의견: [9][10][13][17][23])**

| 단계 | 언제 | 무엇이 일어나는가 |
|---|---|---|
| `deprecated` | 유지를 멈췄거나 더 나은 대체가 있다 | 새 설치를 막고 경고를 보인다. 이미 설치한 곳은 계속 돈다. |
| `suspended` | 악성 의심, 심각한 취약점, 정책 위반을 조사 중이다 | 모든 Workspace에서 다음 Run부터 실행을 거부한다. 사용자가 무를 수 없다. |
| `revoked` | 악성으로 확인됐다 | `suspended`의 효과에 더해 Listing을 내린다. 그 Plugin에 준 Secret을 바꾸라고 알린다. 실행 기록을 조사한다[5]. |

- SaaS에서는 플랫폼이 실행을 맡는다. 실행기가 Run을 시작할 때 회수 목록을 보면 즉시 끌 수 있다. 사용자 장비에 깔리는 확장보다 회수가 빠르다. (사실 기반 의견: R-16, 1장의 실행 위치 가정)
- 회수는 버전 단위로 한다. 문제 버전만 막고 안전한 이전 버전으로 되돌릴 수 있게 한다[23].
- 회수된 Plugin이 빠지면 agent가 어떻게 할지 정해야 한다. 그 Block 없이 계속 돌지, 멈추고 "duck duck" 알림(R-18)을 낼지다. 결정이 필요하다(12장).

---

## 8. 평가를 믿을 수 있게 만드는 방법

### 사례

- Google Play에서는 내려받아 설치한 앱만 평가할 수 있다[51]. 리뷰는 Google 계정에 묶여 공개된다. 나중에 고칠 수 있다[51].
- Google Play는 기계 학습과 사람 검토를 함께 써서 조작된 평가를 찾는다[52]. 평균을 올리는 5점 몰아주기와 내리는 1점 공격을 모두 본다[52].
- Google Play는 위반을 찾으면 그 평가와 앱 양쪽에 조치한다[52]. 구체적인 탐지 신호는 공개하지 않았다[52].
- Chrome Web Store 정책은 사기성이거나 대가를 준 다운로드, 리뷰, 평점으로 지표를 부풀리는 것을 금지한다[20].
- 미국 FTC의 소비자 리뷰 규칙은 2024-10-21부터 효력이 있다[54].
- 이 규칙은 가짜 리뷰, 특정 방향의 리뷰를 대가로 사는 것, 관계를 밝히지 않은 내부자 리뷰를 금지한다[53]. 회사가 운영하면서 독립 리뷰 사이트처럼 꾸미는 것과 리뷰 억압도 금지한다[53].
- Apple은 새 버전을 낼 때 평점 요약을 초기화할 수 있게 한다. 글로 쓴 리뷰는 남는다[55]. 개발자는 모든 리뷰에 답할 수 있다[55].
- MCP Registry는 평가를 하지 않는다. 하위 aggregator가 평점과 보안 검사 결과를 붙이도록 둔다[7][10].

### DuckDuck 제안 (의견. 조작 탐지 신호는 공개 자료로 확인하지 못했다)

1. **평가 자격.** Plugin을 agent에 꽂고 실제 Run을 정한 횟수 이상 돌린 Workspace 구성원만 평가한다. 설치만으로는 부족하다. Google Play의 "설치한 사람만" 규칙[51]을 한 단계 더 좁힌 것이다.
2. **횟수 제한.** 계정마다 Plugin 하나에 평가 하나만 둔다. 고칠 수는 있다[51]. 한 계정이 짧은 시간에 남기는 평가 수에도 상한을 둔다.
3. **이해관계 표시.** Plugin author와 같은 이름공간이나 같은 조직의 계정이 남긴 평가는 점수에서 빼거나 표시를 붙인다[53].
4. **대가성 금지.** 평가를 대가로 보상을 주는 행위를 정책으로 금지한다[20][53]. 나쁜 평가를 지우라고 압박하는 행위도 금지한다[53].
5. **이상 패턴 감지.** 아래 패턴을 찾는다. 감지는 자동으로 하되 조치 전에 사람이 확인한다[52].
   - 짧은 시간에 평가가 몰린다.
   - 새로 만든 계정의 비율이 높다.
   - 사용 기록이 거의 없는 계정이 평가한다.
   - 결제 수단이나 접속 위치가 같은 계정들이 함께 움직인다.
6. **마켓이 잰 지표를 함께 보이기.** author가 바꿀 수 없는 값을 평가 옆에 둔다. 활성 Workspace 수, Run 성공률, 평균 실행 시간, 권한 범위, 검증 결과의 등급, 출처 증명의 등급이다.
7. **버전별 보기.** 평점을 버전별로도 보인다[55]. 권한이 크게 바뀐 버전은 따로 보인다.
8. **author 응답.** author가 리뷰에 답할 수 있게 한다[55].
9. **리뷰 글 보호.** 리뷰 글도 Guard를 지나게 해서 민감정보가 실리지 않게 한다(R-13).
10. **데이터 처리 고지.** 평가 자격을 따지려고 Run 기록을 쓰는 것도 데이터 처리다. T-002의 데이터 목록에 넣어야 한다.

---

## 9. 같은 Slot에서 Priority의 뜻

### 실행 방식의 종류

선례에서 찾은 방식은 다섯 가지다.

- **차례로 모두 실행하고 결과를 넘김 (waterfall).** 앞 Block의 결과가 뒤 Block의 입력이 된다[48].
- **차례로 모두 실행하고 결과는 따로 (series).** 모두 같은 입력을 받고 차례로 돈다. 반환값은 넘기지 않는다[48].
- **처음 맞는 것만 실행 (bail, first-match).** 어떤 Block이 결과를 내면 나머지는 건너뛴다[48].
- **모두 실행하고 합침 (merge).** 모두 돌린 뒤 정한 규칙으로 결과를 합친다.
  - 쿠버네티스 admission은 어느 단계든 하나가 거부하면 요청 전체를 거부한다[49].
  - Claude Code 권한 규칙은 deny, ask, allow 순서로 보고 처음 맞는 것을 따른다[50]. 어느 범위의 deny든 다른 범위의 allow를 이긴다[50].
- **하나만 고름 (exclusive).** 후보가 여럿이면 사용자가 기본값 하나를 고른다. VS Code는 포매터가 여럿이면 기본 포매터를 고르게 권한다[15].

순서를 정하고 동률을 푸는 사례:

- tapable은 `stage` 숫자가 작은 것부터 실행한다. `before`로 특정 tap 앞에 끼울 수 있다[48].
- Chrome declarativeNetRequest는 한 확장 안에서 priority 순으로 고르고, 같으면 action 종류로 정한다[21].
- 여러 확장의 규칙이 겹치면 block이 allow를 이긴다. 같은 종류면 가장 최근에 설치한 확장을 따른다[21].
- 브라우저 업체들은 action과 priority가 같은 규칙의 실행 순서를 표준화하지 않기로 했다[21].
- 쿠버네티스는 값을 바꾸는 단계(mutating)를 먼저, 검증 단계(validating)를 나중에 돌린다[49].
- 쿠버네티스 문서는 admission 컨트롤러의 부작용을 되돌리는 절차가 필요하다고 적는다. 요청이 끝내 통과할지 모르기 때문이다[49].

방식 비교 (사실 기반 의견: 위 사례):

| 방식 | Priority의 뜻 | 어울리는 Slot | 위험 |
|---|---|---|---|
| waterfall | 변환을 적용하는 순서 | Intake guard의 가림, Result 후처리 | 앞 Block이 뒤 Block의 입력을 망가뜨릴 수 있다 |
| series | 실행 순서 | Record | 앞 Block이 실패해도 뒤가 돌게 해야 한다 |
| bail | 누가 먼저 기회를 얻는가 | skill 고르기 | 순위가 낮은 Block은 영영 안 돌 수 있다 |
| merge | 충돌하면 누가 이기는가, 예산이 모자라면 무엇을 남기는가 | Guard, policy, Context | 합치는 규칙이 모호하면 결과를 예측할 수 없다 |
| exclusive | 기본값과 장애 때 대체 순서 | Model, Channel | 사용자가 고르지 않으면 설정이 끝나지 않는다 |

### Slot별 제안 (사실 기반 의견: 위 사례와 용어집 3장 Flow)

| Slot | 실행 방식 | Priority의 뜻 |
|---|---|---|
| Trigger | Trigger마다 따로 Run을 시작한다 | 한 사건에 여러 Trigger가 걸리면 처리 순서와 중복 제거 기준 |
| Intake guard | 모두 실행한다. 가림은 waterfall, 판정은 merge(하나라도 막으면 막음) | 검사 순서. 순위가 낮아도 건너뛰지 않는다 |
| Context | merge | 문맥 예산이 모자랄 때 남길 순서 |
| Think (model) | exclusive | 첫째가 주 모델, 나머지는 장애 때 대체 순서 |
| Think (skill) | bail 또는 관련도로 고르기 | 관련도가 같을 때 먼저 고를 것 |
| Think (policy) | merge. 가장 엄격한 판정이 이긴다 | 설명하는 순서일 뿐, 엄격한 판정을 이기지 못한다 |
| Act (tool) | Plugin `id`로 이름공간을 나눠 모두 노출한다 | 같은 `provides`를 가진 tool이 여럿일 때 선호 순서 |
| Result | waterfall | 후처리 순서 |
| Egress guard | 모두 실행한다. 하나라도 막으면 막는다 | 검사 순서. 건너뛰지 않는다 |
| Respond (channel) | exclusive. 사용자가 여러 Channel을 고르면 함께 보낸다 | 전달이 실패할 때 대체 순서 |
| Record | series. 실패해도 Run을 막지 않는다 | 실행 순서 |

### 충돌 해결 규칙 (제안)

1. **거부가 허용을 이긴다.** Guard와 policy에서는 어떤 순위도 거부를 무르지 못한다[49][50]. (사실 기반 의견)
2. **플랫폼이 기본으로 두는 Guard는 고정한다.** 기본 Intake guard는 맨 앞, 기본 Egress guard는 맨 뒤에 둔다. 사용자는 그 사이에서만 순서를 바꾼다(R-13). (의견)
3. **동률을 두지 않는다.** Slot 안의 순위는 1, 2, 3처럼 겹치지 않는 번호다. 새로 꽂은 Block은 맨 뒤 번호를 받는다. Chrome의 "동률이면 최근 설치"처럼 숨은 규칙을 두지 않는다[21]. (사실 기반 의견)
4. **같은 값을 두 Block이 고치면 알린다.** waterfall에서는 뒤 Block의 값이 남는다. merge에서는 순위가 높은 Block의 값이 남는다. 어느 쪽이든 충돌을 Run 기록에 남기고 사용자에게 보인다. (의견)
5. **겹치는 기능은 꽂을 때 묻는다.** 새 Block의 `provides`가 이미 꽂힌 Block과 겹치면, 어느 것을 먼저 쓸지 사용자가 고르게 한다[15]. (사실 기반 의견)
6. **이름을 나눈다.** tool 이름 앞에 Plugin `id`를 붙여 이름 충돌을 없앤다. 다른 Plugin의 tool을 흉내 내는 설명은 6장의 글 검사에서 거른다[5]. (사실 기반 의견)
7. **다시 도는 고리를 두지 않는다.** 결과가 바뀌면 처음부터 다시 도는 방식은 끝없이 돌 위험이 있다[48][49]. 이 방식은 제공하지 않거나 횟수에 상한을 둔다. (의견)
8. **부작용은 Guard 뒤에서만 낸다.** 바깥에 영향을 주는 Action은 앞 Slot의 Guard 판정이 끝난 뒤에만 실행한다. 쿠버네티스가 경고한 부작용 문제를 피하려는 것이다[49]. (사실 기반 의견)
9. **순위를 바꾸면 새 revision이다.** 순위를 바꾸면 Assembly가 바뀌고 새 Agent revision이 생긴다. 바꾸기 전과 성능을 비교하고 되돌릴 수 있다(R-04, R-08). (의견)

---

## 10. 사례 비교

출처는 모두 2026-12-11에 확인했다. "확인 안 됨"은 이번에 읽은 문서에서 찾지 못했다는 뜻이다.

| 사례 | 실행 방식 | 권한 선언과 동의 | 서명과 출처 | 등록 전 검사 | 회수 | 평가 |
|---|---|---|---|---|---|---|
| MCP 명세와 공식 Registry | stdio 하위 프로세스 또는 Streamable HTTP 원격 서버[2][3][4] | tool 호출 전 동의 요구[1]. 한 번에 설치할 때 명령 전체를 보이고 승인[6] | 이름공간 검증(GitHub, DNS, HTTP)[11]. 패키지 소유 표시[8] | OSV 악성 검사, 게시할 때와 매일[11]. 나머지는 하위 마켓에 맡김[7] | `status`를 `deprecated`, `deleted`로 바꿈[9][10] | 하지 않음. aggregator 몫[7][10] |
| Chrome Web Store | 브라우저 확장. 원격 코드 금지[19] | 설치 때 경고. 권한이 늘면 끄고 다시 동의[18] | 확인 안 됨 | 자동과 수동 검토. 넓은 권한과 난독화는 오래 걸림[17] | 악성은 사용자 장비에서 끄고 다시 못 켬[17] | 지표 조작 금지[20] |
| Firefox 부가기능 | 브라우저 확장. 원격 코드 금지[22] | 데이터 수집 동의 요구[22] | 확인 안 됨 | 원본 소스 제출, 코드 검토와 기능 시험[22] | 차단하면 끄고 사용자가 못 무름. 버전 단위 차단[23] | 확인 안 됨 |
| VS Code Marketplace | 확장이 VS Code와 같은 권한으로 실행[13] | 제3자 publisher 신뢰 확인[13] | 모든 확장에 마켓 서명, 설치 때 확인[13]. 도메인 인증 배지[13] | 여러 백신 엔진, 샌드박스 동적 검사, 이름 선점 방지[13] | 차단 목록, 자동 제거[13] | 별점 표시[14] |
| Open VSX | VS Code 계열 확장 | 확인 안 됨 | 확인 안 됨 | 사칭, Secret, 악성 패턴 검사와 격리 대기를 예고(2026-01)[16] | 확인 안 됨 | 확인 안 됨 |
| Docker MCP Toolkit | 컨테이너. CPU 1개, 메모리 2GB, 호스트 파일 기본 차단[44] | 파일 연결은 사용자가 서버마다 고름[44] | `mcp/` 이미지는 Docker가 빌드하고 서명, SBOM 포함[44] | 확인 안 됨 | 확인 안 됨 | 확인 안 됨 |
| Figma Plugin | 확인 안 됨 | 도메인 목록 선언, 목록 밖은 차단, 소개 페이지에 공개[45] | 확인 안 됨 | 확인 안 됨 | 확인 안 됨 | 확인 안 됨 |

이 표에서 읽히는 점:

- 권한을 선언하고, 사용자에게 보이고, 실행 때 강제하는 세 단계를 모두 확인한 곳은 Figma의 네트워크 권한뿐이다[45]. 다른 곳은 선언과 동의는 있으나 실행 강제는 약하거나 확인하지 못했다. (사실 기반 의견)
- MCP Registry는 일부러 얇게 만들었다. 검증, 평가, 큐레이션을 하위 마켓에 맡긴다[7][9]. DuckDuck Marketplace는 이 "하위 마켓" 자리에 선다. (사실 기반 의견)

---

## 11. DuckDuck을 위한 선택지와 추천

### 선택지 A: MCP 서버를 그대로 Plugin으로 쓴다

- **내용**: Plugin은 MCP 서버다. manifest는 `server.json`에 DuckDuck 정보를 `_meta`로 덧붙인 것이다[10]. 외부에서 운영하는 원격 서버와 플랫폼이 띄우는 stdio 서버를 모두 받는다.
- **장점**: 기존 MCP 서버를 바로 쓸 수 있다[7]. author는 어떤 언어로든 쓴다.
- **단점**: MCP 기능은 tool, prompt, resource가 중심이다[1]. `trigger`, `guard`, `channel` 같은 Slot의 뜻을 담기 어렵다.
- **단점**: 외부에서 운영하는 서버로는 사용자 데이터가 넘어간다. 그 서버의 코드는 볼 수 없다[5]. stdio 서버는 그 자체로 격리되지 않는다[5].

### 선택지 B: 자체 WebAssembly Plugin만 받는다

- **내용**: 코드형 Plugin은 모두 WebAssembly 컴포넌트다. Block kind마다 WIT 인터페이스를 정의한다[39].
- **장점**: 기본 거부와 import 단위 권한으로 가장 세밀하게 격리한다[41]. 인스턴스 생성이 빨라서 Run마다 새로 만들 수 있다[42].
- **단점**: 언어와 라이브러리 지원이 고르지 않다[40]. 기존 MCP 서버를 그대로 쓸 수 없다. author가 새 도구 사슬을 배워야 한다.

### 선택지 C: 내용물 세 갈래와 플랫폼이 강제하는 격리 (추천)

- **내용**
  - manifest는 DuckDuck이 정의한다(3장). Block kind와 Slot을 직접 담는다.
  - **선언형**: skill, policy, persona 조각, knowledge 설정처럼 코드가 없는 Plugin이다. 실행하지 않고 글 검사만 한다.
  - **코드형**: MCP 서버(stdio)를 OCI 이미지로 받아 플랫폼 Sandbox(T-006)에서 실행한다. 네트워크는 manifest의 도메인만 통과시키는 egress 프록시를 거친다. Secret은 실행할 때 그 Plugin에만 넣어 준다.
  - **원격 연결형**: 외부에서 운영하는 MCP 서버(Streamable HTTP)에 연결한다. 데이터가 밖으로 나가므로 Egress guard를 반드시 지난다. 동의 화면에서 "데이터가 이 운영자에게 간다"고 따로 알린다.
  - WebAssembly 컴포넌트는 2단계에서 가벼운 `tool`과 `guard`의 실행 방식으로 더한다[43].
- **장점**
  - MCP 생태계의 서버를 다시 쓸 수 있다[7].
  - 격리를 author의 협조가 아니라 플랫폼이 강제한다[5].
  - Block kind와 Slot의 뜻을 manifest가 직접 담는다.
  - 코드가 없는 Plugin은 실행 위험 없이 먼저 시작할 수 있다.
- **단점**
  - Plugin마다 컨테이너를 띄우는 비용과 시작 지연이 있다. 수치는 확인 안 됨이다. T-006의 실험이 필요하다.
  - egress 프록시, 이미지 검사, 회수 목록 같은 운영 부품이 늘어난다.
  - 원격 연결형은 여전히 속을 볼 수 없다. 검증으로 줄일 수 있는 위험이 작다[5].
  - manifest를 자체로 정하므로 MCP Registry 형식과 오가는 변환을 계속 관리해야 한다.

### 기각한 대안: 플랫폼 프로세스 안에서 실행

이 방식에서 Plugin은 플랫폼 권한을 그대로 쓴다[13]. 한 Plugin이 다른 Workspace의 데이터에 닿을 수 있다. 이것은 Workspace 데이터를 섞지 않는다는 원칙(용어집 1장)과 R-13에 어긋난다. 플랫폼이 직접 만드는 Plugin에도 이 방식을 쓰지 않을 것을 제안한다. (사실 기반 의견)

### 추천: 선택지 C

1. `사실 기반 의견`: MCP 안내서는 stdio가 sandbox가 아니라고 적는다[5]. 허용 목록은 격리 계층이 강제할 때만 경계가 된다고도 적는다[5]. C는 격리를 플랫폼이 강제하고, A는 그렇지 않다.
2. `사실 기반 의견`: MCP Registry는 검증과 평가를 하위 마켓에 맡긴다[7][10]. DuckDuck Marketplace가 이 역할을 하려면 MCP 서버를 받되 자기 manifest와 검증을 더해야 한다. C가 이 구조다.
3. `사실 기반 의견`: 용어집의 Block kind 가운데 `skill`, `policy`, `knowledge`는 글과 설정이다. 코드를 실행하지 않는 Plugin을 따로 두면 위험과 비용이 준다. 다만 글이 지시로 읽히는 위험은 남는다[5].
4. `의견`: B는 격리가 가장 좋지만 지금은 지원하는 언어와 라이브러리가 고르지 않다[40]. 처음부터 B만 받으면 R-11의 마켓을 채우기 어렵다. 그래서 B는 C의 2단계로 둔다.

직접 만드는 Plugin이 대부분이고 author 생태계보다 격리의 세밀함이 더 중요하다면 B가 낫다.

---

## 12. 열린 질문과 실험 후보

### 결정이 필요한 질문

1. 회수된 Plugin이 agent에서 빠지면, agent는 그 Block 없이 계속 도는가, 멈추고 알리는가?
2. 원격 연결형 Plugin을 첫 구현 범위(MVP)에 넣는가? 넣는다면 Egress guard가 먼저 있어야 한다.
3. `guard` kind Plugin을 제3자에게 여는가? Guard는 모든 데이터를 보므로, 첫 단계에서는 검증된 publisher로 제한할 것을 제안한다. (의견)
4. 권한 동의는 agent 단위로 받는가, Workspace 단위로 받는가?

### 검증할 실험(spike)

기준 값은 이 문서가 제안하는 값이다(의견). T-006의 실험 목록과 맞춘다.

| 실험 | 성공 기준 | 실패 기준 |
|---|---|---|
| Sandbox 안 MCP stdio 서버의 첫 응답 시간 | 컨테이너를 띄우고 첫 tool 응답까지 1초 이하 | 1초를 넘는다 |
| egress 프록시가 manifest 도메인만 통과시키는가 | manifest 밖 도메인에 접속하는 시도가 모두 막히고 기록된다 | 한 건이라도 통과하거나 기록이 빠진다 |
| tool 설명이 바뀌는 것을 알아채는가 | 서버가 실행 중에 tool 설명을 바꾸면 다음 호출 전에 감지하고 재동의로 넘긴다 | 바뀐 설명으로 tool이 호출된다 |
| 회수 목록이 즉시 반영되는가 | `suspended`로 바꾼 뒤 시작하는 Run에서 그 Plugin이 실행되지 않는다 | 바꾼 뒤에도 한 번이라도 실행된다 |

---

## 13. 출처

모두 2026-12-11에 확인했다.

1. MCP 명세 2026-07-28, Security and Trust & Safety. https://modelcontextprotocol.io/specification/2026-07-28
2. MCP 명세, Transports 개요. https://modelcontextprotocol.io/specification/latest/basic/transports
3. MCP 명세 2026-07-28, stdio. https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/stdio
4. MCP 명세 2026-07-28, Streamable HTTP. https://modelcontextprotocol.io/specification/2026-07-28/basic/transports/streamable-http
5. MCP 문서, Local Server Security (draft 판). https://modelcontextprotocol.io/docs/draft/tutorials/security/local-server-security
6. SEP-1024, MCP Client Security Requirements for Local Server Installation (Final). https://modelcontextprotocol.io/seps/1024-mcp-client-security-requirements-for-local-server-
7. MCP Registry 소개. https://modelcontextprotocol.io/registry/about
8. MCP Registry, Supported Package Types. https://modelcontextprotocol.io/registry/package-types
9. MCP Registry, Moderation Policy. https://modelcontextprotocol.io/registry/moderation-policy
10. MCP Registry, Aggregators. https://modelcontextprotocol.io/registry/registry-aggregators
11. MCP Registry 저장소 README. https://github.com/modelcontextprotocol/registry
12. MCPB manifest 명세. https://github.com/modelcontextprotocol/mcpb/blob/main/MANIFEST.md
13. VS Code, Extension runtime security. https://code.visualstudio.com/docs/configure/extensions/extension-runtime-security
14. VS Code, Extension Marketplace. https://code.visualstudio.com/docs/configure/extensions/extension-marketplace
15. VS Code 1.33 릴리스 노트(기본 포매터). https://code.visualstudio.com/updates/v1_33
16. Eclipse Foundation 블로그, Strengthening supply-chain security in Open VSX (2026-01-28). https://blogs.eclipse.org/post/christopher-guindon/strengthening-supply-chain-security-open-vsx
17. Chrome Web Store, Review process. https://developer.chrome.com/docs/webstore/review-process
18. Chrome Extensions, Permission warnings. https://developer.chrome.com/docs/extensions/develop/concepts/permission-warnings
19. Chrome Extensions, Remotely hosted code. https://developer.chrome.com/docs/extensions/develop/migrate/remote-hosted-code
20. Chrome Web Store 정책, Spam and abuse. https://developer.chrome.com/docs/webstore/program-policies/spam-and-abuse
21. Chrome Extensions, declarativeNetRequest. https://developer.chrome.com/docs/extensions/reference/api/declarativeNetRequest
22. Mozilla Extension Workshop, Add-on Policies. https://extensionworkshop.com/documentation/publish/add-on-policies/
23. Mozilla Extension Workshop, Add-ons blocking process. https://extensionworkshop.com/documentation/publish/add-ons-blocking-process/
24. Sigstore, Overview. https://docs.sigstore.dev/about/overview/
25. SLSA v1.0, Security levels. https://slsa.dev/spec/v1.0/levels
26. SLSA 명세 목록(v1.2). https://slsa.dev/spec/
27. npm Docs, Generating provenance statements. https://docs.npmjs.com/generating-provenance-statements
28. npm Docs, Trusted publishing. https://docs.npmjs.com/trusted-publishers
29. The Update Framework, Overview. https://theupdateframework.io/docs/overview/
30. The Update Framework, Roles and metadata. https://theupdateframework.io/docs/metadata/
31. OpenSSF Package Analysis. https://github.com/ossf/package-analysis
32. OpenSSF Malicious Packages. https://github.com/ossf/malicious-packages
33. Linux Foundation 보도자료, SPDX가 ISO/IEC 5962:2021로 발행됨 (2021-09-09). https://www.linuxfoundation.org/press/featured/spdx-becomes-internationally-recognized-standard-for-software-bill-of-materials
34. CycloneDX, Specification overview. https://cyclonedx.org/specification/overview/
35. OSV-Scanner. https://google.github.io/osv-scanner/
36. GitHub Docs, About push protection. https://docs.github.com/en/code-security/secret-scanning/introduction/about-push-protection
37. pnpm, Dependency resolution settings (`minimumReleaseAge`). https://pnpm.io/settings/dependency-resolution
38. Extism, Manifest. https://extism.org/docs/concepts/manifest
39. Component Model, Why the Component Model. https://component-model.bytecodealliance.org/design/why-component-model.html
40. Component Model, Language support. https://component-model.bytecodealliance.org/language-support.html
41. WASI, Security. https://wasi.dev/security
42. Bytecode Alliance, Wasmtime 1.0: A Look at Performance. https://bytecodealliance.org/articles/wasmtime-10-performance
43. Microsoft Open Source 블로그, Introducing Wassette (2025-08-06). https://opensource.microsoft.com/blog/2025/08/06/introducing-wassette-webassembly-based-tools-for-ai-agents/
44. Docker Docs, MCP Toolkit. https://docs.docker.com/ai/mcp-catalog-and-toolkit/toolkit/
45. Figma Developers, Plugin manifest. https://developers.figma.com/docs/plugins/manifest/
46. Android Developers, Permissions on Android. https://developer.android.com/guide/topics/permissions/overview
47. HashiCorp go-plugin. https://github.com/hashicorp/go-plugin
48. webpack tapable. https://github.com/webpack/tapable
49. Kubernetes, Admission Control. https://kubernetes.io/docs/reference/access-authn-authz/admission-controllers/
50. Claude Code Docs, Configure permissions. https://code.claude.com/docs/en/permissions
51. Google Play 도움말, 리뷰와 평점 남기기. https://support.google.com/googleplay/answer/4346705?hl=en
52. Android Developers Blog, In reviews we trust (2018-12). https://android-developers.googleblog.com/2018/12/in-reviews-we-trust-making-google-play.html
53. FTC 보도자료, Final Rule Banning Fake Reviews and Testimonials (2024-08). https://www.ftc.gov/news-events/news/press-releases/2024/08/federal-trade-commission-announces-final-rule-banning-fake-reviews-testimonials
54. FTC, Consumer Reviews and Testimonials Rule: Questions and Answers. https://www.ftc.gov/business-guidance/resources/consumer-reviews-testimonials-rule-questions-answers
55. Apple Developer, Ratings, reviews, and responses. https://developer.apple.com/app-store/ratings-and-reviews/
