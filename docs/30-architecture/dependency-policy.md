# 의존성과 라이선스 규칙 (Dependency Policy)

- 작성: T-044, 2026-12-11. 7장은 T-047, 2026-12-11. 7.4절 규칙 2, 5, 6과 7.9절은 T-050이 고쳤다, 2026-12-11. 7.4절 규칙 8, 9는 T-053이 더했다, 2026-12-11. 7.4절 규칙 2, 6, 10은 T-056이 고쳤다, 2026-12-11
- 상태: Phase 3 완료 (2026-12-14, T-058 검수 통과, ADR-040~ADR-049 받아들임). OD-165(Go 1.26, npm, PostgreSQL 17+)와 OD-167(5역할 keys 클라이언트 계약 및 배치 RPC)을 비롯한 OD-163~OD-172 방향 보정 반영 기준은 product-architecture.md와 decisions.md 2.5절을 따른다.
- 관련 결정: `licensing.md` 3장, `decisions.md` 3장 "오픈소스 라이선스"와 "외부 기여 방식", PA-17, OD-13, OD-17, OD-21, OD-112, OD-132, OD-154, OD-157, OD-160, OD-161, OD-162
- 따르는 설계: `architecture.md`(T-041)의 ADR-001~ADR-005, ADR-008~ADR-015. `data-model.md`(T-042)의 3.2절과 10장. `physical-schema.md`(T-048)의 4장과 ADR-026. `data-protection.md`(T-043, T-046)의 ADR-030, ADR-031, ADR-037, ADR-038과 6.2절, 6.6절, 6.9~6.12절
- 관련 위협과 보안 요구: TH-36, TH-37, SR-39, SR-40, SR-44
- ADR: ADR-040 ~ ADR-049 (`adr/` 아래)

이 문서는 DuckDuck이 쓰는 제3자 코드에 세 가지를 정한다. 어떤 라이선스를 받을지, 그것을 무엇으로 확인할지, 받은 코드가 바꿔치기되지 않게 어떻게 지킬지다. 그리고 구현에 필요한 범주마다 후보 라이브러리를 조사해 Phase 4가 고를 재료를 남긴다.

7장은 제3자 코드가 아니라 우리 코드 안의 가져오기 방향을 정한다. 라이선스 경계, 역할 경계, workspace 경계가 코드에서 무너지지 않게 하려는 것이다.

---

## 1. 목적과 범위

### 1.1 왜 이 규칙이 필요한가

DuckDuck 핵심은 `AGPL-3.0-only`로 공개하고, 같은 코드를 상용 라이선스로도 판다(`licensing.md` 3장). 상용 라이선스를 팔려면 핵심 안의 모든 코드를 프로젝트 소유자가 다른 라이선스로 낼 수 있어야 한다. 남이 쓴 copyleft 코드가 하나라도 섞이면 이 일을 할 수 없다. 그래서 `licensing.md` 3장은 핵심의 제3자 의존성을 허용형 라이선스로 좁혔고, 확인 도구는 Phase 3에서 정하라고 남겼다.

공급망도 같은 자리에서 다룬다. 위협 모델은 Plugin 공급망 공격(TH-36)과 플랫폼 소스와 빌드의 공급망 공격(TH-37)을 둔다. 받은 코드가 바뀌지 않았는지, 이름만 닮은 가짜가 아닌지 확인하지 않으면 라이선스를 맞게 골라도 소용이 없다.

### 1.2 이 문서가 정하는 것과 정하지 않는 것

| 정하는 것 | 정하지 않는 것 (맡는 곳) |
|---|---|
| 영역별로 받는 라이선스와 받지 않는 라이선스(2장) | 어떤 DB 엔진, 격리 런타임, API 방식을 쓸지. T-041이 정했다(ADR-002, ADR-004, ADR-008). 이 문서는 후보를 그 결정에 맞춘다(5장 첫머리) |
| 라이선스 검사, SBOM, 취약점 확인 도구와 돌리는 때(3장) | 어떤 암호 방식과 키 계층을 쓸지(T-043 `data-protection.md`) |
| 버전 고정, 잠금 파일, 서명 확인, 가짜 패키지 확인, 새 의존성 기록(4장) | 범주별 최종 라이브러리 선택(Phase 4 모듈 설계) |
| 범주별 후보 라이브러리와 고르는 기준(5장) | Plugin 패키지의 서명과 SBOM 검사 절차(F-600 플러그인과 마켓 영역의 F-622, F-623) |
| 우리 코드 안의 가져오기 방향과 그 검사 방법(7장) | 구성 요소 경계와 역할 배치(`architecture.md`, T-041과 T-045). 트리 이름과 규칙 파일 형식(Phase 4 모듈 설계) |

Plugin 게시 단계의 SBOM 검사(SR-40)는 F-600 플러그인과 마켓 영역이 맡는다. 이 문서의 도구 결정(3장)은 그 검사에도 쓸 수 있는 후보를 함께 적는다. 그러나 Plugin 검사 절차 자체는 바꾸지 않는다.

### 1.3 규칙이 걸리는 네 영역

의존성은 어디에 들어가느냐에 따라 다른 규칙을 받는다.

1. **핵심**: `AGPL-3.0-only`이면서 상용 라이선스로도 파는 코드다. 서버(Go)와 웹 UI(TypeScript, React)가 여기에 든다. Go 바이너리에 링크되는 패키지와 웹 UI 번들에 들어가는 패키지가 대상이다.
2. **Apache-2.0 영역**: 플러그인 SDK, Plugin manifest 규격과 스키마, 외부에서 DuckDuck API를 부르는 클라이언트 라이브러리다(`licensing.md` 1장 표).
3. **외부 프로세스 도구**: 따로 실행되는 프로그램이다. 격리 런타임, 프록시, DB 엔진, 악성 코드 검사기 같은 것이 든다. 핵심 코드와 섞이지 않으므로 핵심 규칙의 대상이 아니다. 함께 배포할 때의 고지 의무는 따른다(`licensing.md` 3장 3번).
4. **배포물에 들어가지 않는 개발 도구**: 시험, 린트, 빌드, 검사에만 쓰고 배포물에 담기지 않는 것이다.

### 1.4 가정

- 가정 1: 법률 판단은 확인 안 됨이다. 이 문서는 라이선스 원문과 GNU, SPDX, Mozilla 같은 공개 자료에서 읽은 사실 위에 규칙을 세운다. 상용 라이선스와 함께 쓸 때의 판단은 법무 검토를 받기 전까지 보수적으로 둔다.
- 가정 2: 웹 UI의 JavaScript 번들은 사용자 브라우저로 내려가므로 배포로 본다. 그래서 번들에 든 패키지의 고지 의무가 생긴다(`의견`).
- 가정 3: 후보의 라이선스와 릴리스 날짜는 2026-12-11에 읽은 값이다. 라이선스는 판을 바꾸며 달라질 수 있으므로 고를 때 다시 확인한다.

---

## 2. 라이선스 규칙

이 장은 ADR-040(핵심), ADR-041(Apache-2.0 영역), ADR-042(외부 프로세스 도구)의 내용이다.

### 2.1 판정 순서

1. 패키지의 라이선스는 SPDX 식별자나 SPDX 식으로 적는다. 식별자는 SPDX 목록에 있는 것만 쓴다(`사실`: SPDX License List, 2026-11-25판, https://spdx.org/licenses/).
2. 출처는 공식 저장소의 LICENSE 파일이다. 패키지 저장소(npm 레지스트리, Go 모듈 프록시)의 표기와 대조한다. 둘이 다르면 LICENSE 파일을 따르고 기록에 다르다고 적는다.
3. SPDX 식은 아래처럼 읽는다.
   - `A OR B`: 고를 수 있다. 허용 목록에 든 쪽을 골라 기록한다. 예: DOMPurify의 `(MPL-2.0 OR Apache-2.0)`은 `Apache-2.0`으로 받는다.
   - `A AND B`: 둘 다 지켜야 한다. 둘 다 허용이어야 받는다.
   - `A WITH 예외`: 예외까지 합쳐 판정한다. `Apache-2.0 WITH LLVM-exception`은 받는다. `GPL-2.0-only WITH Classpath-exception-2.0`은 핵심에 받지 않는다. 예외가 있어도 고친 부분은 copyleft로 남기 때문이다.
4. 판정은 판마다 한다. 같은 프로젝트도 판을 바꾸며 라이선스를 바꾼다. 그래서 잠금 파일에 적힌 판을 기준으로 본다.
5. 직접 의존성만 보지 않는다. 배포물에 들어가는 간접 의존성도 모두 본다. Go는 바이너리에 링크된 패키지가, TypeScript는 번들에 들어간 패키지가 대상이다.
6. LICENSE가 없거나, SPDX 식별자로 옮길 수 없거나(`LicenseRef-`), 판단이 서지 않으면(`NOASSERTION`, npm의 `UNLICENSED`) 받지 않는다. 그 패키지는 법무 검토 후보로 기록한다.

### 2.2 핵심에 받는 라이선스 (허용)

핵심의 제3자 의존성은 아래 목록만 받는다. 목록에 없는 라이선스는 2.3절이나 2.4절에 들지 않아도 받지 않는다. 허용 목록 방식을 고른 이유는 ADR-040에 있다.

| SPDX 식별자 | 지킬 것 | 근거 |
|---|---|---|
| `MIT`, `X11` | 저작권 표시와 허락 문구를 배포물에 넣는다 | `사실`: GNU는 Expat(MIT)과 X11을 GPL과 호환되는 허용형으로 본다(https://www.gnu.org/licenses/license-list.html) |
| `MIT-0`, `0BSD` | 표시 의무가 없다. 출처 기록은 남긴다 | `사실`: 둘 다 OSI 승인이다(SPDX 목록의 `isOsiApproved`) |
| `BSD-2-Clause`, `BSD-3-Clause` | 저작권 표시와 조건 문구를 넣는다. 3조항은 이름을 홍보에 쓰지 않는다 | `사실`: GNU 목록에서 GPL과 호환된다 |
| `Apache-2.0` | 원문을 넣는다. 그 패키지에 NOTICE 파일이 있으면 그 내용도 넣는다(Apache-2.0 4조 d) | `사실`: GNU는 GPL 3판과 호환된다고 적는다. 2판과는 호환되지 않는다 |
| `Apache-2.0 WITH LLVM-exception` | `Apache-2.0`과 같다 | `사실`: SPDX 예외 목록에 있다 |
| `ISC` | 저작권 표시와 허락 문구를 넣는다 | `사실`: GNU 목록에서 GPL과 호환된다 |
| `Zlib`, `BSL-1.0` | 원문의 표시 조건을 따른다 | `사실`: GNU 목록에서 GPL과 호환된다 |
| `PostgreSQL` | 저작권 표시와 허락 문구를 넣는다 | `사실`: OSI 승인이다(SPDX 목록) |
| `BlueOak-1.0.0` | 원문을 넣는다 | `사실`: OSI 승인이다. npm의 간접 의존성에서 자주 보인다(`의견`) |
| `Python-2.0` | 원문을 넣는다 | `사실`: GNU 목록에서 GPL과 호환된다 |
| `Unicode-3.0`, `Unicode-DFS-2016` | 원문을 넣는다 | `사실`: OSI 승인이다(SPDX 목록) |
| `blessing` | SQLite의 퍼블릭 도메인 선언이다. 표시 의무가 없다 | `사실`: SPDX 목록의 "SQLite Blessing"이다. SQLite는 퍼블릭 도메인이라고 밝힌다(https://sqlite.org/copyright.html). GPL과 함께 쓸 수 있다는 판단은 `사실 기반 의견`이다 |
| `Unlicense`, `CC0-1.0` | 표시 의무가 없다. CC0은 특허를 허락하지 않으므로 알고리즘 구현체에는 쓰지 않는다 | `사실`: GNU는 둘 다 GPL과 호환된다고 적는다. `CC0-1.0`은 OSI 승인이 아니다(SPDX 목록). 특허 조건은 `의견` |

### 2.3 핵심에 검토 뒤 받는 라이선스 (검토 후 허용)

아래는 자동 검사가 통과시키지 않는다. 사람이 조건을 확인하고 기록(4.6절)에 남긴 뒤에만 받는다.

| SPDX 식별자 | 받는 조건 | 근거 |
|---|---|---|
| `MPL-2.0` | (1) 그 패키지의 파일을 고치지 않는다. 고치면 고친 파일을 MPL-2.0으로 공개한다. (2) "Incompatible With Secondary Licenses" 표시가 없어야 한다. (3) 고지 묶음에 그 판의 소스를 받을 곳을 적는다. (4) 법무 검토(`licensing.md` 3장 2번)가 끝나기 전에는 대안이 없는 범주에서만 받는다 | `사실`: GNU는 MPL-2.0 3.3조가 AGPL 3판과 간접 호환을 준다고 적는다. `사실`: MPL-2.0 본문은 Exhibit B 표시가 붙은 파일에 이 호환을 막는다(https://www.mozilla.org/en-US/MPL/2.0/). `의견`: 파일 단위 copyleft라 상용 라이선스 판매와 함께 갈 수 있어 보이나 확인 안 됨이다 |
| `Artistic-2.0`, `WTFPL` | 같은 일을 하는 허용형 후보가 없을 때만 받는다 | `사실`: GNU는 둘 다 GPL과 호환된다고 적는다. `사실`: `WTFPL`은 OSI 승인이 아니다. `의견`: 상용 판매에서 문구 해석이 불안하다 |
| `CC-BY-4.0` | 코드가 아닌 데이터와 문서에만 받는다. 표시 의무를 고지 묶음에 넣는다 | `사실`: GNU는 GPL과 호환되지만 소프트웨어에는 쓰지 말라고 적는다 |
| `OFL-1.1` | 글꼴에만 받는다(2.8절) | `사실`: GNU는 글꼴용 copyleft이고 소프트웨어와 묶어 팔면 된다고 적는다 |

### 2.4 핵심에 받지 않는 라이선스 (금지)

금지에는 이유가 셋 있다. 이유를 알아야 예외 요청을 판단할 수 있으므로 표에 함께 적는다.

| SPDX 식별자 | 이유 | 근거 |
|---|---|---|
| `GPL-2.0-only`, `GPL-2.0-or-later`, `GPL-3.0-only`, `GPL-3.0-or-later` | 가. 상용 라이선스로 다시 낼 수 없다 | `사실`: `licensing.md` 3장 2번 |
| `LGPL-2.1-only`, `LGPL-2.1-or-later`, `LGPL-3.0-only`, `LGPL-3.0-or-later` | 가. Go는 정적 링크가 기본이라 다시 링크할 수 있게 해 줄 의무를 지키기 어렵다 | `사실`: `licensing.md` 3장 2번. 링크 의무는 `의견` |
| `AGPL-3.0-only`, `AGPL-3.0-or-later` (제3자 코드) | 가 | `사실`: `licensing.md` 3장 2번 |
| `EPL-1.0`, `EPL-2.0`, `CDDL-1.0`, `CDDL-1.1`, `EUPL-1.1`, `EUPL-1.2`, `OSL-3.0`, `CPAL-1.0`, `MPL-1.1`, `MPL-2.0-no-copyleft-exception` | 가와 나. 나: AGPL-3.0 핵심과 합칠 수 없다 | `사실`: GNU는 CDDL과 EPL을 GPL과 호환되지 않는다고 적는다. EUPL-1.2는 자체로 GPL과 호환되지 않는다고 적는다 |
| `BSD-4-Clause`, `Apache-1.1`, `OpenSSL`, `JSON` | 나. `JSON`은 쓰임을 제한해 자유 소프트웨어도 아니다 | `사실`: GNU 목록. OpenSSL 3.0부터는 `Apache-2.0`이라 받는다 |
| `SSPL-1.0`, `BUSL-1.1`, `Elastic-2.0`, `PolyForm-Noncommercial-1.0.0`, `PolyForm-Small-Business-1.0.0`, Commons Clause를 붙인 라이선스, Redis Source Available License | 다. 쓰임이나 SaaS 운영을 제한한다 | `사실`: PA-17. 이 라이선스들은 OSI 승인이 아니다(SPDX 목록). Commons Clause와 RSAL은 SPDX 식별자가 없다 |
| `CC-BY-NC-*`, `CC-BY-ND-*`, `CC-BY-SA-*` | 가 또는 다 | `사실`: GNU는 CC 라이선스를 소프트웨어에 쓰지 말라고 적는다 |
| LICENSE 없음, `NOASSERTION`, `UNLICENSED`, `LicenseRef-*` | 판단할 수 없다 | `의견`: 모르는 것을 받으면 나중에 상용 판매를 막을 수 있다 |

### 2.5 Apache-2.0 영역의 규칙

이 영역의 코드는 Plugin 작성자가 가져다 쓴다. 이 영역이 지는 의무는 Plugin 작성자에게 그대로 넘어간다. 그래서 핵심보다 좁힌다.

1. 의존성은 2.2절 허용 목록만 받는다. 2.3절 "검토 후 허용"도 받지 않는다. `의견`: Plugin 작성자가 어떤 라이선스로 내든 추가 의무가 생기지 않게 하려는 것이다.
2. 이 영역의 코드는 핵심(`AGPL-3.0-only`) 코드를 가져오지 않는다. 반대로 핵심은 이 영역의 코드를 가져올 수 있다. `사실`: GNU는 Apache-2.0을 GPL 3판과 호환된다고 적는다. AGPL-3.0은 GPL-3.0과 결합을 허락한다(AGPL-3.0 13조).
3. 이 영역은 저장소 맨 위의 `spec/`, `sdk/`, `clients/` 세 디렉터리다(ADR-013). 디렉터리마다 Go 모듈(`go.mod`)과 npm 패키지(`package.json`)를 핵심과 따로 둔다(ADR-013 3번). 의존성 그래프가 섞이지 않아야 검사 도구가 영역마다 다른 규칙을 걸 수 있다(`사실 기반 의견`: 3장의 도구는 모듈과 잠금 파일 단위로 검사한다).
4. manifest 규격의 JSON Schema와 예시 파일도 `Apache-2.0`으로 낸다. Plugin 작성자가 복사해 쓰는 예시 코드도 같다.
5. 의존성에 NOTICE 파일이 있으면 SDK 배포물에 그 내용을 넣는다(Apache-2.0 4조 d).
6. 핵심은 이 영역의 모듈을 가져온다(ADR-013 3번). 그래서 이 영역의 의존성은 핵심 배포물에도 들어간다. 이 영역의 규칙(2.2절만)이 핵심 규칙보다 좁으므로 따로 걸 것은 없다(`사실 기반 의견`).

### 2.6 배포물에 들어가지 않는 개발 도구

시험, 린트, 빌드, 검사 도구는 배포물에 담기지 않으면 라이선스 의무가 배포로 생기지 않는다(`의견`: 배포가 의무를 만드는 copyleft의 일반 구조에서 끌어낸 판단이다. 법무 확인 안 됨). 그래서 아래처럼 완화한다.

1. 2.4절의 이유 "가"(copyleft)만 걸리는 도구는 개발 도구로 쓸 수 있다. 예: `MPL-2.0`인 axe-core를 접근성 시험에만 쓴다.
2. 이유 "다"(쓰임 제한)와 라이선스 없음은 개발 도구에도 받지 않는다. 쓰는 것 자체를 제한할 수 있기 때문이다(`의견`).
3. 개발 도구가 배포물에 코드를 넣으면 핵심 규칙을 따른다. 빌드 도구가 런타임 보조 코드를 번들에 넣는 경우가 있다. 그래서 라이선스 검사는 의존성 목록이 아니라 배포물(Go 바이너리, 웹 번들)에 든 것을 기준으로 돈다(3장).
4. CI에서 도는 도구는 라이선스와 별개로 공급망 규칙(4장)을 받는다. CI는 배포 키에 닿을 수 있기 때문이다(TH-37).

### 2.7 외부 프로세스로 함께 배포하는 도구의 고지 의무

외부 프로세스 도구는 따로 실행되는 프로그램이다. 핵심과는 명령줄 인자, 소켓, HTTP 같은 공개된 통로로만 이야기한다. 핵심 Go 바이너리에 링크하거나 웹 번들에 넣지 않는다. 이 경계를 지키는 한 `licensing.md` 3장 1번의 허용형 제한을 받지 않는다. 그러나 설치 꾸러미나 컨테이너 이미지에 넣어 함께 내면 그 도구의 라이선스가 정한 의무를 진다.

| 라이선스 종류 | 함께 배포할 때 할 일 | 근거 |
|---|---|---|
| 허용형(`Apache-2.0`, `MIT`, `BSD-*`, `PostgreSQL` 등) | 원문, 저작권 표시, NOTICE를 고지 묶음에 넣는다 | `사실`: 각 라이선스 원문의 조건 |
| `GPL-2.0-*`, `GPL-3.0-*` | 원문을 넣는다. 배포한 판의 대응 소스를 같은 곳에서 받을 수 있게 둔다. 도구를 고치지 않는다. 고치면 고친 소스도 둔다 | `사실`: GPL-2.0 3조, GPL-3.0 6조가 실행 파일을 배포할 때 대응 소스 제공을 요구한다. `사실`: GPL-2.0 2조 마지막 문단은 단순히 함께 담은 것(aggregation)에는 GPL이 미치지 않는다고 적는다 |
| `AGPL-3.0-*` | GPL-3.0과 같다. 더해 고친 판을 네트워크 서비스로 쓰면 사용자에게 소스를 준다(13조). 원칙은 고치지 않는 것이다 | `사실`: AGPL-3.0 13조 |
| `MPL-2.0` | 원문을 넣는다. 그 판의 소스를 받을 곳을 적는다 | `사실`: MPL-2.0 3.2조 |
| 쓰임 제한(`BUSL-1.1`, `SSPL-1.0`, `Elastic-2.0` 등) | 함께 배포하지 않는다. SaaS에서도 운영하지 않는다. 사용자가 따로 운영하는 것에 연결하는 것은 사용자의 선택이다 | `사실`: PA-17. `의견`: 연결만 하는 경우의 판단은 확인 안 됨이다 |

T-041은 셀프 호스팅 설치 묶음에 아래 도구를 함께 띄운다고 정했다(`architecture.md` 1장과 4.2절, ADR-002 6번, ADR-004). 고지 묶음의 첫 대상이다.

| 도구 | 라이선스 | 함께 낼 때 할 일 |
|---|---|---|
| PostgreSQL | `PostgreSQL` ([COPYRIGHT](https://github.com/postgres/postgres/blob/HEAD/COPYRIGHT)) | 원문과 저작권 표시. pgvector를 쓰면 그 확장(`PostgreSQL`)도 같다 |
| gVisor `runsc` | `Apache-2.0 AND MIT AND BSD-3-Clause` ([LICENSE](https://github.com/google/gvisor/blob/HEAD/LICENSE)) | 세 원문과 저작권 표시 |
| 컨테이너 런타임 (엔진은 정해지지 않았다) | 후보 셋(Docker Engine, containerd, Podman)과 그 기본 OCI 런타임 runc 모두 `Apache-2.0` (5.4.1절) | 원문과 NOTICE |
| 위 도구를 담은 컨테이너 이미지의 OS 패키지 | 이미지마다 다르다. GPL이 섞일 수 있다(`의견`) | 아래 3번과 5번 |

설치 묶음이 위 도구를 OS 패키지 관리자에서 받게만 하면 배포하는 쪽은 그 패키지 저장소다. 이때도 고지 묶음에 무엇을 받는지 적어 두면 사용자가 확인하기 쉽다(`의견`).

고지 방법은 아래와 같다.

1. 배포물마다 고지 묶음(`THIRD_PARTY_NOTICES`)과 SBOM을 함께 낸다. 고지 묶음은 SBOM에서 만든다. 손으로 쓰면 빠지는 것이 생긴다(`의견`).
2. 컨테이너 이미지는 이미지 안에 라이선스 원문을 두고, OCI 이미지 라벨 `org.opencontainers.image.licenses`에 SPDX 식을 적는다(`사실`: OCI image-spec annotations, https://github.com/opencontainers/image-spec/blob/main/annotations.md).
3. 컨테이너 베이스 이미지의 OS 패키지도 대상이다. 셸이나 기본 명령 도구는 GPL인 경우가 많다(`의견`). 그래서 이미지 SBOM은 OS 패키지까지 담는다(3장).
4. 웹 UI는 번들과 함께 라이선스 목록 파일을 내고, 화면의 정보 메뉴에서 볼 수 있게 한다. 화면 위치는 F-700 응답과 알림 영역의 F-730이 정한다.
5. GPL 도구의 대응 소스는 배포물과 같은 곳(릴리스 페이지, 이미지 저장소)에 둔다. 서면 제의(written offer)보다 관리가 쉽다(`의견`).

### 2.8 코드가 아닌 자산

| 자산 | 받는 라이선스 | 근거 |
|---|---|---|
| 글꼴 | `OFL-1.1`, 허용형. 글꼴 파일을 웹 UI와 함께 내고 원문을 넣는다 | `사실`: GNU는 OFL이 소프트웨어와 함께 팔면 되는 글꼴용 라이선스라 적는다. Pretendard 같은 공개 글꼴 이름은 써도 된다(OD-18) |
| 아이콘과 그림 | 허용형. `CC-BY-4.0`은 검토 후 허용 | 2.2절, 2.3절과 같다 |
| 알림음("duck duck") | 직접 만든 것이나 `CC0-1.0`. 표시 의무가 있는 소리는 검토 후 허용 | `의견`: 알림음은 제품 정체성이라 권리가 분명해야 한다(R-18) |
| 데이터(규칙 묶음, 사전, 국가 코드 등) | 허용형, `CC0-1.0`, `CC-BY-4.0`(검토 후). 공유 조건(share-alike)이 붙은 데이터는 받지 않는다 | `의견`: 데이터가 핵심 배포물에 들어가면 코드와 같은 판매 제약을 만든다 |
| 모델 가중치(PII 탐지, 임베딩) | 허용형만 받는다. 쓰임을 제한하는 모델 라이선스는 받지 않는다 | `사실`: F-400 가드 영역의 F-412와 F-900 지식과 기억 영역의 F-903이 로컬 모델을 쓸 수 있다. `사실`: guard-dlp 조사는 OpenAI Privacy Filter를 Apache 2.0이라 적었다(`research/guard-dlp.md` 2.4절). 제한 판단은 `의견` |

---

## 3. 확인 도구

이 장은 ADR-043(Go 도구), ADR-044(TypeScript 도구), ADR-045(SBOM 형식과 만드는 때)의 내용이다. 2장의 규칙과 4장의 공급망 규칙은 사람이 지키기 어렵다. 그래서 도구가 의존성을 더할 때와 CI에서 자동으로 확인하게 한다.

### 3.1 도구를 고르는 기준

1. **도구 자신의 라이선스**: 검사 도구는 배포물에 들어가지 않는 개발 도구다. 그래서 2.6절을 따른다. copyleft 도구는 쓸 수 있고 쓰임을 제한하는 도구는 쓰지 않는다.
2. **유지 상태**: 최근 12개월 안에 릴리스가 있고 저장소가 보관(archived) 상태가 아니어야 한다(`의견`: 취약점 데이터와 라이선스 분류표가 낡으면 검사 결과를 믿을 수 없다).
3. **판정 근거**: 라이선스 검사 도구가 LICENSE 파일을 직접 읽는지, 패키지 저장소의 메타데이터만 읽는지 구분한다. 메타데이터는 게시자가 적은 값이라 틀릴 수 있다(`의견`).
4. **판정 범위**: 배포물에 실제로 들어간 것을 보는지(바이너리, 번들), 잠금 파일 전체를 보는지 구분한다. 2.1절 5번에 따라 배포물 기준이 우선이다.
5. **받는 방법**: 판을 고정하고 체크섬이나 서명으로 확인할 수 있어야 한다(4.4절). 검사 도구도 공격 통로가 된다(4.1절의 Trivy 사건).
6. **도구 수**: 같은 일을 하는 도구를 여럿 두지 않는다. 도구가 늘면 받는 바이너리와 설정이 늘고, 그만큼 공급망 표면도 넓어진다(`의견`).

### 3.2 후보 도구

도구의 라이선스는 공식 저장소의 LICENSE 파일에서 읽었다. 최근 판의 시각은 Go 도구는 Go 모듈 프록시(`proxy.golang.org`), npm 도구는 npm 레지스트리, 그 밖은 GitHub 릴리스 피드에서 읽었다. 모두 2026-12-11에 확인했다.

| 도구 | 하는 일 | 대상 | 도구 라이선스 | 최근 판 (날짜) | 평가 |
|---|---|---|---|---|---|
| go-licenses v2 (https://github.com/google/go-licenses) | 라이선스 검사, 고지용 원문 모으기 | Go 패키지 | `Apache-2.0` ([LICENSE](https://github.com/google/go-licenses/blob/HEAD/LICENSE)) | v2.0.1 (2025-09-08) | 빌드할 패키지가 가져오는 패키지를 따라가며 모듈 소스의 LICENSE 파일을 분류한다. `check`가 금지 분류를 거르고 `save`가 고지용 원문을 모은다. README에 "Google 공식 지원 제품이 아니다"라고 적혀 있다. Go가 아닌 코드는 보지 못한다 |
| grant (https://github.com/anchore/grant) | SBOM 기반 라이선스 검사 | 디렉터리, 이미지, SBOM | `Apache-2.0` ([LICENSE](https://github.com/anchore/grant/blob/HEAD/LICENSE)) | v0.8.0 (2026-11-16) | 허용과 금지 목록으로 판정한다. SBOM의 라이선스 필드에 기대므로 SBOM의 품질만큼만 맞다. 아직 0.x 판이다 |
| lichen (https://github.com/uw-labs/lichen) | Go 바이너리 라이선스 검사 | Go 바이너리 | `MIT` ([LICENSE](https://github.com/uw-labs/lichen/blob/HEAD/LICENSE)) | v0.1.7 (2022-05-04) | 4년 넘게 릴리스가 없다. 후보에서 뺀다 |
| govulncheck (https://github.com/golang/vuln) | 취약점 확인 | Go 소스, Go 바이너리 | `BSD-3-Clause` ([LICENSE](https://github.com/golang/vuln/blob/HEAD/LICENSE)) | v1.11.0 (2026-12-10) | Go 팀이 만든다. 내 코드가 취약한 함수를 실제로 부르는 경우만 알린다. `-mode binary`로 빌드한 바이너리도 본다(`사실`: https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck). reflect로 부르는 호출은 보지 못한다 |
| OSV-Scanner v2 (https://github.com/google/osv-scanner) | 취약점 확인, 라이선스 요약 | Go, npm 잠금 파일, 컨테이너 이미지 | `Apache-2.0` ([LICENSE](https://github.com/google/osv-scanner/blob/HEAD/LICENSE)) | v2.7.1 (2026-11-09) | OSV 데이터베이스를 쓰므로 악성 패키지 항목(`MAL-`)도 걸린다. `--licenses` 허용 목록 검사는 deps.dev 데이터를 쓴다. LICENSE 파일을 직접 읽지 않는다(`사실`: https://google.github.io/osv-scanner/usage/license-scanning/) |
| Trivy (https://github.com/aquasecurity/trivy) | 취약점, 라이선스, SBOM | 파일 시스템, 이미지 | `Apache-2.0` ([LICENSE](https://github.com/aquasecurity/trivy/blob/HEAD/LICENSE)) | v0.77.0 (2026-12-01) | 한 도구로 거의 모든 검사를 한다. 라이선스는 Google 분류(Forbidden, Restricted 등)로 나눈다(`사실`: https://trivy.dev/latest/docs/scanner/license/). 2026-03에 배포 경로가 뚫린 적이 있다(4.1절) |
| Syft (https://github.com/anchore/syft) | SBOM 만들기 | 바이너리, 디렉터리, 이미지 | `Apache-2.0` ([LICENSE](https://github.com/anchore/syft/blob/HEAD/LICENSE)) | v1.57.2 (2026-11-16) | Go 바이너리, npm 잠금 파일, 이미지의 OS 패키지를 한 도구로 본다. CycloneDX와 SPDX를 모두 낸다 |
| Grype (https://github.com/anchore/grype) | 취약점 확인 | SBOM, 이미지 | `Apache-2.0` ([LICENSE](https://github.com/anchore/grype/blob/HEAD/LICENSE)) | v0.122.1 (2026-11-18) | Syft의 SBOM을 받아 검사한다. OSV-Scanner와 하는 일이 겹친다 |
| cyclonedx-gomod (https://github.com/CycloneDX/cyclonedx-gomod) | Go SBOM 만들기 | Go 모듈, 바이너리 | `Apache-2.0` ([LICENSE](https://github.com/CycloneDX/cyclonedx-gomod/blob/HEAD/LICENSE)) | v1.12.0 (2026-08-21) | Go 전용이다. 이미지에는 다른 도구가 필요하다 |
| `pnpm licenses list`, `pnpm sbom` (https://github.com/pnpm/pnpm) | 라이선스 목록, SBOM | pnpm 잠금 파일 | `MIT` ([LICENSE](https://github.com/pnpm/pnpm/blob/HEAD/LICENSE)) | 12.29.0 (2026-12-10) | 패키지 관리자에 들어 있어 따로 받을 것이 없다. `pnpm sbom`은 CycloneDX 1.5~1.7과 SPDX 2.3 JSON을 낸다(`사실`: https://pnpm.io/cli/sbom). 허용 목록 판정 기능은 없다(`사실`: https://pnpm.io/cli/licenses) |
| `npm sbom` (https://github.com/npm/cli) | SBOM | npm 프로젝트 | `Artistic-2.0` ([LICENSE](https://github.com/npm/cli/blob/HEAD/LICENSE)) | 12.2.3 (2026-11-18) | npm에 들어 있다. CycloneDX와 SPDX를 낸다(`사실`: https://docs.npmjs.com/cli/v11/commands/npm-sbom) |
| cyclonedx-npm (https://github.com/CycloneDX/cyclonedx-node-npm) | SBOM | npm 프로젝트 | `Apache-2.0` ([LICENSE](https://github.com/CycloneDX/cyclonedx-node-npm/blob/HEAD/LICENSE)) | 7.0.1 (2026-11-13) | npm 전용이다. 패키지 관리자에 든 `sbom` 명령으로 같은 일을 하므로 따로 받지 않는다 |
| license-checker-rseidelsohn (https://github.com/RSeidelsohn/license-checker-rseidelsohn) | 라이선스 검사 | `node_modules` | `BSD-3-Clause` ([LICENSE](https://github.com/RSeidelsohn/license-checker-rseidelsohn/blob/HEAD/LICENSE)) | 5.0.1 (2026-05-27) | 허용 목록(`--onlyAllow`) 판정을 한다. README가 6.0.0을 마지막 판으로 하고 `@lizenz/checker`(https://github.com/lizenz-tooling/checker, `BSD-3-Clause`, 0.0.2)로 옮긴다고 알린다. 옮겨 가는 중이라 지금 고르지 않는다. pnpm의 `node_modules` 구조에서 제대로 도는지도 확인 안 됨이다 |
| license-checker (https://github.com/davglass/license-checker) | 라이선스 검사 | `node_modules` | `BSD-3-Clause` ([LICENSE](https://github.com/davglass/license-checker/blob/HEAD/LICENSE)) | 25.0.1 (2019-01-10) | 7년 가까이 릴리스가 없다. 후보에서 뺀다 |
| rollup-plugin-license (https://github.com/mjeanroy/rollup-plugin-license) | 번들 라이선스 검사, 고지 파일 | 번들에 든 모듈 | `MIT` ([LICENSE](https://github.com/mjeanroy/rollup-plugin-license/blob/HEAD/LICENSE)) | 3.7.2 (2026-11-09) | 번들에 실제로 들어간 모듈만 본다. 허용 목록 검사와 고지 파일 쓰기를 함께 한다. Vite 8은 Rollup 대신 Rolldown을 쓴다(`사실`: https://vite.dev/blog/announcing-vite8). 이 플러그인이 Rolldown에서 그대로 도는지는 확인 안 됨이다(SP 후보) |
| dependency-review-action (https://github.com/actions/dependency-review-action) | PR에서 새 의존성의 라이선스와 취약점 확인 | GitHub 의존성 그래프 | `MIT` ([LICENSE](https://github.com/actions/dependency-review-action/blob/HEAD/LICENSE)) | v5.0.1 (2026-11-17) | PR이 더한 의존성만 보여 줘서 검토에 편하다. GitHub에 묶인다 |
| ScanCode Toolkit (https://github.com/aboutcode-org/scancode-toolkit) | 소스 파일 단위 라이선스 찾기 | 소스 트리 | `Apache-2.0 AND CC-BY-4.0` ([NOTICE](https://github.com/aboutcode-org/scancode-toolkit/blob/HEAD/NOTICE). 코드는 Apache-2.0, 라이선스 데이터는 CC-BY-4.0) | v33.0.0 (2026-12-01) | 파일 머리의 라이선스 문구까지 찾는다. 무겁고 Python 실행 환경이 필요하다. 법무 검토 때 한 번씩 쓰는 도구로 본다 |
| OpenSSF Scorecard (https://github.com/ossf/scorecard) | 저장소 보안 관행 점수 | GitHub 저장소 | `Apache-2.0` ([LICENSE](https://github.com/ossf/scorecard/blob/HEAD/LICENSE)) | v5.7.0 (2026-11-18) | 새 의존성의 유지 상태를 볼 때 참고한다. 점수는 판정 기준으로 쓰지 않는다 |
| zizmor (https://github.com/zizmorcore/zizmor) | GitHub Actions workflow 정적 검사 | workflow 파일 | `MIT` ([LICENSE](https://github.com/zizmorcore/zizmor/blob/HEAD/LICENSE)) | v1.33.1 (2026-11-22) | 커밋 SHA로 고정하지 않은 Action, 비밀값이 새는 설정을 찾는다 |
| slsa-verifier (https://github.com/slsa-framework/slsa-verifier) | 출처 증명 확인 | 릴리스 바이너리 | `Apache-2.0` ([LICENSE](https://github.com/slsa-framework/slsa-verifier/blob/HEAD/LICENSE)) | v2.7.1 (2025-06-25) | SLSA 출처 증명을 확인한다. 2026-12-11에 본 저장소는 보관(archived) 상태다. 후보에서 뺀다 |
| Renovate (https://github.com/renovatebot/renovate) | 의존성 판 올리기 PR | Go, npm, Actions, 이미지 | `AGPL-3.0` ([license](https://github.com/renovatebot/renovate/blob/HEAD/license)) | 45.28.5 (2026-12-10) | 개발 도구라 2.6절 1번에 따라 쓸 수 있다. 쓸지는 Phase 5가 정한다(4.7절) |

### 3.3 Go에서 쓰는 도구 (ADR-043)

| 목적 | 도구 | 돌리는 곳 |
|---|---|---|
| 라이선스 검사 | go-licenses v2 `check`. `main` 패키지마다, 배포하는 `GOOS`와 `GOARCH`마다 돈다. 허용 목록은 2.2절, 예외는 2.3절 검토 기록에서 만든다 | 모든 PR, 릴리스 빌드 |
| 고지용 원문 모으기 | go-licenses v2 `save` | 릴리스 빌드 |
| 취약점 확인 (소스) | govulncheck | 모든 PR, 기본 브랜치에서 하루 한 번 |
| 취약점 확인 (바이너리) | govulncheck `-mode binary` | 릴리스 빌드 |
| 악성 패키지와 2차 취약점 확인 | OSV-Scanner v2 (`go.mod`) | 모든 PR, 하루 한 번 |
| SBOM | Syft (ADR-045) | 릴리스 빌드 |

go-licenses가 Google 공식 지원 제품이 아니고 최근 릴리스가 2025-09라는 점은 위험으로 남는다. 그래서 OSV-Scanner의 `--licenses` 요약을 같은 허용 목록으로 함께 돌려, 두 결과가 다르면 사람이 본다(`의견`). go-licenses가 1년 넘게 릴리스가 없으면 grant로 바꾸는 것을 다시 검토한다.

### 3.4 TypeScript에서 쓰는 도구 (ADR-044)

패키지 관리자는 아직 정해지지 않았다. `architecture.md`(T-041)에도 정한 것이 없다(6.3절). 그래서 pnpm을 고르는 경우와 npm을 고르는 경우를 나눠 적는다.

| 목적 | pnpm일 때 | npm일 때 | 돌리는 곳 |
|---|---|---|---|
| 라이선스 검사 (번들 기준) | rollup-plugin-license의 허용 목록 검사 | 같음 | 빌드할 때마다 |
| 라이선스 검사 (잠금 파일 기준) | OSV-Scanner `--licenses` | 같음 | 모든 PR |
| 고지 파일 | rollup-plugin-license가 쓰는 목록 파일 | 같음 | 릴리스 빌드 |
| 취약점과 악성 패키지 확인 | OSV-Scanner (`pnpm-lock.yaml`) | OSV-Scanner (`package-lock.json`) | 모든 PR, 하루 한 번 |
| 레지스트리 서명 확인 | 확인 안 됨 (4.3절 8번) | `npm audit signatures` | 모든 PR |
| SBOM | `pnpm sbom` (ADR-045) | `npm sbom` | 릴리스 빌드 |

rollup-plugin-license가 Vite 8(Rolldown)에서 돌지 않으면 `pnpm licenses list --prod --json`의 결과를 허용 목록과 대조하는 CI 단계로 바꾼다. 이 경우 번들이 아니라 운영 의존성 전체를 보므로 범위가 넓어진다. 넓은 쪽은 덜 받는 쪽이라 안전하다(`의견`).

### 3.5 언제 돌리나

| 때 | 하는 일 |
|---|---|
| 새 의존성을 더하는 PR | 3.3절과 3.4절의 라이선스와 취약점 확인을 돌리고, 4.6절 기록을 사람이 검토한다. GitHub를 쓰면 dependency-review-action으로 새로 들어온 의존성만 따로 보여 준다 |
| 모든 PR과 기본 브랜치 푸시 | 잠금 파일을 바꾸지 않는 설치(4.3절 2번), 라이선스 검사, 취약점 확인, workflow 검사(zizmor), 코드 의존 방향 검사(7.6절) |
| 릴리스 빌드 | 배포물마다 SBOM, 고지 묶음, 바이너리 취약점 확인, 이미지 취약점 확인. 하나라도 실패하면 릴리스하지 않는다 |
| 매일 한 번 | 기본 브랜치에서 취약점 확인을 다시 돌린다. 새로 나온 취약점과 악성 패키지 항목을 잡기 위해서다 |
| 판을 올릴 때 | 라이선스 검사를 다시 돌린다. 같은 프로젝트도 판을 바꾸며 라이선스를 바꾼다 |

### 3.6 SBOM 형식과 만드는 때 (ADR-045)

1. SBOM은 CycloneDX JSON으로 만든다. 사양 판은 만드는 도구가 함께 지원하는 판으로 고정한다.
2. 배포물마다 하나씩 만든다. Go 바이너리, 웹 UI 번들, 컨테이너 이미지가 각각 배포물이다.
3. Go 바이너리와 이미지는 Syft로 만든다. 웹 UI는 패키지 관리자의 `sbom` 명령으로 만든다.
4. SBOM과 고지 묶음은 배포물과 함께 릴리스에 붙인다. 서명과 출처 증명은 SR-44의 일이라 Phase 5 운영 문서가 정한다.
5. 다른 곳에서 SPDX를 요구하면 같은 도구로 SPDX도 낸다. Syft, `pnpm sbom`, `npm sbom`은 모두 SPDX를 낼 수 있다.
6. F-600 플러그인과 마켓 영역의 F-623이 Plugin에서 SBOM을 직접 만들 때도 같은 형식을 쓰면 검사 도구를 함께 쓸 수 있다. 그 결정은 F-600 영역에 제안으로 넘긴다.

---

## 4. 공급망 규칙

이 장은 ADR-046(잠금 파일과 설치), ADR-047(새 의존성 기록과 검토), ADR-048(CI 도구와 이미지 고정)의 내용이다. 라이선스가 맞아도 받은 코드가 바꿔치기되면 소용이 없다. 이 장은 받은 코드가 공식 출처의 그 판인지 확인하는 규칙이다.

### 4.1 규칙을 만든 사건

아래 세 사건은 모두 공개 기록이 있다. 규칙마다 어느 사건을 막으려는 것인지 적는다.

| 사건 | 일어난 일 | 막는 규칙 | 출처 |
|---|---|---|---|
| Go 가짜 모듈 `github.com/boltdb-go/bolt` (2021-11 게시, 2025-02 공개) | 널리 쓰는 `github.com/boltdb/bolt`와 이름이 닮은 모듈에 원격 조종 백도어가 들어 있었다. Go 모듈 미러가 그 판을 캐시한 뒤 공격자는 저장소를 깨끗한 코드로 되돌렸다. 그래서 저장소를 읽어서는 찾을 수 없었다 | 4.5절 이름 확인, 3장 취약점 확인(악성 판 데이터) | `사실`: GO-2025-3451, https://pkg.go.dev/vuln/GO-2025-3451 와 https://osv.dev/vulnerability/MAL-2025-2545, Socket 보고 https://socket.dev/blog/malicious-package-exploits-go-module-proxy-caching-for-persistence |
| npm 자기 복제 웜 Shai-Hulud (2025-09, 2025-11 다시) | 탈취한 npm 토큰으로 유지자의 다른 패키지에 악성 코드를 넣어 퍼졌다. 첫 물결에서 500개가 넘는 패키지가 감염됐다 | 4.3절 새 판 유예, 설치 스크립트 차단, 잠금 파일 | `사실`: CISA 경보 2025-09-23, https://www.cisa.gov/news-events/alerts/2025/09/23/widespread-supply-chain-compromise-impacting-npm-ecosystem |
| Trivy와 `trivy-action` 공격 (2026-03) | 공격자가 `aquasecurity/trivy-action`의 판 태그 대부분을 악성 커밋으로 강제로 옮겼다. 그 태그를 쓴 CI에서 비밀값을 훔치는 코드가 돌았다. Trivy 0.69.4 바이너리와 Docker Hub의 0.69.5, 0.69.6 이미지도 악성이었다 | 4.4절 Action 커밋 고정, 도구 체크섬 확인, 이미지 digest 고정 | `사실`: GHSA-69fq-xp46-6x23, https://github.com/aquasecurity/trivy/security/advisories/GHSA-69fq-xp46-6x23. 태그 수는 출처마다 75개와 76개로 다르다(https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/) |

세 번째 사건은 검사 도구 자체가 공격 통로가 될 수 있음을 보여 준다. 그래서 3장의 도구 결정은 도구의 라이선스뿐 아니라 받는 방법까지 정한다(`사실 기반 의견`).

### 4.2 Go 모듈

1. `go.mod`와 `go.sum`을 저장소에 넣는다. Go는 받은 모듈의 해시를 `go.sum`과 견주고, 다르면 보안 오류를 내며 받은 파일을 버린다(`사실`: https://go.dev/ref/mod 의 "Authenticating modules").
2. `GOSUMDB`를 끄지 않는다. 기본값 `sum.golang.org`는 `go.sum` 줄을 담은 투명 로그다. 누가 기록을 바꿨는지 제3자가 확인할 수 있다(`사실`: 같은 문서 "Checksum database"). 핵심은 공개 모듈만 쓰므로 `GONOSUMDB`와 `GOPRIVATE`를 둘 이유가 없다(`의견`).
3. CI 빌드는 `go.mod`를 바꾸지 않는다. Go 1.16부터 빌드 명령은 `-mod=readonly`처럼 동작한다. `go.mod`를 고쳐야 하면 오류를 낸다(`사실`: 같은 문서). CI는 `go mod tidy`를 돌린 뒤 `go.mod`와 `go.sum`에 차이가 없는지도 본다.
4. `go.mod`의 `toolchain` 줄로 Go 판을 고정한다. Go가 내려받는 툴체인도 체크섬 데이터베이스로 확인한다. `GOSUMDB=off`이면 툴체인 내려받기가 실패한다(`사실`: https://go.dev/doc/toolchain).
5. 개발 도구(검사기, 코드 생성기)는 핵심 모듈과 다른 `go.mod`에 Go 1.24의 `tool` 지시어로 적는다. `tool` 지시어는 도구 판을 `go.mod`에 고정한다(`사실`: https://go.dev/doc/go1.24). 따로 두는 이유는 도구의 의존성이 핵심의 의존성 그래프에 섞이지 않게 하려는 것이다(`의견`).
6. `replace` 지시어로 포크나 로컬 경로를 쓰면 4.6절 기록에 이유와 되돌릴 조건을 적는다.
7. 지원되는 Go 판만 쓴다. Go는 새 판 두 개가 나올 때까지 한 판을 지원한다(`사실`: https://go.dev/doc/devel/release). 2026-12-11 기준 지원 판은 1.26과 1.27이다.

### 4.3 npm 패키지 (웹 UI와 TypeScript SDK)

패키지 관리자는 아직 정해지지 않았다(6.3절). 아래는 pnpm과 npm 각각에서 같은 목적을 이루는 설정이다. 패키지 관리자 후보와 비교는 5.3절에 있다.

1. 잠금 파일을 저장소에 넣는다. 잠금 파일은 패키지마다 판과 `integrity`(SHA-512 해시)를 담는다.
2. CI 설치는 잠금 파일을 바꾸지 않는 명령으로 한다. pnpm은 `pnpm install --frozen-lockfile`, npm은 `npm ci`다.
3. `package.json`에는 범위 기호(`^`, `~`) 없이 정확한 판을 적는다(`의견`: 잠금 파일이 있어도 판을 올릴 때 무엇이 바뀌는지 보이게 하려는 것이다).
4. 의존성의 설치 스크립트를 돌리지 않는다. pnpm은 허락 목록 `allowBuilds`에 없는 의존성의 빌드 스크립트를 돌리지 않는다. `strictDepBuilds`의 기본값이 `true`라 검토하지 않은 빌드 스크립트가 있으면 설치가 실패한다(`사실`: https://pnpm.io/settings/build). npm은 `ignore-scripts=true`를 둔다. 빌드 스크립트가 꼭 필요한 패키지는 4.6절 기록에 이유를 적고 하나씩 허락한다.
5. 새 판은 4320분(3일)이 지난 뒤에 받는다. pnpm은 `minimumReleaseAge`가 이 일을 하고 간접 의존성에도 걸린다. 현재 문서의 기본값은 1440분이다(`사실`: https://pnpm.io/settings/dependency-resolution). 3일은 `사실 기반 의견`이다. Trivy 공격에서 악성 태그가 열려 있던 시간은 약 12시간이었다(GHSA-69fq-xp46-6x23). 하루로는 주말에 퍼진 공격을 놓칠 수 있다(`의견`). 보안 수정이 급하면 `minimumReleaseAgeExclude`로 그 패키지만 풀고 기록에 남긴다. npm에도 `min-release-age`(일 단위)가 11.10.0에서 생겼다는 2차 자료가 있으나 npm 공식 문서에서는 확인 안 됨이다.
6. pnpm은 `trustPolicy: no-downgrade`를 켠다. 이전 판보다 신뢰 수준이 내려간 판(예: 출처 증명이 사라진 판)이면 설치가 실패한다(`사실`: https://pnpm.io/settings/dependency-resolution). 토큰을 훔쳐 손으로 올린 판을 거르는 데 쓴다(`사실 기반 의견`: Shai-Hulud는 탈취한 토큰으로 올렸다).
7. pnpm의 `blockExoticSubdeps` 기본값 `true`를 유지한다. 간접 의존성이 git 저장소나 tarball 주소에서 받는 것을 막는다(`사실`: 같은 문서).
8. npm을 쓰면 CI에서 `npm audit signatures`를 돌린다. 받은 패키지의 레지스트리 서명과 출처 증명(provenance)을 확인한다(`사실`: https://docs.npmjs.com/cli/v11/commands/npm-audit). pnpm에서 같은 확인을 하는 방법은 확인 안 됨이다(SP 후보).
9. 레지스트리는 공식 `https://registry.npmjs.org/` 하나만 쓴다. 사설 레지스트리와 섞으면 같은 이름의 공개 패키지가 끼어들 수 있다(`의견`).

### 4.4 컨테이너 이미지, 외부 도구, CI

1. 베이스 이미지와 외부 프로세스 도구의 이미지는 태그가 아니라 digest(`@sha256:...`)로 적는다. 태그는 옮길 수 있다(`사실`: Trivy 공격에서 Docker Hub에 악성 판 이미지가 올라왔다). Plugin 이미지도 digest로 고정한다는 규칙은 이미 F-500 샌드박스 영역의 F-540과 F-600 플러그인과 마켓 영역의 F-612에 있다.
2. 이미지 공급자가 서명(cosign 등)을 내면 받을 때 확인한다. 서명을 내지 않으면 digest 고정만 한다.
3. CI가 받는 도구 바이너리는 판을 고정한다. Go로 만든 도구는 `go install 모듈@판`이나 4.2절 5번의 `tool` 지시어로 받는다. 그러면 체크섬 데이터베이스가 확인한다(`사실 기반 의견`: Go 도구도 모듈로 받기 때문이다). Go로 받을 수 없는 도구는 릴리스의 체크섬 파일로 SHA-256을 확인하고, 공급자가 서명이나 출처 증명을 내면 그것도 확인한다.
4. GitHub Actions는 전체 커밋 SHA로 적는다. 저장소 설정에서 "Require actions to be pinned to a full-length commit SHA" 정책을 켠다(`사실`: 2025-08-15 변경 기록, https://github.blog/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions/).
5. GitHub Actions workflow 잠금 파일(`.github/workflows/actions.lock`)을 함께 쓰는 것을 ADR-048에서 제안한다. 잠금 파일은 Action과 그 간접 의존성의 커밋을 기록한다. "Require lockfile" 정책으로 강제할 수 있다(`사실`: 2026-10-28 변경 기록, https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/). 이 기능은 나온 지 두 달이 안 됐다. 그래서 SHA 고정을 대신하지 않고 더하는 것으로 둔다(`의견`).
6. 외부 기여 PR의 빌드에는 비밀값을 주지 않는다. 이것은 SR-44의 내용이고 운영 절차는 Phase 5가 정한다(OD-83).

### 4.5 이름이 비슷한 가짜 패키지 확인

새 의존성을 넣을 때 사람이 아래를 확인하고 4.6절 기록에 남긴다. 자동 검사는 알려진 악성 패키지만 거를 수 있다. 처음 보는 가짜는 사람이 이름의 출처를 따라가야 찾는다(`의견`).

1. 이름은 공식 출처에서 패키지 쪽으로 따라간다. 프로젝트 공식 문서나 공식 저장소 README에 적힌 import 경로와 설치 명령을 복사한다. 검색 결과나 AI 제안에서 이름을 가져오지 않는다. 패키지 페이지의 `repository` 필드는 게시자가 마음대로 적을 수 있으므로 반대 방향의 확인으로는 부족하다(`의견`).
2. Go는 모듈 경로가 곧 저장소 주소다. 소유자 이름까지 공식 문서와 글자 단위로 맞춘다. `boltdb`와 `boltdb-go`처럼 소유자만 다른 경로가 가짜의 전형이다(`사실`: GO-2025-3451).
3. npm은 스코프(`@scope/`)까지 맞춘다. 레지스트리의 `repository` 필드가 공식 저장소를 가리키는지, 첫 게시일과 유지자가 공식 저장소의 기록과 맞는지 본다.
4. 이름이 옮겨진 패키지는 새 이름을 공식 공지에서 확인한다. 예를 들어 YAML 모듈의 새 경로 `go.yaml.in/yaml/v3`와 Docker 클라이언트의 새 경로 `github.com/moby/moby/client`는 공식 저장소의 README에서 확인했다(5장).
5. 알려진 악성 패키지는 3장의 취약점 확인 도구가 거른다. OSV는 악성 패키지 항목(`MAL-` 접두사)을 함께 싣는다(`사실`: https://osv.dev/vulnerability/MAL-2025-2545).

이 조사에서도 같은 확인을 했다. 5장 후보 표의 npm 패키지는 레지스트리의 `repository` 필드와 표에 적은 공식 저장소를 하나씩 맞춰 보았다. 맞지 않은 것은 5장에 따로 적는다.

### 4.6 새 의존성을 넣을 때 남기는 기록

새 의존성을 넣는 변경은 아래 기록을 함께 낸다. 직접 의존성을 새로 넣거나, 큰 판(major)을 올리거나, 라이선스가 바뀐 판으로 올릴 때가 대상이다. 기록 파일의 위치와 형식(Markdown 표 또는 기계가 읽는 파일)은 저장소를 만들 때 정한다(ADR-047).

| 항목 | 적는 내용 |
|---|---|
| 이름과 판 | 모듈 경로나 npm 이름, 정확한 판 |
| 영역 | 핵심, Apache-2.0 영역, 개발 도구, 외부 프로세스 중 하나 |
| 공식 출처 | 공식 저장소 URL, 이름을 복사해 온 공식 문서 URL(4.5절 1번) |
| 라이선스 | SPDX 식, LICENSE 파일 URL, 2장 판정(허용, 검토 후 허용, 금지) |
| 필요한 이유 | 무엇에 쓰는지 한두 문장. 표준 라이브러리나 이미 있는 의존성으로 안 되는 이유 |
| 유지 상태 | 마지막 릴리스 날짜, 보관(archived) 여부, 보안 공지 창구가 있는지 |
| 따라오는 것 | 새로 들어오는 간접 의존성 수와 그 라이선스 검사 결과 |
| 검사 결과 | 3장 라이선스 검사, 취약점 확인 결과 |
| 설치 스크립트 | npm이면 빌드 스크립트가 있는지, 허락했다면 이유 |
| 검토 | 검토한 사람(역할), 날짜. 검토 후 허용 라이선스면 법무 확인 기록 |

검토 절차는 아래와 같다.

1. 3장의 자동 검사가 통과해야 한다. 금지 라이선스는 사람이 통과시킬 수 없다.
2. 핵심 유지자 한 명이 기록을 읽고 승인한다. 검토 후 허용 라이선스는 법무 검토 결과가 있어야 한다.
3. 표준 라이브러리로 되는 일에는 패키지를 넣지 않는다(5.1절). 이 판단도 기록의 "필요한 이유"에 남긴다.

### 4.7 정기 점검

1. 코드가 바뀌지 않아도 새 취약점은 생긴다. 그래서 취약점 확인을 기본 브랜치에 하루 한 번 돌린다(`의견`).
2. 의존성 판 올리기 봇을 쓰면 4.3절 5번의 유예 기간을 봇 설정에도 맞춘다. 봇의 종류와 설정은 Phase 5 운영 문서가 정한다.
3. 라이선스 검사는 판을 올릴 때마다 다시 돈다(3.5절). 같은 프로젝트가 판을 바꾸며 라이선스를 바꾼 사례가 있다(`사실`: 5장의 Redis, Vault 줄).

---

## 5. 범주별 후보 라이브러리

이 장은 Phase 4 모듈 설계가 고를 재료다. 이 작업은 최종 선택을 하지 않는다. 고르는 기준은 ADR-049다. ADR-003과 ADR-012처럼 T-041이 선택을 이 작업에 넘긴 범주에는 비교와 추천까지 적는다. 추천은 확정이 아니다.

후보는 T-041, T-043, T-046이 정한 것에 맞췄다. 그 결정이 후보에 준 영향은 아래와 같다.

| 정해진 것 | 후보에 준 영향 | 절 |
|---|---|---|
| DB는 PostgreSQL 하나(ADR-002) | 드라이버와 이전 도구는 PostgreSQL용만 본다. SQLite 후보를 뺐다 | 5.2.2 |
| 작업 표와 `SKIP LOCKED`, 임대 세대 번호(ADR-003) | 직접 구현과 PostgreSQL 기반 라이브러리를 견준다. Redis 계열 대기열을 뺐다 | 5.2.3 |
| REST와 JSON, `spec/`의 OpenAPI, SSE, `LISTEN/NOTIFY`(ADR-008) | 코드 생성은 OpenAPI 도구만, 실시간은 SSE만 본다. WebSocket과 Protobuf 후보를 뺐다 | 5.2.1, 5.2.2, 5.2.13, 5.3.9 |
| 불투명 토큰과 해시 저장(ADR-009, ADR-038) | 세션은 표준 라이브러리가 맞다. JWT는 OIDC와 VAPID에만 남는다 | 5.2.5 |
| Web Push와 VAPID(ADR-011) | 웹 푸시 후보를 따로 본다 | 5.2.13 |
| 운영 로그는 표준 `log/slog`, 지표는 텍스트 형식(ADR-012) | 로그 후보를 뺐다. 지표 형식과 라이브러리를 추천한다 | 5.2.9 |
| `spec/`, `sdk/`, `clients/`가 Apache-2.0 영역(ADR-013) | 이 영역에 들어갈 후보는 2.5절로 따로 판정한다 | 2.5, 5.2.7, 5.3.9 |
| gVisor `runsc` systrap(ADR-004), Plugin은 격리 공간 안 MCP stdio(ADR-005) | MCP SDK는 주어진 입출력에 붙는지 본다. `runsc`는 고지 묶음에 든다 | 2.7, 5.2.6, 5.2.7, 5.4.1 |
| 바깥 연결은 `egress` 하나, CONNECT만, TLS를 풀지 않는다(ADR-014) | 외부 프록시 프로그램은 함께 낼 대상이 아니다. Go 안에서 만든다 | 5.2.12, 5.4.2 |
| 벡터 계산 방식은 T-044 판정 뒤(ADR-002 5번, ADR-037) | 벡터 색인을 따로 판정한다 | 5.2.14 |
| 외부 비밀 관리자는 API로만(ADR-030) | Vault와 OpenBao 클라이언트를 따로 판정한다 | 5.2.15 |
| 키 감싸기는 AES-256-GCM, 서명은 Ed25519와 ES256, 키 있는 해시는 HMAC-SHA-256(`data-protection.md` 6.9절, 6.11절) | 모두 표준 라이브러리로 된다. AES KW/KWP 패키지는 찾지 않는다 | 5.2.4 |
| 내용 해시는 `jcs-nfc-sha256-v1`(`data-protection.md` 6.10절) | NFC 정규화와 RFC 8785 직렬화 후보를 따로 판정한다 | 5.2.16 |
| 암호 알고리즘(`data-protection.md` 13.3절) | 표준 라이브러리와 `x/crypto`로 짝짓는다 | 5.2.4 |

### 5.1 표를 읽는 법

1. **표준 라이브러리 먼저**: 표준 라이브러리로 되는 범주는 첫 줄에 표준 라이브러리를 둔다. 같은 일을 하는 패키지는 표 아래 "후보에서 뺀 것"에 이유와 함께 적는다(ADR-049 1번).
2. **라이선스**: 공식 저장소의 LICENSE 파일(없으면 COPYING, NOTICE)에서 읽은 SPDX 식이다. 링크는 그 파일이다. npm 패키지는 레지스트리의 `license` 값과도 대조했다.
3. **판정**: 2장 규칙으로 본 결과다. "허용", "검토 후 허용", "금지", "개발 도구만"(2.6절) 중 하나다.
4. **최근 판**: Go는 Go 모듈 프록시 `@latest`의 판과 시각, npm은 레지스트리 `latest` 판과 게시 날짜, 그 밖은 GitHub 릴리스 피드의 최근 항목이다. 모두 2026-12-11에 읽었다.
5. **공식 출처 확인**: Go는 모듈 경로가 공식 저장소와 같은지, npm은 레지스트리의 `repository` 값이 표의 저장소와 같은지 확인했다(4.5절). 맞지 않은 것은 표에 따로 적었다.
6. **평가**: ADR-049의 기준으로 쓴 짧은 평가다. 근거 종류를 따로 적지 않은 평가 문장은 위 1~5의 확인 결과에서 끌어낸 `사실 기반 의견`이다.

Go 표준 라이브러리 줄의 라이선스는 모두 `BSD-3-Clause`([LICENSE](https://github.com/golang/go/blob/HEAD/LICENSE))이고, 최근 판은 go1.27.5(2026-12-08)다(`사실`: https://go.dev/doc/devel/release). 표에서는 줄마다 되풀이하지 않는다.

### 5.2 Go

#### 5.2.1 HTTP 서버와 라우팅

API는 REST와 JSON이다(ADR-008 2번). 서버 쪽 후보는 아래와 같다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| `net/http` 표준 라이브러리 (https://pkg.go.dev/net/http) | `BSD-3-Clause` | 허용 | go1.27.5 (2026-12-08) | Go 1.22부터 `"POST /items/{id}"` 같은 메서드와 경로 변수를 가진 라우팅을 한다(`사실`: https://go.dev/doc/go1.22). Go 1.25부터 CSRF를 막는 `CrossOriginProtection`이 있다(`사실`: https://go.dev/doc/go1.25). 미들웨어는 `http.Handler`를 감싸는 함수로 쓴다. 첫 후보다 |
| chi (https://github.com/go-chi/chi) | `MIT` ([LICENSE](https://github.com/go-chi/chi/blob/HEAD/LICENSE)) | 허용 | v5.5.0 (2026-10-14) | `net/http`의 `Handler`를 그대로 쓴다. 라우트 묶음과 미들웨어 모음이 필요하면 표준 라이브러리 위에 얹을 수 있고, 나중에 빼기도 쉽다 |
| Echo (https://github.com/labstack/echo) | `MIT` ([LICENSE](https://github.com/labstack/echo/blob/HEAD/LICENSE)) | 허용 | v4.16.6 (2026-11-20) | 자체 `Context`와 핸들러 타입을 쓰고 요청 바인딩이 들어 있다. 나중에 바꾸려면 핸들러를 모두 고쳐야 한다 |

후보에서 뺀 것: Gin(https://github.com/gin-gonic/gin, `MIT`, v1.12.0, 2026-02-28)은 Echo와 같은 이유(자체 `Context`)로 뺐다. 같은 성격의 후보는 Echo 하나로 비교한다.

API 정의는 `spec/`의 OpenAPI 문서다(ADR-008 2번, ADR-013). 그래서 코드 생성과 요청 검사 후보는 OpenAPI 도구만 본다. 생성 도구는 개발 도구다. 그러나 생성된 코드와 그 코드가 가져오는 런타임 패키지는 배포물에 들어가므로 핵심 규칙을 받는다(2.6절 3번). `clients/`의 클라이언트 라이브러리를 만들 때는 2.5절 규칙을 받는다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| oapi-codegen (https://github.com/oapi-codegen/oapi-codegen) | `Apache-2.0` ([LICENSE](https://github.com/oapi-codegen/oapi-codegen/blob/HEAD/LICENSE)) | 허용 | v2.9.0 (2026-11-21) | OpenAPI 문서에서 `net/http` 서버 뼈대와 클라이언트를 만든다. 표준 라우터와 함께 쓸 수 있다 |
| ogen (https://github.com/ogen-go/ogen) | `Apache-2.0` ([LICENSE](https://github.com/ogen-go/ogen/blob/HEAD/LICENSE)) | 허용 | v1.27.0 (2026-12-02) | OpenAPI에서 요청 검증 코드까지 만든다. 생성 코드가 ogen 런타임 패키지를 가져온다 |
| kin-openapi (https://github.com/getkin/kin-openapi) | `MIT` ([LICENSE](https://github.com/getkin/kin-openapi/blob/HEAD/LICENSE)) | 허용 | v0.154.0 (2026-12-08) | 코드를 만들지 않고 OpenAPI 문서를 읽어 요청과 응답을 검사한다. 0.x 판이다 |

생성 코드가 가져오는 런타임 패키지의 라이선스는 이 조사에서 보지 않았다(확인 안 됨). 고를 때 생성 결과의 `go.mod`로 본다.

후보에서 뺀 것: connect-go(https://github.com/connectrpc/connect-go, `Apache-2.0`, v1.21.1, 2026-10-14)는 Protobuf 정의를 쓴다. ADR-008이 REST와 OpenAPI를 골랐으므로 뺐다. 실시간 전달(SSE)은 5.2.13절에 있다.

#### 5.2.2 PostgreSQL 드라이버, 알림, 마이그레이션

DB 엔진은 PostgreSQL이다(ADR-002). 역할마다 다른 계정으로 접속하고, 행 단위 보안의 workspace 문맥은 트랜잭션 범위 설정으로 건다(ADR-010 3번). `database/sql` 표준 라이브러리는 인터페이스만 주므로 드라이버가 하나 필요하다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| pgx v5 (https://github.com/jackc/pgx) | `MIT` ([LICENSE](https://github.com/jackc/pgx/blob/HEAD/LICENSE)) | 허용 | v5.13.0 (2026-11-11) | PostgreSQL 전용 드라이버다. 연결 풀(`pgxpool`)이 들어 있고 `database/sql`로도 쓸 수 있다. `Conn.WaitForNotification`으로 `LISTEN` 알림을 받는다(`사실`: https://pkg.go.dev/github.com/jackc/pgx/v5). ADR-003 9번과 10번, ADR-008 5번, ADR-009 2번이 `NOTIFY`를 쓰므로 맞는다. 첫 후보다 |
| lib/pq (https://github.com/lib/pq) | `MIT AND BSD-2-Clause` ([LICENSE](https://github.com/lib/pq/blob/HEAD/LICENSE). `scram/` 아래 파일만 BSD 2조항이다) | 허용 | v1.12.3 (2026-04-03) | `database/sql` 전용 드라이버다. 두 라이선스 모두 허용 목록이다. 연결 풀과 알림 API가 pgx만큼 갖춰졌는지는 이 조사에서 보지 않았다 |

후보에서 뺀 것: SQLite 드라이버 셋(modernc.org/sqlite `BSD-3-Clause` v1.64.0, ncruces/go-sqlite3 `MIT` v0.39.0, mattn/go-sqlite3 `MIT` v1.14.53)은 ADR-002가 PostgreSQL 하나로 정해 뺐다. modernc.org/sqlite의 공식 저장소가 GitLab이라는 기록은 5.5절에 남겼다.

| 후보 (`LISTEN` 연결 유지) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 직접 구현 (pgx `WaitForNotification`) | `MIT` (pgx) | 허용 | v5.13.0 | 전용 연결 하나에서 기다리고, 끊기면 다시 붙어 `LISTEN`을 다시 건다. 다시 붙는 동안 놓친 신호는 1초마다 표를 보는 규칙(ADR-003 10번, ADR-008 5번)이 메운다(`사실 기반 의견`). 첫 후보다 |
| pgxlisten (https://github.com/jackc/pgxlisten) | `MIT` ([LICENSE](https://github.com/jackc/pgxlisten/blob/HEAD/LICENSE)) | 허용 | 태그 없음. Go 모듈 프록시의 의사 판은 2025-08-02 커밋이다 | pgx 저장소 주인의 `LISTEN` 도우미다. 태그 판이 없어 커밋 해시로 고정해야 한다. 기능은 이 조사에서 읽지 않았다 |

ADR-002 4번은 `core`가 뜰 때 이전 전용 계정으로 표를 이전하고, 다른 역할은 이전이 끝난 판인지 확인하고 뜬다고 정했다. 그래서 이전 도구는 서버 안에서 라이브러리로 돌릴 수 있어야 한다. SaaS에서 `core` 여럿이 함께 뜨면 이전이 겹치지 않게 잠가야 한다. 도구마다 잠금을 주는지는 확인 안 됨이다. 이전 전에 PostgreSQL 권고 잠금(`pg_advisory_lock`)을 직접 걸면 도구와 상관없이 막을 수 있다(`의견`).

| 후보 (마이그레이션) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 직접 구현 (`embed` + pgx) | `BSD-3-Clause`, `MIT` | 허용 | go1.27.5 | SQL 파일을 `embed`로 바이너리에 넣고, 적용한 판을 표에 남긴다. 다른 역할은 같은 표로 "이전이 끝난 판인가"를 확인한다. 실패 처리를 직접 짜야 한다 |
| goose (https://github.com/pressly/goose) | `MIT` ([LICENSE](https://github.com/pressly/goose/blob/HEAD/LICENSE)) | 허용 | v3.30.2 (2026-11-25) | SQL 파일과 Go 함수 이전을 모두 받는다. 라이브러리로 넣어 서버 안에서 돌릴 수 있다 |
| tern v2 (https://github.com/jackc/tern) | `MIT` ([LICENSE](https://github.com/jackc/tern/blob/HEAD/LICENSE)) | 허용 | v2.4.3 (2026-08-23) | pgx 저장소 주인의 PostgreSQL 전용 이전 도구다. pgx를 이미 쓰면 따라오는 것이 적다(`의견`) |

후보에서 뺀 것: golang-migrate(https://github.com/golang-migrate/migrate, `MIT`, v4.20.1, 2026-09-09)는 여러 DB를 받는 도구라 PostgreSQL 하나에는 크다(`의견`). Atlas(https://github.com/ariga/atlas, `Apache-2.0`, v1.4.0, 2026-11-17)는 선언형 스키마 관리 도구라 필요보다 크다. 공식 배포 바이너리의 약관은 확인 안 됨이다. sqlc(https://github.com/sqlc-dev/sqlc, `MIT`, v1.31.1, 2026-04-22)는 SQL에서 Go 코드를 만드는 개발 도구다. 질의 작성 방식을 정할 때 다시 본다.

#### 5.2.3 작업 대기열과 예약 실행

ADR-003이 작업 표의 규칙을 정했다. 그리고 그 규칙대로 직접 만들지, 허용형 라이브러리를 쓸지는 T-044에 넘겼다(ADR-003 12번). 이 작업은 최종 선택을 하지 않으므로 비교와 추천까지 한다. ADR-003의 요구는 아래와 같다.

- 작업 표에서 `FOR UPDATE SKIP LOCKED`로 꺼내고 30초 임대를 건다(2번, 3번).
- Run 행에 임대 세대 번호를 두고, 저장본과 Run 상태를 쓸 때 세대 번호를 조건으로 건다(4번, QA-21).
- 꺼낼 때 workspace 문맥을 다시 확인한다(2번, ADR-010 4번). 문맥은 트랜잭션 범위 설정으로 건다(ADR-010 3번).
- 새 작업은 `NOTIFY`로 깨우고, 놓쳐도 1초마다 표를 본다(10번).
- SaaS에서는 workspace를 돌아가며 꺼낸다(11번).

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 직접 구현 (pgx + `FOR UPDATE SKIP LOCKED`) | `BSD-3-Clause`, `MIT` (pgx) | 허용 | go1.27.5, pgx v5.13.0 | 위 다섯 요구를 질의와 트랜잭션으로 그대로 짠다. `SKIP LOCKED`는 바로 잠글 수 없는 행을 건너뛴다(`사실`: https://www.postgresql.org/docs/current/sql-select.html). 재시도와 시험을 직접 짜야 한다 |
| River (https://github.com/riverqueue/river) | `MPL-2.0` ([LICENSE](https://github.com/riverqueue/river/blob/HEAD/LICENSE)) | 검토 후 허용 | v0.51.2 (2026-11-09) | PostgreSQL 위의 트랜잭션 대기열이다. 다른 DB 변경과 같은 트랜잭션에 작업을 넣고, 재시도, 예약, 고유 작업, 웹 UI를 갖췄다(`사실`: https://github.com/riverqueue/river/blob/HEAD/docs/README.md). 0.x 판이다. 2.3절 조건과 법무 검토가 있어야 핵심에 넣는다 |
| gue (https://github.com/vgarvardt/gue) | `MIT` ([LICENSE](https://github.com/vgarvardt/gue/blob/HEAD/LICENSE)) | 허용 | v5.9.0 (2025-09-29) | PostgreSQL 대기열이다. `database/sql` 타입으로 돌고 pgx v5로 시험한다고 README에 적혀 있다. 최근 릴리스가 14개월 전이라 유지 기준(12개월)을 넘는다 |
| DBOS Transact Go (https://github.com/dbos-inc/dbos-transact-golang) | `MIT` ([LICENSE](https://github.com/dbos-inc/dbos-transact-golang/blob/HEAD/LICENSE)) | 허용 | v1.10.0 (2026-11-24) | 실행 단계를 PostgreSQL에 기록해 서버가 죽어도 이어 한다고 README에 적혀 있다. 쓰는 방식이 라이브러리의 workflow 모델에 묶인다. ADR-003 기각한 대안 3의 걱정(결정적 코드 제약이 Run 상태 기계에 번진다)이 같이 걸리는지는 확인 안 됨이다 |

추천: 직접 구현.

1. `사실 기반 의견`: 임대 세대 번호는 작업 표가 아니라 Run 행에 거는 조건이다(ADR-003 4번). 라이브러리를 써도 이 부분은 따로 짜야 한다.
2. `사실 기반 의견`: workspace 문맥을 꺼내는 트랜잭션 안에서 걸어야 한다(ADR-010 3번과 4번). 세 라이브러리가 꺼내는 트랜잭션에 이 설정을 끼울 수 있는지는 확인 안 됨이다. 끼울 수 없으면 작업 표를 행 단위 보안 밖에 둬야 한다.
3. `사실`: gue는 유지 기준을 넘는다(위 표). River는 `MPL-2.0`이라 법무 검토가 먼저다(2.3절). `사실 기반 의견`: DBOS는 쓰는 방식이 workflow 모델에 묶여 Run 상태 기계와 겹친다(위 표).
4. `사실 기반 의견`: ADR-049 대안 3은 "DB 행 잠금으로 만든 작업 대기열"을 표준 라이브러리 위에 얇게 쌓는 직접 구현의 예로 둔다. 시험은 `testing/synctest`와 실제 PostgreSQL(5.2.11절의 testcontainers-go)로 할 수 있다.

River가 나은 조건: 작업 종류가 크게 늘어 재시도 정책, 관리 화면, 주기 작업이 모두 필요해지면 River가 낫다. 그때는 `MPL-2.0` 법무 검토(6.2절 1번)와 위 2번의 확인이 먼저다.

후보에서 뺀 것:
- asynq(https://github.com/hibiken/asynq, `MIT`, v0.26.0, 2026-02-03)는 Redis 계열 서버가 필요하다. ADR-003은 대기열을 PostgreSQL에 둔다.
- Temporal Go SDK(https://github.com/temporalio/sdk-go, `MIT`, v1.53.0, 2026-12-08)는 Temporal 서버와 그 DB를 따로 돌려야 한다. ADR-003 기각한 대안 3이 이 방식을 버렸다.

예약은 CP-20이 Trigger마다 다음 예정 시각을 D-43에 두고, 예약 확인 작업이 가져간다(ADR-003 7번). 설정은 "시각이나 반복 주기"이고 시간대는 agent 소유자의 계정 시간대다(F-100 조립 영역의 F-123, F-300 실행 엔진 영역의 F-302). cron 식은 명세에 없다. 그래서 다음 시각 계산은 표준 라이브러리가 첫 후보다.

| 후보 (다음 예정 시각 계산) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 직접 구현 (`time`, `time/tzdata`) | `BSD-3-Clause` | 허용 | go1.27.5 | 시각과 반복 주기, 계정 시간대는 `time.LoadLocation`으로 계산한다. 시간대 자료가 없는 호스트를 위해 `time/tzdata`를 넣으면 바이너리가 약 450 KB 커진다(`사실`: https://pkg.go.dev/time/tzdata). 첫 후보다 |
| gronx (https://github.com/adhocore/gronx) | `MIT` ([LICENSE](https://github.com/adhocore/gronx/blob/HEAD/LICENSE)) | 허용 | v1.20.17 (2026-12-10) | cron 식 파서와 다음 시각 계산이다. 사용자가 cron 식을 쓰게 할 때만 필요하다 |
| cronexpr (https://github.com/hashicorp/cronexpr) | `Apache-2.0` ([LICENSE](https://github.com/hashicorp/cronexpr/blob/HEAD/LICENSE)) | 허용 | v1.1.3 (2025-08-28) | cron 식 파서다. 최근 릴리스가 15개월 전이라 유지 기준을 넘는다 |

후보에서 뺀 것: gocron v2(https://github.com/go-co-op/gocron, `MIT`, v2.23.2, 2026-11-18)는 프로세스 안의 예약기다. ADR-003은 예약을 DB 표에 두므로 맞지 않는다. robfig/cron v3(https://github.com/robfig/cron, `MIT`, v3.0.1, 2020-01-04)는 6년 가까이 릴리스가 없다.

#### 5.2.4 암호

암호 방식(무엇을 어떤 키로 암호화하는지)은 T-043이 정한다. 여기서는 라이브러리 후보만 적는다. 암호 코드는 직접 구현하지 않는다(ADR-049 대안 3).

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| `crypto/...` 표준 라이브러리 (https://pkg.go.dev/crypto) | `BSD-3-Clause` | 허용 | go1.27.5 (2026-12-08) | AES-GCM, SHA-256, HMAC, Ed25519, ECDH, `crypto/rand`이 있다. Go 1.24에 HKDF, PBKDF2, SHA-3, ML-KEM이 들어왔고 FIPS 140-3 모듈도 들어왔다(`사실`: https://go.dev/doc/go1.24). 첫 후보다 |
| golang.org/x/crypto (https://github.com/golang/crypto) | `BSD-3-Clause` ([LICENSE](https://github.com/golang/crypto/blob/HEAD/LICENSE)) | 허용 | v0.61.0 (2026-12-09) | Go 팀이 관리한다. Argon2, bcrypt, ChaCha20-Poly1305처럼 표준 라이브러리 공개 API에 없는 알고리즘이 있다 |
| Tink Go (https://github.com/tink-crypto/tink-go) | `Apache-2.0` ([LICENSE](https://github.com/tink-crypto/tink-go/blob/HEAD/LICENSE)) | 허용 | v2.9.0 (2026-10-15) | 키 묶음(keyset)과 봉투 암호화를 잘못 쓰기 어려운 API로 준다. 표준 라이브러리만 쓸 때보다 의존성이 늘어난다 |

후보에서 뺀 것: age(https://github.com/FiloSottile/age, `BSD-3-Clause`, v1.4.0, 2026-12-01)는 파일 암호화 형식과 도구다. 내보내기 파일 암호화가 요구되면 다시 본다.

T-043과 T-046이 넘긴 암호 요구(`data-protection.md` 13.3절, 13.5절)와 후보를 짝지으면 아래와 같다. 알고리즘은 T-043과 T-046이 정했다. 이 표는 어디서 가져오는지만 적는다.

| 요구 | 후보 | 근거 |
|---|---|---|
| 인증 암호(AES-256-GCM) | 표준 `crypto/aes`, `crypto/cipher` | `사실`: `crypto/cipher`에 GCM이 있다(https://pkg.go.dev/crypto/cipher) |
| 키 감싸기(AES-256-GCM) | 표준 `crypto/cipher` GCM | `사실`: T-046이 키 감싸기를 AES-256-GCM으로 정했다(`data-protection.md` 6.11절). `crypto/cipher` 문서에는 KW/KWP가 없다(2026-12-11 확인). 그래서 KW/KWP 패키지는 찾지 않는다 |
| 키 끌어내기(HKDF) | 표준 `crypto/hkdf` | `사실`: Go 1.24에 들어왔다(https://go.dev/doc/go1.24) |
| 비밀번호 해시(Argon2id, `data-protection.md` ADR-038) | `golang.org/x/crypto/argon2`의 `IDKey` | `사실`: https://pkg.go.dev/golang.org/x/crypto/argon2 . 표준 라이브러리에는 Argon2가 없다 |
| FIPS를 따를 때의 비밀번호 해시(PBKDF2-HMAC-SHA-256) | 표준 `crypto/pbkdf2` | `사실`: Go 1.24에 들어왔다 |
| 서명(감사 사슬 끝 ADR-034, 판정 증표 ADR-015) | 표준 `crypto/ed25519` | `사실`: T-046이 Ed25519로 정했다(`data-protection.md` 6.11절). 패키지가 따로 필요 없다 |
| VAPID 서명(ES256, ADR-011) | 표준 `crypto/ecdsa` | `사실`: T-046이 ES256으로 정했다(`data-protection.md` 6.11절) |
| 키 있는 해시(HMAC-SHA-256, 찾기 칸) | 표준 `crypto/hmac`, `crypto/sha256` | `사실`: T-046이 정했다(`data-protection.md` 6.9절) |
| 내용 해시의 정규화와 직렬화(`jcs-nfc-sha256-v1`) | 표준 `encoding/json/jsontext`, `golang.org/x/text/unicode/norm`, `crypto/sha256` | 5.2.16절 |
| 무작위 식별자와 토큰(`data-model.md` ADR-020, ADR-009) | 표준 `crypto/rand`(`rand.Text`, `rand.Read`) | `사실`: `rand.Text`는 Go 1.24에 들어왔다(https://pkg.go.dev/crypto/rand#Text) |

#### 5.2.5 세션과 토큰

F-800 플랫폼 기반 영역의 F-803(로그인과 다중 인증), F-804(세션 관리), F-813(외부 서비스 계정 연결), F-828(서비스 사이 인증)이 쓴다. ADR-009와 `data-protection.md`의 ADR-038이 접근 토큰과 갱신 토큰을 무작위 불투명 값으로 만들고 해시만 두기로 정했다. 그래서 세션은 표준 라이브러리 줄이 맞는다. CSRF 방어(ADR-009 4번)는 표준 `net/http`의 `CrossOriginProtection`(5.2.1절)으로 시작할 수 있다(`의견`).

| 후보 (세션) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 표준 라이브러리 (`crypto/rand.Text`, `net/http` 쿠키) | `BSD-3-Clause` | 허용 | go1.27.5 | `crypto/rand.Text`는 128비트 이상 무작위 문자열을 만든다(`사실`: Go 1.24에 추가, https://pkg.go.dev/crypto/rand#Text). 세션 표에 토큰 해시를 두면 패키지 없이 서버 쪽 세션을 만들 수 있다(`의견`). 첫 후보다 |
| SCS (https://github.com/alexedwards/scs) | `MIT` ([LICENSE](https://github.com/alexedwards/scs/blob/HEAD/LICENSE)) | 허용 | v2.9.0 (2025-04-17) | 서버 저장 세션 관리자다. 최근 릴리스가 2025-04라 유지 기준을 조금 넘는다 |
| gorilla/sessions (https://github.com/gorilla/sessions) | `BSD-3-Clause` ([LICENSE](https://github.com/gorilla/sessions/blob/HEAD/LICENSE)) | 허용 | v1.4.0 (2024-08-20) | 쿠키 저장과 서버 저장을 모두 받는다. 최근 릴리스가 2024-08이다 |

| 후보 (다중 인증) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| go-webauthn (https://github.com/go-webauthn/webauthn) | `BSD-3-Clause` ([LICENSE](https://github.com/go-webauthn/webauthn/blob/HEAD/LICENSE)) | 허용 | v0.18.2 (2026-09-19) | 패스키(WebAuthn)의 서버 쪽 확인을 한다. 증명 형식이 여럿이라 직접 짜기 어렵다(`의견`) |
| pquerna/otp (https://github.com/pquerna/otp) | `Apache-2.0` ([LICENSE](https://github.com/pquerna/otp/blob/HEAD/LICENSE)) | 허용 | v1.5.0 (2024-12-31) | TOTP를 만들고 확인한다. TOTP는 HMAC과 시각 계산이라(RFC 6238) 표준 라이브러리로 직접 짤 수도 있다 |

| 후보 (OAuth와 OIDC) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| golang.org/x/oauth2 (https://github.com/golang/oauth2) | `BSD-3-Clause` ([LICENSE](https://github.com/golang/oauth2/blob/HEAD/LICENSE)) | 허용 | v0.38.0 (2026-11-06) | Go 팀이 관리하는 OAuth 2.0 클라이언트다. F-813의 외부 계정 연결에 쓴다 |
| go-oidc v3 (https://github.com/coreos/go-oidc) | `Apache-2.0` ([LICENSE](https://github.com/coreos/go-oidc/blob/HEAD/LICENSE)) | 허용 | v3.22.0 (2026-12-03) | OIDC ID 토큰을 확인한다. 외부 로그인을 받을 때 x/oauth2와 함께 쓴다 |

| 후보 (JWT, OIDC 확인과 VAPID 서명에만) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| go-jose v4 (https://github.com/go-jose/go-jose) | `Apache-2.0` ([LICENSE](https://github.com/go-jose/go-jose/blob/HEAD/LICENSE)) | 허용 | v4.1.9 (2026-11-05) | JWS, JWE, JWT를 다룬다 |
| golang-jwt v5 (https://github.com/golang-jwt/jwt) | `MIT` ([LICENSE](https://github.com/golang-jwt/jwt/blob/HEAD/LICENSE)) | 허용 | v5.4.0 (2026-11-30) | JWT 서명과 확인만 한다. 웹 푸시 라이브러리 셋이 모두 이것을 가져온다(5.2.13절) |

세션 토큰으로는 JWT를 쓰지 않는다(ADR-009). JWT가 남는 곳은 외부 로그인의 OIDC ID 토큰 확인(go-oidc가 맡는다)과 Web Push의 VAPID 서명(RFC 8292)이다.

#### 5.2.6 컨테이너 제어

격리 런타임은 gVisor `runsc`이고, `sandboxd`가 컨테이너 런타임에 `runsc`를 OCI 런타임으로 걸어 쓴다(ADR-004 1번과 2번). 어느 컨테이너 런타임(엔진)인지는 ADR-004가 정하지 않았다(`사실`: ADR-004, `architecture.md` 4.2절). 아래 셋 가운데 하나가 그 선택을 따라간다. 셋 모두 `Apache-2.0`이라 라이선스로는 갈리지 않는다(`사실 기반 의견`). 엔진 자체의 라이선스는 5.4.1절에 있다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| Moby 클라이언트 `github.com/moby/moby/client` (https://github.com/moby/moby) | `Apache-2.0` ([LICENSE](https://github.com/moby/moby/blob/HEAD/LICENSE)) | 허용 | v0.6.4 (2026-12-10) | Docker Engine API 클라이언트의 새 모듈 경로다(`사실`: https://github.com/moby/moby/blob/HEAD/client/README.md). 옛 경로 `github.com/docker/docker`는 v28.5.2+incompatible(2025-11-05)에 머물러 있다. gVisor `runsc`를 Docker 런타임으로 걸어 쓰는 구성에 맞는다 |
| containerd v2 클라이언트 (https://github.com/containerd/containerd) | `Apache-2.0` ([LICENSE](https://github.com/containerd/containerd/blob/HEAD/LICENSE)) | 허용 | v2.4.3 (2026-12-03) | Docker 없이 containerd에 바로 붙는다. 엔진 한 층을 덜 수 있다 |
| Podman 바인딩 (https://github.com/containers/podman) | `Apache-2.0` ([LICENSE](https://github.com/containers/podman/blob/HEAD/LICENSE)) | 허용 | v6.2.1 (2026-11-24) | 데몬 없는 Podman을 REST API로 다룬다. 바인딩이 Podman 모듈 전체(`github.com/containers/podman/v6`)에 들어 있어 따라오는 의존성이 많다. v5 줄은 v5.8.11(2026-11-24)이다 |

후보에서 뺀 것: client-go(https://github.com/kubernetes/client-go, `Apache-2.0`, v0.37.4)는 Kubernetes용이다. 첫 배포가 VM 한 대의 셀프 호스팅이라 쓰지 않는다(`architecture.md` 4.2절).

| 후보 (OCI 이미지와 산출물) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| go-containerregistry (https://github.com/google/go-containerregistry) | `Apache-2.0` ([LICENSE](https://github.com/google/go-containerregistry/blob/HEAD/LICENSE)) | 허용 | v0.22.1 (2026-09-04) | 레지스트리에서 이미지를 digest로 받고 확인한다. F-600 플러그인과 마켓 영역의 F-612가 이미지를 digest로 고정하는 데 쓴다 |
| oras-go v2 (https://github.com/oras-project/oras-go) | `Apache-2.0` ([LICENSE](https://github.com/oras-project/oras-go/blob/HEAD/LICENSE)) | 허용 | v2.7.1 (2026-12-08) | 이미지가 아닌 산출물(서명 묶음, 규칙 묶음)을 OCI 레지스트리에 넣고 뺀다 |

#### 5.2.7 Model Context Protocol

Plugin의 `container` 방식은 격리 공간 안의 MCP stdio 서버이고, `engine`의 CP-27이 그 클라이언트다(ADR-005 3번). stdin과 stdout은 `sandboxd`를 거쳐 온다. 그래서 SDK가 하위 프로세스를 직접 띄우지 않고 주어진 입출력 흐름에 붙을 수 있어야 한다. CP-27은 그 사이에서 줄마다 JSON-RPC 형식과 크기 상한을 검사한다(ADR-005 3번). 표준 라이브러리에는 MCP 구현이 없다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| MCP Go SDK (https://github.com/modelcontextprotocol/go-sdk) | `Apache-2.0 AND MIT` ([LICENSE](https://github.com/modelcontextprotocol/go-sdk/blob/HEAD/LICENSE)) | 허용 | v1.9.1 (2026-12-07) | MCP 공식 조직의 SDK다. LICENSE에 따르면 MIT에서 Apache-2.0으로 옮기는 중이라, 다시 허락하지 않은 옛 기여는 MIT로 남는다. 문서 기여는 `CC-BY-4.0`이다. 코드 두 라이선스 모두 허용 목록이라 걸림이 없다. `IOTransport`가 따로 주어진 `io.ReadCloser`와 `io.WriteCloser`로 줄 단위 JSON을 주고받고, `Transport` 인터페이스로 연결을 직접 만들 수도 있다(`사실`: https://pkg.go.dev/github.com/modelcontextprotocol/go-sdk/mcp) |
| mcp-go (https://github.com/mark3labs/mcp-go) | `MIT` ([LICENSE](https://github.com/mark3labs/mcp-go/blob/HEAD/LICENSE)) | 허용 | v1.8.0 (2026-12-07) | 공동체가 만든 SDK다. 1.x 판이고 릴리스가 잦다. `transport.NewIO`가 주어진 입출력 흐름으로 붙는다(`사실`: https://pkg.go.dev/github.com/mark3labs/mcp-go/client/transport) |
| mcp-golang (https://github.com/metoro-io/mcp-golang) | `MIT` ([LICENSE](https://github.com/metoro-io/mcp-golang/blob/HEAD/LICENSE)) | 허용 | v0.16.1 (2026-02-25) | 0.x 판이고 최근 릴리스가 10개월 전이다 |

두 SDK(MCP Go SDK, mcp-go)는 주어진 입출력에 붙을 수 있으므로 CP-27의 줄 검사를 그 앞에 끼울 수 있다(`사실 기반 의견`). 세 SDK가 어느 MCP 규격 판을 지원하는지는 확인 안 됨이다(SP 후보). `remote_mcp`(ADR-005 4번)는 P1이라 첫 구현에 없다(OD-112).

`sdk/`의 Plugin SDK(Apache-2.0 영역, ADR-013)도 MCP 서버 쪽 SDK를 쓴다. 2.5절에 따라 허용 목록만 받는다. MCP Go SDK는 `Apache-2.0 AND MIT`라 받는다. TypeScript SDK는 5.3.9절에 있다.

#### 5.2.8 서명 확인

공식 마켓의 서명된 목록 파일(OD-132), Plugin 서명과 출처 증명(F-622), 서명된 검사 규칙 묶음(OD-128)이 서명 확인을 쓴다. 서명 방식은 T-043이 정한다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 표준 라이브러리 (`crypto/ed25519`, `crypto/sha256`) | `BSD-3-Clause` | 허용 | go1.27.5 | 서명 형식을 직접 정하면 패키지가 필요 없다. 키 회전, 만료, 되돌리기 공격 막기 같은 갱신 규칙은 직접 설계해야 한다 |
| sigstore-go (https://github.com/sigstore/sigstore-go) | `Apache-2.0` ([LICENSE](https://github.com/sigstore/sigstore-go/blob/HEAD/LICENSE)) | 허용 | v1.4.1 (2026-11-22) | Sigstore 서명 묶음과 출처 증명을 확인하는 라이브러리다. F-622의 출처 증명과 맞는다. 신뢰 루트를 관리해야 한다 |
| go-tuf v2 (https://github.com/theupdateframework/go-tuf) | `Apache-2.0` ([LICENSE](https://github.com/theupdateframework/go-tuf/blob/HEAD/LICENSE)) | 허용 | v2.6.0 (2026-11-27) | TUF 규격을 구현한다. 서명된 목록의 만료, 키 회전, 되돌리기 공격 막기를 규격으로 준다. 마켓 목록 파일 갱신에 맞는다(`의견`) |

후보에서 뺀 것: cosign(https://github.com/sigstore/cosign, `Apache-2.0`, v2.6.6)은 명령줄 도구라 라이브러리로 쓰면 많은 것이 따라온다. 라이브러리 용도는 sigstore-go가 맡는다. go-minisign(https://github.com/jedisct1/go-minisign, `MIT`, v0.3.2)은 표준 라이브러리 Ed25519로 대신할 수 있을 만큼 작다.

#### 5.2.9 구조적 로그와 지표

운영 로그는 표준 `log/slog`로 정해졌다(ADR-012 1번). 그래서 로그 후보는 더 보지 않는다. 지표는 역할마다 내부 주소에 텍스트 형식으로 내고, 형식과 라이브러리는 T-044에 넘어왔다(ADR-012 4번).

형식은 Prometheus 텍스트 노출 형식을 추천한다. 줄 단위 텍스트 형식이다(`사실`: https://prometheus.io/docs/instrumenting/exposition_formats/). 셀프 호스팅 운영자가 이미 쓰는 수집기에 그대로 붙일 수 있다(`의견`).

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 직접 구현 (`net/http`, `sync/atomic`) | `BSD-3-Clause` | 허용 | go1.27.5 | 카운터와 게이지는 짧은 코드로 된다. 히스토그램, 이름표 값 이스케이프, 형식 시험을 직접 짜야 한다 |
| VictoriaMetrics/metrics (https://github.com/VictoriaMetrics/metrics) | `MIT` ([LICENSE](https://github.com/VictoriaMetrics/metrics/blob/HEAD/LICENSE)) | 허용 | v1.45.0 (2026-11-04) | Prometheus 형식으로 내는 가벼운 라이브러리라고 README에 적혀 있다. `go.mod`의 의존성은 직접 2개(`valyala/histogram`, `x/sys`)와 간접 1개다(`사실`: https://github.com/VictoriaMetrics/metrics/blob/HEAD/go.mod) |
| Prometheus client_golang (https://github.com/prometheus/client_golang) | `Apache-2.0` ([LICENSE](https://github.com/prometheus/client_golang/blob/HEAD/LICENSE)) | 허용 | v1.25.0 (2026-10-08) | Prometheus의 공식 Go 라이브러리다. `go.mod`에 직접 12개, 간접 12개가 적혀 있다(`사실`: https://github.com/prometheus/client_golang/blob/HEAD/go.mod). 일부는 시험용이라 바이너리에 다 들어가지는 않는다(`의견`) |

추천: VictoriaMetrics/metrics.

1. `사실`: 두 라이브러리 모두 허용 목록이고 최근 12개월 안에 릴리스가 있다.
2. `사실 기반 의견`: ADR-049 4번(따라오는 것)에서 갈린다. 위 표의 `go.mod`를 보면 VictoriaMetrics/metrics 쪽이 훨씬 적다.
3. `사실 기반 의견`: 이름표 값에 개인정보와 workspace 이름을 넣지 않는 규칙(ADR-012 4번)은 어느 라이브러리든 CP-11 감싸기에서 지킨다. 라이브러리가 이 규칙을 대신해 주지 않는다.

client_golang이 나은 조건: Go 런타임 지표를 자세히 내야 하거나, OpenMetrics나 Protobuf 형식 협상이 필요하면 client_golang이 낫다. 카운터와 게이지 몇 개면 직접 구현도 된다.

후보에서 뺀 것: OpenTelemetry Go(https://github.com/open-telemetry/opentelemetry-go, v1.48.0, 2026-12-03)는 추적(trace)까지 하지만 모듈이 많고 무겁다. 분산 추적이 필요해지면 다시 본다. 라이선스는 `Apache-2.0 AND BSD-3-Clause`다([LICENSE](https://github.com/open-telemetry/opentelemetry-go/blob/HEAD/LICENSE) 끝에 Go 저자들의 BSD 문구가 붙어 있다). `expvar` 표준 라이브러리는 JSON으로 내므로 ADR-012 4번의 텍스트 형식과 맞지 않는다.

#### 5.2.10 설정

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 표준 라이브러리 (`flag`, `os.Getenv`, `encoding/json`) | `BSD-3-Clause` | 허용 | go1.27.5 | 환경 변수, 명령줄, JSON 설정 파일이면 패키지가 필요 없다. 첫 후보다 |
| caarlos0/env v11 (https://github.com/caarlos0/env) | `MIT` ([LICENSE.md](https://github.com/caarlos0/env/blob/HEAD/LICENSE.md)) | 허용 | v11.4.2 (2026-11-02) | 환경 변수를 구조체로 읽는다. 표준 라이브러리로 짤 코드를 줄여 준다 |
| koanf v2 (https://github.com/knadh/koanf) | `MIT` ([LICENSE](https://github.com/knadh/koanf/blob/HEAD/LICENSE)) | 허용 | v2.4.1 (2026-10-18) | 파일, 환경 변수 같은 여러 출처를 합친다. 설정 출처가 셋 이상이 될 때 본다 |

설정 파일을 YAML이나 TOML로 쓰기로 하면 파서가 필요하다. Plugin manifest나 외부 형식이 YAML이면 같은 파서를 쓴다.

| 후보 (파일 형식) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| go-yaml v4 `go.yaml.in/yaml/v4` (https://github.com/yaml/go-yaml) | `Apache-2.0 AND MIT` ([LICENSE](https://github.com/yaml/go-yaml/blob/HEAD/LICENSE), [NOTICE](https://github.com/yaml/go-yaml/blob/HEAD/NOTICE)) | 허용 | v4.0.0 (2026-11-04) | YAML 조직이 관리한다. NOTICE에 따르면 libyaml에서 옮긴 파일 8개는 MIT, 나머지는 Apache-2.0이다. v3(`go.yaml.in/yaml/v3`, v3.0.6)는 보안 수정만 받는다(`사실`: README) |
| BurntSushi/toml (https://github.com/BurntSushi/toml) | `MIT` ([COPYING](https://github.com/BurntSushi/toml/blob/HEAD/COPYING)) | 허용 | v1.6.0 (2025-12-18) | TOML 파서다 |

후보에서 뺀 것: Viper(https://github.com/spf13/viper, `MIT`, v1.21.0, 2025-09-08)는 따라오는 의존성이 많다(`의견`). `gopkg.in/yaml.v3`(https://github.com/go-yaml/yaml)은 저장소가 보관 상태이고 README 첫 줄이 "THIS PROJECT IS UNMAINTAINED"다(`사실`). 쓰고 있다면 `go.yaml.in/yaml/v3`로 옮긴다.

#### 5.2.11 시험

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 표준 라이브러리 (`testing`, `testing/synctest`, `net/http/httptest`, `testing/fstest`) | `BSD-3-Clause` | 허용 | go1.27.5 | 표 주도 시험과 퍼징(`testing.F`)을 한다. Go 1.25의 `testing/synctest`는 가짜 시계로 시간에 기대는 동시성 코드를 시험한다(`사실`: https://go.dev/doc/go1.25). 첫 후보다 |
| go-cmp (https://github.com/google/go-cmp) | `BSD-3-Clause` ([LICENSE](https://github.com/google/go-cmp/blob/HEAD/LICENSE)) | 개발 도구만 | v0.7.0 (2025-01-14) | 구조체를 비교하고 차이를 보여 준다. 최근 릴리스가 2025-01이다 |
| goleak (https://github.com/uber-go/goleak) | `MIT` ([LICENSE](https://github.com/uber-go/goleak/blob/HEAD/LICENSE)) | 개발 도구만 | v1.3.0 (2023-10-24) | 고루틴 누수를 찾는다. 3년 넘게 릴리스가 없다 |
| testcontainers-go (https://github.com/testcontainers/testcontainers-go) | `MIT` ([LICENSE](https://github.com/testcontainers/testcontainers-go/blob/HEAD/LICENSE)) | 개발 도구만 | v0.45.0 (2026-11-05) | 시험 중에 실제 DB 컨테이너를 띄운다. 시험 환경에 컨테이너 엔진이 필요하다 |

"개발 도구만"은 라이선스가 허용형이라 핵심에도 넣을 수 있지만, 쓰임이 시험이라 배포물에 들어가지 않는다는 뜻이다.

후보에서 뺀 것: testify(https://github.com/stretchr/testify, `MIT`, v1.12.1)는 단언 함수 모음이다. 표준 라이브러리와 go-cmp로 된다. rapid(https://github.com/flyingmutant/rapid, `MPL-2.0`, v1.3.0)는 속성 기반 시험 도구다. 2.6절 1번에 따라 시험에만 쓸 수 있지만 표준 퍼징으로 먼저 해 본다.

#### 5.2.12 명세에서 찾은 그 밖의 필요

| 필요 | 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|---|
| 검사 전 유니코드 정규화 (F-400 가드 영역의 F-404) | golang.org/x/text (https://github.com/golang/text) | `BSD-3-Clause` ([LICENSE](https://github.com/golang/text/blob/HEAD/LICENSE)) | 허용 | v0.45.0 (2026-12-09) | `unicode/norm`과 `width`가 있다. 표준 라이브러리에는 정규화가 없다 |
| Secret 규칙 탐지 (F-400 가드 영역의 F-411) | gitleaks (https://github.com/gitleaks/gitleaks) | `MIT` ([LICENSE](https://github.com/gitleaks/gitleaks/blob/HEAD/LICENSE)) | 허용 | v8.30.1 (2026-02-21) | 규칙 파일 형식과 규칙 데이터를 빌려 쓰고 탐지는 표준 `regexp`로 짜는 길도 있다. 모듈 경로는 옛 이름 `github.com/zricethezav/gitleaks/v8`이다 |
| 같은 필요 | betterleaks (https://github.com/betterleaks/betterleaks) | `MIT` ([LICENSE](https://github.com/betterleaks/betterleaks/blob/HEAD/LICENSE)) | 허용 | v2.0.0-rc.19 (2026-12-10) | 최근 판이 출시 후보(rc)다 |
| manifest 형식 검사 (F-600 플러그인과 마켓 영역의 F-601) | santhosh-tekuri/jsonschema v6 (https://github.com/santhosh-tekuri/jsonschema) | `Apache-2.0` ([LICENSE](https://github.com/santhosh-tekuri/jsonschema/blob/HEAD/LICENSE)) | 허용 | v6.0.3 (2026-06-28) | JSON Schema 검사기다. 표준 라이브러리에는 없다. SDK(Apache-2.0 영역)에도 넣을 수 있다 |
| `egress`의 proxy 입구 (F-500 샌드박스 영역의 F-510, F-512, ADR-014) | 표준 `net/http` (CONNECT 처리) | `BSD-3-Clause` | 허용 | go1.27.5 | ADR-014 2번은 HTTP CONNECT 터널만 받고 TLS를 풀지 않는다고 정했다(OD-90). 그래서 CONNECT 터널, 이름 조회, 사설 주소 막기만 하면 된다(`사실 기반 의견`). 첫 후보다 |
| 같은 필요 | goproxy (https://github.com/elazarl/goproxy) | `BSD-3-Clause` ([LICENSE](https://github.com/elazarl/goproxy/blob/HEAD/LICENSE)) | 허용 | v1.9.5 (2026-11-28) | HTTP 프록시 라이브러리다. TLS 가로채기 기능도 들어 있다. ADR-014는 TLS를 풀지 않으므로 쓰지 않는 기능이 많다 |
| 이름 해석 통제 (F-500 샌드박스 영역의 F-511) | 표준 `net.Resolver` | `BSD-3-Clause` | 허용 | go1.27.5 | 이름 조회는 proxy가 한다(ADR-014 2번). 조회만 통제하면 표준 라이브러리로 된다 |
| 같은 필요 | miekg/dns (https://github.com/miekg/dns) | `BSD-3-Clause` ([LICENSE](https://github.com/miekg/dns/blob/HEAD/LICENSE)) | 허용 | v1.1.74 (2026-12-02) | 격리 공간에 DNS 서버를 직접 띄울 때 필요하다. ADR-014는 proxy가 이름을 풀게 하므로 지금은 필요 없다 |
| 웹 읽기 브라우저 제어 (F-500 샌드박스 영역의 F-520) | chromedp (https://github.com/chromedp/chromedp) | `MIT` ([LICENSE](https://github.com/chromedp/chromedp/blob/HEAD/LICENSE)) | 허용 | v0.24.8 (2026-12-08) | Chrome DevTools 프로토콜을 Go에서 바로 쓴다. 브라우저는 격리 공간 안의 외부 프로세스다(5.4.4절) |

#### 5.2.13 실시간 전달(SSE)과 웹 푸시

실시간 전달은 로그인한 기기마다 SSE 연결 하나다. 사건을 outbox 표에 먼저 쓰고, 다시 연결하면 `Last-Event-ID` 뒤의 사건만 보낸다(ADR-008 3번과 4번).

| 후보 (SSE 서버) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 표준 `net/http` (`http.ResponseController`) | `BSD-3-Clause` | 허용 | go1.27.5 | `ResponseController`의 `Flush`로 사건마다 내보내고 `SetWriteDeadline`으로 쓰기 기한을 건다(`사실`: Go 1.20에 들어왔다, https://pkg.go.dev/net/http#ResponseController). 첫 후보다 |
| go-sse (https://github.com/tmaxmax/go-sse) | `MIT` ([LICENSE](https://github.com/tmaxmax/go-sse/blob/HEAD/LICENSE)) | 허용 | v0.12.0 (2026-11-06) | 규격을 다 따르는 서버와 클라이언트라고 README에 적혀 있다. 0.x 판이다 |
| r3labs/sse v2 (https://github.com/r3labs/sse) | `MPL-2.0` ([LICENSE](https://github.com/r3labs/sse/blob/HEAD/LICENSE)) | 검토 후 허용 | v2.10.0 (2023-01-18) | 최근 릴리스가 4년 가까이 전이다. 유지 기준을 넘는다 |

추천: 표준 라이브러리.

1. `사실 기반 의견`: 이어 받기는 outbox 표에서 `Last-Event-ID` 뒤를 읽는 일이다(ADR-008 4번). 라이브러리가 대신해 줄 부분이 적다.
2. `사실`: SSE는 `text/event-stream` 형식이고, 이어 받기는 `Last-Event-ID` 머리글로 한다(`architecture.md` 9장의 HTML 규격 출처). 내보내기와 쓰기 기한은 위 표대로 표준 라이브러리에 있다.

후보에서 뺀 것: WebSocket 라이브러리 coder/websocket(https://github.com/coder/websocket, `ISC`, v1.8.16, 2026-12-04)과 gorilla/websocket(https://github.com/gorilla/websocket, `BSD-2-Clause`, v1.5.3, 2024-06-14)은 ADR-008이 SSE를 골라 뺐다.

앱 밖 알림은 Web Push와 VAPID로 보낸다. 요청은 `egress`를 거치고, VAPID 키 쌍은 `keys`에 둔다(ADR-011 3번과 7번). 메시지 암호화는 RFC 8291, VAPID는 RFC 8292다. RFC 8291 부록 A에 암호화 중간값이 있어 시험 값으로 쓸 수 있다(`사실`: https://www.rfc-editor.org/rfc/rfc8291.txt).

| 후보 (Web Push) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 직접 구현 (`crypto/ecdh`, `crypto/hkdf`, `crypto/aes`, `crypto/cipher`, `crypto/ecdsa`) | `BSD-3-Clause` | 허용 | go1.27.5 | 표준 라이브러리 원시 연산만 엮는다. 새 암호 원시 연산을 만들지 않는다. VAPID의 ES256 JWT도 `crypto/ecdsa`로 만들 수 있다(`의견`) |
| webpush-go (https://github.com/SherClockHolmes/webpush-go) | `MIT` ([LICENSE](https://github.com/SherClockHolmes/webpush-go/blob/HEAD/LICENSE)) | 허용 | v1.4.0 (2025-01-02) | 메시지 암호화와 VAPID를 한다. `go.mod`의 의존성은 golang-jwt와 `x/crypto`다. 최근 릴리스가 23개월 전이다 |
| ergochat/webpush-go v2 (https://github.com/ergochat/webpush-go) | `MIT` ([LICENSE](https://github.com/ergochat/webpush-go/blob/HEAD/LICENSE)) | 허용 | v2.0.0 (2025-01-16) | 위 저장소에서 갈라져 나온 v2 모듈이다. 의존성은 위와 같다. 최근 릴리스가 23개월 전이다 |
| go-webpush (https://github.com/marknefedov/go-webpush) | `MIT` ([LICENSE](https://github.com/marknefedov/go-webpush/blob/HEAD/LICENSE)) | 허용 | v1.0.3 (2025-09-06) | `go.mod`의 의존성은 golang-jwt 하나다. 최근 릴리스가 15개월 전이다 |

추천: 직접 구현. 단, T-043의 확인을 받는다. T-046은 `data-protection.md` 6.12절의 조건 아홉을 시험에 넣는다는 전제로 직접 구현을 받아들였다(`data-protection.md` 13.5절).

1. `사실`: 라이브러리 셋 모두 최근 릴리스가 12개월을 넘는다(위 표). ADR-049 3번(유지 상태)을 통과하는 후보가 없다.
2. `사실 기반 의견`: 쓰는 것은 표준 라이브러리 원시 연산(ECDH, HKDF, AES-GCM, ECDSA)의 조합이다. RFC 8291 부록 A의 중간값으로 결과를 확인할 수 있다. ADR-049 대안 3이 허락하는 "표준 라이브러리 위에 얇게 쌓는 일"에 든다고 본다.
3. `의견`: 암호 조합을 직접 짜는 일이므로 T-043이 키와 알고리즘 쪽에서 맞는지 확인해야 한다(ADR-011 7번이 VAPID 키 보관을 T-043에 넘겼다).

라이브러리가 나은 조건: 푸시 서비스마다 다른 점을 이미 맞춘 코드를 그대로 받고 싶으면 라이브러리가 낫다. 그중 따라오는 것이 가장 적은 것은 go-webpush다. 어느 라이브러리든 판을 고정하고, 위 시험 값 확인을 우리 쪽 시험에 둔다.

#### 5.2.14 벡터 색인

자료와 기억의 검색 색인(D-13)은 원본과 같은 PostgreSQL에 둔다. 벡터 계산을 DB 확장으로 할지 앱 안에서 할지는 T-044의 라이선스 판정 뒤에 정한다(ADR-002 5번). T-043은 벡터를 workspace 키로 감싸고 앱 안에서 계산하는 길을 추천했다(`data-protection.md`의 ADR-037 3번).

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 앱 안 계산, 표준 라이브러리 (전수 비교) | `BSD-3-Clause` | 허용 | go1.27.5 | 벡터를 workspace 키로 감싸 두고, 검색할 때 그 workspace 것만 풀어 모두 견준다. ADR-037 3번의 추천과 맞는다. workspace 자료가 많아지면 느려진다(`의견`) |
| DB 확장, pgvector (https://github.com/pgvector/pgvector) | `PostgreSQL` ([LICENSE](https://github.com/pgvector/pgvector/blob/HEAD/LICENSE)) | 외부 프로세스 도구 (2.7절 허용형 줄) | v1.0.0 (2026-12-08) | PostgreSQL 확장이다. HNSW와 IVFFlat 색인을 준다(`사실`: https://github.com/pgvector/pgvector/blob/master/README.md). 벡터는 평문으로 DB와 백업에 남는다(ADR-037 4번) |
| pgvector-go (https://github.com/pgvector/pgvector-go) | `MIT` ([LICENSE.txt](https://github.com/pgvector/pgvector-go/blob/HEAD/LICENSE.txt)) | 허용 | v0.4.1 (2026-07-30) | pgvector 형식을 pgx와 `database/sql`에서 다루는 Go 도우미다. 확장을 고를 때만 필요하다. 0.x 판이다 |
| 앱 안 계산, coder/hnsw (https://github.com/coder/hnsw) | `CC0-1.0` ([LICENSE](https://github.com/coder/hnsw/blob/HEAD/LICENSE)) | 받지 않는다 | v0.6.1 (2024-06-14) | Go로 된 HNSW 색인이다. 2.2절은 `CC0-1.0`을 알고리즘 구현체에 쓰지 않는다고 정했다. 최근 릴리스도 2년 반 전이다 |

라이선스 판정은 아래와 같다.

1. `사실 기반 의견`: 두 길 모두 라이선스로 막히지 않는다. 앱 안 전수 비교는 표준 라이브러리만 쓴다. pgvector는 `PostgreSQL` 라이선스라 함께 배포해도 원문과 저작권 표시만 넣으면 된다(2.7절).
2. `사실 기반 의견`: 그러므로 ADR-002 5번의 선택은 라이선스가 아니라 ADR-037의 보호 요구와 성능 실험(`data-protection.md`의 SP 후보 2)으로 정한다. 앱 안에서 빠른 근사 색인이 필요해지면 허용형 Go 구현을 다시 찾아야 한다. 이 조사에서 쓸 만한 허용형 후보는 찾지 못했다.

후보에서 뺀 것: VectorChord(https://github.com/tensorchord/VectorChord)는 `AGPL-3.0`과 Elastic License v2 가운데 고르는 라이선스다([LICENSE](https://github.com/tensorchord/VectorChord/blob/HEAD/LICENSE)). AGPL을 고르면 2.7절의 대응 소스 의무가, ELv2를 고르면 2.4절의 쓰임 제한이 걸린다. pgvectorscale(https://github.com/timescale/pgvectorscale, `PostgreSQL`, 릴리스 피드의 최근 항목 2026-09-04)은 pgvector 위에 색인을 더하는 확장이다. 첫 구현에는 pgvector 하나로 충분하다(`의견`).

#### 5.2.15 외부 비밀 관리자 연동

T-043은 외부 비밀 관리자를 선택 연동으로 두고, API로만 부르며 배포물에 묶지 않는다고 정했다(`data-protection.md`의 ADR-030 4번). 클라이언트 라이브러리의 라이선스 판단은 이 작업에 넘어왔다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 표준 `net/http`, `encoding/json` | `BSD-3-Clause` | 허용 | go1.27.5 | 1단계 연동(루트 키를 transit 같은 암호화 서비스로 감싸기, ADR-030)은 HTTP API 몇 개다(`의견`). 첫 후보다 |
| Vault API 클라이언트 `github.com/hashicorp/vault/api` (https://github.com/hashicorp/vault) | `MPL-2.0` ([api/LICENSE](https://github.com/hashicorp/vault/blob/HEAD/api/LICENSE)) | 검토 후 허용 | v1.23.0 (2026-03-23) | Vault 본체는 `BUSL-1.1`이지만 `api` 모듈은 따로 `MPL-2.0` 원문을 둔다(`사실`: 두 LICENSE 파일) |
| OpenBao API 클라이언트 `github.com/openbao/openbao/api/v2` (https://github.com/openbao/openbao) | `MPL-2.0` (`api/` 아래에는 LICENSE가 없다. 저장소 [LICENSE](https://github.com/openbao/openbao/blob/HEAD/LICENSE)) | 검토 후 허용 | v2.7.1 (2026-10-01) | OpenBao의 API가 Vault와 같은지는 `data-protection.md` 14.1절이 확인 안 됨으로 남겼다 |

판단은 아래와 같다.

1. `사실 기반 의견`: 표준 라이브러리로 부르면 클라이언트 라이선스 문제가 생기지 않는다. 두 클라이언트 모두 `MPL-2.0`이라 핵심에 넣으려면 2.3절 검토가 필요하다.
2. `사실 기반 의견`: 사용자가 따로 운영하는 Vault에 HTTP로 붙는 것은 Vault를 배포하는 것이 아니다. 2.7절 쓰임 제한 줄의 "연결만 하는 경우"에 해당한다. 그러나 그 판단 자체는 확인 안 됨이라 법무 검토 후보로 둔다(6.2절 7번).
3. `사실`: DuckDuck SaaS 안에서 Vault를 운영하는 것은 2.7절의 쓰임 제한 줄이 막는다. `의견`: SaaS에서 외부 비밀 관리자를 쓴다면 OpenBao나 클라우드 키 관리 서비스를 본다.
4. `사실 기반 의견`: OD-160과 ADR-014 결정 7은 외부 키 관리 연결을 `keys` 트리의 루트 보호 패키지 하나에 두었다. 설치본 접속 비밀은 관리자 쪽 도구가 파일로 써 넣으므로 역할이 외부 비밀 관리자에 붙지 않는다. 값 연동(ADR-030 결정 3의 2단계)은 첫 구현에 없다. 그래서 어느 클라이언트를 쓰든 그 패키지 하나만 가져온다(7.4절 규칙 6). 표준 라이브러리로 부르면 프록시를 끄는 규칙을 분석기로 볼 수 있다. 제3자 클라이언트는 안을 보지 못하므로 실행 시험이 더 든다(같은 절). 이것도 표준 라이브러리를 첫 후보로 두는 까닭이다.

#### 5.2.16 내용 해시의 정규화와 직렬화

T-046은 내용 해시 방식을 `jcs-nfc-sha256-v1`로 정했다(`data-protection.md` 6.10절). 저장할 때 글을 NFC와 LF로 바꾸고, RFC 8785로 직렬화하고, 그 UTF-8 바이트에 SHA-256을 건다. I-JSON을 벗어나는 값은 쓸 때 거부하고, 조용히 고쳐 저장하지 않는다. `data-protection.md` 13.5절은 이 일을 맡을 라이브러리 판정을 T-047에 넘겼다.

필요한 일은 넷이다. NFC 정규화, 줄바꿈을 LF로 바꾸기, RFC 8785 직렬화, I-JSON 검사다. 표준 라이브러리와 `golang.org/x/text`부터 봤다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 표준 `encoding/json/jsontext`의 `Value.Canonicalize` (https://pkg.go.dev/encoding/json/jsontext) | `BSD-3-Clause` | 허용 | go1.27.5 | Go 1.27에서 표준 라이브러리에 들어왔다. Go 1.25와 1.26에서는 `GOEXPERIMENT=jsonv2`를 켜야 쓸 수 있었다(`사실`: https://go.dev/doc/go1.27, https://go.dev/doc/go1.25). RFC 8785 직렬화를 한다. 같은 이름의 칸, 잘못된 UTF-8, 짝 없는 대리 코드값을 기본으로 거부한다. 수의 범위와 정밀도는 거부하지 않는다(아래 2번). 첫 후보다 |
| `golang.org/x/text/unicode/norm` (https://go.googlesource.com/text) | `BSD-3-Clause` ([LICENSE](https://github.com/golang/text/blob/HEAD/LICENSE)) | 허용 | v0.45.0 (2026-12-09) | Go 팀이 관리한다. `norm.NFC`로 정규화한다. Go 1.27 이상으로 빌드하면 Unicode 17.0.0 표를 쓴다(`사실`: v0.45.0의 `unicode/norm/tables17.0.0.go`가 `//go:build go1.27`과 `Version = "17.0.0"`을 담는다). 표준 라이브러리에는 정규화 패키지가 없다(`사실`: https://pkg.go.dev/std 의 `unicode` 아래는 `utf8`, `utf16`뿐이다). 첫 후보다 |
| gowebpki/jcs (https://github.com/gowebpki/jcs) | `Apache-2.0` ([LICENSE](https://github.com/gowebpki/jcs/blob/HEAD/LICENSE)) | 허용 | v1.0.2 (2026-09-21) | RFC 8785 저자의 Go 구현을 저자의 허락을 받아 다듬은 포크다(`사실`: README). 같은 이름의 칸, 짝 없는 대리 코드값, 범위를 넘는 수를 거부한다(`사실`: `jcs.go`). 2^53을 넘는 정수는 `strconv.ParseFloat`로 바꾸므로 표준과 같이 반올림된다(`사실 기반 의견`: 같은 파일). 표준 라이브러리로 되므로 대안으로만 둔다 |
| cyberphone/json-canonicalization (https://github.com/cyberphone/json-canonicalization) | `Apache-2.0` ([LICENSE](https://github.com/cyberphone/json-canonicalization/blob/HEAD/LICENSE)) | 허용 | 판 태그가 없다. 의사 판 v0.0.0-20261011152517-32a48195b9b2 (2026-10-11) | RFC 8785 저자의 참조 구현이다. 저장소 맨 위에 `go.mod`가 없고 Go 코드는 `go/src/webpki.org/jsoncanonicalizer` 아래에 있다. 라이브러리로는 쓰지 않는다. `testdata/`의 입력과 기대 출력은 우리 시험 자료로 쓴다 |

판단은 아래와 같다.

1. `사실 기반 의견`: RFC 8785 직렬화와 NFC는 Go 팀 밖의 의존성 없이 된다. `encoding/json/jsontext`는 표준 라이브러리이고 `golang.org/x/text`는 Go 팀 모듈이다. 대신 핵심 모듈의 `go` 지시어를 1.27 이상으로 둔다. 지원되는 Go 1.26.12에서는 이 패키지가 실험 기능이다(`사실`: https://go.dev/dl/?mode=json 의 지원 판 go1.27.5, go1.26.12).
2. `사실`: `Value.Canonicalize`는 수를 배정밀도로 바꾼다. 문서는 ±2^53을 넘는 정수가 정밀도를 잃는다고 적었다(Go 1.27.5 `src/encoding/json/jsontext/value.go`). 범위를 넘는 수는 `±math.MaxFloat64`로 바꾼다(같은 판 `src/encoding/json/internal/jsonwire/encode.go`). `사실 기반 의견`: 둘 다 `data-protection.md` 6.10절 3번의 "조용히 고쳐 저장하지 않는다"에 어긋난다. 그래서 수 검사는 직렬화 앞에 따로 둔다.
3. `의견`: 수 검사는 표준 라이브러리로 짠다. `jsontext.Decoder`로 토큰을 읽는다. 수 토큰마다 `Token.Float`이 범위 오류를 내면 거부한다. 소수점과 지수가 없는 수는 절댓값이 2^53-1을 넘으면 거부한다. 그 밖의 수는 배정밀도로 바꿔 다시 쓴 값과 원래 값을 `math/big`의 `Rat`으로 견주고, 다르면 거부한다.
4. `사실 기반 의견`: 정규화는 JSON 글 바이트가 아니라 풀어 낸 문자열 값에 건다. 글 바이트에 걸면 `\r\n` 같은 이스케이프 줄바꿈을 놓친다(RFC 8259 7장). 정규화한 뒤에 같은 이름의 칸 검사를 다시 돌린다. NFD로 쓴 이름과 NFC로 쓴 이름이 정규화 뒤 같아질 수 있기 때문이다.
5. `사실 기반 의견`: 순서는 문자열 정규화(NFC, LF), I-JSON 검사(같은 이름, UTF-8, 대리 코드값), 수 검사, `Value.Canonicalize`, `crypto/sha256`이다. 모두 표준 라이브러리와 `golang.org/x/text`다.
6. `사실 기반 의견`: `golang.org/x/text`나 Go를 올리면 Unicode 판이 바뀔 수 있다. `data-protection.md` 6.10절은 저장한 바이트로 해시하고 확인할 때 다시 정규화하지 않는다. 그래서 판이 바뀌어도 이미 저장한 해시의 확인 결과는 같다.
7. `의견`: `jsontext`가 RFC 8785의 문자열 이스케이프와 수 표기를 그대로 따르는지는 문서와 주석으로만 확인했다. cyberphone 저장소의 `testdata/` 입력과 출력으로 시험을 만들어 CI에 둔다(6.1절).

### 5.3 TypeScript (웹 UI)

웹 UI의 바탕은 이미 정해진 React와 TypeScript다. 둘의 라이선스는 아래와 같다. 두 줄은 선택 대상이 아니라 확인 대상이다.

| 바탕 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| React (https://github.com/react/react) | `MIT` ([LICENSE](https://github.com/react/react/blob/HEAD/LICENSE)) | 허용 | 19.3.1 (2026-10-14) | 옛 주소 `github.com/facebook/react`는 `github.com/react/react`로 넘어간다(`사실`: 2026-12-11 HTTP 301). npm `repository` 값도 새 주소다 |
| TypeScript (https://github.com/microsoft/TypeScript) | `Apache-2.0` ([LICENSE.txt](https://github.com/microsoft/TypeScript/blob/HEAD/LICENSE.txt)) | 개발 도구만 | 7.0.2 (2026-07-08) | 컴파일러는 번들에 들어가지 않는다. 표준 라이브러리 타입 선언만 컴파일에 쓰인다 |

#### 5.3.1 React 빌드 도구

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| Vite (https://github.com/vitejs/vite) | `MIT` ([LICENSE](https://github.com/vitejs/vite/blob/HEAD/LICENSE)) | 개발 도구만 | 8.4.2 (2026-12-08) | Vite 8부터 Rolldown을 번들러로 쓴다(`사실`: https://vite.dev/blog/announcing-vite8). 번들 기준 라이선스 검사(ADR-044)가 Rolldown에서 도는지 확인해야 한다 |
| Rsbuild (https://github.com/web-infra-dev/rsbuild) | `MIT` ([LICENSE](https://github.com/web-infra-dev/rsbuild/blob/HEAD/LICENSE)) | 개발 도구만 | 2.3.10 (2026-12-10) | Rspack 기반이다. webpack 플러그인 생태계 일부를 쓸 수 있다(`의견`) |
| webpack (https://github.com/webpack/webpack) | `MIT` ([LICENSE](https://github.com/webpack/webpack/blob/HEAD/LICENSE)) | 개발 도구만 | 5.113.0 (2026-11-19) | 오래 쓰였고 설정이 많다. 새 프로젝트에서 고를 이유는 약하다(`의견`) |

빌드 도구는 번들에 런타임 보조 코드를 넣을 수 있다. 그래서 "개발 도구만"이어도 번들 기준 검사(2.6절 3번)를 받는다.

#### 5.3.2 라우팅

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| React Router (https://github.com/remix-run/react-router) | `MIT` ([LICENSE.md](https://github.com/remix-run/react-router/blob/HEAD/LICENSE.md)) | 허용 | 8.5.4 (2026-12-09) | 가장 오래 쓰인 React 라우터다. 큰 판마다 API가 많이 바뀌어 왔다(`의견`) |
| TanStack Router (https://github.com/TanStack/router) | `MIT` ([LICENSE](https://github.com/TanStack/router/blob/HEAD/LICENSE)) | 허용 | `@tanstack/react-router` 1.171.0 (2026-12-05) | 경로와 검색 매개변수를 타입으로 검사한다. TanStack Query와 함께 쓰기 좋다(`의견`) |
| wouter (https://github.com/molefrog/wouter) | `Unlicense` ([LICENSE](https://github.com/molefrog/wouter/blob/HEAD/LICENSE)) | 허용 | 3.13.0 (2026-09-30) | 아주 작은 라우터다. 화면 수가 적을 때 맞다. `Unlicense`는 2.2절 허용 목록에 있다 |

#### 5.3.3 서버 상태

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 브라우저 `fetch`와 직접 만든 훅 | 해당 없음 | 허용 | 해당 없음 | 화면이 적고 캐시 규칙이 단순하면 패키지가 필요 없다. 재시도, 캐시 무효화, 중복 요청 합치기를 직접 짜야 한다 |
| TanStack Query (https://github.com/TanStack/query) | `MIT` ([LICENSE](https://github.com/TanStack/query/blob/HEAD/LICENSE)) | 허용 | `@tanstack/react-query` 5.108.7 (2026-12-08) | 캐시, 재시도, 백그라운드 갱신을 갖췄다. Run 상태처럼 자주 바뀌는 자료에 맞는다(`의견`) |
| SWR (https://github.com/vercel/swr) | `MIT` ([LICENSE](https://github.com/vercel/swr/blob/HEAD/LICENSE)) | 허용 | 2.5.1 (2026-08-12) | 더 작고 단순하다. 쓰기 요청(mutation) 다루기는 TanStack Query보다 적다(`의견`) |

후보에서 뺀 것: RTK Query(`@reduxjs/toolkit`, https://github.com/reduxjs/redux-toolkit, `MIT`, 2.16.0, 2026-11-29)는 Redux 전체를 함께 들여야 한다.

#### 5.3.4 UI 컴포넌트

조립 화면(F-100 조립 영역의 F-170)과 접근성(F-700 응답과 알림 영역의 F-732)이 WCAG 2.2를 요구한다. 그래서 접근성을 갖춘 "스타일 없는" 컴포넌트를 후보로 본다. 겉모양은 `design-tokens.md`의 토큰으로 입힌다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| React Aria Components (https://github.com/adobe/react-spectrum) | `Apache-2.0` ([LICENSE](https://github.com/adobe/react-spectrum/blob/HEAD/LICENSE)) | 허용 | `react-aria-components` 1.23.0 (2026-12-02) | 접근성 동작이 가장 넓게 들어 있다(`의견`). 끌어 놓기도 들어 있고, Enter와 Tab으로 하는 키보드 조작과 화면 읽기 안내를 준다(`사실`: https://react-aria.adobe.com/dnd). F-171의 대체 조작과 맞는다 |
| Radix UI (https://github.com/radix-ui/primitives) | `MIT` ([LICENSE](https://github.com/radix-ui/primitives/blob/HEAD/LICENSE)) | 허용 | `radix-ui` 1.8.4 (2026-12-07) | 많이 쓰이는 스타일 없는 컴포넌트다. 끌어 놓기는 없다 |
| Base UI (https://github.com/mui/base-ui) | `MIT` ([LICENSE](https://github.com/mui/base-ui/blob/HEAD/LICENSE)) | 허용 | `@base-ui/react` 1.9.0 (2026-10-09) | MUI가 만든다. 옛 이름 `@base-ui-components/react`는 npm에서 사용 중단(deprecated) 표시가 붙었다(5.5절) |

후보에서 뺀 것: Headless UI(`@headlessui/react`, https://github.com/tailwindlabs/headlessui, `MIT`, 2.2.10, 2026-04-07)는 컴포넌트 종류가 적다(`의견`).

| 후보 (끌어 놓기, F-170과 F-171) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| React Aria 끌어 놓기 (위 줄과 같은 패키지) | `Apache-2.0` | 허용 | 1.23.0 (2026-12-02) | 컴포넌트 라이브러리와 같은 패키지라 따로 넣을 것이 없다 |
| dnd kit (https://github.com/clauderic/dnd-kit) | `MIT` ([LICENSE](https://github.com/clauderic/dnd-kit/blob/HEAD/LICENSE)) | 허용 | `@dnd-kit/react` 0.5.3 (2026-10-31) | 저장소의 현재 판은 `@dnd-kit/react`이고 0.x다. 옛 `@dnd-kit/core`(6.3.1, 2024-12-05)는 2년 가까이 릴리스가 없다 |

| 후보 (Response 안전하게 그리기, F-706과 SR-19) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| react-markdown + rehype-sanitize (https://github.com/remarkjs/react-markdown, https://github.com/rehypejs/rehype-sanitize) | `MIT` ([license](https://github.com/remarkjs/react-markdown/blob/HEAD/license), [license](https://github.com/rehypejs/rehype-sanitize/blob/HEAD/license)) | 허용 | 10.1.0 (2025-03-07), 6.0.0 (2023-08-26) | 마크다운을 HTML 문자열이 아니라 React 요소로 바꾼다. 외부 이미지 막기는 요소 바꾸기 설정으로 한다(`의견`). rehype-sanitize는 3년 넘게 릴리스가 없다 |
| DOMPurify (https://github.com/cure53/DOMPurify) | npm 값 `(MPL-2.0 OR Apache-2.0)`, 저장소 [LICENSE](https://github.com/cure53/DOMPurify/blob/HEAD/LICENSE)는 Apache-2.0 원문 | 허용 (`Apache-2.0`을 고른다) | 3.5.1 (2026-12-02) | HTML 문자열을 걸러 낸다. HTML을 그대로 그려야 할 때만 필요하다. 2.1절 3번의 `OR` 규칙과 2번의 대조 규칙이 함께 걸리는 예다 |

#### 5.3.5 다국어

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| 브라우저 `Intl` (날짜, 숫자, 복수형) | 해당 없음 | 허용 | 해당 없음 | 서식은 표준 API로 된다. 메시지 목록과 언어 전환은 직접 짜야 한다. 첫 공개가 한국어 하나면 이것으로 시작할 수 있다(`의견`) |
| i18next + react-i18next (https://github.com/i18next/i18next, https://github.com/i18next/react-i18next) | `MIT` ([LICENSE](https://github.com/i18next/i18next/blob/HEAD/LICENSE), [LICENSE](https://github.com/i18next/react-i18next/blob/HEAD/LICENSE)) | 허용 | 27.2.12 (2026-12-11), 18.0.3 (2026-11-19) | 가장 널리 쓰인다(`의견`). 플러그인이 많다 |
| react-intl (FormatJS) (https://github.com/formatjs/formatjs) | `BSD-3-Clause` ([LICENSE.md](https://github.com/formatjs/formatjs/blob/HEAD/packages/react-intl/LICENSE.md)) | 허용 | 12.2.3 (2026-12-01) | ICU 메시지 형식을 쓴다. 저장소 맨 위에는 LICENSE가 없고 패키지 폴더에 있다 |

후보에서 뺀 것: Lingui(`@lingui/core`, https://github.com/lingui/js-lingui, `MIT`, 6.12.0, 2026-11-03)는 컴파일 단계를 더 요구한다. 위 둘을 먼저 본다(`의견`).

#### 5.3.6 접근성 확인

접근성 확인 도구는 시험에만 쓰고 배포물에 넣지 않는다. 그래서 2.6절에 따라 copyleft 도구도 쓸 수 있다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| axe-core (https://github.com/dequelabs/axe-core) | `MPL-2.0` ([LICENSE](https://github.com/dequelabs/axe-core/blob/HEAD/LICENSE)) | 개발 도구만 | 4.14.1 (2026-11-16) | WCAG 규칙 검사 엔진이다. 고치지 않고 시험에서만 부르면 2.6절 1번에 맞는다 |
| @axe-core/playwright (https://github.com/dequelabs/axe-core-npm) | `MPL-2.0` ([LICENSE](https://github.com/dequelabs/axe-core-npm/blob/HEAD/LICENSE)) | 개발 도구만 | 4.14.1 (2026-11-24) | 브라우저 시험 안에서 axe-core를 돌린다 |
| eslint-plugin-jsx-a11y (https://github.com/jsx-eslint/eslint-plugin-jsx-a11y) | `MIT` ([LICENSE.md](https://github.com/jsx-eslint/eslint-plugin-jsx-a11y/blob/HEAD/LICENSE.md)) | 개발 도구만 | 6.10.2 (2024-10-26) | 코드를 쓰는 단계에서 잡는다. 2년 넘게 릴리스가 없다 |
| Lighthouse (https://github.com/GoogleChrome/lighthouse) | `Apache-2.0` ([LICENSE](https://github.com/GoogleChrome/lighthouse/blob/HEAD/LICENSE)) | 개발 도구만 | 13.8.0 (2026-12-09) | 접근성과 성능을 함께 점수로 낸다 |

후보에서 뺀 것: pa11y(https://github.com/pa11y/pa11y, `LGPL-3.0-only`, 10.0.0, 2026-08-28)는 axe-core를 감싸 돌리는 도구다. axe-core를 바로 쓰면 되므로 뺐다.

#### 5.3.7 시험

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| Vitest (https://github.com/vitest-dev/vitest) | `MIT` ([LICENSE](https://github.com/vitest-dev/vitest/blob/HEAD/LICENSE)) | 개발 도구만 | 5.1.2 (2026-11-25) | Vite 설정을 그대로 쓴다 |
| Testing Library (https://github.com/testing-library/react-testing-library) | `MIT` ([LICENSE](https://github.com/testing-library/react-testing-library/blob/HEAD/LICENSE)) | 개발 도구만 | `@testing-library/react` 16.3.3 (2026-08-27) | 사용자가 보는 역할과 이름으로 요소를 찾는다. 접근성 시험과 잘 맞는다(`의견`) |
| Playwright (https://github.com/microsoft/playwright) | `Apache-2.0` ([LICENSE](https://github.com/microsoft/playwright/blob/HEAD/LICENSE)) | 개발 도구만 | `@playwright/test` 1.66.0 (2026-12-10) | 브라우저 전체 시험이다. 시험용 브라우저를 따로 내려받는다 |

후보에서 뺀 것: Jest(https://github.com/jestjs/jest, `MIT`, 30.5.2, 2026-09-18)는 Vite와 변환 설정을 따로 둬야 한다(`의견`). MSW(https://github.com/mswjs/msw, `MIT`, 3.0.10, 2026-12-08)는 네트워크 가짜 응답 도구다. 필요해지면 Vitest와 함께 쓸 후보로 남긴다.

#### 5.3.8 패키지 관리자 (정해지지 않았다)

패키지 관리자는 설치 방식과 공급망 설정(4.3절)을 정하므로 이 문서와 맞물린다. 기술 선택이라 이 작업은 비교만 적는다. `architecture.md`는 정하지 않았으므로 고를 곳을 6.3절에서 묻는다.

| 후보 | 라이선스 | 최근 판 | 공급망 설정 (4.3절) |
|---|---|---|---|
| pnpm (https://github.com/pnpm/pnpm) | `MIT` ([LICENSE](https://github.com/pnpm/pnpm/blob/HEAD/LICENSE)) | 12.29.0 (2026-12-10) | 의존성 빌드 스크립트를 기본으로 막는다(`allowBuilds`, `strictDepBuilds`). 새 판 유예(`minimumReleaseAge`)의 기본값이 1440분이다. `trustPolicy`, `blockExoticSubdeps`가 있다(`사실`: https://pnpm.io/settings/build, https://pnpm.io/settings/dependency-resolution). `pnpm sbom`, `pnpm licenses list`가 있다 |
| npm (https://github.com/npm/cli) | `Artistic-2.0` ([LICENSE](https://github.com/npm/cli/blob/HEAD/LICENSE)) | 12.2.3 (2026-11-18) | Node.js와 함께 온다. `npm audit signatures`로 레지스트리 서명과 출처 증명을 확인한다(`사실`). 설치 스크립트는 `ignore-scripts`로 모두 끄는 방식이다. 새 판 유예 설정은 공식 문서에서 확인 안 됨이다 |
| Yarn (https://github.com/yarnpkg/berry) | `BSD-2-Clause` ([LICENSE.md](https://github.com/yarnpkg/berry/blob/HEAD/LICENSE.md)) | 4.19.0 (2026-11-21) | 공급망 설정은 이 조사에서 확인 안 됨이다 |

`Artistic-2.0`은 2.3절의 "검토 후 허용"이다. npm은 배포물에 들어가지 않는 개발 도구라 2.6절에 따라 쓸 수 있다.

#### 5.3.9 실시간, 푸시, API 클라이언트, TypeScript SDK

웹 UI는 React SPA이고 정적 파일로 빌드해 `core`가 내준다(ADR-008 1번). 실시간과 푸시는 브라우저 표준 API로 된다(ADR-049 1번).

| 필요 | 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|---|
| SSE 받기 (ADR-008 3번) | 브라우저 `EventSource` | 해당 없음 | 허용 | 해당 없음 | 끊기면 다시 붙고 `Last-Event-ID`를 보낸다(`사실`: https://html.spec.whatwg.org/multipage/server-sent-events.html). 토큰이 HttpOnly 쿠키라(ADR-009 4번) 같은 출처면 머리글을 따로 넣을 필요가 없다(`의견`). 첫 후보다 |
| 푸시 받기 (ADR-011 3번) | 브라우저 Push API와 Service Worker | 해당 없음 | 허용 | 해당 없음 | 패키지가 필요 없다 |

후보에서 뺀 것: fetch-event-source(`@microsoft/fetch-event-source`, https://github.com/Azure/fetch-event-source, `MIT`, 2.0.1, 2021-04-25)는 머리글을 넣을 수 있는 SSE 클라이언트다. 쿠키를 쓰므로 필요 없고, 5년 넘게 릴리스가 없다.

API 클라이언트는 `spec/`의 OpenAPI 문서에서 만든다(ADR-008 2번). 웹 UI 안의 클라이언트는 핵심 규칙을, `clients/`의 TypeScript 클라이언트는 2.5절 규칙을 받는다. 아래 넷은 모두 `MIT`라 두 규칙 모두 통과한다.

| 후보 (OpenAPI에서 TypeScript 만들기) | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| openapi-typescript + openapi-fetch (https://github.com/openapi-ts/openapi-typescript) | `MIT` ([LICENSE](https://github.com/openapi-ts/openapi-typescript/blob/HEAD/LICENSE)) | 허용 | 7.13.0, 0.17.0 (둘 다 2026-02-11) | 타입만 만들고, 작은 `fetch` 감싸기로 부른다. 런타임에 들어가는 것이 적다(`의견`). openapi-fetch는 0.x 판이다 |
| orval (https://github.com/orval-labs/orval) | `MIT` ([LICENSE](https://github.com/orval-labs/orval/blob/HEAD/LICENSE)) | 허용 | 8.52.0 (2026-12-05) | 클라이언트와 서버 상태 훅(5.3.3절의 TanStack Query 등)까지 만든다 |
| Hey API (`@hey-api/openapi-ts`, https://github.com/hey-api/hey-api) | `MIT` ([LICENSE](https://github.com/hey-api/hey-api/blob/HEAD/LICENSE)) | 허용 | 0.99.0 (2026-06-22) | 플러그인으로 출력을 고른다. 0.x 판이다. 옛 주소 `github.com/hey-api/openapi-ts`는 새 주소로 넘어간다(`사실`: 2026-12-11 HTTP 301) |

`sdk/`의 TypeScript Plugin SDK(Apache-2.0 영역)는 MCP 서버 쪽 SDK를 쓴다.

| 후보 | 라이선스 | 판정 | 최근 판 | 평가 |
|---|---|---|---|---|
| MCP TypeScript SDK (`@modelcontextprotocol/sdk`, https://github.com/modelcontextprotocol/typescript-sdk) | `Apache-2.0 AND MIT` ([LICENSE](https://github.com/modelcontextprotocol/typescript-sdk/blob/HEAD/LICENSE)). npm 레지스트리 값은 `MIT` | 허용 (2.5절도 통과) | 1.32.2 (2026-10-23) | Go SDK와 같은 옮김 문구다. 새 기여는 Apache-2.0, 다시 허락하지 않은 옛 기여는 MIT다. 문서 기여는 `CC-BY-4.0`이다. npm 값과 LICENSE가 달라 2.1절 2번에 따라 LICENSE를 따른다 |

TypeScript의 MCP SDK는 공식 조직의 것 하나만 조사했다. 다른 후보는 찾지 않았다.

### 5.4 외부 프로세스 도구

외부 프로세스 도구는 2.7절의 고지 의무를 판단하려고 라이선스를 조사했다. 핵심 허용 목록을 적용하지 않는다(ADR-042). "고지 의무" 칸은 함께 배포할 때 할 일이다.

#### 5.4.1 격리 런타임과 컨테이너 엔진

| 후보 | 라이선스 | 최근 판 | 고지 의무 | 평가 |
|---|---|---|---|---|
| gVisor (https://github.com/google/gvisor) | `Apache-2.0 AND MIT AND BSD-3-Clause` ([LICENSE](https://github.com/google/gvisor/blob/HEAD/LICENSE). 일부 파일이 MIT와 BSD라고 LICENSE에 적혀 있다) | 20261207.3 (2026-12-10) | 원문과 저작권 표시 | ADR-004가 기본 격리 런타임으로 정했다. KVM 없이 systrap 방식으로 돈다. 설치 묶음에 함께 낸다(2.7절) |
| Kata Containers (https://github.com/kata-containers/kata-containers) | `Apache-2.0` ([LICENSE](https://github.com/kata-containers/kata-containers/blob/HEAD/LICENSE)) | 4.4.0 (2026-11-17) | 원문과 NOTICE | microVM 방식이다. ADR-004 6번이 profile마다 고르는 두 번째 런타임 자리를 둔다. KVM이 필요하다(ADR-004 기각한 대안 2) |
| Firecracker (https://github.com/firecracker-microvm/firecracker) | `Apache-2.0` ([LICENSE](https://github.com/firecracker-microvm/firecracker/blob/HEAD/LICENSE)) | v1.18.0 (2026-11-09) | 원문과 NOTICE | Kata와 같은 처지다. 두 번째 런타임 후보다 |

| 후보 (OCI 런타임과 엔진) | 라이선스 | 최근 판 | 고지 의무 | 평가 |
|---|---|---|---|---|
| runc (https://github.com/opencontainers/runc) | `Apache-2.0` ([LICENSE](https://github.com/opencontainers/runc/blob/HEAD/LICENSE)) | v1.6.0 (2026-11-27) | 원문과 NOTICE | 기본 OCI 런타임이다. gVisor를 쓰면 격리 공간 밖의 보조 컨테이너에만 쓴다(`의견`) |
| crun (https://github.com/containers/crun) | GPL 2판 ([COPYING](https://github.com/containers/crun/blob/HEAD/COPYING). `-only`와 `-or-later`의 구분은 확인 안 됨) | 1.31 (2026-11-12) | 원문과 대응 소스 | runc를 대신하는 C 구현이다. 함께 배포하면 대응 소스를 둬야 한다 |
| Docker Engine (Moby) (https://github.com/moby/moby) | `Apache-2.0` ([LICENSE](https://github.com/moby/moby/blob/HEAD/LICENSE)) | v29.10.2 (2026-12-11) | 원문과 NOTICE | 셀프 호스팅 사용자에게 가장 익숙하다(`의견`). 어느 엔진을 쓸지는 정해지지 않았다(5.2.6절) |
| containerd (https://github.com/containerd/containerd) | `Apache-2.0` ([LICENSE](https://github.com/containerd/containerd/blob/HEAD/LICENSE)) | 2.4.3 (2026-12-03) | 원문과 NOTICE | Docker 없이 쓸 수 있다 |
| Podman (https://github.com/containers/podman) | `Apache-2.0` ([LICENSE](https://github.com/containers/podman/blob/HEAD/LICENSE)) | v6.2.1 (2026-11-24) | 원문과 NOTICE | 데몬이 없다. Go 바인딩 모듈도 `/v6` 경로로 나와 있다(`사실`: Go 모듈 프록시) |

#### 5.4.2 이그레스 프록시와 DNS

ADR-014는 `egress` 역할이 proxy 입구를 직접 맡고, 이름 조회도 proxy가 한다고 정했다. 그래서 아래 외부 프로그램은 함께 낼 대상이 아니다. Go 안에서 만들 때 참고하거나(Smokescreen은 Go로 되어 있다), 운영자의 기업 proxy를 뒤에 붙일 때(ADR-014 6번) 참고하는 조사다. Go 안에서 만드는 후보는 5.2.12절에 있다.

| 후보 | 라이선스 | 최근 판 | 고지 의무 | 평가 |
|---|---|---|---|---|
| Smokescreen (https://github.com/stripe/smokescreen) | `MIT` ([LICENSE.txt](https://github.com/stripe/smokescreen/blob/HEAD/LICENSE.txt)) | v1.0.1 (2026-11-25) | 원문과 저작권 표시 | HTTP CONNECT 프록시다. 목적지가 내부 IP면 막는다고 README에 적혀 있다. F-512와 맞는다. Go로 되어 있어 라이브러리로도 쓸 수 있다. v2는 아직 태그가 없다 |
| Envoy (https://github.com/envoyproxy/envoy) | `Apache-2.0` ([LICENSE](https://github.com/envoyproxy/envoy/blob/HEAD/LICENSE)) | v1.40.2 (2026-10-27) | 원문과 NOTICE | 기능이 매우 많다. 설정이 복잡하다(`의견`) |
| Squid (https://github.com/squid-cache/squid) | GPL 2판 ([COPYING](https://github.com/squid-cache/squid/blob/HEAD/COPYING)) | v7.8 (2026-10-30) | 원문과 대응 소스 | 오래된 전방 프록시다. 함께 배포하면 대응 소스를 둬야 한다 |

후보에서 뺀 것: tinyproxy(https://github.com/tinyproxy/tinyproxy, GPL 2판, 1.11.3, 2026-03-07)는 Squid와 같은 고지 의무를 지면서 기능이 적다.

| 후보 (DNS) | 라이선스 | 최근 판 | 고지 의무 | 평가 |
|---|---|---|---|---|
| CoreDNS (https://github.com/coredns/coredns) | `Apache-2.0` ([LICENSE](https://github.com/coredns/coredns/blob/HEAD/LICENSE)) | v1.15.0 (2026-10-21) | 원문과 NOTICE | Go로 된 플러그인형 DNS 서버다 |
| Unbound (https://github.com/NLnetLabs/unbound) | `BSD-3-Clause` ([LICENSE](https://github.com/NLnetLabs/unbound/blob/HEAD/LICENSE)) | 1.26.3 (2026-12-09) | 원문과 저작권 표시 | 검증 기능을 갖춘 재귀 리졸버다 |

#### 5.4.3 DB 엔진과 확장

DB 엔진은 PostgreSQL로 정해졌다(ADR-002). 아래는 함께 배포할 때의 고지 의무와, 정해지지 않은 자리(벡터 색인, SaaS 공유 계수기)를 위한 조사다.

| 후보 | 라이선스 | 최근 판 | 고지 의무 | 평가 |
|---|---|---|---|---|
| PostgreSQL (https://github.com/postgres/postgres) | `PostgreSQL` ([COPYRIGHT](https://github.com/postgres/postgres/blob/HEAD/COPYRIGHT), https://www.postgresql.org/about/licence/) | 19.0 (2026-11-19) | 원문과 저작권 표시 | ADR-002가 정했다. 설치 묶음에 함께 낸다(2.7절). 허용형이다. 지원 판은 15~19다(`사실`: https://www.postgresql.org/support/versioning/) |
| SQLite (https://sqlite.org/) | `blessing` (퍼블릭 도메인, https://sqlite.org/copyright.html) | 3.55.0 (2026-12-07) | 없음 | ADR-002가 PostgreSQL 하나로 정해 쓰지 않는다 |
| MariaDB (https://github.com/MariaDB/server) | GPL 2판 ([COPYING](https://github.com/MariaDB/server/blob/HEAD/COPYING)) | 13.2.1 (2026-11-21) | 원문과 대응 소스 | ADR-002가 PostgreSQL 하나로 정해 쓰지 않는다. 참고로 Go 드라이버 go-sql-driver/mysql(https://github.com/go-sql-driver/mysql, v1.11.0, 2026-11-27)은 `MPL-2.0`이다 |

| 후보 (확장과 보조 저장소) | 라이선스 | 최근 판 | 고지 의무 | 평가 |
|---|---|---|---|---|
| pgvector (https://github.com/pgvector/pgvector) | `PostgreSQL` ([LICENSE](https://github.com/pgvector/pgvector/blob/HEAD/LICENSE)) | v1.0.0 (2026-12-08) | 원문과 저작권 표시 | PostgreSQL 확장이다. F-900 지식과 기억 영역의 F-903, F-904가 쓰는 벡터 색인 후보다. 판정은 5.2.14절에 있다 |
| Valkey (https://github.com/valkey-io/valkey) | `BSD-3-Clause` ([COPYING](https://github.com/valkey-io/valkey/blob/HEAD/COPYING)) | 9.2.2 (2026-12-09) | 원문과 저작권 표시 | ADR-003이 대기열을 PostgreSQL에 두므로 지금은 필요 없다. SaaS의 workspace별 요청 수 공유 계수기 위치(ADR-014 5번)가 정해질 때 첫 후보다 |
| Redis (https://github.com/redis/redis) | `AGPL-3.0`, RSALv2, `SSPL-1.0` 중 하나를 고른다 ([LICENSE.txt](https://github.com/redis/redis/blob/HEAD/LICENSE.txt)) | 8.12.2 (2026-12-08) | AGPL을 고르면 원문과 대응 소스. 나머지 둘은 함께 배포 금지 | Redis 8은 기존 RSALv2와 SSPLv1에 AGPLv3를 더했다(`사실`: https://redis.io/blog/agplv3/). 라이선스가 두 번 바뀐 이력이 있어 판마다 다시 봐야 한다(`의견`) |

#### 5.4.4 파일 검사, 브라우저, 비밀 저장소, 그 밖

| 필요 | 후보 | 라이선스 | 최근 판 | 고지 의무 | 평가 |
|---|---|---|---|---|---|
| 악성 코드 검사 (F-530) | ClamAV (https://github.com/Cisco-Talos/clamav) | GPL 2판 ([COPYING.txt](https://github.com/Cisco-Talos/clamav/blob/HEAD/COPYING.txt)) | 1.5.5 (2026-11-18) | 원문과 대응 소스 | 서명 기반 검사기다. libclamav를 핵심에 링크하지 않는다(ADR-042 대안 3) |
| 같은 필요 | YARA-X (https://github.com/VirusTotal/yara-x) | `BSD-3-Clause` ([LICENSE](https://github.com/VirusTotal/yara-x/blob/HEAD/LICENSE)) | v1.25.0 (2026-11-26) | 원문과 저작권 표시 | 규칙 기반 검사기다. 옛 YARA(v4.6.0, `BSD-3-Clause`)는 README가 유지보수 모드라고 적고 YARA-X를 가리킨다(`사실`: https://github.com/VirusTotal/yara/blob/HEAD/README.md). YARA-X를 먼저 본다 |
| 파일 형식 판별 (F-530) | Magika (https://github.com/google/magika) | `Apache-2.0` ([LICENSE](https://github.com/google/magika/blob/HEAD/LICENSE)) | 릴리스 피드의 최근 항목은 `cli/v2.0.0-rc.1` (2026-12-04) | 원문과 NOTICE | 모델로 형식을 판별한다. 안정 판의 번호와 날짜는 확인 안 됨이다 |
| 같은 필요 | Apache Tika (https://github.com/apache/tika) | `Apache-2.0` ([LICENSE.txt](https://github.com/apache/tika/blob/HEAD/LICENSE.txt). 함께 묶인 부분의 MIT, BSD 문구가 들어 있다) | 4.3.0 (2026-12-09) | 원문과 NOTICE | 형식 판별과 글자 꺼내기를 함께 한다. Java 실행 환경이 필요하다 |
| 웹 읽기 브라우저 (F-520) | Playwright 브라우저 묶음 (https://github.com/microsoft/playwright) | `Apache-2.0` ([LICENSE](https://github.com/microsoft/playwright/blob/HEAD/LICENSE)) | v1.66.0 (2026-12-10) | 원문과 NOTICE, 내려받는 브라우저의 고지 | 브라우저 바이너리 자체의 라이선스와 고지 목록은 확인 안 됨이다(SP 후보) |
| 비밀 저장소 (F-812) | OpenBao (https://github.com/openbao/openbao) | `MPL-2.0` ([LICENSE](https://github.com/openbao/openbao/blob/HEAD/LICENSE)) | v2.7.3 (2026-11-19) | 원문과 소스 받을 곳 | ADR-030은 비밀 관리자를 묶어 내지 않고 API로만 부른다. 클라이언트 판정은 5.2.15절에 있다 |
| 같은 필요 | Vault (https://github.com/hashicorp/vault) | `BUSL-1.1` ([LICENSE](https://github.com/hashicorp/vault/blob/HEAD/LICENSE)) | v2.2.2 (2026-11-12) | 함께 배포 금지 | 쓰임을 제한하는 라이선스다. 사용자가 따로 운영하는 Vault에 연결하는 설정만 둔다(ADR-042 결정 4, `data-protection.md`의 ADR-030 4번). HashiCorp는 2023-08에 `MPL-2.0`에서 `BUSL-1.1`로 바꿨다(`사실`: https://www.infoq.com/news/2023/08/hashicorp-adopts-bsl) |
| PII 모델 탐지 (F-400 가드 영역의 F-412, P1) | Presidio (https://github.com/data-privacy-stack/presidio) | `MIT` ([LICENSE](https://github.com/data-privacy-stack/presidio/blob/HEAD/LICENSE)) | 2.2.366 (2026-10-27) | 원문과 저작권 표시 | 옛 주소 `github.com/microsoft/presidio`는 새 주소로 넘어간다(`사실`: 2026-12-11 HTTP 301). Python 실행 환경과 모델 파일이 필요하다. 모델의 라이선스는 따로 본다(2.8절) |
| 오래 걸리는 Run (F-307), Temporal을 고를 때만 | Temporal 서버 (https://github.com/temporalio/temporal) | `MIT` ([LICENSE](https://github.com/temporalio/temporal/blob/HEAD/LICENSE)) | 릴리스 피드의 최근 항목 2026-12-09 | 원문과 저작권 표시 | 5.2.3절에서 뺀 후보와 짝이다 |

### 5.5 이름과 출처를 확인하며 나온 것

4.5절의 절차로 확인하다가 아래를 찾았다. 모두 이름이 바뀌었거나 주소가 옮겨진 경우다. 가짜 패키지로 보이는 것은 없었다.

| 대상 | 찾은 것 | 할 일 |
|---|---|---|
| `gopkg.in/yaml.v3` | 저장소 보관, README "THIS PROJECT IS UNMAINTAINED". 새 경로는 `go.yaml.in/yaml/v3`, `/v4` | 새 경로를 쓴다 |
| `github.com/docker/docker` | Docker 클라이언트는 `github.com/moby/moby/client`로 옮겼다 | 새 경로를 쓴다 |
| `@base-ui-components/react` | npm에서 사용 중단 표시. 같은 저장소의 새 이름은 `@base-ui/react` | 새 이름을 쓴다 |
| `@dnd-kit/core` | 저장소 README의 패키지 표에 없다. 현재 판은 `@dnd-kit/react`(0.x) | 고를 때 판의 안정성을 따로 본다 |
| `license-checker-rseidelsohn` | README가 `@lizenz/checker`로 옮긴다고 알린다 | 옮김이 끝난 뒤 다시 본다 |
| `modernc.org/sqlite` | 공식 저장소는 GitLab(`gitlab.com/cznic/sqlite`)이다. GitHub의 `modernc-org/sqlite`는 이 조사에서 공식 여부를 확인하지 않았다 | LICENSE는 GitLab에서 읽었다 |
| gitleaks | 저장소는 `github.com/gitleaks/gitleaks`, Go 모듈 경로는 옛 이름 `github.com/zricethezav/gitleaks/v8` | 옛 이름이 공식 경로다. 비슷한 다른 경로와 헷갈리지 않게 기록에 남긴다 |
| React, Presidio | 옛 GitHub 주소가 새 조직으로 넘어간다(HTTP 301) | 새 주소를 기록한다 |
| slsa-verifier | 저장소가 보관 상태다 | 3장 후보에서 뺐다 |
| DOMPurify | npm 값은 `(MPL-2.0 OR Apache-2.0)`, 저장소 LICENSE는 Apache-2.0 원문이다 | 둘 다 `Apache-2.0`을 고를 수 있어 판정은 같다 |
| `@modelcontextprotocol/sdk` | npm 값은 `MIT`, 저장소 LICENSE는 Apache-2.0으로 옮기는 중이라는 문구와 두 원문이다 | LICENSE를 따른다. 둘 다 허용 목록이라 판정은 같다 |
| `github.com/openbao/openbao/api/v2` | 하위 모듈 디렉터리에 LICENSE가 없다. 저장소 맨 위 LICENSE가 `MPL-2.0`이다 | 라이선스 도구가 이 모듈을 "라이선스 없음"으로 볼 수 있다. 그러면 기록에 출처를 적고 판정한다 |
| `github.com/hashicorp/vault/api` | 저장소 본체(`BUSL-1.1`)와 달리 `api/LICENSE`가 `MPL-2.0`이다 | 모듈 단위로 판정한다. 저장소 이름만 보고 금지로 판정하지 않는다 |
| Hey API | 옛 GitHub 주소가 새 저장소 이름으로 넘어간다(HTTP 301). npm `repository` 값은 새 주소다 | 새 주소를 기록한다 |
| coder/hnsw | `CC0-1.0`이다 | 2.2절의 CC0 조건 때문에 받지 않는다(5.2.14절) |

### 5.6 후보에서 뺀 것의 라이선스 출처

각 절의 "후보에서 뺀 것"은 글로 적었다. 그 라이선스도 표의 후보와 같은 방법으로 읽었다. 출처 파일은 아래와 같다.

| 이름 | 라이선스 | 출처 파일 | 절 |
|---|---|---|---|
| Gin | `MIT` | [LICENSE](https://github.com/gin-gonic/gin/blob/HEAD/LICENSE) | 5.2.1 |
| connect-go | `Apache-2.0` | [LICENSE](https://github.com/connectrpc/connect-go/blob/HEAD/LICENSE) | 5.2.1 |
| modernc.org/sqlite | `BSD-3-Clause` | [LICENSE](https://gitlab.com/cznic/sqlite/-/blob/master/LICENSE) | 5.2.2 |
| ncruces/go-sqlite3 | `MIT` | [LICENSE](https://github.com/ncruces/go-sqlite3/blob/HEAD/LICENSE) | 5.2.2 |
| mattn/go-sqlite3 | `MIT` | [LICENSE](https://github.com/mattn/go-sqlite3/blob/HEAD/LICENSE) | 5.2.2 |
| golang-migrate | `MIT` | [LICENSE](https://github.com/golang-migrate/migrate/blob/HEAD/LICENSE) | 5.2.2 |
| Atlas | `Apache-2.0` | [LICENSE](https://github.com/ariga/atlas/blob/HEAD/LICENSE) | 5.2.2 |
| sqlc | `MIT` | [LICENSE](https://github.com/sqlc-dev/sqlc/blob/HEAD/LICENSE) | 5.2.2 |
| asynq | `MIT` | [LICENSE](https://github.com/hibiken/asynq/blob/HEAD/LICENSE) | 5.2.3 |
| Temporal Go SDK | `MIT` | [LICENSE](https://github.com/temporalio/sdk-go/blob/HEAD/LICENSE) | 5.2.3 |
| gocron v2 | `MIT` | [LICENSE](https://github.com/go-co-op/gocron/blob/HEAD/LICENSE) | 5.2.3 |
| robfig/cron v3 | `MIT` | [LICENSE](https://github.com/robfig/cron/blob/HEAD/LICENSE) | 5.2.3 |
| age | `BSD-3-Clause` | [LICENSE](https://github.com/FiloSottile/age/blob/HEAD/LICENSE) | 5.2.4 |
| client-go | `Apache-2.0` | [LICENSE](https://github.com/kubernetes/client-go/blob/HEAD/LICENSE) | 5.2.6 |
| cosign | `Apache-2.0` | [LICENSE](https://github.com/sigstore/cosign/blob/HEAD/LICENSE) | 5.2.8 |
| go-minisign | `MIT` | [LICENSE](https://github.com/jedisct1/go-minisign/blob/HEAD/LICENSE) | 5.2.8 |
| OpenTelemetry Go | `Apache-2.0 AND BSD-3-Clause` | [LICENSE](https://github.com/open-telemetry/opentelemetry-go/blob/HEAD/LICENSE) | 5.2.9 |
| Viper | `MIT` | [LICENSE](https://github.com/spf13/viper/blob/HEAD/LICENSE) | 5.2.10 |
| `gopkg.in/yaml.v3` | `MIT AND Apache-2.0` (LICENSE 첫 줄이 두 라이선스를 밝힌다. libyaml에서 옮긴 파일이 MIT다) | [LICENSE](https://github.com/go-yaml/yaml/blob/HEAD/LICENSE) | 5.2.10 |
| testify | `MIT` | [LICENSE](https://github.com/stretchr/testify/blob/HEAD/LICENSE) | 5.2.11 |
| rapid | `MPL-2.0` | [LICENSE](https://github.com/flyingmutant/rapid/blob/HEAD/LICENSE) | 5.2.11 |
| coder/websocket | `ISC` | [LICENSE.txt](https://github.com/coder/websocket/blob/HEAD/LICENSE.txt) | 5.2.13 |
| gorilla/websocket | `BSD-2-Clause` | [LICENSE](https://github.com/gorilla/websocket/blob/HEAD/LICENSE) | 5.2.13 |
| pgvectorscale | `PostgreSQL` | [LICENSE](https://github.com/timescale/pgvectorscale/blob/HEAD/LICENSE) | 5.2.14 |
| RTK Query (`@reduxjs/toolkit`) | `MIT` | [LICENSE](https://github.com/reduxjs/redux-toolkit/blob/HEAD/LICENSE) | 5.3.3 |
| Headless UI | `MIT` | [LICENSE](https://github.com/tailwindlabs/headlessui/blob/HEAD/LICENSE) | 5.3.4 |
| Lingui | `MIT` | [LICENSE](https://github.com/lingui/js-lingui/blob/HEAD/LICENSE) | 5.3.5 |
| pa11y | `LGPL-3.0-only` | [LICENSE](https://github.com/pa11y/pa11y/blob/HEAD/LICENSE) | 5.3.6 |
| Jest | `MIT` | [LICENSE](https://github.com/jestjs/jest/blob/HEAD/LICENSE) | 5.3.7 |
| MSW | `MIT` | [LICENSE.md](https://github.com/mswjs/msw/blob/HEAD/LICENSE.md) | 5.3.7 |
| fetch-event-source | `MIT` | [LICENSE](https://github.com/Azure/fetch-event-source/blob/HEAD/LICENSE) | 5.3.9 |
| go-sql-driver/mysql | `MPL-2.0` | [LICENSE](https://github.com/go-sql-driver/mysql/blob/HEAD/LICENSE) | 5.4.3 |
| tinyproxy | GPL 2판 | [COPYING](https://github.com/tinyproxy/tinyproxy/blob/HEAD/COPYING) | 5.4.2 |

---

## 6. 확인 안 됨, 법무 검토 후보, 넘기는 것

### 6.1 확인 안 됨 (SP 후보 표시는 실험으로 가릴 수 있는 것)

| 항목 | 왜 못 했나 | 가리는 방법 |
|---|---|---|
| 대기열 라이브러리(River, gue, DBOS)가 꺼내는 트랜잭션에 workspace 문맥 설정을 끼울 수 있는지(5.2.3절 추천 2번) | 설치와 실행이 이 작업에서 금지다 | SP 후보. 행 단위 보안을 `FORCE`로 건 작업 표에서 각 라이브러리로 꺼내 본다. 직접 구현을 고르면 필요 없다 |
| 이전 도구(goose, tern)가 여러 `core`의 동시 이전을 막는지 | README에서 찾지 못했다 | 권고 잠금을 직접 걸면 필요 없다(5.2.2절) |
| Web Push 직접 구현이 주요 브라우저 푸시 서비스에 모두 닿는지 | 실행 금지 | SP 후보. RFC 8291 부록 A의 값으로 단위 시험을 하고, 브라우저 둘 이상에 실제로 보낸다 |
| 앱 안 전수 비교가 workspace 자료량에서 버티는지(5.2.14절) | 실행 금지 | `data-protection.md`의 SP 후보 2와 같은 실험이다 |
| MCP SDK 세 후보의 규격 판 지원 | 문서를 다 읽지 못했다 | SP 후보. stdio 전송과 Tool 호출 시험을 돌린다 |
| 생성 코드가 가져오는 런타임 패키지의 라이선스(5.2.1절) | 생성기를 돌리지 않았다 | 고를 때 생성 결과의 `go.mod`와 잠금 파일로 본다 |
| rollup-plugin-license가 Vite 8(Rolldown)에서 도는지 | 설치와 실행이 이 작업에서 금지다 | SP 후보. Vite 8 시험 프로젝트에서 허용 목록 위반 빌드가 실패하는지 본다 |
| pnpm에서 레지스트리 서명을 확인하는 방법 | 공식 문서에서 찾지 못했다 | SP 후보. pnpm 잠금 파일을 두고 npm `audit signatures`나 다른 도구로 확인되는지 본다 |
| npm `min-release-age` 설정 | 2차 자료만 찾았다 | npm 공식 설정 문서로 확인한다 |
| Syft가 Go 바이너리 SBOM의 라이선스 칸을 얼마나 채우는지 | 실행 금지 | SP 후보. 시험 바이너리의 SBOM을 `go-licenses report`와 견준다 |
| Playwright가 내려받는 브라우저의 라이선스와 고지 목록 | 조사 범위 밖의 바이너리다 | 브라우저 묶음의 고지 파일을 읽는다 |
| crun, Squid, ClamAV의 GPL 2판이 `-only`인지 `-or-later`인지 | COPYING 원문만 읽었고 파일 머리말은 읽지 않았다 | 고지 의무에는 차이가 없다. SBOM을 만들 때 도구 결과로 채운다 |
| Magika 안정 판의 번호와 날짜 | 릴리스 피드의 최근 항목이 출시 후보다 | 릴리스 목록 전체를 본다 |
| Atlas 공식 배포 바이너리의 약관 | 저장소 LICENSE만 읽었다 | 후보에서 뺐으므로 다시 고를 때 본다 |
| `jsontext`의 `Value.Canonicalize`가 RFC 8785의 문자열 이스케이프, 수 표기, 이름 순서를 그대로 따르는지(5.2.16절) | 문서와 소스 주석만 읽었다. 코드 실행이 이 작업에서 금지다 | SP 후보. cyberphone 저장소의 `testdata/` 입력을 넣어 기대 출력과 바이트가 같은지 본다 |
| 수 검사(5.2.16절 3번)가 배정밀도로 나타낼 수 있는 수를 잘못 거부하지 않는지 | 짜 보지 않았다 | 같은 저장소의 ES6 수 시험 파일 일부로 거부 0건인지 본다 |

### 6.2 법무 검토 후보

`decisions.md` 4장의 법무 검토 목록에 새 번호를 붙이는 일은 이 작업의 몫이 아니다. 아래를 orchestrator에게 제안으로 넘긴다.

OD-157이 받은 결과는 이렇다. 1번은 L-11이 되었다. 2번과 3번은 L-12로 묶였다. 7번은 Vault를 API로만 부르므로 OD-156대로 따로 두지 않는다.

1. **MPL-2.0을 핵심에 넣을 수 있는가**: `licensing.md` 3장 2번이 이미 법무 검토 뒤 정하라고 했다. 실제로 걸리는 후보는 River(5.2.3절), Vault와 OpenBao의 API 클라이언트(5.2.15절)다. 셋 모두 대안(직접 구현, 표준 라이브러리)이 있으므로 검토 전에도 일이 막히지 않는다. 2.3절의 조건이 상용 라이선스 판매와 맞는지 확인이 필요하다.
2. **프로세스 경계면 별개 프로그램이라는 판단**: ADR-042가 기대는 GPL 해석이다. GPL 도구(ClamAV 등)를 함께 배포하기 전에 확인한다. T-041이 정한 함께 내는 도구 셋(PostgreSQL, 컨테이너 런타임, `runsc`)은 모두 허용형이라 이 질문에 걸리지 않는다.
3. **웹 번들을 배포로 보는 판단과 고지 방법**: 1.4절 가정 2와 2.7절 4번이다.
4. **개발 도구 완화(2.6절)**: 배포하지 않는 copyleft 도구(axe-core, `MPL-2.0`)를 CI에서 쓰는 것에 의무가 없다는 판단이다.
5. **모델 가중치의 라이선스(2.8절)**: PII 탐지와 임베딩 모델을 함께 배포할 때다.
6. **Redis를 AGPL로 골라 함께 배포하는 경우**: 핵심이 Redis에 네트워크로만 붙어도 AGPL 13조가 핵심에 의무를 만드는지 확인한다. 지금 설계(ADR-003)에서는 쓰지 않으므로 급하지 않다.
7. **사용자가 따로 운영하는 Vault(`BUSL-1.1`)에 API로만 붙는 연동**: `data-protection.md` 13.4절 6번이 같은 질문을 orchestrator에게 했다. 이 문서의 판단(5.2.15절 2번)은 "배포가 아니므로 걸리지 않는다"이지만 확인 안 됨이다. 한 법무 항목으로 묶기를 제안한다.

### 6.3 다른 작업에 넘기는 것

- **orchestrator**: ADR-003 12번과 ADR-012 4번은 대기열과 지표 라이브러리를 "T-044가 고른다"고 적었다. 이 작업의 지시는 최종 선택을 하지 않는 것이다. 그래서 5.2.3절(직접 구현)과 5.2.9절(VictoriaMetrics/metrics)은 추천으로만 적었다. 확정을 Phase 4가 할지 orchestrator가 할지 정해 주기를 청한다. OD-157은 Phase 4 모듈 설계가 확정하고, 그때까지 이 문서의 추천을 잠정안으로 둔다고 정했다.
- **orchestrator와 Phase 4 (T-041이 정하지 않은 기술)**: 컨테이너 런타임(엔진)이 정해지지 않았다(5.2.6절). 라이선스로는 갈리지 않으므로 운영과 `runsc` 연동 기준으로 고르면 된다. 패키지 관리자도 정해지지 않았다(5.3.8절). 벡터 계산 방식(ADR-002 5번)은 라이선스로 막히지 않는다는 판정을 5.2.14절에 적었다. 남은 판단은 T-043과 함께 SP 후보 2로 한다. SaaS 공유 계수기(ADR-014 5번)를 Redis 계열에 두면 Valkey가 먼저다(5.4.3절).
- **T-043**: 암호 요구와 후보의 짝은 5.2.4절에 있다. 모두 표준 라이브러리이고, Argon2id만 `golang.org/x/crypto`다. Web Push를 표준 원시 연산으로 직접 짜는 추천(5.2.13절)이 맞는지 확인을 청한다. AES KW/KWP는 표준 라이브러리에 없으므로 인증 암호로 감싸기를 쓰면 패키지가 늘지 않는다. T-046이 답했다(`data-protection.md` 13.5절). 키 감싸기는 AES-256-GCM, 서명은 Ed25519와 ES256, 키 있는 해시는 HMAC-SHA-256이다. 모두 표준 라이브러리다. Web Push 직접 구현은 받아들였다. NFC 정규화와 RFC 8785 직렬화 판정은 5.2.16절에 적었다.
- **T-042**: `data-model.md`가 T-044에 넘긴 "영역 사이 의존 방향"은 T-047이 7장에서 다뤘다. 10장 표의 참조 11개를 코드 가져오기 규칙으로 옮겼다(7.5절). 트리 이름과 규칙 파일 형식은 Phase 4 모듈 설계가 정한다(7.9절).
- **F-600 플러그인과 마켓 영역**: F-623이 Plugin SBOM을 만들 때 ADR-045의 형식을 함께 쓰는 것을 제안한다. OD-157은 F-623이 ADR-045의 CycloneDX JSON을 쓴다고 정했다. 마켓 목록과 Plugin의 서명 방식은 T-043도 정하지 않았다(`data-protection.md` 13.4절 8번). OD-156과 OD-157은 Phase 4의 Plugin과 마켓 모듈 설계가 정한다고 했다. 후보는 5.2.8절에 있다.
- **Phase 5 운영 문서**: 릴리스 서명과 출처 증명, 외부 기여 빌드의 비밀값 차단(SR-44), 판 올리기 봇의 설정(4.7절)을 정한다.

---

## 7. 코드 의존 방향 (T-047)

2~4장은 제3자 코드를 다룬다. 이 장은 DuckDuck 저장소 안의 패키지와 모듈 사이에서 무엇이 무엇을 가져올 수 있는지 정한다.

입력은 셋이다. 첫째는 ADR-013의 Apache-2.0 디렉터리 경계다. 둘째는 ADR-001의 역할 경계다. 셋째는 `data-model.md` 10.2절에 적힌 workspace 경계를 넘는 참조 11개다.

7.4절 규칙 8과 9는 역할 경계 안의 더 좁은 선을 긋는다. `physical-schema.md` 4장의 DB 계정과 문맥 걸기를 코드 패키지에 묶는다(T-053).

규칙은 모두 기계로 검사할 수 있게 쓴다. `의견`: 리뷰로만 지키는 경계는 급한 변경 하나에 깨진다. 이 장은 구성 요소 경계와 역할 배치를 바꾸지 않는다. 그 표는 `architecture.md`가 정하고, 이 장의 검사는 그 표를 읽는다. 표끼리 맞지 않는 곳은 7.9절에 적어 넘긴다.

### 7.1 가정과 낱말

- 가정 1: 핵심 Go 모듈의 경로를 `<모듈>`로 적는다. 실제 경로는 Phase 4가 정한다.
- 가정 2: 아래에 적은 디렉터리 이름은 보기다. 규칙이 요구하는 것은 이름이 아니라 어느 트리가 어느 트리를 가져올 수 있는지다.
- 가정 3: 개발 편의 때문에 저장소 맨 위에 `go.work`를 둘 수 있다(`의견`). 7.3절은 이 경우에도 규칙이 서게 쓴다.
- "가져온다"는 Go와 TypeScript의 `import`다. "가리킨다"는 데이터가 다른 엔티티의 식별자 값을 담는 것이다. 가리킨다고 해서 가져와야 하는 것은 아니다. 7.5절은 이 차이에 기댄다.
- "트리"는 디렉터리 하나와 그 아래 패키지 전부다.

### 7.2 Go 도구가 이미 막는 것과 막지 못하는 것

표준 도구로 되는 일은 표준 도구에 맡긴다. 그래서 Go 도구 모음이 이미 막는 것부터 확인했다.

1. **가져오기 순환은 컴파일이 막는다.** `사실`: Go 명세는 패키지가 직접이든 간접이든 자기를 가져오는 것을 금한다(https://go.dev/ref/spec#Import_declarations). 그래서 두 구성 요소가 서로를 불러야 하면 한쪽만 가져온다. 다른 쪽은 자기가 정한 인터페이스로 받는다.
2. **`internal` 아래 코드는 경로 앞부분이 같은 코드만 가져온다.** `사실`: cmd/go 문서는 "Code in or below a directory named "internal" is importable only by code that shares the same import path above the internal directory"라고 적는다(https://pkg.go.dev/cmd/go#hdr-Internal_packages). 예를 들어 `<모듈>/internal/role/guard/internal/` 아래 패키지는 `<모듈>/internal/role/guard/` 아래 코드만 가져온다. `engine` 트리가 그것을 가져오면 빌드가 실패한다.
3. **`internal` 검사는 모듈 경계를 보지 않는다.** `사실`: 모듈 모드에서 이 검사는 디렉터리가 아니라 가져오는 쪽의 import 경로로 한다(Go 소스 `src/cmd/go/internal/load/pkg.go`의 `disallowInternal`, https://golang.org/issue/23970). `사실 기반 의견`: `sdk/`의 모듈 경로가 `<모듈>/sdk`처럼 핵심 경로로 시작하면, `internal` 규칙은 `sdk/`가 `<모듈>/internal/...`을 가져오는 것을 막지 않는다. ADR-041 기각한 대안 2번이 짚은 위험과 같다.
4. **`go.work`는 모듈 경계를 흐린다.** `사실`: workspace에 든 모듈은 모두 main 모듈로 쓰인다. `GOWORK=off`를 주면 `go` 명령은 모듈 하나만 보고 돈다(https://go.dev/ref/mod#workspaces). `사실 기반 의견`: workspace 모드에서는 Apache 모듈이 `require` 없이도 핵심 패키지를 찾을 수 있다. 그러면 개발자 컴퓨터에서는 규칙을 어긴 빌드가 통과한다. 돌려 보지는 않았다(7.8절).
5. **`go list`가 가져오기 그래프를 낸다.** `사실`: `go list -json`은 패키지마다 `ImportPath`, `Imports`, `TestImports`, `XTestImports`, `Deps`, `Module`, `Standard`를 낸다. `-deps`는 의존 패키지까지, `-test`는 시험 패키지까지 낸다(https://pkg.go.dev/cmd/go#hdr-List_packages_or_modules). `사실 기반 의견`: 이 출력과 규칙 파일만 있으면 표준 라이브러리로 짠 작은 프로그램이 7.3~7.5절의 가져오기 규칙을 모두 검사할 수 있다.

정리하면 컴파일은 순환과 `internal`을 막는다. 모듈 경계는 `require`가 없고 workspace 모드가 아닐 때만 막는다. 나머지는 검사 프로그램이 맡는다(7.6절).

### 7.3 라이선스 경계: Apache-2.0 모듈과 핵심

ADR-013 결정 1, 3, 4와 ADR-041 결정 2, 3을 검사할 수 있는 규칙으로 옮긴다.

1. `spec/`, `sdk/`, `clients/`의 `go.mod`는 핵심 모듈을 `require`하지 않는다. `replace`로도 핵심 모듈을 가리키지 않는다.
2. 세 모듈마다 `GOWORK=off`를 주고 `go list -deps -test -json ./...`를 돌린다. 나온 패키지 가운데 `Module.Path`가 핵심 모듈인 것이 0개여야 한다. 경로 앞부분이 아니라 `Module.Path`로 견준다. 하위 모듈의 경로는 핵심 경로로 시작할 수 있기 때문이다(7.2절 3번).
3. Apache 영역 안에서는 `spec/`이 맨 아래다. `sdk/`와 `clients/`는 `spec/`을 가져올 수 있다. `spec/`은 둘을 가져오지 않는다. `사실 기반 의견`: `spec/`은 규격, 스키마, OpenAPI 정의만 담는다(ADR-013 결정 1의 표).
4. `sdk/`와 `clients/`는 서로를 가져오지 않는다. `의견`: Plugin 작성자가 SDK를 받을 때 API 클라이언트의 의존성까지 받지 않게 하려는 것이다. 둘이 함께 쓸 타입은 `spec/`에 둔다.
5. 핵심은 세 모듈을 가져올 수 있다(ADR-013 결정 3). 이 방향은 막지 않는다. 웹 UI(`web/`)도 핵심이라 `spec/`과 `clients/`를 가져올 수 있다(ADR-013 결정 4).
6. TypeScript도 같은 선을 긋는다. `sdk/`와 `clients/`의 `package.json`은 `web/`에도, 다른 핵심 패키지에도 의존하지 않는다.
7. `sdk/`와 `clients/`의 `tsconfig.json`은 `composite`를 켜고 `include`를 자기 디렉터리로 좁힌다. `사실`: `composite`를 켜면 모든 구현 파일이 `include`나 `files`에 들어야 한다. 어기면 `tsc`가 빠진 파일을 알린다(https://www.typescriptlang.org/tsconfig/#composite). `사실 기반 의견`: 그래서 `../../web/...` 같은 상대 경로로 패키지 밖 파일을 가져오면 `tsc`가 실패한다. 돌려 보지는 않았다(7.8절).

### 7.4 역할 경계: 바이너리 하나에 든 역할 여섯

ADR-001은 Go 바이너리 하나에 역할 여섯을 넣었다. 역할 사이는 내부 API로만 부르게 했다(ADR-001 결정 3). 바이너리가 하나라 모든 역할의 코드가 한 모듈에 든다. `사실 기반 의견`: 그래서 다른 역할의 패키지를 직접 부르는 코드도 그대로 두면 컴파일을 통과한다. 이 절은 그 선을 코드에 긋는다.

트리 배치의 보기는 아래 표와 같다. `의견`: 구성 요소 코드를 역할 트리의 `internal/` 아래에 두면 역할 경계의 대부분을 컴파일이 지킨다(7.2절 2번). 이름과 자리는 Phase 4가 정한다.

| 트리 | 담는 것 | 가져올 수 있는 것 |
|---|---|---|
| `cmd/duckduck` | `main`이다. 실행할 역할 하나를 골라 그 역할의 시작 함수를 부른다 | 역할 시작 패키지, 공용 라이브러리 |
| `internal/role/<역할>` | 역할 시작 패키지다. 시작 함수 하나만 공개한다 | 아래 줄과 같다 |
| `internal/role/<역할>/internal/...` | 그 역할에 든 구성 요소다. 구성 요소마다 트리 하나를 둔다 | 같은 역할 트리, 계약 패키지, 공용 라이브러리, 식별자 패키지, Apache 모듈 |
| `internal/api/<받는 역할>/<요청 종류>` | 내부 API 계약이다. 요청과 응답 타입, 클라이언트를 담는다 | 전송 패키지, 식별자 패키지, Apache 모듈 |
| `internal/api/transport` | 역할 사이 전송이다. Unix 도메인 소켓이나 내부망 HTTPS에 F-800 플랫폼 기반 영역의 F-828 신원 증명을 싣는다 | CP-11, 식별자 패키지 |
| `internal/lib/<이름>` | 여러 역할에 들어가는 CP-05, CP-11, CP-37이다. CP-02의 outbox 덧붙이기 패키지도 여기 둔다 | 아래 규칙 5, 10 |
| 식별자 패키지 | 범위마다 다른 식별자 타입이다(7.5절 공통 규칙 3). 자리는 Phase 4가 정한다 | 표준 라이브러리 |

규칙은 열이다.

1. **역할 트리끼리는 가져오지 않는다.** `internal/role/A/...`는 다른 역할 B의 `internal/role/B/...`를 가져오지 않는다. 구성 요소 코드가 역할의 `internal/` 아래에 있으면 컴파일이 막는다. 역할 시작 패키지는 `<모듈>/internal/` 바로 아래라 모듈 안 어디서나 가져올 수 있다. 그래서 역할 시작 패키지를 가져오는 곳은 `cmd/duckduck` 하나로 두고 검사 프로그램이 본다.
2. **역할 사이 호출은 계약 패키지로만 한다.** 역할 A의 코드가 `internal/api/B/K`를 가져오려면 호출 허용 표에 "A가 B에 K 종류 요청을 보낸다"는 줄이 있어야 한다. `사실 기반 의견`: ADR-001 결정 4와 F-800 플랫폼 기반 영역의 F-828 동작 4는 정해진 쌍과 요청 종류만 허락한다. 표의 쌍은 `architecture.md` 5장 흐름과 ADR에 적은 호출뿐이다(`architecture.md` 4.1절). 아래 표는 ADR-005, ADR-014, ADR-015가 정한 쌍이다. `keys`에 보내는 요청의 쌍은 규칙 6 표의 키 줄이 정한다. 키 줄은 `data-protection.md` 6.6절의 키 표와 `keys` 요청 표를 옮긴 것이고, `keys` 요청 종류의 원본은 그 요청 표다. 요청 표에 요청이 더해지면 키 줄과 규칙 파일에도 더한다. 나머지 쌍은 5장 흐름에서 읽는다. 같은 쌍을 이 문서와 규칙 파일에 두 번 적지 않도록, 규칙 파일이 원본이고 이 표는 보기다.

| 부르는 역할 | 받는 역할 | 요청 종류 | 더 좁히는 것 | 근거 |
|---|---|---|---|---|
| `engine` | `core` | Plugin 실행 확인 | `engine` 안에서는 CP-27 트리만 이 계약을 가져온다. `core` 쪽은 CP-28이 서버를 구현한다 | ADR-005 결정 6, OD-160 |
| `engine`, `egress` | `guard` | 검사 요청 | 검사 요청 계약은 판정을 청하는 구성 요소만 가져온다 | ADR-015 결정 3 |
| `engine` | `guard` | Run 끝 알림 | `engine` 안에서는 CP-21 트리만 가져온다. 알림은 Run ID만 싣고 판정이나 설정을 바꾸지 못한다 | ADR-015 결정 3, 6 |
| `core` | `guard` | 검사 요청, 설정 변경 | 설정 변경 계약에는 사용자 요청과 재확인 증표 칸이 있다 | ADR-015 결정 3 |
| `core` | `guard` | 오탐 신고 | 설정 변경과 다른 계약 패키지로 둔다. 오탐 신고 계약은 설정 변경 계약을 가져오지 않는다. 신고 타입은 7.5절 표 6번을 따른다 | ADR-015 결정 3, F-400 가드 영역의 F-451(P1) |
| `engine`(CP-27의 `declarative`), `core`(CP-08, CP-29, CP-32), `guard`(CP-24), `sandboxd`(CP-25) | `egress` | 맡긴 요청 | 맡긴 요청 계약은 왼쪽 칸의 구성 요소 트리만 가져온다. CP-24는 규칙 묶음과 안전 정책 묶음을, CP-25는 검사 서명 묶음을 받는다 | ADR-014 결정 2, ADR-015 결정 7, `architecture.md` 4.4절 |
| `core` | `egress` | 웹훅 서명 확인 | 답은 맞음과 틀림뿐이다. 비밀 값과 서명 값을 돌려주는 필드를 계약에 두지 않는다 | ADR-014 결정 4 |

`사실`: ADR-005 결정 6은 CP-27이 Tool 호출마다 `core`에 Plugin 실행 확인을 보내고, 이 쌍을 호출 허용 표에 넣는다고 정했다. `사실 기반 의견`: 같은 결정은 확인을 CP-27에 맡겼다. 그래서 `engine`의 다른 구성 요소가 이 계약을 가져올 까닭이 없다. 답을 다시 쓰는 30초 기억(OD-160)도 CP-27 안에 둔다.

`사실`: ADR-015 결정 3은 오탐 신고로 규칙과 예외를 바꾸지 못하게 했고, 그래서 재확인 증표를 요구하지 않는다. `사실 기반 의견`: 두 요청을 한 계약 패키지에 두면, 신고만 하는 코드도 같은 패키지로 설정 변경을 부를 수 있다. 그 코드는 실행 중에야 `guard`가 거부한다. 패키지를 나누면 CI가 먼저 잡는다. 신고함 읽기와 처리 표시를 설치본 관리자 신원으로만 받는 일은 가져오기로 볼 수 없다. ADR-015 확인 방법 6이 실행 시험으로 본다.

`사실`: ADR-015 결정 3은 `guard`가 받는 요청 종류를 넷으로 적었다. 검사 요청, 설정 변경, 오탐 신고, Run 끝 알림이다. Run 끝 알림은 `engine`의 CP-21만 보내고 Run ID만 싣는다. 받으면 그 Run의 D-53과 D-55를 지우고(결정 6) 그 Run ID로 오는 검사 요청을 모두 거부한다. 판정과 설정은 바꾸지 못한다. `사실 기반 의견`: 검사 요청 계약에 알림을 얹으면 판정을 청하는 모든 구성 요소가 Run 끝을 알릴 수 있게 된다. 그래서 계약 패키지를 나누고 Run 상태 기계를 가진 CP-21만 가져오게 한다. 표의 요청 종류 이름은 ADR-015 결정 3의 이름과 같다.

`사실`: `architecture.md` 4.4절은 CP-24와 CP-25가 묶음을 `egress`로 받는다고 적었다. ADR-014 결정 2의 맡긴 요청 입구 목록에는 CP-25가 없었다(`integration-check.md` M-3). `사실 기반 의견`: 이 쌍이 표에 없으면 F-500 샌드박스 영역의 F-530(P0)이 쓰는 검사 서명 묶음을 받지 못한다. 그래서 맡긴 요청을 보내는 구성 요소 여섯을 한 줄에 모두 적는다. 입구 목록의 원본은 ADR-014 결정 2다.

3. **호출 허용 표는 한 파일에서 나온다.** 바이너리에 넣는 표와 검사 프로그램이 읽는 표는 같은 파일에서 만든다. `의견`: 둘이 따로 있으면 표를 고칠 때 한쪽을 빠뜨린다. 한 파일에서 나오면 표에 없는 가져오기는 CI에서 걸리고, 표에 없는 호출은 실행 중에 거부된다. 울타리가 두 겹이 된다.
4. **계약 패키지와 전송 패키지는 역할 트리를 가져오지 않는다.** 계약은 받는 역할의 구현을 모른다. 받는 역할은 자기 계약 패키지를 가져와 서버 쪽을 구현한다.
5. **공용 라이브러리는 `architecture.md`가 그 구성 요소에 적은 역할만 가져온다.** 2026-12-11에 다시 읽은 `architecture.md`는 CP-05를 여섯 역할(`core`, `engine`, `guard`, `egress`, `sandboxd`, `keys`) 모두에 넣었다. 3.1절 표, 3.2절 CP-05 본문, 4.2절 DB 줄이 같은 목록이다(`사실`). `guard`는 가드 DB에, 나머지 다섯은 본 DB에 붙는다. CP-11은 모든 서버 역할이, CP-37은 `core`와 `engine`이 가져온다. CP-05는 모든 역할이 가져오므로 역할로 거를 것이 없다. CP-05 쪽 검사는 규칙 6 표의 "가드 DB" 줄과 7.5절 공통 규칙 5(여러 workspace 읽기 패키지)가 맡는다. 공용 라이브러리는 역할 트리와 계약 패키지를 가져오지 않는다. 그래서 CP-05가 필드 암호화에 쓰는 DEK와 CP-11이 쓰는 로그용 키는 `keys` 계약을 가져와 받지 않는다. 역할이 넣어 주는 인터페이스로 받는다. `사실 기반 의견`: CP-05가 DEK 풀기 계약을 가져오면, `go list -deps`로 보는 의존에 여섯 역할 모두가 그 계약을 갖게 된다. 그러면 DEK를 받지 못하는 `egress`와 `sandboxd`(`data-protection.md` 6.6절)를 규칙 6의 키 줄로 거를 수 없다. 라이브러리끼리는 CP-05와 CP-37이 CP-11을 가져온다. CP-37은 CP-05도 가져온다. CP-11은 다른 공용 라이브러리를 가져오지 않는다. CP-02의 outbox 덧붙이기 패키지는 `core`와 `engine`이 함께 쓰는 예외라 규칙 10을 따른다(OD-162). `사실 기반 의견`: ADR-003은 대기열을 PostgreSQL 작업 표에 둔다. 그래서 CP-37은 DB에 닿아야 하고, DB는 CP-05가 숨긴다.
6. **바깥과 닿는 코드는 정해진 트리에만 둔다.** 아래 표의 패키지와 호출은 적힌 트리에서만 쓴다. 패키지 경로 규칙은 `go list`로 검사한다. 함수 이름 규칙은 타입 정보를 보는 분석기로 검사한다(7.6절).

| 능력 | 쓸 수 있는 트리 | 다른 트리에서 막는 것 | 근거 |
|---|---|---|---|
| 바깥 연결 | `egress` 트리. 예외는 바로 아래 "외부 키 관리 연결" 줄 하나다. 전송 패키지는 역할 주소 표의 주소에만, CP-05는 설치 설정의 DB 주소에만 연결한다. 둘은 바깥이 아니라 안쪽 연결이다 | 제3자 HTTP 클라이언트 패키지. `net/http`의 `Client`, `Get`, `Post`, `DefaultClient`. `net.Dial` 계열과 `net.Resolver` | ADR-014 결정 1. `의견`: 방화벽이 첫 울타리이고 이 검사는 두 번째 울타리다 |
| 외부 키 관리 연결 | `keys` 트리의 루트 보호 패키지 하나. 외부 키 관리를 고른 설치본에서만 쓴다. 요청은 주 키 감싸기와 풀기뿐이다. TLS 인증서를 확인하고, 프록시 환경 변수(`HTTPS_PROXY` 등)를 따르지 않는다 | 그 패키지 밖에서 바깥 연결 줄의 패키지와 호출을 쓰는 것. 외부 키 관리 클라이언트(5.2.15절)를 그 패키지 밖에서 가져오는 것. 그 패키지 안에서 `tls.Config`의 `InsecureSkipVerify`를 켜는 것. 그 패키지 안에서 프록시 환경 변수(`HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`)를 따르는 전송을 쓰는 것. 막는 호출은 아래 문단에 적었다 | OD-160, ADR-014 결정 7, ADR-031 결정 5, `data-protection.md` 6.2절 조건 1~7 |
| 컨테이너 런타임 | `sandboxd` 트리 | 5.2.6절의 Moby, containerd, Podman 클라이언트. `os/exec`로 `runsc`나 런타임 명령을 부르는 것 | ADR-001 결정 1의 표, ADR-004 |
| DB 드라이버 | CP-05 | 5.2.2절의 드라이버와 알림 패키지 | `architecture.md` CP-05의 숨기는 결정 |
| 가드 DB | `guard` 트리 | 가드 DB 접속 설정과 스키마 코드를 다른 트리에 두는 것. 가드 DB 계정 둘(`guard`, `guard_migrator`)은 규칙 8 표를 따른다 | ADR-015 결정 2, OD-161 |
| 키와 비밀 저장, 키 원문 | `keys` 트리 | CP-06, CP-07의 코드를 다른 트리에서 가져오는 것. 다른 역할은 `keys`의 계약 패키지만 쓴다. 키 자체를 받는 예외는 아래 로그용 키, 지문 키, 가드 판정 증표 서명 키 줄뿐이다 | ADR-001 결정 1의 표, `data-protection.md` 6.6절 원칙 2, 3 |
| 운영 로그 출력 | CP-11 | `log` 패키지. `slog.New`와 처리기 만들기, `slog.SetDefault`, 패키지 수준 `slog.Info` 같은 기본 로거 호출. `fmt.Print` 계열과 `println` | ADR-012 결정 1의 "린트로 막는다" |
| 키: workspace 데이터 키의 DEK 만들기와 풀기(요청 1, 2번) | `core`, `engine`, `guard` 트리. `egress`의 CP-26 트리(E-80), `sandboxd`의 CP-25 트리(E-77~E-79) | 다른 트리가 이 계약을 가져오는 것. `egress`와 `sandboxd`에서는 두 구성 요소 밖이 막힌다 | 6.6절 키 표와 요청 표, ADR-031 결정 3, 9 |
| 키: D-C3 필드 키의 DEK 만들기와 풀기(요청 1, 2번) | `core`, `engine`, `guard` 트리 | `egress`, `sandboxd` 트리가 이 계약을 가져오는 것 | 6.6절 키 표와 요청 표 |
| 키: Run 키의 DEK 만들기와 풀기(요청 1, 2번) | `guard` 트리 | 다른 트리가 이 계약을 가져오는 것 | 6.6절 키 표와 요청 표, OD-156 |
| 키: Run 키 만들기와 폐기(요청 21번) | `engine`의 CP-21 트리 | 다른 트리가 이 계약을 가져오는 것. 이 계약은 키 ID만 돌려주고 키와 DEK를 돌려주지 않는다 | 6.6절 요청 표 21번, OD-156, ADR-015 결정 6 |
| 키: 계정 키의 DEK 만들기와 풀기(요청 1, 2번) | `core`의 CP-03, CP-32 트리 | `core`의 다른 구성 요소와 다른 역할이 이 계약을 가져오는 것 | 6.6절 키 표와 요청 표, `architecture.md` CP-06 |
| 키: 설치본 데이터 키와 마켓 운영 데이터 키의 DEK 만들기와 풀기(요청 1, 2번) | `core` 트리 | 다른 역할이 이 계약을 가져오는 것 | 6.6절, 6.7절 |
| 키: 감사 보관 키의 DEK 만들기와 풀기(요청 1, 2번), 가명 키와 설치본 가명 키로 가명 만들기(8번), 감사 사슬 끝 서명 청하기(9번) | `core`의 CP-10 트리 | CP-10 밖에서 이 계약을 가져오는 것. 사슬 끝 파일을 쓰는 코드는 `keys` 트리에만 둔다 | 6.6절 키 표와 요청 표 8번, ADR-012, OD-162 |
| 키: DEK 다시 감싸기(요청 3번) | 키마다 위 "DEK 만들기와 풀기" 줄의 트리. Run 키는 빠진다 | 그 키의 DEK 줄에 없는 트리가 이 계약을 가져오는 것 | 6.6절 요청 표 3번, F-810 |
| 키: 키 판 상태 받기, 옛 판 행이 없다고 알리기(요청 4, 5번) | 3번, 7번, 8번을 청하는 트리. 키마다 3번은 DEK 줄의 트리, 7번은 조회 키의 `core`, `engine` 트리, 8번은 가명 키와 설치본 가명 키의 CP-10 트리다 | 그 키의 3번, 7번, 8번 줄에 없는 트리가 이 계약을 가져오는 것 | 6.6절 요청 표 4, 5번, 6.3절, F-810 |
| 키: 키 바꾸기 시작(요청 6번) | `core`의 CP-14 트리(설치본 관리자의 의심 교체). CP-10 트리는 감사 보관 키와 서명 키의 정기 교체만 청한다 | 다른 트리가 이 계약을 가져오는 것. CP-10이 다른 키의 교체 계약을 가져오는 것. 그 밖의 정기 교체는 `keys` 안의 일정이라 계약이 없다 | 6.6절 요청 표 6번, F-800 플랫폼 기반 영역의 F-815 동작 10 |
| 키: workspace 조회 키와 설치본 조회 키로 HMAC 계산 청하기(요청 7번) | `core`, `engine` 트리 | `guard`를 비롯한 다른 트리가 이 계약을 가져오는 것 | 6.6절, 6.9절, ADR-015 결정 8 |
| 키: VAPID 토큰 서명 청하기(요청 10번) | `egress` 트리 | 다른 트리가 이 계약을 가져오는 것 | 6.6절 요청 표 10번, ADR-011 결정 7 |
| 키: 로그용 키 받기(요청 11번) | 여섯 역할 트리. CP-11은 역할이 넣어 준 인터페이스로 받는다(규칙 5) | 공용 라이브러리, 계약 패키지, 전송 패키지가 이 계약을 가져오는 것(규칙 4, 5) | 6.6절 원칙 3과 표 |
| 키: 지문 키와 가드 판정 증표 서명 키 받기(요청 11번) | `guard` 트리 | 다른 트리가 이 계약을 가져오는 것. `keys` 안의 CP-07은 같은 역할이라 계약을 쓰지 않는다 | 6.6절 표, ADR-015 결정 4, 8 |
| 키: 판정 증표를 확인할 공개 키 받기(요청 12번) | `engine`의 CP-27, `egress`의 CP-09, `sandboxd`의 CP-25 트리 | 다른 트리가 이 계약을 가져오는 것 | ADR-015 결정 4, OD-160, 6.6절 요청 표 12번. 받는 쪽이 모르는 키 ID를 만났을 때 청한다. `keys`가 먼저 보내는 쌍은 없다 |
| 키: 신원 증명 받기(요청 13번) | `keys`를 뺀 다섯 역할의 역할 시작 패키지 | 구성 요소 트리, 계약 패키지, 전송 패키지, 공용 라이브러리가 이 계약을 가져오는 것 | 6.6절 요청 표 13번, F-800 플랫폼 기반 영역의 F-828 |
| 키: 시크릿 넣기, 바꾸기, 폐기(요청 14번) | `core`의 CP-08 트리(연결 자격증명, 위임 토큰 갱신 결과), CP-14 트리(플랫폼 제공자 키) | 다른 트리가 CP-07의 이 계약을 가져오는 것. `egress`는 내주기만 받는다 | 6.6절 요청 표 14번, OD-162, `architecture.md` 5장 흐름(CP-08이 자격증명을 CP-07에 넣는다), DP-10 |
| 키: 시크릿 내주기(요청 15번) | `egress`의 CP-26, CP-09 트리와 웹훅 서명 확인 부품 | 다른 트리가 이 계약을 가져오는 것 | 6.6절 요청 표 15번, ADR-030 결정 2, ADR-014 결정 4 |
| 키: workspace 키 묶음(D-84) 만들기(요청 16번)와 폐기(17번) | `core`의 CP-04 트리(만들기), CP-13 트리(폐기) | 다른 트리가 이 계약을 가져오는 것 | 6.6절 요청 표 16, 17번, ADR-033 결정 6, DP-19 |
| 키: 계정 키(D-95) 만들기(요청 18번)와 폐기(19번) | `core`의 CP-03 트리(만들기), CP-13 트리(폐기) | 다른 트리가 이 계약을 가져오는 것 | 6.6절 요청 표 18, 19번, ADR-033 결정 1, DP-07, DP-21 |
| 키: 사용자 보유 키로 감싸기와 풀기(요청 20번) | 첫 구현에는 없다. P2에서 `core` 트리에 둔다 | 첫 구현의 규칙 파일에 이 계약을 두지 않는다 | 6.6절 요청 표 20번, F-800 플랫폼 기반 영역의 F-827(P2) |
| 키: 신원 취소(요청 22번) | `core`의 CP-14 트리 | 다른 트리가 이 계약을 가져오는 것 | 6.6절 요청 표 22번, F-800 플랫폼 기반 영역의 F-828 동작 8 |
| 키: 서명과 서명 키 만들기 | `keys` 트리. `guard` 트리는 받은 증표 서명 키로 `ed25519` 서명만 한다 | `crypto/ed25519`의 `GenerateKey`, `NewKeyFromSeed`, `Sign`, `PrivateKey.Sign`. `crypto/ecdsa`의 `GenerateKey`, `Sign`, `SignASN1`, `PrivateKey.Sign`. 확인 함수(`Verify`, `VerifyASN1`)는 막지 않는다 | 6.6절 원칙 2, 3, 6.11절 |

키 줄은 `data-protection.md` 6.6절의 키 표와 `keys` 요청 표(22개)를 옮긴 것이다(2026-12-11에 다시 읽음). 줄 이름의 번호는 요청 표의 번호다. 요청 표의 22개는 모두 어느 한 키 줄에 든다. `architecture.md` CP-06 표도 같은 22개를 같은 번호로 옮겼다(`사실`, 2026-12-11에 읽음). 6.6절 원칙 2대로 키 원문은 `keys` 밖으로 나가지 않는 것이 기본이다. 그래서 키 줄의 "쓸 수 있는 트리"는 `keys`에 청하는 계약을 가져올 수 있는 트리다. 키 자체를 받는 것은 원칙 3의 예외 셋(로그용 키, 지문 키, 가드 판정 증표 서명 키)뿐이다. 마지막 서명 함수 줄을 뺀 키 줄은 호출 허용 표에서 `keys`가 받는 쪽인 쌍과 같다. 규칙 파일에는 한 번만 적고, 호출 허용 표와 능력 검사가 함께 읽는다.

- **`egress`와 `sandboxd`의 workspace DEK.** `사실`: ADR-031 결정 9와 6.6절 키 표는 workspace 데이터 키를 쓰는 역할에 `egress`(CP-26)와 `sandboxd`(CP-25)를 더했다. 두 구성 요소가 그 키로 감싼 표(E-80, E-77~E-79)의 주인이기 때문이다. `사실 기반 의견`: 두 역할의 다른 구성 요소는 그 표를 쓰지 않는다. 그래서 역할 전체가 아니라 두 구성 요소 트리만 연다. D-C3 필드 키는 6.6절이 넓히지 않았으므로 줄을 나눠 그대로 둔다.
- **신원 증명 받기를 역할 시작 패키지에 두는 까닭.** `사실`: 계약 패키지는 전송 패키지를 가져온다(트리 표). `사실 기반 의견`: 전송 패키지가 이 계약을 가져오면 가져오기 순환이 생겨 컴파일이 막는다(7.2절 1번). 그래서 역할 시작 패키지가 증명을 받아 전송 패키지에 인터페이스로 넣는다.
- **시크릿 폐기에서 CP-13을 뺀 까닭.** `사실`: 6.6절 요청 표 14번은 청하는 쪽을 CP-08과 CP-14로 적었다. 같은 절은 workspace를 지울 때도 삭제 조정자(CP-13)가 CP-08의 처리기를 부르고 CP-08이 청한다고 적었다(ADR-033 결정 1). 그래서 CP-13 트리는 이 계약을 가져오지 않는다. 플랫폼 제공자 키를 넣는 CP-14는 OD-162가 정했다.
- **다시 감싸기의 주인 확인.** 요청 3~5번은 감싼 행이나 찾기 칸, 가명을 가진 표의 주인 역할이 청한다. `사실`: 6.6절은 설치본 가명 키를 바꾼 뒤 옛 판을 폐기하므로, CP-10이 새 가명을 다 단 뒤 5번으로 알린다고 적었다. 가져오기 검사는 키 종류까지만 본다. 요청한 역할이 그 표의 주인인지는 가져오기로 볼 수 없다(`사실 기반 의견`). `keys`가 실행 중에 요청의 표 이름과 F-828 신원을 견주는 방법을 제안한다(`의견`). 정하는 일은 Phase 4로 넘긴다(7.9절).
- **CP-10의 키 바꾸기 시작.** `사실`: 요청 표 6번은 CP-10이 감사 보관 키와 서명 키의 정기 교체를 청한다고 적었다(F-815 동작 10). `사실 기반 의견`: 계약 패키지를 키 종류로 나누면 CP-10은 그 두 키의 교체 계약만 가져온다. 다른 키의 교체는 CI가 막는다.

`사실`: ADR-031 결정 3은 다른 구성 요소가 감싸기와 풀기를 함께 요청한다고 적었다. 새 레코드를 쓰려면 DEK 만들기가, 지우려면 키 폐기가 있어야 한다. 그래서 키 줄마다 둘을 함께 둔다(`사실 기반 의견`, `integration-check.md` B-1).

키 줄을 가져오기로 검사하려면 `keys`의 계약 패키지를 요청 종류뿐 아니라 키 종류로도 나눈다. 예를 들어 "workspace DEK 풀기"와 "Run 키 DEK 풀기"는 다른 패키지다. `사실 기반 의견`: 6.6절 원칙 1은 키마다 쓰는 역할 목록을 하나 두고, CP-06이 실행 중에 F-828 신원으로 거른다. 계약 패키지 하나가 여러 키를 받으면, 한 키만 허락받은 역할도 그 패키지를 가져와 다른 키를 청하는 코드를 쓸 수 있다. 그 코드는 실행 중에야 거부된다. 키 종류로 나누면 CI가 먼저 잡아 규칙 3처럼 울타리가 두 겹이 된다. 나쁜 점은 계약 패키지가 키 종류만큼 는다는 것이다. 나누는 단위는 Phase 4가 정한다(7.9절).

**외부 키 관리 연결 줄.** `사실`: OD-160과 ADR-014 결정 7은 외부 키 관리를 고른 설치본에서 `keys`만 설정의 주소 하나에 직접 붙게 했다. 결정 7은 그 코드를 `keys` 트리의 루트 보호 패키지 하나에 둔다고 적었다. `data-protection.md` 6.2절은 조건 일곱을 두었고, 4번은 프록시 환경 변수를 따르지 않는 것이다. `사실`: Go 문서는 `Client.Transport`가 nil이면 `DefaultTransport`를 쓴다고 적었다. `DefaultTransport`는 `Proxy: ProxyFromEnvironment`로 선언되어 `HTTP_PROXY`, `HTTPS_PROXY`, `NO_PROXY`를 따른다. 패키지 수준 `Get`과 `Post`는 `DefaultClient`를 감싼 것이다. `Transport.Proxy`가 nil이면 프록시를 쓰지 않는다. `Transport.Clone`은 공개 필드를 그대로 복사한다(https://pkg.go.dev/net/http, go1.27.5). 그래서 루트 보호 패키지 안에서 분석기가 아래를 막는다.

- `http.DefaultTransport`, `http.DefaultClient`, 패키지 수준 `http.Get`, `http.Head`, `http.Post`, `http.PostForm`을 쓰는 것.
- `http.ProxyFromEnvironment`, `http.ProxyURL`, `golang.org/x/net/http/httpproxy`를 쓰는 것.
- `Transport` 필드를 적지 않은 `http.Client` 값을 만드는 것. 영값 `http.Client`와 `new(http.Client)`도 같다.
- `http.Transport`의 `Proxy` 필드에 값을 넣는 것.
- `tls.Config`의 `InsecureSkipVerify`를 켜는 것(6.2절 조건 2).

`사실 기반 의견`: 이 패턴은 한 줄 실수로 생기고 컴파일과 시험을 그대로 통과한다. 프록시가 없는 개발 환경에서는 차이가 드러나지 않는다. 검사 범위가 패키지 하나라 분석기를 짜는 품도 작다. 그래서 7.6절 3번의 함수 이름 규칙에 넣는다. 다만 분석기는 우리 코드만 본다. 제3자 클라이언트가 안에서 프록시를 따르는지는 보지 못한다. 그래서 루트 보호 패키지에 제3자 클라이언트를 들일 때는 4.6절 기록에 프록시를 끄는 방법을 적는다. 그리고 `HTTPS_PROXY`를 시험 프록시로 두고 `keys`를 띄워, 시험 프록시가 받은 연결이 0건인지 실행 시험으로 본다(ADR-041 확인 방법 7).

나머지 조건은 가져오기로 볼 수 없다. 주소를 설치 설정에서만 바꾸고 감사 사건을 남기는 일(조건 1), 방화벽(조건 3), 접속 자격증명 파일(조건 6), 외부 서비스의 옛 키 판(조건 7)이 그렇다. 이것은 ADR-014 확인 방법 6과 설치 문서가 맡는다. 요청을 감싸기와 풀기로 좁히는 일(조건 5)은 루트 보호 패키지가 그 두 함수만 공개하게 해서 지킨다(`의견`). 설치본 접속 비밀(D-96)을 읽으려고 바깥에 붙는 역할은 없다(ADR-014 결정 7). 그래서 외부 비밀 관리자를 위한 줄은 따로 두지 않는다.

7. **시험 코드도 같은 규칙을 받는다.** `go list -test`로 시험 패키지의 가져오기도 본다. 예외는 여러 역할을 한 프로세스에 띄우는 통합 시험 트리 하나다. 그 트리는 역할 시작 패키지를 가져올 수 있다. 대신 `go list -deps ./cmd/duckduck`의 결과에 그 트리가 없어야 한다. `사실 기반 의견`: ADR-001 결정 5는 역할을 한 프로세스에 합치는 실행 모드를 두지 않는다. 시험 트리가 배포 바이너리에 들지 않으면 그 결정과 부딪치지 않는다.

8. **DB 계정은 정해진 트리만 연다.** `physical-schema.md` 4.2절은 DB 역할 열둘을 두었다. OD-161은 좁은 계정과 주인 계정을 쥐는 곳을 정했다. 코드에서는 아래처럼 묶는다.
   - CP-05는 아무 자격증명으로나 계정을 여는 공개 함수를 두지 않는다. 계정마다 그 계정을 여는 패키지 하나(계정 패키지)를 둔다. 계정 패키지는 그 계정의 자격증명 파일만 읽는다.
   - 계정 패키지를 가져올 수 있는 트리는 아래 표와 같다. 표는 규칙 파일에 두고 검사 프로그램이 읽는다. 표에 없는 가져오기는 CI에서 실패한다.
   - 계정을 쥔 트리는 그 계정으로 연 손잡이 타입을 공개 함수의 반환 값이나 공개 필드로 내지 않는다. 분석기가 타입 정보로 본다(7.6절 4번). `사실 기반 의견`: 가져오기 검사는 값이 함수 인자로 건너가는 것을 보지 못한다. 손잡이가 공개 API로 나가면 다른 구성 요소가 그 계정을 쓸 수 있다.

| DB 계정 | DB | 계정 패키지를 가져올 수 있는 트리 | 자격증명 파일을 읽는 OS 사용자 | 근거 |
|---|---|---|---|---|
| `migrator` | 본 DB | `core`의 시작 코드. 역할 시작 패키지와, 그 패키지만 가져오는 이전 패키지 하나다 | `core` | OD-161, ADR-002 결정 3, 4 |
| `core` | 본 DB | `core` 역할 트리 | `core` | `physical-schema.md` 4.2절 |
| `engine` | 본 DB | `engine` 역할 트리 | `engine` | 같은 곳 |
| `egress` | 본 DB | `egress` 역할 트리 | `egress` | 같은 곳 |
| `sandboxd` | 본 DB | `sandboxd` 역할 트리 | `sandboxd` | 같은 곳, ADR-016 결정 3 |
| `keys` | 본 DB | `keys` 역할 트리 | `keys` | 같은 곳 |
| `queue_picker` | 본 DB | CP-37 | `core`, `engine`. 역할마다 파일 하나 | OD-161, ADR-003 결정 2 |
| `audit_writer` | 본 DB | `core`의 CP-10 트리 | `core` | OD-161, ADR-012 결정 5, 10 |
| `pseudonym_reader` | 본 DB | `core`의 CP-10 트리 | `core` | OD-161, ADR-012 결정 10 |
| `retention` | 본 DB | `core`의 CP-13 트리 | `core` | OD-161, ADR-012 결정 8 |
| `guard_migrator` | 가드 DB | `guard`의 시작 코드. 역할 시작 패키지와, 그 패키지만 가져오는 이전 패키지 하나다 | `guard` | OD-161, ADR-015 결정 2 |
| `guard` | 가드 DB | `guard` 역할 트리 | `guard` | ADR-015 결정 2 |

   `사실 기반 의견`: 프로세스 계정 여섯 줄은 `physical-schema.md` 4.2절의 "쥐는 곳" 칸을 옮겼다. 모든 계정을 표에 두어야 "표에 없는 계정 패키지는 가져올 수 없다"는 규칙 하나로 검사가 끝난다. 주인 계정 둘은 시작 코드만 가져온다. 이전 SQL과 이전 순서를 담는 패키지를 따로 둘 수 있게 이전 패키지 하나를 허락한다. 그 패키지를 가져오는 곳이 역할 시작 패키지 하나인지도 검사 프로그램이 본다. 시작 코드가 이전을 마치고 연결을 닫은 뒤에 구성 요소를 띄우면, 구성 요소 코드에는 주인 계정이 닿을 길이 없다(`의견`).

   자격증명은 ADR-030 결정 6과 `data-protection.md` 5.4절에 맞춘다.
   - 계정마다 파일을 하나 둔다. 파일은 그 계정을 쥐는 역할의 OS 사용자만 읽는다. `queue_picker`처럼 두 역할이 쥐는 계정은 역할마다 파일을 하나씩 둔다. `사실 기반 의견`: 결정 6은 역할이 권한을 좁힌 자기 파일만 읽는다고 했다. 한 파일을 두 OS 사용자가 읽게 하면 그 문장과 어긋난다.
   - 계정 패키지는 환경 변수에서 자격증명을 받지 않는다(결정 6). 파일이 없거나 비었으면 접속하지 않고 시작을 멈춘다. `사실`: pgx의 `pgconn.ParseConfig`는 `PGPASSWORD`, `PGPASSFILE` 같은 `PG` 환경 변수를 읽는다. 비밀번호가 없으면 `.pgpass` 파일을 읽으려 한다(https://pkg.go.dev/github.com/jackc/pgx/v5/pgconn, v5.13.0). `사실 기반 의견`: 파일 값을 빠뜨린 채 설정을 만들면 결정 6이 막은 길로 비밀번호가 들어올 수 있다. 그래서 계정 패키지는 설정을 만든 뒤 비밀번호, 사용자, 호스트, 포트, DB 이름, TLS 방식 칸을 설치 설정과 파일 값으로 직접 채운다. 연결 문자열 값과 `PG` 환경 변수 가운데 무엇이 앞서는지는 문서에서 확인하지 못했다(7.8절).
   - 파일을 그룹이나 다른 사용자가 읽을 수 있으면 시작을 멈춘다(`의견`). `사실`: `data-protection.md` 5.4절은 Vault Agent 템플릿이 `perms`를 정하지 않으면 파일을 0644로 만든다고 적었다. 조용히 새는 설정을 시작 실패로 바꾸려는 것이다. 나쁜 점은 설치 실수가 장애로 드러난다는 것이다.
   - OS 사용자는 역할 사이만 가른다. 한 역할 안의 구성 요소는 가르지 못한다. 예를 들어 `migrator`, `core`, `audit_writer`, `pseudonym_reader`, `retention`의 파일은 모두 `core` OS 사용자가 읽는다. 그래서 역할 안에서는 이 규칙의 가져오기 검사가 유일한 울타리다. 빼앗긴 `core` 프로세스는 `core` 사용자의 파일을 모두 읽을 수 있다. `physical-schema.md` 4.5절 1번과 3번이 적은 남는 위험과 같다(`사실 기반 의견`).

9. **문맥 설정은 CP-05의 문맥 패키지 하나만 건다.** `사실`: `physical-schema.md` 4.3절과 ADR-026 결정 1은 문맥을 `ddk.` 이름의 설정 값에 담고 `set_config(이름, 값, true)`로 건다고 정했다. 거는 코드와 문맥을 바꾸는 코드는 CP-05 하나다. 코드에서는 아래로 지킨다.
   - CP-05 안에 문맥 패키지 하나를 둔다. `ddk.` 설정 이름은 이 패키지의 상수로만 둔다. 다른 패키지는 이 패키지의 함수(예: workspace 문맥으로 트랜잭션 열기)로만 문맥을 건다.
   - 분석기가 Go 문자열 리터럴을 본다. 문맥 패키지 밖에서 `ddk.`가 든 리터럴과, 대소문자와 상관없이 `set_config`가 든 리터럴을 막는다. `SET LOCAL ddk.ctx`나 `current_setting('ddk.ctx')`처럼 다른 꼴로 써도 `ddk.`가 들어가므로 같이 걸린다.
   - 검사 프로그램이 이전 SQL 파일(`embed`로 넣는 파일)을 글자로 본다. `ddk.`는 `ctx` 스키마의 함수 정의 안에만 나와야 한다. `set_config`는 나오지 않아야 한다. `사실`: ADR-026 결정 2는 정책이 설정 값을 직접 읽지 않고 `ctx` 함수로 읽게 했다.
   - 예외는 행 정책을 시험하는 스키마 시험 트리 하나다. 그 트리는 문맥 없이, 또는 틀린 문맥을 일부러 건다(ADR-026 확인 방법 3). 규칙 7의 통합 시험 트리처럼 `go list -deps ./cmd/duckduck`의 결과에 없어야 한다.
   - 구성원 목록 문맥(`members`)은 `physical-schema.md` 4.3절의 문맥 가운데 workspace 여럿의 행을 한 번에 여는 것이다. 이 문맥을 거는 함수는 7.5절 공통 규칙 5의 여러 workspace 읽기 패키지에 둔다.

   `사실 기반 의견`: `physical-schema.md` 4.5절 3번대로 행 정책은 코드가 조건을 빠뜨린 실수를 막는다. 그러나 정책은 걸린 문맥 값을 믿는다. 문맥을 거는 곳이 여럿이면 그중 하나가 틀린 workspace ID를 걸어도 정책이 통과시킨다. 거는 곳을 한 패키지로 좁혀야 ADR-010의 두 겹(CP-05의 거르기와 행 정책)이 서로 다른 겹으로 남는다. 한계도 있다. 분석기는 리터럴만 보므로 문자열을 잘라 붙이면 빠져나간다. 일부러 피하는 코드는 리뷰가 맡는다(`의견`).

10. **`engine`은 실시간 사건 outbox(E-112)에 CP-02의 덧붙이기 패키지로만 쓴다.** `사실`: OD-162는 `engine`의 `INSERT`를 남기되 주인은 CP-02 하나로 두고, `engine`은 CP-02가 내는 outbox 덧붙이기 패키지로만 쓰게 했다. 사건은 Run 상태를 바꾼 트랜잭션 안에서 써야 하기 때문이다(ADR-008 결정 5). 코드에서는 아래로 지킨다.
   - 덧붙이기 패키지는 CP-02의 코드지만 `core` 역할 트리의 `internal/` 밖에 둔다. `internal/` 아래에 두면 `engine`이 가져올 수 없다(7.2절 2번). 자리는 공용 라이브러리와 같은 `internal/lib/` 아래다.
   - 이 패키지를 가져올 수 있는 트리는 `core`의 CP-02 트리와 `engine`의 CP-21 트리다. 규칙 파일에 이름으로 적는다. `의견`: CP-21이 Run 상태 기계를 가진다(`architecture.md` CP-21). 다른 `engine` 구성 요소가 사건을 써야 하면 규칙 파일에 더하고 그 까닭을 남긴다.
   - 이 패키지의 공개 함수는 덧붙이기 하나다. 부르는 쪽의 CP-05 트랜잭션을 받아 그 안에서 쓴다. 읽기, 고치기, 지우기 함수는 두지 않는다. 사건 본문을 감싸는 일과 등급 규칙(`architecture.md` 3.4절, `data-protection.md` 6.7절)도 이 패키지 한 곳에서 한다. DEK는 규칙 5대로 부르는 쪽이 넣어 주는 인터페이스로 받는다.
   - 이 패키지는 역할 트리와 계약 패키지를 가져오지 않는다. 가져올 수 있는 것은 CP-05, CP-11, 식별자 패키지다.
   - 분석기가 Go 문자열 리터럴을 본다. outbox 표 이름(`physical-schema.md`의 `ops.realtime_event`)이 든 리터럴은 CP-02 트리와 이 패키지 밖에서 막는다. 그러면 `engine`의 다른 코드가 SQL로 outbox에 직접 쓰지 못한다.
   - DB 쪽 울타리는 `physical-schema.md`의 권한이다. `engine` 계정은 E-112에 `INSERT`만 받는다(`사실`, `physical-schema.md` E-112).

   `사실 기반 의견`: 이 규칙은 `architecture.md` 3장 규칙 2(자산 하나에 쓰는 주인 하나)의 예외를 코드에서 좁힌다. 쓰는 코드가 CP-02의 패키지 하나라 사건의 꼴과 감싸기는 주인 한 곳에서 바뀐다. `engine`의 트랜잭션 안에서 돌므로 상태와 사건이 함께 남거나 함께 사라진다. 단점은 `core`의 코드가 `engine` 프로세스 안에서도 돈다는 것이다. 그래서 이 패키지가 고쳐지면 두 역할을 함께 시험한다.

### 7.5 데이터 범위 경계: workspace 경계를 넘는 참조 11개

`data-model.md` 10.2절 표는 데이터가 workspace 경계를 넘는 자리 11개를 적었다. 코드에서는 두 주인 구성 요소 사이의 의존이 된다. 이 절은 참조마다 세 가지를 정한다. 누가 누구를 가져오는지, 무엇을 식별자 값으로만 드는지, 무엇을 막는지다.

먼저 공통 규칙 다섯을 둔다.

1. **저장 코드는 주인 구성 요소 트리 안에 둔다.** 다른 구성 요소는 주인의 공개 함수(같은 역할)나 계약 패키지(다른 역할)로만 읽고 쓰기를 청한다. `사실 기반 의견`: `architecture.md` 3장 규칙 2와 4가 정한 것이다. 저장 코드를 구성 요소 트리의 `internal/` 아래에 두면 컴파일이 막는다.
2. **가리키기만 하는 쪽은 가져오지 않는다.** 다른 범위의 엔티티를 식별자 값으로만 담는 구성 요소는 그 주인을 가져오지 않는다. 식별자 타입은 모든 트리가 가져올 수 있는 식별자 패키지에 둔다. `의견`: 그래야 데이터가 가리키는 방향과 코드가 가져오는 방향이 엇갈려도 순환이 생기지 않는다.
3. **범위마다 식별자 타입을 따로 둔다.** workspace, agent, Run, 계정, 마켓의 식별자는 서로 다른 Go 타입이다. `의견`: ADR-020은 식별자를 뜻 없는 무작위 값으로 정했다. 값의 모양이 같아도 타입을 나누면 "이 타입은 workspace 식별자를 담지 않는다" 같은 규칙을 타입 정보로 검사할 수 있다(7.6절 4번). 아래 표 6~8번이 이것에 기댄다.
4. **workspace 밖 범위의 주인은 읽기 쪽과 쓰기 쪽을 나눈다.** 플랫폼, 설치본, 마켓 운영 범위의 엔티티는 workspace에서 읽기만 한다(`data-model.md` 3.2절 규칙 3, 10.1절 규칙 7). 그래서 workspace 범위 코드는 읽기 쪽 함수와 계약만 가져온다. 쓰기 쪽을 가져올 수 있는 트리는 검사 규칙 파일에 이름으로 적는다. 첫 목록은 그 자산의 주인과 운영자 기능을 맡는 구성 요소다.
5. **여러 workspace를 한 번에 읽는 길은 따로 둔다.** CP-05는 workspace 문맥 없이 질의를 만들지 못한다(`data-model.md` 3.7절 규칙 8). 아래 표 7번과 11번은 여러 workspace를 한 번에 읽는다. 이 길은 CP-05 안의 따로 된 패키지 하나로 내고, 가져올 수 있는 곳을 표에 적은 두 곳으로 못 박는다. `의견`: 예외 길이 패키지 하나면 가져오는 곳을 셀 수 있다. 행 단위 보안이 이 읽기를 어떻게 다룰지는 `data-model.md` 12장이 T-041에 넘겼다. 이 규칙은 그 결정과 상관없이 코드 쪽 입구를 좁힌다.

참조 11개는 아래와 같이 옮긴다. 번호는 `data-model.md` 10.2절 표의 번호다. 주인 구성 요소와 역할은 `data-model.md` 4장과 `architecture.md` 3.1절에서 읽었다(`사실`, 2026-12-11).

| # | 참조 | 가리키는 쪽 (역할) | 가리켜지는 쪽 (역할) | 가져오는 방향 | 막는 것 |
|---|---|---|---|---|---|
| 1 | E-30, E-32, E-43, E-49, E-55, E-68, E-77, E-29가 플랫폼 판을 가리킨다 | CP-15, CP-16, CP-17(`core`), CP-19, CP-21(`engine`), CP-25(`sandboxd`) | CP-15, CP-19, CP-22(`engine`), CP-24(`guard`), CP-25 | 가리키는 쪽이 판 주인의 읽기 함수나 읽기 계약을 가져온다. 판 식별자와 판 번호는 값으로 든다 | 판을 다루는 코드는 workspace 범위 저장 코드를 가져오지 않는다. E-68(본 DB)은 E-73, E-74(가드 DB)를 값으로만 가리키고, 내용은 `guard`의 읽기 계약으로만 본다 |
| 2 | E-05가 E-21을, E-78이 E-82를, E-91이 E-83을, E-18이 E-17을 가리킨다 | CP-04, CP-28(`core`), CP-25(`sandboxd`), CP-06(`keys`) | CP-09(`egress`), CP-25, CP-06 | E-21을 읽어야 하면 CP-09의 읽기 계약으로 본다. E-83은 CP-25의 읽기 계약으로 본다. E-78과 E-82, E-18과 E-17은 같은 구성 요소 안이다 | workspace 범위 코드는 설치본 범위의 쓰기 쪽을 가져오지 않는다(공통 규칙 4) |
| 3 | E-31, E-57, E-91이 E-86을, E-91이 E-84를 가리킨다 | CP-15, CP-28(`core`), CP-21(`engine`) | CP-29(`core`) | 가리키는 쪽이 CP-29의 읽기 함수(같은 `core`)나 읽기 계약(`engine`)을 가져온다. Plugin 버전은 불변 버전과 digest로 가리킨다 | CP-29와 CP-30은 workspace 범위 저장 코드와 그 읽기 계약을 가져오지 않는다 |
| 4 | E-03 `current_workspace_id`, E-04 `workspace_id` | CP-03(`core`) | CP-04(`core`) | CP-03은 CP-04를 가져오지 않고 workspace 식별자를 값으로만 든다. 요청마다 구성원 줄(E-06)을 다시 보는 일은 CP-02가 CP-03과 CP-04를 함께 불러 한다 | CP-03에서 CP-04로 가는 가져오기를 막는다. workspace 범위 코드는 계정을 `account_id`로 가리키고 CP-03의 읽기 함수를 가져올 수 있다(`data-model.md` 3.2절 규칙 4). 두 방향을 다 열면 순환이 된다 |
| 5 | E-90이 E-86과 E-01을 가리키고, E-88 `rating_summary`가 E-90을 모은다 | CP-29(`core`) | CP-29, CP-03(`core`) | CP-29는 `account_id`를 값으로만 든다. 평가 자격은 CP-12의 읽기 함수가 내는 숫자로만 본다(F-600 플러그인과 마켓 영역의 F-670) | CP-29는 CP-03의 계정 내용을 가져오지 않는다. 평가 저장 코드와 `egress`에 맡기는 요청 계약을 한 패키지가 함께 가져오지 않는다(OD-132: 평가는 마켓으로 보내지 않는다) |
| 6 | E-72, E-94, E-97, E-96 `investigation` | 신고를 내는 workspace 쪽. 사용자 요청은 CP-02(`core`)로 들어온다 | CP-24(`guard`), CP-29, CP-30(`core`) | 신고는 받는 주인의 신고 접수 함수나 계약으로 한 방향으로만 넘긴다. E-72는 `core`가 `guard`에 보내는 오탐 신고 계약이다(7.4절 규칙 2 표, ADR-015 결정 3) | CP-24, CP-29, CP-30의 신고 처리 코드는 workspace 범위 저장 코드와 그 읽기 계약을 가져오지 않는다. 신고 타입은 workspace, agent, Run 식별자 타입을 담지 않는다. E-94의 신고자 칸만 계정 식별자 타입을 담는다 |
| 7 | E-27에서 E-28로 | CP-12(`core`) | CP-12 | CP-12의 집계 패키지 하나만 공통 규칙 5의 여러 workspace 읽기 패키지를 가져온다 | E-28 타입은 workspace와 계정 식별자 타입을 담지 않는다 |
| 8 | E-37에서 E-29로 복사, 다른 workspace로 옮긴 agent | CP-15(`core`) | CP-15 | 가져오기가 생기지 않는다. 원본 workspace 문맥에서 내보내기 값을 만들고, 대상 workspace 문맥에서 새로 만든다 | 내보내기 값 타입은 workspace와 agent 식별자 타입을 담지 않는다(`data-model.md` 10.1절 규칙 4) |
| 9 | E-24, E-12의 `workspace_id` | CP-10, CP-13(`core`) | 지운 workspace(CP-04) | workspace 식별자를 값으로만 든다. 감사에서 사람을 풀 때는 E-25만 쓴다 | CP-10의 감사 조회 코드는 workspace 범위 저장 코드와 CP-04를 가져오지 않는다 |
| 10 | E-10 운영자 접근 허락 | CP-14(`core`) | workspace 범위 자산의 주인들 | CP-14 안의 허락 확인 패키지 하나만 workspace 범위 읽기 함수와 읽기 계약을 가져온다. 이 패키지가 E-10의 기한과 범위를 보고, `D-C4`를 거르고, 읽은 사실을 E-24에 남긴다 | CP-14의 다른 패키지는 workspace 범위 읽기를 직접 가져오지 않는다 |
| 11 | E-112를 계정 하나의 연결로 읽는다 | CP-02(`core`) | CP-02 | CP-02의 실시간 전달 패키지 하나만 공통 규칙 5의 여러 workspace 읽기 패키지를 가져온다. 사건마다 CP-04의 구성원 확인 함수를 부른다 | 다른 패키지는 E-112를 여러 workspace에 걸쳐 읽지 않는다 |

4번에서 구성원 확인을 CP-02에 둔 판단의 근거는 이렇다. `사실 기반 의견`: CP-02는 "workspace 문맥을 요청에 싣는 방법"을 숨긴다(`architecture.md` CP-02). 문맥을 싣는 곳에서 구성원을 보면 CP-03이 CP-04를 가져오지 않아도 된다. 이 자리는 제안이다. T-045가 다른 구성 요소에 맡기면 그 구성 요소가 CP-03과 CP-04를 함께 부르면 된다. 규칙의 요점은 CP-03이 CP-04를 가져오지 않는 것이다.

`data-model.md`가 T-044에 따로 짚은 것은 3번과 6번이다(`data-model.md` 12장). 두 줄 모두 가져오기는 workspace 쪽에서 바깥쪽으로 한 방향만 난다. 3번에서 마켓 코드(CP-29, CP-30)는 어느 workspace가 무엇을 깔았는지 모르는 채로 남는다. 6번에서 신고를 받는 운영자 코드와 마켓 코드는 신고에 담긴 것만 보고, workspace로 거슬러 읽지 않는다. `사실 기반 의견`: 10.2절 표의 "지키는 장치" 칸은 두 줄 모두 workspace 식별자를 담지 않는다고 적었다. 받는 쪽 코드가 workspace 쪽을 가져오지 못하면 그 장치를 우회할 길이 하나 준다.

10장 표에 줄이 늘면 이 표와 검사 규칙 파일에도 줄을 더한다. `의견`: 규칙 파일에 없는 여러 workspace 읽기나 workspace 밖 쓰기 쪽 가져오기는 CI에서 실패하게 한다. 그러면 표를 고치지 않고는 경계를 넘는 길을 만들 수 없다.

### 7.6 검사 방법

표준 도구로 되는 것부터 쓴다. 도구 후보는 7.7절에 있다.

1. **가져오기 규칙.** 7.3절 1~5번, 7.4절 규칙 1~10, 7.5절의 가져오기 규칙이 대상이다. CI가 `go list -deps -test -json ./...`의 출력을 검사 프로그램에 넘긴다. 검사 프로그램은 Go 표준 라이브러리만 쓰고 저장소에 둔다. 규칙 파일 하나를 읽고, 가져오기 한 줄마다 허락된 것인지 본다. 규칙 파일에는 트리와 역할과 구성 요소의 짝, 호출 허용 표, 7.4절 규칙 6의 능력 표와 키 줄, 규칙 8의 DB 계정 표, 여러 workspace 읽기와 쓰기 쪽을 가져올 수 있는 곳을 적는다. Apache 모듈은 모듈마다 `GOWORK=off`로 따로 돌린다. 같은 프로그램이 이전 SQL 파일을 글자로 읽어 7.4절 규칙 9의 `ddk.`와 `set_config` 규칙을 본다.
2. **함께 가져오기 금지.** 7.5절 표 5번처럼 두 패키지를 한 패키지가 함께 가져오면 안 되는 규칙도 같은 프로그램이 `Imports`로 본다.
3. **함수 이름 규칙.** 7.4절 규칙 6의 `net/http` 클라이언트와 로그 호출은 패키지 경로만으로 가릴 수 없다. 서버 코드도 `net/http`를 쓰기 때문이다. 서명 함수(확인 함수는 막지 않는다), 외부 키 관리 연결의 프록시와 TLS 규칙도 같다. 필드 값을 보는 규칙(`Transport` 없는 `http.Client`, `Proxy`, `InsecureSkipVerify`)은 구조체 값과 필드 대입을 본다. 7.4절 규칙 9의 `ddk.`와 `set_config`, 규칙 10의 outbox 표 이름은 문자열 리터럴을 본다. 규칙 8의 `ParseConfig` 계열에 빈 연결 문자열을 넘기는 호출도 막는다. 그래서 `golang.org/x/tools/go/analysis`로 분석기를 짜서 `go vet -vettool`로 돌린다. `사실`: `-vettool=prog`는 다른 분석 도구를 고르게 해 주고, 그 도구는 `golang.org/x/tools/go/analysis/unitchecker` 위에 짓는다(https://pkg.go.dev/cmd/go#hdr-Report_likely_mistakes_in_packages).
4. **타입 규칙.** 7.5절 표 6~8번의 "이 타입은 workspace 식별자 타입을 담지 않는다"는 같은 분석기 틀로 검사한다. 7.4절 규칙 8의 "계정 손잡이 타입을 공개 함수의 반환 값이나 공개 필드로 내지 않는다"도 같다. 검사할 타입은 규칙 파일에 이름으로 적는다. 분석기는 필드를 따라 내려가며 금지한 식별자 타입이 있는지 본다.
5. **컴파일이 지키는 자리 확인.** `internal` 규칙은 구성 요소 코드가 역할의 `internal/` 아래에 있을 때만 듣는다. 그래서 검사 프로그램은 구성 요소 패키지의 경로가 역할 트리의 `internal/` 아래인지도 본다.
6. **TypeScript.** `tsc --build`가 7.3절 7번을 지킨다. `package.json`의 의존성(7.3절 6번)은 1번의 검사 프로그램이 JSON으로 읽어 본다. `의견`: 지금 TypeScript 쪽 규칙은 둘뿐이라 도구를 따로 들이지 않는다.
7. **검사의 시험.** 규칙마다 일부러 어긴 시험 패키지를 둔다. 검사가 그 패키지에서 실패하는지 CI에서 본다. ADR-013 확인 방법 1번과 같은 방식이다.

검사는 모든 PR과 기본 브랜치 푸시에서 돈다(3.5절).

### 7.7 검사 도구 후보

도구의 라이선스는 공식 저장소의 LICENSE 파일에서 읽었다. 최근 판은 Go 도구는 Go 모듈 프록시(`proxy.golang.org`), npm 도구는 npm 레지스트리에서 읽었다. 모두 2026-12-11에 확인했다. 이 장의 도구는 모두 배포물에 들어가지 않는 개발 도구라 2.6절을 따른다.

| 도구 | 하는 일 | 도구 라이선스 | 최근 판 (날짜) | 평가 |
|---|---|---|---|---|
| `go list`, `go vet`, `internal` 규칙 (Go 도구 모음, https://github.com/golang/go) | 가져오기 그래프, 컴파일 때 막기 | `BSD-3-Clause` ([LICENSE](https://github.com/golang/go/blob/HEAD/LICENSE)) | Go 도구 모음에 들어 있다 | 받을 것이 없다. 첫 선택이다 |
| 우리가 짜는 검사 프로그램 | 7.6절 1, 2, 5, 6번 | 핵심과 같다. 제3자 코드가 없다 | 없음 | 호출 허용 표와 범위 분류를 한 규칙 파일에서 읽는다. 첫 선택이다. 짜고 고치는 품이 든다 |
| `golang.org/x/tools/go/analysis` (https://go.googlesource.com/tools) | 타입 정보로 함수 이름과 타입 규칙 검사 | `BSD-3-Clause` ([LICENSE](https://github.com/golang/tools/blob/HEAD/LICENSE)) | v0.54.0 (2026-12-09) | Go 팀이 만드는 분석기 틀이다. `go vet -vettool`로 돈다. 첫 선택이다 |
| forbidigo (https://github.com/ashanbrown/forbidigo) | 정규식으로 함수와 식별자 쓰기 막기 | `Apache-2.0` ([LICENSE](https://github.com/ashanbrown/forbidigo/blob/HEAD/LICENSE)) | v2.3.1 (2026-04-12) | 분석기를 짜기 전의 대안이다. `analyze_types`를 켜야 별칭으로 가져온 패키지를 잡는다(`사실`: README). 트리마다 다른 규칙을 거는 방법은 확인 안 됨이다 |
| depguard (https://github.com/OpenPeeDeeP/depguard) | 파일 묶음마다 가져오기 허용과 금지 목록 | `GPL-3.0` ([LICENSE](https://github.com/OpenPeeDeeP/depguard/blob/HEAD/LICENSE)) | v2.3.0 (2026-10-27) | 파일 경로 glob마다 allow와 deny 목록을 건다(`사실`: README). 호출 허용 표와 범위 분류는 모르므로 목록으로 다시 적어야 한다. 개발 도구라 2.6절 1번에 따라 쓸 수 있다 |
| golangci-lint (https://github.com/golangci/golangci-lint) | depguard와 forbidigo를 포함한 린터 묶음 | `GPL-3.0` ([LICENSE](https://github.com/golangci/golangci-lint/blob/HEAD/LICENSE)) | v2.16.0 (2026-12-09) | 개발 도구라 2.6절 1번에 따라 쓸 수 있다. 일반 린트로 고르면 위 둘을 함께 쓸 수 있다. 이 장만을 위해 들이지는 않는다 |
| go-arch-lint (https://github.com/fe3dback/go-arch-lint) | 구성 요소 사이 `mayDependOn`, 제3자 패키지 `canUse` | `MIT` ([LICENSE](https://github.com/fe3dback/go-arch-lint/blob/HEAD/LICENSE)) | v1.19.3 (2026-11-27) | 구성 요소 단위 규칙을 YAML로 적는다(`사실`: README와 `docs/syntax/README.md`의 `components`, `deps`, `mayDependOn`, `vendors`, `canUse`). 가져오기 규칙의 대부분을 적을 수 있다. 호출 허용 표를 그 YAML에 다시 적어야 한다 |
| arch-go (https://github.com/arch-go/arch-go) | 가져오기와 이름 규칙 | `MIT` ([LICENSE](https://github.com/arch-go/arch-go/blob/HEAD/LICENSE)) | v1.7.0 (2025-02-25) | 최근 12개월 안에 릴리스가 없다(3.1절 2번). 후보에서 뺀다 |
| go-cleanarch (https://github.com/roblaszczak/go-cleanarch) | 계층 규칙 | `MIT` ([LICENSE](https://github.com/roblaszczak/go-cleanarch/blob/HEAD/LICENSE)) | v1.2.1 (2021-02-18) | 5년 넘게 릴리스가 없다. 후보에서 뺀다 |
| TypeScript `tsc` (https://github.com/microsoft/TypeScript) | `composite`로 패키지 밖 파일 가져오기 막기 | `Apache-2.0` ([LICENSE.txt](https://github.com/microsoft/TypeScript/blob/HEAD/LICENSE.txt)) | 7.0.2 (2026-07-08) | 웹 UI가 TypeScript라(ADR-008) 따로 받을 것이 없다. 첫 선택이다 |
| ESLint `no-restricted-imports` (https://github.com/eslint/eslint) | 경로 패턴으로 가져오기 막기 | `MIT` ([LICENSE](https://github.com/eslint/eslint/blob/HEAD/LICENSE)) | 10.16.0 (2026-11-27) | 정적 import만 보고 동적 import는 보지 않는다(`사실`: https://github.com/eslint/eslint/blob/HEAD/docs/src/rules/no-restricted-imports.md). `web/` 안에 경로 규칙이 필요해지면 쓴다 |
| dependency-cruiser (https://github.com/sverweij/dependency-cruiser) | `from`과 `to` 경로 규칙으로 가져오기 그래프 검사 | `MIT` ([LICENSE](https://github.com/sverweij/dependency-cruiser/blob/HEAD/LICENSE)) | 18.9.1 (2026-12-08) | ESLint 규칙보다 표현이 넓다. 지금 TypeScript 쪽 규칙이 둘이라 들이지 않는다 |

추천: `go list`와 우리가 짜는 검사 프로그램, `golang.org/x/tools/go/analysis` 분석기, `tsc`의 `composite`다.

1. `사실 기반 의견`: 7.2절대로 표준 도구가 가져오기 그래프를 다 낸다. 받을 바이너리가 늘지 않아 공급망 표면이 넓어지지 않는다(3.1절 6번, 4.1절).
2. `의견`: 호출 허용 표와 데이터 범위 분류는 일반 도구의 설정 문법에 없다. 일반 도구를 쓰면 같은 표를 설정 파일에 다시 적어야 하고, 두 표가 어긋날 수 있다.
3. `사실 기반 의견`: 분석기 틀은 Go 팀이 내는 `BSD-3-Clause` 모듈이다(위 표). 검사에만 쓰므로 핵심 바이너리에 링크되지 않는다.

검사 프로그램을 짜고 고칠 사람이 없다면 go-arch-lint가 낫다. 가져오기 규칙의 대부분을 YAML로 적을 수 있고 `MIT`다. Phase 4가 일반 린트로 golangci-lint를 고른다면 depguard와 forbidigo로 함수 이름 규칙부터 시작하는 길도 있다.

### 7.8 확인 안 됨

| 항목 | 왜 못 했나 | 가리는 방법 |
|---|---|---|
| workspace 모드에서 `require` 없는 하위 모듈이 핵심 패키지를 찾는지(7.2절 4번) | 코드 실행이 이 작업에서 금지다 | SP 후보. 시험 저장소에 `go.work`를 두고 빌드해 본다. 결과와 상관없이 7.3절 2번은 `GOWORK=off`로 돌므로 규칙은 바뀌지 않는다 |
| `composite`를 켠 패키지가 상대 경로로 밖의 파일을 가져올 때 `tsc`가 실패하는지(7.3절 7번) | 문서만 읽었다 | SP 후보. 시험 패키지로 확인한다. TypeScript 7 판에서도 같은지 함께 본다 |
| 타입 규칙 분석기(7.6절 4번)를 짜는 품 | 짜 보지 않았다 | Phase 4에서 하나를 짜 보고 품을 잰다 |
| forbidigo를 트리마다 다른 규칙으로 거는 방법 | README에서 찾지 못했다 | 고를 때 golangci-lint 설정 문서로 본다 |
| pgx에서 연결 문자열 값과 `PG` 환경 변수 가운데 무엇이 앞서는지(7.4절 규칙 8) | `pgconn.ParseConfig` 문서에 앞서는 순서가 적혀 있지 않다 | 시험으로 본다. `PGPASSWORD`, `PGHOST`, `PGSSLMODE`, `PGPASSFILE`을 틀린 값으로 두고 역할을 띄운다. 파일과 설치 설정의 값으로 붙거나 시작을 멈춰야 한다. 규칙 8은 설정을 만든 뒤 칸을 직접 채우므로 결과와 상관없이 바뀌지 않는다 |

### 7.9 다른 작업에 넘기는 것 (T-047, T-050, T-053, T-056)

- **T-045 (아키텍처)에 넘긴 넷은 모두 답을 받았다.** T-050이 2026-12-11에 반영했다.
  1. CP-05가 들어가는 역할: `architecture.md` 3.1절 표, 3.2절 CP-05 본문, 4.2절 DB 줄이 여섯 역할로 맞춰졌다. 7.4절 규칙 5를 고쳤다.
  2. `engine`에서 `core`로 가는 F-610 확인: ADR-005 결정 6이 Plugin 실행 확인 요청을 두고 호출 허용 표에 넣었다. 7.4절 규칙 2 표에 넣었다.
  3. 오탐 신고(E-72): ADR-015 결정 3이 검사 요청, 설정 변경과 다른 세 번째 요청 종류로 두었다. 7.4절 규칙 2 표와 7.5절 표 6번에 넣었다.
  4. 외부 비밀 관리자 연결: OD-160과 ADR-014 결정 7이 정했다. 외부 키 관리를 고른 설치본에서 `keys`만 주소 하나에 붙는다. 설치본 접속 비밀을 읽으려고 바깥에 붙는 역할은 없다. 7.4절 규칙 6 표에 "외부 키 관리 연결" 줄을 더했다.
- **T-046 (데이터 보호)**: 역할마다 쓰는 키는 `data-protection.md` 6.6절이 정했다. 7.4절 규칙 6 표에 키 줄을 더했다.
- **T-048 (물리 스키마)이 넘긴 셋은 반영했다.** T-053이 2026-12-11에 반영했다. DB 계정과 패키지를 묶는 일(`physical-schema.md` 13장 T-050 몫 1번과 3번)은 7.4절 규칙 8에, 문맥 설정을 CP-05 하나로 좁히는 일(2번)은 규칙 9에 넣었다.
- **orchestrator (`architecture.md` 고치기)**: 판정 증표 공개 키를 받는 요청은 답을 받았다. ADR-015 결정 4와 OD-160대로 받는 쪽이 청하고, `architecture.md` CP-06에 "증표 공개 키 받기"가 들어갔다. 7.4절 규칙 6 표의 그 줄을 고쳤다(T-056).
- **T-055 통합 검사가 짚은 것**: `integration-check.md` 8장의 B-1, M-3, M-4, m-4, m-10 가운데 이 문서 몫은 T-056이 반영했다. B-1은 7.4절 규칙 2와 규칙 6 키 줄에, M-3과 m-10은 규칙 2 표에, M-4는 규칙 10에 넣었다.
- **T-056 데이터 보호 작업자(`data-protection.md` 6.6절 요청 표)는 답을 받았다.** 처음 요청 표(20개)에는 Run 키 만들기와 폐기(CP-21), 신원 취소(CP-14), 6번의 CP-10이 없었다. 원본 주인이 21번, 22번과 6번의 CP-10을 더해 22개가 됐다. `architecture.md` CP-06 표도 같은 22개를 같은 번호로 옮겼고, 시크릿 폐기의 CP-13을 뺐다(`사실`, 2026-12-11에 두 문서를 읽음). 7.4절 규칙 6 키 줄을 22개에 번호까지 맞췄다.
- **Phase 4 모듈 설계**: 트리 이름, 규칙 파일의 형식과 자리, 식별자 패키지의 자리를 정한다. CP-05의 여러 workspace 읽기 패키지의 모양과 계약 패키지를 나누는 요청 종류의 단위도 정한다. `keys` 계약 패키지를 키 종류로 나누는 단위(7.4절 규칙 6)와 루트 보호 패키지의 자리도 정한다. DEK 다시 감싸기를 청한 역할이 그 표의 주인인지 `keys`가 확인하는 방법(규칙 6)도 정한다. CP-05의 계정 패키지와 문맥 패키지의 이름과 자리(7.4절 규칙 8, 9), 계정마다 둘 자격증명 파일의 경로 규칙도 정한다. 7.5절 표 7번의 집계(E-27에서 E-28)가 어느 문맥으로 workspace 여럿을 읽는지는 `physical-schema.md` 4.3절에 없다. 그 읽기 길도 정한다. `architecture.md`의 표와 규칙 파일이 어긋나지 않게 하는 방법도 정한다.
