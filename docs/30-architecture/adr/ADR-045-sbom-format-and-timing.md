# ADR-045 SBOM은 CycloneDX JSON으로 배포물마다 릴리스 빌드에서 만든다

- 상태: 받아들임 (2026-12-14, Phase 3 닫음, T-058)
- 작성: T-044, 2026-12-11
- 관련: TH-36, TH-37, SR-40, SR-44, F-623, ADR-042, `dependency-policy.md` 3.6절

## 맥락

SBOM은 세 군데에서 쓰인다. 첫째, 외부 프로세스 도구와 OS 패키지의 고지 묶음을 만드는 재료다(ADR-042). 둘째, 릴리스 뒤에 새 취약점이 나왔을 때 어느 배포물이 영향을 받는지 찾는 자료다. 셋째, F-600 플러그인과 마켓 영역의 F-623은 Plugin 산출물에서 SBOM을 직접 만들어 취약점과 악성 패키지 데이터에 맞춰 본다(SR-40).

SBOM 형식은 SPDX(ISO/IEC 5962:2021)와 CycloneDX(ECMA-424) 두 표준이 있다(`사실`: `research/plugins-marketplace.md`의 SBOM 형식 항목). 어느 형식으로, 무엇을 대상으로, 언제 만들지 정해야 한다.

## 결정

1. **형식**: CycloneDX JSON을 기본으로 한다. 사양 판은 만드는 도구가 함께 지원하는 판으로 고정한다. 다른 곳이 SPDX를 요구하면 같은 도구로 SPDX도 낸다.
2. **대상**: 배포물마다 하나씩 만든다. Go 바이너리, 웹 UI 번들, 컨테이너 이미지가 각각 배포물이다. 이미지 SBOM은 OS 패키지까지 담는다.
3. **도구**: Go 바이너리와 이미지는 Syft로 만든다. 웹 UI는 패키지 관리자의 `sbom` 명령(`pnpm sbom` 또는 `npm sbom`)으로 만든다.
4. **때**: 릴리스 빌드에서 만든다. SBOM을 만들지 못하면 릴리스하지 않는다.
5. **보관**: SBOM과 고지 묶음을 배포물과 함께 릴리스에 붙인다. 서명과 출처 증명은 SR-44의 일이라 Phase 5 운영 문서가 정한다.

| 도구 | 도구 라이선스 | 최근 판 (2026-12-11 확인) | 내는 형식 |
|---|---|---|---|
| Syft | `Apache-2.0` (https://github.com/anchore/syft/blob/HEAD/LICENSE) | v1.57.2 (2026-11-16) | CycloneDX, SPDX |
| `pnpm sbom` | `MIT` (https://github.com/pnpm/pnpm/blob/HEAD/LICENSE) | 12.29.0 (2026-12-10) | CycloneDX 1.5~1.7, SPDX 2.3 (`사실`: https://pnpm.io/cli/sbom) |
| `npm sbom` | `Artistic-2.0` (https://github.com/npm/cli/blob/HEAD/LICENSE) | 12.2.3 (2026-11-18) | CycloneDX, SPDX (`사실`: https://docs.npmjs.com/cli/v11/commands/npm-sbom) |

## 기각한 대안

1. **SPDX를 기본으로 하기**: ISO 표준이고 라이선스 식을 원래 SPDX 문법으로 담는다. 후보 도구는 모두 두 형식을 다 낸다. CycloneDX를 고른 이유는 취약점 판정 결과(VEX)를 같은 사양으로 표현하기 때문이다(`사실`: CycloneDX는 악용 가능성 정보를 VEX로 표현한다고 적는다, https://cyclonedx.org/capabilities/vex/). 릴리스 뒤에 "이 취약점은 우리 배포물에 영향이 없다"는 판정을 SBOM과 함께 관리하기 쉽다(`의견`). 이 차이는 크지 않으므로 SPDX가 더 나은 조건이 생기면 바꿀 수 있다.
2. **잠금 파일에서만 SBOM을 만들기**: 빌드가 필요 없어 빠르다. 그러나 이미지의 OS 패키지가 빠진다. Go는 모듈 그래프 전체를 담아 실제 바이너리보다 넓어진다(`의견`). 고지 묶음의 재료로는 배포물 기준이 맞다.
3. **요청이 있을 때만 SBOM을 만들기**: 릴리스 시간이 줄어든다. 그러나 고지 묶음을 SBOM에서 만들기로 했으므로(ADR-042) 릴리스마다 필요하다. 지난 릴리스의 SBOM을 나중에 다시 만들면 그때의 의존성과 다를 수 있다(`의견`).
4. **cyclonedx-gomod로 Go SBOM을 만들기**: Go에 맞춰 만든 도구다. 그러나 Go 전용이라 이미지에는 다른 도구가 또 필요하다(`사실`: https://github.com/CycloneDX/cyclonedx-gomod). 도구 수를 줄이려고 Syft 하나로 Go 바이너리와 이미지를 함께 본다.

## 결과

- 좋은 점: 고지 묶음과 취약점 추적이 같은 자료에서 나온다. Plugin 검사(F-623)도 같은 형식을 쓰면 도구를 함께 쓸 수 있다.
- 나쁜 점: 릴리스 빌드가 길어진다. 웹 UI SBOM은 잠금 파일 기준이라 번들보다 넓다.
- 남는 위험: Syft가 Go 바이너리에서 라이선스를 얼마나 정확히 채우는지는 확인 안 됨이다(SP 후보). 라이선스 판정은 SBOM이 아니라 ADR-043과 ADR-044의 도구가 하므로 고지 묶음의 정확도에만 영향이 있다.

## 확인 방법

1. 릴리스 빌드 산출물마다 SBOM 파일이 있는지, CycloneDX 스키마 검사를 통과하는지 본다.
2. Go 바이너리 SBOM의 모듈 목록과 `go version -m`이 보여 주는 모듈 목록을 견줘 같은지 본다.
3. 이미지 SBOM의 OS 패키지 수가 0이 아닌지, 이미지 안 패키지 관리자 기록과 맞는지 본다.
4. F-600 영역이 F-623의 SBOM 형식을 정할 때 이 ADR과 같은 형식을 쓰는지 확인한다.
