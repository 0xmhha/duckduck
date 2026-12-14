# ADR-043 Go 의존성은 go-licenses, govulncheck, OSV-Scanner로 확인한다

- 상태: 받아들임 (2026-12-14, Phase 3 닫음, T-058)
- 작성: T-044, 2026-12-11
- 관련: TH-37, SR-44, ADR-040, ADR-045, `dependency-policy.md` 3.3절

## 맥락

핵심 서버는 Go다. ADR-040은 Go 바이너리에 링크된 패키지의 라이선스를 허용 목록으로 판정하라고 정했다. 공급망 규칙(`dependency-policy.md` 4장)은 알려진 취약점과 악성 패키지를 거르라고 요구한다. 이 일을 할 도구를 정해야 한다.

도구 자체도 공급망의 일부다. 2026-03에 취약점 검사기 Trivy의 배포 경로가 뚫려 그 도구를 쓴 CI에서 비밀값이 새었다(`사실`: GHSA-69fq-xp46-6x23). 그래서 도구의 유지 상태와 받는 방법까지 함께 본다.

## 결정

1. **라이선스 검사**: go-licenses v2의 `check`를 쓴다. `main` 패키지마다, 배포하는 `GOOS`와 `GOARCH`마다 돌린다. 허용 목록은 `dependency-policy.md` 2.2절, 예외는 2.3절 검토 기록에서 만든다. 고지용 원문은 같은 도구의 `save`로 모은다.
2. **라이선스 2차 확인**: OSV-Scanner v2의 `--licenses`를 같은 허용 목록으로 돌린다. 두 결과가 다르면 사람이 LICENSE 파일을 열어 본다.
3. **취약점 확인**: govulncheck를 PR마다 소스 모드로, 릴리스마다 `-mode binary`로 돌린다. 기본 브랜치에서는 하루 한 번 돌린다.
4. **악성 패키지 확인**: OSV-Scanner v2를 `go.mod`에 돌린다. OSV의 `MAL-` 항목으로 알려진 악성 모듈을 거른다.
5. **받는 방법**: 세 도구 모두 Go 모듈이다. 개발 도구용 `go.mod`에 `tool` 지시어로 판을 고정하고, 체크섬 데이터베이스의 확인을 받는다(`dependency-policy.md` 4.2절 5번).

| 도구 | 도구 라이선스 | 최근 판 (2026-12-11 확인) |
|---|---|---|
| go-licenses v2 | `Apache-2.0` (https://github.com/google/go-licenses/blob/HEAD/LICENSE) | v2.0.1 (2025-09-08) |
| govulncheck | `BSD-3-Clause` (https://github.com/golang/vuln/blob/HEAD/LICENSE) | v1.11.0 (2026-12-10) |
| OSV-Scanner v2 | `Apache-2.0` (https://github.com/google/osv-scanner/blob/HEAD/LICENSE) | v2.7.1 (2026-11-09) |

## 기각한 대안

1. **Trivy 하나로 라이선스, 취약점, SBOM을 모두 하기**: 도구가 하나라 설정이 단순하다. 버린 이유는 둘이다. 하나는 한 도구가 뚫리면 모든 검사가 함께 무너진다는 점이다(`사실 기반 의견`: 2026-03 Trivy 사건). 다른 하나는 Trivy의 라이선스 분류가 Google 분류(Forbidden, Restricted 등)라서 2장의 허용 목록으로 다시 옮겨야 한다는 점이다(`사실`: https://trivy.dev/latest/docs/scanner/license/).
2. **OSV-Scanner의 라이선스 검사만 쓰기**: 취약점 도구와 하나로 합칠 수 있다. 그러나 라이선스 데이터를 deps.dev에서 가져오고 LICENSE 파일을 직접 읽지 않는다(`사실`: https://google.github.io/osv-scanner/usage/license-scanning/). 또 바이너리에 실제로 링크된 패키지가 아니라 모듈 그래프 전체를 본다(`의견`). 그래서 2차 확인으로만 쓴다.
3. **lichen**: Go 바이너리의 빌드 정보를 읽어 라이선스를 본다. 그러나 최근 판이 v0.1.7(2022-05-04)이라 4년 넘게 릴리스가 없다(`사실`: Go 모듈 프록시).
4. **grant**: SBOM 하나로 Go, npm, 이미지를 함께 본다. 그러나 SBOM의 라이선스 필드에 기대고 아직 0.x 판이다(`사실`: v0.8.0, https://github.com/anchore/grant). go-licenses가 멈추면 바꿀 후보로 남긴다.

## 결과

- 좋은 점: 라이선스는 LICENSE 파일을 직접 읽는 도구로, 취약점은 Go 팀의 호출 경로 분석으로 본다. 악성 패키지 데이터도 함께 걸린다. 세 도구 모두 Go 모듈이라 받는 방법이 하나다.
- 나쁜 점: 도구가 셋이다. go-licenses는 Google 공식 지원 제품이 아니라고 README에 적혀 있다.
- 남는 위험: go-licenses의 최근 릴리스는 2025-09다. 1년 넘게 릴리스가 없으면 grant로 바꾸는 것을 다시 검토한다. govulncheck는 reflect로 부르는 함수를 보지 못한다(`사실`: https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck).

## 확인 방법

1. 허용 목록 밖 라이선스를 가진 시험 의존성을 넣은 브랜치에서 go-licenses `check`가 실패하는지 본다.
2. 알려진 취약 판(취약 함수를 실제로 부르는 시험 코드)을 넣은 브랜치에서 govulncheck가 실패하는지 본다.
3. OSV에 `MAL-` 항목이 있는 모듈 경로(예: GO-2025-3451의 모듈)를 `go.mod`에만 적은 시험 파일에 OSV-Scanner를 돌려 알림이 나오는지 본다. 이 시험은 모듈을 내려받거나 빌드하지 않는다.
4. go-licenses와 OSV-Scanner의 라이선스 판정이 다른 패키지 수를 릴리스마다 센다.
