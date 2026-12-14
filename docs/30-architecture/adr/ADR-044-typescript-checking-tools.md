# ADR-044 웹 UI 의존성은 번들 기준 라이선스 검사와 OSV-Scanner로 확인한다

- 상태: 받아들임 (2026-12-14, Phase 3 닫음, T-058)
- 작성: T-044, 2026-12-11
- 관련: TH-37, ADR-040, ADR-043, ADR-045, ADR-046, `dependency-policy.md` 3.4절

## 맥락

웹 UI는 TypeScript와 React다. 웹 UI의 JavaScript 번들은 사용자 브라우저로 내려가므로 배포로 본다(`dependency-policy.md` 1.4절 가정 2). 그래서 번들에 든 패키지는 ADR-040의 허용 목록을 따르고, 고지 파일을 함께 내야 한다.

npm 생태계는 간접 의존성이 많다. 2025-09의 Shai-Hulud 웜은 탈취한 토큰으로 500개가 넘는 패키지에 악성 코드를 넣었다(`사실`: CISA 경보 2025-09-23). 취약점뿐 아니라 악성 판도 걸러야 한다.

패키지 관리자는 아직 정해지지 않았다. `architecture.md`(T-041)도 정하지 않았다. 이 ADR은 pnpm과 npm 어느 쪽이든 쓸 수 있게 정한다.

## 결정

1. **번들 기준 라이선스 검사**: 빌드에 rollup-plugin-license를 넣어 번들에 실제로 들어간 모듈의 라이선스를 허용 목록으로 검사하고, 같은 단계에서 고지 파일을 쓴다.
2. **잠금 파일 기준 라이선스 검사**: OSV-Scanner v2의 `--licenses`를 같은 허용 목록으로 PR마다 돌린다. Go와 같은 도구, 같은 허용 목록 파일을 쓴다.
3. **취약점과 악성 패키지 확인**: OSV-Scanner v2를 잠금 파일에 PR마다, 기본 브랜치에서 하루 한 번 돌린다.
4. **레지스트리 서명 확인**: npm을 고르면 `npm audit signatures`를 PR마다 돌린다. pnpm에서 같은 확인을 하는 방법은 확인 안 됨이다(SP 후보).
5. **대체 경로**: rollup-plugin-license가 Vite 8(Rolldown)에서 돌지 않으면 `pnpm licenses list --prod --json`(또는 npm의 같은 목록)을 허용 목록과 대조하는 CI 단계로 바꾼다.

| 도구 | 도구 라이선스 | 최근 판 (2026-12-11 확인) |
|---|---|---|
| rollup-plugin-license | `MIT` (https://github.com/mjeanroy/rollup-plugin-license/blob/HEAD/LICENSE) | 3.7.2 (2026-11-09) |
| OSV-Scanner v2 | `Apache-2.0` (https://github.com/google/osv-scanner/blob/HEAD/LICENSE) | v2.7.1 (2026-11-09) |

## 기각한 대안

1. **license-checker-rseidelsohn**: `--onlyAllow`로 허용 목록 판정을 한다(`사실`: https://github.com/RSeidelsohn/license-checker-rseidelsohn). 그러나 `node_modules` 전체를 보므로 번들에 들지 않는 개발 의존성까지 섞인다. pnpm의 `node_modules` 구조에서 맞게 도는지도 확인 안 됨이다. 번들 기준 검사가 실패할 때의 두 번째 대안으로 남긴다.
2. **license-checker (원본)**: 많이 쓰였다. 그러나 최근 판이 25.0.1(2019-01-10)이라 7년 가까이 릴리스가 없다(`사실`: npm 레지스트리).
3. **`pnpm audit`이나 `npm audit`만 쓰기**: 패키지 관리자에 들어 있어 받을 것이 없다. 그러나 Go와 다른 도구, 다른 데이터를 쓰게 된다. OSV-Scanner 하나로 Go와 npm을 함께 보면 허용 목록과 예외 설정 파일이 하나로 준다(`의견`).
4. **dependency-review-action을 주 검사로 쓰기**: PR이 더한 의존성만 보여 줘 검토가 편하다. 그러나 GitHub 의존성 그래프에 묶여 로컬과 다른 CI에서 같은 검사를 돌릴 수 없다(`의견`). 검토를 돕는 보조 도구로만 쓴다(`dependency-policy.md` 3.5절).

## 결과

- 좋은 점: 브라우저로 나가는 코드만 정확히 본다. 고지 파일이 빌드에서 함께 나오므로 빠질 일이 적다. Go와 TypeScript가 취약점 도구와 허용 목록 파일을 함께 쓴다.
- 나쁜 점: 번들 기준 검사는 빌드를 돌려야 해서 의존성을 더하는 PR마다 빌드 시간이 든다.
- 남는 위험: rollup-plugin-license가 Rolldown에서 그대로 도는지 확인 안 됨이다. OSV-Scanner의 라이선스 데이터는 deps.dev에서 오므로 틀릴 수 있다.

## 확인 방법

1. Vite 8 시험 프로젝트에 rollup-plugin-license를 넣고, 허용 목록 밖 라이선스 패키지를 import했을 때 빌드가 실패하는지, 고지 파일에 번들 모듈이 모두 적히는지 본다(SP 후보). 이 시험은 Phase 4에서 지시 문서가 설치를 허락할 때 한다.
2. 고지 파일의 모듈 목록과 `pnpm sbom --prod`의 목록을 견줘, 번들에 들었는데 고지에 없는 모듈이 0개인지 센다.
3. 알려진 취약 판을 잠금 파일에 넣은 시험 브랜치에서 OSV-Scanner가 실패하는지 본다.
