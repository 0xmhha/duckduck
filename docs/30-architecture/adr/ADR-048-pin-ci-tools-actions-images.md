# ADR-048 CI의 Action, 도구, 이미지는 커밋 SHA, 체크섬, digest로 고정한다

- 상태: 받아들임 (2026-12-14, Phase 3 닫음, T-058)
- 작성: T-044, 2026-12-11
- 관련: TH-37, SR-44, OD-83, F-540, F-612, ADR-043, `dependency-policy.md` 4.4절

## 맥락

CI는 배포 키와 비밀값에 닿을 수 있다(TH-37). 2026-03에 `aquasecurity/trivy-action`의 판 태그 대부분이 악성 커밋으로 강제로 옮겨졌다. 판 태그로 이 Action을 쓴 CI에서 비밀값을 훔치는 코드가 돌았다(`사실`: GHSA-69fq-xp46-6x23). 같은 공격에서 Trivy 0.69.4 바이너리와 Docker Hub의 0.69.5, 0.69.6 이미지도 악성이었다(`사실`: 같은 공지, https://osv.dev/vulnerability/GHSA-69fq-xp46-6x23).

판 태그와 이미지 태그는 게시자가 옮길 수 있다. 커밋 SHA와 이미지 digest는 내용의 해시라 옮길 수 없다(`사실 기반 의견`: Git 커밋 ID와 OCI digest는 내용에서 계산한다).

## 결정

1. **GitHub Actions**: `uses:`는 전체 커밋 SHA로 적고, 옆 주석에 판 이름을 적는다. 저장소 설정에서 "Require actions to be pinned to a full-length commit SHA" 정책을 켠다(`사실`: https://github.blog/changelog/2025-08-15-github-actions-policy-now-supports-blocking-and-sha-pinning-actions/).
2. **workflow 잠금 파일**: `.github/workflows/actions.lock`을 함께 쓰고 "Require lockfile" 정책을 켠다. 잠금 파일은 Action의 간접 의존성 커밋까지 기록한다(`사실`: https://github.blog/changelog/2026-10-28-github-actions-workflow-lockfiles-are-generally-available/).
3. **도구 바이너리**: Go 도구는 개발 도구용 `go.mod`의 `tool` 지시어로 받아 체크섬 데이터베이스의 확인을 받는다. Go로 받을 수 없는 도구는 판을 고정하고, 릴리스의 체크섬 파일로 SHA-256을 확인한다. 공급자가 서명이나 출처 증명을 내면 그것도 확인한다.
4. **이미지**: CI와 배포물이 쓰는 모든 이미지는 `@sha256:` digest로 적는다. Plugin 이미지는 이미 F-500 샌드박스 영역의 F-540과 F-600 플러그인과 마켓 영역의 F-612가 digest로 고정한다.
5. **workflow 검사**: zizmor를 PR마다 돌려 고정하지 않은 Action과 비밀값이 새는 설정을 찾는다.
6. **외부 기여 빌드**: 포크에서 온 PR의 빌드에는 비밀값을 주지 않는다. 운영 절차는 SR-44에 따라 Phase 5가 정한다(OD-83).

## 기각한 대안

1. **판 태그(`@v4`)로 참조하기**: 판 올리기가 쉽고 읽기 좋다. Trivy 사건이 정확히 이 방식을 노렸다(`사실`: GHSA-69fq-xp46-6x23). 버렸다.
2. **게시자의 변경 불가 릴리스(immutable releases)에 기대기**: Trivy 사건에서 변경 불가로 만든 판 하나만 피해를 입지 않았다(`사실`: https://www.aquasec.com/blog/trivy-supply-chain-attack-what-you-need-to-know/). 그러나 이 설정은 게시자가 켜는 것이라 우리가 강제할 수 없다(`의견`).
3. **필요한 Action과 도구를 모두 직접 포크해 빌드하기**: 받는 코드를 완전히 통제한다. 그러나 포크마다 보안 수정을 따라가야 해서 관리 부담이 크다(`의견`). 꼭 필요한 Action이 고정할 수 없는 방식으로 배포될 때만 쓴다.
4. **workflow 잠금 파일만 쓰고 SHA 고정은 하지 않기**: 설정이 하나로 준다. 그러나 이 기능은 2026-10-28에 정식이 되어 두 달이 안 됐다(`사실`: 같은 변경 기록). 검증된 SHA 고정을 기본으로 두고 잠금 파일을 더한다(`의견`).

## 결과

- 좋은 점: Action, 도구, 이미지의 태그를 옮기는 공격이 CI에 닿지 않는다.
- 나쁜 점: 판을 올릴 때 SHA와 digest를 함께 바꿔야 한다. 판 올리기 봇이 없으면 손이 많이 간다.
- 남는 위험: 이미 악성인 커밋을 SHA로 고정하면 막지 못한다. 그래서 Action과 이미지의 판을 올릴 때도 새 판 유예(ADR-046)를 같은 기간으로 둔다.

## 확인 방법

1. zizmor가 PR마다 고정하지 않은 Action 0건을 보고하는지 본다.
2. 저장소 설정에서 SHA 고정 정책과 잠금 파일 정책이 켜져 있는지 릴리스 점검표로 확인한다.
3. workflow, Dockerfile, 배포 설정에서 이미지 참조를 모두 뽑아 `@sha256:`이 없는 참조가 0개인지 센다.
4. 판 태그로 Action을 적은 시험 브랜치에서 workflow가 시작 단계에서 실패하는지 본다.
