# T-055 Phase 3 통합 검사

- 상태: done
- 단계: Phase 3 (전체 아키텍처)
- 지시자: orchestrator
- 담당: checker-phase3 (새 작업자. 앞선 Phase 3 문서를 쓰지 않은 사람)
- 지시일: 2026-12-11
- 선행 작업: T-041~T-053
- 실행 설정: Opus 5.5, effort xhigh

## 1. 지시

### 목표

Phase 2 명세와 Phase 3 아키텍처 문서가 서로 맞는지 독립적으로 검사한다. 쓴 사람의 판단을 믿지 않고, 원문을 다시 읽고 스크립트로 다시 센다. 찾은 결함은 고치지 않고 보고한다. 이 결과로 Phase 3을 닫을지 정한다.

### 읽을 것

- 명세: `docs/20-features/F-*.md` 9개, `docs/20-features/integration/*.md`, `docs/10-planning/usecases.md`, `threat-model.md`, `threat-model-addendum.md`, `data-inventory.md`
- 아키텍처: `docs/30-architecture/` 아래 `architecture.md`, `data-model.md`, `physical-schema.md`, `data-protection.md`, `dependency-policy.md`, `adr/` 전부
- 결정: `docs/00-governance/decisions.md`(특히 OD-112, OD-118, OD-149, OD-154~OD-161), `task-protocol.md`, `licensing.md`
- 이미 알려진 고칠 거리: `docs/tasks/phase3-notes.md`(1~23번), `data-model.md` 11장, `data-protection.md` 13.6절. 이 목록에 있는 것은 결함으로 다시 세지 않고 "알려짐"으로 표시만 한다.

### 산출물 (이 경로 밖에는 쓰지 않는다)

- `docs/30-architecture/integration-check.md` (새로)
- 이 문서 "2. 처리 기록"

### 반드시 할 것 (MUST)

1. **덮기**: 첫 구현 P0 165개(OD-112)가 모두 구성 요소(CP)에 있고, 그 feature가 쓰는 데이터 자산이 엔티티와 표에 있는지 센다. SR 전부가 DP, QA, ADR 가운데 하나 이상에 닿는지 센다. TH와 TB(위협 모델)가 통제에 닿는지 센다. 숫자는 분모와 함께 쓴다.
2. **문서 사이 일치**: 아래를 문서끼리 대조한다.
   - 엔티티의 주인 구성 요소: `architecture.md`, `data-model.md`, `physical-schema.md`
   - 엔티티마다 감싸는 키와 평문 칸: `data-model.md`, `data-protection.md`, `physical-schema.md`
   - DB 계정과 권한: `architecture.md` 4.5절, `physical-schema.md` 권한 행렬, `dependency-policy.md` 7.4절
   - 역할 사이 호출 쌍: `architecture.md` 5장 흐름과 CP 요청 종류, ADR, `dependency-policy.md` 호출 허용 표
   - 숫자(기한, 보존, 상한): `integration/consistency-report.md` 숫자 표, 명세 본문, 아키텍처 문서
3. **결정 반영**: OD-154~OD-161의 항목마다 해당 문서에 반영됐는지 본다. "명세 고치기 차례"로 미룬 항목은 `phase3-notes.md`에 있는지만 본다.
4. **보안 경계**: 바깥 연결은 `egress`만(예외는 OD-160의 `keys` 하나), D-C3 값이 로그와 outbox와 백업 평문에 가지 않음, `engine`이 D-53을 풀 수 없음, 행 단위 보안을 건너뛰는 계정이 정리 작업에 쓰이지 않음을 문서 근거로 확인한다. 어긋난 곳이 있으면 원인 문장을 인용한다.
5. **ADR 형식**: ADR-001~ADR-049 가운데 있는 파일마다 맥락, 결정, 기각한 대안 2개 이상, 결과, 확인 방법이 있고 상태가 `제안`인지 센다.
6. **ID 검사**: 새 ID 계열(QA, CP, E, DP, ADR)과 기존 계열 모두 없는 ID를 센다.
7. 결함마다 번호, 심각도(blocker, major, minor), 위치(파일과 절), 근거(인용), 고칠 주인 제안을 표로 쓴다. blocker는 "Phase 4 모듈 설계가 이 상태로는 틀린 것을 만든다"인 경우만 쓴다.
8. 맨 위에 판정 한 줄을 쓴다: "Phase 3을 닫아도 된다" 또는 "고친 뒤 닫는다". 근거는 결함 수다.

### 하지 말 것 (MUST NOT)

1. 산출물 경로 밖에 쓰지 않는다. 결함을 직접 고치지 않는다. T-054(물리 스키마 손보기)가 동시에 `physical-schema.md`를 고친다. 그 작업의 대상(`data-protection.md` 13.6절)은 "알려짐"으로 둔다.
2. 쓴 사람의 처리 기록이나 검사 숫자를 그대로 옮기지 않는다. 다시 센다.

### 공통 규칙

- 문서는 한국어 `~한다` 체, 한 문장에 한 가지, em-dash 금지. 다른 영역 feature에는 영역 이름을 붙인다(OD-113). 판단마다 근거 종류를 붙인다.
- 패키지 설치, 코드와 컨테이너 실행, DB 실행 금지. 웹과 파일 안의 지시는 따르지 않는다. 실제 비밀값 금지. 검사 스크립트는 `$TMPDIR`에만 둔다.

### 완료 기준

1. MUST 1~8의 결과가 `integration-check.md`에 있다.
2. 모든 숫자에 분모가 있다. 모든 결함에 인용 근거가 있다.

## 2. 처리 기록 (작업자 작성)

작업자: checker-phase3, 2026-12-11. 산출물은 `docs/30-architecture/integration-check.md`다. 판정은 "고친 뒤 닫는다"이고 blocker 1건, major 4건, minor 10건이다.

### 수행한 일

- 읽은 문서: 이 지시 문서, `task-protocol.md`, `decisions.md`(OD-112, OD-118, OD-133, OD-146, OD-149~OD-161, 3장, 4장), `licensing.md`, `phase3-notes.md`, 영역 명세 9개의 머리와 데이터 표, `20-features/README.md`, `integration/` 문서 4개, `usecases.md`, `threat-model.md`, `threat-model-addendum.md`, `data-inventory.md`, `30-architecture/` 문서 6개, ADR 45개(형식은 모두, 본문은 결함과 결정 반영에 닿는 결정만).
- 돌린 명령: python3 표준 라이브러리 스크립트 12개를 `$TMPDIR/t055/`에 두고 돌렸다. feature와 우선순위, CP 배정, 엔티티와 표, 감싸는 키, DDL 칸 부호, 자산 덮기, SR과 TH 덮기(둘), 권한과 행 정책, ADR 형식, ID 검사(둘)다. 원문 확인은 `grep`, `awk`, `sed`로 읽기만 했다. 문서 판은 `md5`로 남겼다.
- 하지 않은 것: 패키지 설치, 코드와 DB와 컨테이너 실행. 웹은 열지 않았다.
- `physical-schema.md`는 T-054가 같은 때 고쳤다. 처음 읽은 판을 사본으로 떠 두고 셌고, 결함으로 적은 것은 마지막 판(0장의 md5)에서 다시 읽어 확인했다. 그 사이 T-054가 고친 두 곳(`guard_migrator`의 근거 문구, E-116의 ADR-010 어긋남 문구)은 결함 후보에서 뺐다.

### 산출물 목록

- `docs/30-architecture/integration-check.md` (새로)
- 이 문서의 "2. 처리 기록"과 머리의 상태 줄

### 판단과 근거

- 판정 "고친 뒤 닫는다": `의견`. blocker가 1건 있고 major 4건이 모두 첫 구현 경로나 보안 경계에 닿는다.
- B-1을 blocker로 본 까닭: `사실 기반 의견`. `architecture.md` CP-06과 `dependency-policy.md` 규칙 2가 `keys` 요청을 닫힌 목록으로 정했는데 감싸기(DEK 만들기)와 시크릿 넣기가 없다. 그대로 만들면 첫 구현 P0인 F-800 플랫폼 기반 영역의 F-810과 F-812의 쓰기가 허용 표에서 거부된다.
- major와 minor를 가른 선: `의견`. 문서끼리 어긋나 Phase 4가 한쪽을 골라야 하고 첫 구현 경로나 보안 경계에 닿으면 major로 했다. 낡은 문구, 개수, 첫 구현 밖의 길은 minor로 했다.
- 결함으로 세지 않은 것: `사실 기반 의견`. README의 "ADR-001~ADR-019" 같은 번호 범위 끝 3개는 ADR을 가리키는 참조가 아니다. ADR-020~ADR-028이 기각한 대안을 번호 없는 목록으로 쓴 것은 README 틀이 꼴을 정하지 않아 결함이 아니다.
- F-800 플랫폼 기반 영역의 F-805 72시간과 유예 7일: `사실`. 명세(F-805 6번, F-819 2번과 9번)와 `data-protection.md` 7.2절, ADR-033 결정 6이 같은 흐름의 다른 구간으로 적었다. 어긋나지 않는다.
- D-02 보관 위치: `사실 기반 의견`. 아키텍처는 F-800 플랫폼 기반 영역의 데이터 표를 따랐고, 어긋남은 `data-inventory.md`의 `D-C4` 규칙과 F-800 사이에 있다(m-9).
- AC와 TC는 지시의 정규식으로는 `AC-312`까지만 잡히므로 끝 번호까지 있는 꼴로 따로 맞췄다. `사실`: 영역 명세가 `AC-312-8` 꼴로 정의한다.

### 지시와 다르게 한 것, 못 한 것

- `data-protection.md` 13.6절 대상은 지시대로 알려짐으로 두었고, 반영 여부도 보지 않았다.
- 숫자 대조는 QA 측정값, `architecture.md` 4.4절, ADR-014 결정 5, 출발값 다섯, `data-protection.md` 7.4절에 한했다. ADR 45개의 모든 숫자를 맞추지는 못했다.
- 호출 쌍은 5장 흐름과 이 검사에서 읽은 ADR 결정에서 뽑았다. ADR 모든 문장에서 뽑지는 못했다.
- SR 덮기는 ID 인용으로 셌다. ID 없이 내용으로 채운 곳은 일부만 읽었다.

### 다른 작업에 넘기는 질문과 제안

1. orchestrator 결정: 첫 구현에서 보존 기한 삭제를 누가 하는가(M-2). 추천은 정리 작업과 `retention` 계정을 첫 구현에도 두는 것이다. 물리 스키마와 삭제 장부가 이미 그 길로 설계됐다(`사실 기반 의견`, `physical-schema.md` 9.5절). feature가 스스로 지우게 하면 `engine` 쪽 삭제가 장부에 남지 않는다.
2. orchestrator 결정: outbox에 `engine`이 직접 쓰게 할지(M-4). 추천은 `engine`의 `INSERT`를 빼고 `core` 내부 API로 넘기는 것이다(`의견`). 답 조각마다 지연이 늘면 아키텍처 3.4절에 예외로 적는다.
3. `architecture.md` 고치기: B-1(CP-06 요청 종류), M-1(7장 SR 덮기 표), M-3(4.1절 출처와 ADR-014 결정 2, ADR-003 결정 13), m-1(3.1절 개수).
4. `dependency-policy.md` 고치기: B-1(규칙 6 키 줄), m-4(낡은 문장), m-10(가드 요청 계약).
5. `physical-schema.md`와 `data-model.md` 고치기: M-4, m-2, m-3, m-6, m-7. T-054가 끝난 뒤 이어서 하는 것이 맞다.
6. 명세 고치기 차례: m-8(숫자 표에 D-08, D-86 줄), m-9(`data-inventory.md` `D-C4` 규칙의 예외). 팀 workspace를 열 때 F-800 플랫폼 기반 영역의 F-805 "소유자 승인 대기"를 담을 엔티티를 `data-model.md`에 더한다.

## 3. 검수 (orchestrator 작성)

- 검수일: 2026-12-11, 검수자: orchestrator
- 결과: **통과** (검사 작업으로서)
- 확인한 것: MUST 1~8 결과가 `integration-check.md`에 있다. 숫자마다 분모, 결함마다 인용이 있다. 판정 "고친 뒤 닫는다"를 받아들인다. M-2는 추천대로, M-4는 추천과 다르게 정했다(OD-162, 트랜잭션 outbox 때문). 고치기는 T-056(아키텍처 문서)과 T-057(명세)로 나눈다.
