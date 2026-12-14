# T-058 Phase 3 다시 검사

- 상태: done
- 담당: checker-phase3-recheck (새 독립 작업자, T-055 작업자와 다른 작업자)
- 입력: `30-architecture/` 전체, `20-features/` 영역 명세 9개와 `integration/`, `00-governance/decisions.md` OD-154~OD-162, `tasks/phase3-notes.md`, `tasks/T-056-phase3-arch-fixes.md`, `tasks/T-057-phase3-spec-fixes.md`
- 산출물: `30-architecture/integration-check.md` 끝에 "## 다시 검사 (T-058)" 장을 더한다. 다른 파일은 고치지 않는다.

## 목적

T-055가 찾은 결함 15개(B-1, M-1~M-4, m-1~m-10)가 T-056과 T-057로 실제로 닫혔는지 확인한다. 고치는 동안 새로 생긴 어긋남을 찾는다. Phase 3을 닫아도 되는지 판정한다.

## 할 일

1. 결함 15개마다 닫힘, 일부 닫힘, 안 닫힘 가운데 하나로 판정한다. 근거로 파일과 줄을 든다. 처리 기록의 말이 아니라 원문을 읽어 판정한다.
2. 다음 맞물림을 원문끼리 대조한다.
   - `keys` 요청 22개: `data-protection.md` 6.6절, `architecture.md` CP-06, `dependency-policy.md` 규칙 6.
   - 기한 지우기: `data-assets.md` 6.9절, F-800 F-819 5번과 F-821 8번·10번, 각 영역 처리기. OD-162 "기한 지우기는 모두 한 길로"를 어기는 문장이 남았는지.
   - 열거 값 CHECK: `physical-schema.md`와 원천 명세 표(F-311, F-710, F-815 동작 12, F-822 동작 11, F-600 세 칸).
   - 감사 로그: F-815 MUST NOT 1과 E-24 칸, F-724, F-725. E-24 `target_refs`가 사람을 가리킬 때 평문 계정 ID가 남는지(`phase3-notes.md` 38번).
   - 설치본 가명 키와 D-77 설치본 줄: F-800, `data-model.md` E-25, `physical-schema.md`, `data-protection.md`, ADR-012, ADR-031.
   - F-815 동작 12 표의 다른 영역 `event_kind` 84행을 각 영역 명세와 대조(`phase3-notes.md` 35번).
3. 첫 구현 P0 feature가 CP에 모두 들어가는지, 자산이 모두 엔티티와 테이블에 대응하는지, SR·TH·TB가 설계에 닿는지 수를 다시 센다. T-055 숫자와 견준다.
4. 없는 ID 검사를 문서 전체에 돌린다(정규식은 `decisions.md`와 같은 것).
5. 판정: "닫는다", "고친 뒤 닫는다", "닫지 않는다" 가운데 하나. 남은 결함은 T-055와 같은 등급(blocker, major, minor)으로 적는다.

## 지켜야 할 것

- 원문을 고치지 않는다. 산출물 장 하나만 쓴다.
- 확인한 것과 추정한 것을 나눈다. 확인하지 못한 것은 "확인 안 됨"으로 적는다.
- 스크립트는 `$TMPDIR`에만 두고 표준 라이브러리만 쓴다. 웹에서 받지 않는다.
- 문체: 한국어, em-dash 쓰지 않음, 한 문장 두 줄 이하.
