# DuckDuck PostgreSQL 물리 스키마

- 상태: Phase 3 완료 (2026-12-14, T-058 검수 통과, ADR-025~ADR-028 받아들임). OD-168 실전 마이그레이션 보정 4건과 OD-163~OD-172 방향 보정 반영 기준은 product-architecture.md와 decisions.md 2.5절을 따른다.
- 작성: T-048, 2026-12-11. 고침: T-054(`data-protection.md` 13.6절 반영)
- 입력: `data-model.md`(엔티티 119개, 조회 30개), `architecture.md` 3.4절과 4.5절, ADR-002, ADR-003, ADR-008, ADR-009, ADR-010, ADR-012, ADR-015, ADR-016, `data-protection.md`(T-046 판) 6장~8장, OD-154~OD-160
- 결정 기록: ADR-025~ADR-028

---

## 1. 이 문서가 하는 일

`data-model.md`의 논리 모델을 PostgreSQL 표로 옮긴다. 표마다 칸, 타입, 제약, 색인, 행 정책, 권한을 적는다. 아키텍처 결정(ADR-002, ADR-003, ADR-008~ADR-010, ADR-012, ADR-015, ADR-016)과 `data-protection.md`의 키와 평문 규칙을 DDL로 구체화한다.

이 문서에 없는 것은 셋이다.

1. 키 저장 공간이다. E-17~E-20과 E-116은 `keys`의 키 저장 공간에 두고 PostgreSQL 밖이다(`data-model.md` 3.7절 규칙 5). 영역 셋, 기록 꼴, 백업 자리는 `data-protection.md` 6.14절이 정했다. 저장 매체만 Phase 4가 정한다.
2. 구성 요소끼리의 의존 규칙이다. 어느 Go 패키지가 어느 DB 계정을 쥐는지는 `dependency-policy.md` 7.4절 규칙 8과 9가 정했다(T-053). 이 문서는 13장에서 넘겼다.
3. 실제 비밀번호와 호스트 주소다. 예시는 자리표시자만 쓴다.

읽는 순서는 이렇다. 2장이 판, 3장이 모든 표에 걸리는 규칙, 4장이 역할과 문맥과 행 정책 틀이다. 5장과 6장이 표마다의 DDL이다. 7장~10장이 운영 표, 색인, 파티션과 보존, 권한 표다. 11장이 덮기 점검의 숫자다.

---

## 2. PostgreSQL 판

### 2.1 고른 판

PostgreSQL 18을 기준 판으로 한다(ADR-028).

- `사실`: 지원 중인 주 판은 15, 16, 17, 18, 19다. 18의 최신 부 판은 18.7이고 지원 종료는 2030-11-14다. 19.0은 2026-11-19에 나왔다(https://www.postgresql.org/support/versioning/, 2026-12-11에 읽음).
- `사실`: 프로젝트는 주 판마다 처음 낸 날부터 5년을 지원한다(같은 쪽).
- `의견`: 19는 나온 지 3주라 부 판 수정이 아직 쌓이지 않았다. 18은 지원 기간이 4년 가까이 남았다. 그래서 18을 고른다.

### 2.2 판에 기대는 기능

이 문서가 쓰는 기능 가운데 오래된 판에 없는 것은 셋이다. 18에만 있는 기능은 쓰지 않는다.

| 기능 | 쓰는 곳 | 필요한 판 | 근거 |
|---|---|---|---|
| `MAINTAIN` 권한 | 보존 계정이 지운 뒤 `VACUUM`을 부른다(9.5절) | 17 이상 | `사실`: 16 문서의 권한 목록에 없고 17 문서에 있다(https://www.postgresql.org/docs/16/ddl-priv.html, https://www.postgresql.org/docs/17/ddl-priv.html) |
| `ON DELETE SET NULL (칸)` | 복합 참조에서 참조 칸만 비운다(3.3절) | 15 이상 | `사실`: 14 문서의 참조 동작에 칸 목록이 없고 15 문서에 있다(https://www.postgresql.org/docs/14/sql-createtable.html, https://www.postgresql.org/docs/15/sql-createtable.html) |
| `UNIQUE NULLS NOT DISTINCT` | E-60 한도 계수기의 고유 제약 | 15 이상 | `사실`: 같은 두 쪽 |

`uuidv7()`은 18에만 있다. 이 문서는 쓰지 않는다. ADR-020이 식별자에 시각을 담지 않기로 했기 때문이다(`사실`: 17 문서의 UUID 함수에 `uuidv7`이 없고 18 문서에 있다. https://www.postgresql.org/docs/17/functions-uuid.html, https://www.postgresql.org/docs/18/functions-uuid.html). 식별자는 `gen_random_uuid()`로 만든다. 18 문서는 이 함수를 "Generates a version 4 (random) UUID"로 적었다(`사실`).

### 2.3 판을 올릴 때

`사실 기반 의견`: 판에 기대는 기능의 하한이 17이다. 그래서 17 아래로는 내리지 못한다. 19로 올릴 때는 12장의 확인 방법을 다시 돌린다. 행 정책, 파티션, 권한의 동작이 판마다 달라질 수 있기 때문이다.

---

## 3. 공통 규칙

### 3.1 이름

1. 표와 칸 이름은 영어 소문자와 밑줄로 쓴다. 표 이름은 엔티티 이름을 옮긴 단수형이다.
2. 스키마는 범위와 쓰는 역할을 따라 나눈다(4.1절).
3. 제약 이름은 `표_pk`, `표_ukN`, `표_fkN`, `표_ckN`이다. 색인 이름은 `표_ixN`이다.
4. 엔티티의 속성 이름은 `data-model.md` 5장 그대로 쓴다. 물리에서 더한 칸은 표 머리 줄이나 칸 주석에 "물리에서 더했다"로 적는다.

### 3.2 타입

| 논리 타입(2.1절) | PostgreSQL 타입 | 비고 |
|---|---|---|
| `식별자`, `참조` | `uuid` | 값은 `gen_random_uuid()`로 만든다(ADR-020) |
| `참조`의 목록 | `uuid[]` | 평문 찾기 칸일 때만 쓴다. GIN 색인을 건다 |
| `해시` | `bytea` | SHA-256과 HMAC-SHA-256은 32바이트다. 칸마다 길이 검사를 단다 |
| `시각` | `timestamptz` | |
| `정수` | `bigint` | 키 판 번호만 `integer`다 |
| `수`, `금액` | `numeric` | 금액은 본문 안에만 있다 |
| `참거짓` | `boolean` | |
| `기간` | `interval` | |
| `열거` | `text`와 `CHECK` | 코드는 영어 소문자다(3.6절) |
| `문자열`, `긴 글` | `text` | 감싸는 표에서는 본문에만 있다 |
| `구조`, `목록` | `jsonb` | 감싸는 표에서는 본문에만 있다 |
| `파일` | `text` | 파일 저장 디렉터리의 열쇠다. 앞자리가 `workspace_id`다(ADR-016 결정 4) |
| 비밀 값 | `bytea` | 본문에만 있다 |

### 3.3 기본 키와 테넌트를 지키는 참조

1. workspace, agent, Run 범위 표의 기본 키는 `(workspace_id, id)`다. ADR-016 결정 13이 색인을 `workspace_id`로 시작하라고 했기 때문이다(`사실`). E-05만 `(id)`이고, 그 `id`가 곧 `workspace_id`다.
2. 같은 workspace 안 표끼리의 참조는 `(workspace_id, 참조 칸)`을 부모의 `(workspace_id, id)`에 건다. 그러면 다른 workspace의 행을 가리키는 참조를 DB가 거부한다(`사실 기반 의견`: `data-model.md` 3.2절 규칙 2는 두 쪽의 `workspace_id`가 같아야 한다고 적었다).
3. 참조 제약은 범위의 부모(`workspace_id`, `agent_id`, `run_id`, `account_id`)와 아래 경우에만 건다.
   - 같은 workspace 안에서 부모가 자식보다 오래 사는 참조(예: E-57에서 E-56).
   - 지우지 않는 플랫폼 판을 가리키는 참조(예: E-30에서 E-39).
4. 범위가 다른 참조(workspace에서 계정, 마켓 운영, 설치본으로)에는 참조 제약을 걸지 않는다. 지우는 때가 서로 달라서 제약이 지우기를 막거나 함께 지우게 만든다(`사실 기반 의견`: `data-model.md` 3.2절 규칙 3, 4와 11장 7번, 13번).
5. 지우기 동작의 기본은 `NO ACTION`이다. CP-13이 자식부터 지우고 줄마다 삭제 장부(E-115)를 남겨야 하기 때문이다(`사실 기반 의견`: ADR-033 결정 3). 자식이 부모보다 오래 남는 선택 참조만 `ON DELETE SET NULL (칸)`이다. 계정 범위 표는 계정과 함께 사라지므로 `CASCADE`다(F-800 플랫폼 기반 영역의 F-820).
6. 참조 제약 검사는 행 정책을 거치지 않는다(`사실`: "Referential integrity checks, such as unique or primary key constraints and foreign key references, always bypass row security", https://www.postgresql.org/docs/18/ddl-rowsecurity.html). 2번의 복합 참조가 있으면 이 검사로 알아낼 수 있는 것은 같은 workspace 안의 행뿐이다(`사실 기반 의견`).

### 3.4 봉투 칸과 평문 칸

감싸는 키가 있는 엔티티의 표는 평문 칸과 감싼 본문으로 나뉜다(ADR-025).

1. 봉투 칸은 셋이다. `wrapped_dek`는 레코드 DEK를 감싼 값이다. `key_version`은 감싼 키의 판이다. `body`는 평문 칸이 아닌 속성을 모두 담아 DEK로 암호화한 값이다(`data-model.md` 2.4절, DP-02).
2. 평문 칸은 `data-protection.md` 6.8절의 네 조건을 채운 칸뿐이다. DDL의 칸마다 쓰임을 주석 부호로 적었다.
3. 표 이름, 범위 종류, 범위 키, 레코드 `id`는 본문의 연관 데이터에 넣는다. `key_version`은 본문의 연관 데이터에 넣지 않고 DEK를 감쌀 때의 연관 데이터에 넣는다(`data-protection.md` 6.8절 "연관 데이터", 6.13절). 키를 바꿀 때 DEK만 다시 감싸고 본문은 다시 암호화하지 않기 때문이다(`사실`: `data-protection.md` 6.13절 "처음 판의 잘못"). 평문 범위 키를 바꿔 다른 workspace로 옮긴 행은 풀리지 않는다.
4. `C3 가능` 속성의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039). E-94는 마켓 운영 범위라 곁 값을 `market.plugin_report_c3_value`에 둔다(`data-protection.md` 6.7절).
5. 연관 데이터의 바이트 배열과 `body`, `wrapped_dek`의 바깥 꼴은 `data-protection.md` 6.13절이 정했다. 본문 안의 직렬화 꼴만 Phase 4가 정한다.

평문 칸 주석 부호는 아래와 같다.

| 부호 | 뜻 | 6.8절 조건 2와의 관계 |
|---|---|---|
| `P` | 범위 키. 행 정책이 쓴다 | 행 정책(DP-23) |
| `R` | 참조 제약 | 참조 제약 |
| `U` | 고유성 제약 | 고유성 제약 |
| `Q1`~`Q30` | `data-model.md` 8장 조회 번호 | 8장 조회의 조건이나 정렬 |
| `D` | 보존 집행이 쓴다 | 보존 집행(DP-17) |
| `G` | 레코드 등급과 출처 표지(ADR-024) | ADR-024가 평문 메타 칸으로 정했다 |
| `L` | 찾는 값 문맥의 찾기 칸(ADR-010 결정 8) | 행 정책 |
| `K` | 봉투 칸, 그리고 찾기 칸을 만든 조회 키의 판(`lookup_key_version`) | 해당 없음 |
| `N` | 감싸지 않는 표나 칸이다(`data-protection.md` 6.7절 표) | 해당 없음 |
| `O` | 만든 순서 정렬(ADR-016 결정 12) | 조건 2의 쓰임(T-052에서 더함) |
| `V` | 감사 사슬과 플랫폼 판의 해시 대조(ADR-012, ADR-016 결정 1) | 조건 2의 쓰임(T-052에서 더함) |
| `C` | 조건부 갱신의 조건(임대 세대, 한 번만 쓰기) | 조건 2의 쓰임(T-052에서 더함) |

`O`, `V`, `C`는 처음 판에서 6.8절 조건 2의 목록에 없었다. T-052가 셋을 조건 2에 더했다(`사실`: `data-protection.md` 6.8절 "더한 쓰임 셋").

### 3.5 HMAC 찾기 칸

내용에서 온 값으로 같음 조건을 걸어야 하는 칸은 키 있는 해시를 평문으로 둔다(`data-protection.md` 6.8절, 6.9절, ADR-038). 해시는 `keys`가 계산한다. 입력 앞에 칸 이름표를 붙인다.

| 표 | 칸 | 키 | 이름표 | 쓰는 곳 |
|---|---|---|---|---|
| `acct.account` | `email_lookup` | 설치본 조회 키 | `e01.email` | 로그인. 고유 제약 |
| `acct.login_credential` | `lookup_hash` | 설치본 조회 키(외부 로그인). 입력은 발급자와 주체 식별자를 길이를 앞에 붙여 잇는다. 재설정 증표는 키 없는 SHA-256(DP-11) | `e02.external_subject` | 외부 로그인과 재설정 링크. 외부 로그인 행은 부분 고유 색인 `login_credential_ux1` |
| `acct.notification_address` | `address_lookup` | 설치본 조회 키 | `e102.address` | 메신저에서 온 사건으로 계정 찾기 |
| `acct.messenger_link_code` | `code_hmac` | 설치본 조회 키 | `e104.code` | 묶기 코드 확인. 고유 제약 |
| `app.processed_event` | `event_key_lookup` | workspace 조회 키 | `e53.event_key` | 조회 4번. 고유 제약 |
| `app.idempotency_record` | `args_hash` | workspace 조회 키 | `e59.args_hash` | 조회 5번. 고유 제약 |
| `app.approved_recipient` | `recipient_lookup` | workspace 조회 키 | `e63.recipient` | 조회 6번. 고유 제약 |
| `app.site_grant` | `host_lookup`, `recipient_lookup`, `tool_lookup` | workspace 조회 키 | `e66.host`, `e66.recipient`, `e66.tool` | 조회 7번. `tool_lookup`은 T-056에서 더했다 |

**찾기 칸의 판.** 위 여덟 표는 `lookup_key_version integer`를 둔다. 그 행의 찾기 칸을 만든 조회 키의 판이다. 한 행의 찾기 칸은 모두 같은 판으로 만든다(`data-protection.md` 6.15절). 부호는 `K`다.

- E-01, E-53, E-59, E-63, E-66, E-104는 찾기 칸이 늘 있다. 그래서 `NOT NULL`이다.
- E-02와 E-102는 찾기 칸이 없는 행이 있다. E-02는 외부 로그인 행만 키 있는 해시를 갖는다. E-102는 메신저 식별자에만 찾기 칸을 둔다(`data-model.md` E-102). 그런 행은 판을 비우고, 검사 제약으로 키 있는 해시와 판이 함께 있거나 함께 비게 한다.
- `사실 기반 의견`: 키 있는 해시가 없는 행에 판을 적으면, 조회 키를 바꿀 때 그 행이 옛 판 행으로 세어진다. `data-protection.md` 6.15절 7번은 옛 판 행이 0개가 되어야 옛 판을 폐기한다. 그래서 `data-protection.md` 13.6절 1번의 `NOT NULL`을 이 두 표에서는 조건부로 바꿨다.
- `사실`: `data-protection.md` 6.15절이 이 방식을 받아들였다. 7번은 판이 빈 행을 옛 판 행으로 세지 않는다(T-056).

**조회 키를 바꾸는 동안.** 절차는 `data-protection.md` 6.15절을 따른다. `keys`가 쓰는 중인 두 판의 해시를 함께 돌려주고, 둘 가운데 하나라도 맞으면 찾은 것이다. 그래서 찾는 값 문맥은 해시를 둘까지 받는다(4.3절). workspace 범위 표(E-53, E-59, E-63, E-66)는 workspace 문맥 안에서 찾으므로 찾는 값 문맥을 쓰지 않는다. 그래도 앱이 두 판의 해시를 함께 건다(`data-protection.md` 6.15절 3번, 4번). 다시 만드는 작업은 `lookup_key_version`이 옛 판인 행을 찾아 고친다.

### 3.6 열거 값 코드

평문 열거 칸에는 영어 코드 목록으로 `CHECK`를 단다. 영역 명세에 영어 코드가 있으면 그대로 쓴다(`data-model.md` 7.2절, 7.4절, 7.8절, 7.9절, E-13 `method`, E-33 `label`, E-93 `method`, E-95 `verdict`, E-96 `reason_category`, E-105 `event_kind`, E-66 `action_kind`, E-24 `event_kind`, E-28 `metric`). 없으면 이 문서가 붙였다. 붙인 코드는 아래와 같다.

| 표와 칸 | 논리 값 | 코드 |
|---|---|---|
| `app.workspace.status` | 쓰는 중, 지우는 중 | `active`, `deleting` |
| `app.memory_item.status` | 사용 중, 보류, 대체됨, 지우는 중 | `active`, `held`, `replaced`, `deleting` |
| `app.block_choice_request.status` | 기다림, 고름, 만료됨, 닫힘 | `waiting`, `chosen`, `expired`, `closed` |
| `app.site_grant.status` | 유효, 기한 지남, 거둠 | `valid`, `expired`, `revoked` |
| `app.run_checkpoint.wait_kind` | 승인, 차단 뒤 선택, 넘겨받기 | `approval`, `block_choice`, `takeover` |
| `app.limit_counter.counter_scope` | Run, 감시, agent 하루, 기간 | `run`, `watch`, `agent_day`, `period` |
| `app.notification_rate_counter.channel` | 푸시, 메신저, 메일. 비우면 앱 안 울림 | `push`, `messenger`, `mail` |
| `app.index_chunk.source_kind` | E-109, E-106 | `document`, `memory` |
| `acct.login_credential.kind` | 비밀번호, 다중 인증, 복구 코드, 외부 로그인, 재설정 링크 | `password`, `mfa`, `recovery_code`, `external_login`, `reset_link` |
| `acct.notification_address.channel` | 푸시, 메신저, 메일 | `push`, `messenger`, `mail` |
| `ops.workspace_job.kind` | Step 실행, 깨우기, 기한, 예약 확인, 알림 보내기, 정리 | `step_run`, `wakeup`, `deadline`, `schedule_check`, `notify_send`, `cleanup` |
| `ops.installation_job.kind` | 마켓 목록 받기, 회수 목록 받기, 사슬 끝 서명, 설치본 보존 집행, 계정 정리, workspace 전체 지우기 진행, 탈퇴 진행 | `market_list_fetch`, `revocation_list_fetch`, `chain_end_sign`, `installation_retention`, `account_cleanup`, `workspace_delete`, `withdrawal` |
| `ops.installation_job.context_kind` | 설치본, 계정 | `installation`, `account` |
| `ops.realtime_event.kind` | 답 조각, 알림, 승인 카드 갱신, 읽음 표시 | `answer_chunk`, `notification`, `approval_card_update`, `read_mark` |
| `inst.rating.status` | 공개, 보류 | `public`, `held` |
| `market.listing.status` | 공개, 내림 | `public`, `delisted` |
| `inst.market_connection.kind` | 공식, 사용자 지정 | `official`, `custom` |
| `inst.model_provider_terms.allowed_grade_cap` | 등급 | `D-C0`~`D-C4` |
| `market.plugin.visibility` | 공개, 비공개 | `public`, `private` |
| `market.publisher_profile.notice` | 없음, 만든 사람이 바뀌었다, 확인 중 | `none`, `owner_changed`, `under_review` |
| `market.namespace_verification.status` | 유효, 자격 끝남, 조사 중 | `valid`, `ended`, `investigating` |
| `market.revocation_record.set_by` | Publisher, P-07, 자동 | `publisher`, `market_operator`, `automatic` |
| `sandbox.installation_isolation_state.status` | 격리 있음, 격리 공간 없음 | `isolated`, `no_isolation` |
| `sandbox.installation_isolation_state.reason_code` | 런타임 없음, 격리 확인 실패, 이미지 없음 | `no_runtime`, `isolation_check_failed`, `no_image` |
| `guard.false_positive_report.status` | 접수, 처리함 | `received`, `handled` |

`app.notification_rate_counter.event_kind`는 F-700 응답과 알림 영역 F-710 표의 "코드" 칸 68개와 `unlisted_event`를 받는다(OD-162). 표가 원본이라 이 문서에 따로 옮기지 않고 E-105 DDL의 `CHECK`에만 둔다.

`사실 기반 의견`: 감싼 본문 안의 열거 값은 DB가 볼 수 없다. 그래서 `CHECK`를 달 수 없고 앱이 검사한다. 평문 열거 칸 가운데 영역 명세에 값 목록이 없는 칸은 이제 없다(12장 16번).

---

## 4. 스키마, DB 역할, 행 정책

### 4.1 논리 DB와 스키마

논리 DB는 본 DB와 가드 DB 둘이다(ADR-002 결정 2). 두 DB는 같은 클러스터에 둘 수 있다. 그때 역할 이름은 클러스터 전체에서 하나다(`사실`: "Database roles are global across a database cluster installation (and not per individual database)", https://www.postgresql.org/docs/18/database-roles.html). 그래서 DB마다 `CONNECT` 권한으로 접속을 가른다(4.2절).

| DB | 스키마 | 담는 것 | 근거 |
|---|---|---|---|
| 본 DB | `ctx` | 문맥 함수(4.3절) | 이 문서 |
| 본 DB | `acct` | 계정 범위 표 | ADR-010 결정 9 |
| 본 DB | `app` | workspace, agent, Run 범위 표 | ADR-010 결정 1, 3 |
| 본 DB | `sandbox` | CP-25 표(E-77, E-78, E-79, E-82, E-83) | ADR-016 결정 3 |
| 본 DB | `secret` | 시크릿 값(E-14, E-15, E-16) | `data-model.md` 3.7절 규칙 5 |
| 본 DB | `ops` | 운영 표(E-111, E-112, E-119) | ADR-016 결정 10 |
| 본 DB | `audit` | 감사 사건(E-24) | ADR-012 |
| 본 DB | `audit_pseudo` | 감사 가명 풀이 표(E-25) | ADR-012 결정 10, ADR-016 결정 6 |
| 본 DB | `inst` | 설치본 범위 표 | ADR-010 결정 9 |
| 본 DB | `market` | 마켓 운영 범위 표 | ADR-010 결정 9 |
| 본 DB | `platform` | 플랫폼 판(E-38, E-39, E-50, E-67, E-81) | ADR-016 결정 1 |
| 가드 DB | `ctx`, `guard` | E-69~E-76 | ADR-015 결정 2 |

`public` 스키마는 쓰지 않는다. 모든 역할에서 `public`의 권한을 거둔다.

ADR-010 결정 1은 "모든 workspace 데이터는 한 스키마를 함께 쓴다"고 했다(`사실`). 이 문서는 이 문장을 workspace마다 스키마를 나누지 않는다는 뜻으로 읽는다. 그래서 역할마다 스키마를 나누되, 모든 workspace가 같은 표를 함께 쓴다(`사실 기반 의견`: 같은 결정이 이어서 "행마다 workspace ID를 둔다"고 했다). OD-161이 이 읽기를 받아들였고 ADR-010 결정 1에 적혔다.

### 4.2 DB 역할

앱 계정은 표의 주인이 아니고 `BYPASSRLS`가 없다(ADR-010 결정 3). 표의 주인은 이전 계정이다(ADR-002 결정 3). `NOINHERIT`는 이 문서가 더했다. 앱 계정이 나중에 다른 역할의 구성원이 되어도 그 권한을 저절로 받지 않게 하려는 것이다(`의견`).

| 역할 | DB | 쥐는 곳 | 하는 일 | 근거 |
|---|---|---|---|---|
| `migrator` | 본 DB | `core`가 뜰 때 | 모든 객체의 주인. DDL과 플랫폼 판 덧붙이기만 한다 | ADR-002 결정 3, 4, ADR-016 결정 1 |
| `core` | 본 DB | `core` | CP-02~CP-04, CP-08, CP-10, CP-12~CP-18, CP-28~CP-30, CP-32~CP-35의 표 | `architecture.md` 3장 |
| `engine` | 본 DB | `engine` | CP-19~CP-22, CP-27의 표 | 같은 곳 |
| `egress` | 본 DB | `egress` | E-21, E-80 | 같은 곳 |
| `sandboxd` | 본 DB | `sandboxd` | `sandbox` 스키마와 E-81 읽기 | ADR-016 결정 3 |
| `keys` | 본 DB | `keys` | `secret` 스키마 | `data-model.md` 3.7절 규칙 5 |
| `queue_picker` | 본 DB | CP-37(`core`, `engine`) | 작업 표의 꺼내기 칸만 읽고 임대 칸만 고친다 | ADR-003 결정 2, ADR-010 결정 10 |
| `audit_writer` | 본 DB | CP-10(`core`) | E-24에 덧붙이고 사슬 끝을 읽는다. E-25에 덧붙인다 | ADR-012 결정 5, 10 |
| `pseudonym_reader` | 본 DB | CP-10(`core`) | E-25만 읽는다 | ADR-012 결정 10 |
| `retention` | 본 DB | CP-13(`core`) | 평문 칸만 읽고 지운다. 지운 뒤 `VACUUM`을 부른다 | ADR-012 결정 8, 9.5절 |
| `guard_migrator` | 가드 DB | `guard`가 뜰 때 | 가드 DB 객체의 주인 | 이 문서의 제안. OD-161이 받아들였다 |
| `guard` | 가드 DB | `guard` | E-69~E-76 | ADR-015 결정 2 |

`의견`: 가드 DB의 이전을 `core`가 하면 `core`가 가드 DB에 접속하게 된다. ADR-015는 `guard` 역할만 가드 DB에 접속한다고 했다(`사실`). 그래서 가드 DB의 이전 계정은 `guard` 프로세스가 뜰 때 쓰는 것으로 제안한다.

```sql
-- 비밀번호는 여기 적지 않는다. 설치 도구가 E-117 파일 값으로 정한다(ADR-014 결정 7).
CREATE ROLE migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE core LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE engine LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE egress LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE sandboxd LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE keys LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE queue_picker LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE audit_writer LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE pseudonym_reader LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE retention LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;
CREATE ROLE guard_migrator LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS;
CREATE ROLE guard LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE NOREPLICATION NOBYPASSRLS NOINHERIT;

-- 접속은 DB마다 가른다. <MAIN_DB>, <GUARD_DB>는 설치 때 정하는 이름이다.
REVOKE CONNECT, TEMPORARY ON DATABASE <MAIN_DB> FROM PUBLIC;
REVOKE CONNECT, TEMPORARY ON DATABASE <GUARD_DB> FROM PUBLIC;
GRANT CONNECT ON DATABASE <MAIN_DB> TO migrator, core, engine, egress, sandboxd, keys,
  queue_picker, audit_writer, pseudonym_reader, retention;
GRANT CONNECT ON DATABASE <GUARD_DB> TO guard_migrator, guard;

-- 본 DB에서 migrator로 실행한다.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA ctx AUTHORIZATION migrator;
CREATE SCHEMA acct AUTHORIZATION migrator;
CREATE SCHEMA app AUTHORIZATION migrator;
CREATE SCHEMA sandbox AUTHORIZATION migrator;
CREATE SCHEMA secret AUTHORIZATION migrator;
CREATE SCHEMA ops AUTHORIZATION migrator;
CREATE SCHEMA audit AUTHORIZATION migrator;
CREATE SCHEMA audit_pseudo AUTHORIZATION migrator;
CREATE SCHEMA inst AUTHORIZATION migrator;
CREATE SCHEMA market AUTHORIZATION migrator;
CREATE SCHEMA platform AUTHORIZATION migrator;
```

`사실`: PostgreSQL은 DB의 `CONNECT`와 `TEMPORARY`, 함수의 `EXECUTE`를 기본으로 `PUBLIC`에 준다(https://www.postgresql.org/docs/18/ddl-priv.html). 그래서 위에서 DB 권한을 거두고, 4.3절에서 함수 권한을 거둔다.

스키마 `USAGE`는 그 스키마의 표에 권한을 가진 역할에만 준다. 아래 표는 10장의 표 권한에서 뽑았다. `core`와 `retention`이 `inst`를 받는 까닭의 하나는 E-24 행 정책이 E-12를 읽기 때문이다.

| DB | 역할 | `USAGE`를 받는 스키마 |
|---|---|---|
| 본 DB | `core` | `ctx`, `acct`, `app`, `audit`, `inst`, `market`, `ops`, `platform` |
| 본 DB | `engine` | `ctx`, `app`, `ops`, `platform` |
| 본 DB | `egress` | `ctx`, `app`, `inst` |
| 본 DB | `sandboxd` | `ctx`, `platform`, `sandbox` |
| 본 DB | `keys` | `ctx`, `secret` |
| 본 DB | `queue_picker` | `ctx`, `ops` |
| 본 DB | `audit_writer` | `ctx`, `audit`, `audit_pseudo` |
| 본 DB | `pseudonym_reader` | `ctx`, `audit_pseudo` |
| 본 DB | `retention` | `ctx`, `acct`, `app`, `audit`, `audit_pseudo`, `inst`, `ops`, `sandbox` |
| 가드 DB | `guard` | `ctx`, `guard` |

### 4.3 문맥 걸기

문맥은 트랜잭션 안에서만 사는 설정 값으로 건다(ADR-010 결정 3, ADR-026). 거는 곳은 데이터 접근 계층(CP-05) 하나다.

| 설정 이름 | 값 | 거는 문맥 |
|---|---|---|
| `ddk.ctx` | `workspace`, `account`, `members`, `lookup`, `installation` | 모두 |
| `ddk.workspace_id` | workspace `id` | workspace |
| `ddk.account_id` | 계정 `id`. workspace 문맥에서는 요청한 사람이고, 작업이면 비운다 | workspace, 계정, 구성원 목록 |
| `ddk.member_workspaces` | 쉼표로 이은 workspace `id` 목록 | 구성원 목록 |
| `ddk.lookup_kind`, `ddk.lookup_hash` | 찾는 값의 종류와 16진 해시. 조회 키를 바꾸는 동안은 두 판의 해시를 쉼표로 잇는다 | 찾는 값 |
| `ddk.retention_cutoff` | 지울 기준 시각 | workspace, 설치본(보존 계정) |

`사실`: `set_config`의 세 번째 인자가 참이면 값은 그 트랜잭션에만 적용된다(https://www.postgresql.org/docs/18/functions-admin.html). `current_setting`의 둘째 인자가 참이면 설정이 없을 때 NULL을 돌려준다(같은 쪽). 한 번 건 설정이 트랜잭션 뒤에 빈 문자열로 남는지는 문서에서 확인하지 못했다. 그래서 함수마다 `nullif`로 빈 값을 NULL로 바꾼다(`의견`, 12장 2번).

```sql
CREATE FUNCTION ctx.kind() RETURNS text LANGUAGE sql STABLE AS $$
  SELECT nullif(current_setting('ddk.ctx', true), '')
$$;
CREATE FUNCTION ctx.workspace_id() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN current_setting('ddk.ctx', true) = 'workspace'
              THEN nullif(current_setting('ddk.workspace_id', true), '')::uuid END
$$;
CREATE FUNCTION ctx.account_id() RETURNS uuid LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN current_setting('ddk.ctx', true) IN ('workspace', 'account', 'members')
              THEN nullif(current_setting('ddk.account_id', true), '')::uuid END
$$;
CREATE FUNCTION ctx.member_workspaces() RETURNS uuid[] LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN current_setting('ddk.ctx', true) = 'members'
              THEN string_to_array(nullif(current_setting('ddk.member_workspaces', true), ''), ',')::uuid[] END
$$;
CREATE FUNCTION ctx.lookup(kind text) RETURNS bytea[] LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN current_setting('ddk.ctx', true) = 'lookup'
               AND current_setting('ddk.lookup_kind', true) = kind
              THEN (SELECT array_agg(decode(h, 'hex'))
                      FROM unnest(string_to_array(nullif(current_setting('ddk.lookup_hash', true), ''), ',')) AS h) END
$$;
CREATE FUNCTION ctx.retention_cutoff() RETURNS timestamptz LANGUAGE sql STABLE AS $$
  SELECT CASE WHEN current_setting('ddk.ctx', true) IN ('workspace', 'installation')
              THEN nullif(current_setting('ddk.retention_cutoff', true), '')::timestamptz END
$$;
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA ctx FROM PUBLIC;
GRANT USAGE ON SCHEMA ctx TO core, engine, egress, sandboxd, keys, queue_picker, audit_writer,
  pseudonym_reader, retention;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ctx TO core, engine, egress, sandboxd, keys, queue_picker,
  audit_writer, pseudonym_reader, retention;
```

함수는 `ddk.ctx`가 맞을 때만 값을 낸다. 그래서 다른 문맥의 값이 남아 있어도 정책이 그 값을 쓰지 않는다(`의견`). 함수는 `SECURITY DEFINER`가 아니다. 설정 값을 읽기만 하므로 주인의 권한이 필요 없다.

문맥마다 거는 순서는 아래와 같다.

```sql
-- workspace 문맥. 요청 하나, 작업 하나가 트랜잭션 하나다.
BEGIN;
SELECT set_config('ddk.ctx', 'workspace', true),
       set_config('ddk.workspace_id', '<workspace id>', true),
       set_config('ddk.account_id', '<요청한 계정 id 또는 빈 문자열>', true);
-- 질의들
COMMIT;

-- 구성원 목록 문맥. 같은 트랜잭션 안에서 E-06으로 목록을 만든다(ADR-010 결정 8).
BEGIN;
SELECT set_config('ddk.ctx', 'account', true), set_config('ddk.account_id', '<계정 id>', true);
SELECT string_agg(workspace_id::text, ',') FROM app.workspace_member
 WHERE account_id = '<계정 id>';                      -- 정책 workspace_member_own
SELECT set_config('ddk.ctx', 'members', true), set_config('ddk.member_workspaces', '<위 결과>', true);
SELECT seq, kind, body FROM ops.realtime_event
 WHERE recipient_account_id = '<계정 id>' AND seq > '<마지막 번호>' ORDER BY seq;   -- 조회 26번
COMMIT;

-- 찾는 값 문맥. 해시는 keys가 계산한다(3.5절).
BEGIN;
SELECT set_config('ddk.ctx', 'lookup', true),
       set_config('ddk.lookup_kind', 'session_access', true),
       set_config('ddk.lookup_hash', '<64자리 16진>', true);
SELECT id, account_id, current_workspace_id, expires_at FROM acct.login_session
 WHERE access_token_hash = decode('<64자리 16진>', 'hex');   -- 조회 27번
COMMIT;

-- 조회 키를 바꾸는 동안의 외부 로그인 찾기. 두 판의 HMAC을 함께 건다(data-protection.md 6.15절).
BEGIN;
SELECT set_config('ddk.ctx', 'lookup', true),
       set_config('ddk.lookup_kind', 'external_login', true),
       set_config('ddk.lookup_hash', '<새 판 64자리 16진>,<옛 판 64자리 16진>', true);
SELECT id, account_id FROM acct.login_credential
 WHERE kind = 'external_login' AND lookup_hash = ANY (ctx.lookup('external_login'));
COMMIT;
```

찾는 값의 종류는 아홉이다. `session_access`(E-03), `session_refresh`(E-113), `login_email`(E-01), `external_login`(E-02 외부 로그인), `reset_link`(E-02 재설정 링크), `messenger_address`(E-102), `messenger_link_code`(E-104), `workspace_invite`(E-07), `installation_invite`(E-08)다. ADR-010 결정 8은 OD-161을 따라 여덟 종류를 적었고, E-02를 "로그인 자격" 하나로 셌다. 이 문서는 T-054에서 E-02를 둘로 나눠 아홉이 됐다. 그 어긋남은 13장에서 넘긴다.

E-02는 한 칸 `lookup_hash`에 두 종류의 해시를 둔다. 외부 로그인 행은 설치본 조회 키의 HMAC이고, 재설정 링크 행은 증표의 키 없는 해시다(3.5절). 처음 판은 둘을 한 종류 `credential`로 찾았다. T-054에서 `external_login`과 `reset_link`로 나눴다. 한 문맥으로 다른 종류의 행을 찾지 못하게 하려는 것이다(`data-protection.md` 6.9절, 13.6절 2번, `의견`). 정책도 `kind`를 함께 건다. 외부 로그인 행에는 부분 고유 색인을 두어, 외부 로그인 식별자 하나가 계정 하나에만 이어지게 한다.

찾는 값 정책은 `칸 = ANY (ctx.lookup('종류'))` 꼴이다. 조회 키를 바꾸는 동안 두 판의 해시를 함께 걸기 위해서다(3.5절). 키 없는 증표 해시는 늘 하나만 건다.

찾은 뒤 그 행을 고쳐야 하면 같은 트랜잭션에서 계정 문맥으로 바꾼다. 예를 들어 갱신 토큰을 찾은 뒤 `used_at`을 채울 때다. 문맥을 바꾸는 일도 CP-05만 한다.

### 4.4 행 정책 틀

모든 표에 `ENABLE`과 `FORCE ROW LEVEL SECURITY`를 건다. 정책이 없는 역할은 행을 하나도 보지 못한다(`사실`: 정책이 없으면 기본은 거부다, https://www.postgresql.org/docs/18/ddl-rowsecurity.html). 정책은 표에 권한을 가진 역할에만 건다(`TO 역할`). 그래서 권한을 잘못 더 줘도 정책이 없으면 보이지 않는다(`사실 기반 의견`).

| 틀 | 표 | 정책 | 근거 |
|---|---|---|---|
| `ws` | workspace, agent, Run 범위 표. `secret`, `sandbox`, 가드 DB의 workspace 표도 같다 | `workspace_id = ctx.workspace_id()`를 읽기와 쓰기에 건다 | ADR-010 결정 3, 7, 9 |
| `workspace` | E-05 | `ws`와 같고, 구성원 목록 문맥에서 자기 workspace를 읽는다 | ADR-010 결정 8, 이 문서 |
| `member` | E-06 | `ws`와 같고, 계정 문맥에서 자기 계정의 줄을 읽는다 | ADR-010 결정 9 |
| `acct` | 계정 범위 표 | `account_id = ctx.account_id()`. 찾는 값 문맥에서 찾기 칸이 맞는 줄을 읽는다 | ADR-010 결정 8, 9 |
| `outbox` | E-112 | 쓰기는 workspace 문맥. 읽기는 받는 계정이 같고 `workspace_id`가 구성원 목록에 있는 줄 | ADR-010 결정 9 |
| `job_ws` | E-111 | `ws`와 같다. `queue_picker`는 모든 줄을 읽고 임대 칸만 고친다 | ADR-010 결정 10 |
| `job_inst` | E-119 | 설치본 문맥, 또는 계정 문맥에서 자기 계정의 작업 | ADR-003 결정 13, ADR-010 결정 8 |
| `audit` | E-24 | 9.4절과 9.6절 | ADR-010 결정 9, ADR-012 결정 5, 8 |
| `pseudo` | E-25 | `ws`와 같고, `workspace_id`가 빈 설치본 줄은 설치본 문맥에서만 보인다(OD-162). 권한으로 덧붙이기와 읽기를 가른다 | ADR-012 결정 10 |
| `inst` | 설치본, 마켓 운영 범위 표 | 읽기는 모든 행. 쓰기는 설치본 문맥에서만 | ADR-010 결정 9 |
| `inst_only` | E-12 | 읽기와 쓰기 모두 설치본 문맥에서만 | ADR-010 결정 9 |
| `ledger` | E-115 | 덧붙이기는 workspace 문맥. 읽기와 지우기는 설치본 문맥 | ADR-033, 이 문서 |
| `rating` | E-90 | 읽기는 모든 행. 쓰기는 자기 계정 또는 설치본 문맥 | 이 문서 |
| `report` | E-94, E-94의 곁 값 | 읽기와 고치기는 설치본 문맥. 신고 덧붙이기는 계정이 있는 문맥 | 이 문서 |
| `platform` | 플랫폼 판 | 읽기는 모든 행. 덧붙이기는 이전 계정만이다. 가드 DB의 E-73, E-74는 첫 판을 이전 때 `guard_migrator`가 넣고, 그 뒤 하루 한 번 받은 판을 `guard`가 덧붙인다(OD-162). 고치기와 지우기 정책이 없다 | ADR-016 결정 1, ADR-015 결정 7 |
| `guard_open` | E-72 | `guard`가 모든 행을 읽고 쓴다 | ADR-015 결정 2 |

**workspace가 아닌 표.** ADR-010 결정 9는 설치본, 마켓 운영, 플랫폼 범위를 행 정책이 아니라 표 권한으로 나눈다고 했다(`사실`). 이 문서도 그 표들에 행마다 거르는 조건을 걸지 않는다. 대신 두 가지를 더한다.

1. 정책을 `USING (true)`로 두되 권한을 받은 역할에만 건다. 권한과 정책이 둘 다 있어야 읽힌다.
2. 쓰기는 설치본 문맥을 요구한다. workspace 요청을 처리하던 코드가 실수로 설치본 표를 고치지 못하게 하려는 것이다(`의견`). workspace 쪽에서는 이 표들을 읽기만 한다(`data-model.md` 3.2절 규칙 3).

### 4.5 행 정책이 막지 못하는 것

1. **주인.** 표의 주인은 `FORCE`를 끌 수 있고 표를 지울 수 있다(`사실`: "The right to drop an object, or to alter its definition in any way, is not treated as a grantable privilege; it is inherent in the owner", https://www.postgresql.org/docs/18/sql-grant.html). `migrator`의 자격은 `core`가 뜰 때만 쓴다(ADR-002). 남는 위험이다.
2. **`TRUNCATE`.** `사실`: "Operations that apply to the whole table, such as `TRUNCATE` and `REFERENCES`, are not subject to row security"(https://www.postgresql.org/docs/18/ddl-rowsecurity.html). 그래서 어느 앱 계정에도 `TRUNCATE`를 주지 않는다.
3. **문맥 값.** 설정 값은 앱 계정이 직접 건다. 앱 프로세스를 빼앗기면 어느 workspace 문맥이든 걸 수 있다. 행 정책은 코드가 조건을 빠뜨린 실수를 막고, 빼앗긴 프로세스를 막지 못한다(`사실 기반 의견`: ADR-010의 두 겹 거르기는 CP-05와 행 정책이다).
4. **참조 검사.** 3.3절 6번이다.
5. **파티션 직접 접근.** 파티션에는 어느 앱 계정에도 읽기와 쓰기 권한을 주지 않는다. 그래서 부모를 거쳐서만 읽힌다. 부모의 정책이 파티션을 직접 읽을 때도 걸리는지는 문서에서 확인하지 못했다(12장 1번).

---

## 5. 본 DB 표

### 5.1 읽는 법

표마다 머리 줄과 DDL이 있다.

1. 범위, 주인 구성 요소와 역할, 행 정책 틀(4.4절).
2. 감싸는 키와 감싼 본문에 드는 속성이다. 평문 칸은 DDL에 있다.
3. `D-C3` 곁 값을 쓰는 속성이 있으면 적었다.
4. 영어 코드가 없어 `CHECK`를 달지 못한 열거 칸이 있으면 적었다.

DDL의 칸 주석은 3.4절의 부호다. `body` 칸의 주석은 감싼 속성 목록이다. NULL 허용은 `data-model.md`의 "필수" 칸을 따른다. 엔티티 하나가 표 하나다. E-118만 표 둘이다(3.4절 4번). 색인 주석의 `Qn`은 8장 조회 번호다. `R`은 참조 칸, `L`은 찾기 칸, `D`는 보존 집행, `V`는 사슬 대조의 색인이다.

### 5.2 계정 범위(`acct`)

#### E-01 계정: `acct.account`

- 범위: 계정. 주인: CP-03(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: E-116 계정 키. 감싼 본문 `body`에 드는 속성: `display_name`, `email`, `phone`, `language`, `timezone`, `status`, `age_check`.

```sql
CREATE TABLE acct.account (  -- E-01
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- P, U
  email_lookup bytea NOT NULL,                   -- U, L
  withdraw_started_at timestamptz,               -- D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  lookup_key_version integer NOT NULL,           -- K
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. display_name, email, phone, language, timezone, status, age_check
  CONSTRAINT account_pk PRIMARY KEY (id),
  CONSTRAINT account_uk1 UNIQUE (email_lookup),
  CONSTRAINT account_ck1 CHECK (octet_length(email_lookup) = 32)
);
ALTER TABLE acct.account ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.account FORCE ROW LEVEL SECURITY;
CREATE POLICY account_acct ON acct.account FOR ALL TO core, retention
  USING (id = ctx.account_id())
  WITH CHECK (id = ctx.account_id());
CREATE POLICY account_lookup_login_email ON acct.account FOR SELECT TO core
  USING (email_lookup = ANY (ctx.lookup('login_email')));
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.account TO core;
GRANT SELECT (id, withdraw_started_at) ON acct.account TO retention;
GRANT DELETE, MAINTAIN ON acct.account TO retention;
```

#### E-02 로그인 인증 수단: `acct.login_credential`

- 범위: 계정. 주인: CP-03(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: E-116 계정 키. 감싼 본문 `body`에 드는 속성: `secret_value`, `external_subject`, `external_issuer`.

```sql
CREATE TABLE acct.login_credential (  -- E-02
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  account_id uuid NOT NULL,                      -- P
  kind text NOT NULL,                            -- L
  expires_at timestamptz,                        -- D
  lookup_hash bytea,                             -- L
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  lookup_key_version integer,                    -- K
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. secret_value, external_subject, external_issuer
  CONSTRAINT login_credential_pk PRIMARY KEY (id),
  CONSTRAINT login_credential_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE,
  CONSTRAINT login_credential_ck1 CHECK (lookup_hash IS NULL OR octet_length(lookup_hash) = 32),
  CONSTRAINT login_credential_ck2 CHECK (kind IN ('password', 'mfa', 'recovery_code', 'external_login', 'reset_link')),
  CONSTRAINT login_credential_ck3 CHECK ((kind IN ('external_login', 'reset_link')) = (lookup_hash IS NOT NULL)),
  CONSTRAINT login_credential_ck4 CHECK ((kind = 'external_login') = (lookup_key_version IS NOT NULL))
);
ALTER TABLE acct.login_credential ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.login_credential FORCE ROW LEVEL SECURITY;
CREATE POLICY login_credential_acct ON acct.login_credential FOR ALL TO core, retention
  USING (account_id = ctx.account_id())
  WITH CHECK (account_id = ctx.account_id());
CREATE POLICY login_credential_lookup_external_login ON acct.login_credential FOR SELECT TO core
  USING (kind = 'external_login' AND lookup_hash = ANY (ctx.lookup('external_login')));
CREATE POLICY login_credential_lookup_reset_link ON acct.login_credential FOR SELECT TO core
  USING (kind = 'reset_link' AND lookup_hash = ANY (ctx.lookup('reset_link')));
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.login_credential TO core;
GRANT SELECT (id, account_id, expires_at, created_at, delete_after) ON acct.login_credential TO retention;
GRANT DELETE, MAINTAIN ON acct.login_credential TO retention;
CREATE UNIQUE INDEX login_credential_ux1 ON acct.login_credential (lookup_hash) WHERE kind = 'external_login';  -- U, L
CREATE INDEX login_credential_ix2 ON acct.login_credential (kind, lookup_hash) WHERE lookup_hash IS NOT NULL;  -- L
CREATE INDEX login_credential_ix3 ON acct.login_credential (account_id);  -- R
CREATE INDEX login_credential_ix4 ON acct.login_credential (delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-03 로그인 세션: `acct.login_session`

- 범위: 계정. 주인: CP-03(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: E-116 계정 키. 감싸는 속성은 `device_label`뿐이다. 나머지는 `data-protection.md` 6.8절 조건을 채워 평문이다.

```sql
CREATE TABLE acct.login_session (  -- E-03
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  account_id uuid NOT NULL,                      -- P
  access_token_hash bytea NOT NULL,              -- Q27, U, L
  last_seen_at timestamptz NOT NULL,             -- D
  expires_at timestamptz NOT NULL,               -- D
  current_workspace_id uuid,                     -- P
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. device_label
  CONSTRAINT login_session_pk PRIMARY KEY (id),
  CONSTRAINT login_session_uk1 UNIQUE (access_token_hash),
  CONSTRAINT login_session_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE,
  CONSTRAINT login_session_ck1 CHECK (octet_length(access_token_hash) = 32)
);
ALTER TABLE acct.login_session ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.login_session FORCE ROW LEVEL SECURITY;
CREATE POLICY login_session_acct ON acct.login_session FOR ALL TO core, retention
  USING (account_id = ctx.account_id())
  WITH CHECK (account_id = ctx.account_id());
CREATE POLICY login_session_lookup_session_access ON acct.login_session FOR SELECT TO core
  USING (access_token_hash = ANY (ctx.lookup('session_access')));
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.login_session TO core;
GRANT SELECT (id, account_id, last_seen_at, expires_at) ON acct.login_session TO retention;
GRANT DELETE, MAINTAIN ON acct.login_session TO retention;
CREATE INDEX login_session_ix1 ON acct.login_session (account_id);  -- R
```

#### E-04 재확인 증표: `acct.reauth_token`

- 범위: 계정. 주인: CP-03(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: 없음. 해시만 둔다. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE acct.reauth_token (  -- E-04
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  account_id uuid NOT NULL,                      -- P
  token_hash bytea NOT NULL,                     -- U
  session_id uuid NOT NULL,                      -- R
  workspace_id uuid,                             -- P
  bound_change jsonb NOT NULL,                   -- N
  expires_at timestamptz NOT NULL,               -- D
  used_at timestamptz,                           -- C
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT reauth_token_pk PRIMARY KEY (id),
  CONSTRAINT reauth_token_uk1 UNIQUE (token_hash),
  CONSTRAINT reauth_token_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE,
  CONSTRAINT reauth_token_fk2 FOREIGN KEY (session_id) REFERENCES acct.login_session (id) ON DELETE CASCADE,
  CONSTRAINT reauth_token_ck1 CHECK (octet_length(token_hash) = 32)
);
ALTER TABLE acct.reauth_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.reauth_token FORCE ROW LEVEL SECURITY;
CREATE POLICY reauth_token_acct ON acct.reauth_token FOR ALL TO core, retention
  USING (account_id = ctx.account_id())
  WITH CHECK (account_id = ctx.account_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.reauth_token TO core;
GRANT SELECT (id, workspace_id, account_id, expires_at, session_id) ON acct.reauth_token TO retention;
GRANT DELETE, MAINTAIN ON acct.reauth_token TO retention;
CREATE INDEX reauth_token_ix1 ON acct.reauth_token (account_id);  -- R
CREATE INDEX reauth_token_ix2 ON acct.reauth_token (session_id);  -- R
```

#### E-102 알림 받을 곳: `acct.notification_address`

- 범위: 계정. 주인: CP-32(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: E-116 계정 키. 감싼 본문 `body`에 드는 속성: `address`, `verified_at`.

```sql
CREATE TABLE acct.notification_address (  -- E-102
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  account_id uuid NOT NULL,                      -- P
  channel text NOT NULL,                         -- L
  address_lookup bytea,                          -- L
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  lookup_key_version integer,                    -- K
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. address, verified_at
  CONSTRAINT notification_address_pk PRIMARY KEY (id),
  CONSTRAINT notification_address_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE,
  CONSTRAINT notification_address_ck1 CHECK (address_lookup IS NULL OR octet_length(address_lookup) = 32),
  CONSTRAINT notification_address_ck2 CHECK (channel IN ('push', 'messenger', 'mail')),
  CONSTRAINT notification_address_ck3 CHECK ((address_lookup IS NULL) = (lookup_key_version IS NULL))
);
ALTER TABLE acct.notification_address ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.notification_address FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_address_acct ON acct.notification_address FOR ALL TO core, retention
  USING (account_id = ctx.account_id())
  WITH CHECK (account_id = ctx.account_id());
CREATE POLICY notification_address_lookup_messenger_address ON acct.notification_address FOR SELECT TO core
  USING (address_lookup = ANY (ctx.lookup('messenger_address')));
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.notification_address TO core;
GRANT SELECT (id, account_id) ON acct.notification_address TO retention;
GRANT DELETE, MAINTAIN ON acct.notification_address TO retention;
CREATE INDEX notification_address_ix1 ON acct.notification_address (address_lookup) WHERE address_lookup IS NOT NULL;  -- L
CREATE INDEX notification_address_ix2 ON acct.notification_address (account_id);  -- R
```

#### E-103 사용자 알림·화면 설정: `acct.user_preference`

- 범위: 계정. 주인: CP-32(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: E-116 계정 키. 감싼 본문 `body`에 드는 속성: `per_kind_channels`, `do_not_disturb`, `display`.

```sql
CREATE TABLE acct.user_preference (  -- E-103
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  account_id uuid NOT NULL,                      -- P
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. per_kind_channels, do_not_disturb, display
  CONSTRAINT user_preference_pk PRIMARY KEY (id),
  CONSTRAINT user_preference_uk1 UNIQUE (account_id),
  CONSTRAINT user_preference_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE
);
ALTER TABLE acct.user_preference ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.user_preference FORCE ROW LEVEL SECURITY;
CREATE POLICY user_preference_acct ON acct.user_preference FOR ALL TO core, retention
  USING (account_id = ctx.account_id())
  WITH CHECK (account_id = ctx.account_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.user_preference TO core;
GRANT SELECT (id, account_id) ON acct.user_preference TO retention;
GRANT DELETE, MAINTAIN ON acct.user_preference TO retention;
```

#### E-104 메신저 묶기 코드: `acct.messenger_link_code`

- 범위: 계정. 주인: CP-32(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: 없음. `code`는 설치본 조회 키 HMAC만 둔다. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE acct.messenger_link_code (  -- E-104
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  account_id uuid NOT NULL,                      -- P
  code_hmac bytea NOT NULL,                      -- U, L
  expires_at timestamptz NOT NULL,               -- D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  lookup_key_version integer NOT NULL,           -- K
  CONSTRAINT messenger_link_code_pk PRIMARY KEY (id),
  CONSTRAINT messenger_link_code_uk1 UNIQUE (code_hmac),
  CONSTRAINT messenger_link_code_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE,
  CONSTRAINT messenger_link_code_ck1 CHECK (octet_length(code_hmac) = 32)
);
ALTER TABLE acct.messenger_link_code ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.messenger_link_code FORCE ROW LEVEL SECURITY;
CREATE POLICY messenger_link_code_acct ON acct.messenger_link_code FOR ALL TO core, retention
  USING (account_id = ctx.account_id())
  WITH CHECK (account_id = ctx.account_id());
CREATE POLICY messenger_link_code_lookup_messenger_link_code ON acct.messenger_link_code FOR SELECT TO core
  USING (code_hmac = ANY (ctx.lookup('messenger_link_code')));
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.messenger_link_code TO core;
GRANT SELECT (id, account_id, expires_at) ON acct.messenger_link_code TO retention;
GRANT DELETE, MAINTAIN ON acct.messenger_link_code TO retention;
CREATE INDEX messenger_link_code_ix1 ON acct.messenger_link_code (account_id);  -- R
```

#### E-113 갱신 토큰: `acct.refresh_token`

- 범위: 계정. 주인: CP-03(`core`). 행 정책 틀: `acct`(4.4절).
- 감싸는 키: 없음. 해시만 둔다. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE acct.refresh_token (  -- E-113
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  account_id uuid NOT NULL,                      -- P
  session_id uuid NOT NULL,                      -- R
  token_hash bytea NOT NULL,                     -- Q28, U, L
  lineage bigint NOT NULL,                       -- C
  used_at timestamptz,                           -- Q28, C
  expires_at timestamptz NOT NULL,               -- D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT refresh_token_pk PRIMARY KEY (id),
  CONSTRAINT refresh_token_uk1 UNIQUE (token_hash),
  CONSTRAINT refresh_token_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE,
  CONSTRAINT refresh_token_fk2 FOREIGN KEY (session_id) REFERENCES acct.login_session (id) ON DELETE CASCADE,
  CONSTRAINT refresh_token_ck1 CHECK (octet_length(token_hash) = 32)
);
ALTER TABLE acct.refresh_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE acct.refresh_token FORCE ROW LEVEL SECURITY;
CREATE POLICY refresh_token_acct ON acct.refresh_token FOR ALL TO core, retention
  USING (account_id = ctx.account_id())
  WITH CHECK (account_id = ctx.account_id());
CREATE POLICY refresh_token_lookup_session_refresh ON acct.refresh_token FOR SELECT TO core
  USING (token_hash = ANY (ctx.lookup('session_refresh')));
GRANT SELECT, INSERT, UPDATE, DELETE ON acct.refresh_token TO core;
GRANT SELECT (id, account_id, expires_at, session_id) ON acct.refresh_token TO retention;
GRANT DELETE, MAINTAIN ON acct.refresh_token TO retention;
CREATE INDEX refresh_token_ix1 ON acct.refresh_token (account_id);  -- R
CREATE INDEX refresh_token_ix2 ON acct.refresh_token (session_id);  -- R
```

### 5.3 workspace 공통과 자료(`app`, core 몫)

#### E-05 workspace: `app.workspace`

- 범위: workspace. 주인: CP-04(`core`). 행 정책 틀: `workspace`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `name`, `kind`, `owner_account_id`, `caps`, `limits`, `retention_overrides`.

```sql
CREATE TABLE app.workspace (  -- E-05
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- P, U
  status text NOT NULL,                          -- D
  delete_grace_until timestamptz,                -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. name, kind, owner_account_id, caps, limits, retention_overrides
  CONSTRAINT workspace_pk PRIMARY KEY (id),
  CONSTRAINT workspace_ck1 CHECK (status IN ('active', 'deleting')),
  CONSTRAINT workspace_ck2 CHECK (grade = 'D-C1'),
  CONSTRAINT workspace_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.workspace ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.workspace FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_ws ON app.workspace FOR ALL TO core, retention
  USING (id = ctx.workspace_id())
  WITH CHECK (id = ctx.workspace_id());
CREATE POLICY workspace_members ON app.workspace FOR SELECT TO core
  USING (id = ANY (ctx.member_workspaces()));
GRANT SELECT, INSERT, UPDATE, DELETE ON app.workspace TO core;
GRANT SELECT (id, status, delete_grace_until) ON app.workspace TO retention;
GRANT DELETE, MAINTAIN ON app.workspace TO retention;
```

#### E-06 구성원: `app.workspace_member`

- 범위: workspace. 주인: CP-04(`core`). 행 정책 틀: `member`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `role`, `joined_at`.

```sql
CREATE TABLE app.workspace_member (  -- E-06
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  account_id uuid NOT NULL,                      -- Q19, U, P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. role, joined_at
  CONSTRAINT workspace_member_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_member_uk1 UNIQUE (workspace_id, account_id),
  CONSTRAINT workspace_member_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT workspace_member_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT workspace_member_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.workspace_member ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.workspace_member FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_member_ws ON app.workspace_member FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
CREATE POLICY workspace_member_own ON app.workspace_member FOR SELECT TO core
  USING (account_id = ctx.account_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.workspace_member TO core;
GRANT SELECT (id, workspace_id, account_id) ON app.workspace_member TO retention;
GRANT DELETE, MAINTAIN ON app.workspace_member TO retention;
CREATE INDEX workspace_member_ix1 ON app.workspace_member (account_id);  -- Q19
```

#### E-07 workspace 초대: `app.workspace_invite`

- 범위: workspace. 주인: CP-04(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `invitee_email`, `role`, `invited_by`.

```sql
CREATE TABLE app.workspace_invite (  -- E-07
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  expires_at timestamptz NOT NULL,               -- D
  invite_token_hash bytea NOT NULL,              -- U, L
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. invitee_email, role, invited_by
  CONSTRAINT workspace_invite_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_invite_uk1 UNIQUE (invite_token_hash),
  CONSTRAINT workspace_invite_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT workspace_invite_ck1 CHECK (octet_length(invite_token_hash) = 32),
  CONSTRAINT workspace_invite_ck2 CHECK (grade = 'D-C2'),
  CONSTRAINT workspace_invite_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.workspace_invite ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.workspace_invite FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_invite_ws ON app.workspace_invite FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
CREATE POLICY workspace_invite_lookup ON app.workspace_invite FOR ALL TO core
  USING (invite_token_hash = ANY (ctx.lookup('workspace_invite')))
  WITH CHECK (invite_token_hash = ANY (ctx.lookup('workspace_invite')));
GRANT SELECT, INSERT, UPDATE, DELETE ON app.workspace_invite TO core;
GRANT SELECT (id, workspace_id, expires_at) ON app.workspace_invite TO retention;
GRANT DELETE, MAINTAIN ON app.workspace_invite TO retention;
```

#### E-10 운영자 접근 허락: `app.operator_access_grant`

- 범위: workspace. 주인: CP-14(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `granted_by`, `operator`, `scope`.

```sql
CREATE TABLE app.operator_access_grant (  -- E-10
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  expires_at timestamptz NOT NULL,               -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. granted_by, operator, scope
  CONSTRAINT operator_access_grant_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT operator_access_grant_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT operator_access_grant_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT operator_access_grant_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.operator_access_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.operator_access_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY operator_access_grant_ws ON app.operator_access_grant FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.operator_access_grant TO core;
GRANT SELECT (id, workspace_id, expires_at) ON app.operator_access_grant TO retention;
GRANT DELETE, MAINTAIN ON app.operator_access_grant TO retention;
```

#### E-11 내보내기 묶음: `app.export_bundle`

- 범위: workspace. 주인: CP-13(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `scope`, `content`, `source_refs`.
- `D-C3` 곁 값: `content`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.export_bundle (  -- E-11
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  requested_by uuid NOT NULL,                    -- D
  download_link_expires_at timestamptz NOT NULL, -- D
  source_ref_ids uuid[] NOT NULL,                -- Q16
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. scope, content, source_refs
  CONSTRAINT export_bundle_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT export_bundle_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT export_bundle_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT export_bundle_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.export_bundle ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.export_bundle FORCE ROW LEVEL SECURITY;
CREATE POLICY export_bundle_ws ON app.export_bundle FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.export_bundle TO core;
GRANT SELECT (id, workspace_id, requested_by, download_link_expires_at, created_at, delete_after, source_ref_ids) ON app.export_bundle TO retention;
GRANT DELETE, MAINTAIN ON app.export_bundle TO retention;
CREATE INDEX export_bundle_ix1 ON app.export_bundle USING gin (source_ref_ids);  -- Q16
CREATE INDEX export_bundle_ix2 ON app.export_bundle (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-13 외부 서비스 연결: `app.external_connection`

- 범위: workspace. 주인: CP-08(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `service`, `method`, `connected_by`, `external_account`, `chosen_scopes`, `status`.

```sql
CREATE TABLE app.external_connection (  -- E-13
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. service, method, connected_by, external_account, chosen_scopes, status
  CONSTRAINT external_connection_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT external_connection_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT external_connection_ck1 CHECK (grade = 'D-C2'),
  CONSTRAINT external_connection_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.external_connection ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.external_connection FORCE ROW LEVEL SECURITY;
CREATE POLICY external_connection_ws ON app.external_connection FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.external_connection TO core;
GRANT SELECT (id, workspace_id) ON app.external_connection TO retention;
GRANT DELETE, MAINTAIN ON app.external_connection TO retention;
```

#### E-22 작업 환경: `app.work_environment`

- 범위: workspace. 주인: CP-08(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `status`.

```sql
CREATE TABLE app.work_environment (  -- E-22
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  last_used_at timestamptz NOT NULL,             -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. status
  CONSTRAINT work_environment_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT work_environment_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT work_environment_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT work_environment_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.work_environment ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.work_environment FORCE ROW LEVEL SECURITY;
CREATE POLICY work_environment_ws ON app.work_environment FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.work_environment TO core;
GRANT SELECT (id, workspace_id, last_used_at) ON app.work_environment TO retention;
GRANT DELETE, MAINTAIN ON app.work_environment TO retention;
```

#### E-23 작업 환경 보관 데이터: `app.work_environment_archive`

- 범위: workspace. 주인: CP-08(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `kept_settings`, `size_bytes`.
- `D-C3` 곁 값: `kept_settings`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.work_environment_archive (  -- E-23
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  environment_id uuid NOT NULL,                  -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. kept_settings, size_bytes
  CONSTRAINT work_environment_archive_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT work_environment_archive_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT work_environment_archive_fk2 FOREIGN KEY (workspace_id, environment_id) REFERENCES app.work_environment (workspace_id, id),
  CONSTRAINT work_environment_archive_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT work_environment_archive_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.work_environment_archive ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.work_environment_archive FORCE ROW LEVEL SECURITY;
CREATE POLICY work_environment_archive_ws ON app.work_environment_archive FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.work_environment_archive TO core;
GRANT SELECT (id, workspace_id, environment_id) ON app.work_environment_archive TO retention;
GRANT DELETE, MAINTAIN ON app.work_environment_archive TO retention;
CREATE INDEX work_environment_archive_ix1 ON app.work_environment_archive (workspace_id, environment_id);  -- R
```

#### E-27 workspace 사용 통계: `app.workspace_usage_stat`

- 범위: workspace. 주인: CP-12(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `period`, `metric`, `value`, `agent_id`, `run_id`.

```sql
CREATE TABLE app.workspace_usage_stat (  -- E-27
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. period, metric, value, agent_id, run_id
  CONSTRAINT workspace_usage_stat_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_usage_stat_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT workspace_usage_stat_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT workspace_usage_stat_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.workspace_usage_stat ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.workspace_usage_stat FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_usage_stat_ws ON app.workspace_usage_stat FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.workspace_usage_stat TO core;
GRANT SELECT (id, workspace_id, created_at, delete_after) ON app.workspace_usage_stat TO retention;
GRANT DELETE, MAINTAIN ON app.workspace_usage_stat TO retention;
CREATE INDEX workspace_usage_stat_ix1 ON app.workspace_usage_stat (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-29 agent: `app.agent`

- 범위: workspace. 주인: CP-15(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `owner_account_id`, `status`, `avatar`, `settings`, `origin`.

```sql
CREATE TABLE app.agent (  -- E-29
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  delete_requested_at timestamptz,               -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. owner_account_id, status, avatar, settings, origin
  CONSTRAINT agent_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT agent_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT agent_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT agent_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.agent ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.agent FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_ws ON app.agent FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.agent TO core;
GRANT SELECT (id, workspace_id, delete_requested_at) ON app.agent TO retention;
GRANT DELETE, MAINTAIN ON app.agent TO retention;
```

#### E-30 Assembly 스냅샷: `app.assembly_snapshot`

- 범위: agent. 주인: CP-15(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `content_hash`.

```sql
CREATE TABLE app.assembly_snapshot (  -- E-30
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  slot_table_edition uuid NOT NULL,              -- R
  made_from_working_copy uuid,                   -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. content_hash
  CONSTRAINT assembly_snapshot_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT assembly_snapshot_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT assembly_snapshot_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT assembly_snapshot_fk3 FOREIGN KEY (slot_table_edition) REFERENCES platform.slot_table_edition (id),
  CONSTRAINT assembly_snapshot_fk4 FOREIGN KEY (workspace_id, made_from_working_copy) REFERENCES app.assembly_working_copy (workspace_id, id) ON DELETE SET NULL (made_from_working_copy),
  CONSTRAINT assembly_snapshot_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT assembly_snapshot_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.assembly_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.assembly_snapshot FORCE ROW LEVEL SECURITY;
CREATE POLICY assembly_snapshot_ws ON app.assembly_snapshot FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT ON app.assembly_snapshot TO core;
GRANT SELECT (id, workspace_id, agent_id, slot_table_edition, made_from_working_copy) ON app.assembly_snapshot TO retention;
GRANT DELETE, MAINTAIN ON app.assembly_snapshot TO retention;
CREATE INDEX assembly_snapshot_ix1 ON app.assembly_snapshot (workspace_id, agent_id);  -- R
CREATE INDEX assembly_snapshot_ix2 ON app.assembly_snapshot (workspace_id, slot_table_edition);  -- R
CREATE INDEX assembly_snapshot_ix3 ON app.assembly_snapshot (workspace_id, made_from_working_copy);  -- R
```

#### E-31 Block 배치: `app.block_placement`

- 범위: agent. 주인: CP-15(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `slot`, `kind`, `priority`, `config`, `enabled`.

```sql
CREATE TABLE app.block_placement (  -- E-31
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  snapshot_id uuid NOT NULL,                     -- R, Q14
  plugin_version_id uuid NOT NULL,               -- Q14
  package_digest bytea NOT NULL,                 -- Q14
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. slot, kind, priority, config, enabled
  CONSTRAINT block_placement_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT block_placement_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT block_placement_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT block_placement_fk3 FOREIGN KEY (workspace_id, snapshot_id) REFERENCES app.assembly_snapshot (workspace_id, id),
  CONSTRAINT block_placement_ck1 CHECK (octet_length(package_digest) = 32),
  CONSTRAINT block_placement_ck2 CHECK (grade = 'D-C1'),
  CONSTRAINT block_placement_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.block_placement ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.block_placement FORCE ROW LEVEL SECURITY;
CREATE POLICY block_placement_ws ON app.block_placement FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT ON app.block_placement TO core;
GRANT SELECT (id, workspace_id, agent_id, snapshot_id) ON app.block_placement TO retention;
GRANT DELETE, MAINTAIN ON app.block_placement TO retention;
CREATE INDEX block_placement_ix1 ON app.block_placement (workspace_id, plugin_version_id);  -- Q14
CREATE INDEX block_placement_ix2 ON app.block_placement (workspace_id, package_digest);  -- Q14
CREATE INDEX block_placement_ix3 ON app.block_placement (workspace_id, agent_id);  -- R
CREATE INDEX block_placement_ix4 ON app.block_placement (workspace_id, snapshot_id);  -- R
```

#### E-32 Agent revision: `app.agent_revision`

- 범위: agent. 주인: CP-16(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `trigger_settings_edition`, `content_hash`, `created_by`, `reason`.

```sql
CREATE TABLE app.agent_revision (  -- E-32
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  number bigint NOT NULL,                        -- U
  assembly_snapshot_id uuid NOT NULL,            -- R, Q14
  brain_version_id uuid NOT NULL,                -- R
  slot_table_edition uuid NOT NULL,              -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. trigger_settings_edition, content_hash, created_by, reason
  CONSTRAINT agent_revision_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT agent_revision_uk1 UNIQUE (workspace_id, agent_id, number),
  CONSTRAINT agent_revision_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT agent_revision_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT agent_revision_fk3 FOREIGN KEY (workspace_id, assembly_snapshot_id) REFERENCES app.assembly_snapshot (workspace_id, id),
  CONSTRAINT agent_revision_fk4 FOREIGN KEY (workspace_id, brain_version_id) REFERENCES app.brain_version (workspace_id, id),
  CONSTRAINT agent_revision_fk5 FOREIGN KEY (slot_table_edition) REFERENCES platform.slot_table_edition (id),
  CONSTRAINT agent_revision_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT agent_revision_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.agent_revision ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.agent_revision FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_revision_ws ON app.agent_revision FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT ON app.agent_revision TO core;
GRANT SELECT (id, workspace_id, agent_id, assembly_snapshot_id, brain_version_id, slot_table_edition) ON app.agent_revision TO retention;
GRANT DELETE, MAINTAIN ON app.agent_revision TO retention;
CREATE INDEX agent_revision_ix1 ON app.agent_revision (workspace_id, assembly_snapshot_id);  -- Q14
CREATE INDEX agent_revision_ix2 ON app.agent_revision (workspace_id, brain_version_id);  -- R
CREATE INDEX agent_revision_ix3 ON app.agent_revision (workspace_id, slot_table_edition);  -- R
```

#### E-33 이름표: `app.revision_label`

- 범위: agent. 주인: CP-16(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `moved_at`.

```sql
CREATE TABLE app.revision_label (  -- E-33
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  label text NOT NULL,                           -- Q2, U
  revision_id uuid NOT NULL,                     -- R, Q2, Q14
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. moved_at
  CONSTRAINT revision_label_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT revision_label_uk1 UNIQUE (workspace_id, agent_id, label),
  CONSTRAINT revision_label_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT revision_label_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT revision_label_fk3 FOREIGN KEY (workspace_id, revision_id) REFERENCES app.agent_revision (workspace_id, id),
  CONSTRAINT revision_label_ck1 CHECK (label IN ('live', 'latest', 'candidate')),
  CONSTRAINT revision_label_ck2 CHECK (grade = 'D-C1'),
  CONSTRAINT revision_label_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.revision_label ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.revision_label FORCE ROW LEVEL SECURITY;
CREATE POLICY revision_label_ws ON app.revision_label FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.revision_label TO core;
GRANT SELECT (id, workspace_id, agent_id, revision_id) ON app.revision_label TO retention;
GRANT DELETE, MAINTAIN ON app.revision_label TO retention;
CREATE INDEX revision_label_ix1 ON app.revision_label (workspace_id, revision_id);  -- Q14
```

#### E-34 이름표 이동 기록: `app.revision_label_move`

- 범위: agent. 주인: CP-16(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `label`, `from_revision_id`, `to_revision_id`, `moved_by`, `reason`.

```sql
CREATE TABLE app.revision_label_move (  -- E-34
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. label, from_revision_id, to_revision_id, moved_by, reason
  CONSTRAINT revision_label_move_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT revision_label_move_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT revision_label_move_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT revision_label_move_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT revision_label_move_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.revision_label_move ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.revision_label_move FORCE ROW LEVEL SECURITY;
CREATE POLICY revision_label_move_ws ON app.revision_label_move FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT ON app.revision_label_move TO core;
GRANT SELECT (id, workspace_id, agent_id) ON app.revision_label_move TO retention;
GRANT DELETE, MAINTAIN ON app.revision_label_move TO retention;
CREATE INDEX revision_label_move_ix1 ON app.revision_label_move (workspace_id, agent_id);  -- R
```

#### E-35 조립 작업 사본: `app.assembly_working_copy`

- 범위: agent. 주인: CP-15(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `editor_account_id`, `base_revision_number`, `changes`, `checked_at`.

```sql
CREATE TABLE app.assembly_working_copy (  -- E-35
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  last_touched_at timestamptz NOT NULL,          -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. editor_account_id, base_revision_number, changes, checked_at
  CONSTRAINT assembly_working_copy_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT assembly_working_copy_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT assembly_working_copy_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT assembly_working_copy_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT assembly_working_copy_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.assembly_working_copy ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.assembly_working_copy FORCE ROW LEVEL SECURITY;
CREATE POLICY assembly_working_copy_ws ON app.assembly_working_copy FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.assembly_working_copy TO core;
GRANT SELECT (id, workspace_id, agent_id, last_touched_at) ON app.assembly_working_copy TO retention;
GRANT DELETE, MAINTAIN ON app.assembly_working_copy TO retention;
CREATE INDEX assembly_working_copy_ix1 ON app.assembly_working_copy (workspace_id, agent_id);  -- R
```

#### E-36 비교 묶음: `app.comparison_set`

- 범위: agent. 주인: CP-17(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `revision_ids`, `input_refs`, `test_run_ids`, `scores`, `user_choice`.
- `D-C3` 곁 값: `input_refs`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.comparison_set (  -- E-36
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. revision_ids, input_refs, test_run_ids, scores, user_choice
  CONSTRAINT comparison_set_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT comparison_set_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT comparison_set_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT comparison_set_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT comparison_set_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.comparison_set ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.comparison_set FORCE ROW LEVEL SECURITY;
CREATE POLICY comparison_set_ws ON app.comparison_set FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.comparison_set TO core;
GRANT SELECT (id, workspace_id, agent_id) ON app.comparison_set TO retention;
GRANT DELETE, MAINTAIN ON app.comparison_set TO retention;
CREATE INDEX comparison_set_ix1 ON app.comparison_set (workspace_id, agent_id);  -- R
```

#### E-37 workspace 템플릿: `app.workspace_template`

- 범위: workspace. 주인: CP-15(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `description`, `assembly_copy`, `brain_draft`, `needed_connections`, `sample_inputs`, `edition`.
- `D-C3` 곁 값: `brain_draft`, `sample_inputs`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.workspace_template (  -- E-37
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. description, assembly_copy, brain_draft, needed_connections, sample_inputs, edition
  CONSTRAINT workspace_template_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_template_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT workspace_template_ck1 CHECK (grade = 'D-C2'),
  CONSTRAINT workspace_template_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.workspace_template ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.workspace_template FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_template_ws ON app.workspace_template FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.workspace_template TO core;
GRANT SELECT (id, workspace_id) ON app.workspace_template TO retention;
GRANT DELETE, MAINTAIN ON app.workspace_template TO retention;
```

#### E-40 Brain version: `app.brain_version`

- 범위: agent. 주인: CP-18(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `persona`, `skills`, `policy`, `plugin_text_pins`, `author_account_id`, `previous_version_id`, `origin`, `hidden_mark`, `content_deleted_at`.

```sql
CREATE TABLE app.brain_version (  -- E-40
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  number bigint NOT NULL,                        -- U
  source_hash bytea NOT NULL,                    -- Q22
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. persona, skills, policy, plugin_text_pins, author_account_id, previous_version_id, origin, hidden_mark, content_deleted_at
  CONSTRAINT brain_version_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT brain_version_uk1 UNIQUE (workspace_id, agent_id, number),
  CONSTRAINT brain_version_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT brain_version_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT brain_version_ck1 CHECK (octet_length(source_hash) = 32),
  CONSTRAINT brain_version_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT brain_version_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.brain_version ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.brain_version FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_version_ws ON app.brain_version FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.brain_version TO core;
GRANT SELECT (id, workspace_id, agent_id) ON app.brain_version TO retention;
GRANT DELETE, MAINTAIN ON app.brain_version TO retention;
CREATE INDEX brain_version_ix1 ON app.brain_version (workspace_id, agent_id, source_hash);  -- Q22
```

#### E-41 Brain 작업 사본: `app.brain_working_copy`

- 범위: agent. 주인: CP-18(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `editor_account_id`, `draft`.

```sql
CREATE TABLE app.brain_working_copy (  -- E-41
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  base_version_id uuid NOT NULL,                 -- R
  last_touched_at timestamptz NOT NULL,          -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. editor_account_id, draft
  CONSTRAINT brain_working_copy_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT brain_working_copy_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT brain_working_copy_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT brain_working_copy_fk3 FOREIGN KEY (workspace_id, base_version_id) REFERENCES app.brain_version (workspace_id, id),
  CONSTRAINT brain_working_copy_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT brain_working_copy_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.brain_working_copy ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.brain_working_copy FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_working_copy_ws ON app.brain_working_copy FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.brain_working_copy TO core;
GRANT SELECT (id, workspace_id, agent_id, last_touched_at, created_at, delete_after, base_version_id) ON app.brain_working_copy TO retention;
GRANT DELETE, MAINTAIN ON app.brain_working_copy TO retention;
CREATE INDEX brain_working_copy_ix1 ON app.brain_working_copy (workspace_id, agent_id);  -- R
CREATE INDEX brain_working_copy_ix2 ON app.brain_working_copy (workspace_id, base_version_id);  -- R
CREATE INDEX brain_working_copy_ix3 ON app.brain_working_copy (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-42 시험용 스냅샷: `app.test_snapshot`

- 범위: agent. 주인: CP-17(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `from_working_copy_id`, `frozen_content`, `content_hash`.

```sql
CREATE TABLE app.test_snapshot (  -- E-42
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. from_working_copy_id, frozen_content, content_hash
  CONSTRAINT test_snapshot_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT test_snapshot_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT test_snapshot_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT test_snapshot_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT test_snapshot_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.test_snapshot ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.test_snapshot FORCE ROW LEVEL SECURITY;
CREATE POLICY test_snapshot_ws ON app.test_snapshot FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.test_snapshot TO core;
GRANT SELECT (id, workspace_id, agent_id, created_at, delete_after) ON app.test_snapshot TO retention;
GRANT DELETE, MAINTAIN ON app.test_snapshot TO retention;
CREATE INDEX test_snapshot_ix1 ON app.test_snapshot (workspace_id, agent_id);  -- R
CREATE INDEX test_snapshot_ix2 ON app.test_snapshot (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-43 시험 세트: `app.test_set`

- 범위: agent. 주인: CP-17(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `name`, `includes_platform_cases_edition`.

```sql
CREATE TABLE app.test_set (  -- E-43
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. name, includes_platform_cases_edition
  CONSTRAINT test_set_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT test_set_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT test_set_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT test_set_ck1 CHECK (grade = 'D-C2'),
  CONSTRAINT test_set_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.test_set ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.test_set FORCE ROW LEVEL SECURITY;
CREATE POLICY test_set_ws ON app.test_set FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.test_set TO core;
GRANT SELECT (id, workspace_id, agent_id) ON app.test_set TO retention;
GRANT DELETE, MAINTAIN ON app.test_set TO retention;
CREATE INDEX test_set_ix1 ON app.test_set (workspace_id, agent_id);  -- R
```

#### E-44 시험 사례: `app.test_case`

- 범위: agent. 주인: CP-17(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `input`, `expected`, `source_run_id`.
- `D-C3` 곁 값: `input`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.test_case (  -- E-44
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  set_id uuid NOT NULL,                          -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. input, expected, source_run_id
  CONSTRAINT test_case_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT test_case_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT test_case_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT test_case_fk3 FOREIGN KEY (workspace_id, set_id) REFERENCES app.test_set (workspace_id, id),
  CONSTRAINT test_case_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT test_case_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.test_case ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.test_case FORCE ROW LEVEL SECURITY;
CREATE POLICY test_case_ws ON app.test_case FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.test_case TO core;
GRANT SELECT (id, workspace_id, agent_id, set_id) ON app.test_case TO retention;
GRANT DELETE, MAINTAIN ON app.test_case TO retention;
CREATE INDEX test_case_ix1 ON app.test_case (workspace_id, agent_id);  -- R
CREATE INDEX test_case_ix2 ON app.test_case (workspace_id, set_id);  -- R
```

#### E-45 시험 판정 결과: `app.test_result`

- 범위: agent. 주인: CP-17(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `target`, `case_results`, `summary`.

```sql
CREATE TABLE app.test_result (  -- E-45
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. target, case_results, summary
  CONSTRAINT test_result_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT test_result_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT test_result_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT test_result_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT test_result_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.test_result ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.test_result FORCE ROW LEVEL SECURITY;
CREATE POLICY test_result_ws ON app.test_result FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.test_result TO core;
GRANT SELECT (id, workspace_id, agent_id, created_at, delete_after) ON app.test_result TO retention;
GRANT DELETE, MAINTAIN ON app.test_result TO retention;
CREATE INDEX test_result_ix1 ON app.test_result (workspace_id, agent_id);  -- R
CREATE INDEX test_result_ix2 ON app.test_result (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-46 Brain 변경 제안: `app.brain_change_proposal`

- 범위: agent. 주인: CP-18(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `source_run_id`, `proposed_change`.
- `D-C3` 곁 값: `proposed_change`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.brain_change_proposal (  -- E-46
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. source_run_id, proposed_change
  CONSTRAINT brain_change_proposal_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT brain_change_proposal_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT brain_change_proposal_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT brain_change_proposal_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT brain_change_proposal_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.brain_change_proposal ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.brain_change_proposal FORCE ROW LEVEL SECURITY;
CREATE POLICY brain_change_proposal_ws ON app.brain_change_proposal FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.brain_change_proposal TO core;
GRANT SELECT (id, workspace_id, agent_id, created_at, delete_after) ON app.brain_change_proposal TO retention;
GRANT DELETE, MAINTAIN ON app.brain_change_proposal TO retention;
CREATE INDEX brain_change_proposal_ix1 ON app.brain_change_proposal (workspace_id, agent_id);  -- R
CREATE INDEX brain_change_proposal_ix2 ON app.brain_change_proposal (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-47 완화 승인 요청: `app.relax_approval_request`

- 범위: agent. 주인: CP-18(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `requested_by`, `frozen_change`, `status`, `outcome`, `closed_at`.

```sql
CREATE TABLE app.relax_approval_request (  -- E-47
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  expires_at timestamptz NOT NULL,               -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. requested_by, frozen_change, status, outcome, closed_at
  CONSTRAINT relax_approval_request_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT relax_approval_request_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT relax_approval_request_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT relax_approval_request_ck1 CHECK (grade = 'D-C2'),
  CONSTRAINT relax_approval_request_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.relax_approval_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.relax_approval_request FORCE ROW LEVEL SECURITY;
CREATE POLICY relax_approval_request_ws ON app.relax_approval_request FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.relax_approval_request TO core;
GRANT SELECT (id, workspace_id, agent_id, expires_at) ON app.relax_approval_request TO retention;
GRANT DELETE, MAINTAIN ON app.relax_approval_request TO retention;
CREATE INDEX relax_approval_request_ix1 ON app.relax_approval_request (workspace_id, agent_id);  -- R
```

#### E-48 workspace 정책 버전: `app.workspace_policy_version`

- 범위: workspace. 주인: CP-18(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `source_hash`, `text`, `action_rules`, `author_account_id`, `hidden_mark`, `content_deleted_at`.

```sql
CREATE TABLE app.workspace_policy_version (  -- E-48
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  number bigint NOT NULL,                        -- U
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. source_hash, text, action_rules, author_account_id, hidden_mark, content_deleted_at
  CONSTRAINT workspace_policy_version_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_policy_version_uk1 UNIQUE (workspace_id, number),
  CONSTRAINT workspace_policy_version_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT workspace_policy_version_ck1 CHECK (grade = 'D-C2'),
  CONSTRAINT workspace_policy_version_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.workspace_policy_version ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.workspace_policy_version FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_policy_version_ws ON app.workspace_policy_version FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.workspace_policy_version TO core;
GRANT SELECT (id, workspace_id) ON app.workspace_policy_version TO retention;
GRANT DELETE, MAINTAIN ON app.workspace_policy_version TO retention;
```

#### E-51 Trigger 설정: `app.trigger_config`

- 범위: agent. 주인: CP-15(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `kind`, `config`, `secret_ref`, `pinned_revision_id`, `pinned_revision_hash`, `edition`.

```sql
CREATE TABLE app.trigger_config (  -- E-51
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. kind, config, secret_ref, pinned_revision_id, pinned_revision_hash, edition
  CONSTRAINT trigger_config_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT trigger_config_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT trigger_config_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT trigger_config_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT trigger_config_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.trigger_config ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.trigger_config FORCE ROW LEVEL SECURITY;
CREATE POLICY trigger_config_ws ON app.trigger_config FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.trigger_config TO core;
GRANT SELECT (id, workspace_id, agent_id) ON app.trigger_config TO retention;
GRANT DELETE, MAINTAIN ON app.trigger_config TO retention;
CREATE INDEX trigger_config_ix1 ON app.trigger_config (workspace_id, agent_id);  -- R
```

#### E-91 Plugin 설치: `app.plugin_install`

- 범위: workspace. 주인: CP-28(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `plugin_version_id`, `package_digest`, `channel`, `installed_by`.

```sql
CREATE TABLE app.plugin_install (  -- E-91
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. plugin_version_id, package_digest, channel, installed_by
  CONSTRAINT plugin_install_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT plugin_install_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT plugin_install_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT plugin_install_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.plugin_install ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.plugin_install FORCE ROW LEVEL SECURITY;
CREATE POLICY plugin_install_ws ON app.plugin_install FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.plugin_install TO core;
GRANT SELECT (id, workspace_id) ON app.plugin_install TO retention;
GRANT DELETE, MAINTAIN ON app.plugin_install TO retention;
```

#### E-92 Consent: `app.plugin_consent`

- 범위: agent. 주인: CP-28(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `permissions`, `permission_summary_digest`, `consented_by`, `status`.

```sql
CREATE TABLE app.plugin_consent (  -- E-92
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  plugin_install_id uuid NOT NULL,               -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. permissions, permission_summary_digest, consented_by, status
  CONSTRAINT plugin_consent_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT plugin_consent_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT plugin_consent_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT plugin_consent_fk3 FOREIGN KEY (workspace_id, plugin_install_id) REFERENCES app.plugin_install (workspace_id, id),
  CONSTRAINT plugin_consent_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT plugin_consent_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.plugin_consent ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.plugin_consent FORCE ROW LEVEL SECURITY;
CREATE POLICY plugin_consent_ws ON app.plugin_consent FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.plugin_consent TO core;
GRANT SELECT (id, workspace_id, agent_id, plugin_install_id) ON app.plugin_consent TO retention;
GRANT DELETE, MAINTAIN ON app.plugin_consent TO retention;
CREATE INDEX plugin_consent_ix1 ON app.plugin_consent (workspace_id, agent_id);  -- R
CREATE INDEX plugin_consent_ix2 ON app.plugin_consent (workspace_id, plugin_install_id);  -- R
```

#### E-99 대화: `app.conversation`

- 범위: agent. 주인: CP-33(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `title`, `last_message_at`.

```sql
CREATE TABLE app.conversation (  -- E-99
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  account_id uuid NOT NULL,                      -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. title, last_message_at
  CONSTRAINT conversation_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT conversation_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT conversation_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT conversation_ck1 CHECK (grade = 'D-C2'),
  CONSTRAINT conversation_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.conversation ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.conversation FORCE ROW LEVEL SECURITY;
CREATE POLICY conversation_ws ON app.conversation FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.conversation TO core;
GRANT SELECT (id, workspace_id, account_id, agent_id) ON app.conversation TO retention;
GRANT DELETE, MAINTAIN ON app.conversation TO retention;
CREATE INDEX conversation_ix1 ON app.conversation (workspace_id, agent_id);  -- R
```

#### E-100 메시지: `app.message`

- 범위: agent. 주인: CP-33(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `role`, `channel`, `content`, `attachment_refs`, `run_id`, `forget_mark`.
- `D-C3` 곁 값: `content`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.message (  -- E-100
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  conversation_id uuid NOT NULL,                 -- R
  c3_redacted_at timestamptz,                    -- Q18
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- Q18
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. role, channel, content, attachment_refs, run_id, forget_mark
  CONSTRAINT message_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT message_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT message_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT message_fk3 FOREIGN KEY (workspace_id, conversation_id) REFERENCES app.conversation (workspace_id, id),
  CONSTRAINT message_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT message_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.message ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.message FORCE ROW LEVEL SECURITY;
CREATE POLICY message_ws ON app.message FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.message TO core;
GRANT SELECT (id, workspace_id, agent_id, delete_after, conversation_id) ON app.message TO retention;
GRANT DELETE, MAINTAIN ON app.message TO retention;
CREATE INDEX message_ix1 ON app.message (workspace_id, created_at) WHERE grade = 'D-C3' AND c3_redacted_at IS NULL;  -- Q18
CREATE INDEX message_ix2 ON app.message (workspace_id, agent_id);  -- R
CREATE INDEX message_ix3 ON app.message (workspace_id, conversation_id);  -- R
CREATE INDEX message_ix4 ON app.message (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-101 알림: `app.notification`

- 범위: workspace. 주인: CP-32(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `kind`, `importance`, `body`, `outbound_body`, `source_refs`, `delivery`.

```sql
CREATE TABLE app.notification (  -- E-101
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  recipient_account_id uuid NOT NULL,            -- Q20, D
  read_at timestamptz,                           -- Q20
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- Q20
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. kind, importance, body, outbound_body, source_refs, delivery
  CONSTRAINT notification_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT notification_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT notification_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT notification_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.notification ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.notification FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_ws ON app.notification FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.notification TO core;
GRANT SELECT (id, workspace_id, recipient_account_id) ON app.notification TO retention;
GRANT DELETE, MAINTAIN ON app.notification TO retention;
CREATE INDEX notification_ix1 ON app.notification (workspace_id, recipient_account_id, created_at DESC);  -- Q20
```

#### E-105 알림 빈도 계수기: `app.notification_rate_counter`

- 범위: workspace. 주인: CP-32(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `count`.
- 셈하는 단위: 레코드 하나는 받는 계정, agent, Channel, 사건 종류, 10분 칸이 같은 알림의 건수다. F-700 응답과 알림 영역 F-714의 규칙 3은 받는 계정으로, 규칙 4와 5는 `agent_id`로 레코드를 모아 더한다(`data-model.md` E-105). 고유 제약은 빈 `agent_id`와 빈 `channel`(앱 안 울림)도 같은 값으로 본다.
- 사건 종류 코드: `event_kind`는 F-710 표의 "코드" 칸 68개와 `unlisted_event`만 받는다(OD-162). 코드의 원본은 F-710 표다. 표에 줄이 더해지면 이 `CHECK`도 고친다.

```sql
CREATE TABLE app.notification_rate_counter (  -- E-105
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  recipient_account_id uuid NOT NULL,            -- U
  agent_id uuid,                                 -- R, U
  channel text,                                  -- U
  event_kind text NOT NULL,                      -- U
  window_start timestamptz NOT NULL,             -- U
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. count
  CONSTRAINT notification_rate_counter_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT notification_rate_counter_uk1 UNIQUE NULLS NOT DISTINCT (workspace_id, recipient_account_id, agent_id, channel, event_kind, window_start),
  CONSTRAINT notification_rate_counter_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT notification_rate_counter_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT notification_rate_counter_ck1 CHECK (channel IN ('push', 'messenger', 'mail')),
  CONSTRAINT notification_rate_counter_ck2 CHECK (event_kind IN ('security_block', 'agent_stopped_security_incident', 'sandbox_dangerous_behavior_killed', 'approval_expiring', 'agent_stopped_plugin_revoked', 'revoked_plugin_secret_rotation', 'similar_plugin_reports_accumulated', 'plugin_signature_mismatch', 'revocation_list_stale_plugins_stopped', 'sandbox_unavailable_features_disabled', 'service_auth_failure_burst', 'account_reset_by_admin', 'operator_suspended_workspace_or_account', 'quota_check_unavailable', 'takeover_request', 'site_blocked_takeover_available', 'watch_condition_met', 'approval_request', 'rules_uncomparable_on_wake', 'purchase_approval_request', 'site_blocked_run_ended', 'agent_notice', 'long_request_completed', 'combination_comparison_done', 'run_failed', 'limit_reached_stopped', 'quota_near_limit', 'running_without_revoked_tool', 'old_version_may_stop', 'agent_stopped_non_revocation', 'plugin_namespace_owner_changed', 'plugin_install_request', 'plugin_permission_capped_by_admin', 'rescan_delayed', 'staged_rollout_paused', 'rating_hold_overdue', 'approved_action_failed', 'approval_expired_not_done', 'reconnect_required', 'connection_stopped_mfa_disabled', 'account_security_notice', 'workspace_throttled_by_operator', 'pinned_assembly_unavailable', 'action_outcome_unknown', 'policy_relaxed', 'change_by_non_owner', 'suspicious_memory_quarantined', 'autonomy_downgrade_suggested', 'publisher_notice', 'scan_infrastructure_outage', 'market_catalog_verification_failed', 'report_save_failed', 'guard_exceptions_disabled_by_key_rotation', 'held_notifications_summary', 'approved_task_done', 'platform_notice', 'plugin_reconsent_request', 'plugin_update_available', 'deprecated_version_migration', 'plugin_install_request_decided', 'assembly_version_from_plugin_change', 'stale_draft_deletion_soon', 'brain_changed', 'new_brain_first_run_result', 'brain_change_suggested', 'report_resolved', 'guard_masked_and_sent', 'notification_address_check_needed', 'unlisted_event')),
  CONSTRAINT notification_rate_counter_ck3 CHECK (grade = 'D-C1'),
  CONSTRAINT notification_rate_counter_ck4 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.notification_rate_counter ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.notification_rate_counter FORCE ROW LEVEL SECURITY;
CREATE POLICY notification_rate_counter_ws ON app.notification_rate_counter FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.notification_rate_counter TO core;
GRANT SELECT (id, workspace_id, agent_id, created_at, delete_after) ON app.notification_rate_counter TO retention;
GRANT DELETE, MAINTAIN ON app.notification_rate_counter TO retention;
CREATE INDEX notification_rate_counter_ix1 ON app.notification_rate_counter (workspace_id, agent_id, channel, window_start) WHERE agent_id IS NOT NULL;  -- R
CREATE INDEX notification_rate_counter_ix2 ON app.notification_rate_counter (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-106 기억 항목: `app.memory_item`

- 범위: agent. 주인: CP-35(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `members_scope`, `text`, `usage`, `preference_kind`, `subject`, `source_detail`, `source_connections`, `written_by`, `origin_refs`, `confirmed`.
- `D-C3` 곁 값: `text`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.memory_item (  -- E-106
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  status text NOT NULL,                          -- Q23
  expires_at timestamptz NOT NULL,               -- Q23, D
  source_connection_ids uuid[] NOT NULL,         -- Q15
  origin_ref_ids uuid[] NOT NULL,                -- Q16
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. members_scope, text, usage, preference_kind, subject, source_detail, source_connections, written_by, origin_refs, confirmed
  CONSTRAINT memory_item_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT memory_item_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT memory_item_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT memory_item_ck1 CHECK (status IN ('active', 'held', 'replaced', 'deleting')),
  CONSTRAINT memory_item_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT memory_item_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.memory_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.memory_item FORCE ROW LEVEL SECURITY;
CREATE POLICY memory_item_ws ON app.memory_item FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.memory_item TO core;
GRANT SELECT (id, workspace_id, agent_id, expires_at, source_connection_ids, origin_ref_ids) ON app.memory_item TO retention;
GRANT DELETE, MAINTAIN ON app.memory_item TO retention;
CREATE INDEX memory_item_ix1 ON app.memory_item (workspace_id, expires_at) WHERE status = 'active';  -- Q23
CREATE INDEX memory_item_ix2 ON app.memory_item USING gin (source_connection_ids);  -- Q15
CREATE INDEX memory_item_ix3 ON app.memory_item USING gin (origin_ref_ids);  -- Q16
CREATE INDEX memory_item_ix4 ON app.memory_item (workspace_id, agent_id);  -- R
```

#### E-107 이전 대화 요약: `app.conversation_summary`

- 범위: agent. 주인: CP-35(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `message_range`, `summary`, `source_connections`.
- `D-C3` 곁 값: `summary`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.conversation_summary (  -- E-107
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  conversation_id uuid NOT NULL,                 -- R
  source_connection_ids uuid[] NOT NULL,         -- Q15
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. message_range, summary, source_connections
  CONSTRAINT conversation_summary_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT conversation_summary_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT conversation_summary_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT conversation_summary_fk3 FOREIGN KEY (workspace_id, conversation_id) REFERENCES app.conversation (workspace_id, id),
  CONSTRAINT conversation_summary_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT conversation_summary_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.conversation_summary ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.conversation_summary FORCE ROW LEVEL SECURITY;
CREATE POLICY conversation_summary_ws ON app.conversation_summary FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.conversation_summary TO core;
GRANT SELECT (id, workspace_id, agent_id, conversation_id, source_connection_ids) ON app.conversation_summary TO retention;
GRANT DELETE, MAINTAIN ON app.conversation_summary TO retention;
CREATE INDEX conversation_summary_ix1 ON app.conversation_summary USING gin (source_connection_ids);  -- Q15
CREATE INDEX conversation_summary_ix2 ON app.conversation_summary (workspace_id, agent_id);  -- R
CREATE INDEX conversation_summary_ix3 ON app.conversation_summary (workspace_id, conversation_id);  -- R
```

#### E-108 자료 모음: `app.document_collection`

- 범위: workspace. 주인: CP-34(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `name`, `kind`, `owner_account_id`, `default_viewers`, `agent_ids`, `sync`.

```sql
CREATE TABLE app.document_collection (  -- E-108
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  connection_id uuid,                            -- Q15
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. name, kind, owner_account_id, default_viewers, agent_ids, sync
  CONSTRAINT document_collection_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT document_collection_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT document_collection_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT document_collection_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.document_collection ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.document_collection FORCE ROW LEVEL SECURITY;
CREATE POLICY document_collection_ws ON app.document_collection FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.document_collection TO core;
GRANT SELECT (id, workspace_id, connection_id) ON app.document_collection TO retention;
GRANT DELETE, MAINTAIN ON app.document_collection TO retention;
CREATE INDEX document_collection_ix1 ON app.document_collection (workspace_id, connection_id) WHERE connection_id IS NOT NULL;  -- Q15
```

#### E-109 자료 문서: `app.document`

- 범위: workspace. 주인: CP-34(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `title`, `doc_version`, `extracted_text`, `original_file`, `origin`, `viewers`, `scan`, `temporary`, `status`.
- `D-C3` 곁 값: `extracted_text`, `original_file`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.document (  -- E-109
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  collection_id uuid NOT NULL,                   -- R
  source_connection_id uuid,                     -- Q15
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. title, doc_version, extracted_text, original_file, origin, viewers, scan, temporary, status
  CONSTRAINT document_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT document_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT document_fk2 FOREIGN KEY (workspace_id, collection_id) REFERENCES app.document_collection (workspace_id, id),
  CONSTRAINT document_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT document_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.document ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.document FORCE ROW LEVEL SECURITY;
CREATE POLICY document_ws ON app.document FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.document TO core;
GRANT SELECT (id, workspace_id, created_at, delete_after, collection_id, source_connection_id) ON app.document TO retention;
GRANT DELETE, MAINTAIN ON app.document TO retention;
CREATE INDEX document_ix1 ON app.document (workspace_id, source_connection_id) WHERE source_connection_id IS NOT NULL;  -- Q15
CREATE INDEX document_ix2 ON app.document (workspace_id, collection_id);  -- R
CREATE INDEX document_ix3 ON app.document (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-110 색인 조각: `app.index_chunk`

- 범위: workspace. 주인: CP-34(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `source_ref`, `text`, `embedding`, `index_version`, `source_connections`, `viewers_copy`.
- `D-C3` 곁 값: `text`, `embedding`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.index_chunk (  -- E-110
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  source_kind text NOT NULL,                     -- Q16
  source_id uuid NOT NULL,                       -- Q16
  source_connection_ids uuid[] NOT NULL,         -- Q15
  viewer_account_ids uuid[],                     -- Q8
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. source_ref, text, embedding, index_version, source_connections, viewers_copy
  CONSTRAINT index_chunk_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT index_chunk_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT index_chunk_ck1 CHECK (source_kind IN ('document', 'memory')),
  CONSTRAINT index_chunk_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT index_chunk_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.index_chunk ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.index_chunk FORCE ROW LEVEL SECURITY;
CREATE POLICY index_chunk_ws ON app.index_chunk FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.index_chunk TO core;
GRANT SELECT (id, workspace_id, source_kind, source_id, source_connection_ids) ON app.index_chunk TO retention;
GRANT DELETE, MAINTAIN ON app.index_chunk TO retention;
CREATE INDEX index_chunk_ix1 ON app.index_chunk (workspace_id, source_kind, source_id);  -- Q16
CREATE INDEX index_chunk_ix2 ON app.index_chunk USING gin (source_connection_ids);  -- Q15
CREATE INDEX index_chunk_ix3 ON app.index_chunk USING gin (viewer_account_ids);  -- Q8
```

#### E-114 결제 한도 설정: `app.payment_limit_setting`

- 범위: workspace. 주인: CP-08(`core`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `limits`.

```sql
CREATE TABLE app.payment_limit_setting (  -- E-114
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. limits
  CONSTRAINT payment_limit_setting_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT payment_limit_setting_uk1 UNIQUE (workspace_id),
  CONSTRAINT payment_limit_setting_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT payment_limit_setting_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT payment_limit_setting_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.payment_limit_setting ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.payment_limit_setting FORCE ROW LEVEL SECURITY;
CREATE POLICY payment_limit_setting_ws ON app.payment_limit_setting FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.payment_limit_setting TO core;
GRANT SELECT (id, workspace_id) ON app.payment_limit_setting TO retention;
GRANT DELETE, MAINTAIN ON app.payment_limit_setting TO retention;
```

#### E-118 D-C3 곁 값: `app.c3_side_value`

- 범위: workspace. E-94 몫은 마켓 운영. 주인: 원본 엔티티의 주인(`core`, `engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: D-C3 필드 키(E-18 묶음 아래). 감싼 본문 `body`에 드는 속성: `owner_ref`, `value`, `dc3_kind`.

```sql
CREATE TABLE app.c3_side_value (  -- E-118
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  owner_kind text NOT NULL,                      -- Q30
  owner_id uuid NOT NULL,                        -- Q30
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. owner_ref, value, dc3_kind
  CONSTRAINT c3_side_value_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT c3_side_value_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id)
);
ALTER TABLE app.c3_side_value ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.c3_side_value FORCE ROW LEVEL SECURITY;
CREATE POLICY c3_side_value_ws ON app.c3_side_value FOR ALL TO core, engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.c3_side_value TO core;
GRANT SELECT, INSERT, UPDATE, DELETE ON app.c3_side_value TO engine;
GRANT SELECT (id, workspace_id, created_at, delete_after, owner_kind, owner_id) ON app.c3_side_value TO retention;
GRANT DELETE, MAINTAIN ON app.c3_side_value TO retention;
CREATE INDEX c3_side_value_ix1 ON app.c3_side_value (workspace_id, owner_kind, owner_id);  -- Q30
CREATE INDEX c3_side_value_ix2 ON app.c3_side_value (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

### 5.4 Run, Trigger, 승인(`app`, engine과 egress 몫)

#### E-49 조립 결과 캐시: `app.assembly_cache`

- 범위: agent. 주인: CP-19(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `inputs`, `assembled_prompt`, `action_rule_bundle`, `assembled_hash`.

```sql
CREATE TABLE app.assembly_cache (  -- E-49
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  brain_version_id uuid NOT NULL,                -- R, Q3, U
  expires_at timestamptz NOT NULL,               -- D
  inputs_hash bytea NOT NULL,                    -- Q3, U
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. inputs, assembled_prompt, action_rule_bundle, assembled_hash
  CONSTRAINT assembly_cache_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT assembly_cache_uk1 UNIQUE (workspace_id, brain_version_id, inputs_hash),
  CONSTRAINT assembly_cache_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT assembly_cache_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT assembly_cache_fk3 FOREIGN KEY (workspace_id, brain_version_id) REFERENCES app.brain_version (workspace_id, id),
  CONSTRAINT assembly_cache_ck1 CHECK (octet_length(inputs_hash) = 32),
  CONSTRAINT assembly_cache_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT assembly_cache_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.assembly_cache ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.assembly_cache FORCE ROW LEVEL SECURITY;
CREATE POLICY assembly_cache_ws ON app.assembly_cache FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.assembly_cache TO engine;
GRANT SELECT (id, workspace_id, agent_id, expires_at, created_at, delete_after, brain_version_id) ON app.assembly_cache TO retention;
GRANT DELETE, MAINTAIN ON app.assembly_cache TO retention;
CREATE INDEX assembly_cache_ix1 ON app.assembly_cache (workspace_id, agent_id);  -- R
CREATE INDEX assembly_cache_ix2 ON app.assembly_cache (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-52 Trigger 실행 상태: `app.trigger_state`

- 범위: agent. 주인: CP-20(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `watched_value_hash`, `consecutive_failures`, `watch_budget_used`.

```sql
CREATE TABLE app.trigger_state (  -- E-52
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  trigger_id uuid NOT NULL,                      -- R, U
  next_fire_at timestamptz,                      -- Q9
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. watched_value_hash, consecutive_failures, watch_budget_used
  CONSTRAINT trigger_state_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT trigger_state_uk1 UNIQUE (workspace_id, trigger_id),
  CONSTRAINT trigger_state_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT trigger_state_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT trigger_state_fk3 FOREIGN KEY (workspace_id, trigger_id) REFERENCES app.trigger_config (workspace_id, id),
  CONSTRAINT trigger_state_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT trigger_state_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.trigger_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.trigger_state FORCE ROW LEVEL SECURITY;
CREATE POLICY trigger_state_ws ON app.trigger_state FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.trigger_state TO engine;
GRANT SELECT (id, workspace_id, agent_id, trigger_id) ON app.trigger_state TO retention;
GRANT DELETE, MAINTAIN ON app.trigger_state TO retention;
CREATE INDEX trigger_state_ix1 ON app.trigger_state (workspace_id, next_fire_at) WHERE next_fire_at IS NOT NULL;  -- Q9
CREATE INDEX trigger_state_ix2 ON app.trigger_state (workspace_id, agent_id);  -- R
```

#### E-53 처리한 이벤트 식별자: `app.processed_event`

- 범위: agent. 주인: CP-20(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `event_key`.

```sql
CREATE TABLE app.processed_event (  -- E-53
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  trigger_id uuid NOT NULL,                      -- R, Q4, U
  event_key_lookup bytea NOT NULL,               -- Q4, U
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  lookup_key_version integer NOT NULL,           -- K
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. event_key
  CONSTRAINT processed_event_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT processed_event_uk1 UNIQUE (workspace_id, trigger_id, event_key_lookup),
  CONSTRAINT processed_event_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT processed_event_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT processed_event_fk3 FOREIGN KEY (workspace_id, trigger_id) REFERENCES app.trigger_config (workspace_id, id),
  CONSTRAINT processed_event_ck1 CHECK (octet_length(event_key_lookup) = 32),
  CONSTRAINT processed_event_ck2 CHECK (grade = 'D-C1'),
  CONSTRAINT processed_event_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.processed_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.processed_event FORCE ROW LEVEL SECURITY;
CREATE POLICY processed_event_ws ON app.processed_event FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.processed_event TO engine;
GRANT SELECT (id, workspace_id, agent_id, created_at, delete_after, trigger_id) ON app.processed_event TO retention;
GRANT DELETE, MAINTAIN ON app.processed_event TO retention;
CREATE INDEX processed_event_ix1 ON app.processed_event (workspace_id, agent_id);  -- R
CREATE INDEX processed_event_ix2 ON app.processed_event (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-54 접수 기록: `app.intake_record`

- 범위: agent. 주인: CP-20(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `accepted`, `reason_code`, `run_id`.

```sql
CREATE TABLE app.intake_record (  -- E-54
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  trigger_id uuid NOT NULL,                      -- U
  scheduled_at timestamptz,                      -- U
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. accepted, reason_code, run_id
  CONSTRAINT intake_record_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT intake_record_uk1 UNIQUE (workspace_id, trigger_id, scheduled_at),
  CONSTRAINT intake_record_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT intake_record_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT intake_record_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT intake_record_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.intake_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.intake_record FORCE ROW LEVEL SECURITY;
CREATE POLICY intake_record_ws ON app.intake_record FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.intake_record TO engine;
GRANT SELECT (id, workspace_id, agent_id, created_at, delete_after) ON app.intake_record TO retention;
GRANT DELETE, MAINTAIN ON app.intake_record TO retention;
CREATE INDEX intake_record_ix1 ON app.intake_record (workspace_id, agent_id);  -- R
CREATE INDEX intake_record_ix2 ON app.intake_record (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-55 Run: `app.run`

- 범위: agent. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `trigger`, `is_test`, `started_by_account_id`, `pinned_versions`, `assembled_hash`, `reason_code`, `marks`, `summary`, `ended_at`.
- `D-C3` 곁 값: `summary`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.run (  -- E-55
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  lease_generation bigint NOT NULL,              -- C
  revision_id uuid NOT NULL,                     -- R
  status text NOT NULL,                          -- Q12
  started_at timestamptz,                        -- Q12
  c3_redacted_at timestamptz,                    -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. trigger, is_test, started_by_account_id, pinned_versions, assembled_hash, reason_code, marks, summary, ended_at
  CONSTRAINT run_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT run_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT run_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT run_fk3 FOREIGN KEY (workspace_id, revision_id) REFERENCES app.agent_revision (workspace_id, id),
  CONSTRAINT run_ck1 CHECK (status IN ('queued', 'running', 'waiting_approval', 'waiting_takeover', 'blocked', 'stopping', 'completed', 'failed', 'stopped', 'expired')),
  CONSTRAINT run_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT run_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.run ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.run FORCE ROW LEVEL SECURITY;
CREATE POLICY run_ws ON app.run FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.run TO engine;
GRANT SELECT (id, workspace_id, agent_id, c3_redacted_at, created_at, delete_after, revision_id) ON app.run TO retention;
GRANT DELETE, MAINTAIN ON app.run TO retention;
CREATE INDEX run_ix1 ON app.run (workspace_id, agent_id, started_at DESC);  -- Q12
CREATE INDEX run_ix2 ON app.run (workspace_id, created_at) WHERE grade = 'D-C3' AND c3_redacted_at IS NULL;  -- D
CREATE INDEX run_ix3 ON app.run (workspace_id, revision_id);  -- R
CREATE INDEX run_ix4 ON app.run (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-56 Step: `app.run_step`

- 범위: agent. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `stage`, `status`, `unknown_outcome`, `model_io_summary`, `context_usage`, `filtered_instructions`, `cost`, `duration`.
- `D-C3` 곁 값: `model_io_summary`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.run_step (  -- E-56
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  run_id uuid NOT NULL,                          -- R, Q13, U
  seq bigint NOT NULL,                           -- Q13, U
  c3_redacted_at timestamptz,                    -- Q18
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- Q18
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. stage, status, unknown_outcome, model_io_summary, context_usage, filtered_instructions, cost, duration
  CONSTRAINT run_step_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT run_step_uk1 UNIQUE (workspace_id, run_id, seq),
  CONSTRAINT run_step_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT run_step_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT run_step_fk3 FOREIGN KEY (workspace_id, run_id) REFERENCES app.run (workspace_id, id),
  CONSTRAINT run_step_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT run_step_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.run_step ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.run_step FORCE ROW LEVEL SECURITY;
CREATE POLICY run_step_ws ON app.run_step FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.run_step TO engine;
GRANT SELECT (id, workspace_id, agent_id, run_id, delete_after) ON app.run_step TO retention;
GRANT DELETE, MAINTAIN ON app.run_step TO retention;
CREATE INDEX run_step_ix1 ON app.run_step (workspace_id, created_at) WHERE grade = 'D-C3' AND c3_redacted_at IS NULL;  -- Q18
CREATE INDEX run_step_ix2 ON app.run_step (workspace_id, agent_id);  -- R
CREATE INDEX run_step_ix3 ON app.run_step (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-57 Tool 호출: `app.tool_call`

- 범위: agent. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `tool`, `risk_level`, `action_kind`, `args`, `args_hash`, `result_summary`, `destination`.
- `D-C3` 곁 값: `args`, `result_summary`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.tool_call (  -- E-57
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  step_id uuid NOT NULL,                         -- R
  idempotency_key_id uuid,                       -- R
  run_id uuid NOT NULL,                          -- R, Q13
  seq bigint NOT NULL,                           -- Q13
  c3_redacted_at timestamptz,                    -- Q18
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- Q18
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. tool, risk_level, action_kind, args, args_hash, result_summary, destination
  CONSTRAINT tool_call_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT tool_call_uk1 UNIQUE (workspace_id, run_id, seq),
  CONSTRAINT tool_call_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT tool_call_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT tool_call_fk3 FOREIGN KEY (workspace_id, step_id) REFERENCES app.run_step (workspace_id, id),
  CONSTRAINT tool_call_fk4 FOREIGN KEY (workspace_id, run_id) REFERENCES app.run (workspace_id, id),
  CONSTRAINT tool_call_fk5 FOREIGN KEY (workspace_id, idempotency_key_id) REFERENCES app.idempotency_record (workspace_id, id) ON DELETE SET NULL (idempotency_key_id),
  CONSTRAINT tool_call_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT tool_call_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.tool_call ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.tool_call FORCE ROW LEVEL SECURITY;
CREATE POLICY tool_call_ws ON app.tool_call FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.tool_call TO engine;
GRANT SELECT (id, workspace_id, agent_id, run_id, delete_after, step_id, idempotency_key_id) ON app.tool_call TO retention;
GRANT DELETE, MAINTAIN ON app.tool_call TO retention;
CREATE INDEX tool_call_ix1 ON app.tool_call (workspace_id, created_at) WHERE grade = 'D-C3' AND c3_redacted_at IS NULL;  -- Q18
CREATE INDEX tool_call_ix2 ON app.tool_call (workspace_id, agent_id);  -- R
CREATE INDEX tool_call_ix3 ON app.tool_call (workspace_id, step_id);  -- R
CREATE INDEX tool_call_ix4 ON app.tool_call (workspace_id, idempotency_key_id);  -- R
CREATE INDEX tool_call_ix5 ON app.tool_call (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-58 Run 상태 저장본: `app.run_checkpoint`

- 범위: Run. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `checkpoint`, `marks`, `run_scoped_approvals`, `memory_candidates`, `woken_policy`.
- `D-C3` 곁 값: `memory_candidates`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.run_checkpoint (  -- E-58
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  run_id uuid NOT NULL,                          -- R, U, P
  wait_kind text,                                -- Q11
  wait_until timestamptz,                        -- Q11
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. checkpoint, marks, run_scoped_approvals, memory_candidates, woken_policy
  CONSTRAINT run_checkpoint_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT run_checkpoint_uk1 UNIQUE (workspace_id, run_id),
  CONSTRAINT run_checkpoint_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT run_checkpoint_fk2 FOREIGN KEY (workspace_id, run_id) REFERENCES app.run (workspace_id, id),
  CONSTRAINT run_checkpoint_ck1 CHECK (wait_kind IN ('approval', 'block_choice', 'takeover')),
  CONSTRAINT run_checkpoint_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT run_checkpoint_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.run_checkpoint ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.run_checkpoint FORCE ROW LEVEL SECURITY;
CREATE POLICY run_checkpoint_ws ON app.run_checkpoint FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.run_checkpoint TO engine;
GRANT SELECT (id, workspace_id, run_id) ON app.run_checkpoint TO retention;
GRANT DELETE, MAINTAIN ON app.run_checkpoint TO retention;
CREATE INDEX run_checkpoint_ix1 ON app.run_checkpoint (workspace_id, wait_until) WHERE wait_until IS NOT NULL;  -- Q11
```

#### E-59 멱등 키 기록: `app.idempotency_record`

- 범위: agent. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `progress`.

```sql
CREATE TABLE app.idempotency_record (  -- E-59
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  key text NOT NULL,                             -- Q5, U
  args_hash bytea NOT NULL,                      -- Q5, U
  result_ref uuid,                               -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  lookup_key_version integer NOT NULL,           -- K
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. progress
  CONSTRAINT idempotency_record_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT idempotency_record_uk1 UNIQUE (workspace_id, key, args_hash),
  CONSTRAINT idempotency_record_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT idempotency_record_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT idempotency_record_fk3 FOREIGN KEY (workspace_id, result_ref) REFERENCES app.tool_call (workspace_id, id) ON DELETE SET NULL (result_ref),
  CONSTRAINT idempotency_record_ck1 CHECK (octet_length(args_hash) = 32),
  CONSTRAINT idempotency_record_ck2 CHECK (grade = 'D-C1'),
  CONSTRAINT idempotency_record_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.idempotency_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.idempotency_record FORCE ROW LEVEL SECURITY;
CREATE POLICY idempotency_record_ws ON app.idempotency_record FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.idempotency_record TO engine;
GRANT SELECT (id, workspace_id, agent_id, created_at, delete_after, result_ref) ON app.idempotency_record TO retention;
GRANT DELETE, MAINTAIN ON app.idempotency_record TO retention;
CREATE INDEX idempotency_record_ix1 ON app.idempotency_record (workspace_id, agent_id);  -- R
CREATE INDEX idempotency_record_ix2 ON app.idempotency_record (workspace_id, result_ref);  -- R
CREATE INDEX idempotency_record_ix3 ON app.idempotency_record (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-60 한도 계수기: `app.limit_counter`

- 범위: workspace. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `window`, `used`.

```sql
CREATE TABLE app.limit_counter (  -- E-60
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  counter_scope text NOT NULL,                   -- U
  scope_ref uuid NOT NULL,                       -- U
  window_start timestamptz,                      -- U, D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. window, used
  CONSTRAINT limit_counter_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT limit_counter_uk1 UNIQUE NULLS NOT DISTINCT (workspace_id, counter_scope, scope_ref, window_start),
  CONSTRAINT limit_counter_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT limit_counter_ck1 CHECK (counter_scope IN ('run', 'watch', 'agent_day', 'period')),
  CONSTRAINT limit_counter_ck2 CHECK (grade = 'D-C1'),
  CONSTRAINT limit_counter_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.limit_counter ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.limit_counter FORCE ROW LEVEL SECURITY;
CREATE POLICY limit_counter_ws ON app.limit_counter FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.limit_counter TO engine;
GRANT SELECT (id, workspace_id, window_start) ON app.limit_counter TO retention;
GRANT DELETE, MAINTAIN ON app.limit_counter TO retention;
```

#### E-61 agent 실행 상태: `app.agent_run_state`

- 범위: agent. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `paused`, `pause_reason`, `paused_by`.

```sql
CREATE TABLE app.agent_run_state (  -- E-61
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. paused, pause_reason, paused_by
  CONSTRAINT agent_run_state_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT agent_run_state_uk1 UNIQUE (workspace_id, agent_id),
  CONSTRAINT agent_run_state_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT agent_run_state_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT agent_run_state_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT agent_run_state_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.agent_run_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.agent_run_state FORCE ROW LEVEL SECURITY;
CREATE POLICY agent_run_state_ws ON app.agent_run_state FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.agent_run_state TO engine;
GRANT SELECT (id, workspace_id, agent_id) ON app.agent_run_state TO retention;
GRANT DELETE, MAINTAIN ON app.agent_run_state TO retention;
```

#### E-62 Approval 요청: `app.approval_request`

- 범위: agent. 주인: CP-22(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `requested_by_guard`, `content`, `approval_fingerprint`, `allowed_scopes`, `policy_diff`, `decision`.
- `D-C3` 곁 값: `content`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.approval_request (  -- E-62
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  run_id uuid NOT NULL,                          -- R
  tool_call_id uuid NOT NULL,                    -- R
  status text NOT NULL,                          -- Q10, Q11
  expires_at timestamptz NOT NULL,               -- Q10, Q11
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. requested_by_guard, content, approval_fingerprint, allowed_scopes, policy_diff, decision
  CONSTRAINT approval_request_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT approval_request_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT approval_request_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT approval_request_fk3 FOREIGN KEY (workspace_id, run_id) REFERENCES app.run (workspace_id, id),
  CONSTRAINT approval_request_fk4 FOREIGN KEY (workspace_id, tool_call_id) REFERENCES app.tool_call (workspace_id, id),
  CONSTRAINT approval_request_ck1 CHECK (status IN ('open', 'approved', 'approved_edited', 'rejected', 'cancelled', 'expired', 'closed_used')),
  CONSTRAINT approval_request_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT approval_request_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.approval_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.approval_request FORCE ROW LEVEL SECURITY;
CREATE POLICY approval_request_ws ON app.approval_request FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.approval_request TO engine;
GRANT SELECT (id, workspace_id, agent_id, run_id, created_at, delete_after, tool_call_id) ON app.approval_request TO retention;
GRANT DELETE, MAINTAIN ON app.approval_request TO retention;
CREATE INDEX approval_request_ix1 ON app.approval_request (workspace_id, expires_at) WHERE status = 'open';  -- Q10, Q11
CREATE INDEX approval_request_ix2 ON app.approval_request (workspace_id, agent_id);  -- R
CREATE INDEX approval_request_ix3 ON app.approval_request (workspace_id, run_id);  -- R
CREATE INDEX approval_request_ix4 ON app.approval_request (workspace_id, tool_call_id);  -- R
CREATE INDEX approval_request_ix5 ON app.approval_request (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-63 승인받은 수신자: `app.approved_recipient`

- 범위: agent. 주인: CP-22(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `recipient`, `recipient_kind`.

```sql
CREATE TABLE app.approved_recipient (  -- E-63
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  recipient_lookup bytea NOT NULL,               -- Q6, U
  last_approved_at timestamptz NOT NULL,         -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  lookup_key_version integer NOT NULL,           -- K
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. recipient, recipient_kind
  CONSTRAINT approved_recipient_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT approved_recipient_uk1 UNIQUE (workspace_id, agent_id, recipient_lookup),
  CONSTRAINT approved_recipient_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT approved_recipient_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT approved_recipient_ck1 CHECK (octet_length(recipient_lookup) = 32),
  CONSTRAINT approved_recipient_ck2 CHECK (grade = 'D-C2'),
  CONSTRAINT approved_recipient_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.approved_recipient ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.approved_recipient FORCE ROW LEVEL SECURITY;
CREATE POLICY approved_recipient_ws ON app.approved_recipient FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.approved_recipient TO engine;
GRANT SELECT (id, workspace_id, agent_id, last_approved_at) ON app.approved_recipient TO retention;
GRANT DELETE, MAINTAIN ON app.approved_recipient TO retention;
```

#### E-64 차단 뒤 선택 요청: `app.block_choice_request`

- 범위: agent. 주인: CP-22(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `options`, `choice`.
- `D-C3` 곁 값: `choice`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.block_choice_request (  -- E-64
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  run_id uuid NOT NULL,                          -- R
  step_id uuid NOT NULL,                         -- R
  verdict_id uuid NOT NULL,                      -- R
  status text NOT NULL,                          -- Q11
  expires_at timestamptz NOT NULL,               -- Q11
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. options, choice
  CONSTRAINT block_choice_request_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT block_choice_request_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT block_choice_request_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT block_choice_request_fk3 FOREIGN KEY (workspace_id, run_id) REFERENCES app.run (workspace_id, id),
  CONSTRAINT block_choice_request_fk4 FOREIGN KEY (workspace_id, step_id) REFERENCES app.run_step (workspace_id, id),
  CONSTRAINT block_choice_request_fk5 FOREIGN KEY (workspace_id, verdict_id) REFERENCES app.guard_verdict (workspace_id, id),
  CONSTRAINT block_choice_request_ck1 CHECK (status IN ('waiting', 'chosen', 'expired', 'closed')),
  CONSTRAINT block_choice_request_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT block_choice_request_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.block_choice_request ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.block_choice_request FORCE ROW LEVEL SECURITY;
CREATE POLICY block_choice_request_ws ON app.block_choice_request FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.block_choice_request TO engine;
GRANT SELECT (id, workspace_id, agent_id, run_id, created_at, delete_after, step_id, verdict_id) ON app.block_choice_request TO retention;
GRANT DELETE, MAINTAIN ON app.block_choice_request TO retention;
CREATE INDEX block_choice_request_ix1 ON app.block_choice_request (workspace_id, expires_at) WHERE status = 'waiting';  -- Q11
CREATE INDEX block_choice_request_ix2 ON app.block_choice_request (workspace_id, agent_id);  -- R
CREATE INDEX block_choice_request_ix3 ON app.block_choice_request (workspace_id, run_id);  -- R
CREATE INDEX block_choice_request_ix4 ON app.block_choice_request (workspace_id, step_id);  -- R
CREATE INDEX block_choice_request_ix5 ON app.block_choice_request (workspace_id, verdict_id);  -- R
CREATE INDEX block_choice_request_ix6 ON app.block_choice_request (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-65 되돌리기 정보: `app.undo_info`

- 범위: agent. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `before_state`, `compensation`.
- `D-C3` 곁 값: `before_state`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE app.undo_info (  -- E-65
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  tool_call_id uuid NOT NULL,                    -- R
  undo_until timestamptz NOT NULL,               -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. before_state, compensation
  CONSTRAINT undo_info_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT undo_info_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT undo_info_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT undo_info_fk3 FOREIGN KEY (workspace_id, tool_call_id) REFERENCES app.tool_call (workspace_id, id),
  CONSTRAINT undo_info_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT undo_info_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.undo_info ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.undo_info FORCE ROW LEVEL SECURITY;
CREATE POLICY undo_info_ws ON app.undo_info FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.undo_info TO engine;
GRANT SELECT (id, workspace_id, agent_id, undo_until, created_at, delete_after, tool_call_id) ON app.undo_info TO retention;
GRANT DELETE, MAINTAIN ON app.undo_info TO retention;
CREATE INDEX undo_info_ix1 ON app.undo_info (workspace_id, agent_id);  -- R
CREATE INDEX undo_info_ix2 ON app.undo_info (workspace_id, tool_call_id);  -- R
CREATE INDEX undo_info_ix3 ON app.undo_info (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-66 사이트 범위 허락: `app.site_grant`

- 범위: agent. 주인: CP-22(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `tool`, `recipient`, `host`, `granted_by`, `approval_id`.
- 행동 종류 코드: F-300 실행 엔진 영역 F-311 표의 코드 일곱 가운데 사이트 범위 허락에 남는 것은 `external_send`와 `none` 둘이다. 매번 묻는 종류는 "이번 한 번"만 고를 수 있기 때문이다(OD-45, F-311 표 아래 문단). 그래서 `CHECK`도 둘만 받는다.

```sql
CREATE TABLE app.site_grant (  -- E-66
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  action_kind text NOT NULL,                     -- Q7
  host_lookup bytea NOT NULL,                    -- Q7
  recipient_lookup bytea NOT NULL,               -- Q7
  tool_lookup bytea NOT NULL,                    -- Q7
  expires_at timestamptz NOT NULL,               -- Q7, D
  status text NOT NULL,                          -- Q7
  tool_plugin_version_id uuid NOT NULL,          -- Q7
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  lookup_key_version integer NOT NULL,           -- K
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. tool, recipient, host, granted_by, approval_id
  CONSTRAINT site_grant_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT site_grant_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT site_grant_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT site_grant_ck1 CHECK (octet_length(host_lookup) = 32),
  CONSTRAINT site_grant_ck2 CHECK (octet_length(recipient_lookup) = 32),
  CONSTRAINT site_grant_ck3 CHECK (octet_length(tool_lookup) = 32),
  CONSTRAINT site_grant_ck4 CHECK (status IN ('valid', 'expired', 'revoked')),
  CONSTRAINT site_grant_ck5 CHECK (action_kind IN ('external_send', 'none')),
  CONSTRAINT site_grant_ck6 CHECK (grade = 'D-C2'),
  CONSTRAINT site_grant_ck7 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1),
  CONSTRAINT site_grant_ck8 CHECK (expires_at <= created_at + interval '7 days')
);
ALTER TABLE app.site_grant ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.site_grant FORCE ROW LEVEL SECURITY;
CREATE POLICY site_grant_ws ON app.site_grant FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.site_grant TO engine;
GRANT SELECT (id, workspace_id, agent_id, expires_at) ON app.site_grant TO retention;
GRANT DELETE, MAINTAIN ON app.site_grant TO retention;
CREATE INDEX site_grant_ix1 ON app.site_grant (workspace_id, agent_id, host_lookup, recipient_lookup, tool_plugin_version_id, tool_lookup, action_kind) WHERE status = 'valid';  -- Q7
```

#### E-68 가드 판정: `app.guard_verdict`

- 범위: agent. 주인: CP-21(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `guard_point`, `verdict`, `rule_refs`, `data_kinds`, `detections`, `value_fingerprint`, `user_response`.

```sql
CREATE TABLE app.guard_verdict (  -- E-68
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  agent_id uuid NOT NULL,                        -- P
  run_id uuid NOT NULL,                          -- R
  step_id uuid NOT NULL,                         -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. guard_point, verdict, rule_refs, data_kinds, detections, value_fingerprint, user_response
  CONSTRAINT guard_verdict_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT guard_verdict_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT guard_verdict_fk2 FOREIGN KEY (workspace_id, agent_id) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT guard_verdict_fk3 FOREIGN KEY (workspace_id, run_id) REFERENCES app.run (workspace_id, id),
  CONSTRAINT guard_verdict_fk4 FOREIGN KEY (workspace_id, step_id) REFERENCES app.run_step (workspace_id, id),
  CONSTRAINT guard_verdict_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT guard_verdict_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.guard_verdict ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.guard_verdict FORCE ROW LEVEL SECURITY;
CREATE POLICY guard_verdict_ws ON app.guard_verdict FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.guard_verdict TO engine;
GRANT SELECT (id, workspace_id, agent_id, run_id, created_at, delete_after, step_id) ON app.guard_verdict TO retention;
GRANT DELETE, MAINTAIN ON app.guard_verdict TO retention;
CREATE INDEX guard_verdict_ix1 ON app.guard_verdict (workspace_id, agent_id);  -- R
CREATE INDEX guard_verdict_ix2 ON app.guard_verdict (workspace_id, run_id);  -- R
CREATE INDEX guard_verdict_ix3 ON app.guard_verdict (workspace_id, step_id);  -- R
CREATE INDEX guard_verdict_ix4 ON app.guard_verdict (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-80 대리 값 대응표: `app.proxy_value_map`

- 범위: Run. 주인: CP-26(`egress`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `proxy_value`, `ref_name`, `kind`, `bound_hosts`, `approval_id`, `used`.

```sql
CREATE TABLE app.proxy_value_map (  -- E-80
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  run_id uuid NOT NULL,                          -- P
  sandbox_id uuid NOT NULL,                      -- R
  expires_at timestamptz NOT NULL,               -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. proxy_value, ref_name, kind, bound_hosts, approval_id, used
  CONSTRAINT proxy_value_map_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT proxy_value_map_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT proxy_value_map_fk2 FOREIGN KEY (workspace_id, sandbox_id) REFERENCES sandbox.sandbox_record (workspace_id, id),
  CONSTRAINT proxy_value_map_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT proxy_value_map_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.proxy_value_map ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.proxy_value_map FORCE ROW LEVEL SECURITY;
CREATE POLICY proxy_value_map_ws ON app.proxy_value_map FOR ALL TO egress, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.proxy_value_map TO egress;
GRANT SELECT (id, workspace_id, run_id, expires_at, sandbox_id) ON app.proxy_value_map TO retention;
GRANT DELETE, MAINTAIN ON app.proxy_value_map TO retention;
CREATE INDEX proxy_value_map_ix1 ON app.proxy_value_map (workspace_id, sandbox_id);  -- R
```

#### E-98 Plugin 저장 항목: `app.plugin_storage_item`

- 범위: workspace. 주인: CP-27(`engine`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `key`, `value`.
- `D-C3` 곁 값: `value`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).
- agent 지우기: agent를 지우면 그 agent가 쓴 항목을 함께 지운다(OD-162). 그 항목을 본문을 풀지 않고 찾도록 `written_by_agent`를 평문 참조 칸으로 두었다(T-056).

```sql
CREATE TABLE app.plugin_storage_item (  -- E-98
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  plugin_install_id uuid NOT NULL,               -- R
  written_by_agent uuid NOT NULL,                -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. key, value
  CONSTRAINT plugin_storage_item_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT plugin_storage_item_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT plugin_storage_item_fk2 FOREIGN KEY (workspace_id, plugin_install_id) REFERENCES app.plugin_install (workspace_id, id),
  CONSTRAINT plugin_storage_item_fk3 FOREIGN KEY (workspace_id, written_by_agent) REFERENCES app.agent (workspace_id, id),
  CONSTRAINT plugin_storage_item_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT plugin_storage_item_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE app.plugin_storage_item ENABLE ROW LEVEL SECURITY;
ALTER TABLE app.plugin_storage_item FORCE ROW LEVEL SECURITY;
CREATE POLICY plugin_storage_item_ws ON app.plugin_storage_item FOR ALL TO engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON app.plugin_storage_item TO engine;
GRANT SELECT (id, workspace_id, plugin_install_id, written_by_agent) ON app.plugin_storage_item TO retention;
GRANT DELETE, MAINTAIN ON app.plugin_storage_item TO retention;
CREATE INDEX plugin_storage_item_ix1 ON app.plugin_storage_item (workspace_id, plugin_install_id);  -- R
CREATE INDEX plugin_storage_item_ix2 ON app.plugin_storage_item (workspace_id, written_by_agent);  -- R
```

### 5.5 격리 실행(`sandbox`)

#### E-77 Sandbox 기록: `sandbox.sandbox_record`

- 범위: workspace. 주인: CP-25(`sandboxd`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `run_id`, `step_id`, `isolation`, `started_at`, `deleted_at`, `end_reason`, `peak_usage`, `behavior_events`, `sessions`.

```sql
CREATE TABLE sandbox.sandbox_record (  -- E-77
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  profile_edition uuid NOT NULL,                 -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. run_id, step_id, isolation, started_at, deleted_at, end_reason, peak_usage, behavior_events, sessions
  CONSTRAINT sandbox_record_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT sandbox_record_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT sandbox_record_fk2 FOREIGN KEY (profile_edition) REFERENCES platform.sandbox_profile_edition (id),
  CONSTRAINT sandbox_record_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C1'),
  CONSTRAINT sandbox_record_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE sandbox.sandbox_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE sandbox.sandbox_record FORCE ROW LEVEL SECURITY;
CREATE POLICY sandbox_record_ws ON sandbox.sandbox_record FOR ALL TO sandboxd, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON sandbox.sandbox_record TO sandboxd;
GRANT SELECT (id, workspace_id, created_at, delete_after, profile_edition) ON sandbox.sandbox_record TO retention;
GRANT DELETE, MAINTAIN ON sandbox.sandbox_record TO retention;
CREATE INDEX sandbox_record_ix1 ON sandbox.sandbox_record (workspace_id, profile_edition);  -- R
CREATE INDEX sandbox_record_ix2 ON sandbox.sandbox_record (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-78 격리 검사 기록: `sandbox.isolation_scan`

- 범위: workspace. 주인: CP-25(`sandboxd`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `target`, `verdict`, `event_summary`, `handed_to_agent`.

```sql
CREATE TABLE sandbox.isolation_scan (  -- E-78
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  sandbox_id uuid NOT NULL,                      -- R
  signature_edition uuid,                        -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. target, verdict, event_summary, handed_to_agent
  CONSTRAINT isolation_scan_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT isolation_scan_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT isolation_scan_fk2 FOREIGN KEY (workspace_id, sandbox_id) REFERENCES sandbox.sandbox_record (workspace_id, id),
  CONSTRAINT isolation_scan_fk3 FOREIGN KEY (signature_edition) REFERENCES sandbox.malware_signature_edition (id),
  CONSTRAINT isolation_scan_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C1'),
  CONSTRAINT isolation_scan_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE sandbox.isolation_scan ENABLE ROW LEVEL SECURITY;
ALTER TABLE sandbox.isolation_scan FORCE ROW LEVEL SECURITY;
CREATE POLICY isolation_scan_ws ON sandbox.isolation_scan FOR ALL TO sandboxd, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON sandbox.isolation_scan TO sandboxd;
GRANT SELECT (id, workspace_id, created_at, delete_after, sandbox_id, signature_edition) ON sandbox.isolation_scan TO retention;
GRANT DELETE, MAINTAIN ON sandbox.isolation_scan TO retention;
CREATE INDEX isolation_scan_ix1 ON sandbox.isolation_scan (workspace_id, sandbox_id);  -- R
CREATE INDEX isolation_scan_ix2 ON sandbox.isolation_scan (workspace_id, signature_edition);  -- R
CREATE INDEX isolation_scan_ix3 ON sandbox.isolation_scan (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-79 반출 산출물: `sandbox.export_artifact`

- 범위: workspace. 주인: CP-25(`sandboxd`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `kind`, `content`, `size_bytes`, `source`.
- `D-C3` 곁 값: `content`의 `D-C3` 값은 본문에 자리표시자만 두고 E-118 곁 값 표에 둔다(ADR-039).

```sql
CREATE TABLE sandbox.export_artifact (  -- E-79
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  sandbox_id uuid NOT NULL,                      -- R, Q16
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. kind, content, size_bytes, source
  CONSTRAINT export_artifact_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT export_artifact_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT export_artifact_fk2 FOREIGN KEY (workspace_id, sandbox_id) REFERENCES sandbox.sandbox_record (workspace_id, id),
  CONSTRAINT export_artifact_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C1'),
  CONSTRAINT export_artifact_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE sandbox.export_artifact ENABLE ROW LEVEL SECURITY;
ALTER TABLE sandbox.export_artifact FORCE ROW LEVEL SECURITY;
CREATE POLICY export_artifact_ws ON sandbox.export_artifact FOR ALL TO sandboxd, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON sandbox.export_artifact TO sandboxd;
GRANT SELECT (id, workspace_id, created_at, delete_after, sandbox_id) ON sandbox.export_artifact TO retention;
GRANT DELETE, MAINTAIN ON sandbox.export_artifact TO retention;
CREATE INDEX export_artifact_ix1 ON sandbox.export_artifact (workspace_id, sandbox_id);  -- Q16
CREATE INDEX export_artifact_ix2 ON sandbox.export_artifact (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-82 악성 코드 서명 묶음 판: `sandbox.malware_signature_edition`

- 범위: 설치본. 주인: CP-25(`sandboxd`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE sandbox.malware_signature_edition (  -- E-82
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  edition bigint NOT NULL,                       -- N
  expires_at timestamptz NOT NULL,               -- N
  signature_verified boolean NOT NULL,           -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT malware_signature_edition_pk PRIMARY KEY (id),
  CONSTRAINT malware_signature_edition_uk1 UNIQUE (edition)
);
ALTER TABLE sandbox.malware_signature_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE sandbox.malware_signature_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY malware_signature_edition_read ON sandbox.malware_signature_edition FOR SELECT TO sandboxd
  USING (true);
CREATE POLICY malware_signature_edition_admin ON sandbox.malware_signature_edition FOR ALL TO sandboxd
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON sandbox.malware_signature_edition TO sandboxd;
```

#### E-83 설치본 격리 상태: `sandbox.installation_isolation_state`

- 범위: 설치본. 주인: CP-25(`sandboxd`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE sandbox.installation_isolation_state (  -- E-83
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  status text NOT NULL,                          -- N
  reason_code text,                              -- N
  changed_at timestamptz NOT NULL,               -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT installation_isolation_state_pk PRIMARY KEY (id),
  CONSTRAINT installation_isolation_state_ck1 CHECK (status IN ('isolated', 'no_isolation')),
  CONSTRAINT installation_isolation_state_ck2 CHECK (reason_code IN ('no_runtime', 'isolation_check_failed', 'no_image'))
);
ALTER TABLE sandbox.installation_isolation_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE sandbox.installation_isolation_state FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_isolation_state_read ON sandbox.installation_isolation_state FOR SELECT TO sandboxd
  USING (true);
CREATE POLICY installation_isolation_state_admin ON sandbox.installation_isolation_state FOR ALL TO sandboxd
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON sandbox.installation_isolation_state TO sandboxd;
```

### 5.6 시크릿 저장소(`secret`)

#### E-14 자격증명: `secret.credential`

- 범위: workspace. 주인: CP-07(`keys`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `ref_name`, `kind`, `value`, `bound_hosts`, `status`.

```sql
CREATE TABLE secret.credential (  -- E-14
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  connection_id uuid,                            -- R
  plugin_install_id uuid,                        -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. ref_name, kind, value, bound_hosts, status
  CONSTRAINT credential_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT credential_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT credential_fk2 FOREIGN KEY (workspace_id, connection_id) REFERENCES app.external_connection (workspace_id, id),
  CONSTRAINT credential_fk3 FOREIGN KEY (workspace_id, plugin_install_id) REFERENCES app.plugin_install (workspace_id, id),
  CONSTRAINT credential_ck1 CHECK (grade = 'D-C4'),
  CONSTRAINT credential_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE secret.credential ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret.credential FORCE ROW LEVEL SECURITY;
CREATE POLICY credential_ws ON secret.credential FOR ALL TO keys
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON secret.credential TO keys;
CREATE INDEX credential_ix1 ON secret.credential (workspace_id, connection_id);  -- R
CREATE INDEX credential_ix2 ON secret.credential (workspace_id, plugin_install_id);  -- R
```

#### E-15 브라우저 로그인 상태: `secret.browser_login_state`

- 범위: workspace. 주인: CP-07(`keys`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `ref_name`, `cookies_and_tokens`, `bound_hosts`, `fingerprint`.

```sql
CREATE TABLE secret.browser_login_state (  -- E-15
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  connection_id uuid NOT NULL,                   -- R
  last_used_at timestamptz NOT NULL,             -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. ref_name, cookies_and_tokens, bound_hosts, fingerprint
  CONSTRAINT browser_login_state_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT browser_login_state_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT browser_login_state_fk2 FOREIGN KEY (workspace_id, connection_id) REFERENCES app.external_connection (workspace_id, id),
  CONSTRAINT browser_login_state_ck1 CHECK (grade = 'D-C4'),
  CONSTRAINT browser_login_state_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE secret.browser_login_state ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret.browser_login_state FORCE ROW LEVEL SECURITY;
CREATE POLICY browser_login_state_ws ON secret.browser_login_state FOR ALL TO keys
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON secret.browser_login_state TO keys;
CREATE INDEX browser_login_state_ix1 ON secret.browser_login_state (workspace_id, connection_id);  -- R
```

#### E-16 결제 토큰: `secret.payment_token`

- 범위: workspace. 주인: CP-07(`keys`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `ref_name`, `token`, `merchant`, `amount_cap`, `used`.

```sql
CREATE TABLE secret.payment_token (  -- E-16
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  approval_id uuid NOT NULL,                     -- R
  expires_at timestamptz NOT NULL,               -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. ref_name, token, merchant, amount_cap, used
  CONSTRAINT payment_token_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT payment_token_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT payment_token_fk2 FOREIGN KEY (workspace_id, approval_id) REFERENCES app.approval_request (workspace_id, id),
  CONSTRAINT payment_token_ck1 CHECK (grade = 'D-C4'),
  CONSTRAINT payment_token_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE secret.payment_token ENABLE ROW LEVEL SECURITY;
ALTER TABLE secret.payment_token FORCE ROW LEVEL SECURITY;
CREATE POLICY payment_token_ws ON secret.payment_token FOR ALL TO keys
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON secret.payment_token TO keys;
CREATE INDEX payment_token_ix1 ON secret.payment_token (workspace_id, approval_id);  -- R
```

### 5.7 운영 표(`ops`)

#### E-111 작업: `ops.workspace_job`

- 범위: workspace. 주인: CP-37(`core`, `engine`). 행 정책 틀: `job_ws`(4.4절).
- 감싸는 키: 없음. 내용을 담지 않는다. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE ops.workspace_job (  -- E-111
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  kind text NOT NULL,                            -- Q25
  target_ref jsonb NOT NULL,                     -- N
  run_at timestamptz NOT NULL,                   -- Q25
  lease_owner text,                              -- Q25
  lease_expires_at timestamptz,                  -- Q25
  lease_generation bigint NOT NULL,              -- C
  attempts bigint NOT NULL,                      -- C
  finished_at timestamptz,                       -- Q25, D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT workspace_job_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_job_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT workspace_job_ck1 CHECK (kind IN ('step_run', 'wakeup', 'deadline', 'schedule_check', 'notify_send', 'cleanup')),
  CONSTRAINT workspace_job_ck2 CHECK ((lease_owner IS NULL) = (lease_expires_at IS NULL)),
  CONSTRAINT workspace_job_ck3 CHECK (attempts >= 0),
  CONSTRAINT workspace_job_ck4 CHECK (lease_generation >= 0)
);
ALTER TABLE ops.workspace_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.workspace_job FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_job_ws ON ops.workspace_job FOR ALL TO core, engine, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
CREATE POLICY workspace_job_pick ON ops.workspace_job FOR SELECT TO queue_picker
  USING (true);
CREATE POLICY workspace_job_lease ON ops.workspace_job FOR UPDATE TO queue_picker
  USING (true)
  WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.workspace_job TO core;
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.workspace_job TO engine;
GRANT SELECT (id, kind, run_at, lease_owner, lease_expires_at, lease_generation, attempts, finished_at, workspace_id) ON ops.workspace_job TO queue_picker;
GRANT UPDATE (lease_owner, lease_expires_at, lease_generation) ON ops.workspace_job TO queue_picker;
GRANT SELECT (id, workspace_id, finished_at) ON ops.workspace_job TO retention;
GRANT DELETE, MAINTAIN ON ops.workspace_job TO retention;
CREATE INDEX workspace_job_ix1 ON ops.workspace_job (run_at) WHERE finished_at IS NULL;  -- Q25
CREATE INDEX workspace_job_ix2 ON ops.workspace_job (workspace_id, run_at) WHERE finished_at IS NULL;  -- Q25
CREATE INDEX workspace_job_ix3 ON ops.workspace_job (workspace_id, finished_at) WHERE finished_at IS NOT NULL;  -- D
```

#### E-112 실시간 사건: `ops.realtime_event`

- 범위: workspace. 주인: CP-02(`core`). `engine`은 덧붙이기만 한다. 행 정책 틀: `outbox`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싸는 속성은 `payload`뿐이다. 나머지는 `data-protection.md` 6.8절 조건을 채워 평문이다.
- outbox 쓰기: 주인은 CP-02 하나다. `engine`은 Run 상태를 바꾼 트랜잭션 안에서 사건을 덧붙여야 해서 `INSERT`만 받는다(OD-162, ADR-008 결정 5). 이 쓰기는 CP-02가 내는 outbox 덧붙이기 패키지로만 한다(`dependency-policy.md` 7.4절 규칙 10). `architecture.md` 3장 규칙 2의 예외다. 정책도 `engine`에는 덧붙이기 하나만 건다.

```sql
CREATE TABLE ops.realtime_event (  -- E-112
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  recipient_account_id uuid NOT NULL,            -- Q26, P
  seq bigint GENERATED ALWAYS AS IDENTITY,       -- Q26
  kind text NOT NULL,                            -- N
  source_ref jsonb NOT NULL,                     -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. payload
  CONSTRAINT realtime_event_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT realtime_event_uk1 UNIQUE (recipient_account_id, seq),
  CONSTRAINT realtime_event_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT realtime_event_ck1 CHECK (kind IN ('answer_chunk', 'notification', 'approval_card_update', 'read_mark')),
  CONSTRAINT realtime_event_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT realtime_event_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE ops.realtime_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.realtime_event FORCE ROW LEVEL SECURITY;
CREATE POLICY realtime_event_ws ON ops.realtime_event FOR ALL TO core, retention
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
CREATE POLICY realtime_event_engine_append ON ops.realtime_event FOR INSERT TO engine
  WITH CHECK (workspace_id = ctx.workspace_id());
CREATE POLICY realtime_event_members ON ops.realtime_event FOR SELECT TO core
  USING (recipient_account_id = ctx.account_id() AND workspace_id = ANY (ctx.member_workspaces()));
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.realtime_event TO core;
GRANT INSERT ON ops.realtime_event TO engine;
GRANT SELECT (id, workspace_id, source_ref, created_at, delete_after) ON ops.realtime_event TO retention;
GRANT DELETE, MAINTAIN ON ops.realtime_event TO retention;
CREATE INDEX realtime_event_ix1 ON ops.realtime_event (workspace_id, delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-119 설치본 작업: `ops.installation_job`

- 범위: 설치본. 주인: CP-37(`core`, `engine`). 행 정책 틀: `job_inst`(4.4절).
- 감싸는 키: 없음. 내용을 담지 않는다. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE ops.installation_job (  -- E-119
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  kind text NOT NULL,                            -- Q25
  context_kind text NOT NULL,                    -- P
  account_id uuid,                               -- P
  workspace_id uuid,                             -- D
  target_ref jsonb NOT NULL,                     -- N
  run_at timestamptz NOT NULL,                   -- Q25
  lease_owner text,                              -- Q25
  lease_expires_at timestamptz,                  -- Q25
  lease_generation bigint NOT NULL,              -- C
  attempts bigint NOT NULL,                      -- C
  finished_at timestamptz,                       -- Q25, D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT installation_job_pk PRIMARY KEY (id),
  CONSTRAINT installation_job_fk1 FOREIGN KEY (account_id) REFERENCES acct.account (id) ON DELETE CASCADE,
  CONSTRAINT installation_job_ck1 CHECK (kind IN ('market_list_fetch', 'revocation_list_fetch', 'chain_end_sign', 'installation_retention', 'account_cleanup', 'workspace_delete', 'withdrawal')),
  CONSTRAINT installation_job_ck2 CHECK (context_kind IN ('installation', 'account')),
  CONSTRAINT installation_job_ck3 CHECK ((lease_owner IS NULL) = (lease_expires_at IS NULL)),
  CONSTRAINT installation_job_ck4 CHECK ((context_kind = 'account') = (account_id IS NOT NULL)),
  CONSTRAINT installation_job_ck5 CHECK (attempts >= 0),
  CONSTRAINT installation_job_ck6 CHECK (lease_generation >= 0)
);
ALTER TABLE ops.installation_job ENABLE ROW LEVEL SECURITY;
ALTER TABLE ops.installation_job FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_job_ctx ON ops.installation_job FOR ALL TO core, engine
  USING (ctx.kind() = 'installation' OR (context_kind = 'account' AND account_id = ctx.account_id()))
  WITH CHECK (ctx.kind() = 'installation' OR (context_kind = 'account' AND account_id = ctx.account_id()));
CREATE POLICY installation_job_pick ON ops.installation_job FOR SELECT TO queue_picker
  USING (true);
CREATE POLICY installation_job_lease ON ops.installation_job FOR UPDATE TO queue_picker
  USING (true)
  WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.installation_job TO core;
GRANT SELECT, INSERT, UPDATE, DELETE ON ops.installation_job TO engine;
GRANT SELECT (id, kind, run_at, lease_owner, lease_expires_at, lease_generation, attempts, finished_at, context_kind, account_id, workspace_id) ON ops.installation_job TO queue_picker;
GRANT UPDATE (lease_owner, lease_expires_at, lease_generation) ON ops.installation_job TO queue_picker;
CREATE INDEX installation_job_ix1 ON ops.installation_job (run_at) WHERE finished_at IS NULL;  -- Q25
CREATE INDEX installation_job_ix2 ON ops.installation_job (finished_at) WHERE finished_at IS NOT NULL;  -- D
CREATE INDEX installation_job_ix3 ON ops.installation_job (account_id);  -- R
```

### 5.8 감사(`audit`, `audit_pseudo`)

#### E-24 감사 사건: `audit.audit_event`

- 범위: 설치본. 사건마다 `workspace_id`를 조건부로 갖는다. 주인: CP-10(`core`). 행 정책 틀: `audit`(4.4절).
- 감싸는 키: 감사 보관 키. 감싼 본문 `body`에 드는 속성: `actor_kind`, `actor_ref`, `target_refs`, `run_id`, `result`.
- 사슬 해시: `entry_hash`는 SHA-256이고 입력과 순서는 9.6절에 있다(`data-protection.md` 8.4절 2번). `wrapped_dek`, `key_version`, `created_at`은 넣지 않는다. 그래서 `id`와 `occurred_at`은 DB 기본값에 맡기지 않고 앱이 정해 넣는다.
- 가명 키: `actor_pseudonym`은 workspace 사건이면 workspace 가명 키, workspace가 없는 사건이면 설치본 가명 키(D-24, OD-162)로 만든다. 행위자가 agent, Plugin, 플랫폼이면 비운다.
- 대상의 가명: `target_refs`가 사람(계정)을 가리키면 계정 ID 대신 행위자와 같은 가명 키로 만든 가명을 담는다. 풀이 줄은 E-25에 둔다(OD-162, F-815 MUST 2). 그래서 탈퇴 뒤 E-25 줄을 지우면 감사 본문에도 그 사람의 평문 ID가 남지 않는다.
- 행위자 종류, 근거 Run, 결과(F-815 동작 1): `actor_kind`, `actor_ref`, `run_id`, `result`는 본문에 둔다. 본문은 SHA-256으로 사슬 해시에 들어가므로 사슬 입력 목록을 바꾸지 않고도 바꾸면 드러난다(9.6절). 조회 21번은 이 칸으로 거르지 않는다(`사실 기반 의견`: F-816 동작 2는 기간, 사건 종류, 행위자로 거른다).
- 사건 종류 코드: `event_kind`는 F-800 플랫폼 기반 영역 F-815 동작 12의 감사 사건 종류 표 코드 166개만 받는다(OD-162). 표가 원본이다.

```sql
CREATE TABLE audit.audit_event (  -- E-24
  id uuid NOT NULL,                              -- U
  workspace_id uuid,                             -- P, Q21
  event_kind text NOT NULL,                      -- Q21
  actor_pseudonym bytea,                         -- Q21
  occurred_at timestamptz NOT NULL,              -- Q21, D
  prev_hash bytea NOT NULL,                      -- V
  entry_hash bytea NOT NULL,                     -- V
  chain_seq bigint NOT NULL,                     -- V
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. actor_kind, actor_ref, target_refs, run_id, result
  CONSTRAINT audit_event_pk PRIMARY KEY (id, occurred_at),
  CONSTRAINT audit_event_ck1 CHECK (actor_pseudonym IS NULL OR octet_length(actor_pseudonym) = 32),
  CONSTRAINT audit_event_ck2 CHECK (octet_length(prev_hash) = 32),
  CONSTRAINT audit_event_ck3 CHECK (octet_length(entry_hash) = 32),
  CONSTRAINT audit_event_ck4 CHECK (event_kind IN ('account_created', 'profile_changed', 'email_changed', 'signup_invite_created', 'signup_invite_used', 'sign_in', 'mfa_changed', 'connection_paused', 'preview_notice_acknowledged', 'admin_account_reset', 'session_revoked', 'refresh_token_reused', 'reauth_completed', 'owner_approval_requested', 'owner_approval_decided', 'owner_approval_expired', 'site_grant_created', 'workspace_created', 'member_invited', 'invite_accepted', 'member_removed', 'role_changed', 'ownership_transferred', 'access_denied', 'screen_relay_viewed', 'workspace_boundary_violation', 'key_created', 'key_rotated', 'key_destroyed', 'admin_limit_changed', 'secret_stored', 'secret_released', 'secret_destroyed', 'connection_created', 'connection_scope_changed', 'connection_removed', 'connection_expired', 'model_provider_changed', 'model_provider_removed', 'retention_cut', 'audit_log_downloaded', 'operator_access_requested', 'operator_access_granted', 'operator_content_viewed', 'operator_access_revoked', 'export_requested', 'export_ready', 'export_downloaded', 'export_expired', 'deletion_requested', 'deletion_started', 'deletion_cancelled', 'deletion_completed', 'withdrawal_started', 'withdrawal_cancelled', 'withdrawal_completed', 'usage_limit_changed', 'usage_limit_reached', 'workspace_throttled', 'workspace_stopped', 'account_suspended', 'operator_action_lifted', 'false_positive_report_status_changed', 'installation_setup_completed', 'isolation_check_run', 'payment_method_connected', 'payment_token_issued', 'payment_token_used', 'payment_token_discarded', 'payment_method_disconnected', 'work_environment_created', 'work_environment_used', 'work_environment_deleted', 'customer_key_enabled', 'customer_key_disabled', 'customer_key_unlocked', 'customer_key_locked', 'service_identity_revoked', 'service_key_rotated', 'service_auth_rejections_spiked', 'agent_deleted', 'agent_status_changed', 'agent_settings_changed', 'assembly_validated', 'plugin_order_request_ignored', 'agent_revision_created', 'brain_integrity_failed', 'brain_version_created', 'brain_reverted', 'brain_version_content_erased', 'policy_relaxation_checked', 'autonomy_level_changed', 'eval_case_imported', 'regression_not_blocked', 'brain_proposal_created', 'brain_proposal_accepted', 'brain_proposal_discarded', 'brain_copied', 'workspace_policy_saved', 'workspace_policy_relaxed', 'workspace_policy_reverted', 'trigger_forgery_detected', 'run_state_changed', 'guard_block_choice_made', 'approval_requested', 'approval_decided', 'approval_scope_rejected', 'approval_expired', 'takeover_started', 'run_stopped_externally', 'action_undone', 'emergency_stop', 'pause_lifted', 'canary_detected', 'guard_blocked', 'plugin_secret_output_detected', 'allowed_destination_added', 'allowed_destination_removed', 'guard_release_granted', 'false_positive_report_deleted', 'sensitive_rule_relaxed', 'blocked_detail_choice_made', 'sandbox_limit_changed', 'isolation_runtime_changed', 'sandbox_force_killed', 'profile_version_changed', 'browser_login_captured', 'browser_login_injected', 'browser_login_destroyed', 'sandbox_artifacts_deleted', 'plugin_permission_expanded', 'plugin_tool_called', 'plugin_integrity_failed', 'plugin_undeclared_domain_blocked', 'plugin_storage_item_withheld', 'namespace_registered', 'namespace_transferred', 'publisher_rights_transferred', 'plugin_version_state_changed', 'human_review_decided', 'quarantine_shortened', 'plugin_auto_suspended', 'plugin_report_received', 'plugin_report_handled', 'plugin_report_closed', 'plugin_installed', 'plugin_removed', 'install_policy_relaxed', 'developer_mode_enabled', 'publisher_takeover_action_taken', 'takeover_signal_threshold_changed', 'custom_market_added', 'custom_market_removed', 'market_key_change_confirmed', 'install_check_completed', 'recall_list_disabled', 'recall_list_enabled', 'rating_manipulation_decided', 'knowledge_added', 'knowledge_deleted', 'knowledge_permission_changed', 'memory_confirmed', 'memory_deleted', 'memory_held', 'memory_contamination_remediated', 'memory_moved')),
  CONSTRAINT audit_event_ck5 CHECK (chain_seq > 0)
) PARTITION BY RANGE (occurred_at);
ALTER TABLE audit.audit_event ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit.audit_event FORCE ROW LEVEL SECURITY;
CREATE POLICY audit_event_append ON audit.audit_event FOR INSERT TO audit_writer
  WITH CHECK (workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation'));
CREATE POLICY audit_event_tail ON audit.audit_event FOR SELECT TO audit_writer
  USING (workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation'));
CREATE POLICY audit_event_read ON audit.audit_event FOR SELECT TO core
  USING (workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation') OR (ctx.kind() = 'installation' AND workspace_id IN (SELECT d.workspace_id FROM inst.workspace_deletion_record d)));
CREATE POLICY audit_event_ret_read ON audit.audit_event FOR SELECT TO retention
  USING (workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation') OR (ctx.kind() = 'installation' AND workspace_id IN (SELECT d.workspace_id FROM inst.workspace_deletion_record d)));
CREATE POLICY audit_event_ret_cut ON audit.audit_event FOR INSERT TO retention
  WITH CHECK ((workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation') OR (ctx.kind() = 'installation' AND workspace_id IN (SELECT d.workspace_id FROM inst.workspace_deletion_record d))) AND event_kind = 'retention_cut');
CREATE POLICY audit_event_ret_delete ON audit.audit_event FOR DELETE TO retention
  USING ((workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation') OR (ctx.kind() = 'installation' AND workspace_id IN (SELECT d.workspace_id FROM inst.workspace_deletion_record d))) AND occurred_at < ctx.retention_cutoff() AND ctx.retention_cutoff() <= now() - interval '365 days');
GRANT SELECT ON audit.audit_event TO core;
GRANT INSERT ON audit.audit_event TO audit_writer;
GRANT SELECT (workspace_id, chain_seq, entry_hash) ON audit.audit_event TO audit_writer;
GRANT SELECT (id, workspace_id, chain_seq, entry_hash, occurred_at, event_kind) ON audit.audit_event TO retention;
GRANT DELETE, INSERT, MAINTAIN ON audit.audit_event TO retention;
CREATE INDEX audit_event_ix1 ON audit.audit_event (workspace_id, occurred_at);  -- Q21
CREATE INDEX audit_event_ix2 ON audit.audit_event (workspace_id, event_kind, occurred_at);  -- Q21
CREATE INDEX audit_event_ix3 ON audit.audit_event (workspace_id, actor_pseudonym, occurred_at);  -- Q21
CREATE INDEX audit_event_ix4 ON audit.audit_event (workspace_id, chain_seq);  -- V
```

#### E-25 감사 가명 풀이 표: `audit_pseudo.pseudonym_map`

- 범위: workspace. workspace 없는 줄은 설치본. 주인: CP-10(`core`). 행 정책 틀: `pseudo`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `account_id`.
- 설치본 줄(OD-162): workspace가 없는 감사 사건의 가명 풀이 줄은 `workspace_id`를 비운다. 그 줄은 E-18 데이터 키가 아니라 설치본 데이터 키로 감싼다. 행 정책은 설치본 문맥에서만 이 줄을 보인다. 세 역할(`audit_writer`, `pseudonym_reader`, `retention`)은 모두 `core` 프로세스의 좁은 계정이다(`dependency-policy.md` 7.4절 규칙 8). 탈퇴하면 F-820이 지운다.

```sql
CREATE TABLE audit_pseudo.pseudonym_map (  -- E-25
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid,                             -- P
  pseudonym bytea NOT NULL,                      -- U, D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. account_id
  CONSTRAINT pseudonym_map_pk PRIMARY KEY (id),
  CONSTRAINT pseudonym_map_uk1 UNIQUE NULLS NOT DISTINCT (workspace_id, pseudonym),
  CONSTRAINT pseudonym_map_fk1 FOREIGN KEY (workspace_id) REFERENCES app.workspace (id),
  CONSTRAINT pseudonym_map_ck1 CHECK (octet_length(pseudonym) = 32),
  CONSTRAINT pseudonym_map_ck2 CHECK (grade = 'D-C2'),
  CONSTRAINT pseudonym_map_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE audit_pseudo.pseudonym_map ENABLE ROW LEVEL SECURITY;
ALTER TABLE audit_pseudo.pseudonym_map FORCE ROW LEVEL SECURITY;
CREATE POLICY pseudonym_map_ws ON audit_pseudo.pseudonym_map FOR ALL TO audit_writer, pseudonym_reader, retention
  USING (workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation'))
  WITH CHECK (workspace_id = ctx.workspace_id() OR (workspace_id IS NULL AND ctx.kind() = 'installation'));
GRANT INSERT ON audit_pseudo.pseudonym_map TO audit_writer;
GRANT SELECT ON audit_pseudo.pseudonym_map TO pseudonym_reader;
GRANT SELECT (id, workspace_id, pseudonym) ON audit_pseudo.pseudonym_map TO retention;
GRANT DELETE, MAINTAIN ON audit_pseudo.pseudonym_map TO retention;
```

### 5.9 설치본(`inst`)

#### E-08 설치본 초대: `inst.installation_invite`

- 범위: 설치본. 주인: CP-04(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 설치본 데이터 키. 감싼 본문 `body`에 드는 속성: `invitee_email`, `invited_by`.

```sql
CREATE TABLE inst.installation_invite (  -- E-08
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  expires_at timestamptz NOT NULL,               -- D
  invite_token_hash bytea NOT NULL,              -- U, L
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. invitee_email, invited_by
  CONSTRAINT installation_invite_pk PRIMARY KEY (id),
  CONSTRAINT installation_invite_uk1 UNIQUE (invite_token_hash),
  CONSTRAINT installation_invite_ck1 CHECK (octet_length(invite_token_hash) = 32)
);
ALTER TABLE inst.installation_invite ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.installation_invite FORCE ROW LEVEL SECURITY;
CREATE POLICY installation_invite_read ON inst.installation_invite FOR SELECT TO core
  USING (true);
CREATE POLICY installation_invite_admin ON inst.installation_invite FOR ALL TO core, retention
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
CREATE POLICY installation_invite_lookup ON inst.installation_invite FOR ALL TO core
  USING (invite_token_hash = ANY (ctx.lookup('installation_invite')))
  WITH CHECK (invite_token_hash = ANY (ctx.lookup('installation_invite')));
GRANT SELECT, INSERT, UPDATE, DELETE ON inst.installation_invite TO core;
GRANT SELECT (id, expires_at) ON inst.installation_invite TO retention;
GRANT DELETE, MAINTAIN ON inst.installation_invite TO retention;
```

#### E-12 삭제 완료 기록: `inst.workspace_deletion_record`

- 범위: workspace. 주인: CP-13(`core`). 행 정책 틀: `inst_only`(4.4절).
- 감싸는 키: 설치본 데이터 키. 감싼 본문 `body`에 드는 속성: `scope`, `counts`, `remaining`.

```sql
CREATE TABLE inst.workspace_deletion_record (  -- E-12
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  completed_at timestamptz NOT NULL,             -- D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. scope, counts, remaining
  CONSTRAINT workspace_deletion_record_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_deletion_record_uk1 UNIQUE (workspace_id)
);
ALTER TABLE inst.workspace_deletion_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.workspace_deletion_record FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_deletion_record_inst ON inst.workspace_deletion_record FOR ALL TO core, retention
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON inst.workspace_deletion_record TO core;
GRANT SELECT (id, workspace_id, completed_at) ON inst.workspace_deletion_record TO retention;
GRANT DELETE, MAINTAIN ON inst.workspace_deletion_record TO retention;
```

#### E-21 Model 제공자 조건 기록: `inst.model_provider_terms`

- 범위: 설치본. 주인: CP-09(`egress`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE inst.model_provider_terms (  -- E-21
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  provider text NOT NULL,                        -- N
  terms jsonb NOT NULL,                          -- N
  allowed_grade_cap text NOT NULL,               -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT model_provider_terms_pk PRIMARY KEY (id),
  CONSTRAINT model_provider_terms_ck1 CHECK (allowed_grade_cap IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4'))
);
ALTER TABLE inst.model_provider_terms ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.model_provider_terms FORCE ROW LEVEL SECURITY;
CREATE POLICY model_provider_terms_read ON inst.model_provider_terms FOR SELECT TO egress
  USING (true);
CREATE POLICY model_provider_terms_admin ON inst.model_provider_terms FOR ALL TO egress
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON inst.model_provider_terms TO egress;
```

#### E-28 익명 사용 집계: `inst.anonymous_usage_stat`

- 범위: 설치본. 주인: CP-12(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).
- 지표 코드: `metric`은 F-800 플랫폼 기반 영역 F-822 동작 11의 익명 집계 지표 표 코드 19개만 받는다(OD-162).

```sql
CREATE TABLE inst.anonymous_usage_stat (  -- E-28
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  period jsonb NOT NULL,                         -- N
  subject text NOT NULL,                         -- N
  metric text NOT NULL,                          -- N
  value numeric NOT NULL,                        -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT anonymous_usage_stat_pk PRIMARY KEY (id),
  CONSTRAINT anonymous_usage_stat_ck1 CHECK (metric IN ('run_count', 'model_token_count', 'model_cost', 'sandbox_seconds', 'external_request_count', 'install_count', 'active_workspace_count', 'tool_call_count', 'tool_call_failure_count', 'tool_call_duration_p50_ms', 'egress_request_count', 'egress_blocked_count', 'remote_server_no_response_count', 'search_count', 'guard_verdict_count', 'guard_block_count', 'guard_release_count', 'false_positive_report_count', 'guard_failure_count'))
);
ALTER TABLE inst.anonymous_usage_stat ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.anonymous_usage_stat FORCE ROW LEVEL SECURITY;
CREATE POLICY anonymous_usage_stat_read ON inst.anonymous_usage_stat FOR SELECT TO core
  USING (true);
CREATE POLICY anonymous_usage_stat_admin ON inst.anonymous_usage_stat FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON inst.anonymous_usage_stat TO core;
```

#### E-84 마켓 연결: `inst.market_connection`

- 범위: 설치본. 주인: CP-29(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE inst.market_connection (  -- E-84
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  kind text NOT NULL,                            -- N
  name text NOT NULL,                            -- N
  list_url text NOT NULL,                        -- N
  mirror_url text,                               -- N
  public_key_fingerprint bytea NOT NULL,         -- N
  pull_official_revocations boolean NOT NULL,    -- N
  last_list_edition bigint,                      -- N
  added_by uuid NOT NULL,                        -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT market_connection_pk PRIMARY KEY (id),
  CONSTRAINT market_connection_ck1 CHECK (octet_length(public_key_fingerprint) = 32),
  CONSTRAINT market_connection_ck2 CHECK (kind IN ('official', 'custom'))
);
ALTER TABLE inst.market_connection ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.market_connection FORCE ROW LEVEL SECURITY;
CREATE POLICY market_connection_read ON inst.market_connection FOR SELECT TO core
  USING (true);
CREATE POLICY market_connection_admin ON inst.market_connection FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON inst.market_connection TO core;
```

#### E-90 평가: `inst.rating`

- 범위: 설치본. 주인: CP-29(`core`). 행 정책 틀: `rating`(4.4절).
- 감싸는 키: 없음. `data-protection.md` 6.8절 평문 조건을 채운다. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE inst.rating (  -- E-90
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  plugin_version_id uuid NOT NULL,               -- Q24, U
  account_id uuid NOT NULL,                      -- Q24, U
  score bigint NOT NULL,                         -- N
  review text,                                   -- N
  status text NOT NULL,                          -- Q24
  publisher_reply text,                          -- N
  edited_at timestamptz,                         -- N
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- Q24
  CONSTRAINT rating_pk PRIMARY KEY (id),
  CONSTRAINT rating_uk1 UNIQUE (account_id, plugin_version_id),
  CONSTRAINT rating_ck1 CHECK (status IN ('public', 'held')),
  CONSTRAINT rating_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C0'),
  CONSTRAINT rating_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1),
  CONSTRAINT rating_ck4 CHECK (score BETWEEN 1 AND 5)
);
ALTER TABLE inst.rating ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.rating FORCE ROW LEVEL SECURITY;
CREATE POLICY rating_read ON inst.rating FOR SELECT TO core
  USING (true);
CREATE POLICY rating_write ON inst.rating FOR ALL TO core
  USING (account_id = ctx.account_id() OR ctx.kind() = 'installation')
  WITH CHECK (account_id = ctx.account_id() OR ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON inst.rating TO core;
CREATE INDEX rating_ix1 ON inst.rating (plugin_version_id, created_at DESC) WHERE status = 'public';  -- Q24
```

#### E-97 평가 조작 탐지 신호: `inst.rating_manipulation_signal`

- 범위: 설치본. 주인: CP-30(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 설치본 데이터 키. 감싼 본문 `body`에 드는 속성: `signals`, `decision`.

```sql
CREATE TABLE inst.rating_manipulation_signal (  -- E-97
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  rating_id uuid NOT NULL,                       -- R
  decided_at timestamptz,                        -- D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. signals, decision
  CONSTRAINT rating_manipulation_signal_pk PRIMARY KEY (id),
  CONSTRAINT rating_manipulation_signal_fk1 FOREIGN KEY (rating_id) REFERENCES inst.rating (id) ON DELETE CASCADE
);
ALTER TABLE inst.rating_manipulation_signal ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.rating_manipulation_signal FORCE ROW LEVEL SECURITY;
CREATE POLICY rating_manipulation_signal_read ON inst.rating_manipulation_signal FOR SELECT TO core
  USING (true);
CREATE POLICY rating_manipulation_signal_admin ON inst.rating_manipulation_signal FOR ALL TO core, retention
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON inst.rating_manipulation_signal TO core;
GRANT SELECT (id, decided_at, rating_id) ON inst.rating_manipulation_signal TO retention;
GRANT DELETE, MAINTAIN ON inst.rating_manipulation_signal TO retention;
CREATE INDEX rating_manipulation_signal_ix1 ON inst.rating_manipulation_signal (rating_id);  -- R
```

#### E-115 삭제 장부: `inst.deletion_ledger`

- 범위: workspace. 주인: CP-13(`core`). 행 정책 틀: `ledger`(4.4절).
- 감싸는 키: 설치본 데이터 키. 감싼 본문 `body`에 드는 속성: `asset_kind`, `record_id`.

```sql
CREATE TABLE inst.deletion_ledger (  -- E-115
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  deleted_at timestamptz NOT NULL,               -- Q29, D
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. asset_kind, record_id
  CONSTRAINT deletion_ledger_pk PRIMARY KEY (workspace_id, id)
);
ALTER TABLE inst.deletion_ledger ENABLE ROW LEVEL SECURITY;
ALTER TABLE inst.deletion_ledger FORCE ROW LEVEL SECURITY;
CREATE POLICY deletion_ledger_ws ON inst.deletion_ledger FOR INSERT TO core, retention
  WITH CHECK (workspace_id = ctx.workspace_id());
CREATE POLICY deletion_ledger_inst ON inst.deletion_ledger FOR ALL TO core, retention
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, DELETE ON inst.deletion_ledger TO core;
GRANT SELECT (id, workspace_id, deleted_at) ON inst.deletion_ledger TO retention;
GRANT DELETE, INSERT, MAINTAIN ON inst.deletion_ledger TO retention;
CREATE INDEX deletion_ledger_ix1 ON inst.deletion_ledger (deleted_at);  -- Q29
```

### 5.10 마켓 운영(`market`)

#### E-85 Plugin: `market.plugin`

- 범위: 마켓 운영. 주인: CP-29(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.plugin (  -- E-85
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  namespace text NOT NULL,                       -- N
  name text NOT NULL,                            -- N
  publisher_profile_id uuid NOT NULL,            -- N
  visibility text NOT NULL,                      -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT plugin_pk PRIMARY KEY (id),
  CONSTRAINT plugin_uk1 UNIQUE (market_id, namespace, name),
  CONSTRAINT plugin_fk1 FOREIGN KEY (publisher_profile_id) REFERENCES market.publisher_profile (id),
  CONSTRAINT plugin_ck1 CHECK (visibility IN ('public', 'private'))
);
ALTER TABLE market.plugin ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.plugin FORCE ROW LEVEL SECURITY;
CREATE POLICY plugin_read ON market.plugin FOR SELECT TO core
  USING (true);
CREATE POLICY plugin_admin ON market.plugin FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON market.plugin TO core;
CREATE INDEX plugin_ix1 ON market.plugin (publisher_profile_id);  -- R
```

#### E-86 Plugin 버전: `market.plugin_version`

- 범위: 마켓 운영. 주인: CP-29(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.plugin_version (  -- E-86
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  plugin_id uuid NOT NULL,                       -- N
  version text NOT NULL,                         -- N
  package_digest bytea NOT NULL,                 -- N
  manifest jsonb NOT NULL,                       -- N
  contents text NOT NULL,                        -- N
  signatures jsonb NOT NULL,                     -- N
  dependencies jsonb NOT NULL,                   -- N
  publish_status text NOT NULL,                  -- N
  developer_mode boolean NOT NULL,               -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT plugin_version_pk PRIMARY KEY (id),
  CONSTRAINT plugin_version_uk1 UNIQUE (plugin_id, version),
  CONSTRAINT plugin_version_fk1 FOREIGN KEY (plugin_id) REFERENCES market.plugin (id),
  CONSTRAINT plugin_version_ck1 CHECK (octet_length(package_digest) = 32),
  CONSTRAINT plugin_version_ck2 CHECK (publish_status IN ('received', 'verifying', 'in_review', 'rejected', 'changes_requested', 'passed', 'quarantined', 'published'))
);
ALTER TABLE market.plugin_version ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.plugin_version FORCE ROW LEVEL SECURITY;
CREATE POLICY plugin_version_read ON market.plugin_version FOR SELECT TO core
  USING (true);
CREATE POLICY plugin_version_admin ON market.plugin_version FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON market.plugin_version TO core;
CREATE INDEX plugin_version_ix1 ON market.plugin_version (package_digest);  -- R
```

#### E-87 Verification report: `market.verification_report`

- 범위: 마켓 운영. 주인: CP-30(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.verification_report (  -- E-87
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  plugin_version_id uuid NOT NULL,               -- N
  stage_results jsonb NOT NULL,                  -- N
  tool_checks jsonb,                             -- N
  detail jsonb NOT NULL,                         -- N
  listing_summary text NOT NULL,                 -- N
  report_digest bytea NOT NULL,                  -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT verification_report_pk PRIMARY KEY (id),
  CONSTRAINT verification_report_fk1 FOREIGN KEY (plugin_version_id) REFERENCES market.plugin_version (id),
  CONSTRAINT verification_report_ck1 CHECK (octet_length(report_digest) = 32)
);
ALTER TABLE market.verification_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.verification_report FORCE ROW LEVEL SECURITY;
CREATE POLICY verification_report_read ON market.verification_report FOR SELECT TO core
  USING (true);
CREATE POLICY verification_report_admin ON market.verification_report FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON market.verification_report TO core;
CREATE INDEX verification_report_ix1 ON market.verification_report (plugin_version_id);  -- R
```

#### E-88 Listing: `market.listing`

- 범위: 마켓 운영. 주인: CP-29(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.listing (  -- E-88
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  plugin_id uuid NOT NULL,                       -- N
  description text NOT NULL,                     -- N
  permission_summary jsonb NOT NULL,             -- N
  metrics jsonb,                                 -- N
  rating_summary jsonb,                          -- N
  verification_summary uuid NOT NULL,            -- N
  status text NOT NULL,                          -- N
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT listing_pk PRIMARY KEY (id),
  CONSTRAINT listing_fk1 FOREIGN KEY (plugin_id) REFERENCES market.plugin (id),
  CONSTRAINT listing_fk2 FOREIGN KEY (verification_summary) REFERENCES market.verification_report (id),
  CONSTRAINT listing_ck1 CHECK (status IN ('public', 'delisted')),
  CONSTRAINT listing_ck2 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C0'),
  CONSTRAINT listing_ck3 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE market.listing ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.listing FORCE ROW LEVEL SECURITY;
CREATE POLICY listing_read ON market.listing FOR SELECT TO core
  USING (true);
CREATE POLICY listing_admin ON market.listing FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON market.listing TO core;
CREATE INDEX listing_ix1 ON market.listing (plugin_id);  -- R
CREATE INDEX listing_ix2 ON market.listing (verification_summary);  -- R
```

#### E-89 Publisher 공개 프로필: `market.publisher_profile`

- 범위: 마켓 운영. 주인: CP-29(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.publisher_profile (  -- E-89
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  display_name text NOT NULL,                    -- N
  namespace_record_id uuid NOT NULL,             -- N
  notice text NOT NULL,                          -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT publisher_profile_pk PRIMARY KEY (id),
  CONSTRAINT publisher_profile_fk1 FOREIGN KEY (namespace_record_id) REFERENCES market.namespace_verification (id),
  CONSTRAINT publisher_profile_ck1 CHECK (notice IN ('none', 'owner_changed', 'under_review'))
);
ALTER TABLE market.publisher_profile ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.publisher_profile FORCE ROW LEVEL SECURITY;
CREATE POLICY publisher_profile_read ON market.publisher_profile FOR SELECT TO core
  USING (true);
CREATE POLICY publisher_profile_admin ON market.publisher_profile FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON market.publisher_profile TO core;
CREATE INDEX publisher_profile_ix1 ON market.publisher_profile (namespace_record_id);  -- R
```

#### E-93 이름공간 검증 기록: `market.namespace_verification`

- 범위: 마켓 운영. 주인: CP-30(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.namespace_verification (  -- E-93
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  namespace text NOT NULL,                       -- N
  method text NOT NULL,                          -- N
  verified_at timestamptz NOT NULL,              -- N
  status text NOT NULL,                          -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT namespace_verification_pk PRIMARY KEY (id),
  CONSTRAINT namespace_verification_ck1 CHECK (status IN ('valid', 'ended', 'investigating')),
  CONSTRAINT namespace_verification_ck2 CHECK (method IN ('code_host_account', 'dns_record', 'http_file'))
);
ALTER TABLE market.namespace_verification ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.namespace_verification FORCE ROW LEVEL SECURITY;
CREATE POLICY namespace_verification_read ON market.namespace_verification FOR SELECT TO core
  USING (true);
CREATE POLICY namespace_verification_admin ON market.namespace_verification FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON market.namespace_verification TO core;
```

#### E-94 Plugin 신고: `market.plugin_report`

- 범위: 마켓 운영. 주인: CP-30(`core`). 행 정책 틀: `report`(4.4절).
- 감싸는 키: 마켓 운영 데이터 키. 감싼 본문 `body`에 드는 속성: `reporter`, `text`, `status`.

```sql
CREATE TABLE market.plugin_report (  -- E-94
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  plugin_version_id uuid NOT NULL,               -- R
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- D
  delete_after timestamptz,                      -- Q17, D
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. reporter, text, status
  CONSTRAINT plugin_report_pk PRIMARY KEY (id),
  CONSTRAINT plugin_report_fk1 FOREIGN KEY (plugin_version_id) REFERENCES market.plugin_version (id),
  CONSTRAINT plugin_report_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C2'),
  CONSTRAINT plugin_report_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE market.plugin_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.plugin_report FORCE ROW LEVEL SECURITY;
CREATE POLICY plugin_report_admin ON market.plugin_report FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
CREATE POLICY plugin_report_report ON market.plugin_report FOR INSERT TO core
  WITH CHECK (ctx.account_id() IS NOT NULL);
GRANT SELECT, INSERT, UPDATE, DELETE ON market.plugin_report TO core;
CREATE INDEX plugin_report_ix1 ON market.plugin_report (plugin_version_id);  -- R
CREATE INDEX plugin_report_ix2 ON market.plugin_report (delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

#### E-95 사람 검토 기록: `market.human_review`

- 범위: 마켓 운영. 주인: CP-30(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.human_review (  -- E-95
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  plugin_version_id uuid NOT NULL,               -- N
  reviewer text NOT NULL,                        -- N
  verdict text NOT NULL,                         -- N
  reason text NOT NULL,                          -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT human_review_pk PRIMARY KEY (id),
  CONSTRAINT human_review_fk1 FOREIGN KEY (plugin_version_id) REFERENCES market.plugin_version (id),
  CONSTRAINT human_review_ck1 CHECK (verdict IN ('pass', 'reject', 'request_changes'))
);
ALTER TABLE market.human_review ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.human_review FORCE ROW LEVEL SECURITY;
CREATE POLICY human_review_read ON market.human_review FOR SELECT TO core
  USING (true);
CREATE POLICY human_review_admin ON market.human_review FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT, UPDATE, DELETE ON market.human_review TO core;
CREATE INDEX human_review_ix1 ON market.human_review (plugin_version_id);  -- R
```

#### E-96 회수 기록: `market.revocation_record`

- 범위: 마켓 운영. 주인: CP-29(`core`). 행 정책 틀: `inst`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE market.revocation_record (  -- E-96
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  market_id uuid NOT NULL,                       -- P
  target jsonb NOT NULL,                         -- N
  state text NOT NULL,                           -- N
  reason_category text NOT NULL,                 -- N
  reason text NOT NULL,                          -- N
  investigation text,                            -- N
  set_by text NOT NULL,                          -- N
  target_plugin_version_id uuid,                 -- Q1
  target_digest bytea,                           -- Q1
  created_at timestamptz NOT NULL DEFAULT now(), -- Q1
  CONSTRAINT revocation_record_pk PRIMARY KEY (id),
  CONSTRAINT revocation_record_ck1 CHECK (target_digest IS NULL OR octet_length(target_digest) = 32),
  CONSTRAINT revocation_record_ck2 CHECK (state IN ('deprecated', 'suspended', 'revoked', 'published')),
  CONSTRAINT revocation_record_ck3 CHECK (set_by IN ('publisher', 'market_operator', 'automatic')),
  CONSTRAINT revocation_record_ck4 CHECK (reason_category IN ('security', 'rights', 'not_working', 'author_request')),
  CONSTRAINT revocation_record_ck5 CHECK (num_nonnulls(target_plugin_version_id, target_digest) = 1)
);
ALTER TABLE market.revocation_record ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.revocation_record FORCE ROW LEVEL SECURITY;
CREATE POLICY revocation_record_read ON market.revocation_record FOR SELECT TO core
  USING (true);
CREATE POLICY revocation_record_admin ON market.revocation_record FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
GRANT SELECT, INSERT ON market.revocation_record TO core;
CREATE INDEX revocation_record_ix1 ON market.revocation_record (target_plugin_version_id, created_at DESC) WHERE target_plugin_version_id IS NOT NULL;  -- Q1
CREATE INDEX revocation_record_ix2 ON market.revocation_record (target_digest, created_at DESC) WHERE target_digest IS NOT NULL;  -- Q1
```

#### E-118 D-C3 곁 값(E-94 몫): `market.plugin_report_c3_value`

- 범위: 마켓 운영. 주인: CP-30(`core`). 행 정책 틀: `report`(4.4절).
- 감싸는 키: 마켓 운영 데이터 키. E-94의 `D-C3` 곁 값이다. 마켓 운영 데이터 키로 감싼다(`data-protection.md` 6.7절 E-94 행). 감싼 본문 `body`에 드는 속성: `value`, `dc3_kind`.

```sql
CREATE TABLE market.plugin_report_c3_value (  -- E-118
  id uuid NOT NULL DEFAULT gen_random_uuid(),  -- U
  market_id uuid NOT NULL,                     -- P
  report_id uuid NOT NULL,                     -- R, Q30. `owner_ref`의 E-94 레코드
  created_at timestamptz NOT NULL DEFAULT now(),  -- D
  delete_after timestamptz,                    -- Q17, D. E-94를 따른다
  wrapped_dek bytea NOT NULL,                  -- K
  key_version integer NOT NULL,                -- K
  body bytea NOT NULL,                         -- K. value, dc3_kind
  CONSTRAINT plugin_report_c3_value_pk PRIMARY KEY (id),
  CONSTRAINT plugin_report_c3_value_fk1 FOREIGN KEY (report_id) REFERENCES market.plugin_report (id) ON DELETE CASCADE
);
ALTER TABLE market.plugin_report_c3_value ENABLE ROW LEVEL SECURITY;
ALTER TABLE market.plugin_report_c3_value FORCE ROW LEVEL SECURITY;
CREATE POLICY plugin_report_c3_value_admin ON market.plugin_report_c3_value FOR ALL TO core
  USING (ctx.kind() = 'installation')
  WITH CHECK (ctx.kind() = 'installation');
CREATE POLICY plugin_report_c3_value_report ON market.plugin_report_c3_value FOR INSERT TO core
  WITH CHECK (ctx.account_id() IS NOT NULL);
GRANT SELECT, INSERT, UPDATE, DELETE ON market.plugin_report_c3_value TO core;
CREATE INDEX plugin_report_c3_value_ix1 ON market.plugin_report_c3_value (report_id);  -- Q30
CREATE INDEX plugin_report_c3_value_ix2 ON market.plugin_report_c3_value (delete_after) WHERE delete_after IS NOT NULL;  -- Q17
```

### 5.11 플랫폼 판(`platform`)

#### E-38 플랫폼 템플릿 판: `platform.template_edition`

- 범위: 플랫폼. 주인: CP-15(`core`). 행 정책 틀: `platform`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE platform.template_edition (  -- E-38
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  description text NOT NULL,                     -- N
  assembly_copy jsonb NOT NULL,                  -- N
  brain_draft text NOT NULL,                     -- N
  needed_connections jsonb NOT NULL,             -- N
  sample_inputs jsonb,                           -- N
  edition bigint NOT NULL,                       -- N
  content_hash bytea NOT NULL,                   -- V
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT template_edition_pk PRIMARY KEY (id),
  CONSTRAINT template_edition_uk1 UNIQUE (edition),
  CONSTRAINT template_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
ALTER TABLE platform.template_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.template_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY template_edition_read ON platform.template_edition FOR SELECT TO core
  USING (true);
CREATE POLICY template_edition_append ON platform.template_edition FOR INSERT TO migrator
  WITH CHECK (true);
GRANT SELECT ON platform.template_edition TO core;
```

#### E-39 짝 표 판: `platform.slot_table_edition`

- 범위: 플랫폼. 주인: CP-15(`core`). 행 정책 틀: `platform`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE platform.slot_table_edition (  -- E-39
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  edition bigint NOT NULL,                       -- N
  pairs jsonb NOT NULL,                          -- N
  content_hash bytea NOT NULL,                   -- V
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT slot_table_edition_pk PRIMARY KEY (id),
  CONSTRAINT slot_table_edition_uk1 UNIQUE (edition),
  CONSTRAINT slot_table_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
ALTER TABLE platform.slot_table_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.slot_table_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY slot_table_edition_read ON platform.slot_table_edition FOR SELECT TO core
  USING (true);
CREATE POLICY slot_table_edition_append ON platform.slot_table_edition FOR INSERT TO migrator
  WITH CHECK (true);
GRANT SELECT ON platform.slot_table_edition TO core;
```

#### E-50 Brain assembler 정의 판: `platform.assembler_definition_edition`

- 범위: 플랫폼. 주인: CP-19(`engine`). 행 정책 틀: `platform`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE platform.assembler_definition_edition (  -- E-50
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  edition bigint NOT NULL,                       -- N
  definition jsonb NOT NULL,                     -- N
  content_hash bytea NOT NULL,                   -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT assembler_definition_edition_pk PRIMARY KEY (id),
  CONSTRAINT assembler_definition_edition_uk1 UNIQUE (edition),
  CONSTRAINT assembler_definition_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
ALTER TABLE platform.assembler_definition_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.assembler_definition_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY assembler_definition_edition_read ON platform.assembler_definition_edition FOR SELECT TO engine
  USING (true);
CREATE POLICY assembler_definition_edition_append ON platform.assembler_definition_edition FOR INSERT TO migrator
  WITH CHECK (true);
GRANT SELECT ON platform.assembler_definition_edition TO engine;
```

#### E-67 매번 묻는 행동 표 판: `platform.always_ask_action_edition`

- 범위: 플랫폼. 주인: CP-22(`engine`). 행 정책 틀: `platform`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE platform.always_ask_action_edition (  -- E-67
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  edition bigint NOT NULL,                       -- N
  action_kinds jsonb NOT NULL,                   -- N
  content_hash bytea NOT NULL,                   -- V
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT always_ask_action_edition_pk PRIMARY KEY (id),
  CONSTRAINT always_ask_action_edition_uk1 UNIQUE (edition),
  CONSTRAINT always_ask_action_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
ALTER TABLE platform.always_ask_action_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.always_ask_action_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY always_ask_action_edition_read ON platform.always_ask_action_edition FOR SELECT TO engine
  USING (true);
CREATE POLICY always_ask_action_edition_append ON platform.always_ask_action_edition FOR INSERT TO migrator
  WITH CHECK (true);
GRANT SELECT ON platform.always_ask_action_edition TO engine;
```

#### E-81 Sandbox profile 정의 판: `platform.sandbox_profile_edition`

- 범위: 플랫폼. 주인: CP-25(`sandboxd`). 행 정책 틀: `platform`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE platform.sandbox_profile_edition (  -- E-81
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  profile_name text NOT NULL,                    -- N
  edition bigint NOT NULL,                       -- N
  spec jsonb NOT NULL,                           -- N
  content_hash bytea NOT NULL,                   -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT sandbox_profile_edition_pk PRIMARY KEY (id),
  CONSTRAINT sandbox_profile_edition_uk1 UNIQUE (profile_name, edition),
  CONSTRAINT sandbox_profile_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
ALTER TABLE platform.sandbox_profile_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE platform.sandbox_profile_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY sandbox_profile_edition_read ON platform.sandbox_profile_edition FOR SELECT TO sandboxd
  USING (true);
CREATE POLICY sandbox_profile_edition_append ON platform.sandbox_profile_edition FOR INSERT TO migrator
  WITH CHECK (true);
GRANT SELECT ON platform.sandbox_profile_edition TO sandboxd;
```

### 5.12 표를 두지 않는 엔티티

아래 8개 엔티티는 PostgreSQL 표가 없다. 키는 `keys`의 키 저장 공간에 두고, 나머지는 파일이나 표준 출력이다. 키 저장 공간의 영역 셋(백업 영역, 백업 밖 영역, 데이터 밖 파일), 키 하나에 기록 하나인 기록 꼴, 키 백업 자리는 `data-protection.md` 6.14절이 정했다. 저장 매체만 Phase 4가 정한다.

| 엔티티 | 표를 두지 않는 까닭 |
|---|---|
| E-09 초기 설정 코드 | 권한을 좁힌 파일에 해시만 둔다(F-800 플랫폼 기반 영역의 F-824, `data-model.md` 3.7절 규칙 6) |
| E-17 플랫폼 키 | `keys`의 키 저장 공간 백업 영역. 감사 사슬 끝 서명 키의 비밀 부분만 백업 밖 영역이다. 루트 보호 키 파일은 데이터 밖 파일이다(`data-model.md` 3.7절 규칙 5, `data-protection.md` 6.14절) |
| E-18 workspace 키 묶음 | `keys`의 키 저장 공간 백업 영역. 데이터 저장소와 데이터 백업에 두지 않는다(`data-model.md` 3.7절 규칙 5, `data-protection.md` 6.4절, 6.14절) |
| E-19 Run 키 | `keys`의 키 저장 공간 백업 밖 영역. 키 백업에도 넣지 않는다(DP-04, `data-protection.md` 6.14절) |
| E-20 사용자 보유 키 봉투 | `keys`의 키 저장 공간 백업 영역(`data-model.md` 3.7절 규칙 5, `data-protection.md` 6.14절) |
| E-26 운영 로그 항목 | 역할마다 표준 출력으로 낸다(ADR-012 결정 2) |
| E-116 계정 키 | `keys`의 키 저장 공간 백업 영역(`data-model.md` 3.7절 규칙 5, `data-protection.md` 6.14절). 처음 판은 ADR-010 결정 9의 계정 범위 표 목록과 어긋났다. OD-161이 목록에서 뺐다 |
| E-117 설치본 접속 비밀 | 역할마다 권한을 좁힌 파일(ADR-014 결정 7, ADR-016 결정 8) |

---

## 6. 가드 DB 표

가드 DB는 `guard`만 접속한다(ADR-015 결정 2). 문맥 함수는 본 DB와 같은 `ctx` 스키마를 가드 DB에도 만든다. `EXECUTE`는 `guard`에만 준다. 가드 DB에는 본 DB를 가리키는 참조 제약이 없다. DB가 다르기 때문이다.

E-69와 E-71은 E-19 Run 키로 감싼다. Run이 끝나면 `engine`의 알림을 받아 `guard`가 지운다(ADR-015 결정 6). E-19는 `keys`의 키 저장 공간에 있다. 가드 DB의 표에는 `D-C3` 곁 값이 없다. E-69와 E-71은 Run 키로 통째로 감싸고 Run과 함께 사라지기 때문이다(`사실 기반 의견`: `data-model.md` E-69, E-71 상세).

```sql
-- 가드 DB에서 guard_migrator로 실행한다.
REVOKE ALL ON SCHEMA public FROM PUBLIC;
CREATE SCHEMA ctx AUTHORIZATION guard_migrator;
CREATE SCHEMA guard AUTHORIZATION guard_migrator;
-- ctx 함수 여섯은 4.3절과 같다.
REVOKE EXECUTE ON ALL FUNCTIONS IN SCHEMA ctx FROM PUBLIC;
GRANT USAGE ON SCHEMA ctx, guard TO guard;
GRANT EXECUTE ON ALL FUNCTIONS IN SCHEMA ctx TO guard;
```

#### E-69 가명 처리 대응표: `guard.pseudonym_mapping`

- 범위: Run. 주인: CP-23(`guard`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-19 Run 키. 감싼 본문 `body`에 드는 속성: `placeholder`, `original`, `data_kind`.

```sql
CREATE TABLE guard.pseudonym_mapping (  -- E-69
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  run_id uuid NOT NULL,                          -- P, D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. placeholder, original, data_kind
  CONSTRAINT pseudonym_mapping_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT pseudonym_mapping_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4') AND grade >= 'D-C3'),
  CONSTRAINT pseudonym_mapping_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.pseudonym_mapping ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.pseudonym_mapping FORCE ROW LEVEL SECURITY;
CREATE POLICY pseudonym_mapping_ws ON guard.pseudonym_mapping FOR ALL TO guard
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.pseudonym_mapping TO guard;
CREATE INDEX pseudonym_mapping_ix1 ON guard.pseudonym_mapping (workspace_id, run_id);  -- D
```

#### E-70 canary 값: `guard.canary_value`

- 범위: workspace. 주인: CP-23(`guard`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `value`.

```sql
CREATE TABLE guard.canary_value (  -- E-70
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  generation bigint NOT NULL,                    -- U
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. value
  CONSTRAINT canary_value_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT canary_value_uk1 UNIQUE (workspace_id, generation),
  CONSTRAINT canary_value_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT canary_value_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.canary_value ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.canary_value FORCE ROW LEVEL SECURITY;
CREATE POLICY canary_value_ws ON guard.canary_value FOR ALL TO guard
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.canary_value TO guard;
```

#### E-71 Run 누적 검사 상태: `guard.run_accumulation`

- 범위: Run. 주인: CP-23(`guard`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-19 Run 키. 감싼 본문 `body`에 드는 속성: `accumulated`.

```sql
CREATE TABLE guard.run_accumulation (  -- E-71
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  run_id uuid NOT NULL,                          -- P, U, D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  suspicion boolean NOT NULL DEFAULT false,      -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. accumulated
  CONSTRAINT run_accumulation_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT run_accumulation_uk1 UNIQUE (workspace_id, run_id),
  CONSTRAINT run_accumulation_ck1 CHECK (grade IN ('D-C0', 'D-C1', 'D-C2', 'D-C3', 'D-C4')),
  CONSTRAINT run_accumulation_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.run_accumulation ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.run_accumulation FORCE ROW LEVEL SECURITY;
CREATE POLICY run_accumulation_ws ON guard.run_accumulation FOR ALL TO guard
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.run_accumulation TO guard;
```

#### E-72 오탐 신고: `guard.false_positive_report`

- 범위: 설치본. 주인: CP-24(`guard`). 행 정책 틀: `guard_open`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).

```sql
CREATE TABLE guard.false_positive_report (  -- E-72
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  verdict_ref jsonb NOT NULL,                    -- N
  explanation text,                              -- N
  status text NOT NULL,                          -- N
  handled_at timestamptz,                        -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT false_positive_report_pk PRIMARY KEY (id),
  CONSTRAINT false_positive_report_ck1 CHECK (status IN ('received', 'handled'))
);
ALTER TABLE guard.false_positive_report ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.false_positive_report FORCE ROW LEVEL SECURITY;
CREATE POLICY false_positive_report_all ON guard.false_positive_report FOR ALL TO guard
  USING (true)
  WITH CHECK (true);
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.false_positive_report TO guard;
CREATE INDEX false_positive_report_ix1 ON guard.false_positive_report (handled_at) WHERE handled_at IS NOT NULL;  -- D
```

#### E-73 플랫폼 안전 정책 묶음 판: `guard.safety_policy_edition`

- 범위: 플랫폼. 주인: CP-24(`guard`). 행 정책 틀: `platform`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).
- 새 판: `guard`가 하루 한 번 `egress`로 서명한 판을 받아 서명과 판 번호를 확인한 뒤 덧붙인다(ADR-015 결정 7). 첫 판과 덧붙이기 정책: 배포물에 든 첫 판은 이전 때 `guard_migrator`가 넣고, 그 뒤 판은 `guard`가 덧붙인다(OD-162, ADR-015 결정 7). 그래서 덧붙이기 정책을 두 계정에 건다. 고치기와 지우기 정책은 두 계정 모두 없다.

```sql
CREATE TABLE guard.safety_policy_edition (  -- E-73
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  edition bigint NOT NULL,                       -- N
  policy_text text NOT NULL,                     -- N
  safety_cases jsonb NOT NULL,                   -- N
  content_hash bytea NOT NULL,                   -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT safety_policy_edition_pk PRIMARY KEY (id),
  CONSTRAINT safety_policy_edition_uk1 UNIQUE (edition),
  CONSTRAINT safety_policy_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
ALTER TABLE guard.safety_policy_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.safety_policy_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY safety_policy_edition_read ON guard.safety_policy_edition FOR SELECT TO guard
  USING (true);
CREATE POLICY safety_policy_edition_append ON guard.safety_policy_edition FOR INSERT TO guard, guard_migrator
  WITH CHECK (true);
GRANT SELECT, INSERT ON guard.safety_policy_edition TO guard;
```

#### E-74 탐지 규칙 묶음 판: `guard.detection_rule_edition`

- 범위: 플랫폼. 주인: CP-24(`guard`). 행 정책 틀: `platform`(4.4절).
- 감싸는 키: 없음. 호스트 저장 암호화. 모든 칸이 평문이다(`data-protection.md` 6.7절).
- 새 판: `guard`가 하루 한 번 `egress`로 서명한 판을 받아 서명과 내용 해시를 확인한 뒤 덧붙인다(ADR-015 결정 7, F-400 가드 영역의 F-480). 첫 판과 덧붙이기 정책: 배포물에 든 첫 판은 이전 때 `guard_migrator`가 넣고, 그 뒤 판은 `guard`가 덧붙인다(OD-162, ADR-015 결정 7). 그래서 덧붙이기 정책을 두 계정에 건다. 고치기와 지우기 정책은 두 계정 모두 없다.
- 서명 길이: `signature`는 해시가 아니라 서명 값이다. 서명 방식이 아직 정해지지 않아 길이를 검사하지 않는다(`data-model.md` 2.1절 `서명`).

```sql
CREATE TABLE guard.detection_rule_edition (  -- E-74
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  edition bigint NOT NULL,                       -- N
  rules jsonb NOT NULL,                          -- N
  signature jsonb NOT NULL,                      -- N
  content_hash bytea NOT NULL,                   -- N
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  CONSTRAINT detection_rule_edition_pk PRIMARY KEY (id),
  CONSTRAINT detection_rule_edition_uk1 UNIQUE (edition),
  CONSTRAINT detection_rule_edition_ck1 CHECK (octet_length(content_hash) = 32)
);
ALTER TABLE guard.detection_rule_edition ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.detection_rule_edition FORCE ROW LEVEL SECURITY;
CREATE POLICY detection_rule_edition_read ON guard.detection_rule_edition FOR SELECT TO guard
  USING (true);
CREATE POLICY detection_rule_edition_append ON guard.detection_rule_edition FOR INSERT TO guard, guard_migrator
  WITH CHECK (true);
GRANT SELECT, INSERT ON guard.detection_rule_edition TO guard;
```

#### E-75 workspace 가드 규칙: `guard.workspace_guard_rule`

- 범위: workspace. 주인: CP-24(`guard`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `kind`, `rule`, `added_by`.

```sql
CREATE TABLE guard.workspace_guard_rule (  -- E-75
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. kind, rule, added_by
  CONSTRAINT workspace_guard_rule_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT workspace_guard_rule_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT workspace_guard_rule_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.workspace_guard_rule ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.workspace_guard_rule FORCE ROW LEVEL SECURITY;
CREATE POLICY workspace_guard_rule_ws ON guard.workspace_guard_rule FOR ALL TO guard
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.workspace_guard_rule TO guard;
```

#### E-76 예외 항목: `guard.exception_entry`

- 범위: workspace. 주인: CP-24(`guard`). 행 정책 틀: `ws`(4.4절).
- 감싸는 키: E-18 데이터 키. 감싼 본문 `body`에 드는 속성: `value_fingerprint`, `fingerprint_key_version`, `scope`, `reason`, `granted_by`.

```sql
CREATE TABLE guard.exception_entry (  -- E-76
  id uuid NOT NULL DEFAULT gen_random_uuid(),    -- U
  workspace_id uuid NOT NULL,                    -- P
  expires_at timestamptz,                        -- D
  grade text NOT NULL,                           -- G
  provenance text[] NOT NULL,                    -- G
  created_at timestamptz NOT NULL DEFAULT now(), -- O
  wrapped_dek bytea NOT NULL,                    -- K
  key_version integer NOT NULL,                  -- K
  body bytea NOT NULL,                           -- K. value_fingerprint, fingerprint_key_version, scope, reason, granted_by
  CONSTRAINT exception_entry_pk PRIMARY KEY (workspace_id, id),
  CONSTRAINT exception_entry_ck1 CHECK (grade = 'D-C1'),
  CONSTRAINT exception_entry_ck2 CHECK (provenance <@ ARRAY['owner', 'platform', 'external', 'model']::text[] AND cardinality(provenance) >= 1)
);
ALTER TABLE guard.exception_entry ENABLE ROW LEVEL SECURITY;
ALTER TABLE guard.exception_entry FORCE ROW LEVEL SECURITY;
CREATE POLICY exception_entry_ws ON guard.exception_entry FOR ALL TO guard
  USING (workspace_id = ctx.workspace_id())
  WITH CHECK (workspace_id = ctx.workspace_id());
GRANT SELECT, INSERT, UPDATE, DELETE ON guard.exception_entry TO guard;
```

---

## 7. 운영 표

OD-160은 운영 표를 데이터 자산으로 올리지 않고, 조건을 적어 물리 스키마에서 확인하라고 했다(`사실`). 조건은 ADR-016 결정 10에 있다. 아래가 그 대조다.

| 조건 | E-111 `ops.workspace_job` | E-119 `ops.installation_job` | E-112 `ops.realtime_event` |
|---|---|---|---|
| 범위는 원천을 따른다 | workspace. `workspace_id`가 범위 키다 | 설치본. 계정 작업은 `account_id`를 갖는다 | workspace. `workspace_id`가 범위 키다 |
| 등급은 원천을 따른다 | `D-C1`. 내용을 담지 않는다 | `D-C1`. 내용을 담지 않는다 | `grade` 칸. 하한 `D-C2` |
| 지우기는 원천을 따른다 | 대상 Run이나 workspace를 지우면 `retention`이 지운다 | 계정을 지우면 `CASCADE`로 사라진다 | 원본(E-100, E-101)을 지우면 `source_ref`로 찾아 지운다 |
| 작업 표는 감싸지 않는다 | 봉투 칸이 없다 | 봉투 칸이 없다 | 해당 없음 |
| outbox의 `payload`는 workspace 데이터 키로 감싼다 | 해당 없음 | 해당 없음 | `payload`만 `body`에 든다 |
| `D-C3` 조각은 outbox에 싣지 않고 참조만 싣는다 | 해당 없음 | 해당 없음 | 앱 규칙이다. DB는 본문을 보지 못한다(12장 9번) |
| 끝난 작업은 7일 | `finished_at` 색인으로 `retention`이 지운다 | `finished_at` 색인으로 `core`가 설치본 문맥에서 지운다 | 해당 없음 |
| outbox는 24시간 | 해당 없음 | 해당 없음 | `delete_after`로 `retention`이 지운다 |

`사실 기반 의견`: 여덟 조건 가운데 일곱은 DDL로 확인된다. `D-C3` 조각을 싣지 않는 조건은 본문 안의 일이라 DB가 확인하지 못한다. Phase 4의 시험으로 확인한다.

**꺼내기 흐름.** CP-37이 `queue_picker`로 줄을 잡고, 앱 계정과 문맥으로 바꿔 일을 한다(ADR-003 결정 2).

```sql
-- queue_picker 연결. 문맥을 걸지 않는다. 정책 workspace_job_pick, workspace_job_lease.
BEGIN;
SELECT workspace_id, id, kind FROM ops.workspace_job
 WHERE finished_at IS NULL AND run_at <= now()
   AND (lease_expires_at IS NULL OR lease_expires_at < now())
 ORDER BY run_at LIMIT 1
 FOR UPDATE SKIP LOCKED;                                        -- 조회 25번
UPDATE ops.workspace_job
   SET lease_owner = '<실행기 인스턴스>', lease_expires_at = now() + interval '30 seconds',
       lease_generation = lease_generation + 1
 WHERE workspace_id = '<위 결과>' AND id = '<위 결과>';
COMMIT;
-- 이어서 core나 engine 연결에서 workspace 문맥을 걸고 일을 한다.
```

`사실`: `FOR UPDATE`는 고른 표의 칸 하나 이상에 `UPDATE` 권한을 요구한다. `SKIP LOCKED`는 큐 같은 표에서 여러 소비자가 다투지 않게 하는 데 쓸 수 있다(https://www.postgresql.org/docs/18/sql-select.html). `queue_picker`는 임대 칸 셋에만 `UPDATE`를 받는다. 그래서 이 흐름이 돈다(`사실 기반 의견`).

SaaS에서 workspace를 돌아가며 고르는 일(ADR-003 결정 11)은 `(workspace_id, run_at)` 색인으로 한다. 직전에 고른 workspace 다음부터 찾는다(`의견`).

**표가 아닌 운영 상태.** 아래는 DB 표가 아니다.

1. 새 작업과 멈춤 알림은 `NOTIFY`로 보낸다(ADR-003 결정 9, 10). 실시간 사건을 쓴 트랜잭션도 `NOTIFY`를 보낸다(ADR-008 결정 5). 1초 폴링이 뒤를 받친다.
2. 접근 토큰 캐시 무효화도 `NOTIFY`다(ADR-009). 받는 쪽은 알림을 힌트로만 쓰고 DB를 다시 읽는다(12장 10번).
3. 사슬 끝 서명 파일은 `keys` OS 사용자가 쓰고 `core`가 읽는다(ADR-012 결정 6).

---

## 8. 조회 30개와 색인

`data-model.md` 8장의 조회마다 색인을 하나 이상 둔다. 고유 제약이 색인을 겸하는 곳은 그렇게 적었다. 색인은 `workspace_id`로 시작한다(ADR-016 결정 13). 그렇지 않은 색인은 아래 표 다음에 까닭을 적었다.

| 조회 | 무엇 | 표 | 색인 |
|---|---|---|---|
| 1 | 실행 전 확인에서 이 Plugin 버전이나 digest가 회수됐는지 | `market.revocation_record` | `revocation_record_ix1` (target_plugin_version_id, created_at DESC) WHERE target_plugin_version_id IS NOT NULL<br>`revocation_record_ix2` (target_digest, created_at DESC) WHERE target_digest IS NOT NULL |
| 2 | 이 agent의 `live` revision | `app.revision_label` | 고유 제약 `revision_label_uk1`이 색인이다 |
| 3 | 조립 결과 캐시 | `app.assembly_cache` | 고유 제약 `assembly_cache_uk1`이 색인이다 |
| 4 | 같은 이벤트를 이미 처리했는지 | `app.processed_event` | 고유 제약 `processed_event_uk1`이 색인이다 |
| 5 | 같은 멱등 키로 이미 바깥을 바꿨는지 | `app.idempotency_record` | 고유 제약 `idempotency_record_uk1`이 색인이다 |
| 6 | 처음 보는 수신자인지 | `app.approved_recipient` | 고유 제약 `approved_recipient_uk1`이 색인이다 |
| 7 | 쓸 수 있는 사이트 범위 허락 | `app.site_grant` | `site_grant_ix1` (workspace_id, agent_id, host_lookup, recipient_lookup, tool_plugin_version_id, tool_lookup, action_kind) WHERE status = 'valid' |
| 8 | 기억과 자료 조각 검색 | `app.index_chunk` | `index_chunk_ix3` USING gin (viewer_account_ids)<br>기본 키 앞 칸 `workspace_id`로 후보를 모으고, 유사도는 앱 안에서 계산한다(ADR-037 후보 A, OD-156) |
| 9 | 다음 예약 시각이 된 Trigger | `app.trigger_state` | `trigger_state_ix1` (workspace_id, next_fire_at) WHERE next_fire_at IS NOT NULL |
| 10 | 기다리는 승인 요청을 기한 순으로 | `app.approval_request` | `approval_request_ix1` (workspace_id, expires_at) WHERE status = 'open' |
| 11 | 기한이 된 기다림(승인, 차단 뒤 선택, 넘겨받기) | `app.run_checkpoint`, `app.approval_request`, `app.block_choice_request` | `run_checkpoint_ix1` (workspace_id, wait_until) WHERE wait_until IS NOT NULL<br>`approval_request_ix1` (workspace_id, expires_at) WHERE status = 'open'<br>`block_choice_request_ix1` (workspace_id, expires_at) WHERE status = 'waiting' |
| 12 | agent의 Run 목록을 최근 순으로 | `app.run` | `run_ix1` (workspace_id, agent_id, started_at DESC) |
| 13 | Run의 Step과 Tool 호출을 차례대로 | `app.run_step`, `app.tool_call` | 고유 제약 `run_step_uk1`이 색인이다<br>고유 제약 `tool_call_uk1`이 색인이다 |
| 14 | 이 Plugin 버전이나 digest를 쓰는 agent | `app.block_placement`, `app.agent_revision`, `app.revision_label` | `block_placement_ix1` (workspace_id, plugin_version_id)<br>`block_placement_ix2` (workspace_id, package_digest)<br>`agent_revision_ix1` (workspace_id, assembly_snapshot_id)<br>`revision_label_ix1` (workspace_id, revision_id) |
| 15 | 이 연결에서 나온 기억, 요약, 조각, 자료 | `app.memory_item`, `app.conversation_summary`, `app.document_collection`, `app.document`, `app.index_chunk` | `memory_item_ix2` USING gin (source_connection_ids)<br>`conversation_summary_ix1` USING gin (source_connection_ids)<br>`document_collection_ix1` (workspace_id, connection_id) WHERE connection_id IS NOT NULL<br>`document_ix1` (workspace_id, source_connection_id) WHERE source_connection_id IS NOT NULL<br>`index_chunk_ix2` USING gin (source_connection_ids) |
| 16 | 이 원본에서 나온 파생 데이터 | `app.export_bundle`, `sandbox.export_artifact`, `app.memory_item`, `app.index_chunk` | `export_bundle_ix1` USING gin (source_ref_ids)<br>`export_artifact_ix1` (workspace_id, sandbox_id)<br>`memory_item_ix3` USING gin (origin_ref_ids)<br>`index_chunk_ix1` (workspace_id, source_kind, source_id) |
| 17 | 기한이 지난 레코드 | `delete_after`를 가진 표 28개 | 표마다 `(workspace_id, delete_after) WHERE delete_after IS NOT NULL`. workspace 범위가 아닌 표는 `(delete_after)` |
| 18 | 30일이 지난 `D-C3` 칸 | `app.run_step`, `app.tool_call`, `app.message` | `run_step_ix1` (workspace_id, created_at) WHERE grade = 'D-C3' AND c3_redacted_at IS NULL<br>`tool_call_ix1` (workspace_id, created_at) WHERE grade = 'D-C3' AND c3_redacted_at IS NULL<br>`message_ix1` (workspace_id, created_at) WHERE grade = 'D-C3' AND c3_redacted_at IS NULL |
| 19 | 계정의 구성원 줄 | `app.workspace_member` | `workspace_member_ix1` (account_id) |
| 20 | 알림함 | `app.notification` | `notification_ix1` (workspace_id, recipient_account_id, created_at DESC) |
| 21 | workspace의 감사 사건 | `audit.audit_event` | `audit_event_ix1` (workspace_id, occurred_at)<br>`audit_event_ix2` (workspace_id, event_kind, occurred_at)<br>`audit_event_ix3` (workspace_id, actor_pseudonym, occurred_at) |
| 22 | 같은 내용을 가진 다른 Brain version | `app.brain_version` | `brain_version_ix1` (workspace_id, agent_id, source_hash) |
| 23 | 만료가 다가온 기억 | `app.memory_item` | `memory_item_ix1` (workspace_id, expires_at) WHERE status = 'active' |
| 24 | Plugin의 평가 요약 | `inst.rating` | `rating_ix1` (plugin_version_id, created_at DESC) WHERE status = 'public' |
| 25 | 꺼낼 작업 | `ops.workspace_job`, `ops.installation_job` | `workspace_job_ix1` (run_at) WHERE finished_at IS NULL<br>`workspace_job_ix2` (workspace_id, run_at) WHERE finished_at IS NULL<br>`installation_job_ix1` (run_at) WHERE finished_at IS NULL |
| 26 | 계정이 마지막으로 받은 번호 뒤의 실시간 사건 | `ops.realtime_event` | 고유 제약 `realtime_event_uk1`이 색인이다 |
| 27 | 접근 토큰으로 세션 찾기 | `acct.login_session` | 고유 제약 `login_session_uk1`이 색인이다 |
| 28 | 갱신 토큰 확인 | `acct.refresh_token` | 고유 제약 `refresh_token_uk1`이 색인이다 |
| 29 | 복원 뒤 다시 적용할 삭제 줄 | `inst.deletion_ledger` | `deletion_ledger_ix1` (deleted_at) |
| 30 | 원본 레코드의 `D-C3` 곁 값 | `app.c3_side_value`, `market.plugin_report_c3_value` | `c3_side_value_ix1` (workspace_id, owner_kind, owner_id)<br>`plugin_report_c3_value_ix1` (report_id) |

**`workspace_id`로 시작하지 않는 색인.**

1. 조회 19번(`(account_id)`)과 26번(`(recipient_account_id, seq)`)은 계정 문맥과 구성원 목록 문맥의 조회다. 범위가 workspace 하나가 아니다(ADR-010 결정 8).
2. 조회 25번의 `(run_at)`은 workspace를 가로지르는 유일한 조회다(`architecture.md` 4.5절).
3. 조회 1번과 24번은 마켓 운영과 설치본 범위 표다. `workspace_id`가 없다.
4. 조회 15번, 16번의 GIN 색인은 배열 칸 하나에 건다. `workspace_id`를 앞에 두려면 `btree_gin` 확장이 필요하다고 본다(`의견`). 확장을 더하지 않으려고 배열만 색인한다. 연결 ID와 레코드 ID는 무작위라 배열 색인만으로도 고르는 힘이 크다(`사실 기반 의견`: ADR-020). 행 정책의 `workspace_id` 조건은 색인 뒤에 걸린다.
5. 조회 29번은 복원 뒤 설치본 문맥에서 모든 workspace의 줄을 읽는다(ADR-033).

**`architecture.md` 4.5절의 색인 방향과 다른 곳.** 셋이다. OD-161이 받아들였고 4.5절 표가 이 문서대로 고쳐졌다(T-051).

1. 조회 15번은 4.5절이 "처음에는 색인 없이 workspace 안을 훑는다"고 했다. 이 문서는 T-048이 30개 조회 모두에 색인을 요구해서 GIN 색인을 두었다. 연결을 끊을 때만 부는 조회라 쓰기 비용이 더 클 수 있다(`의견`). 부하 시험에서 쓰기가 느리면 4.5절대로 색인을 뺀다.
2. 조회 8번은 4.5절이 `(workspace_id, 상태)`라고 했다. E-110에는 평문 상태 칸이 없다(`data-model.md` E-110 상세). 그래서 기본 키 앞 칸 `workspace_id`로 후보를 모으고, 볼 수 있는 계정 목록에 GIN 색인을 더했다.
3. 조회 24번은 4.5절이 (Plugin, 계정, `created_at`)이라고 했다. 요약은 Plugin과 시각만 쓴다. 계정은 한 사람이 평가 하나만 남기는 고유 제약 `rating_uk1`이 맡는다(`사실 기반 의견`).

**HMAC 찾기 칸의 색인.** 3.5절의 찾기 칸과 증표 해시 칸은 모두 고유 제약이나 색인을 갖는다.

| 칸 | 색인 |
|---|---|
| `acct.account.email_lookup` | `account_uk1` |
| `acct.login_credential.lookup_hash` | `login_credential_ux1`(외부 로그인 행, 고유), `login_credential_ix2`(종류와 함께) |
| `acct.notification_address.address_lookup` | `notification_address_ix1` |
| `acct.messenger_link_code.code_hmac` | `messenger_link_code_uk1` |
| `app.processed_event.event_key_lookup` | `processed_event_uk1` |
| `app.idempotency_record.args_hash` | `idempotency_record_uk1` |
| `app.approved_recipient.recipient_lookup` | `approved_recipient_uk1` |
| `app.site_grant.host_lookup`, `recipient_lookup`, `tool_lookup` | `site_grant_ix1` |
| `app.workspace_invite.invite_token_hash` | `workspace_invite_uk1` |
| `inst.installation_invite.invite_token_hash` | `installation_invite_uk1` |

**정책 함수와 색인.** 정책의 `workspace_id = ctx.workspace_id()`는 `STABLE` 함수와의 같음 조건이다. 그래서 색인 조건으로 쓰일 수 있다고 본다(`의견`). 실제 계획은 Phase 4에서 `EXPLAIN`으로 확인한다(12장 11번).

---

## 9. 파티션과 보존

### 9.1 나누는 표

E-24 감사 사건 하나만 시각으로 나눈다. ADR-016 결정 14가 E-24의 월 분할을 후보로 두었다. 나머지 시간 따라 쌓이는 표는 나누지 않는다. 같은 결정은 outbox와 끝난 작업의 분할을 부하 시험 뒤 정한다고 했다(`사실`).

| 표 | 나누는가 | 까닭 |
|---|---|---|
| `audit.audit_event`(E-24) | 월 단위로 나눈다 | 1년 넘게 쌓이고 모든 workspace가 한 표를 쓴다. 보관 키로 내보낼 때 달 단위로 묶기 쉽다(`의견`) |
| `app.run`, `app.run_step`, `app.tool_call`(E-55~E-57) | 나누지 않는다 | workspace마다 보존 기한을 바꿀 수 있다(E-05 `retention_overrides`). 같은 달의 행도 지우는 때가 달라 파티션을 통째로 버리지 못한다(`사실 기반 의견`). 고유 제약은 파티션 열쇠를 모두 포함해야 해서 복합 참조도 복잡해진다(`사실`: https://www.postgresql.org/docs/18/ddl-partitioning.html) |
| `app.message`(E-100) | 나누지 않는다 | 위와 같다 |
| `ops.realtime_event`(E-112) | 나누지 않는다 | 24시간만 둔다. 보존 계정은 파티션을 지우지 못하므로(9.3절) 나눠도 `DELETE`로 지워야 한다 |
| `ops.workspace_job`(E-111) | 나누지 않는다 | 위와 같다 |

`사실 기반 의견`: 파티션의 이점은 통째로 버리기다. 그런데 보존 계정은 파티션을 떼지도 지우지도 못한다(9.3절). 그래서 파티션을 쓰는 표를 하나로 줄였다. 부하 시험에서 큰 표가 느리면 다시 정한다(12장 6번).

### 9.2 E-24 월 파티션

```sql
-- migrator가 core 시작 때 만든다. 24개월 앞까지 미리 만든다(의견).
CREATE TABLE audit.audit_event_default PARTITION OF audit.audit_event DEFAULT;
CREATE TABLE audit.audit_event_2027_01 PARTITION OF audit.audit_event
  FOR VALUES FROM ('2027-01-01 00:00:00+00') TO ('2027-02-01 00:00:00+00');
-- 파티션에는 보존 계정의 MAINTAIN만 준다. 읽기와 쓰기는 부모로만 한다(4.5절 5번).
GRANT MAINTAIN ON audit.audit_event_2027_01 TO retention;
GRANT MAINTAIN ON audit.audit_event_default TO retention;
```

1. 기본 파티션은 안전망이다. 미리 만든 파티션이 모자라도 쓰기가 실패하지 않는다(`의견`).
2. 기본 파티션에 행이 들어가면 그 범위의 파티션을 나중에 만들 때 행을 옮겨야 한다고 본다(`의견`, 확인 안 됨). 그래서 `core`가 뜰 때마다 앞으로 24개월이 있는지 확인한다.
3. 기본 파티션이 있으면 `DETACH PARTITION ... CONCURRENTLY`를 쓸 수 없다(`사실`: "`CONCURRENTLY` cannot be run in a transaction block and is not allowed if the partitioned table contains a default partition", https://www.postgresql.org/docs/18/sql-altertable.html). 이 문서는 떼기를 쓰지 않으므로 걸리지 않는다(9.4절).
4. 사슬 순번 `chain_seq`의 고유 제약은 걸지 않는다. 고유 제약은 파티션 열쇠를 포함해야 해서 사슬 전체의 고유성을 DB가 지킬 수 없다(`사실`: https://www.postgresql.org/docs/18/ddl-partitioning.html). 대신 덧붙이기를 사슬마다 권고 잠금으로 줄 세운다(9.6절). 갈라진 사슬은 F-800 플랫폼 기반 영역의 F-815 검증이 찾는다(`사실 기반 의견`: ADR-012).

### 9.3 보존 계정은 파티션을 떼거나 지우지 못한다

ADR-016 결정 14는 파티션을 떼는 권한이 보존 계정의 좁은 권한과 맞는지를 확인 안 됨으로 남겼다. OD-160은 이를 공식 문서로 확인하라고 했다. 확인한 결과는 "못 한다"이다.

1. `사실`: "You must own the table to use `ALTER TABLE`."(https://www.postgresql.org/docs/18/sql-altertable.html). `DETACH PARTITION`은 `ALTER TABLE`의 한 꼴이다.
2. `사실`: "Only the table owner, the schema owner, and superuser can drop a table."(https://www.postgresql.org/docs/18/sql-droptable.html)
3. `사실`: "The right to drop an object, or to alter its definition in any way, is not treated as a grantable privilege; it is inherent in the owner, and cannot be granted or revoked."(https://www.postgresql.org/docs/18/sql-grant.html)
4. `사실`: 같은 쪽은 주인 역할의 구성원이 되면 비슷한 효과를 얻는다고 적었다. 보존 계정을 `migrator`의 구성원으로 만들면 뗄 수 있다.
5. `사실 기반 의견`: 그러면 보존 계정이 주인의 모든 힘을 얻는다. `FORCE`를 끄고 감사 표를 고칠 수 있게 된다. ADR-012 결정 8의 "이 역할도 행 정책을 건너뛰지 않는다"를 깬다. 그래서 이 길을 쓰지 않는다.

### 9.4 대안: 사슬 단위 `DELETE`와 경계 행

ADR-027이 정한다.

1. 보존 계정은 사슬마다 그 사슬의 문맥에서 일한다. workspace 사슬은 workspace 문맥이다. 플랫폼 사슬과 지운 workspace의 사슬은 설치본 문맥이다.
2. 먼저 지울 구간의 처음과 끝 해시를 담은 경계 행을 그 사슬에 덧붙인다. `event_kind`는 `retention_cut`이다. 보존 계정은 이 종류만 덧붙일 수 있다(정책 `audit_event_ret_cut`).
3. 그 다음 기준 시각보다 오래된 행을 `DELETE`로 지운다. 정책이 기준 시각을 1년 전보다 늦게 잡지 못하게 막는다(정책 `audit_event_ret_delete`). 1년은 F-800 플랫폼 기반 영역 F-821의 초안 하한이다.
4. 지운 뒤 `VACUUM`을 부른다(9.5절).
5. 빈 파티션은 그대로 둔다. 비었는지 행 정책 없이 확인하는 방법을 찾으면 `migrator`가 `core` 시작 때 지운다(12장 3번).

`사실`: 파티션 하나를 떼거나 지우는 것이 대량 `DELETE`보다 훨씬 빠르고 `VACUUM` 부담도 없다(https://www.postgresql.org/docs/18/ddl-partitioning.html). 이 대안은 그 이점을 포기한다. 감사 사건이 1년에 쌓이는 양을 모르므로 이 비용은 확인 안 됨이다(12장 4번).

### 9.5 그 밖의 표의 보존 집행

1. 기한으로 지우는 표는 `delete_after` 칸과 `(workspace_id, delete_after)` 부분 색인을 갖는다(조회 17번). 그 밖의 보존 칸(`expires_at`, `last_used_at` 같은 `D` 칸)은 표 주석에 있다.
2. **실행자.** 첫 구현에도 CP-13의 보존 정리 작업이 돈다(OD-162). 하루 한 번 workspace마다 정리 작업(E-111 `cleanup`)을 넣고, 그 workspace의 문맥에서 `retention` 계정으로 표마다 기한이 지난 줄을 지운다(ADR-003 결정 16). 지우는 feature가 저마다 지우지 않는다. `사실 기반 의견`: 지우는 권한이 이미 `retention` 하나에 모여 있고(10.3절 3번), 그 계정을 쥐는 트리는 CP-13 하나다(`dependency-policy.md` 7.4절 규칙 8). feature마다 지우면 지우는 권한이 여러 곳에 퍼진다(OD-162 근거).
3. **삭제 조정자의 길.** 기한 지우기도 사용자 지우기와 같은 삭제 조정자의 길을 탄다(ADR-033 결정 1, OD-162). 그래서 아래 4번과 5번이 사용자 지우기와 같다.
4. **자식과 파생 찾기.** 참조 제약의 지우기 동작은 `NO ACTION`이 기본이다(3.3절 5번). 그래서 지울 줄을 가리키는 자식과 파생 줄을 먼저 찾아 지운다(ADR-033 결정 2). 찾는 칸은 참조 칸(`R`), 연결 참조(`Q15`), 원본 참조(`Q16`), 곁 값의 원본 참조(`Q30`)다. `retention`은 이 칸의 `SELECT`를 받는다(T-056). 칸은 모두 무작위 식별자나 판 번호라 내용을 드러내지 않는다(`사실 기반 의견`: ADR-020 결정 2). 본문 안에만 원본 참조가 있는 파생은 `retention`이 찾지 못한다(12장 18번).
5. 지운 줄마다 삭제 장부(E-115)에 덧붙인다. 같은 트랜잭션이다(ADR-033 결정 3).
6. **자리표시자 바꾸기.** `D-C3` 30일 자리표시자 바꾸기(OD-109)도 첫 구현의 이 정리 작업이 한다(OD-162). `D-C3` 값은 E-118 곁 값 표에 따로 있고 `delete_after`를 가지므로, 바꾸기는 기한이 지난 곁 값 줄을 지우는 일이다. 원본 본문은 다시 쓰지 않는다. 원본의 자리표시자는 없는 곁 값을 가리키게 되고, 그것이 "지워진 `D-C3` 값"이라는 뜻이다(ADR-039 결정 3, 4). `retention`은 `app.c3_side_value`의 `delete_after`, `owner_kind`, `owner_id`를 읽고 지운다. 마켓 운영 범위의 곁 값(`market.plugin_report_c3_value`)은 아래 12번대로 `core`가 지운다.
7. `retention`은 범위 키, 보존 칸, 4번의 참조 칸만 읽는다. 본문은 읽지 못한다. `DELETE`에는 조건에서 읽는 칸의 `SELECT` 권한만 있으면 된다(`사실`: "You must have the `DELETE` privilege on the table to delete from it, as well as the `SELECT` privilege for any table in the `USING` clause or whose values are read in the `condition`", https://www.postgresql.org/docs/18/sql-delete.html).
8. 지운 뒤 그 표에 `VACUUM`을 부른다(ADR-002 결정 8). `사실`: "To vacuum a table, one must ordinarily have the `MAINTAIN` privilege on the table."(https://www.postgresql.org/docs/18/sql-vacuum.html) 그래서 `retention`에 `MAINTAIN`을 준다. `사실`: 권한이 없는 표는 `VACUUM`이 건너뛴다(같은 쪽). 그래서 건너뛴 표가 없는지 결과를 확인한다.
9. `VACUUM`은 트랜잭션 밖에서 표 전체에 돈다. 정리 작업마다 부르면 잦으므로 표마다 모아 부른다(`의견`). 지운 뒤 `VACUUM`까지의 기한은 `data-protection.md` 7.6절의 24시간 제안을 따른다.
10. 시크릿 저장소(`secret`)는 `retention`이 지우지 않는다. CP-07이 발급처에 철회를 청한 뒤 `keys`가 지운다(`data-model.md` E-14 상세).
11. 가드 DB는 `guard`가 지운다. Run 끝 알림(ADR-015 결정 6)과 기한(E-72, E-76)이 계기다.
12. 마켓 운영 표와 E-119는 `core`가 설치본 문맥에서 지운다. `retention`에 마켓 운영 표의 권한을 주지 않으려는 것이다(`의견`).

### 9.6 감사 표에 덧붙이기만 받기

1. `audit_writer`는 `INSERT`와 사슬 끝 세 칸의 `SELECT`만 갖는다. `UPDATE`와 `DELETE`가 없다(ADR-012 결정 5).
2. `retention`은 9.4절의 경계 행 덧붙이기와 기한 지난 행 지우기만 한다.
3. 아무 역할에도 `UPDATE`를 주지 않는다. 주인의 실수를 막으려고 고치기와 비우기를 거부하는 트리거를 둔다.

```sql
CREATE FUNCTION audit.reject_change() RETURNS trigger LANGUAGE plpgsql AS $$
BEGIN
  RAISE EXCEPTION 'audit.audit_event accepts INSERT only';
END
$$;
CREATE TRIGGER audit_event_no_update BEFORE UPDATE ON audit.audit_event
  FOR EACH ROW EXECUTE FUNCTION audit.reject_change();
CREATE TRIGGER audit_event_no_truncate BEFORE TRUNCATE ON audit.audit_event
  FOR EACH STATEMENT EXECUTE FUNCTION audit.reject_change();
```

주인은 트리거를 지울 수 있다. 이것은 4.5절 1번과 같은 남는 위험이다. 행 트리거가 파티션에 복제되는지, 파티션을 직접 비울 때 부모의 문장 트리거가 도는지는 문서에서 확인하지 못했다(12장 5번).

**사슬 해시의 입력.** `entry_hash`는 SHA-256이다. 입력은 아래 아홉 값을 이 순서로 잇는다. 값마다 2바이트 big-endian 길이를 앞에 붙인다(`data-protection.md` 8.4절 2번, 6.13절 규칙 1).

1. 형식 이름표 `dd-audit-chain-v1`
2. `prev_hash`
3. `chain_seq`
4. `id`
5. `workspace_id`
6. `event_kind`
7. `actor_pseudonym`
8. `occurred_at`
9. 본문 암호문 `body`의 SHA-256

9번은 암호문 자체가 아니라 그 SHA-256 32바이트다(`사실`: `data-protection.md` 8.4절 2번 더함 3). 길이를 2바이트로 적으므로 65,535바이트를 넘는 본문은 그대로 담지 못하기 때문이다. 본문을 바꾸면 사슬이 끊기는 성질은 같다.

`wrapped_dek`, `key_version`, `created_at`은 넣지 않는다(`사실`: `data-protection.md` 8.4절 2번). 감사 보관 키를 바꿔 DEK를 다시 감싸도 사슬이 끊기지 않아야 하기 때문이다. `created_at`은 DB가 쓰는 값이라 해시를 만들 때 아직 없다. 같은 까닭으로 `id`에는 DB 기본값을 두지 않고 CP-10이 만들어 넣는다(5.8절 E-24). `occurred_at`도 CP-10이 정한다.

본문 암호문에 걸므로 검증 도구는 감사 보관 키 없이 사슬을 확인한다(`사실 기반 의견`, `data-protection.md` 8.4절 2번). 표에서 `entry_hash`의 쓰임 부호가 `V`인 까닭이다.

값을 바이트로 쓰는 꼴은 `data-protection.md` 8.4절 2번 "바이트로 쓰는 꼴(T-056)"이 정했다. T-054의 이 절이 낸 제안 넷을 받아들였고 셋을 더했다. 아래는 그 내용을 옮긴 것이다.

- `chain_seq`: 8바이트 big-endian 부호 있는 정수다. 칸 타입이 `bigint`이기 때문이다.
- `occurred_at`: 1970-01-01 00:00:00 UTC부터의 마이크로초를 8바이트 big-endian 부호 있는 정수로 쓴다. CP-10은 시각을 마이크로초로 자른 뒤 그 값으로 해시를 만들고, 같은 값을 칸에 넣는다. `사실`: PostgreSQL `timestamptz`의 해상도는 1마이크로초다(https://www.postgresql.org/docs/18/datatype-datetime.html 표 8.9). 앱 시각이 더 잘게 담기면 DB에서 읽은 값으로 다시 계산한 해시가 맞지 않는다.
- 플랫폼 사슬의 `workspace_id`: 값이 없으므로 길이 0으로 쓴다. `data-protection.md` 6.13절 규칙 5가 설치본 범위 키를 길이 0으로 둔 것과 같은 꼴이다.
- `event_kind`: 저장한 글자의 UTF-8 바이트다. 코드는 F-815 동작 12 표의 소문자 영어와 밑줄이라 ASCII 바이트와 같다(T-056).
- `prev_hash`와 `actor_pseudonym`: 32바이트 그대로다. 행위자가 agent, Plugin, 플랫폼이면 `actor_pseudonym`이 없다(T-056). 이때는 빈 `workspace_id`처럼 길이 0으로 쓴다(`사실`: `data-protection.md` 8.4절 2번 더함 4).
- 행위자 종류, 행위자 식별자, 근거 Run, 결과(F-815 동작 1)는 본문(`actor_kind`, `actor_ref`, `run_id`, `result`)에 있다. 그래서 9번 입력인 본문의 SHA-256으로 사슬에 든다. 입력 목록은 바뀌지 않는다(`사실 기반 의견`: `data-protection.md` 8.4절 2번 더함 3).
- 첫 항목: 사슬의 첫 항목은 `chain_seq`가 1이고 `prev_hash`는 0바이트 32개다. `prev_hash` 칸이 `NOT NULL`이고 길이가 32바이트라 첫 값이 있어야 한다.
- 나머지는 `data-protection.md` 6.13절 규칙을 따른다. 형식 이름표는 ASCII 바이트(규칙 2), `id`와 값이 있는 `workspace_id`는 16바이트 원래 값(규칙 3)이다.

덧붙이는 순서는 아래와 같다.

```sql
-- audit_writer 연결. workspace 사슬이면 workspace 문맥, 플랫폼 사슬이면 설치본 문맥.
BEGIN;
SELECT set_config('ddk.ctx', 'workspace', true), set_config('ddk.workspace_id', '<workspace id>', true);
SELECT pg_advisory_xact_lock(hashtextextended('<workspace id 또는 platform>', 0));
SELECT chain_seq, entry_hash FROM audit.audit_event
 WHERE workspace_id = '<workspace id>' ORDER BY chain_seq DESC LIMIT 1;   -- 정책 audit_event_tail
-- CP-10이 id와 occurred_at을 정하고, 본문을 암호화한 뒤 entry_hash를 계산한다.
INSERT INTO audit.audit_event (id, workspace_id, event_kind, actor_pseudonym, occurred_at,
  prev_hash, entry_hash, chain_seq, wrapped_dek, key_version, body) VALUES (...);
COMMIT;
```

권고 잠금은 같은 사슬의 덧붙이기를 줄 세운다. 다른 사슬끼리는 막지 않는다(`의견`).

사건 하나가 사슬 여럿에 남을 때가 있다. F-800 플랫폼 기반 영역 F-815 동작 12 표의 workspace 칸이 "둘 다"인 사건과, "범위"인 사건이 여러 workspace에 걸친 때다(`data-model.md` E-24 버전 줄). 이때는 위 순서를 한 트랜잭션 안에서 사슬마다 되풀이한다. 사슬마다 문맥을 바꾸고, CP-10은 가명을 그 사슬의 가명 키로 만든다. 권고 잠금은 사슬 열쇠를 정렬한 순서로 잡는다. 두 트랜잭션이 서로의 잠금을 기다리며 멈추지 않게 하려는 것이다. 행 하나라도 쓰지 못하면 모두 되돌린다. 한 사슬에만 남고 다른 사슬에 빠지는 일을 막는다(`의견`). 칸과 `CHECK`는 바뀌지 않는다.

---

## 10. 권한 표

표마다의 `GRANT` 문은 5장과 6장의 DDL에 있다. 아래는 그 요약이다. `S`는 `SELECT`, `I`는 `INSERT`, `U`는 `UPDATE`, `D`는 `DELETE`, `M`은 `MAINTAIN`이다. 소문자 `s`, `u`는 칸을 고른 권한이다. `migrator`와 `guard_migrator`는 주인이라 표에 없다. 어느 역할도 `TRUNCATE`, `REFERENCES`, `TRIGGER`를 받지 않는다.

### 10.1 본 DB

| 표 | 엔티티 | `core` | `engine` | `egress` | `sandboxd` | `keys` | `queue_picker` | `audit_writer` | `pseudonym_reader` | `retention` |
|---|---|---|---|---|---|---|---|---|---|---|
| `acct.account` | E-01 | S I U D |  |  |  |  |  |  |  | s D M |
| `acct.login_credential` | E-02 | S I U D |  |  |  |  |  |  |  | s D M |
| `acct.login_session` | E-03 | S I U D |  |  |  |  |  |  |  | s D M |
| `acct.reauth_token` | E-04 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.workspace` | E-05 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.workspace_member` | E-06 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.workspace_invite` | E-07 | S I U D |  |  |  |  |  |  |  | s D M |
| `inst.installation_invite` | E-08 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.operator_access_grant` | E-10 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.export_bundle` | E-11 | S I U D |  |  |  |  |  |  |  | s D M |
| `inst.workspace_deletion_record` | E-12 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.external_connection` | E-13 | S I U D |  |  |  |  |  |  |  | s D M |
| `secret.credential` | E-14 |  |  |  |  | S I U D |  |  |  |  |
| `secret.browser_login_state` | E-15 |  |  |  |  | S I U D |  |  |  |  |
| `secret.payment_token` | E-16 |  |  |  |  | S I U D |  |  |  |  |
| `inst.model_provider_terms` | E-21 |  |  | S I U D |  |  |  |  |  |  |
| `app.work_environment` | E-22 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.work_environment_archive` | E-23 | S I U D |  |  |  |  |  |  |  | s D M |
| `audit.audit_event` | E-24 | S |  |  |  |  |  | I s |  | s I D M |
| `audit_pseudo.pseudonym_map` | E-25 |  |  |  |  |  |  | I | S | s D M |
| `app.workspace_usage_stat` | E-27 | S I U D |  |  |  |  |  |  |  | s D M |
| `inst.anonymous_usage_stat` | E-28 | S I U D |  |  |  |  |  |  |  |  |
| `app.agent` | E-29 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.assembly_snapshot` | E-30 | S I |  |  |  |  |  |  |  | s D M |
| `app.block_placement` | E-31 | S I |  |  |  |  |  |  |  | s D M |
| `app.agent_revision` | E-32 | S I |  |  |  |  |  |  |  | s D M |
| `app.revision_label` | E-33 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.revision_label_move` | E-34 | S I |  |  |  |  |  |  |  | s D M |
| `app.assembly_working_copy` | E-35 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.comparison_set` | E-36 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.workspace_template` | E-37 | S I U D |  |  |  |  |  |  |  | s D M |
| `platform.template_edition` | E-38 | S |  |  |  |  |  |  |  |  |
| `platform.slot_table_edition` | E-39 | S |  |  |  |  |  |  |  |  |
| `app.brain_version` | E-40 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.brain_working_copy` | E-41 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.test_snapshot` | E-42 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.test_set` | E-43 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.test_case` | E-44 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.test_result` | E-45 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.brain_change_proposal` | E-46 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.relax_approval_request` | E-47 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.workspace_policy_version` | E-48 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.assembly_cache` | E-49 |  | S I U D |  |  |  |  |  |  | s D M |
| `platform.assembler_definition_edition` | E-50 |  | S |  |  |  |  |  |  |  |
| `app.trigger_config` | E-51 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.trigger_state` | E-52 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.processed_event` | E-53 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.intake_record` | E-54 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.run` | E-55 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.run_step` | E-56 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.tool_call` | E-57 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.run_checkpoint` | E-58 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.idempotency_record` | E-59 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.limit_counter` | E-60 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.agent_run_state` | E-61 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.approval_request` | E-62 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.approved_recipient` | E-63 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.block_choice_request` | E-64 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.undo_info` | E-65 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.site_grant` | E-66 |  | S I U D |  |  |  |  |  |  | s D M |
| `platform.always_ask_action_edition` | E-67 |  | S |  |  |  |  |  |  |  |
| `app.guard_verdict` | E-68 |  | S I U D |  |  |  |  |  |  | s D M |
| `sandbox.sandbox_record` | E-77 |  |  |  | S I U D |  |  |  |  | s D M |
| `sandbox.isolation_scan` | E-78 |  |  |  | S I U D |  |  |  |  | s D M |
| `sandbox.export_artifact` | E-79 |  |  |  | S I U D |  |  |  |  | s D M |
| `app.proxy_value_map` | E-80 |  |  | S I U D |  |  |  |  |  | s D M |
| `platform.sandbox_profile_edition` | E-81 |  |  |  | S |  |  |  |  |  |
| `sandbox.malware_signature_edition` | E-82 |  |  |  | S I U D |  |  |  |  |  |
| `sandbox.installation_isolation_state` | E-83 |  |  |  | S I U D |  |  |  |  |  |
| `inst.market_connection` | E-84 | S I U D |  |  |  |  |  |  |  |  |
| `market.plugin` | E-85 | S I U D |  |  |  |  |  |  |  |  |
| `market.plugin_version` | E-86 | S I U D |  |  |  |  |  |  |  |  |
| `market.verification_report` | E-87 | S I U D |  |  |  |  |  |  |  |  |
| `market.listing` | E-88 | S I U D |  |  |  |  |  |  |  |  |
| `market.publisher_profile` | E-89 | S I U D |  |  |  |  |  |  |  |  |
| `inst.rating` | E-90 | S I U D |  |  |  |  |  |  |  |  |
| `app.plugin_install` | E-91 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.plugin_consent` | E-92 | S I U D |  |  |  |  |  |  |  | s D M |
| `market.namespace_verification` | E-93 | S I U D |  |  |  |  |  |  |  |  |
| `market.plugin_report` | E-94 | S I U D |  |  |  |  |  |  |  |  |
| `market.human_review` | E-95 | S I U D |  |  |  |  |  |  |  |  |
| `market.revocation_record` | E-96 | S I |  |  |  |  |  |  |  |  |
| `inst.rating_manipulation_signal` | E-97 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.plugin_storage_item` | E-98 |  | S I U D |  |  |  |  |  |  | s D M |
| `app.conversation` | E-99 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.message` | E-100 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.notification` | E-101 | S I U D |  |  |  |  |  |  |  | s D M |
| `acct.notification_address` | E-102 | S I U D |  |  |  |  |  |  |  | s D M |
| `acct.user_preference` | E-103 | S I U D |  |  |  |  |  |  |  | s D M |
| `acct.messenger_link_code` | E-104 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.notification_rate_counter` | E-105 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.memory_item` | E-106 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.conversation_summary` | E-107 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.document_collection` | E-108 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.document` | E-109 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.index_chunk` | E-110 | S I U D |  |  |  |  |  |  |  | s D M |
| `ops.workspace_job` | E-111 | S I U D | S I U D |  |  |  | s u |  |  | s D M |
| `ops.realtime_event` | E-112 | S I U D | I |  |  |  |  |  |  | s D M |
| `acct.refresh_token` | E-113 | S I U D |  |  |  |  |  |  |  | s D M |
| `app.payment_limit_setting` | E-114 | S I U D |  |  |  |  |  |  |  | s D M |
| `inst.deletion_ledger` | E-115 | S I D |  |  |  |  |  |  |  | s I D M |
| `app.c3_side_value` | E-118 | S I U D | S I U D |  |  |  |  |  |  | s D M |
| `ops.installation_job` | E-119 | S I U D | S I U D |  |  |  | s u |  |  |  |
| `market.plugin_report_c3_value` | E-118 | S I U D |  |  |  |  |  |  |  |  |

### 10.2 가드 DB

| 표 | 엔티티 | `guard` |
|---|---|---|
| `guard.pseudonym_mapping` | E-69 | S I U D |
| `guard.canary_value` | E-70 | S I U D |
| `guard.run_accumulation` | E-71 | S I U D |
| `guard.false_positive_report` | E-72 | S I U D |
| `guard.safety_policy_edition` | E-73 | S I |
| `guard.detection_rule_edition` | E-74 | S I |
| `guard.workspace_guard_rule` | E-75 | S I U D |
| `guard.exception_entry` | E-76 | S I U D |

### 10.3 권한 원칙

1. 앱 역할은 주인 구성 요소의 표에만 권한을 받는다. 다른 역할의 표는 내부 API로 부른다(`architecture.md` 3장 규칙 4).
2. 예외는 셋이다. E-118 곁 값 표는 `core`와 `engine`이 함께 쓴다. 곁 값의 주인이 원본 엔티티의 주인이기 때문이다(`data-model.md` 4장 E-118 행). E-111과 E-119는 CP-37이 두 역할에 라이브러리로 들어가서 둘 다 쓴다. E-112에는 `engine`이 `INSERT`만 받는다. Run 상태를 바꾸는 트랜잭션 안에서 사건을 덧붙이려는 것이다. 주인은 CP-02 하나이고, `engine`은 CP-02가 내는 outbox 덧붙이기 패키지로만 쓴다(OD-162, `dependency-policy.md` 7.4절 규칙 10). `architecture.md` 3장 규칙 2의 예외다.
3. `retention`은 범위 키, 보존 칸, 참조 칸의 `SELECT`와 `DELETE`, `MAINTAIN`만 받는다. 참조 칸은 자식과 파생을 찾는 칸이다(9.5절 4번). E-24와 E-115에는 `INSERT`도 받는다. 시크릿 저장소, 플랫폼 판, 마켓 운영 표, 가드 DB에는 권한이 없다.
4. 본 DB의 플랫폼 판은 읽기만 받는다. 덧붙이기는 `migrator`의 정책으로만 한다(ADR-016 결정 1). 가드 DB의 E-73, E-74는 덧붙이기 정책을 두 계정에 건다(OD-162). 배포물에 든 첫 판은 이전 때 `guard_migrator`가 넣는다. 그 뒤 판은 `guard`가 하루 한 번 `egress`로 받아 서명을 확인한 뒤 덧붙인다(ADR-015 결정 7). 그래서 `guard`는 `INSERT`를 받는다. `guard_migrator`는 `guard`가 뜰 때만 쓰므로 하루 한 번 오는 판은 넣지 못한다(`사실 기반 의견`: `dependency-policy.md` 7.4절 규칙 8). 고치기와 지우기 정책은 두 계정 모두 없다. 첫 판 길이 없으면 F-480(P1)이 없는 첫 구현의 가드 규칙 표가 빈 채로 뜬다(`사실 기반 의견`: `integration-check.md` T-058 N-7).

---

## 11. 덮기 점검

덮기 점검 넷은 이 문서 자체를 읽는 스크립트로 셌다. 스크립트는 `data-model.md` 4장의 엔티티 목록과 8장의 조회 목록을 기준으로 삼는다. 이 문서의 `sql` 코드 블록에서 `CREATE TABLE`, `ALTER TABLE ... ROW LEVEL SECURITY`, `CREATE POLICY`, `GRANT`, `CREATE INDEX`와 고유 제약을 읽는다. 스크립트는 저장소 밖 임시 디렉터리에 둔다(T-048 처리 기록).

| 점검 | 기준 수 | 덮인 것 | 빠진 것 |
|---|---|---|---|
| 엔티티마다 표 | 119 | 표 111개 엔티티, 표 없음 8개(5.12절) | 0 |
| 조회마다 색인 | 30 | 색인이나 고유 제약이 붙은 조회 30개 | 0 |
| 표마다 행 정책 | 112 | `ENABLE`, `FORCE`, 정책 1개 이상을 모두 가진 표 112개 | 0 |
| 표마다 권한 | 112 | `GRANT`가 1개 이상인 표 112개 | 0 |

함께 센 일관성 점검은 아래와 같다.

| 점검 | 센 것 | 어긋난 것 |
|---|---|---|
| 칸마다 평문 쓰임 주석 | 1123 | 0 |
| 참조 제약의 대상 표가 문서에 있다 | 168 | 0 |
| 정책 역할과 권한 역할이 같다 | 112 | 0 |
| 같은 엔티티가 표와 표 없음에 함께 있다 | 119 | 0 |

표는 본 DB와 가드 DB를 합쳐 112개다. E-24의 파티션 표(2개 예시, 9.2절)는 세지 않았다. 앱 계정이 부모를 거쳐서만 읽기 때문이다(4.5절 5번). 엔티티는 119개, 조회는 30개다.

---

## 12. 남는 위험과 확인하지 못한 것

1. **파티션의 행 정책.** 부모의 정책이 파티션을 직접 읽을 때도 걸리는지 문서에서 확인하지 못했다. 파티션에 권한을 주지 않아 막았다. 확인 방법: 파티션에 권한을 준 시험 역할로 직접 읽어 본다(SP 후보).
2. **빈 설정 값.** 트랜잭션 안에서만 건 사용자 설정이 끝난 뒤 빈 문자열로 남는지 확인하지 못했다. 함수가 `nullif`로 막는다. 확인 방법: 문맥 없이 각 정책을 돌려 0행인지 본다.
3. **빈 파티션 확인.** 행 정책을 비켜 가지 않고 파티션이 비었는지 알아낼 방법을 찾지 못했다. `CHECK (false)` 제약의 검증이 행 정책을 거치는지는 확인 안 됨이다(SP 후보).
4. **감사 `DELETE`의 비용.** 감사 사건의 양을 모른다. 대량 `DELETE`와 `VACUUM`이 얼마나 무거운지 확인 안 됨이다.
5. **감사 트리거.** 행 트리거가 파티션에 복제되는지, 파티션을 직접 비울 때 부모의 문장 트리거가 도는지 확인하지 못했다.
6. **나누지 않은 큰 표.** E-55~E-57, E-100의 크기와 지우기 비용을 모른다. 부하 시험으로 잰다(ADR-016 확인 방법 5).
7. **무작위 기본 키.** 무작위 `uuid`가 삽입 성능에 주는 영향은 확인 안 됨이다(ADR-016 확인 방법 5).
8. **outbox 번호와 커밋 순서.** `seq`는 식별 열이라 늘어나지만 커밋 순서와 다를 수 있다. 늦게 커밋한 작은 번호를 클라이언트가 건너뛸 수 있다(`의견`). 확인 방법: 동시 쓰기 시험. 막는 길은 짧은 대기 창이나 받는 계정마다의 번호 표다.
9. **outbox의 `D-C3` 조각.** DB가 본문을 볼 수 없어 조건을 확인하지 못한다(7장).
10. **`NOTIFY` 권한.** 어느 역할이든 `NOTIFY`를 보낼 수 있다고 보았다. 문서로 확인하지 못했다. 받는 쪽이 알림을 힌트로만 쓰면 위험이 작다(`의견`).
11. **정책 함수의 계획.** 정책 조건이 색인 조건으로 쓰이는지 확인 안 됨이다. 느리면 `(SELECT ctx.workspace_id())` 꼴로 바꿔 한 번만 계산하게 한다(`의견`).
12. **식별 열의 시퀀스 권한.** E-112의 식별 열에 `INSERT`만으로 번호가 나는지, 시퀀스 `USAGE`가 따로 필요한지 확인하지 못했다.
13. **`MAINTAIN`의 범위.** `MAINTAIN`은 `LOCK TABLE`도 허락한다(`사실`: https://www.postgresql.org/docs/18/ddl-priv.html). `retention`을 빼앗기면 표를 잠가 서비스를 멈출 수 있다. 남는 위험이다.
14. **주인 자격.** `migrator`는 모든 정책을 끌 수 있다. `core`가 뜰 때만 쓰지만 `core` 프로세스가 자격을 쥔다(ADR-002). 남는 위험이다.
15. **사슬 순번의 고유성.** 파티션 때문에 DB가 지키지 못한다(9.2절 4번).
16. **값 검사 보류.** 없다. 처음 판에서 영어 코드가 없어 `CHECK`를 달지 못한 평문 열거 칸 7개는 T-056에서 모두 원천 영역이 코드를 정해 `CHECK`를 달았다(OD-162). `audit.audit_event.event_kind`는 F-800 플랫폼 기반 영역 F-815 동작 12의 감사 사건 종류 표 166개(T-058 N-11에서 `approval_expired`와 `brain_integrity_failed`를 더함), `inst.anonymous_usage_stat.metric`은 같은 영역 F-822 동작 11의 익명 집계 지표 표 19개다. `app.notification_rate_counter.event_kind`는 F-700 응답과 알림 영역 F-710 표의 코드다. `market.namespace_verification.method`, `market.human_review.verdict`, `market.revocation_record.reason_category`는 F-600 플러그인과 마켓 영역의 F-620, F-626, F-661이 정한 코드다. `app.site_grant.action_kind`는 F-300 실행 엔진 영역 F-311 표의 코드 가운데 사이트 범위 허락에 남는 `external_send`와 `none`이다(OD-45).
17. **조회 키를 바꾸는 동안의 외부 로그인 고유성.** `login_credential_ux1`은 같은 해시만 막는다. 같은 외부 로그인이 옛 판과 새 판으로 두 행에 들면 DB가 막지 못한다(`사실 기반 의견`: 두 판의 HMAC 값이 다르다). 그래서 앱이 두 판으로 찾아 본 뒤 넣는다. `data-protection.md` 6.15절 4번의 "같은 값 막기" 목록에 E-02 외부 로그인 행이 들었다(T-056). 남는 위험은 앱이 이 확인을 빠뜨리는 경우다.
18. **본문 안의 원본 참조.** E-46 `source_run_id`와 E-49 `inputs`는 본문 안에 있다. E-49는 `brain_version_id`만 평문 참조다. 그래서 보존 정리는 원본 Run이나 `inputs`의 다른 원본이 기한으로 지워질 때 이 줄을 찾지 못한다. 두 표의 줄은 자기 기한(`delete_after`, `expires_at`)으로 사라지므로 원본보다 오래 남을 수 있다(`사실 기반 의견`: `data-model.md` 3.5절 규칙 1은 원본을 지우면 파생도 지운다고 적었다). 막는 길은 두 칸을 평문 참조 칸으로 꺼내는 것이다. agent를 지울 때 E-108 `agent_ids`에서 그 agent를 빼는 일도 본문 안 값이다. CP-34가 그 workspace의 자료 모음을 풀어 고친다(`의견`: workspace 하나의 자료 모음 수는 적다).
19. **사건 종류 코드의 원본.** E-105 `event_kind`의 `CHECK`는 F-700 응답과 알림 영역 F-710 표를 옮긴 것이다. E-24 `event_kind`(F-815 동작 12 표)와 E-28 `metric`(F-822 동작 11 표)도 같다. 두 표는 표에 없는 코드를 거부하거나 남기지 않는다고 적었으므로 `CHECK`는 그 규칙을 DB에서 한 번 더 지킨다(`사실`: F-815 동작 12, F-822 동작 11). 표에 줄이 더해졌는데 `CHECK`를 고치지 않으면 새 사건의 셈이 실패한다. F-714 "실패와 예외" 1번은 계수기를 읽지 못하면 소리를 내지 않되 알림함에는 남긴다고 적었다(`사실`). 쓰기 실패도 같이 다루면 알림을 잃지는 않는다(`의견`). 확인 방법: 표의 코드와 `CHECK` 목록을 견주는 시험(TC-710-18과 함께)을 둔다.

---

## 13. 다른 작업에 넘기는 것

### T-049 (데이터 보호)

처음 판이 넘긴 여덟 건은 T-049와 T-052가 모두 답했다. 번호는 `data-protection.md`가 가리키므로 그대로 둔다. T-054에서 답을 이 문서에 옮겼다. 아래의 6.x절, 7.5절, 8.x절은 `data-protection.md`의 절이다.

1. `O`, `V`, `C` 쓰임: 6.8절 조건 2에 더해졌다. 3.4절 표를 고쳤다.
2. 6.9절 표에 없던 찾기 칸: 6.9절이 E-02 외부 로그인 HMAC을 받아들이고 조건 둘을 붙였다. 발급자와 주체 식별자를 함께 넣고, 외부 로그인 행에 고유 제약을 둔다. E-02 재설정 링크, E-07, E-08의 증표 해시는 키 없는 증표 해시로 정리됐다. 3.5절, 4.3절, E-02를 고쳤다.
3. E-02와 E-03의 계정 키 감싸기: 6.7절이 받아들였다.
4. 본문 꼴과 연관 데이터: 6.13절이 연관 데이터의 바이트 배열과 본문 바깥 꼴을 정했다. 키 판은 DEK를 감쌀 때의 연관 데이터에만 든다. 3.4절 3번, 5번과 ADR-025 결정 3을 고쳤다. 본문 안 직렬화 꼴은 Phase 4다.
5. 키 저장 공간: 6.14절이 영역 셋, 기록 꼴, 백업 자리를 정했다. 1장과 5.12절을 고쳤다. 저장 매체는 Phase 4다.
6. 삭제 장부 복제: 7.5절 "복제하는 법"이 규칙을 정했다. 옮기는 수단은 Phase 4다. 이 문서의 표는 바뀌지 않는다.
7. 찾기 칸 다시 만들기: 6.15절이 정했다. 찾기 칸이 있는 표 여덟에 `lookup_key_version`을 더했다(3.5절).
8. E-24 본문을 감싸는 주체: 8.5절이 CP-10으로 정했다. 이 문서의 읽기와 같다. 사슬 해시 입력은 8.4절 2번이 정했고 9.6절에 옮겼다.

### `data-protection.md` 주인에게 (T-054에서 더함)

아래의 6.x절, 8.x절, 13.6절은 `data-protection.md`의 절이다. 3.5절, 4.3절, 9.6절, 12장은 이 문서의 것이다.

1. 사슬 해시 입력 가운데 `chain_seq`, `occurred_at`, 빈 `workspace_id`, `event_kind`를 바이트로 쓰는 꼴이 8.4절과 6.13절에 없다. 9.6절의 제안이 맞는지 확인해 달라.
   - 답(T-056): 8.4절 2번이 제안 넷을 받아들이고 셋(32바이트 값, 첫 항목의 `prev_hash`, 본문의 SHA-256)을 더했다. 9.6절을 고쳤다.
2. 13.6절 1번은 `lookup_key_version`을 `NOT NULL`로 적었다. E-02와 E-102는 키 있는 해시가 없는 행이 있어 조건부로 두었다(3.5절). 6.15절 7번의 "옛 판 행이 0개"를 세는 기준이 그 행을 빼는지 확인해 달라.
   - 답(T-056): 6.15절이 조건부 방식을 받아들였다. 7번은 판이 빈 행을 옛 판 행으로 세지 않는다. 3.5절을 고쳤다.
3. `data-protection.md` 6.15절 3번은 `keys`가 두 판의 해시를 함께 돌려준다고 적었다. 이 문서는 찾는 값 문맥에 해시를 둘까지 담게 했다(4.3절). 찾는 값 문맥을 쓰는 로그인 전 찾기도 같은 절차를 따르는지 확인해 달라.
4. 6.15절 4번 "같은 값 막기"의 고유 칸 목록에 E-02 외부 로그인 행을 더해 달라. 6.9절이 외부 로그인 행에 고유 제약을 두게 했기 때문이다(12장 17번).
   - 답(T-056): 6.15절 4번 목록에 E-02 외부 로그인 행의 `lookup_hash`가 들었다. 12장 17번을 고쳤다.
5. 6.8절은 T-056에서 E-66 Tool 이름을 "조건 4의 예외 하나"로 두었다. 이 문서는 같은 T-056에서 Tool 이름을 본문에 두고 `tool_lookup`(workspace 조회 키의 HMAC, 표지 `e66.tool`)으로 찾게 바꿨다(3.5절). 그래서 평문 `tool_name` 칸은 없다. 그 절이 적은 대로 예외는 쓰이지 않고 어긋나지도 않는다. 7번 행과 예외 절의 "`tool_name`을 평문 칸으로 두었다"를 고쳐 달라. 예외 절을 지울지는 그 문서가 정한다(T-055 m-2).
   - 답(T-056): `data-protection.md` 6.8절 표 7번 행과 그 문서의 고친 기록이 예외를 없애고 `tool_lookup`으로 적었다. 닫혔다(T-058 N-8).
6. 9.6절은 E-24 `actor_pseudonym`이 빈 행(행위자가 agent, Plugin, 플랫폼)을 길이 0으로 쓰자고 제안한다. 8.4절 2번 "바이트로 쓰는 꼴"에 이 경우를 더해 달라. F-815 동작 1의 행위자 종류, 근거 Run, 결과는 본문에 두어 본문의 SHA-256으로 사슬에 든다. 이 읽기가 8.4절과 맞는지도 확인해 달라(T-056 후속 3).
   - 답(T-056): 8.4절 2번이 더함 4로 빈 `actor_pseudonym`을 길이 0으로 쓴다고 정했다. 본문에 든 새 칸도 8.4절과 맞는다고 적었다. 닫혔다.

### T-050 (의존 규칙)

세 건 모두 T-053이 `dependency-policy.md` 7.4절 규칙 8과 9에 넣었다. 3번은 OD-161이 받아들였다.

1. DB 계정과 Go 패키지를 묶어 달라. `migrator`는 `core`의 시작 코드만, `queue_picker`는 CP-37만, `audit_writer`와 `pseudonym_reader`는 CP-10만, `retention`은 CP-13만 쥔다.
2. `set_config`로 문맥을 거는 코드는 CP-05 하나여야 한다. 다른 패키지가 문맥 설정 이름(`ddk.*`)을 쓰지 못하게 해 달라.
3. `guard_migrator`는 `guard`의 시작 코드만 쥔다.

### orchestrator (아키텍처와 영역 명세에 고칠 것)

이 작업은 `architecture.md`와 `data-protection.md`를 고치지 않는다. 고칠 것을 아래에 적는다.

1번부터 9번까지는 OD-161이 받아들였다. T-051이 ADR-002, ADR-010, ADR-016, `architecture.md`에 넣었다. 5번과 6번은 명세 고치기 차례로 미뤘다(`docs/tasks/phase3-notes.md` 19번, 20번). 10번은 T-054에서 더했다.

1. ADR-010 결정 9의 계정 범위 행 정책 목록에 E-116이 있다. E-116은 `keys`의 키 저장 공간에 두고 PostgreSQL 밖이다(`data-model.md` 3.7절 규칙 5). 목록에서 빼거나 자리를 다시 정해야 한다.
2. ADR-010 결정 8의 찾는 값 문맥에 종류 다섯을 더해야 한다. E-02, E-102, E-104, E-07, E-08이다(4.3절).
3. `architecture.md` 4.5절의 DB 계정 목록에 `guard_migrator`를 더하고, 가드 DB의 이전을 `guard`가 뜰 때 하는지 정해야 한다(4.2절).
4. ADR-002 결정 8의 죽은 행 정리는 보존 계정에 `MAINTAIN`이 있어야 하고, 그래서 PostgreSQL 17 이상이 필요하다. ADR-002 결정 1은 지원 판의 범위를 릴리스 문서에 적는다고 했다. 그 범위의 하한을 17로 적어야 한다(2.2절).
5. F-800 플랫폼 기반 영역의 F-815 감사 사건 종류 표에 `retention_cut`을 더해야 한다(9.4절).
6. 영역 명세에 영어 코드가 없는 열거 값 7개를 정해 달라(12장 16번). T-056에서 일곱 모두 정해져 `CHECK`를 달았다. 닫혔다.
7. ADR-010 결정 1의 "한 스키마"를 workspace마다 스키마를 나누지 않는다는 뜻으로 읽었다(4.1절). 역할마다 스키마를 나누는 것이 이 결정과 맞는지 확인해 달라.
8. ADR-016 결정 14의 "확인 안 됨"은 이 문서 9.3절이 답했다. 보존 계정은 파티션을 떼지 못한다. ADR-016에 그 결과와 ADR-027을 이어 적어야 한다.
9. `architecture.md` 4.5절의 색인 방향과 다른 곳이 셋이다. 8장 끝에 적었다. 받아들이면 4.5절 표를 고쳐야 한다.
10. ADR-010 결정 8의 찾는 값 문맥이 이 문서와 두 곳에서 어긋난다(T-054). ADR-010은 이 작업이 고치지 않는다.
    - 종류: 결정 8은 여덟 종류이고 E-02를 "로그인 자격(E-02)" 하나로 센다. 이 문서는 `external_login`과 `reset_link`로 나눠 아홉이다(4.3절, `data-protection.md` 13.6절 2번).
    - 해시 수: 결정 8은 "찾는 해시 하나"라고 적었다. 이 문서는 조회 키를 바꾸는 동안 해시를 둘까지 받는다(3.5절, `data-protection.md` 6.15절 3번).

---

## 14. 바뀐 기록

| 날짜 | 바뀐 것 | 근거 |
|---|---|---|
| 2026-12-11 | 처음 만들었다 | T-048 |
| 2026-12-11 | `data-protection.md` 13.6절 여섯 건을 반영했다. 찾기 칸 표 여덟의 `lookup_key_version`, E-02 외부 로그인 부분 고유 색인과 찾는 값 종류 나누기, 연관 데이터의 키 판 자리, 쓰임 부호 표, E-24 사슬 해시 입력, 키 저장 공간 문장. 찾는 값 문맥이 해시를 둘까지 받게 했다. E-24 `id`의 DB 기본값을 뺐다. 13장 T-049 몫 여덟 건에 답을 적었다 | T-054 |
| 2026-12-11 | OD-162와 T-055 결함을 반영했다. 9.5절 보존 정리 실행자와 삭제 조정자 길, `retention`의 참조 칸 읽기, E-112 주인과 `engine` 덧붙이기 정책, E-66 `tool_lookup`, E-73과 E-74의 `guard` 덧붙이기, `signature` 길이 검사 뺌, E-98 `written_by_agent` 평문 참조, E-105 셈 단위와 사건 종류 `CHECK`, E-24와 E-28 코드 `CHECK`, E-24 행위자 종류와 근거 Run과 결과, E-25 설치본 줄, E-66, E-93, E-95, E-96 열거 `CHECK`와 E-86 `changes_requested`, 9.5절 자리표시자 바꾸기, E-41과 E-45 `delete_after`, 12장 16번, 18번, 19번. `data-protection.md` 8.4절과 6.15절(T-056 판)을 따라 9.6절 사슬 해시 입력(본문의 SHA-256, 마이크로초 자르기, 첫 `prev_hash`)과 3.5절, 12장 17번, 13장 답을 고쳤다 T-058 반영: E-73과 E-74 덧붙이기 정책에 `guard_migrator`를 더함(N-7), 13장 data-protection 몫 5번 닫음(N-8), E-24 `target_refs`의 사람 가명(N-10), E-24 `event_kind` 코드 둘(N-11), 사슬 여럿에 남는 사건의 덧붙이기(9.6절) | T-056 |
