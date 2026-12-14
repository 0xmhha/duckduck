# Phase 3에서 모은 명세 고칠 거리

orchestrator가 Phase 3 작업 결과에서 영역 명세와 공통 문서를 고칠 거리를 모은다. Phase 3 끝에 각 파일 주인에게 나눠 고치게 한다.

1. F-800 플랫폼 기반 영역의 F-828 동작 5와 실패와 예외 1번: "agent 쪽 프로세스"를 격리 공간 안의 코드와 브라우저로 밝힌다(OD-154).
2. F-400 가드 영역의 F-423: D-53을 가드 DB에 둔다고 고친다(OD-154, ADR-015).
3. consistency-report.md 6장 숫자 표: D-41 캐시 기한을 넣는다(OD-154). 출발값 다섯 개도 "출발값"으로 넣는다.
4. F-700 응답과 알림 영역의 F-703 4번: 첫 구현에서 "duck duck"은 앱이 열려 있을 때만 낸다고 좁힌다. 앱 밖은 기기 기본 소리다(OD-155). 첫 공개 전 검토 목록에 모바일 앱 푸시를 넣는다.
5. F-800 플랫폼 기반 영역의 F-810 동작 1: "D-C2 이상"을 "workspace 내용 자산 전부"로 고친다(OD-156, ADR-032).
6. data-assets.md, data-inventory.md: D-94 삭제 장부, D-95 계정 키, D-96 설치본 접속 비밀을 더한다(OD-156).
7. T-041 산출물 고칠 것(T-043 제안): CP-06에 키마다 쓰는 역할 목록, ADR-012에 플랫폼 사슬과 보존 집행 전용 역할과 사슬 끝 파일 권한과 소유자 내려받기, ADR-014에 웹훅 조건 다섯 개와 메신저 받기 서명 확인 위치, 정리 작업은 행 정책을 건너뛰는 계정을 쓰지 않음, 트랜잭션 로그 보관 35일 이하, ADR-015 지연 측정에 keys 서명 포함.
8. 통합 검사에서 볼 것: F-805 72시간과 workspace 삭제 유예 7일의 관계(OD-146과 함께), D-02 보관 위치.
9. ADR-003, ADR-012: "T-044가 고른다"를 "Phase 4 모듈 설계가 확정한다"로 고친다(OD-157).
10. F-600 플러그인과 마켓 영역의 F-623: Plugin SBOM은 CycloneDX JSON(ADR-045)이라고 적는다(OD-157).
11. F-400 가드 영역의 F-450: 지문 키를 바꾸면 꺼진 예외 항목을 소유자에게 알리고 다시 만들게 하는 동작을 더한다(OD-158).
12. data-model.md(물리 스키마 작업에서 반영): E-115를 설치본 데이터 키로, 엔티티 7개(E-08, E-12, E-90, E-94, E-97, E-102, E-104)의 키, E-01 `email` 찾기 칸 같은 HMAC 찾기 칸, ADR-022 결정 4 문구를 `jcs-nfc-sha256-v1`에 맞춘다(OD-158, `data-protection.md` 13.5절).
13. data-protection.md: 14.1절 14번과 13.5절의 T-047 몫 4번을 `dependency-policy.md` 5.2.16절 판정으로 닫는다(OD-159). T-046 주인이 통합 검사 뒤 고치기 차례에서 한다.
14. dependency-policy.md 7.4절 능력 표: 역할마다 풀 수 있는 키 줄을 `data-protection.md` 6.6절에 맞춰 더한다.
15. T-045가 넘긴 것: dependency-policy.md 7.4절 규칙 5와 6, 호출 허용 표 새 쌍 둘(T-050). data-protection.md 5.4절 2번, ADR-030 결정 6, 6.7절 E-112 문장(T-049). data-model.md의 E-87 주인, 설치본 작업 표, E-68 칸, E-112 칸 설명, 3.7절 규칙 6(T-048).
16. data-assets.md D-96 설명: 외부 키 관리 접속 자격증명을 포함한다고 적는다(OD-160). 6번(D-94~D-96 추가)과 함께 한다.
17. 설치 안내(Phase 4 이후): 관리자 쪽 비밀 도구 예시 설정에 파일 권한(`perms`)과 `backup` 다루는 법을 넣는다(T-049).
18. architecture.md CP-06 요청 종류: 증표 공개 키 받기(받는 쪽이 청함, OD-160)를 더한다. Phase 4: `keys` 계약 패키지를 키 종류로 나눌지 정한다(T-050 제안).
19. F-800 플랫폼 기반 영역의 F-815: 감사 사건 `retention_cut`을 더한다(OD-161).
20. 영역 명세: 영어 코드가 없는 열거 값 7개(`physical-schema.md` 12장 16번)에 코드를 정한다(OD-161).
21. Phase 4: E-27에서 E-28로 집계할 때 workspace 여럿을 읽는 문맥을 `physical-schema.md` 4.3절에 정한다(T-053). 계정 패키지와 문맥 패키지의 이름과 자리, 자격증명 파일 경로 규칙도 Phase 4에서 정한다.
22. Phase 4 부하 시험: 조회 15번 GIN 색인의 쓰기 비용과 감사 사건 `DELETE` 보존 비용을 잰다(T-051).
23. Phase 4: 본문 직렬화 꼴, 키 저장 매체, 삭제 장부 복제 수단을 정한다(T-052, `data-protection.md` 6.13절, 6.14절, 7.5절).
24. ADR-010 결정 8: 찾는 값 종류를 아홉(E-02를 `external_login`과 `reset_link`로 나눔)으로, "찾는 해시 하나"를 "조회 키를 바꾸는 동안 둘까지"로 고친다. `physical-schema.md`가 기준이다(T-054).
25. data-protection.md 확인 넷(T-054, `physical-schema.md` 13장): 9.6절 E-24 사슬 해시 바이트 꼴 넷, E-02와 E-102 판 칸을 조건부로 둔 것과 "옛 판 행 0개"를 셀 때 해시 없는 행을 빼는지, 로그인 전 찾기도 두 판으로 찾는지, 6.15절 4번 "같은 값 막기"에 E-02 외부 로그인 더하기.
26. 숫자 표에 넣을 것(공통 문서 작업자, 모으기 때): D-30 90일(초안, F-100), D-21 Run 산출물 90일(초안), 탈출 시험 결과 1년(출발값, F-500).
27. 다음 명세 고치기: F-500 샌드박스 영역의 F-502에 `physical-schema.md` 3.6절의 영어 코드(`isolated`, `no_isolation`, `no_runtime`, `isolation_check_failed`, `no_image`)를 옮겨 적는다(T-057 F-500 제안).
28. 재검사에서 볼 것: 첫 구현 자산마다 첫 구현 안에 보존 기한 지우는 처리기가 있는지(OD-162 F-552 항목).
29. 공통 문서(모으기 때): 숫자 표에 D-34 30일(출발값), D-37 1년(출발값). `consistency-report.md`의 "F-201 선택 4번"과 "F-710에 사건 종류 없음" 문장을 고친다. `data-assets.md` D-37 지우기 칸과 6.6절 Tool별 상한 줄을 고친다(T-057 F-200).
30. data-model.md: E-40(Tool별 상한 칸), E-41(D-34 30일 필수), E-45(D-37 1년)를 맞춘다(T-057 F-200, OD-162).
31. 공통 문서(모으기 때): 숫자 표에 D-67 처리 뒤 1년(출발값). `data-assets.md` 6.2절 D-71에 F-103, D-16에 F-820(T-057 F-600).
32. physical-schema.md: `market.namespace_verification.method`(`code_host_account`, `dns_record`, `http_file`), `market.human_review.verdict`(`pass`, `reject`, `request_changes`), `reason_category`(`security`, `rights`, `not_working`, `author_request`)에 CHECK를 단다. 버전 상태에 `changes_requested`를 더한다(T-057 F-600, OD-162).
33. 재검사 전 맞춤: `dependency-policy.md` 규칙 6 키 줄을 `data-protection.md` 6.6절 요청 표 최종판(Run 키, 신원 취소, 키 교체 청하기 추가, 시크릿 폐기에서 CP-13 뺌)과 다시 맞춘다. Phase 4: 다시 감싸기를 청한 역할이 표 주인인지 `keys`가 확인하는 방법.
34. Phase 4 또는 다음 명세 고치기: F-700 응답과 알림 영역의 F-710 표에 줄을 더하면 `physical-schema.md` E-105 `event_kind` CHECK도 함께 고친다는 메모를 F-710에 남긴다. 값 검사 보류 칸 2개(`audit.audit_event.event_kind`, `inst.anonymous_usage_stat.metric`)는 F-800 코드가 정해지면 단다.
35. 재검사: F-815 동작 12의 다른 영역 `event_kind` 84행을 각 영역 명세와 대조한다. F-324 `emergency_stop`, F-551 `profile_version_changed`의 workspace 칸 포함(T-057 F-800).
36. 공통 문서(모으기 때): `data-assets.md` 6.2절과 11장 D-94~D-96 행을 영역 명세에서 뽑는다. D-96 소유 영역은 F-800(T-057 F-800).
37. 34번에 더함: F-800 플랫폼 기반 영역 F-815 동작 12 표와 F-822 동작 11 표도 줄을 더하면 `physical-schema.md` E-24 `event_kind`, E-28 `metric` CHECK를 함께 고친다는 메모를 두 표 아래에 남긴다(Phase 4 첫 명세 손질 때).
38. 재검사 또는 Phase 4: E-24 `target_refs`가 사람(계정)을 가리킬 때 가명으로 바꾸는지 확인한다. 평문 계정 ID가 감사 로그에 남으면 F-815 MUST NOT 1과 어긋난다(T-056 data-protection 확인 안 됨).
39. F-100 조립 영역 F-101 선택 2번(손대지 않은 agent 초안 30일 지우기)은 선택(MAY)이라 첫 구현에 없다. 넣게 되면 그때 F-800 플랫폼 기반 영역 F-821 10번 목록과 F-819 5번 처리기 목록, `data-assets.md` 6.9절에 함께 더한다.
40. Phase 4: 완화 승인 요청(D-39) 72시간 만료 알림은 하루 한 번 정리 작업이 처리기를 부를 때 나가 최대 하루 늦는다. F-821 주기를 정할 때 만료 알림만 더 자주 돌릴지 본다(T-057 F-200).
