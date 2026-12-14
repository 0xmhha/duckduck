# 민감정보 가드 기법 조사 (Guard and DLP Research)

- 작업: T-009 (Phase 1 기획·조사)
- 작성: worker-guard
- 작성일: 2026-12-11
- 근거 요구사항: R-13 (관련: R-01, R-03, R-07, R-09, R-14, R-15, R-17)
- 성격: 조사 결과와 제안이다. 확정된 설계가 아니다.

이 문서는 agent가 민감정보를 밖으로 보내거나 드러내지 못하게 막는 방법을 정리한다(R-13). 무엇으로 찾는지(2장), 찾으면 어떻게 하는지(3장), 어디서 검사하는지(4장)를 먼저 다룬다. 이어서 허용 목록과 DNS(5장), 오탐 풀어 주기(6장), prompt injection(7장), 로그(8장)를 다룬다. 9장에 선택지와 추천을, 10장에 검증 실험을 적는다.

출처는 `[S번호]`로 달고 12장에 모았다. 모든 출처는 2026-12-11에 확인했다. 문서에 나오는 번호, 키, 주소 예시는 모두 형식만 보이는 가짜 값이다.

---

## 0. 요약

- **추천**: 선택지 B "여러 겹 가드와 데이터 출처 라벨"을 추천한다(9장).
- **탐지**: 규칙(정규식과 검증식, Secret 규칙), 로컬에서 도는 PII 모델, canary 값을 함께 쓴다(2장).
- **처리**: 데이터 종류와 목적지에 따라 차단, 가리기, 가명 처리, 승인 중 하나를 고른다(3.3절).
- **위치**: 가드는 8곳에 둔다. 그중 5곳이 외부로 나가는 길이다(4장).
- **injection**: 탐지기만으로는 막지 못한다. 외부에서 온 값이 목적지를 정하지 못하게 하는 결정적 규칙을 함께 둔다(7장, 9장).
- **남은 것**: 한국어 탐지 정확도와 지연 시간은 문서로 답할 수 없다. 실험 10개로 남겼다(10장).

### 이 문서가 기대는 가정

- 가정 1: DuckDuck agent는 개인 데이터를 읽고, 외부 콘텐츠를 읽고, 밖으로 데이터를 보낼 수 있다. Willison은 이 세 가지가 한 agent에 모이면 데이터를 빼낼 수 있다고 보고, 셋을 함께 갖지 않는 것만이 안전하다고 썼다[S49]. DuckDuck은 셋을 다 갖는 agent를 허용하므로 가드가 필요하다.
- 가정 2: 데이터 등급(Data class)은 T-002가 정한다. 이 문서는 1.3절의 잠정 분류를 쓴다.
- 가정 3: 외부 LLM 제공자에게 prompt를 보내는 것도 Egress다(glossary 4장).
- 가정 4: 사용자는 주로 한국어로 쓰고, 한국 개인정보가 자주 나온다.

---

## 1. 배경과 범위

### 1.1 왜 가드가 필요한가

OWASP는 LLM 애플리케이션 위험 목록 2025년판에서 민감정보 노출을 LLM02로 다룬다[S27]. 대응책으로 입력 검사, 접근 제어, 패턴으로 찾아 가리기를 든다[S27].

실제 사고도 있었다. EchoLeak에서는 공격자가 메일이나 공유 파일에 지시를 숨겼다. 사용자가 그 파일을 두고 Copilot에게 요약을 부탁하자, Microsoft 365 Copilot이 공격자 서버의 이미지 주소를 답에 넣었다. 그 주소에 데이터가 실려 있었고, 이미지를 불러오는 순간 데이터가 나갔다[S53]. Claude Code에서는 분석하던 파일 안의 지시로 agent가 `ping`을 실행했다. 비밀값이 DNS 질의의 하위 도메인에 실려 나갔다[S31].

두 사고에서 데이터는 모델이 속은 다음 단계에서 나갔다. 하나는 화면을 그릴 때였고, 하나는 명령을 실행할 때였다. 그래서 이 문서는 모델이 속을 수 있다고 보고, 가드를 모델 바깥의 여러 단계에 둔다.

### 1.2 다른 작업과 나눈 범위

- T-002는 데이터 등급(D-C)과 위협(TH), 보안 요구사항(SR)을 정한다. 이 문서는 그 등급을 받아 처리 규칙을 적용하는 방법을 다룬다.
- T-006은 샌드박스 격리를 다룬다. 이 문서는 샌드박스 밖으로 나가는 요청의 허용 목록 정책과 DNS 유출만 다룬다.
- T-008은 플러그인 manifest의 권한 선언을 다룬다. 이 문서는 그 선언을 가드가 어떻게 쓰는지만 다룬다.
- T-005는 승인 관문과 자율 수준을 다룬다. 이 문서는 가드가 승인을 요청하는 경우만 다룬다.
- T-004는 화면을 그린다. 이 문서는 오탐을 풀어 주는 화면에 무엇이 보여야 하는지만 제안한다.

### 1.3 잠정 분류 (T-002 등급이 나오기 전까지)

- **비밀(Secret)**: API 키, 토큰, 비밀번호, 개인 키.
- **식별번호**: 주민등록번호, 외국인등록번호, 여권번호, 운전면허번호.
- **금융번호**: 카드 번호, 계좌번호.
- **연락처**: 휴대전화 번호, 이메일 주소.
- **이름과 주소**.
- **일반**: 위에 들지 않는 데이터.

---

## 2. 민감정보를 찾는 기법

탐지 기법은 다섯 갈래다. 형식이 정해진 값은 규칙으로 찾고, 형식이 없는 값은 모델로 찾는다. canary는 유출이 일어났는지 확인하는 데 쓴다. 2.6절에서 다섯 갈래를 같은 기준으로 견준다.

### 2.1 정규식과 검증식

형식이 정해진 번호는 정규식으로 후보를 찾는다. 그다음 검증식으로 거른다. 검증식이 없거나 약하면 주변 단어(문맥)로 점수를 올린다. Presidio와 Microsoft Purview가 모두 이 구조를 쓴다[S1][S9][S10].

| 항목 | 형식 (가짜 예시) | 검증식 | 오탐을 줄이는 방법 | 출처 |
|---|---|---|---|---|
| 카드 번호 | `NNNN-NNNN-NNNN-NNNN`<br>예: `0000-0000-0000-0000` (가짜) | Luhn | 문맥 단어 | [S11][S1] |
| 주민등록번호 | `YYMMDD-GNNNNNN`, G는 1~4<br>예: `001301-3000000` (가짜, 13월이라 있을 수 없는 값) | 2020년 10월 이전 번호만 맞는다 | 생년월일 검사, G 범위, 문맥 단어 | [S8][S2] |
| 외국인등록번호 | 같은 형식, G는 5~8<br>예: `001301-7000000` (가짜, 13월이라 있을 수 없는 값) | 2020년 10월 이전 번호만 맞는다. 식이 주민등록번호와 다르다 | 위와 같다 | [S8][S3] |
| 휴대전화 번호 | `010-NNNN-NNNN`, 국제 형식 `+82 10 NNNN NNNN`<br>예: `010-0000-0000` (가짜) | 없다 | `010` 접두, 문맥 단어 | [S12] |
| 이메일 | `이름@도메인`<br>예: `someone@example.com` (가짜, 예시 전용 도메인) | 형식 검사 | 도메인 형식 검사 | [S1] |
| 계좌번호 | 은행마다 다르다<br>예: `000-000000-00000` (가짜) | 공개된 공통 검증식을 찾지 못했다 (확인 안 됨) | 은행 이름이나 "계좌" 같은 문맥 단어가 있을 때만 잡는다 | [S14] |
| 여권번호 | 영문 1자(M, S, R, O, D) + 숫자 8자리, 또는 영문 1자 + 숫자 3자리 + 영문 1자 + 숫자 4자리<br>예: `M000A0000` (가짜) | 없다 | "여권번호" 같은 문맥 단어 | [S10] |

#### 카드 번호와 Luhn

Luhn은 숫자 한 자리를 잘못 쓴 실수를 모두 잡고, 이웃한 두 자리가 바뀐 실수도 대부분 잡는다[S11]. 다만 우연한 실수를 막으려고 만든 식이다. 일부러 만든 값을 막는 식은 아니다[S11].

무작위 16자리 숫자도 10개 중 1개꼴로 Luhn을 통과한다. 마지막 자리가 0~9 중 하나로 정해지기 때문이다. 그래서 Luhn만으로는 주문번호 같은 긴 숫자를 카드 번호로 잘못 볼 수 있다. 문맥 단어를 함께 본다.

#### 2020년 10월 이후 주민등록번호

주민등록번호 앞 6자리는 생년월일이고 7번째 자리는 성별과 출생 세기다. 1~4는 내국인, 5~8은 외국인이다[S8]. 마지막 자리는 앞 12자리에 가중치 2, 3, 4, 5, 6, 7, 8, 9, 2, 3, 4, 5를 곱해 만든 검증 숫자다[S8].

2020년 10월부터 새로 받거나 바꾼 번호는 성별 자리 뒤 6자리가 무작위다[S8][S2]. 그래서 검증식이 맞지 않을 수 있다. Presidio의 주민등록번호 인식기는 검증식이 맞지 않아도 후보를 버리지 않는다. 결과를 "거짓"이 아니라 "판단 보류"로 돌려준다[S2]. 즉 검증식은 점수를 올릴 수만 있고 후보를 거를 수는 없다.

Microsoft Purview 문서도 이 점에서 엇갈린다. "Checksum" 항목은 "No"인데, 신뢰도 정의에는 "checksum passes" 조건이 남아 있다[S9]. 이 문서는 2026-12-08에 갱신됐다[S9].

결과적으로 날짜처럼 보이는 13자리 숫자는 모두 후보가 된다. 주문번호나 송장번호를 주민등록번호로 잘못 볼 수 있다. 실제 오탐률은 확인 안 됨이다. 실험 3에서 잰다.

#### 한국 형식이 기본으로 켜져 있지 않다

- Presidio에는 한국 인식기가 5종 있다. 주민등록번호, 외국인등록번호, 여권번호, 사업자등록번호, 운전면허번호다[S1].
- 그러나 기본 설정에서 5종 모두 꺼져 있다(`enabled: false`). 기본 언어도 영어(`en`) 하나다[S4].
- 주민등록번호 인식기의 문맥 단어는 "RRN", "Resident Registration Number" 같은 영어뿐이다. "주민등록번호"는 없다[S2].
- 전화번호 인식기의 기본 지역은 미국, 영국, 독일, 프랑스, 이스라엘, 인도, 캐나다, 브라질이다. 한국은 없다[S5]. 국내 형식 휴대전화 번호를 놓칠 수 있다. 확인 안 됨이며 실험 1에서 잰다.
- Microsoft Purview의 한국 항목은 "주민등록번호", "여권번호" 같은 한국어 문맥 단어를 갖는다[S9][S10].
- Google Sensitive Data Protection은 `KOREA_RRN`, `KOREA_ARN`, `KOREA_PASSPORT`, `KOREA_BRN`, `KOREA_DRIVERS_LICENSE_NUMBER`, `KOREA_NHI_NUMBER`를 제공한다[S13]. 요금 페이지는 내용이 잘려 읽지 못했다. 가격은 확인 안 됨이다.
- Amazon Comprehend의 PII 탐지는 영어와 스페인어만 지원한다[S14]. 계좌번호 항목도 미국 계좌 기준이다[S14].

### 2.2 Secret 패턴

Secret을 찾는 방법은 세 가지다. 접두사로 찾기, 엔트로피(무작위성)로 거르기, 도구의 규칙 묶음을 쓰기다.

#### 접두사와 checksum

GitHub은 2021년에 토큰 앞에 종류별 접두사(`ghp_`, `gho_`, `ghu_`, `ghs_`, `ghr_`)를 붙였다[S17]. 밑줄은 Base64 문자가 아니어서 무작위 해시와 우연히 겹칠 일이 적다[S17]. GitHub은 접두사만으로 오탐률이 0.5%까지 내려가리라 예상했다[S17]. 토큰 끝에는 CRC32 checksum을 붙였다. checksum이 있으면 서버에 묻지 않고도 가짜 토큰을 거의 다 걸러 낼 수 있다고 썼다[S17].

즉 접두사와 checksum을 가진 키는 오탐이 낮다. 접두사 없이 무작위 문자열만 있는 키는 이 방법으로 찾지 못한다.

#### 엔트로피와 규칙 묶음 (gitleaks)

gitleaks 규칙은 TOML로 쓴다. 규칙마다 아래 항목을 둔다[S15].

- `regex`: 후보를 찾는 정규식.
- `secretGroup`: 정규식에서 비밀값이 든 묶음 번호.
- `entropy`: 그 묶음의 섀넌 엔트로피 최솟값. 이보다 낮으면 버린다.
- `keywords`: 이 단어가 있을 때만 정규식을 돌린다. 속도를 위한 사전 거르기다.
- `allowlists`, `stopwords`: 예외 목록. `stopwords`는 추출한 비밀값에만 적용한다.

Base64로 감싼 비밀값을 풀어 보는 기능도 있다. 기본으로 꺼져 있고 `--max-decode-depth`로 켠다[S15].

#### betterleaks

betterleaks는 gitleaks를 처음 만든 사람이 새로 만든 도구다[S16]. 같은 `[[rules]]` 구조를 쓰고, 규칙마다 거르기 식과 검증 식을 더할 수 있다[S16]. 자연어 문장이 비밀값으로 잡히는 오탐을 BPE 토큰화로 거른다고 밝힌다[S16]. 자기 벤치마크에서 gitleaks보다 파일시스템 처리량이 약 30배라고 적었다(1,158 MB/s)[S16]. 정밀도와 재현율 수치는 README에 없다[S16]. gitleaks 설정 파일을 그대로 읽는다는 2차 자료가 있으나 원문으로는 확인 안 됨이다.

#### 살아 있는 키 확인은 가드 안에서 하지 않는다

betterleaks는 선택하면 제공자에게 HTTP 요청을 보내 키가 살아 있는지 확인한다[S16]. 이 기능은 비밀값을 제3자에게 보낸다. 가드가 유출 경로가 되므로 Egress 가드 안에서는 쓰지 않는다.

### 2.3 개체명 인식(NER) 기반 PII 탐지

이름, 주소, 기관명처럼 형식이 없는 값은 NER 모델로 찾는다.

- Presidio는 정규식, 문맥 단어, 검증식, NER을 묶어 쓴다. 이름(`PERSON`)과 장소(`LOCATION`)는 NER과 문맥으로 찾는다[S1].
- NLP 엔진은 spaCy, Stanza, transformers 중에서 고른다. 언어마다 NER 모델 하나를 쓴다[S6].
- spaCy에는 NER을 포함한 한국어 모델(`ko_core_news_sm`, `md`, `lg`)이 있다[S22]. 정확도 수치는 그 페이지에서 읽지 못했다. 확인 안 됨이다.
- Presidio에 한국어 NER을 붙인 공식 예시는 찾지 못했다.
- Presidio 저장소는 `data-privacy-stack/presidio`로 옮겨졌다. 최신 배포는 2.2.366(2026-10-27)이다[S54].
- LLM Guard의 Anonymize 스캐너도 Presidio를 쓴다. 영어와 중국어만 탐지한다고 적었다[S25].

속도 수치가 하나 있다. 영어 가짜 이력서 100건으로 잰 결과다[S18].

| 방식 | 지연 중앙값 | 찾은 PII 비율 |
|---|---|---|
| 정규식만 | 0.20 ms | 88.9% (미리 모르는 이름을 놓침) |
| Presidio (spaCy) | 37.59 ms | 100% |
| 혼합 (이름만 Presidio) | 30.23 ms | 100% |
| 빠른 혼합 (spaCy NER 직접 호출) | 13.48 ms | 100% |

같은 연구에서 LLM 호출 지연 중앙값은 9,120 ms였다. 가장 느린 탐지기도 요청 시간을 0.41%만 늘렸다[S18]. 한국어로 잰 수치는 확인 안 됨이다.

정확도는 데이터에 따라 크게 흔들린다. 25개 언어 벤치마크에서 Presidio는 가장 민감한 항목의 재현율이 0.07이었다[S19]. 다른 연구는 Presidio가 표준과 다른 형식에서 무너진다고 보고했다[S20].

### 2.4 LLM 분류기

LLM에게 텍스트를 주고 민감정보를 찾게 하는 방식이다. 큰 범용 모델을 쓸 수도 있고, PII 전용 작은 모델을 쓸 수도 있다.

- **큰 범용 모델**: 25개 언어 벤치마크에서 가장 민감한 항목 재현율이 GPT-4.1은 0.74, Claude Sonnet 4.6은 0.77이었다. 같은 조건에서 Presidio는 0.07이었다[S19]. 이 벤치마크에 한국어가 들었는지는 확인 안 됨이다.
- **분포가 바뀔 때**: 작은 생성 모델(Qwen2.5-3B)은 항목 종류를 헷갈리고 출력이 불안정했다. 저자들은 모든 PII 종류에서 믿을 만한 단일 구조는 없다고 결론지었다[S20].
- **작은 로컬 모델**: OpenAI Privacy Filter는 2026-04-22에 공개된 PII 탐지 모델이다[S21]. 전체 15억, 활성 5천만 파라미터다. Apache 2.0으로 공개됐고 로컬에서 돈다[S21]. 사람 이름, 주소, 이메일, 전화, URL, 날짜, 계좌번호, 비밀값 8종을 찾는다[S21]. 영어 벤치마크(PII-Masking-300k)에서 F1 96%, 정밀도 94.04%, 재현율 98.04%를 보고했다[S21]. 지원 언어 목록은 없고, 언어에 따라 성능이 달라질 수 있다고만 적었다[S21]. 한국어 성능은 확인 안 됨이다.

LLM 분류기에는 두 가지 위험이 따른다.

1. 검사할 텍스트 안에 지시가 들어 있으면 분류기 자체가 흔들릴 수 있다. 분류기형 방어 12종이 적응형 공격에 뚫렸다는 연구가 있다[S48].
2. 외부 API 분류기에 텍스트를 보내면, 검사하려고 데이터를 밖으로 보내는 셈이다. 그래서 분류기는 플랫폼 안이나 같은 신뢰 경계 안에서 돌려야 한다.

### 2.5 canary 토큰

canary는 일부러 심어 둔 가짜 값이다. 그 값이 밖에서 보이면 유출로 판단한다.

- Thinkst의 AWS 키 canary는 가짜 AWS 자격증명을 만든다. 누가 그 키로 AWS API를 부르면 알림이 온다[S23]. 알림은 AWS 로그를 거치므로 2~30분 늦을 수 있다[S23].
- prompt 유출을 잡으려고 prompt 안에 canary 단어를 넣는 도구도 있다. 한 평가는 Rebuff와 Vigil의 canary 단어 검사가 prompt 유출을 잡지 못했다고 보고했다[S24].

DuckDuck에서는 두 가지로 쓸 수 있다.

1. **가드 안의 canary**: workspace마다 고유한 가짜 값을 기억과 지식 문서에 심는다. Egress 가드는 그 값과 정확히 같은 문자열만 찾으면 된다. 충분히 긴 무작위 값은 정상 데이터와 우연히 겹치기 어려우므로 오탐이 거의 없다.
2. **밖에서 울리는 canary**: 가짜 URL이나 가짜 키를 심는다. 가드를 우회한 유출도 공격자가 그 값을 쓰는 순간 알 수 있다[S23].

한계도 있다. canary는 유출을 막지 않고 알리기만 한다. 값이 인코딩되거나 일부만 나가면 정확히 같은 문자열 검사로는 못 잡는다. 그래서 canary는 다른 탐지기가 제대로 도는지 확인하는 시험 도구로 더 쓸모 있다(실험 8, 9).

### 2.6 다섯 갈래 비교

| 기법 | 놓침 | 오탐 | 속도 | 한국어 | 비용 |
|---|---|---|---|---|---|
| 정규식과 검증식 | 형식 밖 표기와 이름을 놓친다. 영어 실험에서 11.1%를 놓쳤다[S18] | 검증식이 있으면 낮다. 2020년 이후 주민등록번호와 계좌번호는 높다 | 가장 빠르다. 0.20 ms[S18] | 규칙을 직접 쓰면 된다. 기본 도구는 한국 형식이 꺼져 있다[S4] | 거의 없다 |
| Secret 규칙 | 접두사 없는 키, 인코딩된 키를 놓친다 | 접두사와 checksum이 있으면 낮다[S17]. 엔트로피만 쓰면 높다 | 빠르다[S16] | 언어와 무관하다 | 낮다 |
| NER (Presidio류) | 민감도 높은 항목을 많이 놓친다[S19] | 데이터에 따라 다르다. 한국어는 확인 안 됨 | 수십 ms[S18] | 한국어 모델은 있으나 품질은 확인 안 됨[S22] | 낮다 (CPU) |
| 작은 로컬 PII 모델 | 영어 재현율 98%[S21]. 한국어는 확인 안 됨 | 영어 정밀도 94%[S21] | 확인 안 됨 | 확인 안 됨 | 낮다. 장비 요건은 확인 안 됨 |
| 큰 범용 LLM | 민감도 높은 항목에서 가장 덜 놓친다[S19] | 분포가 바뀌면 흔들린다[S20] | 초 단위. LLM 호출 중앙값 9,120 ms[S18] | 대체로 되리라 보나 실측은 확인 안 됨 | 호출마다 토큰 비용. 외부 API면 그 자체가 Egress |
| canary | 심은 값만 잡는다 | 거의 없다 | 정확 일치라 빠르다 | 언어와 무관하다 | 낮다 |

표의 등급 판단은 각 칸의 출처에서 끌어낸 의견이다. 한국어 칸은 대부분 확인 안 됨이므로 실험 1에서 채운다.

---

## 3. 찾은 뒤 처리하는 방법

처리 방법은 네 가지다. 하나만 고르지 않는다. 데이터 종류와 목적지에 따라 다르게 쓴다(3.3절).

### 3.1 네 가지 방법

- **차단**: 그 요청을 보내지 않는다. Step이나 Run을 멈추고 사용자에게 알린다.
- **가리기**: 값을 지우거나 바꾼다. Presidio는 바꾸기(`replace`), 지우기(`redact`), 일부 가리기(`mask`), 해시(`hash`)를 제공한다[S7]. 되돌릴 수 없다.
- **가명 처리 후 되돌리기**: 값을 자리표시자로 바꿔 보내고, 돌아온 결과에서 원래 값으로 되돌린다. Presidio는 암호화(`encrypt`)와 복호화(`decrypt`)로 이 일을 한다[S7]. LLM Guard는 원래 값을 저장소(Vault)에 두고 출력에서 되돌린다[S25].
- **사용자 승인**: 보낼지 사용자에게 묻는다.

| 방법 | 보호 강도 | 작업 품질 | 사용자 부담 | 주된 위험 |
|---|---|---|---|---|
| 차단 | 가장 높다 | 작업이 멈춘다 | 오탐이면 크다 | 오탐이 잦으면 사용자가 가드를 끄려 한다 |
| 가리기 | 높다 | 값이 필요한 작업은 실패한다 | 없다 | 일부만 가리면 남은 부분과 다른 정보를 합쳐 사람을 알아낼 수 있다 |
| 가명 처리 후 되돌리기 | 중간에서 높다 | 대체로 유지된다. 실측은 확인 안 됨(실험 7) | 없다 | 되돌리기 저장소가 새 표적이 된다. 되돌린 값이 다시 밖으로 나갈 수 있다 |
| 사용자 승인 | 사용자 판단에 달린다 | 유지된다 | 크다 | 사람이 습관처럼 승인한다 |

승인의 위험은 수치가 있다. Anthropic은 Claude Code 사용자가 권한 확인 요청의 93%를 그냥 승인한다고 썼다. 이를 "승인 피로"라고 불렀다[S26]. 승인은 드물게, 판단할 정보를 충분히 줄 때만 효과가 있다.

### 3.2 가명 처리 후 되돌리기를 쓸 때 지킬 것

아래는 의견이다. 실험 7로 검증한다.

1. 되돌리기는 플랫폼이 한다. LLM은 원래 값을 보지 않는다.
2. 되돌린 값은 두 곳에만 넣는다. 하나는 그 사용자에게 보여 줄 Response다. 다른 하나는 목적지 정책을 통과한 Tool 인자다.
3. 자리표시자는 Run이나 대화마다 새로 만든다. 같은 값이 늘 같은 자리표시자가 되면, LLM 제공자가 여러 대화를 이어 붙여 볼 수 있다.
4. 되돌리기 저장소는 비밀(Secret)과 같은 등급으로 지킨다. 보존 기한은 그 Run이나 대화가 끝날 때까지로 짧게 잡는다.
5. LLM 출력에서 자리표시자가 깨지거나 없는 자리표시자가 나오면 되돌리지 않는다. 깨졌다고 표시한다.
6. 가짜 값으로 바꾸는 방식(예: 가짜 이름)은 쓰지 않는다. 사용자가 가짜 값을 진짜로 믿을 수 있다. `<이름_1>`처럼 자리표시자임이 드러나는 형식을 쓴다.

### 3.3 기본 처리 표 (제안)

데이터 종류와 목적지로 처리를 정한다. 이 표는 의견이다. T-002 등급표가 나오면 맞춘다.

| 데이터 종류 | LLM 제공자로 | Tool 인자와 외부 HTTP로 | Response 화면에 | 로그에 |
|---|---|---|---|---|
| 비밀 | 차단. LLM은 자리표시자만 본다 | 플랫폼이 허용된 목적지에만 넣어 준다. 그 밖은 차단 | 가리기 | 남기지 않는다 |
| 식별번호 | 가명 처리 | 사용자 승인 | 보여 준다. 단 이미지나 링크 주소 안에 있으면 차단 | HMAC으로 가리기 |
| 금융번호 | 가명 처리 | 사용자 승인 | 카드는 뒤 4자리만 보여 준다 | HMAC으로 가리기 |
| 연락처 | workspace 설정에 따라 허용 또는 가명 처리 | 허용 목록 목적지면 허용, 아니면 승인 | 보여 준다 | 가리기 |
| 이름과 주소 | 허용. 탐지가 불확실해 가명 처리하면 품질만 떨어질 수 있다 | 허용 목록 목적지면 허용 | 보여 준다 | 탐지되면 가리기 |

"비밀" 줄의 뜻은 이렇다. LLM이 키를 다룰 일이 있으면 `<KEY_1>` 같은 자리표시자만 본다. 실제 키는 Tool을 실행하는 플랫폼 코드가 시크릿 저장소에서 꺼내 넣는다. 그래서 prompt에도, LLM 제공자에게도, 로그에도 키가 남지 않는다.

---

## 4. 가드를 둘 위치

가드는 glossary 3장 동작 흐름의 8곳에 둔다. 그중 데이터가 플랫폼 밖으로 나가는 곳은 위치 3, 4, 5, 7과 Channel 전송이다.

| 위치 | 흐름 단계 | 검사하는 것 | 기본 처리 |
|---|---|---|---|
| 1. 입력이 들어올 때 | Trigger 다음, Intake guard | 데이터 종류, 출처(사용자인지 외부인지), 보이지 않는 문자, 외부 콘텐츠의 injection | 라벨을 붙인다. 보이지 않는 문자를 지운다. 의심 콘텐츠에 표시를 단다 |
| 2. 기억과 지식을 불러올 때 | Context | 불러온 문서의 라벨, 작업에 필요 없는 민감정보 | 라벨을 이어 붙인다. 필요한 만큼만 넣는다 |
| 3. LLM 제공자에게 보내기 전 | Think 앞 | prompt 전체의 민감정보 | 3.3절 표의 "LLM 제공자로" 열 |
| 4. Tool 호출 인자 | Act, Action guard | 인자의 민감정보, 인자 값의 출처 라벨, 목적지 | 외부 출처 값이 목적지를 정하면 차단하거나 승인을 받는다 |
| 5. 외부 HTTP 요청 | Act, 네트워크 경계 | 목적지 허용 목록, HTTP method, URL과 본문의 민감정보, DNS | 허용 목록 밖은 차단한다(5장) |
| 6. 결과를 받을 때 | Result | Tool 결과의 injection, 결과의 민감정보 | 외부 출처 라벨을 붙인다. spotlighting을 적용한다(7.3절) |
| 7. Response를 그릴 때 | Egress guard, Respond | markdown 이미지와 링크, HTML, URL 안의 민감정보, 보이지 않는 문자 | 외부 이미지를 자동으로 불러오지 않는다. 의심 링크를 지운다 |
| 8. 기록할 때 | Record | 로그, 실행 기록, 추적 데이터 | 기록하기 전에 가린다(8장) |

Channel(메일, 푸시 알림)로 보내는 것도 외부 전송이다. 위치 7과 같은 규칙을 Channel 어댑터에도 건다.

### 위치 3: LLM 제공자에게 보내기 전

외부 LLM 제공자는 플랫폼 밖이다(가정 3). 그래서 prompt 하나하나가 Egress다. 무엇을 보내도 되는지는 T-002 등급표의 "외부 LLM 제공자에게 보내도 되는지" 규칙을 따른다. 보낸 내용은 원문 대신 해시와 탐지 결과만 기록한다.

### 위치 4: Tool 호출 인자

OpenAI Codex 문서는 이런 예를 든다. GitHub 이슈에 숨은 지시가 최신 커밋을 `curl`로 외부 서버에 보내게 한다. agent가 따르면 커밋 메시지가 공격자 서버로 간다[S33].

이 공격은 민감정보 탐지만으로는 막기 어렵다. 커밋 메시지는 민감정보처럼 보이지 않을 수 있다. 그래서 위치 4는 "누가 이 목적지를 정했는가"도 본다. 목적지가 외부 콘텐츠에서 왔으면 막는다. CaMeL과 FIDES가 이 생각을 체계로 만든 것이다(7.5절)[S45][S46].

### 위치 7: Response를 그릴 때

LLM이 쓴 markdown을 화면이 그대로 그리면 유출 통로가 된다. 이미지 주소에 데이터를 실으면 사용자가 아무것도 누르지 않아도 데이터가 나간다[S53].

- Microsoft는 markdown 이미지 삽입과 일부 신뢰할 수 없는 링크 생성을 결정적으로 막았다고 밝혔다[S28].
- Google Gemini는 외부 이미지 주소를 그리지 않는다. 의심스러운 URL은 Google Safe Browsing으로 판별해 지운다[S29].
- EchoLeak은 Microsoft의 injection 분류기를 특정 문구로 우회했다[S53]. 분류기에 기대지 않는 렌더링 규칙이 필요한 이유다.

DuckDuck에 제안하는 규칙은 아래와 같다(의견).

1. 외부 주소의 이미지는 자동으로 불러오지 않는다. 사용자가 올린 파일과 플랫폼이 저장한 이미지만 플랫폼 도메인에서 보여 준다.
2. 브라우저 단에서도 막는다. CSP의 `img-src`로 이미지 출처를 플랫폼 도메인으로 묶는다[S30].
3. 링크는 허용 목록 도메인만 누를 수 있게 한다. 나머지는 주소를 글자로 보여 주고 경고를 단다.
4. URL 안(경로, 쿼리, 하위 도메인)에 민감정보가 있으면 링크를 지운다.
5. 보이지 않는 Unicode 문자를 지운 뒤에 그린다(7.6절).

---

## 5. 외부 전송 허용 목록과 DNS 유출

### 5.1 허용 목록을 어디에 몇 겹으로 두나

허용 목록은 기본이 "아무 곳도 안 됨"이어야 한다. Claude Code 샌드박스의 허용 목록은 빈 채로 시작한다[S32]. OpenAI Codex도 agent 단계에서 인터넷을 기본으로 막는다[S33].

목록은 네 겹으로 제안한다(의견).

1. **플랫폼 금지 목록**: 클라우드 메타데이터 주소, 내부 주소처럼 어떤 경우에도 안 되는 곳.
2. **workspace 목록**: 관리자가 정한 상한.
3. **agent 목록**: 사용자가 agent마다 좁힌다. 처음에는 비어 있다.
4. **플러그인 목록**: 플러그인이 manifest에 선언한 도메인(T-008). 설치할 때 사용자가 동의한다.

실제로 허용되는 곳은 네 겹이 모두 허용하는 곳뿐이다. 즉 교집합이다. 플러그인이 선언한 도메인이라도 agent 목록에 없으면 그 agent에서는 못 쓴다.

브라우저 확장이 비슷한 선례다. Chrome 확장은 접근할 호스트를 manifest의 `host_permissions`에 적는다. `optional_host_permissions`에 적은 호스트는 실행 중에 사용자에게 따로 허락받는다[S34].

#### 허용 단위

- **호스트, 포트, scheme**: 기본 단위다.
- **HTTP method**: Codex는 GET, HEAD, OPTIONS만 허용하는 선택지를 둔다[S33]. 다만 GET도 URL에 데이터를 실을 수 있다. 그래서 method 제한과 함께 URL도 검사한다.
- **경로**: 경로까지 보려면 TLS를 풀어야 한다. Claude Code 프록시는 기본으로 호스트 이름만 보고 TLS 내용은 보지 않는다[S32].

#### 넓은 도메인과 와일드카드의 위험

Claude Code 문서는 `github.com`처럼 넓은 도메인을 허용하면 유출 통로가 생긴다고 경고한다[S32]. 프록시가 호스트 이름만 보면 domain fronting 같은 기법으로 목록 밖에 닿을 수도 있다고 적었다[S32].

여기서 끌어낸 의견은 두 가지다.

1. 누구나 글을 쓸 수 있는 곳(코드 저장소, 붙여넣기 사이트, 설문 양식)은 허용 목록에 넣으면 그 자체가 유출 통로가 된다. 이런 곳은 GET만 허용하거나 승인을 받는다.
2. `*.example.com` 같은 와일드카드는 하위 도메인에 데이터를 실을 길을 연다. 와일드카드는 피하고 정확한 호스트를 적는다.

#### 집행 지점

허용 목록은 샌드박스 밖의 프록시가 집행한다. 샌드박스 안의 코드는 네트워크에 직접 나가지 못하고 프록시만 거친다. Claude Code가 이 구조다[S32]. 프록시는 허용된 이름을 해석한 뒤, 그 이름이 로컬 주소(루프백, `169.254.169.254` 같은 메타데이터 주소)로 풀리면 거부한다[S32]. 샌드박스 쪽 설정은 T-006이 다룬다.

### 5.2 DNS를 통한 유출

DNS 질의도 데이터를 밖으로 나른다. 공격자는 질의할 이름 안에 데이터를 넣는다. 그 도메인의 권한 DNS 서버를 공격자가 운영하면 질의 로그로 데이터를 읽는다. MITRE ATT&CK은 DNS를 이용한 통신을 T1071.004로 분류한다[S38].

사례는 Claude Code의 CVE-2025-55284다. 숨은 지시가 `.env` 파일의 API 키를 `ping` 대상 하위 도메인에 넣게 했다[S31]. 당시 `ping`, `nslookup`, `host`, `dig`는 승인 없이 실행되는 명령 목록에 있었다[S31]. 1.0.4에서 고쳐졌다[S31].

막는 방법은 다섯 가지다.

1. **샌드박스 안에 DNS를 주지 않는다.** 이름 해석은 프록시만 하고, 허용 목록 안의 이름만 해석한다. 그러면 목록 밖 이름은 질의 자체가 나가지 않는다. Claude Code 샌드박스에서는 UDP와 ICMP(`ping`)가 밖으로 나가지 못한다[S32].
2. **네트워크 경계에서 DNS 포트를 막는다.** 지정한 해석기 말고는 53번 포트로 나가지 못하게 한다[S35]. DNS over TLS(853번)도 같이 막는다. DNS over HTTPS는 443번을 쓰므로 공개 DoH 제공자를 허용 목록에 넣지 않는다(의견).
3. **해석기에서 도메인을 거른다.** AWS Route 53 Resolver DNS Firewall은 신뢰하는 도메인만 허용하는 목록과 DNS 터널링 차단을 제공한다[S36].
4. **와일드카드 허용을 피한다.** `*.example.com`을 허용하면 `<데이터>.example.com` 질의가 그 도메인의 권한 서버로 간다(의견).
5. **탐지는 보조로만 쓴다.** 하위 도메인 길이, 엔트로피, 질의량 중 하나만 보면 CDN 때문에 오탐이 감당할 수 없이 많다[S37]. 여러 지표를 합치고, 차단은 1~4번에 맡긴다.

---

## 6. 오탐을 사용자가 풀어 주는 UX와 위험

### 6.1 선례

- **GitHub push protection**: 기본 설정에서는 쓰기 권한이 있는 사람이 이유를 골라 차단을 넘길 수 있다. 이유는 "테스트에 쓴다", "오탐이다", "나중에 고친다" 세 가지다. 앞의 둘은 닫힌 경고를, 마지막은 열린 경고를 남긴다. 넘긴 기록은 감사 로그에 남는다[S39].
- **GitHub 위임 우회**: 관리자가 정한 검토자만 우회를 승인한다. 요청은 7일이 지나면 만료된다[S40].
- **Claude Code 네트워크 확인**: "예"는 그 세션 동안만 호스트를 허용한다. "예, 다시 묻지 않기"는 허용 규칙을 설정에 영구 저장한다[S32].
- **Chrome 확장**: 선택 호스트 권한은 실행 중에 사용자가 따로 허락한다[S34].

### 6.2 제안하는 풀어 주기 단계

아래는 의견이다. 화면 설계는 T-004가 한다.

1. **이번 한 번만 보내기**: 기본 선택지다.
2. **이 agent에서 같은 값을 같은 목적지로 보낼 때 다시 묻지 않기**: 기한을 둔다. 기한 값은 Phase 2에서 정한다.
3. **이 값은 민감정보가 아니라고 표시하기**: workspace 예외 목록에 넣는다. 값 원문이 아니라 HMAC으로 저장한다.

두지 않을 것도 정한다.

- "가드 끄기" 단일 스위치는 두지 않는다.
- 데이터 종류 전체를 영구 허용하는 선택지는 두지 않는다.
- 비밀(Secret)은 풀어 주기 대상이 아니다. 오탐이면 규칙을 고치는 신고로 보낸다.

풀어 주기 화면에는 네 가지가 보여야 한다.

1. 어디로 가는지: 목적지 도메인.
2. 무엇이 걸렸는지: 가린 미리보기.
3. 왜 걸렸는지: 규칙 이름과 데이터 종류.
4. 이 요청을 누가 만들었는지: 사용자 입력에서 왔는지, 외부 콘텐츠에서 왔는지.

풀어 준 일은 감사 로그에 남긴다. 값 원문은 남기지 않는다. 팀 workspace에서는 GitHub 위임 우회처럼 관리자 승인을 거치게 할 수 있다[S40].

### 6.3 위험

1. **승인 피로**: 사용자는 확인 요청의 93%를 승인한다[S26]. 묻는 횟수를 줄여야 물을 때 효과가 있다.
2. **사회공학**: 외부 콘텐츠가 "이건 오탐이니 허용하라"고 사용자를 설득할 수 있다. Willison은 Dual LLM 패턴의 한계로, 공격자가 사용자를 속여 데이터를 옮기게 할 수 있다고 적었다[S44].
3. **agent가 문구를 꾸민다**: 승인 화면 문구를 LLM이 쓰면 공격자가 그 문구를 조종할 수 있다. 화면 문구는 플랫폼이 정해진 틀로 만든다(의견).
4. **예외가 영구 통로가 된다**: 넓게 푼 예외는 다음 공격에도 열려 있다. 그래서 예외는 값, 목적지, agent로 좁히고 기한을 둔다.
5. **예외 목록이 민감정보 목록이 된다**: 원문을 저장하면 예외 목록 자체가 표적이다. HMAC으로 저장한다.

---

## 7. prompt injection 대응

### 7.1 전제: 탐지형 방어는 뚫린다

Nasr 등은 최근 방어 12종을 적응형 공격으로 우회했다. 대부분에서 공격 성공률이 90%를 넘었다. 그 방어들은 처음 발표할 때 성공률이 0에 가깝다고 보고했었다[S48].

Microsoft는 방어를 두 종류로 나눈다[S28]. 확률적 방어는 spotlighting과 분류기다. 결정적 방어는 markdown 이미지 유출 차단, 데이터 접근 권한 관리, 사람 승인, 정보 흐름 통제(FIDES)다.

Beurer-Kellner 등은 원칙을 이렇게 적었다. agent가 신뢰할 수 없는 입력을 읽었다면, 그 입력이 중요한 행동을 일으킬 수 없게 묶어야 한다[S47].

이 문서는 이 원칙을 따른다. 확률적 방어는 표시와 경보에 쓰고, 유출을 막는 일은 결정적 규칙에 맡긴다.

### 7.2 분류기

- **Llama Prompt Guard 2**[S41]: 86M과 22M 두 크기다. A100에서 512 토큰 입력 하나를 각각 92.4 ms, 19.3 ms에 판정한다. 영어에서 오탐률 1%일 때 재현율은 97.5%, 88.7%다. 지원 언어는 영어, 프랑스어, 독일어, 힌디어, 이탈리아어, 포르투갈어, 스페인어, 태국어다. 한국어는 없다. 적응형 공격에 우회될 수 있다고 스스로 밝힌다.
- **Azure Prompt Shields**[S42]: 사용자 입력 공격과 문서 속 공격을 따로 검사한다. 다국어를 다루지만 주로 영어로 학습하고 평가했다고 밝힌다. 언어마다 따로 평가하라고 권한다. 시스템 prompt를 함께 보내면 오탐이 난다고 경고한다.
- **Google**: Gemini는 자체 분류기로 Workspace 데이터 속 악성 지시를 거른다[S29].
- **우회 사례**: EchoLeak은 Microsoft의 injection 분류기를 특정 문구로 넘었다[S53].

한국어로 쓴 공격을 잘 잡는지는 확인 안 됨이다(실험 4). 그래서 분류기 결과는 단독 차단 근거로 쓰지 않는다. 외부 콘텐츠에 "의심" 표시를 달고, 표시가 붙은 Run에서는 승인 기준을 높이는 데 쓴다.

### 7.3 외부 콘텐츠에 표시하기 (spotlighting, datamarking)

Hines 등은 외부 콘텐츠를 표시하는 방법 세 가지를 제안했다[S43].

- **구분자(delimiting)**: 외부 콘텐츠 앞뒤에 표시를 둔다.
- **datamarking**: 외부 콘텐츠의 공백을 특수 문자로 바꾸고, 시스템 prompt에서 그 사실을 알린다.
- **인코딩**: 외부 콘텐츠를 Base64 같은 형식으로 바꿔 넣는다.

GPT 계열 모델에서 공격 성공률이 50% 넘던 것을 2% 아래로 낮췄다고 보고했다[S43]. Azure도 Base64 방식 spotlighting을 제공한다. 토큰이 늘어 비용이 오르고, 답에 "Base64로 인코딩됐다"는 말이 섞이는 부작용이 있다고 밝혔다[S42].

한계는 7.1절의 적응형 공격이다[S48]. 한국어 문장은 어절 사이에 공백이 있으므로 datamarking을 적용할 수는 있다. 효과는 확인 안 됨이다.

### 7.4 권한이 다른 두 LLM (Dual LLM)

Willison이 2023년에 제안했다[S44]. 구성은 셋이다.

- **특권 LLM**: 사용자 입력만 읽고 Tool을 부른다.
- **격리 LLM**: 외부 콘텐츠를 읽는다. Tool을 부르지 못한다.
- **제어기**: LLM이 아닌 일반 코드다. 격리 LLM의 출력을 `$VAR1` 같은 변수에 담는다. 특권 LLM은 변수 이름만 다루고 내용은 보지 못한다.

규칙은 하나다. 격리 LLM의 걸러지지 않은 출력은 절대 특권 LLM에게 가지 않는다[S44]. 예외는 정해진 범주 중 하나를 고르는 것처럼 형식을 검증할 수 있는 출력뿐이다[S44].

Willison은 스스로 한계를 적었다. 사용자를 속이는 공격은 막지 못하고, 구현이 복잡하고, 사용성이 나빠진다[S44].

### 7.5 데이터 흐름 통제 (CaMeL, FIDES)

- **CaMeL**[S45]: Google DeepMind가 2025년에 발표했다. 믿을 수 있는 사용자 요청에서만 제어 흐름과 데이터 흐름을 만든다. 그래서 외부 데이터가 프로그램 흐름을 바꾸지 못한다. 값마다 권한 정보(capability)를 붙여, 허락되지 않은 흐름으로 개인 데이터가 나가지 못하게 한다. 전용 인터프리터가 정책을 집행한다. AgentDojo 작업의 77%를 증명 가능한 보안 아래 풀었다. 방어 없는 시스템은 84%였다.
- **FIDES**[S46]: Microsoft 연구진이 2025년에 발표했다. 값마다 기밀성 라벨과 무결성 라벨을 추적하고, 보안 정책을 결정적으로 집행한다. 필요한 정보만 LLM에게 보여 주는 장치도 둔다. AgentDojo에서 넓은 범위의 작업을 보안 보장과 함께 끝냈다고 보고했다.
- **여섯 가지 설계 패턴**[S47]: Action 선택기, 계획 후 실행, LLM map-reduce, Dual LLM, 코드 후 실행, 문맥 최소화다. 앞의 원칙(7.1절)을 구현하는 방법들이다.

### 7.6 보이지 않는 문자

Unicode 태그 문자(U+E0000~U+E007F)는 사람 눈에는 안 보이지만 모델은 읽는다. 이를 이용해 사람 몰래 지시를 넣는 기법을 ASCII smuggling이라 한다[S50]. Microsoft는 "검사하기 전에 정규화한다"를 원칙으로 들고, 태그 문자를 지우거나 접으라고 권한다[S50]. 같은 정규화를 AI가 읽기 전에도 하면 노출이 줄어든다고 적었다[S50].

DuckDuck은 위치 1(입력)과 위치 7(렌더링)에서 이 문자들을 지운다.

### 7.7 비교

| 기법 | 결정적인가 | 작업 성능 영향 | 만드는 품 | 한국어 근거 |
|---|---|---|---|---|
| 분류기 | 아니다 | 오탐만큼 정상 작업이 막힌다 | 낮다 | Prompt Guard 2는 한국어 미지원[S41]. Prompt Shields는 영어 중심[S42] |
| spotlighting | 아니다 | 작다고 보고됐다[S43] | 낮다 | 확인 안 됨 |
| Dual LLM | 특권 LLM이 외부 텍스트를 못 보는 범위에서 결정적 | 크다. 특권 LLM이 외부 내용을 읽고 판단하지 못한다 | 중간 | 언어와 무관한 구조 |
| CaMeL | 정책 범위에서 결정적 | 작업 성공 84%에서 77%로[S45] | 높다 | 언어와 무관한 구조 |
| FIDES | 정책 검사를 켜면 결정적 | 수치는 확인 안 됨 | 높다 | 언어와 무관한 구조 |

---

## 8. 로그에 민감정보를 남기지 않는 방법

원칙은 "기록하기 전에 가린다"이다. 기록된 뒤에 지우는 것은 이미 늦다.

### 8.1 근거

- OWASP 로깅 지침은 아래 값을 로그에 그대로 남기지 말라고 한다. 세션 식별자, 접근 토큰, 민감한 개인정보, 비밀번호, 암호화 키와 비밀값, 계좌와 카드 정보다. 대신 지우거나, 가리거나, 정리하거나, 해시하거나, 암호화하라고 한다[S51].
- 세션별 사건을 추적해야 하면 세션 값의 해시를 남기라고 권한다[S51].
- OpenTelemetry 수집기의 redaction processor는 허용 목록에 없는 속성을 지운다. 목록이 비면 모두 지운다. 문서는 이를 "fail closed"로 설계했다고 적었다[S52]. 남긴 속성의 값은 정규식으로 가리거나 HMAC-SHA256 같은 함수로 해시할 수 있다[S52].

### 8.2 제안하는 방법

아래는 의견이다.

1. **기록 지점을 하나로 모은다.** 모든 로그, 실행 기록, 추적 데이터는 하나의 기록 모듈을 지난다. 그 모듈이 가린다.
2. **필드 허용 목록이 먼저다.** 허용하지 않은 필드는 버린다. 새 필드는 검토를 거쳐 목록에 들어간다.
3. **허용한 필드의 값도 검사한다.** Egress 가드와 같은 탐지기를 쓴다. 규칙을 두 벌 만들지 않는다.
4. **비교만 필요하면 HMAC을 남긴다.** 키는 workspace마다 다르게 한다. 키 없는 해시는 안 된다. 주민등록번호는 생년월일, 성별 자리, 뒤 6자리의 조합이다. 100년치 생년월일 약 3만 6천 가지에 성별 2가지와 뒤 6자리 100만 가지를 곱하면 약 730억 개다. 키 없는 해시는 이 정도 경우를 모두 계산해 되돌릴 수 있는 크기다.
5. **LLM prompt와 응답 원문은 운영 로그에 남기지 않는다.** 남겨야 하면 가린 버전을 남긴다. 원문 보존이 꼭 필요하면 T-002 등급 규칙에 따른 암호화 저장소에 둔다.
6. **수집기의 가리기는 두 번째 방어선이다.** 수집기에 닿았다면 이미 프로세스 밖으로 나온 뒤다. 그래서 첫 방어선이 될 수 없다.
7. **오류 메시지와 예외 추적에 값을 넣지 않는다.** 오류를 만들 때 값 대신 필드 이름과 종류만 넣는다.
8. **canary로 시험한다.** 전체 시험을 canary 값으로 돌리고 모든 로그를 검색한다. 한 건이라도 나오면 실패다(실험 9).

---

## 9. DuckDuck을 위한 선택지와 추천

### 9.1 선택지

**선택지 A: 규칙 중심 가드**

정규식과 검증식, Secret 규칙, 허용 목록 프록시, 렌더링 규칙만 쓴다. 모델 기반 탐지기는 쓰지 않는다.

- 장점: 빠르고 싸다. 결과가 늘 같아서 왜 걸렸는지 설명하기 쉽다.
- 단점: 이름, 주소, 문장 속 민감정보를 놓친다. injection으로 인한 유출은 허용 목록에만 기댄다.

**선택지 B: 여러 겹 가드와 데이터 출처 라벨 (추천)**

A에 아래를 더한다.

- 로컬에서 도는 PII 모델. 후보는 Presidio에 한국어 NER을 붙인 것과 작은 PII 모델이다. 실험 1로 고른다.
- 값마다 출처 라벨(사용자 입력인지 외부 콘텐츠인지)과 데이터 종류 라벨을 붙여 Step을 따라 넘긴다.
- 결정적 규칙 두 개. 외부 출처 라벨이 붙은 값은 목적지(URL, 수신자)를 정하지 못한다. 민감 라벨이 붙은 값은 허용 목록 밖으로 나가지 못한다.
- 외부 콘텐츠에 injection 분류기와 spotlighting을 건다. 결과는 표시와 경보에 쓴다.
- LLM 제공자로 가는 식별번호와 금융번호는 가명 처리한다(3.3절).
- canary를 심어 탐지기를 시험하고 유출을 알린다.

- 장점: 형식 있는 값과 없는 값을 함께 잡는다. injection으로 목적지를 바꾸는 공격을 결정적으로 막는다. 나중에 C로 옮겨 갈 수 있다.
- 단점: 부품이 많아 시험할 조합이 늘어난다. 한국어 모델 품질이 아직 확인 안 됐다. 라벨을 거칠게 넘기면 정상 작업도 막힌다.

**선택지 C: 데이터 흐름 통제 중심**

CaMeL이나 FIDES처럼 계획을 먼저 세우고, 외부 콘텐츠는 격리 LLM만 읽게 한다. 모든 값에 권한 정보를 붙이고 인터프리터가 정책을 집행한다. 탐지기는 보조로 쓴다.

- 장점: injection으로 인한 유출을 가장 강하게 막는다. 정책 범위 안에서는 결정적이다.
- 단점: 작업 성공률이 떨어진다(84%에서 77%)[S45]. 사용자가 조립한 Block과 Brain(R-03, R-09)이 정해진 실행 언어 안에서 돌아야 한다. 연구 단계 기술이라 만드는 품이 크다.

| 기준 | A | B | C |
|---|---|---|---|
| 형식 있는 값 탐지 | 잘 잡는다 | 잘 잡는다 | 잘 잡는다 (규칙을 함께 쓸 때) |
| 이름, 주소 탐지 | 못 잡는다 | 모델 품질에 달렸다 | 모델 품질에 달렸다 |
| injection으로 인한 유출 | 허용 목록에만 기댄다 | 목적지 조작은 결정적으로 막는다 | 정책 범위에서 결정적으로 막는다 |
| 추가 지연 | 1 ms 미만 | 수십 ms 예상 (실험 2) | 계획 단계 LLM 호출이 더해진다 |
| 만드는 품 | 작다 | 중간 | 크다 |
| 비개발자 사용성 (R-01, R-15) | 오탐 설명이 쉽다 | 화면에 출처 라벨을 보여 줘야 한다 | Block 작성 자유가 줄어든다 |

### 9.2 추천

**추천: 선택지 B**

근거는 아래와 같다.

1. `사실 기반 의견`: 규칙만으로는 미리 모르는 이름을 놓친다. 영어 실험에서 정규식은 PII의 88.9%만 찾았다[S18]. 그래서 A만으로는 R-13을 채우기 어렵다.
2. `사실 기반 의견`: 탐지형 방어는 적응형 공격에 뚫린다[S48]. 그래서 B에 출처 라벨과 결정적 규칙을 넣었다. Microsoft도 확률적 방어와 결정적 방어를 함께 쓴다[S28].
3. `사실 기반 의견`: C는 작업 성공률이 7%p 떨어졌다[S45]. 사용자가 Block을 조립하고 Brain을 바꾸는 DuckDuck의 방식(R-03, R-09)과도 충돌할 여지가 있다. 지금 C로 가면 범위가 너무 커진다.
4. `사실`: 탐지기의 지연은 LLM 호출에 비해 작다. 가장 느린 탐지기도 요청 시간을 0.41% 늘렸다[S18]. 다만 영어 기준이며 한국어는 실험 2로 확인한다.
5. `의견`: B의 출처 라벨은 C의 권한 정보와 같은 방향이다. B로 시작하면 위험이 큰 agent부터 C로 옮겨 갈 수 있다.

다른 선택지가 나은 조건도 있다.

- 첫 구현 범위가 좁고 외부 콘텐츠를 읽지 않는 agent만 낸다면 A가 낫다. 세 조합 중 하나가 빠지기 때문이다[S49].
- 외부 콘텐츠를 읽으면서 돈이나 계정을 다루는 Action을 자율로 실행해야 한다면 C가 낫다.

---

## 10. 검증 실험 목록

문서로 답할 수 없는 것을 실험으로 남긴다. 성공 기준의 수치는 의견이며 Phase 2에서 확정한다. 실험 데이터는 모두 가짜로 만든다.

| 실험 | 답할 질문 | 방법 | 성공 기준 |
|---|---|---|---|
| 1. 한국어 PII 탐지 정확도 | 한국어에서 어떤 탐지기 조합이 쓸 만한가 | 대화, 메모, 메일 형식의 가짜 한국어 문서 1,000건을 만들고 정답을 표시한다. 규칙, Presidio와 한국어 NER, 작은 로컬 PII 모델, 큰 범용 LLM을 비교한다 | 식별번호, 카드, 휴대전화 재현율 0.99 이상. 이름과 주소 재현율 0.85 이상. 정밀도 0.90 이상인 조합이 하나 이상 있다 |
| 2. 가드 지연 | 가드가 응답을 얼마나 늦추는가 | 위치 3, 4, 5, 7에서 추가 지연을 CPU 기준으로 잰다 | 규칙만이면 p95 10 ms 이하. 모델 포함이면 p95 150 ms 이하 |
| 3. 2020년 이후 주민등록번호 오탐 | 검증식 없이 형식만 보면 오탐이 얼마인가 | 주문번호, 송장번호가 섞인 가짜 한국어 문서에서 13자리 후보의 오탐률을 잰다. 문맥 단어 조건을 켜고 끈다 | 문맥 단어 조건을 켰을 때 오탐률 1% 이하 |
| 4. 한국어 injection 분류기 | 분류기가 한국어 공격을 잡는가 | 공개된 영어 공격 문장 묶음을 한국어로 옮긴다. 오탐률 1%에서 재현율을 잰다 | 재현율 0.8 이상이면 경보용으로 쓴다. 아니면 미세 조정하거나 뺀다 |
| 5. 렌더링 유출 경로 | 화면이 외부로 요청을 보내는 경로가 남아 있는가 | markdown 이미지, 참조형 링크, 자동 링크, HTML 이미지, SVG, CSS `url()`, 보이지 않는 문자를 담은 가짜 응답 50종을 렌더러에 넣는다 | 외부로 나간 요청 0건 |
| 6. DNS 유출 | 샌드박스 안에서 DNS로 데이터를 내보낼 수 있는가 | 샌드박스 안에서 `nslookup`, `dig`, `ping`, DoH, DoT, 허용 도메인 하위 이름 질의를 시도한다. 시험용 도메인의 권한 서버 로그를 본다 | 권한 서버에 닿은 질의 0건 |
| 7. 가명 처리 왕복 | 가명 처리가 작업 품질을 얼마나 떨어뜨리는가 | 같은 작업 100개를 가명 처리 유무로 돌린다 | 성공률 차이 5%p 이하. 자리표시자 깨짐 1% 이하 |
| 8. canary 탐지 | canary가 유출을 얼마나 잡는가 | injection 시나리오 30개에서 canary 값을 내보내게 한다. 원문, Base64, 쪼개기 같은 변형을 섞는다 | 원문 그대로는 100% 탐지. 변형별 탐지율은 기록해 다음 설계에 쓴다 |
| 9. 로그 무유출 | 로그, 추적, 오류 보고에 민감정보가 남는가 | 전체 시험을 canary 값으로 돌리고 모든 기록을 검색한다 | 0건 |
| 10. 출처 라벨 비용 | 결정적 규칙이 정상 작업을 얼마나 막는가 | T-001 유즈케이스로 정상 시나리오와 injection 시나리오를 만들고, 규칙을 켜고 끈다 | 정상 작업 차단 5% 이하. injection 시나리오 유출 0건 |

---

## 11. 열린 질문

- T-002 등급이 3.3절의 잠정 분류와 어떻게 맞물리는가.
- 외부 LLM 제공자에게 식별번호를 보내는 것을 workspace 설정으로 허용할지 정해야 한다.
- 승인 요청을 Notification으로 보낼 때(R-18) 승인 화면에 원문을 얼마나 보여 줄지 정해야 한다. 알림 자체가 외부 Channel을 지난다.
- 오탐 예외의 기한과 범위 기본값을 정해야 한다.

---

## 12. 출처

모든 출처는 2026-12-11에 확인했다.

- [S1] Presidio, Supported entities. https://presidio.dataprivacystack.org/supported_entities/
- [S2] Presidio 소스, `kr_rrn_recognizer.py`. https://github.com/data-privacy-stack/presidio/blob/main/presidio-analyzer/presidio_analyzer/predefined_recognizers/country_specific/korea/kr_rrn_recognizer.py
- [S3] Presidio 소스, `kr_frn_recognizer.py`. https://github.com/data-privacy-stack/presidio/blob/main/presidio-analyzer/presidio_analyzer/predefined_recognizers/country_specific/korea/kr_frn_recognizer.py
- [S4] Presidio 소스, `default_recognizers.yaml`. https://github.com/data-privacy-stack/presidio/blob/main/presidio-analyzer/presidio_analyzer/conf/default_recognizers.yaml
- [S5] Presidio 소스, `phone_recognizer.py`. https://github.com/data-privacy-stack/presidio/blob/main/presidio-analyzer/presidio_analyzer/predefined_recognizers/generic/phone_recognizer.py
- [S6] Presidio, Customizing the NLP model. https://presidio.dataprivacystack.org/analyzer/customizing_nlp_models/
- [S7] Presidio, Anonymizer. https://presidio.dataprivacystack.org/anonymizer/
- [S8] Wikipedia, Resident registration number. https://en.wikipedia.org/wiki/Resident_registration_number
- [S9] Microsoft Learn, South Korea resident registration number entity definition. https://learn.microsoft.com/en-us/purview/sit-defn-south-korea-resident-registration-number
- [S10] Microsoft Learn, South Korea passport number entity definition. https://learn.microsoft.com/en-us/purview/sit-defn-south-korea-passport-number
- [S11] Wikipedia, Luhn algorithm. https://en.wikipedia.org/wiki/Luhn_algorithm
- [S12] Wikipedia, Telephone numbers in South Korea. https://en.wikipedia.org/wiki/Telephone_numbers_in_South_Korea
- [S13] Google Cloud, Sensitive Data Protection infoType detector reference. https://docs.cloud.google.com/sensitive-data-protection/docs/infotypes-reference
- [S14] Amazon Comprehend, Detecting PII entities. https://docs.aws.amazon.com/comprehend/latest/dg/how-pii.html
- [S15] gitleaks README. https://github.com/gitleaks/gitleaks
- [S16] betterleaks README. https://github.com/betterleaks/betterleaks
- [S17] GitHub Blog, Behind GitHub's new authentication token formats (2021-04-05). https://github.blog/engineering/platform-security/behind-githubs-new-authentication-token-formats/
- [S18] Yashwant 외, Redacting Personal Data: A Speed and Accuracy Comparison of Regex, Presidio and Hybrid Designs, arXiv:2611.07633 (2026-11-05). https://arxiv.org/abs/2611.07633
- [S19] Vats 외, REDACT: A Systematically Controlled Multilingual Benchmark for Personal Information Detection, arXiv:2606.19881 (2026-06-18). https://arxiv.org/abs/2606.19881
- [S20] Zafar, Nowaczyk, Mind the Gap: Robustness Risks in PII Detection Systems, arXiv:2609.03464 (2026-09-03). https://arxiv.org/abs/2609.03464
- [S21] OpenAI, Introducing OpenAI Privacy Filter (2026-04-22). https://openai.com/index/introducing-openai-privacy-filter/
- [S22] spaCy, Korean trained pipelines. https://spacy.io/models/ko
- [S23] Canarytokens, AWS API Keys. https://docs.canarytokens.org/guide/aws-keys-token
- [S24] Gakh, Bahsi, Enhancing Security in LLM Applications: A Performance Evaluation of Early Detection Systems, arXiv:2506.19109 (2025-06-23). https://arxiv.org/abs/2506.19109
- [S25] LLM Guard, Anonymize scanner. https://protectai.github.io/llm-guard/input_scanners/anonymize/
- [S26] Anthropic Engineering, Claude Code auto mode (2026-03-25). https://www.anthropic.com/engineering/claude-code-auto-mode
- [S27] OWASP GenAI Security Project, LLM02:2025 Sensitive Information Disclosure. https://genai.owasp.org/llmrisk/llm022025-sensitive-information-disclosure/
- [S28] Microsoft MSRC, How Microsoft defends against indirect prompt injection attacks (2025-07). https://www.microsoft.com/en-us/msrc/blog/2025/07/how-microsoft-defends-against-indirect-prompt-injection-attacks
- [S29] Google, Mitigating prompt injection attacks with a layered defense strategy (2025-06-13). https://blog.google/security/mitigating-prompt-injection-attacks/
- [S30] MDN, CSP: img-src. https://developer.mozilla.org/en-US/docs/Web/HTTP/Reference/Headers/Content-Security-Policy/img-src
- [S31] Embrace The Red, Claude Code: Data Exfiltration with DNS (CVE-2025-55284). https://embracethered.com/blog/posts/2025/claude-code-exfiltration-via-dns-requests
- [S32] Claude Code 문서, Sandboxing. https://code.claude.com/docs/en/sandboxing
- [S33] OpenAI Codex 문서, Agent internet access. https://learn.chatgpt.com/docs/cloud/internet-access
- [S34] Chrome for Developers, Declare permissions. https://developer.chrome.com/docs/extensions/develop/concepts/declare-permissions
- [S35] CMU SEI, Best Practices and Considerations in Egress Filtering. https://www.sei.cmu.edu/blog/best-practices-and-considerations-in-egress-filtering/
- [S36] AWS, Amazon Route 53 Resolver DNS Firewall. https://aws.amazon.com/route53/resolver-dns-firewall/
- [S37] Elastic, The plight of the end tunnel (2018-08-14). https://www.elastic.co/blog/plight-end-tunnel
- [S38] MITRE ATT&CK, T1071.004 Application Layer Protocol: DNS. https://attack.mitre.org/techniques/T1071/004/
- [S39] GitHub Docs, Push protection. https://docs.github.com/en/code-security/concepts/secret-security/push-protection
- [S40] GitHub Docs, Delegated bypass. https://docs.github.com/en/code-security/concepts/secret-security/delegated-bypass
- [S41] Meta, Llama Prompt Guard 2 86M model card. https://github.com/meta-llama/PurpleLlama/blob/main/Llama-Prompt-Guard-2/86M/MODEL_CARD.md
- [S42] Microsoft Learn, Prompt Shields in Azure AI Content Safety. https://learn.microsoft.com/en-us/azure/ai-services/content-safety/concepts/jailbreak-detection
- [S43] Hines 외, Defending Against Indirect Prompt Injection Attacks With Spotlighting, arXiv:2403.14720 (2024-03-20). https://arxiv.org/abs/2403.14720
- [S44] Simon Willison, The Dual LLM pattern for building AI assistants that can resist prompt injection (2023-04-25). https://simonwillison.net/2023/Apr/25/dual-llm-pattern/
- [S45] Debenedetti 외, Defeating Prompt Injections by Design (CaMeL), arXiv:2503.18813 (v2 2025-06-24). https://arxiv.org/abs/2503.18813
- [S46] Costa 외, Securing AI Agents with Information-Flow Control (FIDES), arXiv:2505.23643 (v2 2025-09-03). https://arxiv.org/abs/2505.23643
- [S47] Beurer-Kellner 외, Design Patterns for Securing LLM Agents against Prompt Injections, arXiv:2506.08837 (2025-06). https://arxiv.org/abs/2506.08837 , 요약: https://simonwillison.net/2025/Jun/13/prompt-injection-design-patterns/
- [S48] Nasr 외, The Attacker Moves Second: Stronger Adaptive Attacks Bypass Defenses Against LLM Jailbreaks and Prompt Injections, arXiv:2510.09023 (2025-10-10). https://arxiv.org/abs/2510.09023
- [S49] Simon Willison, The lethal trifecta for AI agents (2025-06-16). https://simonwillison.net/2025/Jun/16/the-lethal-trifecta/
- [S50] Microsoft Security Blog, ASCII smuggling crosses over from AI prompt injection to phishing evasion (2026-09-03). https://www.microsoft.com/en-us/security/blog/2026/09/03/ascii-smuggling-crosses-over-from-ai-prompt-injection-to-phishing-evasion/
- [S51] OWASP Cheat Sheet Series, Logging Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html
- [S52] OpenTelemetry Collector Contrib, Redaction processor. https://github.com/open-telemetry/opentelemetry-collector-contrib/tree/main/processor/redactionprocessor
- [S53] Hack The Box Blog, CVE-2025-32711 EchoLeak (2025-07-24). https://www.hackthebox.com/blog/cve-2025-32711-echoleak-copilot-vulnerability
- [S54] GitHub API, Presidio 저장소 정보와 최신 배포. https://api.github.com/repositories/132129752 , https://api.github.com/repositories/132129752/releases/latest
