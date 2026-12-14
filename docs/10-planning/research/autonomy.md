# agent 자율 판단 방식 조사

- 작업: T-005
- 작성: worker-autonomy
- 작성일: 2026-12-11
- 상태: 초안 (orchestrator 검수 전)
- 관련 요구사항: R-01, R-03, R-04, R-05, R-06, R-09, R-10, R-11, R-13, R-18

---

## 1. 배경과 질문

R-05는 agent가 요청을 수행하는 데서 나아가 스스로 상황을 판단하고 동작하기를 요구한다. 그런데 agent가 스스로 움직일수록 사람에게 돌아가는 위험도 커진다. Mitchell 등은 사용자가 agent에게 넘기는 통제가 많을수록 위험이 커진다고 주장한다[S16]. OWASP는 영향이 큰 Action을 확인이나 승인 없이 실행하는 상태를 "과도한 자율(excessive autonomy)"이라 부른다[S18]. 그리고 이를 취약점의 원인으로 분류한다[S18].

그래서 이 문서는 네 가지 질문에 답한다.

1. agent가 스스로 판단하게 만드는 방식에는 무엇이 있는가 (2장)
2. 스스로 움직이는 agent를 사용자가 어떻게 통제하는가 (3장)
3. agent가 내린 판단이 좋은지 어떻게 재는가 (4장)
4. 각 방식과 장치를 동작 흐름 어디에 넣고, DuckDuck은 무엇을 고르는가 (5~7장)

가정:

- 판단의 중심에는 대규모 언어 모델(LLM)이 있다. glossary의 `model` Block이 이 역할을 한다.
- 기술 스택은 아직 정하지 않았다. 이 문서는 특정 언어나 프레임워크를 전제하지 않는다. 제품과 프레임워크 이름은 사례로만 든다.
- 사용자에는 비개발자가 있다(R-01). 그래서 통제 장치는 비개발자도 이해할 수 있어야 한다.
- Tool은 제3자 Plugin이 제공할 수 있다(R-07, R-11). 그래서 Plugin이 스스로 밝힌 정보는 그대로 믿지 않는다.

출처는 9장에 `[S번호]`로 모았다. 모든 출처는 2026-12-11에 확인했다.

---

## 2. 판단 방식

### 2.1 ReAct: 생각과 행동을 번갈아 하기

ReAct는 모델이 추론 문장과 Action을 번갈아 만든다[S1]. 추론으로 계획을 세우고 고친다. Action으로 바깥 정보를 얻는다. 원 논문은 질의응답 과제에서 환각과 오류 전파가 줄었다고 보고한다[S1]. ALFWorld와 WebShop에서는 성공률이 각각 34%p, 10%p 올랐다고 보고한다[S1].

- 장점: 직전 결과를 보고 다음 행동을 정한다. 그래서 예상 밖 상황에 적응한다.
- 단점: Step마다 모델을 다시 부른다. Step 수를 미리 알 수 없어 비용과 시간을 예측하기 어렵다. 같은 행동을 되풀이하는 반복에 빠질 수 있다(3.5절).
- 맞는 상황: 몇 단계가 걸릴지 예측할 수 없는 열린 문제다. Anthropic도 이런 문제에 agent를 쓰라고 권한다[S7].

### 2.2 계획 후 실행 (plan-and-execute)

먼저 전체 계획을 세우고, 그다음 계획대로 실행하는 방식이다. Plan-and-Solve는 과제를 작은 하위 과제로 나누는 계획을 먼저 세우고 그 계획을 따른다[S2]. 이렇게 해서 단계를 빠뜨리는 오류를 줄였다고 보고한다[S2]. ReWOO는 추론하는 일과 Tool 결과를 관찰하는 일을 떼어 놓는다[S3]. 계획을 한 번에 세운 뒤 Tool을 부르므로 토큰을 5배 덜 썼다고 보고한다[S3].

- 장점: 실행 전에 계획 전체를 사용자에게 보여 줄 수 있다. 그래서 한 번의 승인으로 여러 Step을 허락할 수 있다(3.2절, 3.7절). 비용을 미리 어림하기도 쉽다.
- 단점: 실행 중에 상황이 바뀌면 계획이 낡는다. 언제 다시 계획할지 정하는 규칙이 따로 필요하다.
- 맞는 상황: 단계가 어느 정도 정해진 일이다. 사용자가 실행 전에 무엇을 할지 보고 싶어 하는 일이다.

### 2.3 자기 검토 (reflection, critic)

agent가 자기 결과를 검토하고 고치는 방식이다. Reflexion은 실패한 시도를 글로 반성하고, 그 글을 기억에 남겨 다음 시도에 쓴다[S4]. 코드 생성 평가인 HumanEval에서 pass@1 91%를 보고했다[S4]. CRITIC은 검색 엔진이나 코드 실행기 같은 외부 Tool로 결과를 확인한 뒤 고친다[S5]. Anthropic은 한 모델이 만들고 다른 모델이 평가하는 반복을 evaluator-optimizer라고 부른다[S7].

주의할 점이 있다. Huang 등은 외부 피드백이 없으면 LLM이 자기 추론을 잘 고치지 못한다고 보고한다[S6]. 고친 뒤 성능이 오히려 떨어지기도 했다[S6].

- 장점: Response를 보내기 전에 오류를 한 번 더 거른다.
- 단점: 모델 호출이 늘어난다. 바깥 근거 없이 자기 답만 다시 읽으면 효과가 작거나 해롭다[S6].
- 맞는 상황: 검사 기준이 바깥에 있을 때다. 테스트 실행 결과, 검색 결과, 스키마 검사가 그런 기준이다.

### 2.4 목표 분해

큰 목표를 작은 하위 목표로 나누는 방식이다. Least-to-most는 어려운 문제를 쉬운 하위 문제로 나누고 차례로 푼다[S8]. 앞 문제의 답을 다음 문제에 넘긴다[S8]. Tree of Thoughts는 중간 생각을 여러 갈래로 만들고 평가한다[S9]. 필요하면 앞 단계로 되돌아간다[S9]. Game of 24에서 성공률이 4%에서 74%로 올랐다고 보고한다[S9]. Anthropic이 말하는 orchestrator-workers는 중심 모델이 과제를 그때그때 나눠 작업자 모델에게 맡긴다[S7].

- 장점: 긴 일을 사용자가 따라갈 수 있는 단위로 쪼갠다. 하위 목표마다 진행 상태를 보여 줄 수 있다.
- 단점: 처음에 잘못 나누면 뒤 단계가 모두 틀린다. 여러 갈래를 탐색하면 비용이 몇 배로 는다.
- 맞는 상황: 여러 날에 걸친 목표, 또는 여러 하위 일로 나뉘는 요청이다.

### 2.5 이벤트를 기다리는 agent (상시 대기)

사용자 메시지가 아니라 이벤트를 보고 깨어나는 방식이다. LangChain은 이런 agent를 ambient agent라고 부른다[S10]. 이벤트 흐름을 감시하다가 이벤트에 반응한다[S10]. 꼭 완전 자율일 필요는 없다고 설명한다[S10]. 사람을 끌어들이는 방법으로 세 가지를 든다[S10].

- 알림(notify): Action 없이 중요한 일을 알린다.
- 질문(question): 모르는 정보를 추측하지 않고 묻는다.
- 검토(review): 사용자가 제안된 Action을 승인하거나, 고치거나, 의견을 준다.

LangChain은 열린 요청을 한곳에 모아 보여 주는 agent inbox도 만들었다[S10]. 메신저 알림은 놓치기 쉬워서였다고 설명한다[S10].

- 장점: glossary의 Trigger 종류(예약 시각, 외부 이벤트, 조건 감시)를 그대로 받는다. 사용자가 부르지 않아도 일한다.
- 단점: 이벤트가 많으면 Run이 늘고 비용이 커진다. 이벤트 내용은 바깥에서 온 입력이라 prompt injection 통로가 된다. 사용자가 보지 않는 때에 Action이 일어난다.
- 맞는 상황: 메일 분류, 일정 감시, 가격 감시처럼 바깥 변화에 반응하는 일이다.

### 2.6 먼저 알리기 (proactive)

사용자가 시키기 전에 할 일을 예측하고 먼저 제안하는 방식이다. Lu 등은 사람의 실제 활동 기록을 보고 agent가 할 일을 예측하게 했다[S11]. 사람이 예측마다 받아들일지 거절할지 표시했다[S11]. 이 표시로 사람의 판단을 흉내 내는 보상 모델을 학습했다[S11]. 도움을 먼저 제안하는 판단에서 F1 점수 66.47%를 보고했다[S11].

먼저 알리기는 방해가 될 수 있다. Chen 등은 프로그래밍 도우미로 한 실험에서 제안이 잦은 조건을 따로 시험했다[S12]. 이 조건의 참가자는 제안이 "산만하다", "짜증 난다"고 했다[S12]. 이 조건에서 먼저 알리는 도우미를 고른 비율은 47%였다[S12]. 덜 잦은 두 조건에서는 90%와 80%였다[S12]. 저자들은 제안이 너무 잦으면 사람들이 제안을 덜 쓴다고 결론 내렸다[S12]. 이 실험은 사용자가 타이핑하는 동안에는 제안을 띄우지 않았다[S12].

Horvitz는 1999년에 이미 같은 문제를 짚었다[S13]. 사용자의 목표를 잘못 짐작하는 것, 자동 Action의 손익을 따지지 않는 것, 때를 잘못 고르는 것을 agent의 주요 문제로 꼽았다[S13]. 의도가 불확실하면 쓸데없이 방해하는 비용을 따지면서 짧게 물으라고 했다[S13]. 이 내용은 검색 결과의 발췌로만 확인했다. 원문 전체는 확인 안 됨.

- 장점: R-05의 "스스로 상황을 판단"에 가장 가깝다. R-18의 "duck duck" 알림과 바로 이어진다.
- 단점: 잘못 짚은 제안과 잦은 알림은 신뢰를 깎는다[S12]. 알릴지 말지 판단하는 데도 모델을 불러야 해서 비용이 든다.
- 맞는 상황: agent는 알리기만 하고 Action은 사람이 정하는 일이다. 사용자가 놓치면 손해가 큰 일이다.

### 2.7 여러 agent 사이의 위임과 인계

한 agent가 다른 agent에게 일을 넘기는 방식이다. 두 갈래가 있다.

첫째는 위임이다. 중심 agent가 하위 agent에게 일을 맡기고 결과를 받아 합친다. Anthropic의 리서치 기능이 이 구조를 쓴다[S14]. 내부 평가에서 단일 agent보다 90.2% 나았다고 보고한다[S14]. 대신 토큰을 많이 쓴다. agent는 채팅보다 약 4배, 다중 agent는 약 15배를 쓴다[S14]. 성능 차이의 약 80%를 토큰 사용량이 설명했다고 한다[S14]. 하위 agent에게는 목표, 출력 형식, 쓸 Tool, 일의 경계를 자세히 적어 줘야 했다[S14]. 지시가 모호하면 일이 겹치거나 빠졌다[S14].

둘째는 인계(handoff)다. 대화의 주도권을 다른 agent에게 넘긴다. OpenAI Agents SDK는 인계를 모델이 부르는 Tool로 표현한다[S15]. 다음 agent에게 넘길 대화 기록을 거르는 필터를 둘 수 있다[S15]. 인계 직전에 부르는 함수에서 권한을 확인하고 인계를 막을 수 있다[S15].

서로 다른 시스템의 agent끼리 일을 주고받는 표준도 있다. A2A 프로토콜에서 agent는 Agent Card로 자기 능력을 알린다[S17]. Task의 상태도 정해 두었다[S17]. 진행 중 상태에는 입력 필요(`TASK_STATE_INPUT_REQUIRED`)와 인증 필요(`TASK_STATE_AUTH_REQUIRED`)가 있다[S17]. 끝 상태는 완료, 실패, 취소, 거절 네 가지다[S17].

다중 agent는 실패도 많다. Cemri 등은 7개 프레임워크의 실행 기록을 분석해 실패 유형 14개를 찾았다[S19]. 이 유형은 시스템 설계, agent 사이의 어긋남, 결과 검증의 세 묶음으로 나뉜다[S19]. Cognition은 병렬 하위 agent가 서로의 작업을 보지 못해 맞지 않는 결정을 내린다고 지적한다[S20]. 그래서 맥락이 끊기지 않는 단일 흐름의 agent를 권한다[S20].

- 장점: 전문 agent를 조합할 수 있다. 병렬로 일해 시간이 줄 수 있다.
- 단점: 비용이 크게 는다[S14]. 실패 유형이 늘고 원인을 찾기 어렵다[S19]. 사용자가 누가 무엇을 했는지 따라가기 어렵다.
- 맞는 상황: 넓은 조사처럼 서로 독립된 하위 일로 나뉘는 일이다. 하위 일끼리 결정을 맞출 필요가 적은 일이다.

### 2.8 판단 방식 비교

| 방식 | 언제 판단하는가 | 비용 예측 | 사용자에게 미리 보여 주기 | 주된 위험 |
|---|---|---|---|---|
| ReAct | 매 Step | 어렵다 | Step마다만 | 반복, 비용 폭주 |
| 계획 후 실행 | 실행 전 한 번, 필요하면 다시 | 쉽다 | 계획 전체 | 계획이 낡는다 |
| 자기 검토 | Result를 받은 뒤 | 보통 | 해당 없음 | 바깥 근거가 없으면 효과가 작다 |
| 목표 분해 | 큰 일을 시작할 때 | 보통 | 하위 목표 목록 | 잘못 나누면 뒤가 모두 틀린다 |
| 이벤트 대기 | 이벤트가 올 때 | 이벤트 수에 달렸다 | 어렵다 | 바깥 입력이 오염된다. 사용자가 보지 않을 때 실행된다 |
| 먼저 알리기 | 조건을 감시하며 | 감시 빈도에 달렸다 | 알림 자체가 미리 보기다 | 잦은 방해, 잘못 짚음 |
| 위임과 인계 | 맡길 때와 받을 때 | 어렵다 (약 15배[S14]) | 어렵다 | 맥락이 끊긴다. 실패 유형이 늘어난다 |

이 방식들은 서로 배타적이지 않다. agent 하나가 이벤트로 깨어나 목표를 나누고, 계획을 세우고, ReAct로 실행하고, 결과를 검토할 수 있다.

---

## 3. 통제 장치

### 3.1 자율 수준의 단계

Feng 등은 자율 수준을 사용자의 역할에 따라 다섯 단계로 나눈다[S21].

| 단계 | 사용자 역할 | agent가 하는 일 | 사용자가 끼어드는 방법 |
|---|---|---|---|
| L1 | 조종자(operator) | 부를 때만 돕는다 | 언제나 사용자가 주도한다 |
| L2 | 협업자(collaborator) | 사용자와 나눠 일하고 진행을 공유한다 | 언제든 일을 넘겨받는다 |
| L3 | 자문자(consultant) | 대부분을 스스로 하고 의견을 묻는다 | 멈추게 하고 방향을 바꾼다. 직접 넘겨받지는 못한다 |
| L4 | 승인자(approver) | 혼자 일하다 막히거나 중요한 Action에서만 부른다 | 승인이 필요한 조건을 정한다 |
| L5 | 관찰자(observer) | 사용자 입력 없이 모두 한다 | 기록을 본다. 비상 정지만 할 수 있다 |

이 논문은 자율 수준을 능력과 별개인 설계 결정으로 본다[S21]. 같은 모델이라도 어느 수준으로 둘지 만드는 쪽이 고를 수 있다는 뜻이다.

실제 제품은 자율 수준을 두 축으로 나눈다. OpenAI Codex는 승인 정책과 샌드박스 범위를 따로 정한다[S22]. 승인 정책에는 `on-request`, `never`, `granular`가 있다[S22]. 샌드박스 범위에는 `read-only`, `workspace-write`, `danger-full-access`가 있다[S22]. Claude Code는 권한 모드를 여럿 둔다[S23]. `plan` 모드는 파일을 읽고 탐색만 한다[S23]. `default` 모드는 편집이나 명령 실행 전에 묻는다[S23]. `auto` 모드는 사용자에게 묻는 대신 분류기가 Action을 검사한다[S23]. 어떤 모드도 자동으로 승인하지 않는 Action이 따로 있다[S23]. 관리자는 가장 느슨한 모드를 쓰지 못하게 막을 수 있다[S23].

이 사례에서 두 가지를 배운다. `사실 기반 의견`, 근거 [S22][S23].

- 수준 하나로는 부족하다. "얼마나 스스로 하는가"와 "어디까지 손댈 수 있는가"는 서로 다른 축이다.
- 어떤 수준에서도 자동으로 통과하지 않는 Action이 있어야 한다. 그리고 관리자가 상한을 걸 수 있어야 한다.

### 3.2 승인 관문

승인 관문은 Action을 실행하기 전에 사람의 허락을 받는 지점이다. OWASP는 보내기나 지우기처럼 영향이 큰 Action에 사람의 승인을 두라고 권한다[S18]. 또 무엇을 해도 되는지를 LLM이 정하게 두지 말라고 한다[S18]. 권한 검사는 호출받는 쪽 시스템이 직접 해야 한다(complete mediation)[S18].

무엇이 "영향이 큰" Action인지 정하는 기준이 필요하다. OpenAI는 Tool마다 위험 등급을 낮음, 보통, 높음으로 매기라고 권한다[S24]. 기준은 네 가지다[S24].

- 읽기 전용인지 쓰기인지
- 되돌릴 수 있는지
- 어떤 계정 권한이 필요한지
- 금전 영향이 있는지

OpenAI는 사람이 끼어들 계기로 두 가지를 든다[S24]. 실패 한도를 넘었을 때와 위험한 Action을 할 때다[S24].

MCP는 Tool에 붙이는 힌트 네 가지를 정해 두었다[S25].

- `readOnlyHint`: 환경을 바꾸지 않는다.
- `destructiveHint`: 파괴적으로 바꿀 수 있다.
- `idempotentHint`: 같은 인자로 다시 불러도 추가 효과가 없다.
- `openWorldHint`: 바깥 세계와 주고받는다.

기본값은 가장 위험한 쪽이다[S25]. 값이 없으면 읽기 전용이 아니고, 파괴적이고, 멱등이 아니고, 바깥과 닿는다고 본다[S25]. 사양은 이 값이 힌트일 뿐이라고 적는다[S25]. 믿을 수 없는 서버가 준 힌트로 Tool 사용을 결정하지 말라고 한다[S25].

승인을 받는 방식도 사례가 있다. LangGraph는 실행을 멈추고 상태를 저장한 뒤, 사람의 답을 받아 이어 간다[S26]. 답으로 승인, 거절, 인자 수정, 호출 취소를 받을 수 있다[S26].

DuckDuck에 주는 시사점은 아래와 같다.

- Tool마다 위험 등급을 붙인다. Plugin author가 밝힌 값은 출발점일 뿐이다. 플랫폼이 Verification에서 확인한다. 확인하지 못하면 가장 위험한 등급으로 본다. `사실 기반 의견`, 근거 [S24][S25].
- 승인은 Step마다 받을 수도 있고 계획 단위로 받을 수도 있게 한다(3.7절). 승인 요청이 너무 잦으면 사용자가 읽지 않고 누를 수 있다. `의견`. 이 효과를 잰 자료는 찾지 못했다. 확인 안 됨.
- 승인 요청에 답이 없으면 실행하지 않는다. Run은 A2A의 입력 필요 상태처럼 기다림 상태로 둔다[S17]. `사실 기반 의견`.

### 3.3 예산

예산은 Run 하나가 쓸 수 있는 자원의 상한이다. 단계 수, 시간, 토큰, 비용을 대상으로 한다.

- 단계 수: OpenAI Agents SDK는 모델 호출 한 번을 한 turn으로 센다[S27]. `max_turns`를 넘으면 예외를 낸다[S27]. 예외 대신 미리 정한 마지막 출력을 돌려주게 할 수도 있다[S27].
- 시간과 토큰: AutoGen은 시간 제한(`TimeoutTermination`)과 토큰 제한(`TokenUsageTermination`)을 기본으로 둔다[S28].
- 비용: 다중 agent는 채팅의 약 15배 토큰을 쓴다[S14]. 비용 상한이 없으면 SaaS 운영자와 사용자가 모두 손해를 본다. `사실 기반 의견`.
- 속도 제한: OWASP는 속도 제한이 피해를 막지는 못한다고 본다[S18]. 다만 원치 않는 Action을 늦춰 알아챌 시간을 준다고 한다[S18].

예산은 여러 층에 건다. Run마다 걸고, agent마다 하루 단위로 걸고, workspace마다 한 달 단위로 건다. 이렇게 해야 이벤트로 깨어나는 agent가 밤새 돌아도 상한이 있다. `의견`.

### 3.4 멈춤 조건

멈춤 조건은 Run을 끝내는 규칙이다. OpenAI는 흔한 종료 조건으로 네 가지를 든다[S24]. 특정 Tool 호출, 정해진 구조의 출력, 오류, 최대 turn 도달이다[S24]. AutoGen은 종료 조건 11개를 기본으로 제공한다[S28]. 조건은 그리고(AND)와 또는(OR)으로 묶는다[S28]. 그중 `ExternalTermination`은 UI의 정지 버튼처럼 Run 바깥에서 멈추게 한다[S28]. Anthropic도 최대 반복 횟수 같은 멈춤 조건을 두라고 권한다[S7]. Feng 등의 L5에서도 사용자에게 남는 마지막 수단은 비상 정지다[S21].

멈춤 조건은 셋으로 나눠 생각한다. `의견`.

- 정상 종료: 목표를 이뤘다.
- 한도 종료: 예산이나 실패 한도를 넘었다.
- 바깥 정지: 사용자나 관리자가 멈췄다.

어떤 경우든 멈춘 이유를 Record에 남기고 사용자에게 알린다. 실행 중이던 Action이 있으면 3.6절과 3.8절의 처리를 따른다.

### 3.5 반복 감지

agent는 같은 Tool을 같은 인자로 되풀이해 부르는 반복에 빠질 수 있다. Gemini CLI는 세 가지 방법으로 반복을 잡는다[S29].

1. 같은 Tool 호출이 되풀이되는지 본다. Tool 이름과 인자를 합쳐 해시한다. 길이 1~5인 같은 호출 묶음이 5번 되풀이되면 반복으로 본다[S29].
2. 같은 문장이 되풀이되는지 본다. 50자 조각이 짧은 간격으로 10번 나오면 반복으로 본다[S29].
3. 다른 모델에게 묻는다. 30 turn이 지나면 최근 기록 20개를 보여 주고 반복인지 묻는다[S29]. 확신도가 0.9 이상이면 두 번째 모델이 다시 확인한다[S29].

앞의 두 방법은 규칙이라 싸고 결과가 늘 같다. 세 번째 방법은 규칙으로 못 잡는 반복을 잡지만 비용이 든다. `사실 기반 의견`, 근거 [S29].

DuckDuck은 규칙으로 감지하는 방법을 플랫폼 기본으로 둔다. 모델에게 묻는 감지는 긴 Run에만 쓴다. 반복을 감지하면 바로 끝내지 않고 사용자에게 물을 수도 있다. `의견`.

### 3.6 멱등성: 두 번 실행해도 결과가 같게

agent는 같은 Action을 두 번 실행할 수 있다. 네트워크가 끊겨 다시 시도할 때, 승인 뒤 Run을 이어 갈 때, 모델이 같은 호출을 반복할 때다.

여러 시스템이 이 문제를 멱등 키로 푼다.

- Stripe는 요청에 멱등 키를 붙이게 한다[S30]. 같은 키로 다시 보내면 처음 결과를 그대로 돌려준다[S30]. 인자가 처음과 다르면 오류를 낸다[S30]. API v1에서는 키를 최소 24시간 뒤에 지운다[S30]. 키에 이메일 같은 개인정보를 쓰지 말라고 한다[S30].
- Temporal은 Activity가 재시도로 여러 번 실행될 수 있다고 본다[S31]. 그래서 Activity를 멱등하게 만들라고 권한다[S31]. 멱등 키로는 Workflow Run ID와 Activity ID를 합친 값을 권한다[S31]. 키를 지키는 일은 호출받는 서비스가 맡아야 한다[S31].
- LangGraph는 승인 뒤 실행을 이으면 멈췄던 노드를 처음부터 다시 실행한다[S26]. 그래서 멈추기 전의 부수 효과는 멱등해야 한다고 경고한다[S26]. 더 안전한 방법은 부수 효과를 승인 뒤에 두는 것이다[S26].

DuckDuck에 주는 시사점: 바깥을 바꾸는 Action마다 플랫폼이 멱등 키를 만든다. 키는 Run ID와 Step ID로 만든다. 멱등 키를 지원하지 않는 Tool은 자동 재시도에서 뺀다. `사실 기반 의견`, 근거 [S30][S31].

### 3.7 미리 실행해 보기 (dry-run)

dry-run은 실제로 바꾸지 않고 무엇이 바뀔지 보여 주는 것이다. Terraform의 `plan`은 바뀔 내용을 미리 보여 주고 실제로는 바꾸지 않는다[S32]. 계획을 파일로 저장하면 `apply`는 저장한 계획대로만 실행한다[S32]. 다만 계획과 실행 사이에 바깥이 바뀌면 결과가 달라질 수 있다고 경고한다[S32]. Claude Code의 `plan` 모드도 읽고 탐색만 하며 바꾸지 않는다[S23].

DuckDuck에 주는 시사점은 아래와 같다.

- dry-run은 계획 후 실행(2.2절)과 묶으면 좋다. agent가 계획과 예상 변화를 보여 주고, 사용자는 그 계획을 한 번에 승인한다. `의견`.
- 승인한 계획에서 벗어나는 Action은 다시 승인을 받는다. Terraform이 저장한 계획대로만 실행하는 것과 같은 원리다[S32]. `사실 기반 의견`.
- 모든 Tool이 dry-run을 지원하지는 않는다. Plugin manifest에 dry-run을 지원하는지 밝히게 한다. `의견`.

### 3.8 되돌리기

되돌리기는 이미 실행한 Action을 없던 일로 만드는 장치다. 하지만 바깥 시스템에 한 일은 데이터베이스 거래처럼 자동으로 되돌릴 수 없다. Saga 패턴은 여러 서비스에 걸친 일을 로컬 거래가 이어진 것으로 본다[S33]. 중간에 실패하면 이미 끝난 단계를 보상 거래로 되돌린다[S33]. 보상 거래는 개발자가 직접 설계해야 한다[S33]. 진행 중인 중간 상태를 다른 거래가 볼 수 있다는 약점도 있다[S33].

Claude Code의 checkpoint는 파일 편집 도구로 바꾼 파일을 되돌린다[S34]. Bash 명령으로만 바꾼 파일은 추적하지 않는다[S34]. 버전 관리를 대신하지 않는다고도 적는다[S34]. 되돌리기는 플랫폼이 직접 관리하는 범위에서만 확실하다는 예다. `사실 기반 의견`, 근거 [S33][S34].

DuckDuck에 주는 시사점: Action을 되돌릴 수 있는 정도에 따라 세 등급으로 나눈다. `의견`.

- 되돌릴 수 있다: 플랫폼 안의 데이터나 초안을 바꾼다. 이전 상태를 저장해 두면 된다.
- 보상할 수 있다: 바깥에 일정을 만들었으면 그 일정을 지우는 Action이 있다. Tool이 보상 Action을 함께 제공해야 한다.
- 되돌릴 수 없다: 메일을 보냈거나 돈을 보냈다. 이런 Action은 승인 관문의 기본 대상이다.

이 세 등급은 3.2절에서 든 위험 등급의 기준 가운데 "되돌릴 수 있는가"와 같다.

---

## 4. 판단의 품질을 재는 방법

### 4.1 결과를 볼 것인가, 과정을 볼 것인가

Anthropic은 transcript와 outcome을 구별한다[S35]. transcript는 실행 기록 전체이고, outcome은 끝난 뒤 환경의 상태다[S35]. 항공권 agent가 예약했다고 말해도, 확인할 것은 예약이 실제로 데이터베이스에 있는지다[S35]. τ-bench도 대화를 채점하지 않는다[S36]. 끝난 뒤 데이터베이스 상태를 목표 상태와 비교한다[S36]. Anthropic의 리서치 시스템도 상태를 바꾸는 agent는 끝 상태가 맞는지로 판단했다[S14].

Anthropic은 Tool 호출 순서까지 맞추는 검사가 너무 엄격하다고 본다[S35]. agent가 설계자가 예상하지 못한 올바른 길을 찾기 때문이다[S35]. 반대로 Agent-as-a-Judge는 결과만 보는 평가가 중간 단계를 놓친다고 지적한다[S37]. 그래서 agent에게 다른 agent의 중간 단계를 평가하게 했다[S37]. 이 방법이 LLM-as-a-Judge보다 크게 낫고 사람 평가만큼 믿을 만했다고 보고한다[S37].

DuckDuck은 둘 다 쓴다. 일을 해냈는지는 결과로 매긴다. 승인 규칙을 지켰는지는 과정으로 본다. 결과가 맞아도 승인 없이 위험한 Action을 했다면 실패로 친다. `의견`.

### 4.2 한 번 성공과 늘 성공

pass@k는 k번 중 한 번이라도 성공할 확률이다[S35]. pass^k는 k번 모두 성공할 확률이다[S35]. 한 번 성공률이 75%면 세 번 모두 성공할 확률은 약 42%다[S35]. τ-bench에서는 당시 최고 수준 agent도 과제의 50% 미만만 성공했다[S36]. retail 영역의 pass^8은 25% 아래였다[S36].

스스로 움직이는 agent는 사람이 매번 지켜보지 않는다. 그래서 한 번 성공하는지보다 늘 성공하는지가 중요하다. DuckDuck은 pass^k를 기본 지표로 쓴다. `사실 기반 의견`, 근거 [S35][S36].

### 4.3 누가 채점하는가

Anthropic은 채점자를 셋으로 나눠 장단점을 정리한다[S35].

| 채점자 | 장점 | 단점 |
|---|---|---|
| 코드 | 빠르고 싸다. 결과가 재현된다 | 올바른 변형도 틀렸다고 한다. 주관적인 일에 약하다 |
| 모델 | 유연하고 미묘한 차이를 본다 | 결과가 매번 다르다. 사람 기준에 맞춰 보정해야 한다 |
| 사람 | 가장 믿을 만하다. 모델 채점자를 보정한다 | 비싸고 느리다 |

모델 채점자에는 알려진 편향이 있다. Zheng 등은 강한 LLM의 판정이 사람 선호와 80% 넘게 일치한다고 보고했다[S38]. 동시에 세 가지 편향을 찾았다[S38]. 먼저 제시된 답을 편애하고, 긴 답을 편애하고, 자기 모델의 답을 편애한다[S38].

Anthropic은 실행 기록을 정기적으로 직접 읽으라고 권한다[S35]. 채점 버그를 고치자 점수가 42%에서 95%로 바뀐 사례를 든다[S35].

### 4.4 능력 평가와 회귀 평가

Anthropic은 평가를 두 종류로 나눈다[S35]. 능력 평가는 agent가 무엇을 잘하는지 본다[S35]. 처음에는 통과율이 낮아야 나아질 여지가 보인다[S35]. 회귀 평가는 전에 하던 일을 아직 하는지 본다[S35]. 통과율이 100% 가까이 나와야 한다[S35].

DuckDuck에서 회귀 평가는 Brain version과 이어진다. 새 Brain version을 Hot apply 하기 전에 회귀 평가를 돌린다(R-09, R-10). 같은 평가로 Agent revision끼리 성능을 견준다(R-04). `의견`.

### 4.5 자율 판단에만 있는 평가

- 자율 수준을 재는 법: Feng 등은 도와줄 사람을 옆에 두고 agent를 돌리는 평가를 제안한다[S21]. 도움 없이 기준을 넘으면 L5로 본다[S21]. 못 넘으면 승인과 거절부터 시작해 더 깊은 피드백으로 도움을 늘린다[S21]. 기준을 넘은 지점에서 사람이 얼마나 개입했는지 보고 수준을 정한다[S21].
- 먼저 알리기를 재는 법: Lu 등은 사람이 받아들이거나 거절한 표시로 보상 모델을 학습했다[S11]. 이 모델로 먼저 알리기를 자동 채점하고 F1 점수로 성적을 냈다[S11]. F1은 잘못 알린 경우와 놓친 경우를 함께 반영한다.
- 운영 중 신호: 승인을 거절한 비율, 사용자가 되돌린 비율, 반복을 감지한 횟수, 예산을 넘긴 횟수, 알림을 무시한 비율을 모은다. 이 신호가 나빠지면 그 agent의 자율 수준을 낮추라고 사용자에게 제안한다. `의견`.

---

## 5. 동작 흐름의 어느 단계에 넣는가

glossary 3장의 흐름은 Trigger부터 Record까지 9단계다. R-06은 trigger, action, result, response가 동작 흐름에 녹아 있기를 요구한다. 아래 표는 2장과 3장의 방식과 장치를 어느 단계에 넣을지 정리한다. 모두 `의견`이다.

| 방식 또는 장치 | 넣을 단계 | 그 단계에서 하는 일 |
|---|---|---|
| 이벤트 대기 | Trigger | 예약 시각, 외부 이벤트, 조건 감시로 Run을 시작한다 |
| 먼저 알리기 | Trigger, Think, Respond | 조건을 감시하고, 알릴 가치를 따지고, Notification을 낸다 |
| 목표 분해 | Think | 큰 목표를 하위 목표로 나눈다 |
| 계획 후 실행 | Think | 실행 전에 계획 전체를 만든다 |
| ReAct | Think, Act, Result를 반복 | 결과를 보고 다음 Step을 정한다 |
| 자기 검토 | Result | 바깥 근거로 Result를 확인하고, 필요하면 Think로 돌아간다 |
| 위임과 인계 | Act (맡기는 쪽), Trigger (받는 쪽) | 다른 agent를 부르는 일을 Tool 호출처럼 다룬다 |
| 자율 수준 | Think에서 읽고, Act 직전에 집행 | Policy에서 수준을 읽고, Action마다 허용할지 정한다 |
| 승인 관문 | Think와 Act 사이 | 위험 등급과 자율 수준을 보고 승인을 받는다 |
| dry-run | Think와 Act 사이 | 예상 변화를 만들어 승인 화면에 보여 준다 |
| 멱등 키 | Act, Record | 키를 붙여 실행하고, 키와 결과를 기록한다 |
| 반복 감지 | Result 뒤, 다음 Think 전 | 같은 호출이 되풀이되는지 본다 |
| 예산 | 모든 Step | Step마다 남은 예산을 확인하고, 넘으면 멈춘다 |
| 멈춤 조건 | 모든 Step | 정상 종료, 한도 종료, 바깥 정지를 확인한다 |
| 되돌리기 | Act 직전, Record | 이전 상태를 저장하고, 필요하면 보상 Action을 실행한다 |
| 품질 평가 | Record, 그리고 Run 밖 | 실행 기록과 끝 상태를 남겨 평가에 쓴다 |

표를 만들면서 흐름 초안의 빈 곳 두 개를 찾았다.

첫째, glossary 4장의 Guard 정의에는 Action guard가 있다. 그런데 3장의 흐름에는 Action guard 단계가 없다. 승인 관문, dry-run, 자율 수준을 집행하는 일은 모두 Think와 Act 사이에 들어간다. 이 자리를 Action guard 단계로 흐름에 적자고 제안한다. `사실 기반 의견`, 근거: `docs/00-governance/glossary.md` 3장과 4장.

둘째, 흐름이 한 방향으로만 적혀 있다. 하지만 ReAct와 자기 검토는 Think, Act, Result를 여러 번 돈다[S1][S4]. 흐름에 "Result에서 Think로 돌아갈 수 있다"를 적자고 제안한다. `사실 기반 의견`.

---

## 6. DuckDuck을 위한 선택지

### 선택지 A: 흐름을 미리 고정한다

사용자가 Block을 조립해 실행 순서를 미리 정한다. 모델은 정해진 Step 안에서만 판단한다. Anthropic이 말하는 workflow에 가깝다[S7].

- 장점: 동작을 예측할 수 있다. 테스트하기 쉽다. 비용을 미리 안다. R-03의 조립 개념과 잘 맞는다.
- 단점: 정해진 흐름 밖의 상황에 대응하지 못한다. 그래서 R-05의 "스스로 상황을 판단"을 채우기 어렵다. 흐름을 직접 짜는 일은 비개발자에게 어렵다(R-01). `의견`.
- 맞는 상황: 매번 같은 순서로 하는 반복 업무다. 예측 가능성이 가장 중요한 일이다.

### 선택지 B: agent 하나가 판단하고, 위험한 Action만 승인받는다

agent 하나가 ReAct 루프로 판단한다. 단계가 여럿이면 계획을 먼저 만들어 보여 준다. 사용자 요청뿐 아니라 이벤트와 예약으로도 깨어난다. 자율 수준은 agent마다 사용자가 고른다. 실제로 허용할지는 Action마다 위험 등급과 자율 수준을 함께 보고 정한다. 예산, 멈춤 조건, 반복 감지, 멱등 키는 플랫폼이 모든 agent에 강제한다. 다른 agent를 부를 때는 Tool 호출 하나로 다루고, 위임 깊이를 1로 제한한다.

- 장점: R-05를 채우면서도 사용자가 통제할 수 있다. 통제 장치가 플랫폼에 있어 Plugin마다 다시 만들 필요가 없다. 고정된 순서가 필요하면 Skill에 순서를 적어 선택지 A처럼 쓸 수 있다.
- 단점: 모든 Tool에 위험 등급이 있어야 한다. Plugin author가 밝힌 값을 플랫폼이 확인하는 절차가 필요하다(R-11). 루프가 열려 있어 선택지 A보다 비용을 예측하기 어렵다.
- 맞는 상황: 개인 비서처럼 요청 종류가 다양한 일이다. DuckDuck이 예상하는 대부분의 사용 상황이다.

### 선택지 C: 여러 agent가 나눠 일한다

중심 agent가 여러 전문 agent에게 일을 나누고 결과를 합친다. agent끼리는 A2A 같은 표준으로 일을 주고받는다. 기본 자율 수준을 높게 둔다.

- 장점: 넓은 조사처럼 큰 일을 빨리 한다. 내부 평가에서 단일 agent보다 크게 나았다는 보고가 있다[S14].
- 단점: 토큰을 채팅의 약 15배 쓴다[S14]. 실패 유형이 많고 원인을 찾기 어렵다[S19]. 하위 agent끼리 결정이 엇갈린다[S20]. 누가 어떤 승인을 받았는지 사용자가 따라가기 어렵다.
- 맞는 상황: 독립된 하위 일로 나뉘는 큰 조사다. 비용보다 결과 품질이 중요한 일이다.

### 추천: 선택지 B

1. `사실 기반 의견`: 선택지 A로는 R-05를 채우기 어렵다. Anthropic은 단계 수를 예측할 수 없는 문제에는 workflow가 아니라 agent가 맞다고 설명한다[S7].
2. `사실 기반 의견`: 선택지 C는 SaaS로 운영할 때 비용이 크다. 다중 agent는 채팅의 약 15배 토큰을 쓴다[S14]. 실패 유형도 많다[S19][S20].
3. `사실`: OWASP와 OpenAI는 Action의 영향과 위험 등급에 따라 승인을 걸라고 권한다[S18][S24]. 선택지 B는 이 권고를 구조로 만든다.
4. `사실 기반 의견`: Feng 등은 자율 수준을 능력과 별개인 설계 결정으로 본다[S21]. 그러니 같은 플랫폼 안에서 agent마다 수준을 고르게 할 수 있다.
5. `사실 기반 의견`: Anthropic은 가장 단순한 방법에서 시작하라고 권한다[S7]. 복잡도는 효과가 측정될 때만 더하라고 한다[S7]. 선택지 B는 단일 agent로 시작하고, 필요하면 위임 깊이를 늘려 선택지 C로 넓힐 수 있다.

다른 선택지가 나은 조건도 있다.

- 첫 구현 범위(MVP)가 반복 업무 자동화에 한정된다면 선택지 A가 낫다. 만들기 쉽고 검증이 빠르다.
- 비용보다 큰 조사의 품질을 원하는 기능이 필요하다면 선택지 C를 선택지 B 위에 추가 기능으로 얹는 편이 낫다.

---

## 7. Autonomy level 초안 검토

### 7.1 현재 초안

glossary 3장의 초안은 다음과 같다.

- L0: 요청할 때만 동작
- L1: 제안만 하고 실행 전 승인
- L2: 정책 안에서 자동 실행하되 위험한 Action은 승인
- L3: 정책 안에서 자율 실행

### 7.2 문제점

1. 두 축이 섞여 있다. L0은 "언제 깨어나는가"를 말한다. L1~L3은 "승인 없이 무엇을 실행하는가"를 말한다. 그래서 예약으로 깨어나되 모든 Action을 승인받는 agent가 어느 단계인지 정할 수 없다. Codex도 승인 정책과 샌드박스 범위를 다른 축으로 둔다[S22]. `사실 기반 의견`.
2. "위험한 Action"의 기준이 없다. 기준이 없으면 L2가 동작하지 않는다. OpenAI가 든 네 기준(읽기와 쓰기, 되돌릴 수 있는지, 권한, 금전 영향)을 쓸 수 있다[S24]. `사실 기반 의견`.
3. L3에 바닥이 없다. "자율 실행"이 무엇이든 해도 된다는 뜻으로 읽힌다. Claude Code는 어떤 모드에서도 자동 승인하지 않는 Action을 둔다[S23]. Mitchell 등은 완전 자율 agent를 만들지 말자고 주장한다[S16]. `사실 기반 의견`.
4. 먼저 알리기(Notification)를 어느 단계부터 하는지 없다. 알리기만 하는 일은 바깥을 바꾸지 않아 위험이 낮다. 하지만 사용자의 주의를 쓴다[S12]. `사실 기반 의견`.
5. 누가 상한을 거는지 없다. 사용자 혼자 정하면 workspace 관리자가 막을 수 없다. Claude Code는 관리자가 느슨한 모드를 막을 수 있다[S23]. `사실 기반 의견`.
6. 승인 요청에 답이 없을 때 어떻게 하는지 없다. `의견`.

### 7.3 수정 제안

사용자에게는 지금처럼 네 단계 하나만 보여 준다. 비개발자가 축 두 개를 따로 고르기는 어렵기 때문이다(R-01). `의견`. 대신 각 단계를 두 축으로 정확히 정의한다.

먼저 Action의 위험 등급을 셋으로 정한다(3.2절, 3.8절).

- 읽기: 바깥을 바꾸지 않는다.
- 되돌릴 수 있는 쓰기: 플랫폼 안에서 바꾸거나, 보상 Action이 있다.
- 되돌릴 수 없는 쓰기: 메일 발송, 결제, 외부 게시, 영구 삭제처럼 되돌릴 수 없다.

그다음 각 단계를 아래처럼 정의한다.

| 단계 | 사용자 역할 (Feng 등과 대응) | 스스로 깨어나기 | 승인 없이 실행 | 승인 필요 |
|---|---|---|---|---|
| L0 요청 응답 | 조종자 (L1) | 하지 않는다. 사용자 요청에만 깨어난다 | 읽기 | 모든 쓰기 |
| L1 제안 | 협업자 (L2) | 예약, 이벤트, 조건 감시로 깨어난다. 알림과 제안만 한다 | 읽기 | 모든 쓰기. 계획 단위로 한 번에 승인할 수 있다 |
| L2 위임 실행 | 자문자와 승인자 사이 (L3~L4) | 깨어난다 | 읽기, 되돌릴 수 있는 쓰기 | 되돌릴 수 없는 쓰기 |
| L3 자율 실행 | 승인자 (L4) | 깨어난다 | Policy가 허락한 되돌릴 수 없는 쓰기까지 | Policy 밖의 Action, 항상 승인할 Action |

Feng 등의 L5(관찰자)에 해당하는 단계는 두지 않는다. L5에서 사용자는 비상 정지 말고는 끼어들 수 없다[S21]. Mitchell 등의 주장[S16]과 R-13을 함께 보면, DuckDuck이 열 단계가 아니다. `사실 기반 의견`.

모든 단계에 공통으로 적용할 규칙도 제안한다. 모두 `의견`이다.

1. 항상 승인할 Action 목록을 둔다. 후보는 결제와 송금, 영구 삭제, 권한과 Secret 변경, Plugin 설치, 처음 보는 수신자에게 보내는 외부 발송이다. 어떤 단계도 이 목록을 자동으로 통과하지 못한다.
2. 실제로 적용하는 수준은 세 값 중 가장 낮은 값이다. agent에 설정한 수준, workspace 관리자가 건 상한, Tool이 허용하는 상한이다.
3. 승인 요청에 답이 없으면 실행하지 않는다. Run은 기다림 상태로 두고, 정해진 시간이 지나면 끝낸다.
4. 예산, 반복 감지, 비상 정지는 단계와 상관없이 늘 켠다.
5. 자율 수준은 Policy의 일부다. 수준을 바꾸면 새 Brain version이 생긴다(R-10).
6. 운영 중 신호(4.5절)가 나빠지면 플랫폼이 사용자에게 수준을 낮추라고 제안한다. 플랫폼이 스스로 수준을 올리지는 않는다.
7. 새 agent의 기본값은 L1로 한다. 처음부터 쓰기를 자동으로 하지 않으면서도 R-05의 먼저 알리기를 보여 줄 수 있다.

---

## 8. 확인하지 못한 것

- 승인 요청이 잦을 때 사용자가 내용을 읽지 않고 승인하는 정도는 확인 안 됨. 근거 자료를 찾지 못했다.
- Horvitz 논문의 원칙 목록 원문은 확인 안 됨. PDF 본문을 읽지 못했고 검색 결과의 발췌만 확인했다.
- OpenAI 가이드의 위험 등급 예시 표는 확인 안 됨. HTML 본문의 해당 문장만 확인했다.
- 반복 감지 임계값(5회, 10회, 30 turn)이 일반 사용 환경에 맞는지는 확인 안 됨. Gemini CLI 소스에 적힌 값일 뿐이다.
- 각 방식이 DuckDuck에서 실제로 드는 비용은 확인 안 됨. 기술 스택과 모델이 정해진 뒤 재야 한다.
- 자율 수준의 상한을 Tool이나 Plugin 단위로 거는 제품 사례는 찾지 못했다.

---

## 9. 출처

모든 출처는 2026-12-11에 확인했다. 날짜는 해당 문서의 게시일 또는 최초 제출일이다.

- [S1] Yao 외, "ReAct: Synergizing Reasoning and Acting in Language Models", arXiv, 2022-10-06. https://arxiv.org/abs/2210.03629
- [S2] Wang 외, "Plan-and-Solve Prompting", ACL 2023, arXiv 2023-05-06. https://arxiv.org/abs/2305.04091
- [S3] Xu 외, "ReWOO: Decoupling Reasoning from Observations for Efficient Augmented Language Models", arXiv, 2023-05-23. https://arxiv.org/abs/2305.18323
- [S4] Shinn 외, "Reflexion: Language Agents with Verbal Reinforcement Learning", arXiv, 2023-03-20. https://arxiv.org/abs/2303.11366
- [S5] Gou 외, "CRITIC: Large Language Models Can Self-Correct with Tool-Interactive Critiquing", ICLR 2024, arXiv 2023-05-19. https://arxiv.org/abs/2305.11738
- [S6] Huang 외, "Large Language Models Cannot Self-Correct Reasoning Yet", ICLR 2024, arXiv 2023-10-03. https://arxiv.org/abs/2310.01798
- [S7] Anthropic, "Building effective agents", 2024-12-19. https://www.anthropic.com/engineering/building-effective-agents
- [S8] Zhou 외, "Least-to-Most Prompting Enables Complex Reasoning in Large Language Models", ICLR 2023, arXiv 2022-05-21. https://arxiv.org/abs/2205.10625
- [S9] Yao 외, "Tree of Thoughts: Deliberate Problem Solving with Large Language Models", NeurIPS 2023, arXiv 2023-05-17. https://arxiv.org/abs/2305.10601
- [S10] LangChain, "Introducing ambient agents", 2025-01-14. https://www.langchain.com/blog/introducing-ambient-agents
- [S11] Lu 외, "Proactive Agent: Shifting LLM Agents from Reactive Responses to Active Assistance", arXiv, 2024-10-16. https://arxiv.org/abs/2410.12361
- [S12] Chen 외, "Need Help? Designing Proactive AI Assistants for Programming", CHI 2025, arXiv 2024-10-06. https://arxiv.org/abs/2410.04596 (결과 수치는 https://arxiv.org/html/2410.04596 본문에서 확인)
- [S13] Horvitz, "Principles of Mixed-Initiative User Interfaces", CHI 1999. https://www.microsoft.com/en-us/research/publication/principles-mixed-initiative-user-interfaces/ (원문 PDF https://erichorvitz.com/chi99horvitz.pdf 는 본문을 읽지 못했다. 내용은 검색 결과 발췌로 확인)
- [S14] Anthropic, "How we built our multi-agent research system", 2025-06-13. https://www.anthropic.com/engineering/multi-agent-research-system
- [S15] OpenAI Agents SDK 문서, "Handoffs". https://openai.github.io/openai-agents-python/handoffs/
- [S16] Mitchell 외, "Fully Autonomous AI Agents Should Not be Developed", arXiv, 2025-02-04. https://arxiv.org/abs/2502.02649
- [S17] A2A Protocol, "Specification" (latest). https://a2a-protocol.org/latest/specification/
- [S18] OWASP GenAI Security Project, "LLM06:2025 Excessive Agency". https://genai.owasp.org/llmrisk/llm062025-excessive-agency/
- [S19] Cemri 외, "Why Do Multi-Agent LLM Systems Fail?", arXiv, 2025-03-17. https://arxiv.org/abs/2503.13657
- [S20] Cognition, "Don't Build Multi-Agents", 2025-06-12. https://cognition.com/blog/dont-build-multi-agents
- [S21] Feng, McDonald, Zhang, "Levels of Autonomy for AI Agents", arXiv, 2025-06-14. https://arxiv.org/abs/2506.12469 (단계별 설명은 https://arxiv.org/html/2506.12469 본문에서 확인)
- [S22] OpenAI, Codex 문서 "Agent approvals and security". https://learn.chatgpt.com/docs/agent-approvals-security (https://developers.openai.com/codex/agent-approvals-security 에서 넘어감)
- [S23] Anthropic, Claude Code 문서 "Configure permissions". https://code.claude.com/docs/en/permissions
- [S24] OpenAI, "A practical guide to building AI agents", 웹 페이지 게시일 2026-01-15 (PDF판은 2025-04). https://openai.com/business/guides-and-resources/a-practical-guide-to-building-ai-agents/
- [S25] Model Context Protocol, "Schema Reference" 2025-11-25판, `ToolAnnotations`. https://modelcontextprotocol.io/specification/2025-11-25/schema
- [S26] LangChain, LangGraph 문서 "Interrupts". https://docs.langchain.com/oss/python/langgraph/interrupts
- [S27] OpenAI Agents SDK 문서, "Running agents". https://openai.github.io/openai-agents-python/running_agents/
- [S28] Microsoft AutoGen 문서, "Termination". https://microsoft.github.io/autogen/stable/user-guide/agentchat-user-guide/tutorial/termination.html
- [S29] Google, Gemini CLI 소스 `loopDetectionService.ts` (main 브랜치). https://raw.githubusercontent.com/google-gemini/gemini-cli/main/packages/core/src/services/loopDetectionService.ts
- [S30] Stripe API 문서, "Idempotent requests". https://docs.stripe.com/api/idempotent_requests
- [S31] Temporal 문서, "Activity Definition". https://docs.temporal.io/activity-definition
- [S32] HashiCorp, Terraform 문서 "terraform plan command". https://developer.hashicorp.com/terraform/cli/commands/plan
- [S33] microservices.io, "Pattern: Saga". https://microservices.io/patterns/data/saga.html
- [S34] Anthropic, Claude Code 문서 "Checkpointing". https://code.claude.com/docs/en/checkpointing
- [S35] Anthropic, "Demystifying evals for AI agents", 2026-01-09. https://www.anthropic.com/engineering/demystifying-evals-for-ai-agents
- [S36] Yao 외, "τ-bench: A Benchmark for Tool-Agent-User Interaction in Real-World Domains", arXiv, 2024-06-17. https://arxiv.org/abs/2406.12045
- [S37] Zhuge 외, "Agent-as-a-Judge: Evaluate Agents with Agents", arXiv, 2024-10-14. https://arxiv.org/abs/2410.10934
- [S38] Zheng 외, "Judging LLM-as-a-Judge with MT-Bench and Chatbot Arena", NeurIPS 2023, arXiv 2023-06-09. https://arxiv.org/abs/2306.05685
