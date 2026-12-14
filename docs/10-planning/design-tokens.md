# DuckDuck 디자인 토큰 (Design Tokens)

이 문서는 DuckDuck 화면이 쓰는 색, 글꼴, 간격, 모서리, 그림자, 움직임, 소리 값을 정한다. 대표 색은 따뜻하고 진한 오렌지다(R-15). 화면을 어떻게 쓰는지는 `ux-concept.md`가 정하고, 이 문서는 그 화면이 쓰는 값만 정한다.

- 작성: T-004 (worker-ux)
- 상태: 초안. Phase 1 결과를 보고 orchestrator가 확정한다.
- 관련 문서: `docs/10-planning/ux-concept.md`

---

## 1. 이 문서를 읽는 법

토큰은 두 층으로 나눈다.

- **기본 토큰**은 값 그 자체다. `color.primary.500`처럼 팔레트와 단계로 이름을 짓는다.
- **역할 토큰**은 화면에서 맡는 일이다. `color.text.default`처럼 쓰임으로 이름을 짓는다. 밝은 테마와 어두운 테마는 같은 역할 토큰에 다른 기본 토큰을 연결한다.
- 화면과 부품은 역할 토큰만 쓴다. 기본 토큰을 화면에 바로 쓰지 않는다. 테마를 바꿀 때 고칠 곳을 한 군데로 모으려는 것이다.

명암비는 아래 원칙으로 계산했다.

- 공식은 WCAG 2.2의 상대 휘도와 명암비 정의를 따른다. 자세한 방법은 11장에 있다.
- 계산은 8비트로 반올림한 최종 hex 값으로 했다. 반올림 전 값으로 계산하지 않았다.
- 판정 기준은 WCAG 2.2 1.4.3(AA)이다. 본문 글자는 4.5:1, 큰 글자는 3:1 이상이어야 한다. 큰 글자는 18pt(약 24px) 이상이거나 14pt(약 18.7px) 이상의 굵은 글자다.
- 글자가 아닌 요소는 WCAG 2.2 1.4.11(AA)을 따라 맞닿은 색과 3:1 이상이어야 한다. 입력칸 테두리, 초점 표시, 상태 아이콘이 여기에 든다.

**규칙: 4장 명암비 표에 없는 글자색과 배경색 조합은 쓰지 않는다.** 새 조합이 필요하면 먼저 계산해서 표에 더한 뒤 쓴다. 표에 있는 조합은 모두 본문 기준(4.5:1)을 넘는다. 따라서 큰 글자 예외에 기대는 조합은 없다.

---

## 2. 토큰 이름 규칙

### 형식

`<분류>.<묶음>.<이름>[.<상태>]`

- 영어 소문자로 쓰고 단계 사이는 점(`.`)으로 나눈다.
- 한 단계 안에 낱말이 둘 이상이면 낙타 표기로 붙인다. 예: `bgSubtle`, `onSolid`, `dropTarget`.
- 숫자 단계는 밝을수록 작다. `50`이 가장 밝고 `950`이 가장 어둡다. `color.neutral.0`은 흰색이다.
- 상태가 있는 토큰은 상태를 마지막 단계에 둔다. 상태가 하나라도 있으면 기본 상태도 `default`로 이름을 붙인다. 예: `color.action.primary.bg.default`, `color.action.primary.bg.hover`.
- 기본 팔레트는 색 이름이 아니라 쓰임으로 짓는다. `orange`가 아니라 `primary`다. 대표 색을 바꿔도 이름을 고치지 않으려는 것이다.
- 제품 이름, 회사 이름, 상표 이름을 토큰 이름에 넣지 않는다.
- 이 문서의 표에서는 앞의 `color.`를 생략하기도 한다. 예를 들어 `text.default`는 `color.text.default`다.

### 분류

| 분류 | 담는 것 | 예 |
|---|---|---|
| `color` | 색 | `color.primary.500`, `color.text.default` |
| `font` | 글꼴 종류와 굵기 | `font.family.sans`, `font.weight.bold` |
| `typography` | 글자 크기, 줄 간격, 굵기를 묶은 글자 양식 | `typography.body` |
| `space` | 간격 | `space.4` |
| `radius` | 모서리 둥글기 | `radius.md` |
| `shadow` | 그림자 | `shadow.md` |
| `motion` | 움직임 시간과 곡선 | `motion.duration.normal`, `motion.easing.standard` |
| `size` | 누르는 영역, 아이콘, 테두리 두께 | `size.target.min` |
| `sound` | 알림음 | `sound.notify.duckduck` |
| `haptic` | 진동 | `haptic.notify.normal`, `haptic.notify.urgent` |

---

## 3. 색

### 대표 오렌지 (`color.primary`)

대표 색은 `color.primary.500` = `#EE6600`이다. 따뜻하고 진한 오렌지다.

- 단계는 OKLCH 색 공간에서 밝기를 고르게 나눠 만들었다. OKLCH는 사람이 느끼는 밝기에 맞춘 색 공간이다.
- 밝은 단계로 갈수록 색상각을 노란 쪽으로 조금씩 옮겼다. 연한 오렌지가 분홍빛으로 보이지 않게 하려는 것이다.
- 어두운 단계로 갈수록 색상각을 붉은 쪽으로 옮겼다. 진한 단계가 흙빛으로 탁해지지 않게 하려는 것이다.
- 화면에 표시할 수 없는 채도는 표시할 수 있는 만큼 줄였다. 표의 C 값은 줄인 뒤의 값이다.

**오렌지 위 글자 규칙**

- `primary.50`~`primary.600` 위에는 어두운 글자(`neutral.950`)를 쓴다.
- `primary.700`~`primary.950` 위에는 흰 글자를 쓴다.
- `primary.500` 위에 흰 글자를 쓰지 않는다. 명암비가 3.21:1이라 본문 기준에 못 미친다.

| 토큰 | 값 | OKLCH (L, C, h) | 흰 글자 | 판정 | `neutral.950` 글자 | 판정 |
|---|---|---|---|---|---|---|
| `color.primary.50` | `#FFF5EC` | 0.975, 0.016, 62 | 1.08 | 실패 | 16.71 | 본문 통과 |
| `color.primary.100` | `#FFE8D6` | 0.945, 0.034, 60 | 1.18 | 실패 | 15.21 | 본문 통과 |
| `color.primary.200` | `#FFD2B2` | 0.895, 0.066, 57 | 1.39 | 실패 | 12.94 | 본문 통과 |
| `color.primary.300` | `#FFB687` | 0.835, 0.105, 54 | 1.71 | 실패 | 10.52 | 본문 통과 |
| `color.primary.400` | `#FF924D` | 0.765, 0.155, 51 | 2.22 | 실패 | 8.11 | 본문 통과 |
| `color.primary.500` | `#EE6600` | 0.670, 0.188, 46 | 3.21 | 큰 글자만 | 5.60 | 본문 통과 |
| `color.primary.600` | `#DE5600` | 0.625, 0.185, 43 | 3.86 | 큰 글자만 | 4.65 | 본문 통과 |
| `color.primary.700` | `#B84006` | 0.535, 0.165, 40 | 5.56 | 본문 통과 | 3.23 | 큰 글자만 |
| `color.primary.800` | `#923312` | 0.455, 0.135, 38 | 7.76 | 본문 통과 | 2.32 | 실패 |
| `color.primary.900` | `#6E2712` | 0.375, 0.105, 37 | 10.70 | 본문 통과 | 1.68 | 실패 |
| `color.primary.950` | `#48190D` | 0.285, 0.075, 36 | 14.78 | 본문 통과 | 1.22 | 실패 |

### 중립 회색 (`color.neutral`)

오렌지 쪽으로 아주 조금 기운 따뜻한 회색이다. 차가운 회색을 쓰면 오렌지와 나란히 놓였을 때 푸르스름하게 떠 보인다. `neutral.0`은 순수한 흰색이다.

| 토큰 | 값 | OKLCH (L, C, h) | 흰 글자 | 판정 | `neutral.950` 글자 | 판정 |
|---|---|---|---|---|---|---|
| `color.neutral.0` | `#FFFFFF` | 1.000, 0.000, 0 | 1.00 | 실패 | 17.98 | 본문 통과 |
| `color.neutral.50` | `#FCFAF8` | 0.985, 0.003, 60 | 1.04 | 실패 | 17.27 | 본문 통과 |
| `color.neutral.100` | `#F5F2EF` | 0.962, 0.005, 60 | 1.12 | 실패 | 16.12 | 본문 통과 |
| `color.neutral.200` | `#EAE5E2` | 0.925, 0.007, 60 | 1.25 | 실패 | 14.39 | 본문 통과 |
| `color.neutral.300` | `#D9D3CE` | 0.870, 0.009, 60 | 1.48 | 실패 | 12.12 | 본문 통과 |
| `color.neutral.400` | `#B0A9A4` | 0.740, 0.011, 60 | 2.32 | 실패 | 7.75 | 본문 통과 |
| `color.neutral.500` | `#8C857F` | 0.620, 0.012, 60 | 3.64 | 큰 글자만 | 4.95 | 본문 통과 |
| `color.neutral.600` | `#6E6762` | 0.520, 0.012, 60 | 5.56 | 본문 통과 | 3.24 | 큰 글자만 |
| `color.neutral.700` | `#58514C` | 0.440, 0.012, 60 | 7.79 | 본문 통과 | 2.31 | 실패 |
| `color.neutral.800` | `#3F3935` | 0.350, 0.011, 60 | 11.36 | 본문 통과 | 1.58 | 실패 |
| `color.neutral.900` | `#2A2522` | 0.270, 0.010, 60 | 15.15 | 본문 통과 | 1.19 | 실패 |
| `color.neutral.950` | `#1A1613` | 0.205, 0.009, 60 | 17.98 | 본문 통과 | 1.00 | 실패 |

### 의미 색 (`color.success`, `color.warning`, `color.danger`, `color.info`)

| 팔레트 | 뜻 | 색상각(OKLCH h) | 고른 이유 |
|---|---|---|---|
| `success` | 성공, 완료 | 150 | 초록이다. 오렌지와 색상각이 멀다. |
| `warning` | 주의, 확인이 필요함 | 85→65 | 노란빛 호박색이다. 대표 오렌지(46)와 헷갈리지 않게 노란 쪽으로 멀리 뗐다. |
| `danger` | 실패, 되돌릴 수 없는 일 | 25 | 붉은색이다. 대표 오렌지보다 붉은 쪽에 둔다. |
| `info` | 정보, 진행 중 | 255 | 파랑이다. 오렌지와 반대편 색이다. |

오렌지, 호박색, 빨강은 색각 이상이 있는 사람에게 비슷하게 보일 수 있다. 그래서 상태는 색만으로 알리지 않는다. 언제나 아이콘 모양과 글자를 함께 쓴다(WCAG 2.2 1.4.1, `ux-concept.md` UX-P-09).

**성공 (`color.success`)**

| 토큰 | 값 | OKLCH (L, C, h) | 흰 글자 | 판정 | `neutral.950` 글자 | 판정 |
|---|---|---|---|---|---|---|
| `color.success.50` | `#EEFBF0` | 0.975, 0.020, 150 | 1.07 | 실패 | 16.86 | 본문 통과 |
| `color.success.100` | `#D9F6DD` | 0.945, 0.045, 150 | 1.16 | 실패 | 15.56 | 본문 통과 |
| `color.success.200` | `#B7ECC1` | 0.895, 0.080, 150 | 1.33 | 실패 | 13.51 | 본문 통과 |
| `color.success.300` | `#8EDF9F` | 0.835, 0.120, 150 | 1.59 | 실패 | 11.31 | 본문 통과 |
| `color.success.400` | `#61CB7C` | 0.760, 0.150, 150 | 2.03 | 실패 | 8.85 | 본문 통과 |
| `color.success.500` | `#3BB360` | 0.680, 0.160, 150 | 2.69 | 실패 | 6.68 | 본문 통과 |
| `color.success.600` | `#25984D` | 0.600, 0.150, 150 | 3.70 | 큰 글자만 | 4.86 | 본문 통과 |
| `color.success.700` | `#1D7D3E` | 0.520, 0.130, 150 | 5.18 | 본문 통과 | 3.47 | 큰 글자만 |
| `color.success.800` | `#15632F` | 0.440, 0.110, 150 | 7.35 | 본문 통과 | 2.45 | 실패 |
| `color.success.900` | `#164C26` | 0.370, 0.085, 150 | 10.02 | 본문 통과 | 1.79 | 실패 |
| `color.success.950` | `#0F3118` | 0.280, 0.060, 150 | 14.26 | 본문 통과 | 1.26 | 실패 |

**주의 (`color.warning`)**

| 토큰 | 값 | OKLCH (L, C, h) | 흰 글자 | 판정 | `neutral.950` 글자 | 판정 |
|---|---|---|---|---|---|---|
| `color.warning.50` | `#FFF8E9` | 0.980, 0.021, 85 | 1.06 | 실패 | 17.00 | 본문 통과 |
| `color.warning.100` | `#FFEECD` | 0.955, 0.048, 85 | 1.14 | 실패 | 15.72 | 본문 통과 |
| `color.warning.200` | `#FFDF9C` | 0.915, 0.091, 85 | 1.29 | 실패 | 13.94 | 본문 통과 |
| `color.warning.300` | `#FDCB5B` | 0.865, 0.140, 85 | 1.51 | 실패 | 11.87 | 본문 통과 |
| `color.warning.400` | `#F1B707` | 0.810, 0.165, 85 | 1.82 | 실패 | 9.86 | 본문 통과 |
| `color.warning.500` | `#DEA700` | 0.760, 0.156, 85 | 2.18 | 실패 | 8.25 | 본문 통과 |
| `color.warning.600` | `#C58D00` | 0.680, 0.141, 80 | 2.92 | 실패 | 6.15 | 본문 통과 |
| `color.warning.700` | `#A06B00` | 0.570, 0.120, 75 | 4.57 | 본문 통과 | 3.94 | 큰 글자만 |
| `color.warning.800` | `#7E4F00` | 0.470, 0.102, 70 | 6.99 | 본문 통과 | 2.57 | 실패 |
| `color.warning.900` | `#633A04` | 0.390, 0.085, 65 | 9.82 | 본문 통과 | 1.83 | 실패 |
| `color.warning.950` | `#3F2404` | 0.290, 0.060, 65 | 14.33 | 본문 통과 | 1.25 | 실패 |

**위험 (`color.danger`)**

| 토큰 | 값 | OKLCH (L, C, h) | 흰 글자 | 판정 | `neutral.950` 글자 | 판정 |
|---|---|---|---|---|---|---|
| `color.danger.50` | `#FFF2F0` | 0.970, 0.015, 25 | 1.09 | 실패 | 16.45 | 본문 통과 |
| `color.danger.100` | `#FFE4E1` | 0.940, 0.030, 25 | 1.20 | 실패 | 14.93 | 본문 통과 |
| `color.danger.200` | `#FFCAC5` | 0.885, 0.061, 25 | 1.45 | 실패 | 12.42 | 본문 통과 |
| `color.danger.300` | `#FFA8A0` | 0.815, 0.104, 25 | 1.85 | 실패 | 9.73 | 본문 통과 |
| `color.danger.400` | `#FF7871` | 0.730, 0.166, 25 | 2.57 | 실패 | 7.00 | 본문 통과 |
| `color.danger.500` | `#F14949` | 0.645, 0.205, 25 | 3.63 | 큰 글자만 | 4.96 | 본문 통과 |
| `color.danger.600` | `#D92931` | 0.575, 0.210, 25 | 4.87 | 본문 통과 | 3.69 | 큰 글자만 |
| `color.danger.700` | `#B72028` | 0.505, 0.185, 25 | 6.46 | 본문 통과 | 2.78 | 실패 |
| `color.danger.800` | `#901E21` | 0.430, 0.150, 25 | 8.77 | 본문 통과 | 2.05 | 실패 |
| `color.danger.900` | `#6D1B1C` | 0.360, 0.115, 25 | 11.51 | 본문 통과 | 1.56 | 실패 |
| `color.danger.950` | `#461211` | 0.270, 0.080, 25 | 15.50 | 본문 통과 | 1.16 | 실패 |

**정보 (`color.info`)**

| 토큰 | 값 | OKLCH (L, C, h) | 흰 글자 | 판정 | `neutral.950` 글자 | 판정 |
|---|---|---|---|---|---|---|
| `color.info.50` | `#EFF6FF` | 0.970, 0.014, 255 | 1.09 | 실패 | 16.52 | 본문 통과 |
| `color.info.100` | `#DFEDFF` | 0.940, 0.029, 255 | 1.19 | 실패 | 15.15 | 본문 통과 |
| `color.info.200` | `#C3DDFF` | 0.890, 0.054, 255 | 1.39 | 실패 | 12.93 | 본문 통과 |
| `color.info.300` | `#9CC7FF` | 0.820, 0.092, 255 | 1.75 | 실패 | 10.30 | 본문 통과 |
| `color.info.400` | `#6DAAF8` | 0.730, 0.130, 255 | 2.40 | 실패 | 7.50 | 본문 통과 |
| `color.info.500` | `#488FE6` | 0.645, 0.150, 255 | 3.31 | 큰 글자만 | 5.43 | 본문 통과 |
| `color.info.600` | `#2E76CB` | 0.565, 0.150, 255 | 4.60 | 본문 통과 | 3.91 | 큰 글자만 |
| `color.info.700` | `#2160AB` | 0.490, 0.135, 255 | 6.31 | 본문 통과 | 2.85 | 실패 |
| `color.info.800` | `#1A4A84` | 0.410, 0.110, 255 | 8.91 | 본문 통과 | 2.02 | 실패 |
| `color.info.900` | `#153863` | 0.340, 0.085, 255 | 11.81 | 본문 통과 | 1.52 | 실패 |
| `color.info.950` | `#0E2440` | 0.260, 0.060, 255 | 15.61 | 본문 통과 | 1.15 | 실패 |

### 테마별 역할 토큰

밝은 테마와 어두운 테마는 같은 역할 토큰을 쓰고, 연결하는 기본 토큰만 다르다. 사용자는 설정에서 밝게, 어둡게, 기기 설정 따름 가운데 하나를 고른다. 기본값은 기기 설정 따름이다.

**바탕과 글자**

| 역할 토큰 | 쓰는 곳 | 밝은 테마 | 어두운 테마 |
|---|---|---|---|
| `bg.canvas` | 화면 전체 바탕 | `neutral.50` | `neutral.950` |
| `bg.surface` | 카드, 패널 바탕 | `neutral.0` | `neutral.900` |
| `bg.raised` | 대화상자, 펼친 목록, 끌고 있는 블록 | `neutral.0` | `neutral.800` |
| `bg.sunken` | 블록을 꽂는 자리, 입력칸 안쪽 | `neutral.100` | `neutral.950` |
| `bg.selected` | 고른 항목, 지금 보는 메뉴 | `primary.50` | `primary.950` |
| `text.default` | 본문, 제목 | `neutral.900` | `neutral.50` |
| `text.secondary` | 보조 설명, 시각 | `neutral.700` | `neutral.300` |
| `text.placeholder` | 입력칸 안내 문구 | `neutral.600` | `neutral.400` |
| `text.link` | 링크 | `primary.700` | `primary.300` |
| `text.disabled` | 누를 수 없는 항목 | `neutral.400` | `neutral.600` |

밝은 테마의 `bg.raised`는 `bg.surface`와 값이 같다. 밝은 테마에서는 그림자로 높이를 보이고, 어두운 테마에서는 바탕을 한 단계 밝혀 높이를 보인다. 어두운 테마에서는 그림자가 잘 보이지 않기 때문이다.

**테두리**

| 역할 토큰 | 쓰는 곳 | 밝은 테마 | 어두운 테마 |
|---|---|---|---|
| `border.default` | 구분선, 카드 가장자리 (장식) | `neutral.200` | `neutral.800` |
| `border.input` | 입력칸, 토글, 선택 상자의 테두리 | `neutral.500` | `neutral.500` |
| `border.focus` | 키보드 초점 표시 | `primary.700` | `primary.300` |
| `border.dropTarget` | 블록을 꽂을 수 있는 자리 (점선) | `primary.600` | `primary.400` |

`border.default`는 꾸밈용이다. 부품을 알아보는 데 꼭 필요한 선이 아니므로 3:1 기준을 두지 않는다. 입력칸처럼 테두리로 부품을 알아봐야 하는 곳에는 `border.input`을 쓴다.

**누르는 것 (버튼)**

| 역할 토큰 | 밝은 테마 | 어두운 테마 |
|---|---|---|
| `action.primary.bg.default` | `primary.500` | `primary.500` |
| `action.primary.bg.hover` | `primary.400` | `primary.400` |
| `action.primary.bg.pressed` | `primary.600` | `primary.600` |
| `action.primary.text` | `neutral.950` | `neutral.950` |
| `action.secondary.bg.default` | `neutral.0` | `neutral.800` |
| `action.secondary.bg.hover` | `neutral.100` | `neutral.700` |
| `action.secondary.text` | `neutral.900` | `neutral.50` |
| `action.secondary.border` | `neutral.500` | `neutral.500` |
| `action.danger.bg.default` | `danger.600` | `danger.600` |
| `action.danger.bg.hover` | `danger.700` | `danger.700` |
| `action.danger.text` | `neutral.0` | `neutral.0` |

주 버튼은 두 테마 모두 대표 오렌지 500에 어두운 글자를 쓴다. 마우스를 올리면 한 단계 밝아지고(400), 누르면 한 단계 진해진다(600). 세 상태 모두 어두운 글자와 4.5:1을 넘는다.

**상태**

상태 묶음은 여섯 개다. `neutral`과 `attention`은 실행 기록의 "대기"와 "승인 대기"를 나타내려고 더했다(`ux-concept.md` 4장).

| 상태 묶음 | 뜻 | 밝은 테마 (text / bgSubtle / icon / bgSolid + onSolid) | 어두운 테마 (text / bgSubtle / icon / bgSolid + onSolid) |
|---|---|---|---|
| `status.neutral` | 대기, 하지 않음 | `neutral.700` / `neutral.100` / `neutral.500` / `neutral.700` + `neutral.0` | `neutral.300` / `neutral.800` / `neutral.400` / `neutral.700` + `neutral.0` |
| `status.attention` | 사람이 할 일 (승인 대기, 알림 수) | `primary.700` / `primary.50` / `primary.600` / `primary.500` + `neutral.950` | `primary.300` / `primary.950` / `primary.400` / `primary.500` + `neutral.950` |
| `status.success` | 완료 | `success.700` / `success.50` / `success.600` / `success.700` + `neutral.0` | `success.300` / `success.950` / `success.400` / `success.700` + `neutral.0` |
| `status.warning` | 차단됨, 주의 | `warning.800` / `warning.50` / `warning.700` / `warning.400` + `neutral.950` | `warning.300` / `warning.950` / `warning.400` / `warning.400` + `neutral.950` |
| `status.danger` | 실패, 되돌릴 수 없는 일 | `danger.700` / `danger.50` / `danger.600` / `danger.600` + `neutral.0` | `danger.300` / `danger.950` / `danger.400` / `danger.600` + `neutral.0` |
| `status.info` | 실행 중, 정보 | `info.700` / `info.50` / `info.600` / `info.700` + `neutral.0` | `info.300` / `info.950` / `info.400` / `info.700` + `neutral.0` |

상태 글자(`status.*.text`)는 자기 `bgSubtle`, `bg.canvas`, `bg.surface` 위에만 쓴다. 다른 바탕 위에 쓰려면 먼저 계산해서 4장 표에 더한다.

---

## 4. 명암비 표

각 행은 실제로 함께 쓰는 글자색과 배경색 한 쌍이다. 판정은 본문 통과(4.5:1 이상), 큰 글자만(3:1 이상 4.5:1 미만), 실패(3:1 미만)로 적는다. `text.disabled`는 누를 수 없는 부품의 글자라서 WCAG 2.2 1.4.3의 예외다. 값은 참고로 계산해 두었다.

### 밝은 테마: 글자와 배경

| 글자 (역할) | 배경 (역할) | 글자 값 | 배경 값 | 명암비 | 판정 |
|---|---|---|---|---|---|
| `text.default` | `bg.canvas` | `neutral.900` #2A2522 | `neutral.50` #FCFAF8 | 14.55 | 본문 통과 |
| `text.default` | `bg.surface` | `neutral.900` #2A2522 | `neutral.0` #FFFFFF | 15.15 | 본문 통과 |
| `text.default` | `bg.sunken` | `neutral.900` #2A2522 | `neutral.100` #F5F2EF | 13.58 | 본문 통과 |
| `text.default` | `bg.selected` | `neutral.900` #2A2522 | `primary.50` #FFF5EC | 14.08 | 본문 통과 |
| `text.secondary` | `bg.canvas` | `neutral.700` #58514C | `neutral.50` #FCFAF8 | 7.48 | 본문 통과 |
| `text.secondary` | `bg.surface` | `neutral.700` #58514C | `neutral.0` #FFFFFF | 7.79 | 본문 통과 |
| `text.secondary` | `bg.sunken` | `neutral.700` #58514C | `neutral.100` #F5F2EF | 6.98 | 본문 통과 |
| `text.secondary` | `bg.selected` | `neutral.700` #58514C | `primary.50` #FFF5EC | 7.24 | 본문 통과 |
| `text.placeholder` | `bg.canvas` | `neutral.600` #6E6762 | `neutral.50` #FCFAF8 | 5.34 | 본문 통과 |
| `text.placeholder` | `bg.surface` | `neutral.600` #6E6762 | `neutral.0` #FFFFFF | 5.56 | 본문 통과 |
| `text.placeholder` | `bg.sunken` | `neutral.600` #6E6762 | `neutral.100` #F5F2EF | 4.98 | 본문 통과 |
| `text.placeholder` | `bg.selected` | `neutral.600` #6E6762 | `primary.50` #FFF5EC | 5.17 | 본문 통과 |
| `text.link` | `bg.canvas` | `primary.700` #B84006 | `neutral.50` #FCFAF8 | 5.34 | 본문 통과 |
| `text.link` | `bg.surface` | `primary.700` #B84006 | `neutral.0` #FFFFFF | 5.56 | 본문 통과 |
| `text.link` | `bg.sunken` | `primary.700` #B84006 | `neutral.100` #F5F2EF | 4.99 | 본문 통과 |
| `text.link` | `bg.selected` | `primary.700` #B84006 | `primary.50` #FFF5EC | 5.17 | 본문 통과 |
| `text.disabled` | `bg.canvas` | `neutral.400` #B0A9A4 | `neutral.50` #FCFAF8 | 2.23 | 예외(비활성) |
| `text.disabled` | `bg.surface` | `neutral.400` #B0A9A4 | `neutral.0` #FFFFFF | 2.32 | 예외(비활성) |
| `text.disabled` | `bg.sunken` | `neutral.400` #B0A9A4 | `neutral.100` #F5F2EF | 2.08 | 예외(비활성) |
| `text.disabled` | `bg.selected` | `neutral.400` #B0A9A4 | `primary.50` #FFF5EC | 2.16 | 예외(비활성) |
| `action.primary.text` | `action.primary.bg.default` | `neutral.950` #1A1613 | `primary.500` #EE6600 | 5.60 | 본문 통과 |
| `action.primary.text` | `action.primary.bg.hover` | `neutral.950` #1A1613 | `primary.400` #FF924D | 8.11 | 본문 통과 |
| `action.primary.text` | `action.primary.bg.pressed` | `neutral.950` #1A1613 | `primary.600` #DE5600 | 4.65 | 본문 통과 |
| `action.secondary.text` | `action.secondary.bg.default` | `neutral.900` #2A2522 | `neutral.0` #FFFFFF | 15.15 | 본문 통과 |
| `action.secondary.text` | `action.secondary.bg.hover` | `neutral.900` #2A2522 | `neutral.100` #F5F2EF | 13.58 | 본문 통과 |
| `action.danger.text` | `action.danger.bg.default` | `neutral.0` #FFFFFF | `danger.600` #D92931 | 4.87 | 본문 통과 |
| `action.danger.text` | `action.danger.bg.hover` | `neutral.0` #FFFFFF | `danger.700` #B72028 | 6.46 | 본문 통과 |
| `status.neutral.text` | `status.neutral.bgSubtle` | `neutral.700` #58514C | `neutral.100` #F5F2EF | 6.98 | 본문 통과 |
| `status.neutral.text` | `bg.canvas` | `neutral.700` #58514C | `neutral.50` #FCFAF8 | 7.48 | 본문 통과 |
| `status.neutral.text` | `bg.surface` | `neutral.700` #58514C | `neutral.0` #FFFFFF | 7.79 | 본문 통과 |
| `status.neutral.onSolid` | `status.neutral.bgSolid` | `neutral.0` #FFFFFF | `neutral.700` #58514C | 7.79 | 본문 통과 |
| `status.attention.text` | `status.attention.bgSubtle` | `primary.700` #B84006 | `primary.50` #FFF5EC | 5.17 | 본문 통과 |
| `status.attention.text` | `bg.canvas` | `primary.700` #B84006 | `neutral.50` #FCFAF8 | 5.34 | 본문 통과 |
| `status.attention.text` | `bg.surface` | `primary.700` #B84006 | `neutral.0` #FFFFFF | 5.56 | 본문 통과 |
| `status.attention.onSolid` | `status.attention.bgSolid` | `neutral.950` #1A1613 | `primary.500` #EE6600 | 5.60 | 본문 통과 |
| `status.success.text` | `status.success.bgSubtle` | `success.700` #1D7D3E | `success.50` #EEFBF0 | 4.86 | 본문 통과 |
| `status.success.text` | `bg.canvas` | `success.700` #1D7D3E | `neutral.50` #FCFAF8 | 4.97 | 본문 통과 |
| `status.success.text` | `bg.surface` | `success.700` #1D7D3E | `neutral.0` #FFFFFF | 5.18 | 본문 통과 |
| `status.success.onSolid` | `status.success.bgSolid` | `neutral.0` #FFFFFF | `success.700` #1D7D3E | 5.18 | 본문 통과 |
| `status.warning.text` | `status.warning.bgSubtle` | `warning.800` #7E4F00 | `warning.50` #FFF8E9 | 6.61 | 본문 통과 |
| `status.warning.text` | `bg.canvas` | `warning.800` #7E4F00 | `neutral.50` #FCFAF8 | 6.71 | 본문 통과 |
| `status.warning.text` | `bg.surface` | `warning.800` #7E4F00 | `neutral.0` #FFFFFF | 6.99 | 본문 통과 |
| `status.warning.onSolid` | `status.warning.bgSolid` | `neutral.950` #1A1613 | `warning.400` #F1B707 | 9.86 | 본문 통과 |
| `status.danger.text` | `status.danger.bgSubtle` | `danger.700` #B72028 | `danger.50` #FFF2F0 | 5.91 | 본문 통과 |
| `status.danger.text` | `bg.canvas` | `danger.700` #B72028 | `neutral.50` #FCFAF8 | 6.20 | 본문 통과 |
| `status.danger.text` | `bg.surface` | `danger.700` #B72028 | `neutral.0` #FFFFFF | 6.46 | 본문 통과 |
| `status.danger.onSolid` | `status.danger.bgSolid` | `neutral.0` #FFFFFF | `danger.600` #D92931 | 4.87 | 본문 통과 |
| `status.info.text` | `status.info.bgSubtle` | `info.700` #2160AB | `info.50` #EFF6FF | 5.80 | 본문 통과 |
| `status.info.text` | `bg.canvas` | `info.700` #2160AB | `neutral.50` #FCFAF8 | 6.06 | 본문 통과 |
| `status.info.text` | `bg.surface` | `info.700` #2160AB | `neutral.0` #FFFFFF | 6.31 | 본문 통과 |
| `status.info.onSolid` | `status.info.bgSolid` | `neutral.0` #FFFFFF | `info.700` #2160AB | 6.31 | 본문 통과 |

### 어두운 테마: 글자와 배경

| 글자 (역할) | 배경 (역할) | 글자 값 | 배경 값 | 명암비 | 판정 |
|---|---|---|---|---|---|
| `text.default` | `bg.canvas` | `neutral.50` #FCFAF8 | `neutral.950` #1A1613 | 17.27 | 본문 통과 |
| `text.default` | `bg.surface` | `neutral.50` #FCFAF8 | `neutral.900` #2A2522 | 14.55 | 본문 통과 |
| `text.default` | `bg.raised` | `neutral.50` #FCFAF8 | `neutral.800` #3F3935 | 10.91 | 본문 통과 |
| `text.default` | `bg.selected` | `neutral.50` #FCFAF8 | `primary.950` #48190D | 14.20 | 본문 통과 |
| `text.secondary` | `bg.canvas` | `neutral.300` #D9D3CE | `neutral.950` #1A1613 | 12.12 | 본문 통과 |
| `text.secondary` | `bg.surface` | `neutral.300` #D9D3CE | `neutral.900` #2A2522 | 10.21 | 본문 통과 |
| `text.secondary` | `bg.raised` | `neutral.300` #D9D3CE | `neutral.800` #3F3935 | 7.66 | 본문 통과 |
| `text.secondary` | `bg.selected` | `neutral.300` #D9D3CE | `primary.950` #48190D | 9.97 | 본문 통과 |
| `text.placeholder` | `bg.canvas` | `neutral.400` #B0A9A4 | `neutral.950` #1A1613 | 7.75 | 본문 통과 |
| `text.placeholder` | `bg.surface` | `neutral.400` #B0A9A4 | `neutral.900` #2A2522 | 6.53 | 본문 통과 |
| `text.placeholder` | `bg.raised` | `neutral.400` #B0A9A4 | `neutral.800` #3F3935 | 4.90 | 본문 통과 |
| `text.placeholder` | `bg.selected` | `neutral.400` #B0A9A4 | `primary.950` #48190D | 6.38 | 본문 통과 |
| `text.link` | `bg.canvas` | `primary.300` #FFB687 | `neutral.950` #1A1613 | 10.52 | 본문 통과 |
| `text.link` | `bg.surface` | `primary.300` #FFB687 | `neutral.900` #2A2522 | 8.87 | 본문 통과 |
| `text.link` | `bg.raised` | `primary.300` #FFB687 | `neutral.800` #3F3935 | 6.65 | 본문 통과 |
| `text.link` | `bg.selected` | `primary.300` #FFB687 | `primary.950` #48190D | 8.65 | 본문 통과 |
| `text.disabled` | `bg.canvas` | `neutral.600` #6E6762 | `neutral.950` #1A1613 | 3.24 | 예외(비활성) |
| `text.disabled` | `bg.surface` | `neutral.600` #6E6762 | `neutral.900` #2A2522 | 2.73 | 예외(비활성) |
| `text.disabled` | `bg.raised` | `neutral.600` #6E6762 | `neutral.800` #3F3935 | 2.05 | 예외(비활성) |
| `text.disabled` | `bg.selected` | `neutral.600` #6E6762 | `primary.950` #48190D | 2.66 | 예외(비활성) |
| `action.primary.text` | `action.primary.bg.default` | `neutral.950` #1A1613 | `primary.500` #EE6600 | 5.60 | 본문 통과 |
| `action.primary.text` | `action.primary.bg.hover` | `neutral.950` #1A1613 | `primary.400` #FF924D | 8.11 | 본문 통과 |
| `action.primary.text` | `action.primary.bg.pressed` | `neutral.950` #1A1613 | `primary.600` #DE5600 | 4.65 | 본문 통과 |
| `action.secondary.text` | `action.secondary.bg.default` | `neutral.50` #FCFAF8 | `neutral.800` #3F3935 | 10.91 | 본문 통과 |
| `action.secondary.text` | `action.secondary.bg.hover` | `neutral.50` #FCFAF8 | `neutral.700` #58514C | 7.48 | 본문 통과 |
| `action.danger.text` | `action.danger.bg.default` | `neutral.0` #FFFFFF | `danger.600` #D92931 | 4.87 | 본문 통과 |
| `action.danger.text` | `action.danger.bg.hover` | `neutral.0` #FFFFFF | `danger.700` #B72028 | 6.46 | 본문 통과 |
| `status.neutral.text` | `status.neutral.bgSubtle` | `neutral.300` #D9D3CE | `neutral.800` #3F3935 | 7.66 | 본문 통과 |
| `status.neutral.text` | `bg.canvas` | `neutral.300` #D9D3CE | `neutral.950` #1A1613 | 12.12 | 본문 통과 |
| `status.neutral.text` | `bg.surface` | `neutral.300` #D9D3CE | `neutral.900` #2A2522 | 10.21 | 본문 통과 |
| `status.neutral.onSolid` | `status.neutral.bgSolid` | `neutral.0` #FFFFFF | `neutral.700` #58514C | 7.79 | 본문 통과 |
| `status.attention.text` | `status.attention.bgSubtle` | `primary.300` #FFB687 | `primary.950` #48190D | 8.65 | 본문 통과 |
| `status.attention.text` | `bg.canvas` | `primary.300` #FFB687 | `neutral.950` #1A1613 | 10.52 | 본문 통과 |
| `status.attention.text` | `bg.surface` | `primary.300` #FFB687 | `neutral.900` #2A2522 | 8.87 | 본문 통과 |
| `status.attention.onSolid` | `status.attention.bgSolid` | `neutral.950` #1A1613 | `primary.500` #EE6600 | 5.60 | 본문 통과 |
| `status.success.text` | `status.success.bgSubtle` | `success.300` #8EDF9F | `success.950` #0F3118 | 8.97 | 본문 통과 |
| `status.success.text` | `bg.canvas` | `success.300` #8EDF9F | `neutral.950` #1A1613 | 11.31 | 본문 통과 |
| `status.success.text` | `bg.surface` | `success.300` #8EDF9F | `neutral.900` #2A2522 | 9.53 | 본문 통과 |
| `status.success.onSolid` | `status.success.bgSolid` | `neutral.0` #FFFFFF | `success.700` #1D7D3E | 5.18 | 본문 통과 |
| `status.warning.text` | `status.warning.bgSubtle` | `warning.300` #FDCB5B | `warning.950` #3F2404 | 9.46 | 본문 통과 |
| `status.warning.text` | `bg.canvas` | `warning.300` #FDCB5B | `neutral.950` #1A1613 | 11.87 | 본문 통과 |
| `status.warning.text` | `bg.surface` | `warning.300` #FDCB5B | `neutral.900` #2A2522 | 10.01 | 본문 통과 |
| `status.warning.onSolid` | `status.warning.bgSolid` | `neutral.950` #1A1613 | `warning.400` #F1B707 | 9.86 | 본문 통과 |
| `status.danger.text` | `status.danger.bgSubtle` | `danger.300` #FFA8A0 | `danger.950` #461211 | 8.38 | 본문 통과 |
| `status.danger.text` | `bg.canvas` | `danger.300` #FFA8A0 | `neutral.950` #1A1613 | 9.73 | 본문 통과 |
| `status.danger.text` | `bg.surface` | `danger.300` #FFA8A0 | `neutral.900` #2A2522 | 8.20 | 본문 통과 |
| `status.danger.onSolid` | `status.danger.bgSolid` | `neutral.0` #FFFFFF | `danger.600` #D92931 | 4.87 | 본문 통과 |
| `status.info.text` | `status.info.bgSubtle` | `info.300` #9CC7FF | `info.950` #0E2440 | 8.94 | 본문 통과 |
| `status.info.text` | `bg.canvas` | `info.300` #9CC7FF | `neutral.950` #1A1613 | 10.30 | 본문 통과 |
| `status.info.text` | `bg.surface` | `info.300` #9CC7FF | `neutral.900` #2A2522 | 8.68 | 본문 통과 |
| `status.info.onSolid` | `status.info.bgSolid` | `neutral.0` #FFFFFF | `info.700` #2160AB | 6.31 | 본문 통과 |

### 밝은 테마: 글자가 아닌 요소 (3:1)

| 요소 (역할) | 맞닿은 배경 (역할) | 요소 값 | 배경 값 | 명암비 | 판정 (3:1) |
|---|---|---|---|---|---|
| `border.input` | `bg.canvas` | `neutral.500` #8C857F | `neutral.50` #FCFAF8 | 3.49 | 통과 |
| `border.focus` | `bg.canvas` | `primary.700` #B84006 | `neutral.50` #FCFAF8 | 5.34 | 통과 |
| `border.dropTarget` | `bg.canvas` | `primary.600` #DE5600 | `neutral.50` #FCFAF8 | 3.71 | 통과 |
| `status.neutral.icon` | `bg.canvas` | `neutral.500` #8C857F | `neutral.50` #FCFAF8 | 3.49 | 통과 |
| `status.attention.icon` | `bg.canvas` | `primary.600` #DE5600 | `neutral.50` #FCFAF8 | 3.71 | 통과 |
| `status.success.icon` | `bg.canvas` | `success.600` #25984D | `neutral.50` #FCFAF8 | 3.55 | 통과 |
| `status.warning.icon` | `bg.canvas` | `warning.700` #A06B00 | `neutral.50` #FCFAF8 | 4.39 | 통과 |
| `status.danger.icon` | `bg.canvas` | `danger.600` #D92931 | `neutral.50` #FCFAF8 | 4.68 | 통과 |
| `status.info.icon` | `bg.canvas` | `info.600` #2E76CB | `neutral.50` #FCFAF8 | 4.41 | 통과 |
| `border.input` | `bg.surface` | `neutral.500` #8C857F | `neutral.0` #FFFFFF | 3.64 | 통과 |
| `border.focus` | `bg.surface` | `primary.700` #B84006 | `neutral.0` #FFFFFF | 5.56 | 통과 |
| `border.dropTarget` | `bg.surface` | `primary.600` #DE5600 | `neutral.0` #FFFFFF | 3.86 | 통과 |
| `status.neutral.icon` | `bg.surface` | `neutral.500` #8C857F | `neutral.0` #FFFFFF | 3.64 | 통과 |
| `status.attention.icon` | `bg.surface` | `primary.600` #DE5600 | `neutral.0` #FFFFFF | 3.86 | 통과 |
| `status.success.icon` | `bg.surface` | `success.600` #25984D | `neutral.0` #FFFFFF | 3.70 | 통과 |
| `status.warning.icon` | `bg.surface` | `warning.700` #A06B00 | `neutral.0` #FFFFFF | 4.57 | 통과 |
| `status.danger.icon` | `bg.surface` | `danger.600` #D92931 | `neutral.0` #FFFFFF | 4.87 | 통과 |
| `status.info.icon` | `bg.surface` | `info.600` #2E76CB | `neutral.0` #FFFFFF | 4.60 | 통과 |

### 어두운 테마: 글자가 아닌 요소 (3:1)

| 요소 (역할) | 맞닿은 배경 (역할) | 요소 값 | 배경 값 | 명암비 | 판정 (3:1) |
|---|---|---|---|---|---|
| `border.input` | `bg.canvas` | `neutral.500` #8C857F | `neutral.950` #1A1613 | 4.95 | 통과 |
| `border.focus` | `bg.canvas` | `primary.300` #FFB687 | `neutral.950` #1A1613 | 10.52 | 통과 |
| `border.dropTarget` | `bg.canvas` | `primary.400` #FF924D | `neutral.950` #1A1613 | 8.11 | 통과 |
| `status.neutral.icon` | `bg.canvas` | `neutral.400` #B0A9A4 | `neutral.950` #1A1613 | 7.75 | 통과 |
| `status.attention.icon` | `bg.canvas` | `primary.400` #FF924D | `neutral.950` #1A1613 | 8.11 | 통과 |
| `status.success.icon` | `bg.canvas` | `success.400` #61CB7C | `neutral.950` #1A1613 | 8.85 | 통과 |
| `status.warning.icon` | `bg.canvas` | `warning.400` #F1B707 | `neutral.950` #1A1613 | 9.86 | 통과 |
| `status.danger.icon` | `bg.canvas` | `danger.400` #FF7871 | `neutral.950` #1A1613 | 7.00 | 통과 |
| `status.info.icon` | `bg.canvas` | `info.400` #6DAAF8 | `neutral.950` #1A1613 | 7.50 | 통과 |
| `border.input` | `bg.surface` | `neutral.500` #8C857F | `neutral.900` #2A2522 | 4.17 | 통과 |
| `border.focus` | `bg.surface` | `primary.300` #FFB687 | `neutral.900` #2A2522 | 8.87 | 통과 |
| `border.dropTarget` | `bg.surface` | `primary.400` #FF924D | `neutral.900` #2A2522 | 6.83 | 통과 |
| `status.neutral.icon` | `bg.surface` | `neutral.400` #B0A9A4 | `neutral.900` #2A2522 | 6.53 | 통과 |
| `status.attention.icon` | `bg.surface` | `primary.400` #FF924D | `neutral.900` #2A2522 | 6.83 | 통과 |
| `status.success.icon` | `bg.surface` | `success.400` #61CB7C | `neutral.900` #2A2522 | 7.46 | 통과 |
| `status.warning.icon` | `bg.surface` | `warning.400` #F1B707 | `neutral.900` #2A2522 | 8.31 | 통과 |
| `status.danger.icon` | `bg.surface` | `danger.400` #FF7871 | `neutral.900` #2A2522 | 5.90 | 통과 |
| `status.info.icon` | `bg.surface` | `info.400` #6DAAF8 | `neutral.900` #2A2522 | 6.32 | 통과 |
| `border.input` | `bg.raised` | `neutral.500` #8C857F | `neutral.800` #3F3935 | 3.13 | 통과 |
| `border.focus` | `bg.raised` | `primary.300` #FFB687 | `neutral.800` #3F3935 | 6.65 | 통과 |
| `border.dropTarget` | `bg.raised` | `primary.400` #FF924D | `neutral.800` #3F3935 | 5.12 | 통과 |
| `status.neutral.icon` | `bg.raised` | `neutral.400` #B0A9A4 | `neutral.800` #3F3935 | 4.90 | 통과 |
| `status.attention.icon` | `bg.raised` | `primary.400` #FF924D | `neutral.800` #3F3935 | 5.12 | 통과 |
| `status.success.icon` | `bg.raised` | `success.400` #61CB7C | `neutral.800` #3F3935 | 5.60 | 통과 |
| `status.warning.icon` | `bg.raised` | `warning.400` #F1B707 | `neutral.800` #3F3935 | 6.23 | 통과 |
| `status.danger.icon` | `bg.raised` | `danger.400` #FF7871 | `neutral.800` #3F3935 | 4.42 | 통과 |
| `status.info.icon` | `bg.raised` | `info.400` #6DAAF8 | `neutral.800` #3F3935 | 4.74 | 통과 |

### 실패하기 쉬운 조합과 대안

아래 조합은 실제로 기준에 못 미치거나 아슬아슬하다. 그래서 대안을 정했다. 수치는 3장 팔레트 표에서 가져왔다.

| 피하는 조합 | 명암비 | 판정 | 대신 쓰는 조합 | 명암비 |
|---|---|---|---|---|
| `primary.500` 위 흰 글자 | 3.21 | 큰 글자만 | `primary.500` 위 `neutral.950` | 5.60 |
| `primary.600` 위 흰 글자 | 3.86 | 큰 글자만 | `primary.600` 위 `neutral.950`, 또는 `primary.700` 위 흰 글자 | 4.65, 5.56 |
| 흰 바탕 위 `primary.500` 글자 (링크) | 3.21 | 큰 글자만 | 흰 바탕 위 `primary.700` (`text.link`) | 5.56 |
| `warning.400` 위 흰 글자 | 1.82 | 실패 | `warning.400` 위 `neutral.950` | 9.86 |
| `warning.50` 위 `warning.700` 글자 | 4.32 | 큰 글자만 | `warning.50` 위 `warning.800` 글자 (`status.warning.text`) | 6.61 |
| `success.600` 위 흰 글자 | 3.70 | 큰 글자만 | `success.700` 위 흰 글자 | 5.18 |
| `danger.500` 위 흰 글자 | 3.63 | 큰 글자만 | `danger.600` 위 흰 글자 | 4.87 |
| `info.600` 위 흰 글자 | 4.60 | 본문 통과지만 여유가 0.1 | `info.700` 위 흰 글자 | 6.31 |
| `neutral.500` 글자 (흐린 보조 글) | 3.64 | 큰 글자만 | `neutral.600` 이상 (`text.placeholder`) | 5.56 |

`warning.700`은 흰 바탕에서 4.57:1로 겨우 통과하고, `warning.50` 위에서는 4.32:1로 떨어진다. 그래서 글자에는 `warning.800`을 쓰고, `warning.700`은 아이콘에만 쓴다.

---

## 5. 글꼴

### 종류

| 토큰 | 값 | 쓰는 곳 |
|---|---|---|
| `font.family.sans` | Pretendard. 없으면 운영체제 기본 산세리프 글꼴 | 모든 화면 글자. Brain 고급 편집기 포함 |
| `font.family.mono` | 운영체제 기본 고정폭 글꼴 | 식별자, 해시, 원본 실행 기록처럼 기술 값을 그대로 보일 때만 |

- Pretendard는 한글과 라틴 글자를 한 글꼴에 담고 있다. 그래서 한국어와 영어가 섞인 문장에서도 글자 높이와 굵기가 맞는다.
- Pretendard는 SIL 오픈 폰트 라이선스로 배포된다. 글꼴만 따로 파는 일을 빼면 상업적 사용, 수정, 재배포를 할 수 있다. 굵기는 9가지다.
- Brain 고급 편집기도 고정폭이 아닌 본문 글꼴을 쓴다. prompt는 코드가 아니라 글이기 때문이다. 고정폭 글꼴에서는 한글이 좁고 빽빽해 보인다.

### 굵기

| 토큰 | 값 | 쓰는 곳 |
|---|---|---|
| `font.weight.regular` | 400 | 본문 |
| `font.weight.medium` | 500 | 버튼, 입력칸 이름, 배지 |
| `font.weight.semibold` | 600 | 카드 제목, 단계 이름 |
| `font.weight.bold` | 700 | 화면 제목 |

### 글자 양식

글자 크기 단위는 px이다. 사용자가 기기나 설정에서 글자 크기를 키우면 모든 양식이 같은 비율로 커진다. 글자를 200%까지 키워도 내용이 잘리거나 기능이 사라지지 않아야 한다(WCAG 2.2 1.4.4).

| 토큰 | 크기 | 줄 높이 | 굵기 | 쓰는 곳 |
|---|---|---|---|---|
| `typography.display` | 36 | 46 | bold | 첫 화면의 큰 환영 문구 |
| `typography.headline` | 30 | 40 | bold | 넓은 화면의 화면 제목 |
| `typography.title` | 24 | 34 | semibold | 화면 제목, 대화상자 제목 |
| `typography.titleSmall` | 20 | 30 | semibold | 카드 제목, 동작 흐름의 단계 이름 |
| `typography.bodyLarge` | 18 | 29 | regular | 템플릿 설명, 첫 만들기 안내 |
| `typography.body` | 16 | 26 | regular | 본문 기본 |
| `typography.label` | 16 | 24 | medium | 버튼, 입력칸 이름 |
| `typography.small` | 14 | 22 | regular | 보조 설명 |
| `typography.labelSmall` | 14 | 20 | medium | 배지, 표 머리 |
| `typography.caption` | 12 | 18 | regular | 시각, 버전 번호 같은 덧붙임 정보 |

- 한국어 본문은 줄 높이를 글자 크기의 1.6배 안팎으로 둔다. 받침이 있는 글자가 줄 사이에서 답답해 보이지 않게 하려는 것이다.
- 제목은 1.3~1.4배로 둔다.
- 한국어는 어절 단위로 줄을 바꾼다. 낱말 가운데에서 줄이 끊기지 않게 한다.
- `typography.caption`(12px)에는 상태, 경고, 승인 요청처럼 꼭 읽어야 하는 내용을 쓰지 않는다.

---

## 6. 간격

4px을 한 칸으로 삼는다. 토큰의 숫자는 칸 수다. 예를 들어 `space.4`는 4칸, 16px이다.

| 토큰 | 값 | 쓰는 곳 |
|---|---|---|
| `space.0` | 0 | 붙여 놓을 때 |
| `space.1` | 4 | 아이콘과 글자 사이 |
| `space.2` | 8 | 부품 안쪽 좁은 여백, 배지 안쪽 |
| `space.3` | 12 | 버튼 안쪽 위아래, 목록 항목 사이 |
| `space.4` | 16 | 카드 안쪽 여백, 버튼 안쪽 좌우 |
| `space.5` | 20 | 입력칸 묶음 사이 |
| `space.6` | 24 | 카드와 카드 사이, 동작 흐름 단계 사이 |
| `space.8` | 32 | 화면 안 큰 묶음 사이 |
| `space.10` | 40 | 화면 위아래 여백 (좁은 화면) |
| `space.12` | 48 | 화면 위아래 여백 (넓은 화면) |
| `space.16` | 64 | 첫 화면 같은 넉넉한 안내 화면 |

---

## 7. 모서리 둥글기

| 토큰 | 값 | 쓰는 곳 |
|---|---|---|
| `radius.none` | 0 | 화면 가장자리에 붙는 띠 |
| `radius.sm` | 4 | 배지, 표 안 작은 칸 |
| `radius.md` | 8 | 버튼, 입력칸, 블록 카드 |
| `radius.lg` | 12 | 카드, 패널, 알림 배너 |
| `radius.xl` | 20 | 대화상자, 아래에서 올라오는 시트 |
| `radius.full` | 9999 | 토글, 동그란 아이콘 버튼, 알림 수 배지 |

---

## 8. 그림자

그림자 색은 `neutral.950`(`#1A1613`)에 투명도를 준 것이다. 검정 대신 따뜻한 갈색 기운을 쓰면 오렌지 화면에서 그림자가 탁해 보이지 않는다. 값은 아래로 내린 거리, 흐림 반경, 퍼짐, 투명도 순서다.

| 토큰 | 밝은 테마 | 어두운 테마 | 쓰는 곳 |
|---|---|---|---|
| `shadow.none` | 없음 | 없음 | 바탕에 붙은 요소 |
| `shadow.sm` | 1px, 2px, 0, 8% | 1px, 2px, 0, 40% | 블록 카드, 입력칸 |
| `shadow.md` | 4px, 12px, -2px, 12% | 4px, 12px, -2px, 48% | 카드, 펼친 목록 |
| `shadow.lg` | 12px, 32px, -4px, 16% | 12px, 32px, -4px, 56% | 대화상자, 알림 배너 |
| `shadow.drag` | 16px, 40px, -6px, 20% | 16px, 40px, -6px, 60% | 끌고 있는 블록 |

어두운 테마에서는 그림자만으로 높이가 잘 보이지 않는다. 그래서 `bg.raised`를 한 단계 밝은 `neutral.800`으로 함께 바꾼다.

---

## 9. 움직임

### 시간

| 토큰 | 값 | 쓰는 곳 |
|---|---|---|
| `motion.duration.instant` | 0ms | 움직임 줄이기를 켰을 때 |
| `motion.duration.fast` | 120ms | 마우스 올림, 누름, 토글 |
| `motion.duration.normal` | 200ms | 블록이 자리에 들어가기, 작은 내용 펼치기 |
| `motion.duration.slow` | 320ms | 패널 열기, 대화상자 열기 |
| `motion.duration.slower` | 480ms | 화면 전환, 첫 만들기 단계 넘어가기 |

### 곡선

곡선 값은 3차 베지어 곡선의 두 조절점(x1, y1, x2, y2)이다.

| 토큰 | 값 | 쓰는 곳 |
|---|---|---|
| `motion.easing.standard` | 0.2, 0, 0, 1 | 대부분의 움직임 |
| `motion.easing.enter` | 0, 0, 0.2, 1 | 화면에 들어오는 요소 |
| `motion.easing.exit` | 0.4, 0, 1, 1 | 화면에서 나가는 요소 |
| `motion.easing.duck` | 0.34, 1.56, 0.64, 1 | 알림 오리 아이콘, 블록이 자리에 들어가는 순간. 살짝 튀었다가 멈춘다 |

### 규칙

- 나가는 움직임은 들어오는 움직임보다 짧게 한다.
- 끌고 있는 블록은 지연 없이 손가락이나 마우스를 따라간다.
- `motion.easing.duck`은 위 두 곳에만 쓴다. 여기저기 쓰면 가벼워 보이고 주의를 흩뜨린다.
- 사용자가 기기에서 움직임 줄이기를 켰으면 따른다. 이 설정은 Media Queries Level 5의 `prefers-reduced-motion` 기능으로 알 수 있다. 앱 설정에도 같은 항목을 둔다.
- 움직임 줄이기를 켜면 위치와 크기가 바뀌는 움직임을 없앤다. 꼭 필요한 변화만 `motion.duration.fast` 이하의 투명도 변화로 바꾼다.
- 실행 중을 나타내는 회전 아이콘은 움직임 줄이기를 켜면 멈춘 아이콘과 "실행 중" 글자, 흐른 시간으로 바꾼다.
- 어떤 요소도 1초에 세 번 넘게 깜빡이지 않는다(WCAG 2.2 2.3.1).
- 저절로 시작해 5초 넘게 움직이는 장식 움직임은 두지 않는다. 둔다면 멈출 수단을 준다(WCAG 2.2 2.2.2).

---

## 10. 크기, 소리, 진동

### 크기

| 토큰 | 값 | 쓰는 곳 |
|---|---|---|
| `size.target.min` | 44 | 누르거나 클릭하는 모든 것의 최소 크기 (가로, 세로) |
| `size.icon.sm` | 16 | 글자 옆 작은 아이콘 |
| `size.icon.md` | 20 | 버튼 안 아이콘, 상태 아이콘 |
| `size.icon.lg` | 24 | 동작 흐름의 단계 아이콘 |
| `size.border.default` | 1 | 테두리 |
| `size.border.strong` | 2 | 꽂을 자리 점선, 고른 항목 테두리 |
| `size.focus.width` | 2 | 초점 표시 두께 |
| `size.focus.offset` | 2 | 부품과 초점 표시 사이 틈 |

WCAG 2.2 2.5.8(AA)은 누르는 영역을 24×24 CSS px 이상으로 요구한다. DuckDuck은 손가락으로 쓰는 화면이 많아서 44로 더 크게 잡는다.

초점 표시는 부품에서 2px 떨어진 곳에 그린다. 그래서 초점 표시는 부품 색이 아니라 바탕 색과 맞닿는다. 4장 표의 `border.focus`는 바탕 색과 견준 값이다.

### 소리

언제 어떤 소리를 내는지는 `ux-concept.md` 6장과 F-700 응답과 알림 영역의 F-710이 정한다. 소리를 내는 알림(중요도 보통, 긴급)은 모두 단일 소리 토큰 `sound.notify.duckduck`을 쓴다(OD-15, OD-44). 중요도 낮음은 소리 없이 배지만 단다. 첫 구현(M0)에서는 앱이 열려 있을 때 앱 내 Web Audio로 재생하며, 앱 밖 웹 푸시는 기기 기본 소리를 쓴다(OD-155).

| 토큰 | 소리 | 길이 | 쓰는 중요도 |
|---|---|---|---|
| `sound.notify.duckduck` | "duck duck" 두 음절 | 약 0.7초 | 보통, 긴급 |

- 모든 소리는 3초보다 짧다. 되풀이해서 이어 울리지 않는다. WCAG 2.2 1.4.2는 저절로 3초 넘게 재생되는 소리에 멈출 수단을 요구한다. DuckDuck은 처음부터 그보다 짧게 만든다.
- 소리 크기는 기기의 알림 음량을 따른다. 앱이 음량을 키우지 않는다.
- 소리는 부드럽게 시작한다. 갑자기 크게 터지는 소리를 쓰지 않는다.

### 진동

중요도 구분은 소리 횟수가 아니라 화면 표시(지속 배너)와 진동 박자로 나눈다(OD-15, OD-44, OD-170).

| 토큰 | 모양 | 쓰는 중요도 |
|---|---|---|
| `haptic.notify.normal` | 짧게(80ms), 80ms 쉬고, 짧게(80ms) | 보통 |
| `haptic.notify.urgent` | `haptic.notify.normal`, 400ms 쉬고, `haptic.notify.normal` | 긴급 |

낮음 중요도는 진동과 소리를 내지 않는다. 소리를 듣지 못하는 사람도 화면 가장자리 오렌지 빛과 진동 박자로 보통과 긴급을 구분할 수 있다.

---

## 11. 계산 방법

명암비는 WCAG 2.2의 정의대로 계산했다. 계산은 `python3` 표준 라이브러리만 썼다. 계산 스크립트는 저장소에 남기지 않았다. 아래 순서를 따르면 같은 값을 다시 얻을 수 있다.

1. hex 값의 빨강, 초록, 파랑을 각각 255로 나눠 0~1 사이 값으로 만든다.
2. 각 값이 0.04045 이하이면 12.92로 나눈다. 그보다 크면 0.055를 더하고 1.055로 나눈 뒤 2.4제곱한다.
3. 상대 휘도 L은 0.2126 × 빨강 + 0.7152 × 초록 + 0.0722 × 파랑이다.
4. 명암비는 (밝은 색의 L + 0.05) ÷ (어두운 색의 L + 0.05)다. 값은 1에서 21 사이다.

색 단계는 아래 순서로 만들었다.

1. 단계마다 OKLCH의 밝기(L), 채도(C), 색상각(h)을 정한다. 3장 표의 OKLCH 열이 그 값이다.
2. OKLCH를 선형 sRGB로 바꾼다. 화면에 표시할 수 없는 값이 나오면 표시할 수 있을 때까지 채도만 줄인다.
3. 감마를 적용해 sRGB로 바꾸고 8비트로 반올림해 hex 값을 얻는다.
4. 위 명암비 계산은 이 hex 값으로 한다.

대표 오렌지 500은 아래 조건을 동시에 만족하는 값 가운데서 골랐다.

- 어두운 글자(`neutral.950`)와 5:1 이상이다. 기준(4.5:1)보다 여유를 두었다.
- 흰 바탕과 3:1 이상이다. 그래야 흰 바탕 위에서 오렌지 버튼과 아이콘이 또렷하게 보인다.
- 600단계도 어두운 글자와 4.5:1 이상이다. 그래야 "600까지는 어두운 글자"라는 규칙 하나로 정리된다.
