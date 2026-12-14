# 샌드박스 격리 조사 (Sandbox Research)

- 작업: T-006
- 작성: worker-sandbox
- 작성일: 2026-12-11
- 근거 요구사항: R-13, R-14, R-16, R-17
- 상태: 조사 결과. 결정은 Phase 3 ADR에서 한다.

agent가 외부 정보를 탐색하거나 외부 코드를 실행하면 공격자가 만든 도구가 들어올 수 있다. R-14는 이 도구가 플랫폼이나 사용자 장비에 설치되지 않게 막으라고 요구한다. 이 문서는 그 격리 방법을 조사하고 DuckDuck에 맞는 선택지를 고른다.

문서는 이 순서로 읽는다. 1장은 결론이다. 2장은 격리 기술을 비교한다. 3장에서 6장은 격리 공간의 설정, 파일 검사, 브라우저 격리, 결과 반출을 다룬다. 7장은 이 장비에서 확인한 것이다. 8장은 선택지와 추천이고, 9장은 직접 돌려 봐야 답이 나오는 검증 실험이다.

출처는 11장에 번호로 모았다. 본문에서는 `(출처 N)`으로 가리킨다. 모든 출처는 2026-12-11에 확인했다.

---

## 1. 결론

추천: 운영과 개발 모두 **gVisor(runsc) 컨테이너**를 기본 격리 수단으로 쓴다. 격리 공간 위에는 3장의 설정을 모두 건다. 네트워크는 허용 목록 프록시로만 나간다.

- 운영(Linux)에서는 Docker나 containerd에 `runsc`를 런타임으로 등록한다. Kubernetes를 쓰면 RuntimeClass로 고른다.
- 개발(macOS)에서는 Rancher Desktop의 Linux VM 안에 `runsc`를 넣는다. 이 방법은 아직 확인하지 않았다. 9장 S-1에서 검증한다.
- 격리 수단을 감싸는 경계를 하나 둔다. 위험이 큰 작업은 나중에 microVM(Kata Containers 또는 Firecracker)으로 바꿀 수 있게 하기 위해서다.
- 플러그인 로직처럼 우리가 실행 형식을 정할 수 있는 코드는 WebAssembly 런타임이 더 잘 맞는다. 이 부분은 플러그인 설계 작업에 넘긴다.

이 추천의 약점도 있다. gVisor는 시스템 호출이 많은 작업에서 느리다. 일부 시스템 호출은 구현되어 있지 않다. 하드웨어 부채널 공격은 막지 못한다. 자세한 근거는 8장에 있다.

---

## 2. 격리 기술 비교

### 비교표

같은 기준으로 여섯 기술을 견준다. 각 칸의 근거는 표 아래 기술별 설명에 출처와 함께 적었다.

| 기술 | 격리 강도 | 성능 비용 | 운영 난이도 | macOS 개발 | Linux 운영 | 뚫렸을 때 영향 |
|---|---|---|---|---|---|---|
| runc (일반 컨테이너) | 낮음. 호스트 커널을 함께 쓴다 | 거의 없음 | 낮음 | Rancher Desktop VM에서 바로 쓴다 | 기본 런타임 | 커널 취약점 하나로 호스트가 넘어간다 |
| nsjail, bubblewrap | 낮음~중간. 호스트 커널을 함께 쓰고 정책 품질에 달렸다 | 거의 없음 | 중간. 정책을 직접 짠다 | Linux VM 안에서만 돈다 | user namespace가 필요하다 | runc와 같다. 정책 실수는 그대로 노출된다 |
| gVisor (runsc) | 중간~높음. 사용자 공간 커널이 시스템 호출을 대신 처리한다 | 시스템 호출, 작은 파일, 네트워크가 많으면 크다. CPU 연산은 거의 없다 | 낮음~중간 | Linux VM 안에 설치한다. 중첩 가상화는 필요 없다 | Linux 5.6 이상, x86_64와 ARM64 | 탈출해도 seccomp로 묶인 호스트 프로세스에 머문다 |
| Kata Containers | 높음. 하드웨어 가상화와 컨테이너 두 겹이다 | VM 시작과 게스트 커널 메모리가 든다. 수치는 확인 안 됨 | 중간~높음 | 중첩 가상화가 필요하다 | bare metal 또는 중첩 가상화 | 게스트 커널을 넘어도 하이퍼바이저를 또 넘어야 한다 |
| Firecracker | 높음. KVM microVM과 jailer를 쓴다 | 부팅 125ms 이하, VMM 메모리 5MiB 이하 | 높음. 컨테이너 런타임이 아니다 | 중첩 가상화가 필요하다 | KVM이 필요하다 | Kata와 같다 |
| WebAssembly (wasmtime) | 높음. 단, Wasm 모듈만 실행한다 | 수치 확인 안 됨 | 중간. 대상 코드를 Wasm으로 빌드해야 한다 | macOS에서 직접 돈다(확인 안 됨). Rancher Desktop에 Wasm 실험 기능이 있다 | 어디서나 돈다 | 런타임 버그가 나면 호스트 프로세스 권한이 노출된다 |

### runc (일반 컨테이너)

컨테이너는 namespace와 cgroup으로 프로세스를 나눈다. 커널은 호스트와 함께 쓴다. Docker 문서도 기본 권한과 마운트만으로는 격리가 불완전할 수 있다고 쓴다(출처 20). Docker 기본 seccomp 정책은 300여 개 시스템 호출 중 약 44개를 막는다(출처 21).

외부에서 온 코드를 runc만으로 돌리면 커널 취약점 하나가 곧 호스트 탈출이다. 같은 노드에 있는 다른 workspace의 데이터까지 위험해진다. 그래서 runc는 R-14를 혼자 채우지 못한다고 판단한다.

### nsjail, bubblewrap

둘 다 Linux namespace와 seccomp-bpf로 프로세스를 가둔다(출처 17, 18). 커널은 호스트와 함께 쓴다. bubblewrap은 스스로를 "샌드박스를 만드는 도구"라고 소개한다. 보호 수준은 넘겨준 인자에 전적으로 달렸다(출처 18).

두 도구는 컨테이너 안쪽에 한 겹을 더 두는 용도로 쓸 수 있다. 예를 들어 격리 공간 안에서 파일 파서만 따로 가둘 수 있다. 단독으로는 runc보다 강하다고 보기 어렵다.

### gVisor (runsc)

gVisor는 Go로 쓴 사용자 공간 커널이다. 컨테이너의 시스템 호출을 Sentry가 받아 처리한다. Sentry는 시스템 호출을 호스트로 그대로 넘기지 않는다(출처 1, 4). 파일 접근은 Gofer라는 별도 프로세스가 중개한다(출처 1).

- **동작 방식**: 기본 platform은 systrap이다. seccomp의 trap 기능으로 시스템 호출을 가로챈다. VM 안에서도 돌고, KVM이 없어도 된다(출처 2).
- **성능**: CPU 연산과 메모리 접근에는 추가 비용이 없다. 시스템 호출이 잦은 작업, 작은 파일을 많이 여는 작업, 요청당 일이 적은 네트워크 작업은 비용이 크다(출처 3).
- **설치 조건**: Linux 5.6 이상, x86_64 또는 ARM64가 필요하다. FAQ는 "gVisor는 Linux가 필요하다"고 쓴다(출처 5, 10).
- **Docker 연동**: `runsc install`로 Docker에 런타임을 등록한다. 실행할 때 `--runtime=runsc`를 준다(출처 6).
- **막지 못하는 것**: 하드웨어 부채널 공격은 막지 못한다. 자원 고갈은 호스트 cgroup에 맡긴다(출처 4).
- **호환성**: 모든 시스템 호출을 구현하지는 않았다. 문서는 "직접 돌려 보는 것이 유일한 확인 방법"이라고 쓴다(출처 9).
- **쓰는 곳**: Google Cloud Run과 DigitalOcean App Platform에서 쓴다고 문서에 적혀 있다(출처 9).

### Kata Containers

Kata는 컨테이너마다 가벼운 VM을 띄운다. 하드웨어 가상화를 두 번째 방어선으로 쓴다(출처 12). 하이퍼바이저는 QEMU, Cloud Hypervisor, Firecracker, Dragonball, StratoVirt 중에서 고른다(출처 13). 설치 문서는 "중첩 가상화 또는 bare metal이 필요하다"고 쓴다(출처 14).

클라우드 VM 위에서 돌리려면 그 VM이 중첩 가상화를 지원해야 한다. 지원하지 않으면 bare metal 인스턴스가 필요하다. 운영 비용과 선택할 수 있는 인스턴스가 이 조건에 묶인다.

### Firecracker

Firecracker는 KVM으로 microVM을 만드는 VMM이다. 불필요한 장치를 빼서 공격면을 줄였다. 운영 환경에서는 jailer가 cgroup과 namespace로 한 번 더 가두고 권한을 내린다(출처 15).

- **수치**: 게스트 부팅 125ms 이하, VMM 메모리 5MiB 이하, CPU 성능은 bare metal의 95% 이상이다. AWS bare metal 인스턴스에서 잰 값이다(출처 16).
- **한계**: 컨테이너 런타임이 아니다. Kata 같은 런타임에 붙여 쓰거나 rootfs, 커널, 네트워크를 직접 꾸려야 한다(출처 15).
- **쓰는 곳**: AI agent용 sandbox 서비스인 E2B가 sandbox마다 Firecracker microVM을 하나씩 띄운다. sandbox마다 도메인 허용 목록 방화벽도 둔다(출처 36).

### WebAssembly 런타임 (wasmtime)

Wasm 모듈은 호출 스택, 실제 메모리 주소, 시스템 호출에 직접 닿지 못한다. 명시적으로 연결해 준 함수만 쓸 수 있다(출처 19). 파일 접근도 넘겨준 디렉터리로만 한정된다(출처 19).

대신 Wasm으로 빌드한 코드만 돌린다. 공격자가 보낸 네이티브 실행 파일이나 headless 브라우저는 돌릴 수 없다. 그래서 웹 탐색용 격리 수단으로는 맞지 않는다. 플러그인 로직을 돌리는 데는 잘 맞는다고 판단한다.

### macOS에서만 쓸 수 있는 선택지

- **Apple container**: macOS 26 이상과 Apple silicon에서 돈다. 컨테이너마다 가벼운 VM을 하나씩 띄우고 OCI 이미지를 그대로 쓴다(출처 33, 34). 운영 환경(Linux)과 런타임이 달라 동작이 어긋날 수 있다.
- **Seatbelt 기반 도구**: Anthropic의 sandbox-runtime은 macOS에서 `sandbox-exec`로, Linux에서 bubblewrap으로 프로세스를 가둔다. 네트워크는 도메인 허용 목록 프록시로만 내보낸다(출처 35). 컨테이너가 아니어서 OCI 이미지를 쓰지 않는다. 다만 프록시 설계는 4장과 6장에서 참고했다.

---

## 3. 격리 공간의 설정

격리 기술이 무엇이든 아래 설정을 기본값으로 건다. 한 가지가 뚫려도 다른 설정이 피해를 줄이게 하기 위해서다. 플래그는 Docker 기준이다. `runsc`도 OCI 런타임이라 같은 플래그를 받는다고 본다. 각 설정이 gVisor에서 실제로 적용되는지는 확인 안 됨. S-2에서 확인한다.

| 항목 | 기본값 | Docker 플래그 | 근거 |
|---|---|---|---|
| 네트워크 | 끊는다 | `--network none` | 출처 7, 23 |
| 외부가 필요한 작업 | 프록시만 닿는 내부 네트워크에 붙인다 | `docker network create --internal` | 출처 25 |
| 루트 파일시스템 | 읽기 전용 | `--read-only` | 출처 23, 26 |
| 임시 쓰기 공간 | 크기를 정한 tmpfs | `--tmpfs` | 출처 23, 26 |
| 호스트 디렉터리 | 연결하지 않는다 | `-v`, `--mount` 금지 | 출처 26 |
| 권한 | 모든 capability를 뺀다 | `--cap-drop ALL`, `--security-opt no-new-privileges` | 출처 26 |
| seccomp | 기본 정책을 유지한다 | `seccomp=unconfined` 금지 | 출처 21 |
| 특권 모드 | 쓰지 않는다 | `--privileged` 금지 | 출처 26 |
| 사용자 | root가 아닌 사용자 | `--user` | 출처 26 |
| CPU, 메모리 | 상한을 둔다. swap은 막는다 | `--cpus`, `--memory`, `--memory-swap` | 출처 24 |
| 프로세스 수, 열린 파일 수 | 상한을 둔다 | `--pids-limit`, `--ulimit` | 출처 23, 26 |
| 실행 시간 | 상한을 넘으면 강제 종료한다 | `--stop-timeout`과 바깥 감시자 | 출처 23 |
| 수명 | Run마다 새로 만들고 끝나면 지운다 | `--rm` | 출처 23 |

### 항목별 설명

1. **네트워크를 기본으로 끊는다.** 네트워크가 필요 없는 작업은 `--network none`으로 돌린다. gVisor에서도 이 모드는 loopback만 남긴다(출처 7).
2. **외부가 필요하면 프록시만 통과시킨다.** 격리 공간은 `--internal` 네트워크에만 붙인다. 이 네트워크에는 기본 경로가 없다(출처 25). 같은 네트워크에 프록시를 두고, 프록시만 바깥에 닿게 한다.
3. **프록시는 허용 목록으로만 내보낸다.** 허용하지 않은 도메인은 막는다. 허용한 도메인이라도 사설 IP, loopback, link-local, 클라우드 메타데이터 주소로 풀리면 막는다(출처 35). DNS도 프록시가 대신 푼다. 격리 공간이 직접 DNS를 쓰면 허용 목록을 우회할 수 있기 때문이다(의견).
4. **gVisor의 host 네트워크 모드는 쓰지 않는다.** 문서가 이 모드는 호스트와의 격리를 줄인다고 쓴다(출처 7).
5. **루트 파일시스템은 읽기 전용이다.** 쓰기가 필요한 곳만 tmpfs로 연다. 공격 도구를 내려받아도 디스크에 남지 않는다.
6. **tmpfs에는 크기 상한과 실행 금지를 건다.** 실행 금지(`noexec`)를 걸면 내려받은 파일을 그 자리에서 실행할 수 없다. Docker가 tmpfs 마운트 옵션을 어떻게 받는지는 S-2에서 확인한다.
7. **호스트 디렉터리를 연결하지 않는다.** 입력 파일은 격리 공간을 만들 때 복사해 넣는다. Docker 소켓은 절대 연결하지 않는다. 소켓을 주는 것은 호스트 root를 주는 것과 같다(출처 26).
8. **capability를 모두 뺀다.** 특권 모드는 모든 커널 capability를 열어 준다(출처 26). `no-new-privileges`는 setuid 바이너리로 권한을 올리지 못하게 한다(출처 26).
9. **자원에 상한을 둔다.** 메모리 상한이 없으면 호스트의 다른 프로세스까지 OOM으로 죽을 수 있다(출처 24). 프로세스 수 상한은 fork 폭탄을 막는다.
10. **실행 시간을 바깥에서 감시한다.** 격리 공간 안의 코드는 스스로 끝나지 않을 수 있다. 바깥 감시자가 시간을 재고 넘으면 지운다(의견).
11. **Run마다 새로 만든다.** 이전 Run의 흔적이나 공격 도구가 다음 Run으로 넘어가지 않는다. 이미지는 digest로 고정한다(의견).
12. **데몬 권한도 줄인다.** Docker 데몬은 보통 root로 돈다. rootless 모드는 데몬과 컨테이너를 모두 일반 사용자로 돌린다(출처 22). 다만 gVisor를 자체 rootless 모드로 돌리면 netstack을 쓸 수 없고 호스트 네트워크를 써야 한다(출처 8). 이 제약은 4번 규칙과 부딪친다. 운영에서 rootless를 쓸지는 S-2에서 함께 본다.

### 설정을 합친 예

아래는 설정을 합친 모양을 보이는 예다. 값은 자리표시자이며 실제로 돌려 보지 않았다.

```sh
docker run --rm \
  --runtime=runsc \
  --network <INTERNAL_NETWORK_OR_none> \
  --read-only \
  --tmpfs /tmp:rw,noexec,nosuid,size=<SIZE> \
  --cap-drop ALL \
  --security-opt no-new-privileges \
  --user <UID>:<GID> \
  --cpus <CPU> --memory <MEM> --memory-swap <MEM> \
  --pids-limit <N> \
  --ulimit nofile=<N> \
  <IMAGE>@sha256:<DIGEST> <COMMAND>
```

---

## 4. 내려받은 파일과 웹 콘텐츠 검사

밖에서 받은 파일은 아래 순서로 검사한다. 모든 단계는 격리 공간 안에서 한다. 파서와 검사기 자체에도 취약점이 있을 수 있기 때문이다. 앞 단계에서 걸리면 뒤 단계로 넘기지 않고 버린다.

1. **받기 전에 한도를 건다.** 내려받는 크기와 시간에 상한을 둔다. 서버가 알려 준 크기는 믿지 않고, 받으면서 센다(의견).
2. **이름을 바꾼다.** 원래 파일 이름은 버리고 무작위 이름을 붙인다. 경로 조작과 이름 위장을 막는다(출처 37).
3. **형식을 가린다.** 서버가 알려 준 Content-Type은 쉽게 위조된다(출처 37). 파일 앞부분의 시그니처(magic bytes)로 형식을 판별한다. 다만 OWASP는 시그니처 검사만 믿지 말라고 쓴다(출처 37).
   - 판별 도구로는 libmagic(`file`)과 Google Magika를 견줄 수 있다. Magika는 200종 넘는 형식을 파일당 약 5ms에 판별한다고 쓴다(출처 41).
   - 확장자, 서버가 알려 준 형식, 판별 결과가 서로 다르면 거부한다(의견).
4. **허용한 형식만 받는다.** 차단 목록이 아니라 허용 목록을 쓴다(출처 37). 아래는 기본으로 막는다.
   - 실행 파일: ELF, PE, Mach-O
   - 스크립트: 셸, PowerShell, 배치 파일
   - 설치 꾸러미: deb, rpm, pkg, dmg, msi, apk
   - 매크로가 든 문서
5. **압축 파일은 기본으로 풀지 않는다.** 풀어야 하면 격리 공간 안에서 풀고, 풀린 뒤의 크기로 한도를 잰다(출처 37). 풀린 총 크기, 파일 수, 중첩 깊이에 각각 상한을 둔다. 암호가 걸린 압축은 검사할 수 없으니 거부한다.
6. **악성코드를 검사한다.** ClamAV와 YARA 규칙을 함께 쓴다.
   - ClamAV는 스캔 한도를 설정으로 둔다. 기본값은 `MaxScanSize` 100M, `MaxFileSize` 25M, `MaxRecursion` 16, `MaxFiles` 10000이다(출처 38). 이 기본값은 버전이 표시되지 않은 문서에서 읽었다. 현재 버전의 기본값은 확인 안 됨.
   - `ArchiveBlockEncrypted`를 켜면 암호가 걸린 압축을 악성으로 표시한다(출처 38).
   - 서명 데이터는 freshclam이 네트워크로 받는다(출처 39). 서명 갱신은 검사용 격리 공간 밖의 별도 경로에서 한다. 검사용 격리 공간에는 네트워크를 주지 않는다(의견).
   - YARA는 규칙으로 악성코드를 식별한다(출처 40). 원래 YARA 저장소는 유지보수 모드라고 밝혔다. 후속인 YARA-X는 기존 규칙 대부분을 그대로 쓸 수 있다고 쓴다(출처 40).
7. **내용을 다시 만든다.** 서명 기반 검사는 새로운 공격을 놓친다. 그래서 원본을 넘기지 않고 내용만 뽑아 넘긴다. OWASP는 PDF와 Office 문서에서 능동 콘텐츠를 걷어 내는 CDR(content disarm and reconstruct)과 이미지 재인코딩을 권한다(출처 37). DuckDuck은 문서를 텍스트로 뽑고, HTML에서는 스크립트를 걷어 텍스트로 바꾼다(의견).
8. **통과한 것만 내보낸다.** 무엇을 어떻게 내보내는지는 6장에 있다.

악성코드 검사는 두 번째 방어선이다. 첫 번째 방어선은 실행 파일과 스크립트를 아예 받지 않고 실행하지 않는 것이다(의견).

---

## 5. headless 브라우저 격리

웹 탐색은 가장 자주 외부 콘텐츠를 들이는 작업이다. 브라우저는 Run마다 새 격리 공간에서 띄운다. 프로필, 쿠키, 캐시는 남기지 않는다.

### 브라우저 자체 sandbox와 컨테이너가 부딪친다

Chromium에는 자체 sandbox가 있다. 이 sandbox는 컨테이너 안에서 추가 권한을 요구한다. 문서마다 대응이 다르다.

- **Puppeteer**: 공식 이미지는 Chrome sandbox를 켠 채 돌리고, 그래서 `--cap-add=SYS_ADMIN`을 요구한다(출처 42). 3장의 capability 규칙과 부딪친다.
- **Playwright**: root로 돌리면 Chromium sandbox가 꺼진다. 믿을 수 없는 사이트에서는 별도 사용자와 전용 seccomp 정책을 쓰라고 한다. 그리고 공식 이미지로 믿을 수 없는 사이트를 방문하는 것은 권하지 않는다고 쓴다(출처 43).
- **gVisor 팀의 사례**: 2026년 4월 gVisor 블로그는 headless Chrome을 gVisor 안에서 돌렸다. 이때 Chrome sandbox는 끄고 gVisor에 격리를 맡겼다(출처 11).

선택지는 둘이다. 하나는 Chrome sandbox를 끄고 gVisor 한 겹에 맡기는 것이다. 다른 하나는 gVisor 안에서도 Chrome sandbox를 켜는 것이다. gVisor 안에서 Chrome sandbox가 `SYS_ADMIN` 없이 도는지는 확인 안 됨. S-4에서 확인한다.

### 브라우저 격리 공간의 규칙

1. **네트워크는 프록시로만 나간다.** 3장의 허용 목록 프록시를 그대로 쓴다. 웹 탐색은 허용 목록이 넓어질 수밖에 없다. 그래서 사설 IP와 메타데이터 주소 차단이 특히 중요하다. 브라우저가 내부망을 엿보는 SSRF를 막기 위해서다(의견).
2. **다운로드는 기본으로 막는다.** 파일이 필요하면 브라우저가 아니라 4장의 검사 경로로 받는다(의견).
3. **제어 통로를 밖에 열지 않는다.** 브라우저를 조종하는 DevTools 프로토콜 포트는 격리 공간 밖에 노출하지 않는다. 조종 코드도 같은 격리 공간 안에 둔다(의견).
4. **브라우저는 텍스트만 돌려준다.** 격리 공간 안에서 본문을 뽑아 텍스트와 구조화 데이터로 바꾼다. HTML 원본, 스크린샷, 내려받은 파일은 기본으로 넘기지 않는다(의견). 스크린샷이 필요해지면 재인코딩한 이미지만 넘기는 방안을 따로 검토한다.
5. **웹 내용은 지시가 아니라 데이터다.** 웹 페이지에 숨은 지시로 agent를 조종하는 공격을 간접 prompt injection이라고 한다. OWASP는 외부 콘텐츠를 분리하고 표시하라고 권한다(출처 44). 그래서 브라우저 결과에는 외부 출처라는 표시를 붙여 Intake guard로 보낸다.

---

## 6. 격리 공간 밖으로 넘어오는 데이터

원칙은 "검사를 통과한 텍스트와 구조화 데이터만 넘어온다"이다(R-14). 이 원칙을 아래 규칙으로 구현한다.

1. **통로를 하나만 둔다.** 결과는 정해진 출력 하나로만 내보낸다. 예를 들면 표준 출력의 JSON 한 덩어리다. 호스트 디렉터리를 연결하지 않으므로 격리 공간은 호스트에 파일을 쓸 수 없다.
2. **스키마로 검증한다.** 작업 종류마다 결과 스키마를 미리 정한다. 스키마를 어긴 결과는 버린다. OWASP도 출력 형식을 정하고 결정적인 코드로 검증하라고 권한다(출처 44).
3. **텍스트만 받는다.** UTF-8로 읽히지 않으면 거부한다. 제어 문자와 터미널 escape 문자는 걷어 낸다. wasmtime도 같은 이유로 터미널 출력의 escape 문자를 무해한 문자로 바꾼다(출처 19).
4. **크기에 상한을 둔다.** 결과 전체와 필드마다 길이 상한을 둔다. 긴 base64 덩어리처럼 바이너리를 숨긴 흔적이 있으면 거부한다(의견).
5. **출처를 붙인다.** 결과에는 출처 URL, 받은 시각, 거친 검사, "외부 출처" 표시를 붙인다. Intake guard가 이 표시를 보고 prompt injection을 검사한다.
6. **workspace 경계를 지킨다.** 결과는 Run을 시작한 workspace에만 넘긴다. 데이터 등급은 T-002의 Data class 정의를 따른다.
7. **실패한 결과는 지운다.** 검사를 통과하지 못한 원본은 격리 공간과 함께 지운다. 사용자에게는 무엇이 왜 막혔는지만 알린다. 원본을 보관해야 하는 요구가 생기면 별도 격리 저장소를 설계한다(의견).
8. **로그도 데이터로 다룬다.** 격리 공간의 로그에도 외부 콘텐츠가 섞인다. 길이를 제한하고 민감정보를 가린 뒤 남긴다(R-13).

---

## 7. 이 장비에서 확인한 것

2026-12-11에 지시 문서가 허락한 읽기 전용 명령 6개를 돌렸다. 결과에 있던 사용자 이름, 호스트 이름, 경로는 옮기지 않았다.

### 명령 결과

| 명령 | 결과 |
|---|---|
| `uname -a` | Darwin 25.5.0, arm64, SoC 식별자 T8132 |
| `docker version` | 클라이언트 29.9.3-rd(Rancher Desktop 빌드), context `rancher-desktop`. 서버 연결은 "permission denied"로 실패 |
| `docker info` | 클라이언트 정보와 buildx, compose 플러그인만 나옴. 서버 연결은 같은 오류로 실패 |
| `docker context ls` | `default`와 `rancher-desktop` 두 개. `rancher-desktop`(moby)이 선택됨 |
| `ls ~/.rd/bin` | `docker`, `docker-buildx`, `docker-compose`, `nerdctl`, `kubectl`, `helm`, `rdctl`, `spin` 등 12개 |
| `which runsc` | 찾지 못함 |

### 해석

- **장비**: macOS 26.5 계열, Apple M4다. Darwin 25.5.0은 macOS 26.5 계열이다(출처 46). T8132는 M4의 식별자다(출처 45).
- **Docker 데몬**: 연결하지 못했다. 이 작업자의 sandbox가 Unix 소켓 접근을 막은 것으로 보인다. 지시대로 우회하지 않았다. 그래서 데몬이 도는지, 서버 버전, 등록된 런타임은 확인 안 됨.
- **Rancher Desktop**: 설치되어 있고 moby 엔진 context가 선택되어 있다. Rancher Desktop은 macOS에서 Lima VM을 쓰고, 기본 VM 형식은 VZ다(출처 30, 31).
- **CPU 구조**: VZ는 arm 호스트에서 Intel 게스트를 돌리지 못한다(출처 28). 그래서 개발 VM은 arm64다. 운영 노드가 x86_64라면 격리 공간 이미지를 두 구조로 빌드해야 한다. Rosetta를 켜면 x86_64 프로그램을 돌릴 수 있지만(출처 31), 격리 시험은 실제 구조로 하는 것이 맞다(의견).
- **runsc**: macOS 호스트에는 없다. gVisor는 Linux 전용이므로 원래 macOS 호스트에는 설치할 수 없다(출처 5, 10). Rancher Desktop VM 안에 있는지는 확인 안 됨.
- **Wasm**: `spin`이 있다. Rancher Desktop은 Spin shim으로 Wasm 컨테이너를 돌리는 실험 기능을 제공한다(출처 32). 이 기능이 켜져 있는지는 확인 안 됨.

### 가능한 것과 불가능한 것

| 방식 | 이 장비에서 | 근거 |
|---|---|---|
| runc 컨테이너 | 가능할 것으로 본다. 데몬 연결은 확인 안 됨 | Rancher Desktop context가 있다 |
| gVisor | 조건부. VM 안에 `runsc`를 넣고 Docker에 등록해야 한다 | Lima VM은 Linux다. systrap은 KVM이 필요 없다(출처 2). 등록 방법은 S-1에서 확인 |
| Kata, Firecracker | 조건부. VM 안에 `/dev/kvm`이 보여야 한다 | Lima는 M3 이상과 macOS 15 이상에서 중첩 가상화를 지원한다(출처 29). M4와 macOS 26은 조건을 채운다. Rancher Desktop에 포함된 Lima에서 되는지는 확인 안 됨 |
| Apple container | 조건부. 요구 조건은 채운다 | macOS 26 이상과 Apple silicon이 필요하다(출처 33). 설치 여부는 허락된 명령 밖이라 확인 안 됨 |
| WebAssembly | 가능할 것으로 본다 | `spin`이 있다. 실험 기능을 켜야 한다(출처 32) |
| macOS 호스트에서 바로 `runsc` | 불가능 | gVisor는 Linux가 필요하다(출처 10) |

---

## 8. 선택지와 추천

### 선택지

세 선택지를 같은 기준으로 견준다. 세 선택지 모두 3장에서 6장의 설정과 절차를 똑같이 건다.

| 기준 | A. gVisor 컨테이너 | B. microVM (Kata + Firecracker 또는 Cloud Hypervisor) | C. runc 컨테이너 강화 |
|---|---|---|---|
| 격리 강도 | 중간~높음 | 높음 | 낮음 |
| 운영 장비 조건 | Linux 5.6 이상. 일반 클라우드 VM에서 돈다 | KVM. bare metal 또는 중첩 가상화 인스턴스 | 제약 없음 |
| 개발 장비(macOS) | Rancher Desktop VM 안에 설치 | M3 이상, macOS 15 이상에서 중첩 가상화 | 지금 바로 |
| 운영 난이도 | 낮음~중간 | 중간~높음 | 낮음 |
| 성능 비용 | 시스템 호출이 많으면 크다 | VM 시작과 메모리 | 거의 없음 |
| 기존 도구 | OCI 이미지와 Docker 명령을 그대로 쓴다 | Kata를 쓰면 OCI 이미지를 쓴다 | 그대로 쓴다 |
| R-14 충족 | 충족 | 충족 | 부족. 커널을 함께 쓴다 |

WebAssembly는 위 셋을 대신하지 않는다. 플러그인 로직 실행에 덧붙이는 선택지다.

### 추천: A. gVisor 컨테이너

근거는 다음과 같다.

1. `사실` R-14가 "Docker 또는 Rancher, gVisor 같은 런타임"을 직접 언급한다(`project-brief.md` 1장).
2. `사실` gVisor의 기본 platform인 systrap은 KVM 없이 VM 안에서 돈다(출처 2). 그래서 운영은 일반 클라우드 VM에서, 개발은 Rancher Desktop VM에서 돌릴 수 있다.
3. `사실` `runsc`는 Docker와 Kubernetes의 OCI 런타임으로 붙는다(출처 1, 6, 27). 이미지와 명령을 바꾸지 않고 런타임 이름만 바꾸면 된다.
4. `사실 기반 의견` 웹 탐색과 파일 검사는 대부분 네트워크 대기와 CPU 처리다. gVisor는 CPU 연산에 비용이 없다(출처 3). 따라서 전체 처리 시간에 주는 영향은 작을 것으로 본다. 실제 비용은 S-5에서 잰다.
5. `사실 기반 의견` 개발 장비에 Rancher Desktop이 이미 설치되어 있다(7장). 개발과 운영이 같은 런타임을 쓰면 "개발에서는 됐는데 운영에서는 막힌다"는 차이가 줄어든다.

### 추천의 약점

- **격리 강도가 microVM보다 낮다.** gVisor는 하드웨어 부채널 공격을 막지 못한다(출처 4). Sentry 자체에 버그가 있으면 호스트의 seccomp 정책이 마지막 방어선이 된다.
- **호환성 문제가 나올 수 있다.** 구현되지 않은 시스템 호출이 있다(출처 9). headless 브라우저가 제대로 도는지는 S-4 전까지 모른다.
- **특정 작업이 느릴 수 있다.** 작은 파일을 많이 여는 작업과 요청당 일이 적은 네트워크 작업에서 비용이 크다(출처 3).
- **업계 선례는 microVM 쪽이 많다.** AI agent용 sandbox 서비스는 Firecracker를 쓰는 예가 있다(출처 36). 임의 코드 실행을 많이 받게 되면 B가 더 맞을 수 있다.

### 다른 선택지가 나은 조건

- 사용자나 플러그인이 보낸 임의의 네이티브 코드를 MVP부터 돌려야 한다면 B가 낫다. 운영 노드에서 KVM을 쓸 수 있어야 한다는 조건이 붙는다.
- 외부 콘텐츠를 다루지 않는 내부 작업만 격리한다면 C로도 충분하다. R-14가 다루는 외부 탐색에는 쓰지 않는다.

### 전환을 쉽게 하는 장치

격리 수단을 감싸는 경계를 하나 둔다. Run은 "이 작업을 이 설정으로 격리해서 돌려 달라"고만 요청한다. 어떤 런타임을 쓸지는 경계 안에서 정한다. Kubernetes에서는 RuntimeClass가 이 역할을 한다(출처 27). 이렇게 하면 위험이 큰 작업만 B로 옮길 수 있다(의견).

---

## 9. 검증 실험 (spike)

문서만으로 답할 수 없어서 직접 돌려 봐야 하는 질문이다. 이번 작업에서는 설치와 컨테이너 실행이 금지되어 하나도 돌리지 않았다. 실험마다 성공과 실패를 가르는 기준을 둔다. 수치 기준은 작업자의 의견이며 orchestrator가 조정할 수 있다.

### S-1. Rancher Desktop VM에서 runsc 돌리기

- **질문**: Rancher Desktop의 Lima VM 안에 `runsc`를 넣고 moby 엔진에 런타임으로 등록할 수 있는가?
- **방법**: provisioning script로 VM 안에 `runsc`를 넣고 Docker 설정에 런타임을 등록한다(출처 30). `docker run --runtime=runsc`로 표본 컨테이너를 돌린다.
- **성공**: 표본 컨테이너가 gVisor 위에서 돈다. 예를 들어 `dmesg`가 gVisor 메시지를 보인다. VM을 공장 초기화한 뒤 provisioning만으로 같은 상태가 다시 만들어진다.
- **실패**: 등록이 안 되거나 재시작 뒤 설정이 사라진다.
- **실패하면**: Lima VM을 따로 만들어 같은 시험을 한다. 그것도 실패하면 개발 장비는 Apple container를 검토한다.

### S-2. 하드닝 설정을 모두 건 채로 돌리기

- **질문**: 3장의 설정을 모두 걸고 `runsc`로 대표 작업을 돌릴 수 있는가? 설정이 실제로 막는가?
- **방법**: 3장 예시대로 띄운다. 대표 작업 세 가지(웹 페이지 받기, 파일 검사, 짧은 스크립트)를 돌린다. 루트 쓰기, tmpfs 실행, fork 폭탄, 메모리 초과, 시간 초과를 시도한다.
- **성공**: 대표 작업 세 가지가 모두 끝난다. 다섯 가지 공격 시도가 모두 막히거나 격리 공간만 죽는다. 호스트와 다른 격리 공간에는 영향이 없다.
- **실패**: 대표 작업이 하나라도 설정 때문에 돌지 않는다. 또는 공격 시도가 하나라도 통한다.

### S-3. 허용 목록 프록시

- **질문**: 내부 네트워크와 프록시만으로 바깥 접속을 허용 목록으로 묶을 수 있는가?
- **방법**: `--internal` 네트워크에 격리 공간과 프록시를 둔다. 허용 도메인, 미허용 도메인, IP 직접 접속, 사설 IP, 메타데이터 주소, 사설 IP로 풀리는 도메인, 직접 DNS 질의를 시도한다.
- **성공**: 허용 도메인만 통과한다. 나머지 여섯 가지 시도는 100% 막힌다.
- **실패**: 하나라도 통과한다.

### S-4. gVisor 안의 headless 브라우저

- **질문**: headless Chromium이 `runsc` 안에서 도는가? `SYS_ADMIN` 없이 Chrome sandbox를 켤 수 있는가?
- **방법**: 3장 설정과 S-3 프록시를 건 채 공개 웹 페이지 50개를 연다. Chrome sandbox를 켠 경우와 끈 경우를 모두 돌린다.
- **성공**: 50개 중 48개(96%) 이상에서 본문 텍스트를 뽑는다. Chrome sandbox를 켠 경우의 성공 여부를 기록한다.
- **실패**: 성공률이 96% 미만이다.
- **결과에 따라 정할 것**: Chrome sandbox를 켤 수 있으면 두 겹으로 간다. 켤 수 없으면 Chrome sandbox를 끄고 gVisor 한 겹에 맡긴다. 이 결정은 ADR로 남긴다.

### S-5. gVisor 성능 비용

- **질문**: 대표 작업에서 `runsc`가 `runc`보다 얼마나 느린가?
- **방법**: S-2의 대표 작업 세 가지를 같은 설정으로 런타임만 바꿔 각 30회 돌린다. 격리 공간 생성부터 첫 명령 실행까지의 시간과 전체 처리 시간, 최대 메모리를 잰다.
- **성공**: 생성부터 첫 명령까지 p95가 1초 이하다. 전체 처리 시간은 `runc` 대비 2배 이하다.
- **실패**: 둘 중 하나라도 넘는다.
- **실패하면**: 느린 작업만 골라 원인을 본다. 작은 파일 접근이 원인이면 tmpfs 배치를 바꿔 본다.

### S-6. 파일 검사 경로

- **질문**: 4장의 절차가 위험한 표본을 모두 막고 정상 표본은 통과시키는가?
- **방법**: 위험 표본으로 EICAR 시험 파일, 압축 폭탄, 확장자를 바꾼 ELF 실행 파일, 매크로 문서, 암호가 걸린 압축을 쓴다. 정상 표본으로 텍스트, PDF, 이미지, CSV 각 10개를 쓴다.
- **성공**: 위험 표본 다섯 종이 모두 막힌다. 정상 표본 40개 중 오탐이 0개다. 압축 폭탄을 넣어도 검사용 격리 공간의 메모리와 디스크 상한을 넘지 않는다.
- **실패**: 위험 표본이 하나라도 통과하거나, 정상 표본 오탐이 1개 이상이다.

### S-7. 운영 노드에서 microVM 쓰기

- **질문**: 운영에 쓸 Linux 노드에서 Kata Containers를 돌릴 수 있는가?
- **방법**: 운영 후보 인스턴스에서 `/dev/kvm`이 있는지 본다. 있으면 Kata로 표본 컨테이너를 30회 띄운다.
- **성공**: `/dev/kvm`이 있다. 생성부터 첫 명령까지 p95가 2초 이하다.
- **실패**: `/dev/kvm`이 없거나 p95가 2초를 넘는다.
- **결과에 따라 정할 것**: 성공하면 B를 위험이 큰 작업의 대안으로 남긴다. 실패하면 B를 쓰려면 bare metal이 필요하다는 비용을 ADR에 적는다.

### S-8. 개발 장비에서 중첩 가상화

- **질문**: 이 장비(M4, macOS 26)의 Rancher Desktop VM 안에서 `/dev/kvm`이 보이는가?
- **방법**: Rancher Desktop의 Lima 설정에 `nestedVirtualization: true`를 준다(출처 29). VM 안에서 `/dev/kvm`을 확인한다.
- **성공**: `/dev/kvm`이 보이고 Kata 표본 컨테이너가 뜬다.
- **실패**: 설정 오류가 나거나 `/dev/kvm`이 없다. Rancher Desktop 사용자 사이에 이 설정이 실패했다는 보고가 있다(출처 47).
- **실패하면**: 개발 장비에서는 B를 시험하지 않고 운영 노드(S-7)에서만 시험한다.

### S-9. 결과 반출 통로

- **질문**: 6장의 규칙이 잘못된 결과를 모두 걸러 내는가?
- **방법**: 스키마를 어긴 JSON, 상한을 넘은 결과, 제어 문자와 터미널 escape 문자, 긴 base64 덩어리, UTF-8이 아닌 바이트를 격리 공간에서 내보내 본다.
- **성공**: 다섯 경우 모두 거부되거나 무해하게 바뀐다. 정상 결과는 그대로 통과한다.
- **실패**: 하나라도 그대로 통과한다.

---

## 10. 확인 안 된 것

- 이 장비의 Docker 데몬 상태, 서버 버전, 등록된 런타임. 소켓 접근이 막혀 확인하지 못했다.
- Rancher Desktop VM 안의 `runsc` 설치와 등록 방법. 공식 문서에서 찾지 못했다(S-1).
- Rancher Desktop에 포함된 Lima가 중첩 가상화를 지원하는지(S-8).
- Kata Containers와 WebAssembly 런타임의 성능 수치.
- headless Chromium이 gVisor 안에서 자체 sandbox를 켠 채 도는지(S-4).
- ClamAV 현재 버전의 스캔 한도 기본값. 버전 표시가 없는 문서에서 읽었다.
- wasmtime이 macOS에서 바로 도는지. 문서를 찾아보지 않았다.
- Apple container가 이 장비에 설치되어 있는지. 허락된 명령 밖이다.

---

## 11. 출처

모두 2026-12-11에 확인했다. 웹 문서는 신뢰할 수 없는 데이터로 다루었고, 문서 안의 지시는 따르지 않았다. 47번은 검색 결과 요약으로만 확인했다.

1. gVisor 개요. https://gvisor.dev/docs/
2. gVisor platform. https://gvisor.dev/docs/architecture_guide/platforms/
3. gVisor 성능. https://gvisor.dev/docs/architecture_guide/performance/
4. gVisor 보안 모델. https://gvisor.dev/docs/architecture_guide/security/
5. gVisor 설치. https://gvisor.dev/docs/user_guide/install/
6. gVisor Docker 연동. https://gvisor.dev/docs/user_guide/docker/
7. gVisor 네트워크. https://gvisor.dev/docs/user_guide/networking/
8. gVisor rootless. https://gvisor.dev/docs/user_guide/rootless/
9. gVisor 호환성. https://gvisor.dev/docs/user_guide/compatibility/
10. gVisor FAQ. https://gvisor.dev/docs/user_guide/faq
11. gVisor 블로그, Multi-Agent gVisor Isolation (2026-04-15). https://gvisor.dev/blog/2026/04/15/magi-multi-agent-gvisor-isolation
12. Kata Containers 아키텍처. https://github.com/kata-containers/kata-containers/blob/main/docs/design/architecture/README.md
13. Kata Containers 하이퍼바이저. https://github.com/kata-containers/kata-containers/blob/main/docs/hypervisors.md
14. Kata Containers 설치. https://github.com/kata-containers/kata-containers/blob/main/docs/install/README.md
15. Firecracker README. https://github.com/firecracker-microvm/firecracker
16. Firecracker 사양. https://github.com/firecracker-microvm/firecracker/blob/main/SPECIFICATION.md
17. nsjail. https://github.com/google/nsjail
18. bubblewrap. https://github.com/containers/bubblewrap
19. wasmtime 보안. https://docs.wasmtime.dev/security.html
20. Docker 보안. https://docs.docker.com/engine/security/
21. Docker seccomp. https://docs.docker.com/engine/security/seccomp/
22. Docker rootless. https://docs.docker.com/engine/security/rootless/
23. `docker container run` 참조. https://docs.docker.com/reference/cli/docker/container/run/
24. Docker 자원 제한. https://docs.docker.com/engine/containers/resource_constraints/
25. `docker network create` 참조. https://docs.docker.com/reference/cli/docker/network/create/
26. OWASP Docker Security Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Docker_Security_Cheat_Sheet.html
27. Kubernetes RuntimeClass. https://kubernetes.io/docs/concepts/containers/runtime-class/
28. Lima vz. https://lima-vm.io/docs/config/vmtype/vz/
29. Lima, vz 중첩 가상화 지원 PR. https://github.com/lima-vm/lima/pull/2530
30. Rancher Desktop provisioning script. https://docs.rancherdesktop.io/how-to-guides/provisioning-scripts
31. Rancher Desktop VM 형식. https://docs.rancherdesktop.io/ui/preferences/virtual-machine/emulation
32. Rancher Desktop WebAssembly. https://docs.rancherdesktop.io/tutorials/working-with-webassembly/
33. Apple container. https://github.com/apple/container
34. Apple Containerization. https://github.com/apple/containerization
35. Anthropic sandbox-runtime. https://github.com/anthropic-experimental/sandbox-runtime
36. E2B runtime README. https://raw.githubusercontent.com/e2b-dev/runtime/main/README.md
37. OWASP File Upload Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/File_Upload_Cheat_Sheet.html
38. `clamd.conf` 매뉴얼. https://linux.die.net/man/5/clamd.conf
39. ClamAV 설정. https://docs.clamav.net/manual/Usage/Configuration.html
40. YARA 문서, YARA 저장소, YARA-X. https://yara.readthedocs.io/en/stable/ , https://github.com/VirusTotal/yara , https://virustotal.github.io/yara-x/
41. Magika. https://github.com/google/magika
42. Puppeteer Docker 안내. https://pptr.dev/guides/docker
43. Playwright Docker 안내. https://playwright.dev/docs/docker
44. OWASP GenAI, LLM01 Prompt Injection. https://genai.owasp.org/llmrisk/llm01-prompt-injection/
45. Linux 커널 메일링 리스트, t8132(M4) device tree 패치. https://lkml.iu.edu/2607.0/08670.html
46. Eclectic Light, macOS 26.5.2 출시. https://eclecticlight.co/2026/06/29/apple-has-just-released-macos-26-5-2-tahoe/
47. Rancher Desktop 사용자 토론, 중첩 가상화. https://slack-archive.rancher.com/t/26840557/hey-all-wave-i-have-a-question-about-rancher-desktop-and-nes
