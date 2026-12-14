# JASCA

JASCA는 폐쇄망 Kubernetes에서 쓰는 취약점 관리 서비스입니다. CI와 서버 Trivy 스캔에서 나온 결과를 프로젝트 단위로 모아 상태를 추적하고, 예외를 승인하고, 새로 알려진 취약점을 다시 스캔하지 않고 반영합니다. v1.0.0은 이전 버전(v0.3.x, NestJS/Next.js)을 Go 단일 바이너리와 내장 React 웹으로 다시 만든 것입니다.

## 주요 기능

- **결과 수집**: Trivy JSON(취약점·설정 오류·비밀값), SARIF 2.1(Semgrep, Checkov 등), CycloneDX JSON SBOM을 업로드 API로 받습니다. SBOM은 받는 즉시 서버의 Trivy DB로 평가합니다. 파일 검사에서도 CycloneDX 또는 SPDX 2.x JSON을 단독으로 올리거나 앱과 같은 ZIP에 넣어 라이브러리 목록을 보완할 수 있습니다.
- **파일 분석**: 원본·압축 내부의 SHA-256, 실행 파일 의존성, 확장 프로그램 권한, 비밀정보 단서, 통신 주소, 라이선스와 검사 누락을 조회합니다. 관리자가 차단 해시, 기준 파일, 내부 호스트와 검토 라이선스를 설정할 수 있습니다.
- **서버 스캔**: 파일을 올리면 서버의 Trivy가 검사합니다. 압축 파일(zip, tar.gz, 7z 등), 설치 파일(msi, rpm, deb), JAR, 실행 파일, `docker save` 이미지 tar를 받고, 안에 든 압축 파일까지 풀어서 봅니다. 압축 파일 안에 든 이미지 tar는 이미지로 검사합니다. exe 설치 프로그램과 PyInstaller 실행 파일도 안을 풀어서 보고, Trivy가 읽지 못하는 Rust 실행 파일, Electron 앱, .NET 라이브러리, 번들 JavaScript는 JASCA가 구성 요소를 알아내 대조합니다.
- **[파일별 취약점과 코드 검토](docs/security-detection.md)**: package.json, requirements*.txt, MCP 설정에 고정된 패키지를 추가 대조합니다. 스크립트와 SKILL.md 등에서 찾은 HTTP 요청, 원격 리소스, 설치 구문은 이번 파일의 취약점 수와 구분해 표시합니다.
- **새 취약점 반영**: 관리자가 오프라인 Trivy DB를 올리면 저장된 모든 대상의 패키지 목록을 자동으로 다시 평가합니다. 공개 DB에 없는 취약점은 **사내 Advisory**(화면 또는 CSV)로 등록하면 기존 결과에도 즉시 적용됩니다.
- **결과 추적**: 대상별로 안정적인 결과 하나를 유지하고(열림, 해결됨, 위험 수용, 오탐), 사라진 결과는 자동으로 해결됨 처리하며, 다시 나타나면 재발로 표시합니다.
- **조치 기한과 담당자**: 열린 결과마다 담당자와 심각도별 조치 기한을 붙이고, 기한이 임박하거나 지난 결과를 홈·목록·알림으로 알려 줍니다.
- **조치 계획**: 프로젝트의 열린 취약점을 "어떤 패키지를 어느 버전으로 올리면 몇 건이 해결되는지"로 묶어 우선순위대로 보여 주고, 티켓에 붙일 글로 복사합니다.
- **악용 정보 (KEV · EPSS)**: 관리자가 올린 CISA KEV 목록과 EPSS 점수로, 실제 공격에 쓰이는 취약점을 **악용 확인**으로 표시해 같은 심각도 안에서 맨 위에 두고, 악용될 확률 순으로 정렬합니다. 조치 계획도 그런 취약점을 해결하는 패키지부터 보여 주고, 새로 등재되면 프로젝트에 알립니다.
- **패키지 찾기**: 저장된 패키지 목록에서 이름과 버전 조건으로 어느 프로젝트·대상이 그 패키지를 쓰는지 찾습니다. 취약점 DB에 아직 없는 취약점에도 바로 답합니다.
- **정책 게이트**: 프로젝트별 통과 기준을 업로드 응답에 담아 돌려줍니다. 판정 중 오류가 나면 실패로 처리합니다.
- **예외**: 요청, 보안 담당 승인, 만료일(최대 1년), 만료 7일 전 알림, 만료 시 자동 재오픈.
- **접근 제어**: 기본 거부. 프로젝트 멤버십(소유자, 멤버, 보기 전용)을 사용자 또는 Keycloak 그룹·부서 경로로 지정합니다.
- **Keycloak SSO**: OIDC, 부서·그룹 동기화, 구형 Keycloak(`/auth` 경로) 지원. 비상용 로컬 `admin` 한 계정만 따로 두고, 평소에는 관리 화면에서 꺼 둡니다. 한 계정은 한 곳에서만 접속합니다.
- **연동**: Mattermost·메일 알림, 사내 OpenAI 호환 LLM으로 조치 안내와 프로젝트 보고서(AI). 연동 비밀값은 배포 설정의 키(`JASCA_SECRET_KEY`)로 암호화해 DB에 저장합니다.
- **MCP**: AI 코딩·보안 에이전트가 MCP(Model Context Protocol, `/mcp`)로 JASCA를 씁니다. 사용자가 발급한 **개인 MCP 키**로 연결하면 에이전트는 그 사용자의 권한으로 조회하고, 프로젝트를 만들고, 보고서를 올리고, 담당자·기한과 예외를 다룹니다. 역할에 따라 도구가 달라져 보안 담당은 예외 승인, 관리자는 시스템 상태·서버 로그·사용자 관리 같은 운영 도구까지 씁니다. 프로젝트의 읽기 권한 API 토큰으로는 그 프로젝트만 조회합니다.
- **시스템 상태와 운영 알림**: DB, 저장 공간, Trivy DB, 스캔 대기열, 재평가, 알림 전송, Keycloak 동기화, 서버 로그를 한 화면에서 "정상·주의·문제"와 할 일로 보여 주고, 문제가 생기면 고른 채널로 한 번 알립니다. 취약점 DB가 오래되면 모든 사용자의 화면에 안내가 보이고, 결과마다 어느 날짜의 DB로 검사했는지 남습니다.
- **감사 로그**: 모든 쓰기를 행위자·IP와 함께 기록합니다.

## 구조

- Go 단일 바이너리(`net/http`, `pgx`)가 API와 내장 React 웹(Vite, TypeScript)을 함께 제공합니다.
- 데이터는 PostgreSQL 17에 저장하고 스키마는 시작할 때 `migrations/`의 SQL로 자동 적용합니다.
- 이미지는 `FROM scratch`, 일반 사용자(10001), 읽기 전용 루트 파일 시스템이며 Trivy 실행 파일을 포함합니다.
- 스캔 큐, 재평가, 알림 전송, 예외 만료는 프로세스 안 작업자가 DB 상태를 보며 처리합니다. 그래서 **replicas는 1**입니다.
- Trivy 취약점 DB와 스캔 작업 폴더는 PVC `jasca-data`(`/data`)에 둡니다. DB는 서버가 내려받지 않고 관리자가 올립니다.

## 빠른 시작 (Kubernetes, 폐쇄망)

서비스 이미지(`jasca-vX.Y.Z.tar.gz`), `jasca.yaml`, 취약점 DB(`db.tar.gz`)를 반입합니다. Java 검사에는 `javadb.tar.gz`도 필요합니다. 악용 정보는 `known_exploited_vulnerabilities.json`과 `epss_scores-current.csv.gz`로 갱신합니다. PostgreSQL은 기존 서버(13 이상)를 사용합니다. 전체 절차(이미지 반입, Keycloak 설정, Trivy DB 올리기, 업그레이드, 백업)는 **[DEPLOY-OFFLINE.md](DEPLOY-OFFLINE.md)** 를 보세요.

```sh
kubectl create namespace jasca
# jasca.yaml: JASCA_BOOTSTRAP_PASSWORD, DB 접속 정보(JASCA_DB_*), Ingress host 변경
kubectl -n jasca apply -f jasca.yaml
```

접속해 `admin`으로 로그인한 뒤(`/login?local=1`) **관리 → Trivy DB**에서 DB를 올립니다.

## CI에서 업로드

프로젝트 **설정 → API 토큰**에서 `upload` 권한 토큰(`jsc_...`)을 만들어 CI 비밀 변수 `JASCA_TOKEN`에 넣습니다. 프로젝트 **설정 → CI 연동**에서 복사용 명령을 만들 수도 있습니다.

```sh
trivy image --format json --scanners vuln,secret -o trivy.json "$IMAGE:$TAG"
curl -fsS -X POST -H "Authorization: Bearer $JASCA_TOKEN" --data-binary @trivy.json \
  "https://jasca.example.internal/api/v1/projects/<프로젝트 키>/scans?target=$IMAGE&kind=image&ref=$TAG&scanners=vuln,secret" \
  | tee jasca.json
grep -q '"passed":true' jasca.json   # 정책을 통과하지 못하면 종료 코드 1
```

- gzip으로 보내려면 `gzip -c trivy.json | curl ... -H "Content-Encoding: gzip" --data-binary @- "<주소>"`.
- 쿼리: `target`(대상 이름), `kind`(`image`, `repo`, `fs`, `sbom`), `ref`(태그나 커밋), `format`(자동 감지를 건너뜀), `scanners`(`vuln`, `misconfig`, `secret`).
- `scanners`는 이 보고서가 그 종류를 **끝까지 검사했다**는 표시입니다. Trivy JSON은 결과가 들어 있는 종류만 완전한 것으로 보므로, 결과가 0건이어도 이전에 열려 있던 결과를 해결됨으로 바꾸려면 실제로 돌린 스캐너를 적으세요. 돌리지 않은 스캐너는 적지 마세요(그 종류의 열린 결과가 잘못 해결됨 처리됩니다).
- 응답: `{"scan_id", "target_id", "summary", "policy":{"passed","reasons"}, "duplicate"}`. 같은 보고서를 10분 안에 다시 올리면 기존 스캔을 돌려줍니다(`duplicate: true`).

## 문서

- [DEPLOY-OFFLINE.md](DEPLOY-OFFLINE.md): 설치, Keycloak, Trivy DB, 업그레이드, 백업
- [docs/admin-guide.md](docs/admin-guide.md): 관리 화면 안내
- [docs/user-guide.md](docs/user-guide.md): 사용자 안내
- [docs/maintaining.md](docs/maintaining.md): 유지보수(형식, 버전 비교, Advisory, 테스트, 릴리스)
- [CHANGELOG.md](CHANGELOG.md), [RELEASE-NOTES.md](RELEASE-NOTES.md)

## 라이선스

MIT. 이미지에 들어 있는 서드파티(Trivy 등)의 라이선스는 이미지의 `/licenses/`에 있습니다.
