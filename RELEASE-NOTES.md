# JASCA v1.8.0

파일 검사에서 **어떤 구성 요소를 확인했고 어디까지 검사했는지** 살펴볼 수 있습니다.

- CycloneDX와 SPDX 2.x JSON, .NET 프로젝트의 고정 버전을 오프라인 취약점 DB와 대조합니다. 압축파일 안의 SBOM도 읽고 중복 집계를 줄입니다.
- 실행파일과 플러그인의 메타데이터, 권한, 외부 통신 흔적, 라이선스, 에이전트 지시문을 검토할 수 있습니다. 정적 분석 단서는 취약점 확정 건수와 구분합니다.
- 비밀정보가 탐지된 검사에서는 원본 보고서를 제공하지 않습니다. SHA-256 차단 목록 일치와 기준 해시 불일치는 정책 실패로 표시합니다.
- 파일 경로와 구성 요소 검색을 추가했습니다. 검사 범위가 불완전하면 기존 취약점의 자동 해결을 보류합니다.

## 설치 및 업그레이드

SHA256SUMS로 다운로드를 검증하고 DEPLOY-OFFLINE.md에 따라 jasca-v1.8.0.tar.gz와 jasca.yaml을 사용하세요. 기존 설치는 PostgreSQL을 먼저 백업하고 같은 DB와 PVC를 유지하세요. 시작 시 마이그레이션 013이 scans 테이블에 file_review 열을 추가합니다. 기존 검사에 새 분석 결과가 필요하면 다시 검사하세요. 기존 PostgreSQL 서버를 사용하며 PostgreSQL 이미지와 매니페스트는 배포 파일에서 제외했습니다.

## 오프라인 검사 데이터

압축을 풀지 않고 **관리 → Trivy DB**에서 각각 업로드하세요.

| 파일 | 업로드 위치 | 데이터 기준일(UTC) |
|---|---|---|
| db.tar.gz | 취약점 DB (서버 검사 필수) | 2026-12-14 |
| javadb.tar.gz | Java DB (JAR·WAR·EAR 검사) | 2026-12-14 |
| known_exploited_vulnerabilities.json | 악용 정보 → CISA KEV | 2026-12-11 |
| epss_scores-current.csv.gz | 악용 정보 → EPSS | 2026-12-13 |

출처는 Aqua Security Trivy DB와 Java DB, CISA KEV, FIRST EPSS입니다. 시간이 지나면 배포 가이드에 따라 새 데이터로 갱신하세요.
