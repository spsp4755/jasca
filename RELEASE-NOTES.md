# JASCA v1.8.1

내장 Trivy의 Zstandard 압축 해제 라이브러리에서 발견된 HIGH 취약점 [CVE-2026-116591](https://github.com/advisories/GHSA-fpmh-frq8-7rj8)을 수정했습니다. github.com/klauspost/compress를 v1.20.1에서 v1.20.5로 올렸습니다.

배포 스크립트는 이제 동봉한 취약점 DB로 최종 서비스 이미지 파일을 검사합니다. HIGH 또는 CRITICAL이 탐지되면 릴리스 준비를 중단합니다.

## 설치 및 업그레이드

SHA256SUMS로 파일을 검증하고 DEPLOY-OFFLINE.md에 따라 jasca-v1.8.1.tar.gz와 jasca.yaml을 사용하세요. v1.8.0 사용자는 기존 DB와 PVC, 설정을 유지하고 서비스 이미지만 교체하면 됩니다. v1.8.0과 같은 검사 데이터를 사용 중이라면 다시 업로드할 필요가 없습니다. PostgreSQL은 기존 서버를 사용합니다.

## 오프라인 검사 데이터

압축을 풀지 않고 **관리 → Trivy DB**에서 각각 업로드하세요.

| 파일 | 업로드 위치 | 데이터 기준일(UTC) |
|---|---|---|
| db.tar.gz | 취약점 DB (서버 검사 필수) | 2026-12-14 |
| javadb.tar.gz | Java DB (JAR·WAR·EAR 검사) | 2026-12-14 |
| known_exploited_vulnerabilities.json | 악용 정보 → CISA KEV | 2026-12-11 |
| epss_scores-current.csv.gz | 악용 정보 → EPSS | 2026-12-13 |

출처는 Aqua Security Trivy DB와 Java DB, CISA KEV, FIRST EPSS입니다. 시간이 지나면 배포 가이드에 따라 새 데이터로 갱신하세요.
