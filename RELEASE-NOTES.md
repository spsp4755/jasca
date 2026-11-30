# JASCA v1.5.0

스캔하기 화면이 **어떤 파일이든 받는** 릴리스입니다. 전에는 zip, tar, tar.gz와 이미지 tar만 받았고, 그 안에서도 패키지 잠금 파일과 JAR만 읽었습니다. 이제 설치 파일(msi, rpm, deb)과 7z 같은 형식을 풀어서 보고, 설치된 패키지와 Go 실행 파일을 읽고, Trivy가 읽지 못하는 Rust 실행 파일과 번들 JavaScript에서는 JASCA가 직접 구성 요소를 알아내 취약점 DB와 대조합니다.

**이미지만 바꾸면 됩니다.** DB 스키마와 `jasca.yaml` 설정은 바뀌지 않습니다.

## 바뀐 것

### 어떤 파일이든 올립니다

- **파일 종류는 확장자가 아니라 내용으로 알아냅니다.** 확장자가 없거나 달라도 됩니다.
- **풀어서 보는 형식**: `zip`(jar, war, nupkg, whl, crx, vsix 등 zip 기반 파일 포함), `tar`, `tar.gz`/`tgz`, `tar.bz2`, `tar.xz`, `tar.zst`, `7z`, Windows 설치 파일 `msi`와 `cab`, Linux 패키지 `rpm`과 `deb`, Electron 앱의 `asar`, `cpio`. 자기 풀림 zip(exe)도 풉니다.
- **안에 든 압축 파일도 풉니다**(3단계까지). 배포 묶음 zip 안의 tar.gz, msi 안의 zip 같은 경우입니다. 결과의 경로에는 `setup.msi!/app/…`처럼 `!`로 표시됩니다. 풀지 못한 것이 있으면 몇 개가 빠졌는지 경고로 나옵니다.
- **그 밖의 파일은 파일 하나로 검사합니다**: JAR 하나, 실행 파일 하나, 잠금 파일, SBOM 등.
- 압축 해제 상한(`JASCA_MAX_EXTRACT_MB`)과 파일 수 상한은 안쪽 압축 파일까지 합쳐서 적용합니다. 상위 폴더를 가리키는 경로와 절대 경로는 전과 같이 거부합니다.

### Trivy가 읽을 수 있는 것은 모두 읽습니다

- 전에는 잠금 파일(`package-lock.json`, `go.mod`, `pom.xml` 등)과 JAR/WAR/EAR만 읽었습니다. 이제 **설치된 패키지**(`node_modules`, Python 패키지)와 **Go로 만든 실행 파일**, 폴더 안의 SBOM 파일도 읽습니다.
- 잠금 파일이 있는 폴더 아래에서는 같은 종류의 설치된 패키지를 다시 세지 않습니다(예: `package-lock.json` 옆의 `node_modules`). JAR는 전과 같이 항상 따로 봅니다.
- 그래서 잠금 파일 없이 `node_modules`만 든 묶음, Go 실행 파일만 든 배포 zip, JAR 하나도 결과가 나옵니다.

### Trivy가 읽지 못하는 파일은 JASCA가 구성 요소를 알아냅니다

- **Rust로 만든 실행 파일**(exe, ELF, Mach-O): 실행 파일에 남은 라이브러리 소스 경로에서 이름과 버전을 읽습니다.
- **하나로 합치거나 복사해 넣은 JavaScript**: 파일에 남은 머리말에서 읽습니다. jQuery, jQuery UI, Bootstrap, AngularJS, Vue, React DOM, Moment, Axios, DOMPurify, Handlebars, Underscore, Backbone, markdown-it, pdf.js, core-js, highlight.js, Chart.js, D3, Knockout, Select2, JSZip, marked, Socket.IO 등 20여 종입니다.
- 알아낸 구성 요소는 Trivy DB로 대조하고, 스캔 결과에 **"표시로 구성 요소 N개를 알아냈습니다"** 안내가 붙습니다. 추정이므로 표시가 남지 않은 구성 요소는 빠질 수 있습니다.
- 시험한 예: Rust 실행 파일 두 개가 든 271MB msi는 구성 요소 328개를 5초 안에 알아냈고, 잠금 파일이 없는 Chrome 확장 zip에서는 복사해 넣은 라이브러리 3종을 알아냈습니다.

### 검사하지 못한 것은 그대로 알려 줍니다

- 구성 요소를 알려 주는 정보를 하나도 찾지 못하면 **"파일 N개를 확인했지만 … 검사하지 못했습니다"** 경고가 나오고, 전과 같이 정책을 통과로 판정하지 않습니다.
- exe 설치 프로그램을 올리면 설치한 폴더를 zip으로 묶어 올리라고 안내합니다.
- 암호가 걸린 zip과 7z는 암호가 걸려 있다고 알려 줍니다.

## 검사할 수 없는 것

- 표시가 없는 실행 파일(C/C++로 만든 exe·dll 등)과 머리말이 지워진 JavaScript. 안에 든 라이브러리를 알 방법이 없습니다.
- `exe` 설치 프로그램(NSIS, Inno Setup), `rar`, `egg`/`alz`, 암호가 걸린 압축 파일. 설치 프로그램은 PC에 설치한 뒤 설치된 폴더를 zip으로 묶어 올리면 됩니다.
- 여러 파일로 나뉜 cab 묶음. 한 파일로 된 msi와 cab만 풉니다.

## 업그레이드 안내

`DEPLOY-OFFLINE.md`의 "업그레이드"를 따릅니다. v1.1.x~v1.4.0에서 바로 올려도 됩니다.

1. `jasca-v1.5.0.tar.gz`를 워커에 반입하고, 쓰던 `jasca.yaml`의 이미지 태그를 `jasca:v1.5.0`으로 바꿔 적용합니다(`kubectl apply -f jasca.yaml`).
2. 로그인 화면 아래에 `JASCA v1.5.0`이 보이면 스캔 한 건으로 확인합니다.
3. **관리 → Trivy DB**에서 첨부된 `db.tar.gz`, `javadb.tar.gz`와 악용 정보 두 파일을 올립니다(모두 릴리스 날짜 기준 새 파일입니다).

- GitLab에 소스를 올릴 때는 `git -c credential.helper= push gitlab main --tags`를 씁니다.

## 알려 둘 점

- **전에 올린 대상을 다시 올리면 결과가 늘 수 있습니다.** 전에는 보지 않던 설치된 패키지와 실행 파일을 읽기 때문입니다. 이미 저장된 결과는 다시 올릴 때까지 그대로이고, 재평가(새 DB로 다시 대조)도 저장된 패키지 목록으로만 합니다.
- 서버 스캔 한 건에 Trivy를 두 번(구성 요소를 알아냈으면 세 번) 실행합니다. 스캔 옵션과 제한 시간은 전체에 함께 적용됩니다.
- msi 안의 파일 이름에 한글이 있으면 그 글자가 `_`로 바뀌어 결과 경로에 나옵니다. 검사에는 영향이 없습니다.
- 서비스 이미지에 Go 라이브러리 세 개(xz, zstd, 7z 풀기)가 추가되었습니다. 라이선스는 이미지의 `/licenses`에 있습니다.
