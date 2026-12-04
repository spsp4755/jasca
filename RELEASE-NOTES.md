# JASCA v1.6.0

**데스크톱 앱 릴리스 파일**(exe 설치 프로그램, Electron 앱, .NET 프로그램, PyInstaller 프로그램)을 스캔하는 릴리스입니다. 전에는 이런 파일을 올리면 대부분 "구성 요소를 알려 주는 정보가 없어 취약점을 검사하지 못했습니다"로 끝났습니다. 이제 실행 파일 안에 든 파일을 꺼내고, Electron 버전과 .NET 라이브러리를 알아내 취약점 DB와 대조합니다.

**이미지만 바꾸면 됩니다.** DB 스키마와 `jasca.yaml` 설정은 바뀌지 않습니다.

## 바뀐 것

### exe 안에 든 파일을 꺼냅니다

- **.NET 프로그램이 리소스로 품은 파일**: 자체 제작 설치 프로그램처럼 DLL·exe를 리소스로 넣어 둔 경우, 그리고 Costura.Fody로 합친 DLL(`.compressed`).
- **exe 뒤에 붙은 7z·cab**: electron-builder로 만든 NSIS 설치 파일(앱 묶음이 압축하지 않은 7z로 들어 있음), 7z 자기 풀림 exe, WiX 번들의 cab.
- **Win32 리소스에 든 압축 파일**(Squirrel 설치 파일의 패키지 등).
- **PyInstaller로 만든 프로그램**(Windows exe, Linux 실행 파일): 안에 든 라이브러리와 데이터 파일을 꺼냅니다. 그 안의 `*.dist-info`로 Trivy가 Python 패키지와 버전을 읽습니다.
- 꺼낸 파일은 결과 경로에 `setup.exe!/…`처럼 나오고, 그 안의 압축 파일(7z 안의 `app.asar` 등)도 이어서 풉니다. 아이콘, 문자열, 텍스트 리소스는 꺼내지 않습니다.

### 구성 요소를 더 알아냅니다

- **Electron 앱**: 실행 파일에 든 Electron 버전을 읽어 npm `electron` 패키지로 대조합니다. Electron에 들어 있는 Chromium과 Node.js의 취약점이 여기에 나옵니다.
- **.NET 라이브러리(DLL)**: 어셈블리 이름과 제품 버전으로 NuGet 패키지를 알아냅니다(예: `Newtonsoft.Json.dll` → `Newtonsoft.Json 12.0.1`). WebView2처럼 DLL 이름과 패키지 이름이 다른 경우는 따로 맞춥니다. 같은 폴더에 `.deps.json`이 있으면 Trivy가 읽으므로 건너뜁니다.
- 스캔 결과의 안내에는 실제로 쓴 방법만 나옵니다(예: "구성 요소 1개를 알아냈습니다(.NET 라이브러리의 버전 정보)").

### 시험한 파일

| 파일 | 전 | 지금 |
|---|---|---|
| .NET 자체 제작 설치 파일(WebView2 앱) | 정보 없음 | WebView2 1.0.4370.26 확인, 0건 |
| electron-builder NSIS 설치 파일(124MB) | 정보 없음 | npm 패키지 89개(Electron 42.3.3 포함), 57건 |
| electron-builder NSIS 설치 파일(617MB) | 정보 없음 | Electron, Rust 라이브러리 수백 개 확인 |
| PyInstaller 프로그램(requests 2.25.1) | 정보 없음 | requests 2.25.1 확인, 4건 |

## 검사할 수 없는 것

- **Inno Setup 설치 파일, 데이터를 압축한 NSIS 설치 파일**: 형식을 풀 수 없습니다. 설치한 폴더를 zip으로 묶어 올리면 됩니다.
- **설치할 때 인터넷에서 앱을 내려받는 설치기**: 설치기 안에 앱이 들어 있지 않습니다. 설치한 폴더를 올리세요.
- C/C++로 만든 실행 파일, 머리말이 지워진 JavaScript, `rar`, `egg`/`alz`, 암호가 걸린 압축 파일은 전과 같이 검사할 수 없습니다.

## 업그레이드 안내

`DEPLOY-OFFLINE.md`의 "업그레이드"를 따릅니다. v1.1.x~v1.5.0에서 바로 올려도 됩니다.

1. `jasca-v1.6.0.tar.gz`를 워커에 반입하고, 쓰던 `jasca.yaml`의 이미지 태그를 `jasca:v1.6.0`으로 바꿔 적용합니다(`kubectl apply -f jasca.yaml`).
2. 로그인 화면 아래에 `JASCA v1.6.0`이 보이면 스캔 한 건으로 확인합니다.
3. **관리 → Trivy DB**에서 첨부된 `db.tar.gz`, `javadb.tar.gz`와 악용 정보 두 파일을 올립니다(모두 릴리스 날짜 기준 새 파일입니다).

- GitLab에 소스를 올릴 때는 `git -c credential.helper= push gitlab main --tags`를 씁니다.

## 알려 둘 점

- **전에 올린 exe·데스크톱 앱 파일을 다시 올리면 결과가 생길 수 있습니다.** 전에는 꺼내지 못하던 파일과 알아내지 못하던 구성 요소를 보기 때문입니다.
- .NET 라이브러리의 버전은 DLL에 적힌 제품 버전입니다. NuGet으로 받은 라이브러리는 대부분 패키지 버전과 같지만, 오래된 일부 라이브러리는 달라서 빠지거나 다르게 나올 수 있습니다.
- Electron 앱의 결과는 그 앱이 쓰는 Electron 버전 기준입니다. 앱 회사가 Chromium 패치를 따로 넣었는지는 알 수 없습니다.
