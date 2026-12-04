# Archive fixtures

Every archive here holds the same two files: `usr/share/demo/readme.txt` (`demo\n`) and the executable
`usr/bin/demo` (`#!/bin/sh\necho demo\n`). They were made in an `alpine:3.24` container
(`apk add 7zip dpkg rpm tar bzip2`), from a directory `tree/` with those two files:

| File | Command |
|---|---|
| `demo.7z` | `cd tree && 7z a demo.7z usr` |
| `demo-enc.7z` | `7z a -pSECRET demo-enc.7z usr` (file data encrypted) |
| `demo-enc-names.7z` | `7z a -pSECRET -mhe=on demo-enc-names.7z usr` (names encrypted too) |
| `demo.tar.bz2` | `tar cjf demo.tar.bz2 usr` |
| `demo.deb` | `dpkg-deb -Zxz --root-owner-group --build deb demo.deb` (`deb/` = the tree plus `DEBIAN/control`) |
| `demo.rpm` | `rpmbuild --define "_binary_payload w6.gzdio" --define "__os_install_post %{nil}" -bb demo.spec` |
| `demo-zstd.rpm` | the same with `_binary_payload w19.zstdio` |

`empty.cfb` is a compound file (the container of .doc, .xls and .msi) with a root entry and nothing else: a
compound file that is no installer. The other formats (zip, tar, gzip, xz, zstd, cpio, asar) are written by the
tests themselves; the installer and cabinet fixtures are in `internal/msi/testdata`.

## Windows executables

Built with the C# compiler that ships with Windows (`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`) from
the sources in `src/`:

| File | Command |
|---|---|
| `dotnet-lib.dll` | `csc /target:library /optimize+ /out:Newtonsoft.Json.dll src\dotnet-lib.cs` — a stand-in assembly named `Newtonsoft.Json` whose ProductVersion is `12.0.1+509643a8…`, so that it is identified as that NuGet package |
| `dotnet-setup.exe` | `csc /target:exe /optimize+ /out:dotnet-setup.exe /resource:Newtonsoft.Json.dll,Newtonsoft.Json.dll /resource:costura.newtonsoft.json.dll.compressed,costura.newtonsoft.json.dll.compressed /resource:readme.txt,readme.txt src\dotnet-setup.cs`, then `demo.7z` and `../../internal/msi/testdata/stored.cab` appended (`copy /b dotnet-setup.exe+demo.7z+stored.cab`). `costura….compressed` is the DLL as a raw deflate stream, as Costura.Fody stores it; `readme.txt` is text and is not written out |
