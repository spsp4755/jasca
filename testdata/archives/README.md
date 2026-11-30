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
