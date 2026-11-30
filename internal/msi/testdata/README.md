# Fixtures of internal/msi

The content of every file inside these fixtures comes from `fixtureFiles()` in `msi_test.go`; the tests regenerate
it and compare byte for byte. To rebuild the fixtures (only needed when `fixtureFiles()` changes):

1. Write the sources to a directory Windows can see:

   ```sh
   JASCA_MSI_FIXTURE_DIR=/mnt/c/Users/<you>/AppData/Local/Temp/fix go test ./internal/msi/ -run TestFixtureSources
   ```

2. Cabinets, with Windows' own `makecab.exe` (run in that directory; the files are CRLF text):

   `lzx.ddf` → `lzx.cab` (one folder, several frames, a verbatim and an aligned-offset block, E8 translation on)

   ```
   .OPTION EXPLICIT
   .Set CabinetNameTemplate=lzx.cab
   .Set DiskDirectoryTemplate=.
   .Set Cabinet=on
   .Set Compress=on
   .Set CompressionType=LZX
   .Set CompressionMemory=21
   .Set MaxDiskSize=0
   .Set UniqueFiles=off
   noise.bin noise.bin
   records.bin records.bin
   text.txt text.txt
   code.bin code.bin
   small.txt small.txt
   sub\nested.txt sub\nested.txt
   ```

   `mszip.ddf` → `mszip.cab`: the same with `.Set CompressionType=MSZIP` and no `CompressionMemory` line.

   `stored.ddf` → `stored.cab`: `.Set Compress=off` instead of the three compression lines, and only the last two
   files (stored data does not shrink).

   ```sh
   makecab.exe /F lzx.ddf && makecab.exe /F mszip.ddf && makecab.exe /F stored.ddf
   ```

3. Installer, with `wixl` from msitools 0.106 (`apk add msitools` in an `alpine:3.24` container). It embeds an
   MSZIP cabinet; LZX inside an installer is covered by `TestRealInstaller` with a file of your own.

   ```sh
   head -c 8000 text.txt > text8k.txt && head -c 8000 code.bin > code8k.bin
   wixl -o fixture.msi fixture.wxs
   ```

   `fixture.wxs`:

   ```xml
   <?xml version="1.0" encoding="utf-8"?>
   <Wix xmlns="http://schemas.microsoft.com/wix/2006/wi">
     <Product Id="6f1b5a0e-0000-4000-8000-000000000000" Name="Fixture" Language="1033" Version="1.0.0" Manufacturer="Fixture" UpgradeCode="6f1b5a0e-0000-4000-8000-000000000001">
       <Package InstallerVersion="200" Compressed="yes"/>
       <Media Id="1" Cabinet="files.cab" EmbedCab="yes"/>
       <Directory Id="TARGETDIR" Name="SourceDir">
         <Directory Id="ProgramFilesFolder">
           <Directory Id="INSTALLDIR" Name="Fixture">
             <Component Id="Main" Guid="6f1b5a0e-0000-4000-8000-000000000002">
               <File Id="TextFile" Source="text8k.txt" Name="text.txt"/>
               <File Id="SmallFile" Source="small.txt" Name="small.txt"/>
             </Component>
             <Directory Id="BinDir" Name="bin">
               <Component Id="Bin" Guid="6f1b5a0e-0000-4000-8000-000000000003">
                 <File Id="CodeFile" Source="code8k.bin" Name="code.bin"/>
               </Component>
             </Directory>
             <Directory Id="SubDir" Name="sub">
               <Component Id="Sub" Guid="6f1b5a0e-0000-4000-8000-000000000004">
                 <File Id="NestedFile" Source="sub/nested.txt" Name="nested.txt"/>
               </Component>
             </Directory>
           </Directory>
         </Directory>
       </Directory>
       <Feature Id="All" Level="1">
         <ComponentRef Id="Main"/>
         <ComponentRef Id="Bin"/>
         <ComponentRef Id="Sub"/>
       </Feature>
     </Product>
   </Wix>
   ```

## A real installer

`TestRealInstaller` extracts any installer and compares every path and SHA-256 with a list made by msiextract:

```sh
mkdir out && cd out && msiextract ../app.msi && find . -type f | sort | xargs sha256sum > ../app.sha256
JASCA_TEST_MSI=app.msi JASCA_TEST_MSI_SUMS=app.sha256 go test ./internal/msi/ -run TestRealInstaller -v
```

msiextract names a few well-known folders itself ("Program Files" for `ProgramFilesFolder`); this package uses the
names the Directory table gives, so such a folder whose name is "." is simply left out.
