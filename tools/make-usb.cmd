@echo off
setlocal EnableExtensions
rem winject media writer - turns a USB stick into the legacy S2C install stick.
rem
rem   make-usb.cmd DISK [FAT32^|NTFS] [STAGEDIR]
rem     DISK     disk number of the stick (diskpart list disk)
rem     FAT32    BIOS and UEFI boot (default)
rem     NTFS     BIOS boot only, holds one install image over 4 GB
rem     STAGEDIR staging folder: tools\build-media.sh output, or an LTSC tree with the tools added
rem
rem Exit codes: 2 usage or aborted, 3 staging incomplete, 4 diskpart, 5 copy, 6 bootsector.

set "DISK=%~1"
set "FS=%~2"
set "STAGE=%~3"
if "%DISK%"=="" goto usage
if "%FS%"=="" set "FS=FAT32"
if "%STAGE%"=="" set "STAGE=F:\s2c\media"
set "FSOK="
for %%c in (FAT32 NTFS) do if /i "%FS%"=="%%c" set "FSOK=1"
if not defined FSOK goto usage
if not exist "%STAGE%\bootmgr" goto nostage
if not exist "%STAGE%\boot\bcd" goto nostage
if not exist "%STAGE%\boot\boot.sdi" goto nostage
if not exist "%STAGE%\sources\boot.wim" goto nostage
if not exist "%STAGE%\legacy-install.cmd" goto nostage
rem An empty sources folder stages a stick that boots and then has nothing to install.  Any of the install
rem images counts: the S2C split/renamed set, or a pristine media image used as-is (the LTSC route keeps
rem install.wim untouched because 19044 has no hardware check to work around).
set "IMG="
if exist "%STAGE%\sources\install-custom.swm" set "IMG=%STAGE%\sources\install-custom.swm"
if not defined IMG if exist "%STAGE%\sources\install.swm" set "IMG=%STAGE%\sources\install.swm"
if not defined IMG if exist "%STAGE%\sources\install-custom.wim" set "IMG=%STAGE%\sources\install-custom.wim"
if not defined IMG if exist "%STAGE%\sources\install.wim" set "IMG=%STAGE%\sources\install.wim"
if not defined IMG if exist "%STAGE%\sources\install.esd" set "IMG=%STAGE%\sources\install.esd"
if not defined IMG goto nostage
rem FAT32 caps one file at 4 GB, so measure the image instead of trusting the file name: the S2C single wim is
rem over the limit and must be split, the LTSC install.wim (3.78 GiB) is under it and needs no surgery.
set "IBYTES=0"
for %%F in ("%IMG%") do set "IBYTES=%%~zF"
if /i not "%FS%"=="FAT32" goto fsok
if "%IBYTES%" GTR "4294967295" goto toobig
:fsok

echo.
echo Staging folder : %STAGE%
echo Target         : disk %DISK%, %FS%, one partition, bootable
echo Install image  : %IMG% (%IBYTES% bytes)
echo.
echo Volumes now mounted, so you can recognise the stick:
echo list volume> "%TEMP%\mu-lv.cmd"
diskpart /s "%TEMP%\mu-lv.cmd"
del "%TEMP%\mu-lv.cmd" >nul 2>&1
echo.
echo list disk> "%TEMP%\mu-dk.cmd"
diskpart /s "%TEMP%\mu-dk.cmd"
del "%TEMP%\mu-dk.cmd" >nul 2>&1
echo.
echo Everything on disk %DISK% will be erased. Check the size above before continuing.
set "ANS="
set /p ANS=Type the disk number %DISK% to continue: 
if not "%ANS%"=="%DISK%" (
  echo Aborted, nothing was written.
  exit /b 2
)

rem A previous partial run leaves V: mounted on a half-written volume, and diskpart then answers
rem "clean" with access denied.  Drop the letter first; nothing mounted there is the normal case.
> "%TEMP%\mu-rm.cmd" echo select volume V
>> "%TEMP%\mu-rm.cmd" echo remove letter=V
diskpart /s "%TEMP%\mu-rm.cmd" >nul 2>&1
del "%TEMP%\mu-rm.cmd" >nul 2>&1
> "%TEMP%\mu-dp.cmd" echo select disk %DISK%
>> "%TEMP%\mu-dp.cmd" echo clean
>> "%TEMP%\mu-dp.cmd" echo convert mbr
>> "%TEMP%\mu-dp.cmd" echo create partition primary
>> "%TEMP%\mu-dp.cmd" echo active
>> "%TEMP%\mu-dp.cmd" echo format quick fs=%FS% label=S2C-LEGACY
>> "%TEMP%\mu-dp.cmd" echo assign letter=V
echo.
diskpart /s "%TEMP%\mu-dp.cmd"
if errorlevel 1 (
  echo diskpart failed - the stick was not written.
  exit /b 4
)

rem Right after "assign letter=V" the fresh volume is not always openable yet, and robocopy then
rem reports "the volume does not contain a recognized file system".  Wait for it instead of failing.
set "TRIES=0"
:waitv
if exist "V:\" goto havev
set /a TRIES+=1
if %TRIES% GTR 20 (
  echo V: never became available after diskpart assigned it; the stick was not written.
  exit /b 5
)
ping -n 2 127.0.0.1 >nul
goto waitv
:havev

echo.
echo Copying the media to V: ... this is the slow part.
rem No quote in front of the trailing backslash: cmd hands "V:\" to robocopy as a literal quote
rem (backslash-quote is an escape there), so every flag after it became part of the destination path.
robocopy "%STAGE%" V:\ /E /NFL /NDL /NJH /NP /R:1 /W:1
if errorlevel 8 (
  echo robocopy failed, the stick is incomplete.
  exit /b 5
)

rem The MBR of a freshly cleaned stick carries no boot code, so BIOS firmware has
rem nothing to hand control to even though bootmgr is present.
if exist "%STAGE%\boot\bootsect.exe" (
  "%STAGE%\boot\bootsect.exe" /nt60 V: /mbr
  if errorlevel 1 (
    echo bootsect failed; the stick may not boot from BIOS.
    exit /b 6
  )
)
echo.
echo Stick is ready: BIOS and, on FAT32, UEFI boot from disk %DISK%.
del "%TEMP%\mu-dp.cmd" >nul 2>&1
exit /b 0

:nostage
echo %STAGE% is not a staged media folder.
echo It needs bootmgr, boot\bcd, boot\boot.sdi, sources\boot.wim, legacy-install.cmd
echo and one install image in sources: install-custom*.swm, install.swm, install-custom.wim,
echo install.wim or install.esd.
echo Run tools\build-media.sh first, or pass the staging folder as the third argument.
exit /b 3

:toobig
echo The staged sources\install image is %IBYTES% bytes in one file and FAT32 stops at 4294967295.
echo Either split it:  dism /Split-Image /ImageFile:install.wim /SWMFile:install.swm /FileSize:3900
echo (rename the result to install-custom.swm so it is not confused with the original),
echo then rebuild the staging folder, or pass NTFS as the second argument for BIOS boot.
exit /b 3

:usage
echo usage: make-usb.cmd DISK [FAT32^|NTFS] [STAGEDIR]
exit /b 2
