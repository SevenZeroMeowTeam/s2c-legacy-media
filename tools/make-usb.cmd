@echo off
setlocal EnableExtensions
rem winject media writer - turns a USB stick into the legacy S2C install stick.
rem
rem   make-usb.cmd DISK [FAT32^|NTFS] [STAGEDIR]
rem     DISK     disk number of the stick (diskpart list disk)
rem     FAT32    BIOS and UEFI boot, needs the install-custom*.swm set (default)
rem     NTFS     BIOS boot only, holds one large install-custom.wim
rem     STAGEDIR staging folder built by tools\build-media.sh (default F:\s2c\media)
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
rem An empty sources folder stages a stick that boots and then has nothing to install.
if not exist "%STAGE%\sources\install-custom.swm" if not exist "%STAGE%\sources\install-custom.wim" goto nostage
rem FAT32 has a 4 GB per-file limit, and a staged single wim is over that. Refuse instead
rem of letting robocopy fail halfway through the copy.
if /i not "%FS%"=="FAT32" goto fsok
if exist "%STAGE%\sources\install-custom.swm" goto fsok
if not exist "%STAGE%\sources\install-custom.wim" goto fsok
goto toobig
:fsok

echo.
echo Staging folder : %STAGE%
echo Target         : disk %DISK%, %FS%, one partition, bootable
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

echo.
echo Copying the media to V: ... this is the slow part.
robocopy "%STAGE%" "V:\" /E /NFL /NDL /NJH /NP /R:1 /W:1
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
echo and either sources\install-custom.wim or the sources\install-custom*.swm set.
echo Run tools\build-media.sh first, or pass the staging folder as the third argument.
exit /b 3

:toobig
echo The staged tree holds a single sources\install-custom.wim and you asked for FAT32.
echo FAT32 cannot store a file over 4 GB, and that image is over it.
echo Either split it:  dism /Split-Image /ImageFile:install-custom.wim
echo                     /SWMFile:install-custom.swm /FileSize:3900
echo then rebuild the staging folder, or pass NTFS as the second argument for BIOS boot.
exit /b 3

:usage
echo usage: make-usb.cmd DISK [FAT32^|NTFS] [STAGEDIR]
exit /b 2
