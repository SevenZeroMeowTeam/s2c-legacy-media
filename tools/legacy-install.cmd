@echo off
setlocal EnableExtensions
rem winject legacy installer - applies the customised image straight to the disk.
rem Skips Windows Setup entirely, so Setup's TPM/SecureBoot/CPU appraisal never runs.
rem
rem   legacy-install.cmd DISK [BIOS^|UEFI] [INDEX]
rem     DISK   disk number to wipe
rem     BIOS   MBR + active NTFS partition (default, for old firmware)
rem     UEFI   GPT + ESP (for firmware that boots EFI but still fails Setup)
rem     INDEX  image index inside the wim (default 1)
rem
rem Exit codes: 2 usage, 3 no image, 4 diskpart, 5 apply, 6 driver, 7 bootloader.

set "DISK=%~1"
set "MODE=%~2"
set "IDX=%~3"
if "%DISK%"=="" goto usage
if "%MODE%"=="" set "MODE=BIOS"
if "%IDX%"=="" set "IDX=1"
for %%c in (BIOS UEFI) do if /i "%MODE%"=="%%c" set "MODEOK=1"
if not defined MODEOK goto usage

set "ROOT=%~dp0"
set "IMG="
set "SWMPAT="
if exist "%ROOT%sources\install-custom.wim" set "IMG=%ROOT%sources\install-custom.wim"
if not defined IMG if exist "%ROOT%sources\install.wim" set "IMG=%ROOT%sources\install.wim"
if not defined IMG if exist "%ROOT%sources\install.esd" set "IMG=%ROOT%sources\install.esd"
rem DISM names the parts base.swm, base2.swm, ... and apply needs the wildcard
rem pattern as well as the first part.
if not defined IMG if exist "%ROOT%sources\install-custom.swm" (
  set "IMG=%ROOT%sources\install-custom.swm"
  set "SWMPAT=%ROOT%sources\install-custom*.swm"
)
if not defined IMG if exist "%ROOT%sources\install.swm" (
  set "IMG=%ROOT%sources\install.swm"
  set "SWMPAT=%ROOT%sources\install*.swm"
)
if not defined IMG (
  echo No install image found next to this script.
  echo Expected sources\install-custom.wim, or the sources\install-custom.swm split set.
  exit /b 3
)

echo.
echo == legacy-install ==
echo disk    : %DISK%
echo layout  : %MODE%
echo image   : %IMG%
if defined SWMPAT echo split   : %SWMPAT%
rem A controller Windows 11 has no inbox driver for is invisible to PE until its
rem driver is loaded, so try the drivers folder against this session first.
if exist "%ROOT%drivers\*.inf" (
  echo Loading drivers from %ROOT%drivers into this session ...
  pnputil /add-driver "%ROOT%drivers\*.inf" /subdirs /install 1>nul 2>&1
)
echo.
echo Volumes on this machine, in case the disk number is not the one you mean:
echo list volume> "%TEMP%\dp-list.cmd"
diskpart /s "%TEMP%\dp-list.cmd"
del "%TEMP%\dp-list.cmd" 1>nul 2>&1
echo.
echo Available disks:
echo list disk> "%TEMP%\dp-list.cmd"
diskpart /s "%TEMP%\dp-list.cmd"
del "%TEMP%\dp-list.cmd" >nul 2>&1
echo.
echo Disk %DISK% will be erased completely - every partition and every byte of data on it.
set "ANS="
set /p ANS=Type the disk number %DISK% to continue: 
if not "%ANS%"=="%DISK%" (
  echo Aborted, nothing was written.
  exit /b 2
)

if not exist "%TEMP%\winject" mkdir "%TEMP%\winject"
> "%TEMP%\dp.cmd" echo select disk %DISK%
>> "%TEMP%\dp.cmd" echo clean
if /i "%MODE%"=="UEFI" goto uefi
>> "%TEMP%\dp.cmd" echo convert mbr
>> "%TEMP%\dp.cmd" echo create partition primary
>> "%TEMP%\dp.cmd" echo format quick fs=ntfs label=S2C
>> "%TEMP%\dp.cmd" echo active
>> "%TEMP%\dp.cmd" echo assign letter=W
goto dpwrite
:uefi
>> "%TEMP%\dp.cmd" echo convert gpt
>> "%TEMP%\dp.cmd" echo create partition efi size=260
>> "%TEMP%\dp.cmd" echo format quick fs=fat32 label=System
>> "%TEMP%\dp.cmd" echo assign letter=S
>> "%TEMP%\dp.cmd" echo create partition msr size=16
>> "%TEMP%\dp.cmd" echo create partition primary
>> "%TEMP%\dp.cmd" echo format quick fs=ntfs label=S2C
>> "%TEMP%\dp.cmd" echo assign letter=W
:dpwrite
echo.
echo Partitioning disk %DISK% ...
diskpart /s "%TEMP%\dp.cmd"
if errorlevel 1 (
  echo diskpart failed - nothing was applied.
  exit /b 4
)

set "DPARG=/Index:%IDX%"
if defined SWMPAT set "DPARG=/Index:%IDX% /SWMFile:"%SWMPAT%""
echo.
echo Applying the image to W: ...
dism /Quiet /NoRestart /Apply-Image /ImageFile:"%IMG%" %DPARG% /ApplyDir:W:\
if errorlevel 1 (
  echo dism /Apply-Image failed.
  exit /b 5
)

rem Old chipsets need their storage or NIC driver present before the first boot,
rem otherwise the install stops at INACCESSIBLE_BOOT_DEVICE.
if exist "%ROOT%drivers\" (
  echo.
  echo Injecting drivers from %ROOT%drivers ...
  dism /Quiet /NoRestart /Image:W:\ /Add-Driver /Driver:"%ROOT%drivers" /Recurse /ForceUnsigned
  if errorlevel 1 (
    echo dism /Add-Driver failed. The image is on the disk; add the driver later
    echo with dism /Image:W:\ /Add-Driver, or boot once from this media and retry.
    exit /b 6
  )
)

echo.
if /i "%MODE%"=="UEFI" (
  bcdboot W:\Windows /s S: /f BIOS /f UEFI
) else (
  bcdboot W:\Windows /s W: /f BIOS
)
if errorlevel 1 (
  echo bcdboot failed - the disk holds Windows but has no bootloader.
  exit /b 7
)
if /i not "%MODE%"=="UEFI" if exist "%ROOT%boot\bootsect.exe" (
  "%ROOT%boot\bootsect.exe" /nt60 W: /mbr
  if errorlevel 1 echo bootsect reported a problem; check the MBR if the disk will not boot.
)

echo.
echo Done. Windows is installed on disk %DISK% (%MODE%).
echo Remove the media before the next boot, otherwise this machine may boot from it again.
del "%TEMP%\dp.cmd" >nul 2>&1
exit /b 0

:usage
echo usage: legacy-install.cmd DISK [BIOS^|UEFI] [INDEX]
echo   run it from a command prompt inside the boot media, e.g.
echo   X:^> d:\legacy-install.cmd 0
exit /b 2
