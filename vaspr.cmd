<# : Batch section. PowerShell reads this whole block as a comment.
@echo off
setlocal EnableExtensions DisableDelayedExpansion
title VASPR - Virtual Assistant SPyware Reconnaissance (read-only)
rem ==========================================================================
rem  VASPR - VIRTUAL ASSISTANT SPYWARE RECONNAISSANCE  -  DETECT AND REPORT ONLY
rem
rem  This tool only READS information. It never stops, disables, removes,
rem  changes or uploads anything. The only files it writes are the report
rem  (on your Desktop) and a few temporary files in %TEMP% that it deletes
rem  when it finishes.
rem
rem  Best results: right-click this file and choose "Run as administrator".
rem  If you cannot, just double-click it: it runs as a normal user with
rem  reduced coverage and tells you which checks were skipped.
rem
rem  Note: monitoring software, if present, may itself record that this
rem  scan was run.
rem
rem  Options:  /noelevate  do not offer the admin (UAC) prompt
rem            /nopause    do not wait for a key at the end
rem            /nocolor    plain console output (batch fallback only)
rem            /longhistory  show the full camera/microphone/screen-capture usage
rem                        history (default: last 30 days only) and look for
rem                        screenshot/video files from the last 7 days instead of 24 hours
rem            /fullreport show everything: installed and leftover software,
rem                        settings, [ok]/[info]/[review] details. Also searches
rem                        for recent screenshot / video files unless
rem                        /skiprecordings is given.
rem                        (default is a SUMMARY: only software running now)
rem            /recordings      search for recent screenshot / video files
rem                        without asking
rem            /skiprecordings  do not search for screenshot / video files
rem                        (without either flag the summary run asks)
rem            /min        run minimised and unattended: no questions, no admin
rem                        prompt, no Notepad, closes by itself and just leaves
rem                        the report
rem            /out "<folder>"  save the report in this folder
rem                        (or set VAD_OUTDIR=<folder> before running)
rem
rem  The report is saved next to this script. If that folder cannot be written
rem  to, it goes to the Desktop, then the user profile folder, then %TEMP%.
rem ==========================================================================

rem --- Re-launch in 64-bit cmd if started from a 32-bit host
if not defined PROCESSOR_ARCHITEW6432 goto :Is64
if not exist "%SystemRoot%\Sysnative\cmd.exe" goto :Is64
"%SystemRoot%\Sysnative\cmd.exe" /c ""%~f0" %*"
exit /b
:Is64

rem Capture the script's own path and folder now: SHIFT below changes %0
set "VAD_SELF=%~f0"
set "VAD_SDIR=%~dp0"
if "%VAD_SDIR:~-1%"=="\" set "VAD_SDIR=%VAD_SDIR:~0,-1%"
set "VAD_VER=1.0"
set "PSEXE=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
if not exist "%PSEXE%" set "PSEXE="
rem Use Windows PowerShell's own modules even when started from PowerShell 7
set "PSModulePath="

set "A_ELEV="
set "A_NOELEV="
set "A_NOPAUSE="
set "A_NOCOLOR="
set "VAD_LONG=0"
set "VAD_SKIPREC=0"
set "VAD_FULL=0"
set "VAD_REC="
set "A_MIN="
set "A_MINRUN="
set "VAD_SID="
set "VAD_DESK="
:ArgLoop
if "%~1"=="" goto :ArgDone
if /i "%~1"=="/elevated" goto :ArgElev
if /i "%~1"=="/out" goto :ArgOut
if /i "%~1"=="/noelevate" set "A_NOELEV=1"
if /i "%~1"=="/nopause" set "A_NOPAUSE=1"
if /i "%~1"=="/nocolor" set "A_NOCOLOR=1"
if /i "%~1"=="/longhistory" set "VAD_LONG=1"
if /i "%~1"=="/skiprecordings" set "VAD_REC=0"
if /i "%~1"=="/recordings" set "VAD_REC=1"
if /i "%~1"=="/fullreport" set "VAD_FULL=1"
if /i "%~1"=="/min" set "A_MIN=1"
if /i "%~1"=="/minimized-run" set "A_MINRUN=1"
shift
goto :ArgLoop
:ArgElev
set "A_ELEV=1"
set "VAD_SID=%~2"
set "VAD_DESK=%~3"
shift
shift
shift
goto :ArgLoop
:ArgOut
set "VAD_OUTDIR=%~2"
shift
shift
goto :ArgLoop
:ArgDone

rem --- /min: relaunch in a minimised window, unattended, then exit this one
if defined A_MIN if not defined A_MINRUN (
  set "PASS=/minimized-run"
  if "%VAD_LONG%"=="1" call set "PASS=%%PASS%% /longhistory"
  if "%VAD_REC%"=="0" call set "PASS=%%PASS%% /skiprecordings"
  if "%VAD_REC%"=="1" call set "PASS=%%PASS%% /recordings"
  if "%VAD_FULL%"=="1" call set "PASS=%%PASS%% /fullreport"
  if defined A_NOCOLOR call set "PASS=%%PASS%% /nocolor"
  call :MinLaunch
  exit /b 0
)
if defined A_MINRUN (
  set "A_NOELEV=1"
  set "A_NOPAUSE=1"
)

rem --- Colour support (ANSI escape, Windows 10+)
set "ESC="
if not defined A_NOCOLOR for /f %%e in ('echo prompt $E^| cmd') do set "ESC=%%e"
if defined ESC (
  set "C_RED=%ESC%[91m"
  set "C_YEL=%ESC%[93m"
  set "C_CYN=%ESC%[96m"
  set "C_GRN=%ESC%[92m"
  set "C_OFF=%ESC%[0m"
) else (
  set "C_RED="
  set "C_YEL="
  set "C_CYN="
  set "C_GRN="
  set "C_OFF="
)

rem --- Elevation check (high or system integrity level, or fltmc works)
set "VAD_ADMIN=0"
whoami /groups 2>nul | findstr /c:"S-1-16-12288" /c:"S-1-16-16384" >nul && set "VAD_ADMIN=1"
if "%VAD_ADMIN%"=="0" fltmc >nul 2>&1 && set "VAD_ADMIN=1"

rem --- Who is the person being checked (passed in when we self-elevated)
if not defined VAD_SID for /f "tokens=2 delims=," %%S in ('whoami /user /fo csv /nh 2^>nul') do set "VAD_SID=%%~S"
if not defined VAD_DESK call :GetDesktop

echo.
echo  %C_CYN%VASPR v%VAD_VER% - Virtual Assistant SPyware Reconnaissance (read-only)%C_OFF%
echo  This tool does not stop, change or remove anything.
echo.

if "%VAD_ADMIN%"=="1" goto :Main
if defined A_ELEV goto :Main
if defined A_NOELEV goto :Main
if not defined PSEXE goto :Main
echo  %C_YEL%Not running as administrator.%C_OFF% Admin rights let the scan see hidden
echo  services, other users' programs and protected folders.
echo  If you choose Y, Windows shows a permission (UAC) prompt. If you decline
echo  or have no admin password, the scan continues as a normal user.
echo.
choice /c YN /t 20 /d Y /m " Request administrator rights now"
if errorlevel 2 goto :Main
"%PSEXE%" -NoProfile -NonInteractive -Command "$q=[char]34; $a='/elevated '+$env:VAD_SID+' '+$q+$env:VAD_DESK+$q; if ($env:VAD_LONG -eq '1') {$a+=' /longhistory'}; if ($env:VAD_REC -eq '0') {$a+=' /skiprecordings'}; if ($env:VAD_REC -eq '1') {$a+=' /recordings'}; if ($env:VAD_FULL -eq '1') {$a+=' /fullreport'}; if ($env:VAD_OUTDIR) {$a+=' /out '+$q+$env:VAD_OUTDIR+$q}; try { Start-Process -FilePath $env:ComSpec -ArgumentList ('/c '+$q+$q+$env:VAD_SELF+$q+' '+$a+$q) -Verb RunAs -ErrorAction Stop; exit 0 } catch { exit 1 }" 2>nul
if errorlevel 1 (
  echo  %C_YEL%Administrator rights were not granted - continuing as a normal user.%C_OFF%
  goto :Main
)
echo  The scan continues in the new administrator window.
exit /b 0

:Main
rem --- Timestamp (locale independent when PowerShell is available)
set "VAD_TS="
if defined PSEXE for /f "delims=" %%T in ('%PSEXE% -NoProfile -NonInteractive -Command Get-Date -Format yyyy-MM-dd_HH-mm-ss 2^>nul') do set "VAD_TS=%%T"
if not defined VAD_TS set "VAD_TS=%date%_%time%"
set "VAD_TS=%VAD_TS:/=-%"
set "VAD_TS=%VAD_TS::=-%"
set "VAD_TS=%VAD_TS:.=-%"
set "VAD_TS=%VAD_TS:,=-%"
set "VAD_TS=%VAD_TS: =0%"

rem --- Private temp folder (deleted at the end)
set "VAD_TMP=%TEMP%\vaspr_%RANDOM%%RANDOM%"
md "%VAD_TMP%" 2>nul

rem --- A report file is saved only with /fullreport, /out (or VAD_OUTDIR)
rem     or /min. Otherwise the results are shown on screen only.
set "VAD_SAVE=0"
if "%VAD_FULL%"=="1" set "VAD_SAVE=1"
if defined VAD_OUTDIR set "VAD_SAVE=1"
if defined A_MINRUN set "VAD_SAVE=1"
if "%VAD_SAVE%"=="1" goto :ReportLoc
set "VAD_RPT=%VAD_TMP%\screen-only.txt"
goto :ReportDone
:ReportLoc
rem --- Report location: /out or VAD_OUTDIR, else next to this script,
rem     then Desktop, then profile, then TEMP
set "VAD_RNAME=vaspr-report_%COMPUTERNAME%_%VAD_TS%.txt"
set "VAD_RDIR=%VAD_SDIR%"
if defined VAD_OUTDIR set "VAD_RDIR=%VAD_OUTDIR%"
set "VAD_RPT=%VAD_RDIR%\%VAD_RNAME%"
(echo.)>"%VAD_RPT%" 2>nul || set "VAD_RPT=%VAD_DESK%\%VAD_RNAME%"
(echo.)>"%VAD_RPT%" 2>nul || set "VAD_RPT=%USERPROFILE%\%VAD_RNAME%"
(echo.)>"%VAD_RPT%" 2>nul || set "VAD_RPT=%TEMP%\vaspr-report_%COMPUTERNAME%_%VAD_TS%.txt"
(echo.)>"%VAD_RPT%" 2>nul
:ReportDone

if "%VAD_ADMIN%"=="1" (
  echo  Running as: %C_GRN%ADMINISTRATOR%C_OFF%  - full coverage
) else (
  echo  Running as: %C_YEL%NORMAL USER%C_OFF%  - reduced coverage, skipped checks are listed at the end
)
if "%VAD_SAVE%"=="1" echo  Report file: "%VAD_RPT%"
if "%VAD_SAVE%"=="0" echo  Results are shown on screen only. Add /out "folder" or /fullreport to save a report file.
echo.

rem --- Screenshot / video search: flags decide, otherwise full report = yes,
rem     unattended = no, summary run = ask
if not defined VAD_REC if "%VAD_FULL%"=="1" set "VAD_REC=1"
if not defined VAD_REC if defined A_MINRUN set "VAD_REC=0"
if not defined VAD_REC call :AskRec
if "%VAD_REC%"=="1" (set "VAD_SKIPREC=0") else (set "VAD_SKIPREC=1")
if "%VAD_FULL%"=="1" (
  echo  Mode: %C_CYN%FULL REPORT%C_OFF% - everything found is shown
) else (
  echo  Mode: %C_CYN%SUMMARY%C_OFF% - only software running now is shown. Use /fullreport for everything.
)
echo.

if not defined PSEXE goto :NoPS
if "%VAD_SKIPREC%"=="1" (
  echo  Starting the PowerShell scan engine. This usually takes under a minute...
) else (
  echo  Starting the PowerShell scan engine. This usually takes 1 to 3 minutes...
)
"%PSEXE%" -NoProfile -NonInteractive -Command "$s = Get-Content -LiteralPath $env:VAD_SELF -Raw; Invoke-Expression $s"
if exist "%VAD_TMP%\ps_ok.flag" goto :Finish
echo.
echo  %C_YEL%The PowerShell engine did not finish. Running the basic batch-only scan.%C_OFF%
goto :RunBatch
:NoPS
echo  %C_YEL%PowerShell is not available. Running the basic batch-only scan.%C_OFF%
:RunBatch
call :BatchEngine

:Finish
if exist "%VAD_TMP%\" rd /s /q "%VAD_TMP%" 2>nul
echo.
if "%VAD_SAVE%"=="1" (
  echo  %C_GRN%Done.%C_OFF% Report saved to:
  echo    "%VAD_RPT%"
) else (
  echo  %C_GRN%Done.%C_OFF% No report file was saved. Run with /fullreport or /out "folder" to save one.
)
echo.
if defined A_NOPAUSE exit /b 0
if "%VAD_SAVE%"=="1" if exist "%VAD_RPT%" start "" notepad.exe "%VAD_RPT%"
echo  Press any key to close this window.
pause >nul
exit /b 0

rem ==========================================================================
:AskRec
echo  Optional: search for screenshots or screen recordings saved in the last
echo  24 hours, which can reveal a hidden recorder. This adds 1 to 3 minutes.
choice /c YN /t 20 /d N /m " Search for recent screenshots and recordings"
if errorlevel 2 (set "VAD_REC=0") else (set "VAD_REC=1")
echo.
exit /b 0

:MinLaunch
start "VASPR scan" /min "%ComSpec%" /c ""%VAD_SELF%" %PASS%"
exit /b 0

:GetDesktop
set "VAD_DESK="
for /f "tokens=2,*" %%a in ('reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Explorer\User Shell Folders" /v Desktop 2^>nul ^| find "REG_"') do call set "VAD_DESK=%%b"
if not defined VAD_DESK set "VAD_DESK=%USERPROFILE%\Desktop"
if not exist "%VAD_DESK%\" set "VAD_DESK=%USERPROFILE%"
exit /b 0

rem ==========================================================================
rem  BATCH-ONLY FALLBACK ENGINE (used only when PowerShell is blocked).
rem  Keyword based, so it lists matching lines rather than a product table.
rem ==========================================================================
:BatchEngine
set "T=%VAD_TMP%"
set "R=%VAD_RPT%"
>"%R%" echo VASPR v%VAD_VER% - VIRTUAL ASSISTANT SPYWARE RECONNAISSANCE - BATCH-ONLY FALLBACK REPORT
>>"%R%" echo Computer: %COMPUTERNAME%   User: %USERDOMAIN%\%USERNAME%   Admin: %VAD_ADMIN%   Time: %VAD_TS%
>>"%R%" echo PowerShell was unavailable, so this is a reduced keyword scan. Read-only: nothing was changed.
>>"%R%" echo.

findstr /b /c:"::K:" "%VAD_SELF%" > "%T%\k.raw"
(for /f "usebackq tokens=1,* delims=:" %%a in ("%T%\k.raw") do @echo(%%b) > "%T%\k.pat"
findstr /b /c:"::X:" "%VAD_SELF%" > "%T%\x.raw"
(for /f "usebackq tokens=1,* delims=:" %%a in ("%T%\x.raw") do @echo(%%b) > "%T%\x.pat"
findstr /b /c:"::D:" "%VAD_SELF%" > "%T%\d.raw"
(for /f "usebackq tokens=1,* delims=:" %%a in ("%T%\d.raw") do @echo(%%b) > "%T%\d.pat"
findstr /b /c:"::C:" "%VAD_SELF%" > "%T%\c.raw"
(for /f "usebackq tokens=1,* delims=:" %%a in ("%T%\c.raw") do @echo(%%b) > "%T%\c.pat"

call :BHead "1. Running programs matching known monitoring / remote-access names"
tasklist /fo csv /nh > "%T%\proc.txt" 2>nul
findstr /i /r /g:"%T%\x.pat" "%T%\proc.txt" > "%T%\m.txt"
findstr /i /r /g:"%T%\k.pat" "%T%\proc.txt" >> "%T%\m.txt"
call :BShow

call :BHead "2. Services and drivers (including stopped and hidden ones)"
reg query HKLM\SYSTEM\CurrentControlSet\Services /s /v ImagePath > "%T%\svc.txt" 2>nul
reg query HKLM\SYSTEM\CurrentControlSet\Services /s /v DisplayName >> "%T%\svc.txt" 2>nul
findstr /i /r /g:"%T%\k.pat" "%T%\svc.txt" > "%T%\m.txt"
findstr /i /r /g:"%T%\x.pat" "%T%\svc.txt" >> "%T%\m.txt"
call :BShow

call :BHead "3. Installed programs"
(for %%K in ("HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall" "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall") do (
  reg query %%K /s /v DisplayName 2>nul
  reg query %%K /s /v Publisher 2>nul
)) > "%T%\apps.txt"
findstr /i /r /g:"%T%\k.pat" "%T%\apps.txt" > "%T%\m.txt"
call :BShow

call :BHead "4. Scheduled tasks"
schtasks /query /fo csv /v /nh > "%T%\tasks.txt" 2>nul
findstr /i /r /g:"%T%\k.pat" "%T%\tasks.txt" > "%T%\m.txt"
findstr /i /r /g:"%T%\x.pat" "%T%\tasks.txt" >> "%T%\m.txt"
call :BShow

call :BHead "5. Programs that start automatically"
(for %%K in ("HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "HKLM\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run" "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Run" "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce" "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce") do reg query %%K 2>nul) > "%T%\run.txt"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit >> "%T%\run.txt" 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell >> "%T%\run.txt" 2>nul
findstr /i /r /g:"%T%\k.pat" "%T%\run.txt" > "%T%\m.txt"
findstr /i /r /g:"%T%\x.pat" "%T%\run.txt" >> "%T%\m.txt"
call :BShow

call :BHead "6. Known install folders and leftover files"
type nul > "%T%\m.txt"
for /f "usebackq tokens=1,* delims=:" %%a in (`findstr /b /c:"::F:" "%VAD_SELF%"`) do call :BChkPath "%%b"
call :BShow

call :BHead "7. Device management and remote viewing settings"
type nul > "%T%\m.txt"
dsregcmd /status 2>nul | findstr /i /c:"AzureAdJoined" /c:"DomainJoined" /c:"WorkplaceJoined" /c:"TenantName" /c:"MdmUrl" >> "%T%\m.txt"
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services" /v Shadow >> "%T%\m.txt" 2>nul
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections >> "%T%\m.txt" 2>nul
reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\WindowsAI" >> "%T%\m.txt" 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status" /v OnboardingState >> "%T%\m.txt" 2>nul
reg query "HKLM\SOFTWARE\Microsoft\Enrollments" /s /v ProviderID >> "%T%\m.txt" 2>nul
call :BShow

call :BHead "8. Forced browser extensions, proxy and HTTPS inspection certificates"
type nul > "%T%\m.txt"
for %%K in ("HKLM\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist" "HKCU\SOFTWARE\Policies\Google\Chrome\ExtensionInstallForcelist" "HKLM\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist" "HKCU\SOFTWARE\Policies\Microsoft\Edge\ExtensionInstallForcelist") do reg query %%K >> "%T%\m.txt" 2>nul
netsh winhttp show proxy >> "%T%\m.txt" 2>nul
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v ProxyServer >> "%T%\m.txt" 2>nul
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Internet Settings" /v AutoConfigURL >> "%T%\m.txt" 2>nul
certutil -store root > "%T%\certs.txt" 2>nul
findstr /i /r /g:"%T%\c.pat" "%T%\certs.txt" >> "%T%\m.txt"
call :BShow

call :BHead "9. Recently contacted monitoring services (DNS cache, recent only)"
ipconfig /displaydns > "%T%\dns.txt" 2>nul
findstr /i /r /g:"%T%\d.pat" "%T%\dns.txt" > "%T%\m.txt"
call :BShow

>>"%R%" echo.
>>"%R%" echo NOT CHECKED in batch-only mode: file signatures, process paths, browser extension
>>"%R%" echo names, screen-capture usage history, hidden-folder and screenshot-cache heuristics.
if not "%VAD_ADMIN%"=="1" >>"%R%" echo Not running as administrator: some services, tasks and folders may be hidden.
echo.
echo  Batch-only scan complete.
exit /b 0

:BHead
echo.
echo  %C_CYN%%~1%C_OFF%
>>"%R%" echo.
>>"%R%" echo ==== %~1 ====
exit /b 0

:BShow
set "BSZ=0"
for %%Z in ("%T%\m.txt") do set "BSZ=%%~zZ"
if "%BSZ%"=="0" (
  echo    nothing found
  >>"%R%" echo    nothing found
  exit /b 0
)
type "%T%\m.txt"
type "%T%\m.txt" >> "%R%"
exit /b 0

:BChkPath
call set "BP=%~1"
if exist "%BP%" >>"%T%\m.txt" echo    PRESENT: %BP%
exit /b 0

rem ==========================================================================
rem  Pattern lists for the batch fallback (findstr regex, one per line)
rem  ::K: keywords   ::X: program names   ::F: folders   ::D: domains
rem  ::C: HTTPS inspection certificate names
rem ==========================================================================
::K:Teramind
::K:4CEC2908-5CE4-48F0-A717-8FC833D8017A
::K:ActivTrak
::K:Birch Grove
::K:Veriato
::K:InterGuard
::K:Awareness Technologies
::K:winipbin
::K:winipdat
::K:Ekran
::K:Syteca
::K:ObserveIT
::K:DTEX
::K:StaffCop
::K:TimeControlSvc
::K:TimeSvc3
::K:Kickidler
::K:TeleLinkSoft
::K:Controlio
::K:Work Examiner
::K:WE_Client
::K:CurrentWare
::K:BrowseReporter
::K:wcsystck
::K:CleverControl
::K:Clever Security
::K:Spyrix
::K:Spytech
::K:SpyAgent
::K:SentryPC
::K:Refog
::K:Mipko
::K:Revealer Keylogger
::K:rvlkl
::K:Actual Spy
::K:ASMonitor
::K:iMonitor
::K:syscon
::K:EmpMonitor
::K:Workpuls
::K:Insightful
::K:Net Monitor for Employees
::K:Time Champ
::K:WorkTime
::K:NetVizor
::K:Wolfeye
::K:Monitask
::K:Sapience
::K:Prodoscore
::K:Hoverwatch
::K:FlexiSPY
::K:mSpy
::K:WebWatcher
::K:KidLogger
::K:SoftActivity
::K:WorkComposer
::K:Upwork
::K:Hubstaff
::K:Time Doctor
::K:TimeDoctor
::K:TopTracker
::K:Workstatus
::K:RescueTime
::K:DeskTime
::K:TimeCamp
::K:Toggl
::K:Clockify
::K:ScreenshotMonitor
::K:Traqq
::K:Apploye
::K:WebWork
::K:Jibble
::K:DeskTrack
::K:TeamLogger
::K:Desklog
::K:HiveDesk
::K:Flowace
::K:ManicTime
::K:NetSupport
::K:LanSchool
::K:Impero
::K:Faronics Insight
::K:Veyon
::K:Qustodio
::K:Net Nanny
::K:ContentWatch
::K:Securly
::K:GoGuardian
::K:Forcepoint
::K:Websense
::K:Digital Guardian
::K:Netskope
::K:Zscaler
::K:Code42
::K:Safetica
::K:CoSoSys
::K:Cyberhaven
::K:Purview
::K:TeamViewer
::K:AnyDesk
::K:ScreenConnect
::K:Splashtop
::K:NinjaRMM
::K:Kaseya
::K:CentraStage
::K:BASupport
::K:Atera
::K:LogMeIn
::K:GoTo Resolve
::K:Chrome Remote Desktop
::K:RustDesk
::K:TightVNC
::K:UltraVNC
::K:RealVNC
::K:Zoho Assist
::K:Bomgar
::K:BeyondTrust
::K:Dameware
::K:Radmin
::K:Supremo
::K:Parsec
::K:Remote Utilities
::K:Mesh Agent
::K:Action1
::K:Syncro
::K:Pulseway
::K:SimpleHelp
::K:ManageEngine
::K:Intune Management
::K:CcmExec
::K:CmRcService
::X:"tmagent\.exe"
::X:"svctcom\.exe"
::X:"scthost\.exe"
::X:"ekranclient\.exe"
::X:"rcdsvc\.exe"
::X:"svchostw\.exe"
::X:"wemonc\.exe"
::X:"wemon\.exe"
::X:"spkl\.exe"
::X:"mpk\.exe"
::X:"mpk64\.exe"
::X:"rvlkl\.exe"
::X:"mssys\.exe"
::X:"workpuls\.exe"
::X:"hubstaffclient\.exe"
::X:"upwork\.exe"
::X:"timedoctor2\.exe"
::X:"sfproc\.exe"
::X:"client32\.exe"
::X:"psr\.exe"
::X:"teamviewer_service\.exe"
::X:"anydesk\.exe"
::X:"remoting_host\.exe"
::X:"winvnc\.exe"
::X:"tvnserver\.exe"
::X:"rutserv\.exe"
::X:"meshagent\.exe"
::X:\\tsvchst$
::X:\\svctcom$
::X:\\tm_filter$
::X:\\tmfsdrv2$
::X:\\TimeSvc3Mon$
::F:%ProgramData%\{4CEC2908-5CE4-48F0-A717-8FC833D8017A}
::F:%ProgramData%\Teramind Agent
::F:%SystemRoot%\System32\drivers\tm_filter.sys
::F:%SystemRoot%\System32\drivers\tmfsdrv2.sys
::F:%SystemRoot%\SysWOW64\SVCTCOM.exe
::F:%SystemRoot%\System32\SVCTCOM.exe
::F:%SystemRoot%\winipbin
::F:%SystemRoot%\SysWOW64\winipdat
::F:%SystemRoot%\System32\winipdat
::F:%ProgramFiles%\Ekran System
::F:%ProgramFiles%\ObserveIT
::F:%SystemRoot%\SysWOW64\TimeControlSvc
::F:%SystemRoot%\System32\TimeControlSvc
::F:%ProgramFiles%\TeleLinkSoft
::F:%ProgramFiles%\TeleLinkSoftV2
::F:%ProgramData%\E891C8F2-6D3B-5E17-7F3C-9A1D4E2B8C60
::F:%ProgramData%\{9e7a7972-b921-4537-06fe-e4e40085e8ce}
::F:%ProgramFiles(x86)%\WE_Client
::F:%SystemRoot%\SysWOW64\wcsystck
::F:%ProgramFiles(x86)%\CurrentWare
::F:%ProgramData%\{FO16FA1A-AA91-C56A-654F-E3865DA10DAT}
::F:%ProgramData%\SecurityMonitor
::F:%ProgramData%\Security Monitor
::F:%ProgramData%\spc
::F:%SystemRoot%\System32\MPK
::F:%SystemRoot%\SysWOW64\MPK
::F:%ProgramData%\rvlkl
::F:%SystemRoot%\system\sys\syscon
::F:%ProgramFiles(x86)%\Microsoft Corp
::F:%SystemRoot%\SysWOW64\Workpuls
::F:%ProgramFiles%\Hubstaff
::F:%ProgramFiles%\Upwork
::F:%LOCALAPPDATA%\Upwork
::F:%ProgramFiles%\TimeDoctor2
::F:%ProgramFiles%\Microsoft Purview
::F:%ProgramFiles(x86)%\Microsoft Intune Management Extension
::F:%SystemRoot%\CCM
::D:teramind\.co
::D:activtrak\.
::D:veriato\.com
::D:interguardsoftware
::D:ekransystem\.com
::D:syteca\.com
::D:kickidler\.com
::D:controlio\.net
::D:currentware\.com
::D:clevercontrol\.com
::D:spyrix\.
::D:sentrypc\.com
::D:refog\.com
::D:imonitorsoft\.com
::D:empmonitor\.com
::D:insightful\.io
::D:workpuls\.com
::D:hubstaff\.com
::D:timedoctor\.com
::D:staffcop
::D:observeit
::C:Zscaler
::C:Netskope
::C:Forcepoint
::C:Websense
::C:Fortinet
::C:FortiGate
::C:Palo Alto
::C:Umbrella
::C:Sophos
::C:Blue Coat
::C:Check Point
::C:iboss
::C:Menlo
::C:ContentKeeper
::C:Securly
::C:GoGuardian
::C:Lightspeed
::C:Fiddler
::C:mitmproxy
::C:Charles Proxy
::C:Cyberoam
::C:Barracuda
::C:Smoothwall
::C:Linewize
rem End of batch section.
goto :eof
#>
# ==========================================================================
#  POWERSHELL SCAN ENGINE (read-only). Started by the batch section above.
#  Uses only plain cmdlets so it also works in Constrained Language Mode.
# ==========================================================================
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
Import-Module Microsoft.PowerShell.Security -ErrorAction SilentlyContinue
$script:Lines = @()
$script:Skipped = @()
$script:Review = @()

$script:Quiet = $false
function W {
    param([string]$Text = '', [string]$Color = 'Gray')
    if ($script:Quiet) { return }
    $script:Lines += $Text
    Write-Host $Text -ForegroundColor $Color
}
function Section([string]$t) {
    W ''
    W ('=' * 78) 'DarkCyan'
    W (' ' + $t) 'Cyan'
    W ('=' * 78) 'DarkCyan'
}
function Step([string]$t) { Write-Host ('  ... ' + $t) -ForegroundColor DarkGray }
function Skip([string]$t) { $script:Skipped += $t }
function Flag([string]$t) { $script:Review += $t; W ('  [REVIEW] ' + $t) 'Magenta' }
function Info([string]$t) { W ('  [info]   ' + $t) 'Gray' }
function Good([string]$t) { W ('  [ok]     ' + $t) 'DarkGreen' }

function Get-RegValues([string]$Path) {
    $out = @()
    $p = Get-ItemProperty -LiteralPath $Path
    if ($p) {
        foreach ($pr in $p.PSObject.Properties) {
            if ($pr.Name -notmatch '^PS(Path|ParentPath|ChildName|Drive|Provider)$') {
                $out += @{ Name = $pr.Name; Value = $pr.Value }
            }
        }
    }
    return $out
}
function Get-RegValue([string]$Path, [string]$Name) {
    $p = Get-ItemProperty -LiteralPath $Path
    if ($p) { return $p.$Name }
    return $null
}

# ---------------------------------------------------------------- context
$IsAdmin = ($env:VAD_ADMIN -eq '1')
$LongHist = ($env:VAD_LONG -eq '1')
$SkipRec = ($env:VAD_SKIPREC -eq '1')
$Full = ($env:VAD_FULL -eq '1')
$HistCut = (Get-Date).AddDays(-30)
$TSid = [string]$env:VAD_SID
$CurSid = ''
$CurUser = ''
try {
    $wu = (whoami /user /fo csv /nh) -split ','
    $CurUser = $wu[0].Trim('"')
    $CurSid = $wu[1].Trim('"')
} catch {}
if (-not $TSid) { $TSid = $CurSid }
$Prof = $env:USERPROFILE
$pip = Get-RegValue "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList\$TSid" 'ProfileImagePath'
if ($pip) { $Prof = [string]$pip }
$UHive = 'HKCU:'
$OtherUser = $false
if ($TSid -and $CurSid -and ($TSid -ne $CurSid)) {
    $OtherUser = $true
    if (Test-Path -LiteralPath "Registry::HKEY_USERS\$TSid") { $UHive = "Registry::HKEY_USERS\$TSid" }
    else { Skip 'The original user''s registry was not loaded, so their personal settings were read from the admin account instead.' }
}
$LAD = Join-Path $Prof 'AppData\Local'
$RAD = Join-Path $Prof 'AppData\Roaming'
$PF = $env:ProgramFiles
$PF86 = ${env:ProgramFiles(x86)}
if (-not $PF86) { $PF86 = $PF }
$PD = $env:ProgramData
$WIN = $env:SystemRoot
$LangMode = [string]$ExecutionContext.SessionState.LanguageMode

function XP([string]$p) {
    return $p.Replace('%PF86%', $PF86).Replace('%PF%', $PF).Replace('%PD%', $PD).Replace('%SYS32%', "$WIN\System32").Replace('%WOW%', "$WIN\SysWOW64").Replace('%WIN%', $WIN).Replace('%LAD%', $LAD).Replace('%AD%', $RAD).Replace('%UP%', $Prof)
}
function XR([string]$k) {
    if ($k.StartsWith('HKLM\')) { return 'HKLM:\' + $k.Substring(5) }
    if ($k.StartsWith('HKCU\')) { return $UHive + '\' + $k.Substring(5) }
    return $k
}

# ---------------------------------------------------------------- database
# N name, C category, P exact program names, PP regex on program path,
# S regex on service/driver names, F folders/files (;), R registry keys (;),
# K keyword regex (program/publisher names, paths, signers), D domain regex,
# T note shown with the result.
$script:DB = @()
function Add-P {
    param([string]$N, [string]$C, [string]$P = '', [string]$PP = '', [string]$S = '', [string]$F = '', [string]$R = '', [string]$K = '', [string]$D = '', [string]$T = '')
    $script:DB += @{ N = $N; C = $C; P = $P; PP = $PP; S = $S; F = $F; R = $R; K = $K; D = $D; T = $T }
}

# ---- Employee monitoring (screen, keystroke, activity recording)
Add-P -N 'Teramind' -C MON -P 'tmagent.exe,tmagentsvc.exe,mtm.exe,mtm64.exe,nsxpsrenderer.exe' -PP '\{4CEC2908-5CE4-48F0-A717-8FC833D8017A\}|\\tmtemp\\|\\Teramind' -S '^(tsvchst|tm_filter|tmfsdrv2)$' -F '%PD%\{4CEC2908-5CE4-48F0-A717-8FC833D8017A};%PD%\Teramind Agent;%SYS32%\drivers\tm_filter.sys;%SYS32%\drivers\tmfsdrv2.sys;%WIN%\SystemTemp\tmtemp' -K 'Teramind|4CEC2908-5CE4-48F0-A717-8FC833D8017A' -D 'teramind\.co' -T 'Records screen video, keystrokes, apps and websites. The hidden agent poses as "Service Host" (tsvchst) and dwm.exe.'
Add-P -N 'ActivTrak' -C MON -P 'svctcom.exe,scthost.exe,svctcr.exe,conmhost.exe' -PP '\\(SysWOW64|System32)\\(svctcom|scthost|syschk|svctcr|conmhost)\.exe$' -S '^svctcom$' -F '%WOW%\SVCTCOM.exe;%WOW%\SCTHOST.exe;%SYS32%\SVCTCOM.exe;%SYS32%\SCTHOST.exe;%WOW%\SCTHOSTH.dll;%WIN%\Temp\activtrakagent.msi' -K 'ActivTrak|Birch Grove' -D 'activtrak\.(com|net)' -T 'Activity and screenshot monitoring. Runs with system-like names in SysWOW64.'
Add-P -N 'Veriato (Vision / Cerebral / 360) or InterGuard' -C MON -P 'mrstch.exe,mxcrsc32.exe,wlcnthr.exe,prsthasn.exe,sdfmigrator.exe' -PP '\\winipbin' -F '%WIN%\winipbin;%WIN%\winipbin-install;%WOW%\winipdat;%SYS32%\winipdat' -K 'Veriato|InterGuard|Awareness Technologies|winipbin|winipdat' -D 'veriato\.com|interguardsoftware\.com|awarenesstechnologies\.com' -T 'Screen, keystroke, email and chat recording with AI risk scoring. Stealth by design.'
Add-P -N 'Syteca (formerly Ekran System)' -C MON -P 'ekranclient.exe,ekranclientsession.exe,ekrancontroller.exe' -S '^Ekran' -F '%PF%\Ekran System;%PF86%\Ekran System;%PD%\Ekran System' -K 'Ekran|Syteca' -D 'ekransystem\.com|syteca\.com' -T 'Session video recording and keystroke logging. Program names can be renamed.'
Add-P -N 'Proofpoint ITM / ObserveIT' -C MON -P 'rcdsvc.exe,rcdcl.exe,rcdact.exe,bcplc.exe,dlmonitor.exe,smx64.exe,svcwtch.exe,svchostw.exe,observeit.taskmgrblocker.exe,launcherintermediateprocess.exe,it-autoupdate-service.exe,screenshotsstorageoptimizer.service.exe,it-servicecontroller.exe,observeit.winservice.exe' -PP '\\ObserveIT\\' -S '^(ObserveIT|IT Cloud Service)' -F '%PF%\ObserveIT;%PF86%\ObserveIT' -K 'ObserveIT|Proofpoint ITM|Proofpoint Insider|Proofpoint Endpoint|IT Cloud Service' -D 'observeit' -T 'Screen recording of user sessions. Some builds hide all component names.'
Add-P -N 'DTEX InTERCEPT' -C MON -K '\bDTEX\b' -D 'dtexsystems\.com' -T 'Insider-risk activity metadata. Names are not public, detected by name only.'
Add-P -N 'StaffCop' -C MON -P 'vmnetdrv32.exe,vmnetdrv64.exe,sysprotect.exe,sysprotect64.exe,ntcontrolsvc.exe,pccontroller.exe,proxyconfigurator.exe,registerlsp.exe,registerlsp64.exe,runhiddenconsole.exe,auxiliaryservice.exe' -PP '\\TimeControlSvc\\|\\TimeSvc3' -S '^(TimeSvc3Mon|CaptureFileMonitor64|ProcObsrv|ProcObsrv64|TimeControlSvc)$' -F '%WOW%\TimeControlSvc;%SYS32%\TimeControlSvc;%SYS32%\config\systemprofile\AppData\Roaming\TimeSvc3;%WOW%\TimeSvc3Mon;%SYS32%\drivers\CaptureFileMonitor64.sys;%SYS32%\drivers\ProcObsrv64.sys;%SYS32%\drivers\ProcObsrv.sys;%WIN%\Debug_AuxStaffCopSvc.Log;%WIN%\auxiliaryservice.exe' -K 'StaffCop|Atom Security|TimeControlSvc|TimeSvc3' -D 'staffcop' -T 'Screenshots, keystrokes, webcam and file monitoring. Uses VMware-like names.'
Add-P -N 'Kickidler / KeepActive' -C MON -PP 'TeleLinkSoft|E891C8F2-6D3B-5E17-7F3C-9A1D4E2B8C60|9e7a7972-b921-4537-06fe-e4e40085e8ce|\\grabber\.exe$' -F '%PF%\TeleLinkSoft;%PF%\TeleLinkSoftV2;%PF86%\TeleLinkSoft;%PD%\E891C8F2-6D3B-5E17-7F3C-9A1D4E2B8C60;%PD%\{9e7a7972-b921-4537-06fe-e4e40085e8ce}' -K 'Kickidler|TeleLinkSoft|KeepActive' -D 'kickidler\.com' -T 'Live screen viewing and video recording, keystrokes. Has a hidden install mode.'
Add-P -N 'Controlio' -C MON -P 'wemonc.exe,wesvc.exe' -K 'Controlio' -D 'controlio\.net' -T 'Screen video recording and activity monitoring.'
Add-P -N 'Work Examiner' -C MON -P 'wemon.exe' -F '%PF86%\WE_Client;%PF%\WE_Client' -K 'Work Examiner|WE_Client|EfficientLab' -D 'workexaminer\.com' -T 'Hidden activity, website and keystroke monitoring.'
Add-P -N 'CurrentWare (BrowseReporter / BrowseControl / AccessPatrol)' -C MON -PP '\\wcsystck\\|\\cwClient\\' -F '%WOW%\wcsystck;%SYS32%\wcsystck;%PF86%\CurrentWare;%PF%\CurrentWare;%AD%\CurrentWare;%WIN%\Temp\cwClientSetup.exe' -K 'CurrentWare|BrowseReporter|BrowseControl|AccessPatrol|enPowerManager|wcsystck' -D 'currentware\.com' -T 'Web, app and screenshot monitoring with USB control.'
Add-P -N 'CleverControl' -C MON -PP 'FO16FA1A-AA91-C56A-654F-E3865DA10DAT|\\ProgramData\\SecurityMonitor\\' -F '%PD%\{FO16FA1A-AA91-C56A-654F-E3865DA10DAT};%PD%\SecurityMonitor' -K 'CleverControl|Clever Control|Clever Security' -D 'clevercontrol\.com' -T 'Screenshots, webcam, keystrokes and live viewing.'
Add-P -N 'Spyrix' -C MON -P 'spkl.exe' -PP '\\ProgramData\\Security Monitor\\|Spyrix' -F '%PD%\Security Monitor;%PD%\Spyrix Free Keylogger' -K 'Spyrix' -D 'spyrix\.(com|net)' -T 'Keylogger with screenshots. Can hide from Task Manager and installed programs.'
Add-P -N 'Spytech SpyAgent / Realtime-Spy' -C MON -PP '\\AgentSS\\|\\sacache\\|Spytech' -F '%PF%\Spytech Software;%PF86%\Spytech Software;%WIN%\AgentSS;%WIN%\sacache;%PD%\AgentSS;%PD%\sacache;%WIN%\Base64.dll' -K 'Spytech|SpyAgent|Realtime-Spy' -D 'spytech-web\.com|realtime-spy\.com' -T 'Stealth keylogger and screenshot recorder.'
Add-P -N 'SentryPC' -C MON -P 'spcrs.exe' -PP '\\ProgramData\\spc\\' -F '%PD%\spc' -K 'SentryPC' -D 'sentrypc\.com' -T 'Stealth activity, keystroke and screenshot monitoring. Can install without an uninstall entry.'
Add-P -N 'Refog / Mipko' -C MON -P 'mpk.exe,mpk64.exe,mpkview.exe,mpknetinstall.exe' -PP '\\MPK\\' -F '%SYS32%\MPK;%WOW%\MPK;%PD%\MPK' -R 'HKLM\SOFTWARE\ReFog Software;HKLM\SOFTWARE\WOW6432Node\ReFog Software;HKCU\Software\ReFog Software' -K 'Refog|Mipko' -D 'refog\.com|mipko' -T 'Keylogger and screenshot monitor. Starts through the Windows logon (Userinit) value.'
Add-P -N 'Revealer Keylogger' -C MON -P 'rvlkl.exe' -F '%PD%\rvlkl' -K 'Revealer Keylogger|Logixoft|rvlkl' -D 'logixoft\.com' -T 'Keylogger with screenshots, stored in a hidden ProgramData folder.'
Add-P -N 'Actual Spy' -C MON -P 'asmonitor.exe,actualspy.exe' -F '%PF%\ASPMonitor;%PF%\ASMonitor;%PF86%\ASPMonitor;%PF86%\ASMonitor' -R 'HKLM\SOFTWARE\ASMonitor;HKLM\SOFTWARE\WOW6432Node\ASMonitor;HKCU\Software\ASMonitor' -K 'Actual Spy|ASMonitor|ASPMonitor' -D 'actualspy\.com' -T 'Keylogger and screenshot recorder.'
Add-P -N 'iMonitor EAM' -C MON -P 'mssys.exe,mdua.exe' -PP '\\system\\sys\\syscon\\' -F '%WIN%\system\sys\syscon;%WIN%\AgentInstall.exe' -K 'iMonitor|imonitorsoft' -D 'imonitorsoft\.com' -T 'Stealth employee monitor hidden in a fake Windows system folder.'
Add-P -N 'EmpMonitor' -C MON -PP 'Microsoft Corp\\EmpMonitor|\\EmpMonitor\\' -F '%PF86%\Microsoft Corp\EmpMonitor;%PF%\Microsoft Corp\EmpMonitor;%PF86%\Microsoft Corp;%PF%\Microsoft Corp' -K 'EmpMonitor' -D 'empmonitor\.com' -T 'Screenshots and activity tracking. Installs into a fake "Microsoft Corp" folder.'
Add-P -N 'Insightful (formerly Workpuls)' -C MON -P 'workpuls.exe' -F '%WOW%\Workpuls;%AD%\workpuls-agent;%PF%\Workpuls;%PF86%\Workpuls' -K 'Workpuls|\bInsightful\b' -D 'workpuls\.com|insightful\.io' -T 'Screenshots and activity tracking. Can run with no window.'
Add-P -N 'Net Monitor for Employees' -C MON -P 'nmep_ctrlagentsvc.exe,nmep_agtconfig.exe' -K 'Net Monitor for Employees|NetworkLookOut|nmep_' -D 'networklookout\.com' -T 'Live screen viewing and recording.'
Add-P -N 'Time Champ' -C MON -P 'svcvtt.exe,aos.svcvtt.exe' -K 'Time ?Champ' -D 'timechamp\.io' -T 'Silent screenshot and activity tracking agent.'
Add-P -N 'NetSupport client in a user folder (possible NetSupport remote-control tool misuse)' -C MON -PP '\\(AppData|ProgramData|Users\\Public|Temp)\\.*\\client32\.exe$' -T 'NetSupport client32.exe running from a user-writable folder is a well-known sign of unwanted remote control.'
Add-P -N 'SoftActivity Monitor' -C MON -K 'SoftActivity' -D 'softactivity\.com' -T 'Screen and activity monitor.'
Add-P -N 'WorkTime (NesterSoft)' -C MON -K 'NesterSoft|WorkTime Monitoring|\bWorkTime\b' -D 'worktime\.com' -T 'Activity and productivity monitor.'
Add-P -N 'Other monitoring / spy tools (keyword match)' -C MON -K 'NetVizor|OsMonitor|Wolfeye|Teruza|Sapience|Prodoscore|Hoverwatch|FlexiSPY|\bmSpy\b|WebWatcher|KidLogger|WorkComposer|Monitask|\beMonitor\b|Imperceptible|Spector ?360|SpectorSoft|Pearl Echo|Sneek|BrowseReporter|Kidlogger' -D 'monitask\.com|sapience\.net|prodoscore\.com|hoverwatch\.com|flexispy\.com|mspy\.com|webwatcher\.com|kidlogger\.net|workcomposer\.com' -T 'Detected by product or publisher name.'

# ---- Freelancer / virtual-assistant time trackers (usually visible, take screenshots)
Add-P -N 'Upwork Desktop App' -C VA -P 'upwork.exe' -F '%PF%\Upwork;%PF86%\Upwork;%LAD%\Upwork;%LAD%\Programs\Upwork' -K 'Upwork|oDesk' -D 'upwork\.com' -T 'Upwork work diary: screenshots and activity levels while the timer runs.'
Add-P -N 'Hubstaff' -C VA -P 'hubstaffclient.exe,hubstaffhelper.exe,hubstaffcli.exe,hubstaff.exe' -F '%PF%\Hubstaff;%PF86%\Hubstaff;%LAD%\Hubstaff' -K 'Hubstaff' -D 'hubstaff\.com' -T 'Screenshots, apps and URLs while tracking.'
Add-P -N 'Time Doctor' -C VA -P 'timedoctor2.exe,sfproc.exe,tdagent.exe' -F '%PF%\TimeDoctor2;%PF86%\TimeDoctor2;%AD%\TimeDoctor2;%LAD%\TimeDoctor2;%PF%\Time Doctor;%PF86%\Time Doctor' -K 'Time ?Doctor' -D 'timedoctor\.com' -T 'Screenshots, screen video, apps and URLs. Has a silent (automatic) mode, sfproc.exe.'
Add-P -N 'TopTracker (Toptal)' -C VA -P 'toptracker.exe' -F '%PF86%\TopTracker;%PF%\TopTracker;%LAD%\TopTracker' -K 'TopTracker' -D 'toptracker\.com' -T 'Screenshots and webcam shots while tracking.'
Add-P -N 'Workstatus' -C VA -P 'workstatus.exe' -F '%AD%\Workstatus;%LAD%\Programs\workstatus' -K 'Workstatus' -D 'workstatus\.io' -T 'Screenshots and activity tracking.'
Add-P -N 'RescueTime' -C VA -P 'rescuetime.exe' -F '%PF%\RescueTime;%PF86%\RescueTime;%LAD%\RescueTime' -K 'RescueTime' -D 'rescuetime\.com' -T 'App and website time tracking (no screenshots).'
Add-P -N 'DeskTime' -C VA -P 'desktime.exe' -F '%PF%\DeskTime;%PF86%\DeskTime;%LAD%\DeskTime' -K 'DeskTime' -D 'desktime\.com' -T 'Screenshots and app tracking.'
Add-P -N 'TimeCamp' -C VA -P 'timecamp.exe' -F '%PF%\TimeCamp;%PF86%\TimeCamp;%LAD%\Programs\TimeCamp' -K 'TimeCamp' -D 'timecamp\.com' -T 'Time, app and optional screenshot tracking.'
Add-P -N 'Toggl Track' -C VA -P 'toggltrack.exe,toggldesktop.exe' -F '%LAD%\TogglTrack;%LAD%\Programs\TogglTrack;%PF%\Toggl Track' -K 'Toggl' -D 'toggl\.com' -T 'Time tracker (no screenshots).'
Add-P -N 'Clockify' -C VA -P 'clockify.exe' -F '%LAD%\Programs\Clockify;%LAD%\Clockify;%PF%\Clockify' -K 'Clockify' -D 'clockify\.me' -T 'Time tracker with optional screenshots.'
Add-P -N 'ScreenshotMonitor' -C VA -P 'screenshotmonitor.exe' -F '%LAD%\ScreenshotMonitor;%PF86%\ScreenshotMonitor' -K 'Screenshot ?Monitor' -D 'screenshotmonitor\.com' -T 'Screenshot-based time tracker.'
Add-P -N 'Traqq' -C VA -P 'traqq.exe' -F '%LAD%\Programs\traqq;%LAD%\Traqq' -K 'Traqq' -D 'traqq\.com' -T 'Time tracker with blurred screenshots and screen video.'
Add-P -N 'Apploye' -C VA -P 'apploye.exe' -F '%LAD%\Programs\apploye;%LAD%\Apploye' -K 'Apploye' -D 'apploye\.com' -T 'Time tracker with screenshots.'
Add-P -N 'WebWork Time Tracker' -C VA -P 'webwork.exe,webwork tracker.exe' -K 'WebWork' -D 'webwork-tracker\.com' -T 'Time tracker with screenshots.'
Add-P -N 'Jibble' -C VA -P 'jibble.exe' -K 'Jibble' -D 'jibble\.io' -T 'Attendance and time tracker.'
Add-P -N 'Harvest' -C VA -P 'harvest.exe' -K '^Harvest$|Harvest Time' -D 'harvestapp\.com' -T 'Time tracker (no screenshots).'
Add-P -N 'Other VA / freelancer trackers (keyword match)' -C VA -K 'DeskTrack|Tracktime24|Staff\.com|Staff ?Timer|CloudDesk|Remote ?Staff|TeamLogger|Desklog|HiveDesk|Flowace|ManicTime|Memory Tracker|TMetric|TrackingTime|Paymo|Everhour|Freelancer Desktop|WorkSnaps|Timeular|Hours Tracker' -D 'desktrack|teamlogger\.com|desklog\.io|hivedesk\.com|flowace\.ai|worksnaps\.com|staff\.com' -T 'Detected by product or publisher name.'

# ---- Classroom and parental monitoring (can watch the screen live)
Add-P -N 'NetSupport Manager / NetSupport School' -C EDU -PP '\\NetSupport' -S '^Client32$' -F '%PF86%\NetSupport;%PF%\NetSupport' -K 'NetSupport' -T 'Live screen viewing and remote control.'
Add-P -N 'LanSchool' -C EDU -P 'lskhelper.exe,lskhlpr64.exe,lsk_run.exe' -PP 'LanSchool' -S '^LanSchool' -F '%PF86%\LanSchool;%PF%\LanSchool' -K 'LanSchool' -T 'Classroom screen viewing.'
Add-P -N 'Impero' -C EDU -P 'imperoclient.exe,imperoclientsvc.exe,imperoguardiansvc.exe,imperowinlogonapplication.exe,imperoutilities.exe' -F '%PF86%\Impero Solutions Ltd;%PF%\Impero Solutions Ltd' -K 'Impero' -T 'Screen viewing, keyword and activity monitoring.'
Add-P -N 'Faronics Insight' -C EDU -P 'fistudentagent.exe,fistudentsvc.exe,fistudentui.exe' -F '%PF%\Faronics\Insight Student;%PF86%\Faronics\Insight Student' -K 'Faronics Insight|Insight Student' -T 'Classroom screen viewing.'
Add-P -N 'Veyon / iTALC' -C EDU -P 'veyon-service.exe,veyon-server.exe,veyon-worker.exe' -PP 'iTALC' -S '^(VeyonService|icas)$' -F '%PF%\Veyon;%PF%\iTALC' -K 'Veyon|iTALC' -T 'Classroom screen viewing and remote control.'
Add-P -N 'Qustodio' -C EDU -P 'qengine.exe,qapptray.exe,qregisterwfp.exe' -S '^qengine' -F '%PF86%\Qustodio;%PF%\Qustodio;%PD%\qustodio' -K 'Qustodio' -D 'qustodio\.com' -T 'Parental web and app monitoring.'
Add-P -N 'Net Nanny' -C EDU -P 'nnstart.exe,nntray.exe' -PP 'ContentWatch|Net Nanny' -F '%PF%\ContentWatch;%PF%\Net Nanny;%PF86%\Net Nanny' -K 'Net Nanny|ContentWatch' -T 'Parental web filtering and monitoring.'
Add-P -N 'School web filters (Securly / GoGuardian / Lightspeed / Blocksi / Linewize / Hapara)' -C EDU -K 'Securly|GoGuardian|Lightspeed Systems|Lightspeed Filter|Blocksi|Linewize|Hapara|Smoothwall' -D 'securly\.com|goguardian\.com|lightspeedsystems\.com|blocksi\.net|linewize' -T 'Browser monitoring, often as a forced browser extension.'
Add-P -N 'Other parental control apps' -C EDU -K 'Norton Family|Kaspersky Safe Kids|Mobicip|FamiSafe' -T 'Parental monitoring.'

# ---- Data-loss prevention, insider risk, web inspection
Add-P -N 'Forcepoint DLP / Insider Threat (Websense)' -C DLP -P 'wepsvc.exe,dserui.exe,fppsvc.exe,f1eui.exe' -F '%PF%\Websense;%PF86%\Websense;%PF%\Forcepoint;%PF86%\Forcepoint' -K 'Forcepoint|Websense|SureView' -T 'Data-loss prevention. Forcepoint Insider Threat can record screen video.'
Add-P -N 'Digital Guardian' -C DLP -S '^(DgService|dgmaster)$' -F '%SYS32%\dgagent;%SYS32%\drivers\dgmaster.sys' -K 'Digital Guardian|\\dgagent\\' -T 'Data-loss prevention, logs file and app activity.'
Add-P -N 'Symantec / Broadcom DLP Endpoint' -C DLP -P 'edpa.exe,wdp.exe' -S '^(EDPA|WDP)$' -F '%PF%\Manufacturer\Endpoint Agent' -K 'Symantec DLP|Broadcom DLP|Symantec Data Loss|Manufacturer\\Endpoint Agent' -T 'Data-loss prevention content inspection.'
Add-P -N 'Trellix / McAfee DLP' -C DLP -P 'fcag.exe,fcags.exe,fcagte.exe,fcagswd.exe' -S '^hdlpflt$' -F '%PF%\McAfee\DLP;%PF%\Trellix\DLP' -K 'McAfee DLP|Trellix DLP|\\DLP\\Agent' -T 'Data-loss prevention.'
Add-P -N 'Netskope Client' -C DLP -P 'stagentsvc.exe,stagentui.exe' -S '^stAgentSvc$' -F '%PF86%\Netskope;%PF%\Netskope;%PD%\netskope' -K 'Netskope' -T 'Web traffic inspection (can see HTTPS), optional endpoint DLP.'
Add-P -N 'Zscaler Client Connector' -C DLP -P 'zsatunnel.exe,zsaservice.exe,zsatraymanager.exe,zsatray.exe' -S '^ZSA' -F '%PF%\Zscaler;%PF86%\Zscaler' -K 'Zscaler' -T 'Web traffic inspection (can see HTTPS).'
Add-P -N 'Code42 Incydr / CrashPlan' -C DLP -P 'code42desktop.exe' -S '^(Code42Service|CrashPlanService)$' -F '%PF%\Code42;%PF%\CrashPlan' -K 'Code42|Incydr|CrashPlan' -T 'File movement and exfiltration monitoring.'
Add-P -N 'Safetica' -C DLP -S '^(STAService|STCService)$' -F '%PF%\Safetica;%PF86%\Safetica' -K 'Safetica' -T 'DLP and activity monitoring, some versions take screenshots.'
Add-P -N 'Endpoint Protector (CoSoSys)' -C DLP -F '%PF%\CoSoSys;%PF86%\CoSoSys' -K 'CoSoSys|Endpoint Protector' -T 'Device control and DLP.'
Add-P -N 'Other DLP / insider risk (keyword match)' -C DLP -K 'Cyberhaven|\bNightfall\b|GTB Technologies|GTB Inspector|Varonis|Teramind DLP' -T 'Detected by product or publisher name.'

# ---- Microsoft management, capture and remote help
Add-P -N 'Microsoft Purview Client (Insider Risk forensic evidence - screen capture)' -C MS -F '%PF%\Microsoft Purview' -K 'Microsoft Purview Client|\\Microsoft Purview\\' -D 'compliancedrive\.microsoft\.com' -T 'Records screen clips when an Insider Risk policy is triggered. Present only if an organisation deployed it.'
Add-P -N 'Microsoft Intune Management Extension' -C MS -P 'microsoft.management.services.intunewindowsagent.exe,agentexecutor.exe' -S '^IntuneManagementExtension$' -F '%PF86%\Microsoft Intune Management Extension' -K 'Intune Management Extension' -T 'The organisation can push software, scripts and policies to this PC. Not a screen recorder by itself.'
Add-P -N 'Microsoft Configuration Manager (SCCM) client' -C MS -P 'ccmexec.exe' -S '^CcmExec$' -F '%WIN%\CCM' -R 'HKLM\SOFTWARE\Microsoft\CCM' -K 'Configuration Manager Client|SMS Agent Host' -T 'Organisation software and policy management.'
Add-P -N 'Configuration Manager Remote Control' -C MS -P 'cmrcservice.exe' -S '^CmRcService$' -K 'Configuration Manager Remote Control' -T 'IT can view and control the screen (prompting depends on settings).'
Add-P -N 'Microsoft Intune Remote Help' -C MS -P 'remotehelp.exe' -F '%PF%\Remote Help' -K 'Microsoft Remote Help|\\Remote Help\\' -T 'IT screen sharing; needs your approval each time.'
Add-P -N 'Azure Monitor / Log Analytics agent' -C MS -P 'monagenthost.exe,monagentlauncher.exe,healthservice.exe,monitoringhost.exe' -S '^(AzureMonitorAgent|HealthService)$' -F '%PF%\Azure Monitor Agent;%PF%\Microsoft Monitoring Agent' -K 'Azure Monitor Agent|Microsoft Monitoring Agent' -T 'Sends Windows event logs to the organisation. No screen content.'
Add-P -N 'Azure Arc agent' -C MS -S '^himds$' -F '%PF%\AzureConnectedMachineAgent' -K 'Azure Connected Machine' -T 'Organisation cloud management of this PC.'
Add-P -N 'Steps Recorder (running now)' -C MS -P 'psr.exe' -T 'Windows click-by-click screenshot recorder. Only counts if it is running right now.'
Add-P -N 'Quick Assist / Remote Assistance session (running now)' -C MS -P 'quickassist.exe,msra.exe' -T 'Someone may be viewing this screen with your approval right now.'
Add-P -N 'Xbox Game Bar recording (running now)' -C MS -P 'bcastdvr.exe' -T 'Windows screen recording is active (usually started by the user).'

# ---- Remote access / remote management (can view the screen)
Add-P -N 'TeamViewer' -C RMM -P 'teamviewer_service.exe,teamviewer.exe,tv_w32.exe,tv_x64.exe' -S '^TeamViewer' -F '%PF%\TeamViewer;%PF86%\TeamViewer' -R 'HKLM\SOFTWARE\TeamViewer;HKLM\SOFTWARE\WOW6432Node\TeamViewer' -K 'TeamViewer' -T 'Remote control; unattended access possible.'
Add-P -N 'AnyDesk' -C RMM -P 'anydesk.exe' -S '^AnyDesk' -F '%PF86%\AnyDesk;%PF%\AnyDesk;%PD%\AnyDesk;%AD%\AnyDesk' -K 'AnyDesk' -T 'Remote control; unattended password possible.'
Add-P -N 'ConnectWise ScreenConnect / Control' -C RMM -P 'screenconnect.clientservice.exe,screenconnect.windowsclient.exe,screenconnect.windowsbackstageshell.exe' -S '^ScreenConnect Client' -F '%PF86%\ScreenConnect Client;%PF%\ScreenConnect Client' -K 'ScreenConnect|ConnectWise Control' -T 'Remote control; "backstage" sessions are invisible to the user.'
Add-P -N 'ConnectWise Automate (LabTech)' -C RMM -P 'ltsvc.exe,ltsvcmon.exe,lttray.exe' -S '^(LTService|LTSvcMon)$' -F '%WIN%\LTSvc' -K 'LabTech|ConnectWise Automate' -T 'Remote management, usually paired with ScreenConnect.'
Add-P -N 'Splashtop (Streamer or Business app)' -C RMM -P 'srservice.exe,srserver.exe,srmanager.exe,sragent.exe,srfeature.exe' -S '^SplashtopRemoteService$' -F '%PF86%\Splashtop;%PF%\Splashtop' -K 'Splashtop' -T 'Remote control. The Streamer (SRService) lets others view this PC; the Business app only views other PCs.'
Add-P -N 'NinjaOne RMM' -C RMM -P 'ninjarmmagent.exe,ninjarmmagentpatcher.exe,ncstreamer.exe' -S '^NinjaRMMAgent' -F '%PD%\NinjaRMMAgent' -K 'NinjaRMM|NinjaOne' -T 'Remote management and remote control.'
Add-P -N 'Kaseya VSA' -C RMM -P 'agentmon.exe,kausrtsk.exe,kaseyaremotecontrolhost.exe,kaseyaliveconnect.exe' -F '%PF86%\Kaseya;%PF%\Kaseya' -K 'Kaseya' -T 'Remote management and remote control.'
Add-P -N 'Datto RMM (CentraStage)' -C RMM -P 'cagservice.exe,aemagent.exe' -S '^CagService$' -F '%PF86%\CentraStage;%PD%\CentraStage' -K 'CentraStage|Datto RMM' -T 'Remote management with built-in remote control.'
Add-P -N 'N-able Take Control / N-sight / N-central' -C RMM -P 'basupsrvc.exe,basupsrvccnfg.exe,basupsrvcupdater.exe,basuptshelper.exe' -PP 'N-able Technologies|BeAnywhere|Advanced Monitoring Agent' -S '^BASupportExpress' -F '%PF86%\BeAnywhere Support Express;%PF86%\N-able Technologies;%PF86%\Advanced Monitoring Agent' -K 'BASupport|BeAnywhere|N-able|Take Control Agent|Advanced Monitoring Agent|SolarWinds MSP' -T 'Remote management and remote control.'
Add-P -N 'Atera' -C RMM -P 'ateraagent.exe' -S '^AteraAgent$' -F '%PF%\ATERA Networks;%PF86%\ATERA Networks' -K 'ATERA Networks|AteraAgent' -T 'Remote management, bundles Splashtop or AnyDesk for screen access.'
Add-P -N 'GoTo Resolve / LogMeIn / GoToAssist' -C RMM -P 'gotoresolveservice.exe,gotoresolveunattended.exe,logmein.exe,lmiguardiansvc.exe,logmeinsystray.exe' -S '^(LogMeIn|LMIGuardianSvc)' -F '%PF86%\GoTo Resolve Unattended;%PF86%\LogMeIn;%PF%\LogMeIn' -K 'GoTo Resolve|LogMeIn|GoToAssist|GoToMyPC' -T 'Remote control; unattended access possible.'
Add-P -N 'Chrome Remote Desktop host' -C RMM -P 'remoting_host.exe' -S '^chromoting$' -F '%PF86%\Google\Chrome Remote Desktop;%PF%\Google\Chrome Remote Desktop' -K 'Chrome Remote Desktop' -T 'Unattended remote access once set up with a PIN.'
Add-P -N 'RustDesk' -C RMM -P 'rustdesk.exe' -S '^RustDesk$' -F '%PF%\RustDesk;%AD%\RustDesk' -K 'RustDesk' -T 'Remote control; a permanent password allows unattended access.'
Add-P -N 'VNC server (TightVNC / UltraVNC / RealVNC / TigerVNC)' -C RMM -P 'tvnserver.exe,winvnc.exe,vncserver.exe,vncagent.exe,winvnc4.exe' -S '^(tvnserver|uvnc_service|vncserver|WinVNC4)$' -F '%PF%\TightVNC;%PF%\uvnc bvba;%PF%\RealVNC;%PF%\TigerVNC' -K 'TightVNC|UltraVNC|RealVNC|TigerVNC|uvnc bvba' -T 'Remote viewing; can run with no visible icon.'
Add-P -N 'Zoho Assist (unattended)' -C RMM -P 'zohours.exe,zohoursservice.exe' -F '%PF86%\ZohoMeeting' -K 'Zoho Assist|ZohoMeeting|ZohoURS' -T 'Remote control; unattended access possible.'
Add-P -N 'BeyondTrust / Bomgar Jump Client' -C RMM -P 'bomgar-scc.exe,bomgar-pac.exe' -S '^bomgar' -K 'Bomgar|BeyondTrust Remote' -T 'Remote support with unattended access.'
Add-P -N 'Dameware Mini Remote Control' -C RMM -P 'dwrcs.exe,dwrcst.exe' -S '^DWMRCS$' -F '%WIN%\dwrcs;%WOW%\dwrcs' -K 'Dameware|DWRCS' -T 'Remote control; can be set to not notify the user.'
Add-P -N 'Radmin Server' -C RMM -P 'rserver3.exe' -S '^RServer3$' -F '%WOW%\rserver30;%SYS32%\rserver30' -R 'HKLM\SYSTEM\RAdmin' -K 'Radmin' -T 'Remote control; can run with no tray icon.'
Add-P -N 'Supremo' -C RMM -P 'supremo.exe,supremoservice.exe,supremohelper.exe' -S '^SupremoService$' -F '%PF86%\Supremo' -K 'Supremo' -T 'Remote control.'
Add-P -N 'Parsec' -C RMM -P 'parsecd.exe,pservice.exe' -S '^Parsec$' -F '%PF%\Parsec;%AD%\Parsec' -K '\bParsec\b' -T 'Remote desktop streaming.'
Add-P -N 'Remote Utilities Host' -C RMM -P 'rutserv.exe,rfusclient.exe' -S '^RManService$' -F '%PF86%\Remote Utilities - Host' -R 'HKLM\SOFTWARE\Usoris;HKLM\SOFTWARE\WOW6432Node\Usoris' -K 'Remote Utilities|Usoris' -T 'Remote control; silent mode possible.'
Add-P -N 'MeshCentral / Tactical RMM' -C RMM -P 'meshagent.exe,tacticalrmm.exe' -S '^(Mesh Agent|tacticalrmm|tacticalagent|tacticalrpc)$' -F '%PF%\Mesh Agent;%PF%\TacticalAgent' -K 'Mesh Agent|MeshCentral|Tactical ?RMM|TacticalAgent' -T 'Remote control; the consent prompt is optional.'
Add-P -N 'Action1' -C RMM -P 'action1_agent.exe,action1_remote.exe' -F '%WIN%\Action1' -K 'Action1' -T 'Remote management and remote desktop.'
Add-P -N 'Syncro' -C RMM -P 'syncro.service.exe,syncro.app.runner.exe,syncrolive.agent.runner.exe' -S '^(Syncro|SyncroLive|SyncroOvermind)$' -F '%PF%\RepairTech\Syncro;%PD%\Syncro' -K '\bSyncro\b|RepairTech' -T 'Remote management, bundles remote control.'
Add-P -N 'Pulseway' -C RMM -P 'pcmonitorsrv.exe,pcmonitormanager.exe' -S '^PC Monitor$' -F '%PF%\Pulseway' -R 'HKLM\SOFTWARE\MMSOFT Design\PC Monitor' -K 'Pulseway|MMSOFT Design' -T 'Remote management and remote control.'
Add-P -N 'SimpleHelp' -C RMM -PP 'JWrapper-Remote Access|SimpleHelp' -F '%PD%\JWrapper-Remote Access' -K 'SimpleHelp|JWrapper-Remote Access' -T 'Remote support with unattended access.'
Add-P -N 'ManageEngine Endpoint Central agent' -C RMM -P 'dcagentservice.exe,dcagenttrayicon.exe' -F '%PF86%\ManageEngine\UEMS_Agent;%PF86%\DesktopCentral_Agent' -K 'ManageEngine|UEMS - Agent|Desktop Central' -T 'Remote management with remote control.'
Add-P -N 'Ivanti / LANDesk agent' -C RMM -P 'issuser.exe' -F '%PF86%\LANDesk\LDClient' -K 'LANDesk|Ivanti' -T 'Remote management with remote control.'
Add-P -N 'Other remote access tools (keyword match)' -C RMM -K 'AeroAdmin|Ammyy|UltraViewer|RemotePC|ShowMyPC|FixMe\.IT|DWAgent|DWService|Remote Desktop Plus|NoMachine|HopToDesk|Getscreen|ISL Online|Iperius Remote|Level\.io' -T 'Detected by product or publisher name.'

# ---- Organisation security and inventory agents (not screen recorders)
Add-P -N 'CrowdStrike Falcon' -C ORG -P 'csfalconservice.exe,csfalconcontainer.exe' -S '^(CSFalconService|CSAgent)$' -F '%PF%\CrowdStrike' -K 'CrowdStrike' -T 'Security sensor: logs processes, files and network. Admins can run commands remotely. No screen recording.'
Add-P -N 'SentinelOne' -C ORG -P 'sentinelagent.exe,sentinelservicehost.exe' -S '^(SentinelAgent|SentinelHelperService)$' -F '%PF%\SentinelOne' -K 'SentinelOne|Sentinel Agent' -T 'Security sensor with remote shell for admins. No screen recording.'
Add-P -N 'Lansweeper agent' -C ORG -P 'lsagent.exe' -S '^LansweeperAgentService$' -F '%PF86%\LansweeperAgent' -K 'Lansweeper' -T 'Hardware and software inventory only.'

$CatOrder = @('MON', 'VA', 'EDU', 'DLP', 'MS', 'RMM', 'ORG')
$CatName = @{
    MON = 'EMPLOYEE MONITORING / SCREEN AND KEYSTROKE RECORDING'
    VA  = 'FREELANCE / VA TIME TRACKERS (screenshots and activity)'
    EDU = 'CLASSROOM AND PARENTAL MONITORING (live screen viewing)'
    DLP = 'DATA-LOSS PREVENTION / INSIDER RISK / WEB INSPECTION'
    MS  = 'MICROSOFT MANAGEMENT, CAPTURE AND REMOTE HELP'
    RMM = 'REMOTE ACCESS / REMOTE MANAGEMENT (can view the screen)'
    ORG = 'ORGANISATION SECURITY AND INVENTORY AGENTS (not screen recorders)'
}

# ---------------------------------------------------------------- header
W ('VASPR v' + $env:VAD_VER + ' - VIRTUAL ASSISTANT SPYWARE RECONNAISSANCE  -  READ-ONLY REPORT') 'Cyan'
W ('Date/time   : ' + (Get-Date -Format 'yyyy-MM-dd HH:mm:ss zzz'))
W ('Computer    : ' + $env:COMPUTERNAME)
W ('Scan run by : ' + $CurUser + $(if ($IsAdmin) { '  (ADMINISTRATOR - full coverage)' } else { '  (normal user - reduced coverage)' }))
if ($OtherUser) { W ('Checked user: SID ' + $TSid + '  profile ' + $Prof) }
W ('PowerShell  : ' + $PSVersionTable.PSVersion.ToString() + '  language mode ' + $LangMode)
W 'This scan only reads information. Nothing was stopped, changed or removed.'
if ($Full) { W 'Mode       : FULL REPORT - everything found is listed.' } else { W 'Mode       : SUMMARY - only software running now is listed (run with /fullreport for everything).' }
if ($LongHist) { W 'History    : FULL (/longhistory) - all recorded camera/mic/screen-capture use, files from the last 7 days.' } else { W 'History    : last 30 days (run with /longhistory for the full history).' }
W 'Statuses: ACTIVE = running now; INSTALLED = installed or set to start but not running;'
W '          REMNANTS = only leftover folders/registry keys; SEEN ONLINE = only recent network lookups.'
if (-not $IsAdmin) { Skip 'Not run as administrator: paths of SYSTEM programs, protected folders, loaded file-system filters, WMI subscriptions, Recall feature state and other users'' data could not be fully read.' }
if ($LangMode -ne 'FullLanguage') { Info ('PowerShell is restricted (' + $LangMode + ') on this PC, often a sign of organisation management.') }

# ---------------------------------------------------------------- collection
Section 'COLLECTING INFORMATION'
Step 'running programs'
$Procs = @(Get-CimInstance -ClassName Win32_Process | Select-Object ProcessId, Name, ExecutablePath, CommandLine)
if ($Procs.Count -eq 0) {
    $Procs = @(Get-Process | ForEach-Object { @{ ProcessId = $_.Id; Name = ($_.ProcessName + '.exe'); ExecutablePath = $_.Path; CommandLine = '' } })
}
$NoPath = @($Procs | Where-Object { -not $_.ExecutablePath }).Count
$RunningPaths = @{}
foreach ($p in $Procs) { if ($p.ExecutablePath) { $RunningPaths[([string]$p.ExecutablePath).ToLower()] = $true } }

Step 'services and drivers'
$Scm = @{}
foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) { $Scm[([string]$s.Name).ToLower()] = @{ State = [string]$s.State; Display = [string]$s.DisplayName } }
foreach ($s in @(Get-CimInstance -ClassName Win32_SystemDriver)) { $Scm[([string]$s.Name).ToLower()] = @{ State = [string]$s.State; Display = [string]$s.DisplayName } }
if ($Scm.Count -eq 0) { foreach ($s in @(Get-Service)) { $Scm[([string]$s.Name).ToLower()] = @{ State = [string]$s.Status; Display = [string]$s.DisplayName } } }
$Svcs = @()
foreach ($k in @(Get-ChildItem -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Services')) {
    $p = Get-ItemProperty -LiteralPath $k.PSPath
    $n = [string]$k.PSChildName
    $e = $Scm[$n.ToLower()]
    $st = 'not registered'
    $disp = [string]$p.DisplayName
    if ($e) { $st = $e.State; if ($e.Display) { $disp = $e.Display } }
    $Svcs += @{ Name = $n; Display = $disp; Image = [string]$p.ImagePath; Type = [int]$p.Type; Start = $p.Start; State = $st; InScm = [bool]$e }
}

Step 'installed programs'
$UnRoots = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall', ($UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall'))
foreach ($h in @(Get-ChildItem -LiteralPath 'Registry::HKEY_USERS')) {
    if ($h.PSChildName -match '^S-1-5-21-[\d-]+$') { $UnRoots += ('Registry::HKEY_USERS\' + $h.PSChildName + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall') }
}
$Apps = @()
$seenApp = @{}
foreach ($ur in $UnRoots) {
    foreach ($k in @(Get-ChildItem -LiteralPath $ur)) {
        $p = Get-ItemProperty -LiteralPath $k.PSPath
        if ($p.DisplayName) {
            $key = ([string]$p.DisplayName + '|' + [string]$k.PSChildName).ToLower()
            if (-not $seenApp[$key]) {
                $seenApp[$key] = $true
                $Apps += @{ Name = [string]$p.DisplayName; Pub = [string]$p.Publisher; Loc = [string]$p.InstallLocation; Ver = [string]$p.DisplayVersion; Hidden = ($p.SystemComponent -eq 1) }
            }
        }
    }
}

Step 'scheduled tasks'
$Tasks = @()
$stList = @(Get-ScheduledTask)
if ($stList.Count -gt 0) {
    foreach ($t in $stList) {
        $a = @($t.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }) -join ' ; '
        $Tasks += ([string]$t.TaskPath + [string]$t.TaskName + '  ->  ' + $a)
    }
} else {
    $Tasks = @(schtasks /query /fo csv /v /nh 2>$null)
}

Step 'programs that start automatically'
$Autos = @()
$RunKeys = @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run', ($UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Run'), ($UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce'), ($UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run'))
foreach ($rk in $RunKeys) {
    foreach ($v in @(Get-RegValues $rk)) { $Autos += ('[' + ($rk -replace '^Registry::', '') + '] ' + $v.Name + ' = ' + [string]$v.Value) }
}
foreach ($sf in @((Join-Path $RAD 'Microsoft\Windows\Start Menu\Programs\Startup'), (Join-Path $PD 'Microsoft\Windows\Start Menu\Programs\StartUp'))) {
    foreach ($f in @(Get-ChildItem -LiteralPath $sf -Force -File)) { if ($f.Name -ne 'desktop.ini') { $Autos += ('[Startup folder] ' + $f.FullName) } }
}
$WL = 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
$Userinit = [string](Get-RegValue $WL 'Userinit')
$Shell = [string](Get-RegValue $WL 'Shell')
$Autos += ('[Winlogon] Userinit = ' + $Userinit)
$Autos += ('[Winlogon] Shell = ' + $Shell)

function Get-ImagePath([string]$s) {
    if (-not $s) { return $null }
    $s = $s.Trim()
    if ($s.StartsWith('"')) {
        $e = $s.IndexOf('"', 1)
        if ($e -gt 1) { $s = $s.Substring(1, $e - 1) }
    } elseif ($s -match '^(.+?\.(exe|sys|dll))(\s|$)') { $s = $Matches[1] }
    $s = $s -replace '^\\\?\?\\', ''
    $s = $s -replace '^\\SystemRoot\\', ($WIN + '\')
    $s = $s -replace '^%SystemRoot%\\', ($WIN + '\')
    $s = $s -replace '^%windir%\\', ($WIN + '\')
    $s = $s -replace '^%ProgramFiles%\\', ($PF + '\')
    if ($s -match '^(system32|SysWOW64)\\') { $s = $WIN + '\' + $s }
    return $s
}

Step 'checking who made and signed the running programs and services (this takes a moment)'
$FileSet = @{}
foreach ($p in $Procs) { if ($p.ExecutablePath) { $FileSet[([string]$p.ExecutablePath).ToLower()] = [string]$p.ExecutablePath } }
foreach ($s in $Svcs) {
    if ($s.Type -in 1, 2, 16, 32, 272, 288) {
        $ip = Get-ImagePath $s.Image
        if ($ip) { $FileSet[$ip.ToLower()] = $ip }
    }
}
$Sigs = @()
$SigByPath = @{}
$winRx = '^' + [regex]::Escape($WIN) + '\\'
foreach ($fp in @($FileSet.Values)) {
    $it = Get-Item -LiteralPath $fp -Force
    if (-not $it) { continue }
    $vi = $it.VersionInfo
    $co = [string]$vi.CompanyName
    $pr = [string]$vi.ProductName
    $status = 'NotChecked'
    $signer = ''
    if (-not (($fp -match $winRx) -and ($co -match '^Microsoft Corporation$'))) {
        $sg = Get-AuthenticodeSignature -LiteralPath $fp
        if ($sg) {
            $status = [string]$sg.Status
            if ($sg.SignerCertificate) { $signer = [string]$sg.SignerCertificate.Subject }
        }
    } else { $status = 'Valid'; $signer = 'Microsoft (assumed: Windows folder)' }
    $rec = @{ Path = $fp; Status = $status; Signer = $signer; Company = $co; Product = $pr; Orig = [string]$vi.OriginalFilename; Running = [bool]$RunningPaths[$fp.ToLower()] }
    $Sigs += $rec
    $SigByPath[$fp.ToLower()] = $rec
}

Step 'browser extensions'
$Exts = @()
$ExtRoots = @(@('Chrome', (Join-Path $LAD 'Google\Chrome\User Data')), @('Edge', (Join-Path $LAD 'Microsoft\Edge\User Data')), @('Brave', (Join-Path $LAD 'BraveSoftware\Brave-Browser\User Data')), @('Vivaldi', (Join-Path $LAD 'Vivaldi\User Data')), @('Opera', (Join-Path $RAD 'Opera Software\Opera Stable')))
foreach ($er in $ExtRoots) {
    $b = $er[0]; $root = $er[1]
    if (-not (Test-Path -LiteralPath $root)) { continue }
    $profs = @(Get-Item -LiteralPath $root -Force) + @(Get-ChildItem -LiteralPath $root -Directory -Force)
    foreach ($pr in $profs) {
        $ed = Join-Path $pr.FullName 'Extensions'
        if (-not (Test-Path -LiteralPath $ed)) { continue }
        foreach ($id in @(Get-ChildItem -LiteralPath $ed -Directory -Force)) {
            $nm = $id.Name
            $mf = @(Get-ChildItem -LiteralPath $id.FullName -Directory -Force | ForEach-Object { Join-Path $_.FullName 'manifest.json' } | Where-Object { Test-Path -LiteralPath $_ }) | Select-Object -First 1
            if ($mf) {
                try {
                    $j = Get-Content -LiteralPath $mf -Raw | ConvertFrom-Json
                    if ($j.name) { $nm = [string]$j.name }
                    if ($nm -match '^__MSG_(.+)__$') {
                        $key = $Matches[1]
                        $dir = Split-Path -Parent $mf
                        foreach ($lc in @('en', 'en_US', 'en_GB')) {
                            $loc = Join-Path $dir ('_locales\' + $lc + '\messages.json')
                            if (Test-Path -LiteralPath $loc) {
                                $mj = Get-Content -LiteralPath $loc -Raw | ConvertFrom-Json
                                foreach ($pp in $mj.PSObject.Properties) { if ($pp.Name -eq $key) { $nm = [string]$pp.Value.message } }
                                break
                            }
                        }
                    }
                } catch {}
            }
            $Exts += @{ Browser = $b; Profile = $pr.Name; Id = $id.Name; Name = $nm }
        }
    }
}
$ffp = Join-Path $RAD 'Mozilla\Firefox\Profiles'
foreach ($fprof in @(Get-ChildItem -LiteralPath $ffp -Directory -Force)) {
    $ej = Join-Path $fprof.FullName 'extensions.json'
    if (Test-Path -LiteralPath $ej) {
        try {
            $j = Get-Content -LiteralPath $ej -Raw | ConvertFrom-Json
            foreach ($ad in @($j.addons)) {
                if ($ad.type -eq 'extension' -and $ad.location -ne 'app-builtin' -and $ad.location -ne 'app-system-defaults') {
                    $Exts += @{ Browser = 'Firefox'; Profile = $fprof.Name; Id = [string]$ad.id; Name = [string]$ad.defaultLocale.name }
                }
            }
        } catch {}
    }
}
if ($OtherUser -or $IsAdmin) { Skip 'Browser extensions were checked for the signed-in user''s own profile only.' }

Step 'trusted root certificates'
$Certs = @()
$seenCert = @{}
foreach ($store in @('Cert:\LocalMachine\Root', 'Cert:\CurrentUser\Root', 'Cert:\LocalMachine\CA')) {
    foreach ($c in @(Get-ChildItem -Path $store)) {
        if (-not $seenCert[$c.Thumbprint]) { $seenCert[$c.Thumbprint] = $true; $Certs += @{ Store = $store; Subject = [string]$c.Subject; Thumb = $c.Thumbprint } }
    }
}
if ($Certs.Count -eq 0) {
    foreach ($cu in @(@('-store', 'root'), @('-user', '-store', 'root'))) {
        foreach ($l in @(certutil @cu 2>$null)) { if ($l -match '^\s*Subject:\s*(.+)$') { $sj = $Matches[1].Trim(); if (-not $seenCert[$sj]) { $seenCert[$sj] = $true; $Certs += @{ Store = 'certutil'; Subject = $sj; Thumb = '' } } } }
    }
}

Step 'recent network lookups (DNS cache)'
$Dns = @()
$dc = @(Get-DnsClientCache)
if ($dc.Count -gt 0) { $Dns = @($dc | ForEach-Object { [string]$_.Entry } | Sort-Object -Unique) }
else { $Dns = @(ipconfig /displaydns | ForEach-Object { if ($_ -match 'Record Name[ .]*:\s*(\S+)') { $Matches[1] } } | Sort-Object -Unique) }

# ---------------------------------------------------------------- matching
Step 'matching against the product list'
$Results = @()
foreach ($d in $script:DB) {
    $ev = @()
    $lvl = 0
    $names = @{}
    $nameRx = ''
    if ($d.P) {
        $arr = @($d.P -split ',' | ForEach-Object { $_.Trim().ToLower() } | Where-Object { $_ })
        foreach ($n in $arr) { $names[$n] = $true }
        $nameRx = '(^|[\\/\s"])(' + (($arr | ForEach-Object { $_ -replace '([.\-+()])', '\$1' }) -join '|') + ')($|[\s",])'
    }
    foreach ($p in $Procs) {
        $nm = ([string]$p.Name).ToLower()
        $xp = [string]$p.ExecutablePath
        if ($names[$nm] -or ($d.PP -and $xp -and ($xp -match $d.PP)) -or ($d.K -and $xp -and ($xp -match $d.K))) {
            $ev += ('Running now: ' + $p.Name + ' (PID ' + $p.ProcessId + ')' + $(if ($xp) { ' - ' + $xp } else { '' }))
            $lvl = 3
        }
    }
    foreach ($s in $Svcs) {
        $hit = $false
        if ($d.S -and ($s.Name -match $d.S)) { $hit = $true }
        elseif ($d.K -and (($s.Display -match $d.K) -or ($s.Image -match $d.K))) { $hit = $true }
        elseif ($nameRx -and $s.Image -and ($s.Image -match $nameRx)) { $hit = $true }
        elseif ($d.PP -and $s.Image -and ($s.Image -match $d.PP)) { $hit = $true }
        if ($hit) {
            $kind = 'Service'
            if ($s.Type -in 1, 2, 8) { $kind = 'Driver' }
            $ev += ($kind + ' "' + $s.Name + '" (' + $s.Display + ') state: ' + $s.State + $(if ($s.Image) { ' - ' + $s.Image } else { '' }))
            if ($s.State -eq 'Running') { $lvl = 3 } elseif ($lvl -lt 2) { $lvl = 2 }
        }
    }
    if ($d.K) {
        foreach ($a in $Apps) {
            if (($a.Name -match $d.K) -or ($a.Pub -match $d.K) -or ($a.Loc -match $d.K)) {
                $ev += ('Installed program: ' + $a.Name + $(if ($a.Ver) { ' ' + $a.Ver } else { '' }) + $(if ($a.Pub) { ' (publisher: ' + $a.Pub + ')' } else { '' }) + $(if ($a.Hidden) { ' [hidden from Apps list]' } else { '' }))
                if ($lvl -lt 2) { $lvl = 2 }
            }
        }
    }
    foreach ($t in $Tasks) {
        if (($d.K -and ($t -match $d.K)) -or ($nameRx -and ($t -match $nameRx)) -or ($d.PP -and ($t -match $d.PP))) {
            $ev += ('Scheduled task: ' + $t)
            if ($lvl -lt 2) { $lvl = 2 }
        }
    }
    foreach ($t in $Autos) {
        if (($d.K -and ($t -match $d.K)) -or ($nameRx -and ($t -match $nameRx)) -or ($d.PP -and ($t -match $d.PP))) {
            $ev += ('Starts automatically: ' + $t)
            if ($lvl -lt 2) { $lvl = 2 }
        }
    }
    if ($d.K) {
        foreach ($f in $Sigs) {
            if (($f.Signer -match $d.K) -or ($f.Company -match $d.K) -or ($f.Product -match $d.K)) {
                $who = $f.Company
                if ($f.Signer) { $who = $who + ' / signed: ' + $f.Signer }
                $ev += ('File by "' + $who + '": ' + $f.Path + $(if ($f.Running) { ' (running)' } else { '' }))
                if ($f.Running) { $lvl = 3 } elseif ($lvl -lt 2) { $lvl = 2 }
            }
        }
        foreach ($x in $Exts) {
            if ($x.Name -match $d.K) {
                $ev += ('Browser extension: "' + $x.Name + '" in ' + $x.Browser + ' (' + $x.Profile + ', id ' + $x.Id + ')')
                if ($lvl -lt 2) { $lvl = 2 }
            }
        }
        foreach ($c in $Certs) {
            if ($c.Subject -match $d.K) {
                $ev += ('Trusted certificate: ' + $c.Subject)
                if ($lvl -lt 2) { $lvl = 2 }
            }
        }
    }
    if ($d.F) {
        foreach ($fp in ($d.F -split ';')) {
            $x = XP $fp.Trim()
            if ($x -and (Test-Path -LiteralPath $x)) {
                $ev += ('Folder/file present: ' + $x)
                if ($lvl -lt 1) { $lvl = 1 }
            }
        }
    }
    if ($d.R) {
        foreach ($rp in ($d.R -split ';')) {
            $x = XR $rp.Trim()
            if (Test-Path -LiteralPath $x) {
                $ev += ('Registry key present: ' + ($x -replace '^Registry::', ''))
                if ($lvl -lt 1) { $lvl = 1 }
            }
        }
    }
    if ($d.D) {
        foreach ($h in $Dns) {
            if ($h -match $d.D) {
                $ev += ('Recently looked up online: ' + $h)
                if ($lvl -lt 0.5) { $lvl = 0.5 }
            }
        }
    }
    if ($lvl -gt 0) {
        $Results += @{ Name = $d.N; Cat = $d.C; Level = $lvl; Note = $d.T; Evidence = @($ev | Select-Object -Unique) }
    }
}

function LevelText($l) {
    if ($l -ge 3) { return 'ACTIVE' }
    if ($l -ge 2) { return 'INSTALLED' }
    if ($l -ge 1) { return 'REMNANTS' }
    return 'SEEN ONLINE'
}
function LevelColor($l) {
    if ($l -ge 3) { return 'Red' }
    if ($l -ge 2) { return 'Yellow' }
    if ($l -ge 1) { return 'Cyan' }
    return 'DarkYellow'
}

foreach ($c in $CatOrder) {
    $rs = @($Results | Where-Object { $_.Cat -eq $c } | Sort-Object -Property { $_.Level } -Descending)
    if (-not $Full) { continue }
    Section $CatName[$c]
    if ($rs.Count -eq 0) { Good 'Nothing found from this group.'; continue }
    foreach ($r in $rs) {
        W ''
        W ('  [' + (LevelText $r.Level) + '] ' + $r.Name) (LevelColor $r.Level)
        if ($r.Note) { W ('      What it does: ' + $r.Note) 'DarkGray' }
        $i = 0
        foreach ($e in $r.Evidence) {
            $i++
            if ($i -gt 25) { W ('      ... and ' + ($r.Evidence.Count - 25) + ' more') ; break }
            W ('      - ' + $e)
        }
    }
}

# ---------------------------------------------------------------- Windows / organisation settings
if (-not $Full) { $script:Quiet = $true }
Section 'WINDOWS AND ORGANISATION SETTINGS'
Step 'device management'
$ds = @(dsregcmd /status 2>$null)
$dsv = @{}
foreach ($l in $ds) { if ($l -match '^\s*([A-Za-z]+)\s*:\s*(.*)$') { if (-not $dsv.ContainsKey($Matches[1])) { $dsv[$Matches[1]] = $Matches[2].Trim() } } }
if ($ds.Count -gt 0) {
    if ($dsv['AzureAdJoined'] -eq 'YES') { Info ('Joined to an organisation''s Microsoft Entra ID (Azure AD). Tenant: ' + $dsv['TenantName']) }
    if ($dsv['DomainJoined'] -eq 'YES') { Info ('Joined to a company network domain: ' + $dsv['DomainName'] + ' (company Group Policy applies)') }
    if ($dsv['EnterpriseJoined'] -eq 'YES') { Info 'Enterprise-joined (on-premises ADFS).' }
    if ($dsv['WorkplaceJoined'] -eq 'YES') { Info 'A work or school account is registered on this PC.' }
    if ($dsv['MdmUrl']) { Flag ('Enrolled in device management (MDM): ' + $dsv['MdmUrl'] + ' - the organisation can install software and apply policies remotely.') }
    if (($dsv['AzureAdJoined'] -ne 'YES') -and ($dsv['DomainJoined'] -ne 'YES') -and (-not $dsv['MdmUrl'])) { Good 'Not joined to an organisation and not enrolled in device management.' }
} else {
    $cs = Get-CimInstance -ClassName Win32_ComputerSystem
    if ($cs.PartOfDomain) { Info ('Joined to domain ' + $cs.Domain) }
}
foreach ($en in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Enrollments')) {
    $ep = Get-ItemProperty -LiteralPath $en.PSPath
    if ($ep.ProviderID) { Info ('Management enrollment: provider "' + $ep.ProviderID + '"' + $(if ($ep.UPN) { ' account ' + $ep.UPN } else { '' })) }
}
$ob = Get-RegValue 'HKLM:\SOFTWARE\Microsoft\Windows Advanced Threat Protection\Status' 'OnboardingState'
if ($ob -eq 1) { Flag 'Microsoft Defender for Endpoint is onboarded to an organisation: security team sees program, file and network activity, and Purview DLP may be active. (Not screen recording.)' }
elseif ($null -eq $ob) { Info 'Defender for Endpoint onboarding state could not be read or is not set.' }
else { Good 'Microsoft Defender for Endpoint is not onboarded to an organisation.' }

Step 'Windows Recall'
$wai = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsAI'
$are = Get-RegValue $wai 'AllowRecallEnablement'
$dai = Get-RegValue $wai 'DisableAIDataAnalysis'
$daiU = Get-RegValue ($UHive + '\SOFTWARE\Policies\Microsoft\Windows\WindowsAI') 'DisableAIDataAnalysis'
$aixDir = Join-Path $WIN 'SystemApps\MicrosoftWindows.Client.AIX_cw5n1h2txyewy'
$recallStore = Join-Path $LAD 'CoreAIPlatform.00\UKP'
$recallState = ''
if ($IsAdmin) {
    $fi = @(dism /online /get-featureinfo /featurename:Recall /English 2>$null)
    foreach ($l in $fi) { if ($l -match '^State\s*:\s*(.+)$') { $recallState = $Matches[1].Trim() } }
} else { Skip 'Windows Recall feature state (needs administrator).' }
if ($recallState) { Info ('Windows Recall optional feature state: ' + $recallState) }
if ($are -eq 1) { Info 'Policy allows Recall on this PC (AllowRecallEnablement=1).' }
if ($are -eq 0) { Good 'Recall is disabled and removed by policy.' }
if ($dai -eq 1 -or $daiU -eq 1) { Good 'Recall snapshot saving is turned off by policy.' }
if (Test-Path -LiteralPath $recallStore) { Flag ('Windows Recall snapshot storage exists for this user: ' + $recallStore + ' (Recall screenshots have been saved on this PC. Only the signed-in user can open them.)') }
elseif (Test-Path -LiteralPath $aixDir) { Info 'Recall components are present, but no snapshot storage was found for this user.' }
elseif (-not $recallState) { Good 'Windows Recall is not present.' }

Step 'diagnostics, logging and remote viewing'
$at = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowTelemetry'
if ($null -ne $at) { Info ('Windows diagnostic data level set by policy: ' + $at + ' (0 Security, 1 Required, 2 Enhanced, 3 Optional)') }
$cid = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'CommercialId'
$acp = Get-RegValue 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\DataCollection' 'AllowCommercialDataPipeline'
if ($cid -or $acp -eq 1) { Info 'Windows diagnostic data is also shared with an organisation (commercial data pipeline). No screen content.' }
$wef = @(Get-RegValues 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\EventLog\EventForwarding\SubscriptionManager')
foreach ($v in $wef) { Info ('Windows event logs are forwarded to a collector: ' + $v.Value) }
$tsPol = 'HKLM:\SOFTWARE\Policies\Microsoft\Windows NT\Terminal Services'
$rdpDeny = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' 'fDenyTSConnections'
$rdpDenyP = Get-RegValue $tsPol 'fDenyTSConnections'
if ($null -ne $rdpDenyP) { $rdpDeny = $rdpDenyP }
if ($rdpDeny -eq 0) { Info 'Remote Desktop connections to this PC are ENABLED.' } else { Good 'Remote Desktop connections to this PC are disabled.' }
$shadow = Get-RegValue $tsPol 'Shadow'
if ($null -eq $shadow) { $shadow = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' 'Shadow' }
$shadowText = @{ 0 = 'no remote control'; 1 = 'full control with your permission'; 2 = 'full control WITHOUT your permission'; 3 = 'view only with your permission'; 4 = 'view only WITHOUT your permission' }
if ($null -ne $shadow) {
    $sv = [int]$shadow
    if ($sv -eq 2 -or $sv -eq 4) { Flag ('Remote Desktop "shadowing" is set to ' + $shadowText[$sv] + ' (Shadow=' + $sv + ').') }
    else { Info ('Remote Desktop shadowing setting: ' + $shadowText[$sv] + ' (Shadow=' + $sv + ')') }
}
$raU = Get-RegValue $tsPol 'fAllowUnsolicited'
if ($raU -eq 1) { Flag 'Policy lets IT start ("offer") Remote Assistance to this PC.' }
$raH = Get-RegValue 'HKLM:\SYSTEM\CurrentControlSet\Control\Remote Assistance' 'fAllowToGetHelp'
if ($raH -eq 1) { Info 'Windows Remote Assistance invitations are allowed (needs your approval).' }
$smsRc = 'HKLM:\SOFTWARE\Microsoft\SMS\Client\Client Components\Remote Control'
if (Test-Path -LiteralPath $smsRc) {
    Info 'Configuration Manager remote control settings:'
    foreach ($v in @(Get-RegValues $smsRc)) { W ('             ' + $v.Name + ' = ' + [string]$v.Value) }
}
$gdvr = Get-RegValue ($UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR') 'AppCaptureEnabled'
$hist = Get-RegValue ($UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\GameDVR') 'HistoricalCaptureEnabled'
if ($gdvr -eq 1) { Info 'Xbox Game Bar screen capture is enabled (user-controlled; records only when you start it).' }
if ($hist -eq 1) { Info 'Game Bar background recording ("record what happened") is ON. Clips go to your Videos\Captures folder.' }
$teams = @($Procs | Where-Object { $_.Name -match '^(ms-teams|Teams)\.exe$' })
if ($teams.Count -gt 0) { Info 'Microsoft Teams is running. Meeting recording happens in the cloud and is announced in the meeting; it cannot be detected locally.' }

# ---------------------------------------------------------------- browser
Section 'BROWSER: FORCED EXTENSIONS, MANAGEMENT AND PROXY'
$KnownExt = @{
    'ckecmkbnoanpgplccmnoikfmpcdladkc' = 'Securly (Chromebook)'
    'kfiocjonplkilcjfgabfngiddebalkod' = 'Securly'
    'bmlalgfmolfmkjmnikbphgijefopggme' = 'Securly (Edge)'
    'joflmkccibkooplaeoinecjbmdebglab' = 'Securly (older)'
    'haldlgldplgnggkjaafhelgiaglafanh' = 'GoGuardian'
    'adkcpkpghahmbopkjchobieckeoaoeem' = 'Lightspeed Filter Agent'
    'kkbmdgjggcdajckdlbngdjonpchpaiea' = 'Lightspeed Classroom'
    'echcggldkblhodogklpincgchnpgcdco' = 'Microsoft Purview extension'
}
$extName = @{}
foreach ($x in $Exts) { $extName[$x.Id] = $x.Name }
foreach ($x in $Exts) { if ($KnownExt[$x.Id]) { Flag ('Monitoring browser extension installed: ' + $KnownExt[$x.Id] + ' in ' + $x.Browser) } }
$forcedAny = $false
foreach ($hv in @('HKLM:', $UHive)) {
    foreach ($bp in @(@('Chrome', 'SOFTWARE\Policies\Google\Chrome'), @('Edge', 'SOFTWARE\Policies\Microsoft\Edge'), @('Brave', 'SOFTWARE\Policies\BraveSoftware\Brave'))) {
        $root = $hv + '\' + $bp[1]
        $hvName = 'computer policy'
        if ($hv -ne 'HKLM:') { $hvName = 'user policy' }
        foreach ($v in @(Get-RegValues ($root + '\ExtensionInstallForcelist'))) {
            $forcedAny = $true
            $eid = ([string]$v.Value -split ';')[0]
            $label = $extName[$eid]
            if ($KnownExt[$eid]) { $label = $KnownExt[$eid] }
            if (-not $label) { $label = 'name unknown (not installed in this profile)' }
            Flag ($bp[0] + ' extension force-installed by ' + $hvName + ': ' + $eid + ' - ' + $label)
        }
        $es = [string](Get-RegValue $root 'ExtensionSettings')
        if ($es -match 'force_installed') { $forcedAny = $true; Flag ($bp[0] + ' ExtensionSettings policy force-installs extensions: ' + $es.Substring(0, [Math]::Min(300, $es.Length))) }
        foreach ($vn in @('CloudManagementEnrollmentToken', 'EdgeManagementEnrollmentToken')) { if (Get-RegValue $root $vn) { Flag ($bp[0] + ' is enrolled in cloud browser management (the organisation receives browser reports).') } }
        foreach ($vn in @('OnSecurityEventEnterpriseConnector', 'OnFileAttachedEnterpriseConnector', 'OnFileDownloadedEnterpriseConnector', 'OnBulkDataEntryEnterpriseConnector', 'OnPrintEnterpriseConnector')) { if (Get-RegValue $root $vn) { Flag ($bp[0] + ' sends browser events to a security service (' + $vn + ').') } }
        $inc = Get-RegValue $root 'IncognitoModeAvailability'
        $inp = Get-RegValue $root 'InPrivateModeAvailability'
        if ($inc -eq 1 -or $inp -eq 1) { Info ($bp[0] + ': private/incognito browsing is disabled by policy.') }
        foreach ($vn in @('ProxyMode', 'ProxyServer', 'ProxyPacUrl')) { $pv = Get-RegValue $root $vn; if ($pv) { Info ($bp[0] + ' proxy policy ' + $vn + ' = ' + $pv) } }
    }
}
foreach ($fx in @((Join-Path $PF 'Mozilla Firefox\distribution\policies.json'), (Join-Path $PF86 'Mozilla Firefox\distribution\policies.json'))) {
    if (Test-Path -LiteralPath $fx) { Flag ('Firefox has an enterprise policy file: ' + $fx) ; $forcedAny = $true }
}
if (Test-Path -LiteralPath 'HKLM:\SOFTWARE\Policies\Mozilla\Firefox') { Info 'Firefox is managed by policy (registry).' }
if (-not $forcedAny) { Good 'No browser extensions are force-installed by policy.' }
W ''
Info ('Browser extensions found in this user''s profiles: ' + $Exts.Count)
foreach ($x in ($Exts | Sort-Object -Property { $_.Browser }, { $_.Name })) { W ('             ' + $x.Browser + ' | ' + $x.Name + ' | ' + $x.Id) 'DarkGray' }

Step 'proxy and HTTPS inspection'
W ''
$wh = @(netsh winhttp show proxy 2>$null) | Where-Object { $_ -match 'Proxy Server|Direct access|Bypass' }
foreach ($l in $wh) { Info ('System (WinHTTP) proxy: ' + $l.Trim()) }
$is = $UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\Internet Settings'
$pe = Get-RegValue $is 'ProxyEnable'
$ps = Get-RegValue $is 'ProxyServer'
$pac = Get-RegValue $is 'AutoConfigURL'
if ($pe -eq 1 -and $ps) {
    if ($ps -match '127\.0\.0\.1|localhost') { Flag ('Web traffic goes through a LOCAL proxy program: ' + $ps + ' (often a filtering or monitoring agent).') }
    else { Flag ('Web traffic goes through a proxy server: ' + $ps + ' (it can log every website).') }
} else { Good 'No user proxy server is set.' }
if ($pac) { Flag ('Automatic proxy script (PAC) is set: ' + $pac) }
foreach ($ev in @('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY')) { $val = (Get-Item -LiteralPath ('Env:' + $ev)).Value; if ($val) { Info ($ev + ' environment variable = ' + $val) } }
$icRx = 'Zscaler|Netskope|Forcepoint|Websense|Fortinet|FortiGate|Palo Alto|Cisco Umbrella|OpenDNS|Sophos|Blue ?Coat|ProxySG|Check ?Point|iboss|Menlo|ContentKeeper|Securly|GoGuardian|Lightspeed|Kaspersky|ESET SSL|Avast|AVG Web|Bitdefender Personal|Fiddler|mitmproxy|Charles Proxy|PortSwigger|Cyberoam|Barracuda|Smoothwall|Linewize|Untangle|WatchGuard|SonicWall|Qustodio|Net Nanny|ContentWatch|Teramind|CurrentWare|Cisco Secure|Symantec Web|Trend Micro.*Proxy'
$ic = @($Certs | Where-Object { $_.Subject -match $icRx })
if ($ic.Count -gt 0) { foreach ($c in $ic) { Flag ('Trusted certificate that allows HTTPS (encrypted web) inspection: ' + $c.Subject) } }
else { Good 'No known HTTPS-inspection certificates are trusted.' }
Info ('Trusted root/intermediate certificates on this PC: ' + $Certs.Count)

# ---------------------------------------------------------------- network
Section 'NETWORK'
$listen = @(Get-NetTCPConnection -State Listen)
$rport = @{ 3389 = 'Remote Desktop'; 5900 = 'VNC'; 5901 = 'VNC'; 5938 = 'TeamViewer'; 7070 = 'AnyDesk'; 6783 = 'Splashtop'; 5650 = 'RemotePC'; 4899 = 'Radmin'; 5405 = 'NetSupport'; 5421 = 'NetSupport'; 11011 = 'Veyon'; 8040 = 'ScreenConnect'; 5500 = 'VNC reverse' }
$procById = @{}
foreach ($p in $Procs) { $procById[[int]$p.ProcessId] = [string]$p.Name }
$anyL = $false
$seenL = @{}
if ($listen.Count -gt 0) {
    foreach ($l in $listen) {
        $lp = [int]$l.LocalPort
        if ($seenL[$lp]) { continue }
        $seenL[$lp] = $true
        if ($rport[$lp]) { $anyL = $true; Info ('Listening for ' + $rport[$lp] + ' connections on port ' + $lp + ' (program: ' + $procById[[int]$l.OwningProcess] + ')') }
    }
} else {
    foreach ($l in @(netstat -ano -p tcp)) {
        if ($l -match 'LISTENING' -and $l -match ':(\d+)\s') { $lp = [int]$Matches[1]; if ($rport[$lp]) { $anyL = $true; Info ('Listening for ' + $rport[$lp] + ' connections on port ' + $lp + ': ' + $l.Trim()) } }
    }
}
if (-not $anyL) { Good 'No common remote-access ports are open for incoming connections.' }
$hostsF = Join-Path $WIN 'System32\drivers\etc\hosts'
$hl = @(Get-Content -LiteralPath $hostsF | Where-Object { $_ -notmatch '^\s*(#|$)' })
if ($hl.Count -gt 0) { Info ('Custom entries in the hosts file: ' + $hl.Count); foreach ($l in $hl | Select-Object -First 20) { W ('             ' + $l.Trim()) 'DarkGray' } }
Info ('DNS cache entries checked: ' + $Dns.Count + ' (only shows recent lookups; a clean result proves little).')

# ---------------------------------------------------------------- heuristics
Section 'HIDDEN OR DISGUISED RECORDER CHECKS (heuristics - review, may be harmless)'
$sysNames = 'svchost', 'csrss', 'lsass', 'smss', 'winlogon', 'services', 'wininit', 'spoolsv', 'taskhostw', 'dllhost', 'conhost', 'rundll32', 'runtimebroker', 'sihost', 'ctfmon', 'dwm', 'explorer', 'searchindexer', 'audiodg', 'fontdrvhost', 'lsm', 'taskmgr', 'wmiprvse', 'msiexec'
$okSysPath = '^[A-Za-z]:\\Windows\\(System32|SysWOW64|WinSxS|SystemApps|ImmersiveControlPanel|servicing|explorer\.exe$)'
$lookalike = '^(svch0st|scvhost|svhost|svchosts|svchostw|svhosts|lsasss|lsas|isass|csrs|cssrs|winlogin|winlogan|expl0rer|explore|explorar|taskhost32|rundl32|rundll|dllhst|dllhosts|conhosts|conmhost|smss32|services32|spoolsvc|spoolsrv|wininit32|ctfmom|dwn|dvvm|scthost|svctcom|sysmon32)\.exe$'
$h1 = 0
foreach ($p in $Procs) {
    $nm = ([string]$p.Name).ToLower() -replace '\.exe$', ''
    $xp = [string]$p.ExecutablePath
    if ($xp -and ($sysNames -contains $nm) -and ($xp -notmatch $okSysPath)) { Flag ('Program with a Windows system name running from an unusual place: ' + $p.Name + ' - ' + $xp); $h1++ }
    if (([string]$p.Name) -match $lookalike) { Flag ('Program name imitates a Windows program: ' + $p.Name + $(if ($xp) { ' - ' + $xp } else { '' })); $h1++ }
}
if ($h1 -eq 0) { Good 'No running programs disguised with Windows system names.' }
if ($NoPath -gt 0 -and -not $IsAdmin) { Info ($NoPath.ToString() + ' running programs could not be located as a normal user (most are Windows itself). Run as administrator to check them all.') }

$h2 = 0
foreach ($f in ($Sigs | Sort-Object -Property { $_.Path })) {
    if ($f.Status -ne 'Valid' -and $f.Status -ne 'NotChecked' -and $f.Path -notmatch '\\WindowsApps\\') {
        $what = 'File'
        if ($f.Running) { $what = 'RUNNING program' } else { $what = 'Service/driver file' }
        Flag ($what + ' without a valid digital signature (' + $f.Status + '): ' + $f.Path + $(if ($f.Company) { ' [' + $f.Company + ']' } else { '' }))
        $h2++
    }
}
if (-not (Get-Command Get-AuthenticodeSignature)) { Skip 'Digital signature checks (the signature module could not be loaded in this PowerShell).'; Info 'Digital signature checks were not possible here.' }
elseif ($h2 -eq 0) { Good 'All running programs and service files checked have valid digital signatures.' }

$h3 = 0
foreach ($p in $Procs) {
    $xp = [string]$p.ExecutablePath
    if (-not $xp -or $xp -match ('^' + [regex]::Escape($WIN) + '\\') -or $xp -match '^[A-Za-z]:\\Program Files') { continue }
    $dir = Split-Path -Parent $xp
    while ($dir -and $dir.Length -gt 3) {
        $leaf = Split-Path -Leaf $dir
        if ($leaf -ne 'ProgramData' -and $leaf -ne 'AppData') {
            $it = Get-Item -LiteralPath $dir -Force
            if ($it -and ([string]$it.Attributes -match 'Hidden')) { Flag ('Program running from a HIDDEN folder: ' + $xp + ' (hidden folder: ' + $dir + ')'); $h3++; break }
        }
        $dir = Split-Path -Parent $dir
    }
}
if ($h3 -eq 0) { Good 'No programs are running from hidden folders.' }

$h4 = 0
foreach ($g in @(Get-ChildItem -LiteralPath $PD -Directory -Force | Where-Object { $_.Name -match '^\{?[0-9A-Za-z]{8}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{4}-[0-9A-Za-z]{12}\}?$' })) {
    $exes = @(Get-ChildItem -LiteralPath $g.FullName -Recurse -Depth 3 -Force -File -Filter '*.exe' | Select-Object -First 5)
    foreach ($x in $exes) {
        $sg = Get-AuthenticodeSignature -LiteralPath $x.FullName
        $sub = ''
        if ($sg.SignerCertificate) { $sub = [string]$sg.SignerCertificate.Subject }
        if ($sub -notmatch 'O=Microsoft') { Flag ('Program inside a code-named (GUID) ProgramData folder: ' + $x.FullName + ' [signer: ' + $(if ($sub) { $sub } else { 'none' }) + ']'); $h4++ }
    }
}
if ($h4 -eq 0) { Good 'No unknown programs hidden in code-named ProgramData folders.' }

$h5 = 0
foreach ($inst in @(Get-ChildItem -Path 'HKLM:\SYSTEM\CurrentControlSet\Services\*\Instances' -Force)) {
    foreach ($ik in @(Get-ChildItem -LiteralPath $inst.PSPath)) {
        $alt = [string](Get-RegValue $ik.PSPath 'Altitude')
        if (-not $alt) { continue }
        $altN = 0
        try { $altN = [double]$alt } catch { continue }
        if ($altN -ge 360000 -and $altN -lt 390000) {
            $svcName = Split-Path -Leaf (Split-Path -Parent $inst.PSPath)
            $sv = $Svcs | Where-Object { $_.Name -eq $svcName } | Select-Object -First 1
            $ip = Get-ImagePath $sv.Image
            if (-not $ip -or -not (Test-Path -LiteralPath $ip)) { break }
            $rec = $null
            if ($ip) { $rec = $SigByPath[$ip.ToLower()] }
            $co = ''
            if ($rec) { $co = $rec.Company }
            if ($co -notmatch '^Microsoft') { Flag ('File-activity monitoring driver (altitude ' + $alt + '): ' + $svcName + ' state ' + $sv.State + $(if ($co) { ' [' + $co + ']' } else { '' })); $h5++ }
            break
        }
    }
}
if ($h5 -eq 0) { Good 'No third-party file-activity monitoring drivers registered.' }
if ($IsAdmin) {
    $fl = @(fltmc filters 2>$null | Select-Object -Skip 3 | Where-Object { $_.Trim() })
    Info ('Loaded file-system filter drivers: ' + $fl.Count)
    foreach ($l in $fl) { W ('             ' + $l.Trim()) 'DarkGray' }
} else { Skip 'List of loaded file-system filter drivers (needs administrator).' }

Step 'screen and camera usage history'
$cam = $UHive + '\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore'
$capLabel = @{ graphicsCaptureProgrammatic = 'SCREEN CAPTURE (programmatic)'; graphicsCaptureWithoutBorder = 'SCREEN CAPTURE (no border)'; webcam = 'webcam'; microphone = 'microphone' }
$h6 = 0
$oldCam = 0
foreach ($cap in @('graphicsCaptureProgrammatic', 'graphicsCaptureWithoutBorder', 'webcam', 'microphone')) {
    foreach ($base in @($cam, 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\CapabilityAccessManager\ConsentStore')) {
        foreach ($k in @(Get-ChildItem -LiteralPath ($base + '\' + $cap + '\NonPackaged'))) {
            $v = Get-ItemProperty -LiteralPath $k.PSPath
            $last = ''
            $recent = $true
            try {
                if ($v.LastUsedTimeStart) {
                    $lt = [datetime]::FromFileTime([int64]$v.LastUsedTimeStart)
                    $last = $lt.ToString('yyyy-MM-dd HH:mm')
                    if ($lt -lt $HistCut) { $recent = $false }
                }
            } catch {}
            if (-not $recent -and -not $LongHist) { $oldCam++; continue }
            $app = $k.PSChildName -replace '#', '\'
            $line = 'Used ' + $capLabel[$cap] + ': ' + $app + $(if ($last) { '  (last ' + $last + ')' } else { '' })
            if ($cap -like 'graphics*') {
                if ($app -match 'chrome|msedge|firefox|brave|opera|Teams|zoom|obs64|obs32|slack|discord|SnippingTool|ScreenClip|ShareX|Greenshot|Lightshot|webex|skype') { Info $line } else { Flag $line }
            } else { W ('  [info]   ' + $line) 'DarkGray' }
            $h6++
        }
    }
}
if ($oldCam -gt 0) { Info ('' + $oldCam + ' older camera/microphone/screen-capture uses (more than 30 days ago) are not listed. Run with /longhistory to see them.') }
if ($h6 -eq 0) { Info 'No screen-capture or camera usage history recorded (Windows 11 keeps more of this than Windows 10).' }
$gc = @(tasklist /m Windows.Graphics.Capture.dll /fo csv /nh 2>$null | Where-Object { $_ -match '^"' })
$gcHits = @()
foreach ($l in $gc) {
    $pn = ($l -split '","')[0].Trim('"')
    if ($pn -notmatch '^(chrome|msedge|firefox|brave|opera|ms-teams|Teams|Zoom|obs64|obs32|slack|Discord|SnippingTool|ScreenClippingHost|explorer|dwm|TextInputHost|ShellExperienceHost|SearchHost|StartMenuExperienceHost|PhoneExperienceHost|ShareX|Greenshot|msedgewebview2|Widgets|GameBar|Copilot|ScreenSketch|PowerToys.*)\.exe$') { $gcHits += $pn }
}
foreach ($pn in ($gcHits | Sort-Object -Unique)) { Flag ('Program has the Windows screen-capture component loaded right now: ' + $pn) }

if ($SkipRec) {
    Info 'Search for recent screenshot / video files was not run.'
    Skip 'Recent screenshot and video file search (not requested; use /recordings or /fullreport).'
} else {
Step 'recent screenshot or recording files'
$imgRoots = @($PD, $LAD, $RAD)
if ($IsAdmin) { $imgRoots += (Join-Path $WIN 'Temp'); $imgRoots += (Join-Path $WIN 'SystemTemp') }
$noDest = Join-Path $env:VAD_TMP 'nodest_never_created'
$imgFiles = @()
$imgDays = 1
if ($LongHist) { $imgDays = 7 }
foreach ($r in $imgRoots) {
    if (-not (Test-Path -LiteralPath $r)) { continue }
    $out = @(robocopy $r $noDest *.jpg *.jpeg *.png *.bmp *.webp *.mp4 *.avi *.webm *.mkv *.wmv /L /S /XJ /MAXAGE:$imgDays /NJH /NJS /NDL /NC /NS /FP /R:0 /W:0 2>$null)
    foreach ($l in $out) { $t = $l.Trim(); if ($t -match '^[A-Za-z]:\\') { $imgFiles += $t } }
}
$skipRx = '\\(Cache|Code Cache|GPUCache|Service Worker|IndexedDB|INetCache|Thumbnails?|thumbcache|IconCache|WebCache|CacheStorage|Crashpad|D3DSCache|DawnCache|GrShaderCache|ShaderCache|Optimization Guide|Favicons|Packages\\Microsoft\.Windows|Microsoft\\Windows\\Explorer|Microsoft\\Teams|Microsoft\\Windows\\Notifications|CoreAIPlatform)\\'
$groups = @($imgFiles | Where-Object { $_ -notmatch $skipRx } | Group-Object -Property { Split-Path -Parent $_ } | Where-Object { $_.Count -ge 20 -or ($_.Group -match '\.(mp4|avi|webm|mkv|wmv)$').Count -ge 3 } | Sort-Object Count -Descending)
if ($groups.Count -gt 0) {
    foreach ($g in ($groups | Select-Object -First 15)) { Flag ('' + $g.Count + ' image/video files written in the last ' + $(if ($LongHist) { '7 days' } else { '24 hours' }) + ' in: ' + $g.Name) }
} else { Good ('No folders filling up with screenshots or videos in the last ' + $(if ($LongHist) { '7 days.' } else { '24 hours.' })) }
}

Step 'hidden start-up hooks'
$h7 = 0
if ($Userinit -and ($Userinit.Trim().TrimEnd(',') -notmatch '^[A-Za-z]:\\Windows\\system32\\userinit\.exe$')) { Flag ('Windows logon runs something extra (Userinit): ' + $Userinit); $h7++ }
if ($Shell -and ($Shell.Trim() -notmatch '^explorer\.exe$')) { Flag ('Windows shell replaced or extended: ' + $Shell); $h7++ }
foreach ($wk in @('HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows NT\CurrentVersion\Windows')) {
    $ad = [string](Get-RegValue $wk 'AppInit_DLLs')
    if ($ad.Trim() -and (Get-RegValue $wk 'LoadAppInit_DLLs') -eq 1) { Flag ('DLL injected into every program (AppInit_DLLs): ' + $ad); $h7++ }
}
foreach ($ik in @(Get-ChildItem -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Image File Execution Options')) {
    $dbg = [string](Get-RegValue $ik.PSPath 'Debugger')
    if ($dbg -match '\\(taskkill|systray)\.exe') { Info ('Program blocked from running (IFEO): ' + $ik.PSChildName + ' -> ' + $dbg) }
    elseif ($dbg) { Flag ('Program hijack (IFEO debugger) on ' + $ik.PSChildName + ': ' + $dbg); $h7++ }
}
$lsa = 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
foreach ($pair in @(@('Authentication Packages', '^(msv1_0)$'), @('Notification Packages', '^(scecli|rassfm|fpnwclnt)$'), @('Security Packages', '^(|""|kerberos|msv1_0|schannel|wdigest|tspkg|pku2u|cloudap|negoexts|livessp|msoidssp)$'))) {
    foreach ($v in @(Get-RegValue $lsa $pair[0])) { if ([string]$v -notmatch $pair[1]) { Flag ('Unusual Windows sign-in add-on (LSA ' + $pair[0] + '): ' + $v); $h7++ } }
}
$cpk = 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Authentication\Credential Providers'
foreach ($cp in @(Get-ChildItem -LiteralPath $cpk)) {
    $dll = [string](Get-RegValue ('HKLM:\SOFTWARE\Classes\CLSID\' + $cp.PSChildName + '\InprocServer32') '(default)')
    if ($dll -and ($dll -notmatch '^(%SystemRoot%|%windir%|[A-Za-z]:\\Windows)\\System32\\' -and $dll -notmatch '^[^\\]+\.dll$')) { Flag ('Third-party sign-in screen component: ' + (Get-RegValue $cp.PSPath '(default)') + ' - ' + $dll); $h7++ }
}
if ($IsAdmin) {
    foreach ($cn in @(Get-CimInstance -Namespace 'root\subscription' -ClassName '__EventConsumer')) {
        $cls = [string]$cn.CimClass.CimClassName
        if ($cls -eq 'CommandLineEventConsumer' -or $cls -eq 'ActiveScriptEventConsumer') {
            $what = [string]$cn.CommandLineTemplate
            if (-not $what) { $what = ([string]$cn.ScriptText) }
            if ($what.Length -gt 200) { $what = $what.Substring(0, 200) + '...' }
            Flag ('Hidden WMI trigger runs code (' + $cls + ' "' + $cn.Name + '"): ' + $what); $h7++
        }
    }
} else { Skip 'Hidden WMI event triggers (needs administrator).' }
if ($h7 -eq 0) { Good 'No hidden start-up hooks found.' }

$h8 = 0
foreach ($s in $Svcs) {
    if ($s.Type -in 16, 32, 272, 288 -and $s.Image -and -not $s.InScm -and $Scm.Count -gt 0 -and $s.Start -in 0, 1, 2, 3) {
        Flag ('Service registered in the registry but hidden from the Services list: ' + $s.Name + ' - ' + $s.Image); $h8++
    }
}
foreach ($s in $Svcs) {
    $ip = Get-ImagePath $s.Image
    if (-not $ip) { continue }
    $odd = $false
    $what = ''
    if (($s.Type -in 16, 32, 272, 288) -and ($ip -match '\\(ProgramData|AppData|Temp|Users\\Public)\\')) { $odd = $true; $what = 'Service runs from a user-writable folder' }
    if (($s.Type -in 1, 2) -and ($ip -match '\\(ProgramData|AppData|Temp|Users)\\')) { $odd = $true; $what = 'Driver registered from an unusual folder' }
    if ($odd) {
        $rec = $SigByPath[$ip.ToLower()]
        $sgn = ''
        if ($rec) { $sgn = $rec.Signer }
        if ($ip -match '\\ProgramData\\Microsoft\\Windows Defender\\' -and $sgn -match 'O=Microsoft') { continue }
        if ($rec -and $rec.Status -eq 'Valid') { Info ($what + ' (validly signed): ' + $s.Name + ' - ' + $ip + ' [' + ($sgn -replace '^CN=([^,]+).*$', '$1') + ']') }
        elseif (Test-Path -LiteralPath $ip) { Flag ($what + ', NOT validly signed: ' + $s.Name + ' - ' + $ip); $h8++ }
    }
}
if ($h8 -eq 0) { Good 'No hidden or oddly placed services.' }

# ---------------------------------------------------------------- summary
$script:Quiet = $false
Section 'SUMMARY'
$act = @($Results | Where-Object { $_.Level -ge 3 })
$ins = @($Results | Where-Object { $_.Level -ge 2 -and $_.Level -lt 3 })
$rem = @($Results | Where-Object { $_.Level -ge 1 -and $_.Level -lt 2 })
$net = @($Results | Where-Object { $_.Level -lt 1 })
W ''
W ('  ACTIVE (running now)     : ' + $act.Count) $(if ($act.Count) { 'Red' } else { 'Green' })
foreach ($r in $act) { W ('      - ' + $r.Name + '   [' + $r.Cat + ']') 'Red' }
if (-not $Full -and $act.Count -gt 0) { W '      (run with /fullreport to see what each one is and the evidence found)' 'DarkGray' }
if ($Full) {
    W ('  INSTALLED (not running)  : ' + $ins.Count) $(if ($ins.Count) { 'Yellow' } else { 'Green' })
    foreach ($r in $ins) { W ('      - ' + $r.Name + '   [' + $r.Cat + ']') 'Yellow' }
    W ('  REMNANTS (leftovers only): ' + $rem.Count) $(if ($rem.Count) { 'Cyan' } else { 'Green' })
    foreach ($r in $rem) { W ('      - ' + $r.Name + '   [' + $r.Cat + ']') 'Cyan' }
    W ('  SEEN ONLINE only         : ' + $net.Count) $(if ($net.Count) { 'DarkYellow' } else { 'Green' })
    foreach ($r in $net) { W ('      - ' + $r.Name + '   [' + $r.Cat + ']') 'DarkYellow' }
    W ('  Items to REVIEW          : ' + $script:Review.Count) $(if ($script:Review.Count) { 'Magenta' } else { 'Green' })
} else {
    if ($act.Count -eq 0) { W '      No monitoring, recording or remote-access software is running right now.' 'Green' }
    $hidden = $ins.Count + $rem.Count + $net.Count + $script:Review.Count
    if ($hidden -gt 0) {
        W ''
        W ('  Not shown in this summary: ' + $ins.Count + ' installed but not running, ' + $rem.Count + ' leftovers, ' + $net.Count + ' seen online only, ' + $script:Review.Count + ' items to review.') 'Yellow'
        W '  Run again with /fullreport to see all of them.' 'Yellow'
    }
}
W ''
W '  Groups: MON employee monitoring, VA time tracker, EDU classroom/parental, DLP data-loss/web inspection,'
W '          MS Microsoft management, RMM remote access, ORG security/inventory agent.'
if ($Full) {
    W ''
    W '  NOT DETECTABLE ON THIS PC (by design):' 'DarkGray'
    W '   - Teams/Zoom meeting recording and transcripts (done in the cloud and announced in the meeting).' 'DarkGray'
    W '   - Microsoft 365 analytics (Productivity Score, Viva Insights), email and file-access audit logs.' 'DarkGray'
    W '   - Recording inside a remote/cloud desktop (Windows 365, Azure Virtual Desktop, Citrix). Run this tool inside it too.' 'DarkGray'
    W '   - Monitoring done by a company network, firewall or router with no software on this PC.' 'DarkGray'
    W '   - Keyboard hooks of unknown tools and software renamed beyond recognition.' 'DarkGray'
}
if ($script:Skipped.Count -gt 0) {
    W ''
    W '  SKIPPED OR LIMITED CHECKS:' 'Yellow'
    foreach ($s in ($script:Skipped | Select-Object -Unique)) { W ('   - ' + $s) 'Yellow' }
}
W ''
W '  A finding means the software or its traces exist, not proof that anyone is watching right now.'
W '  Tools from your employer or client may be legitimate and disclosed in your contract.'
W '  Nothing was changed on this computer.'

Set-Content -LiteralPath $env:VAD_RPT -Value $script:Lines -Encoding UTF8
Set-Content -LiteralPath (Join-Path $env:VAD_TMP 'ps_ok.flag') -Value 'ok'
