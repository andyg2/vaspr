# VASPR - Virtual Assistant SPyware Reconnaissance

**A read-only monitoring and screen-recorder detector for Windows.**

VASPR is a single Windows script, `vaspr.cmd`. It checks a PC for employee-monitoring, screen-recording, remote-access and device-management software and writes a plain-text report saying what is **running now**, what is **installed**, and what has only left **remnants** behind.

It was written for remote workers and virtual assistants who want to know what is on a computer they use. Examples include a client-supplied laptop, a second-hand PC, or a machine that once had a time tracker installed.

> **Detect and report only.** VASPR never stops, disables, uninstalls, changes or uploads anything. The only files it writes are the report and a few temporary files in `%TEMP%`, which it deletes when it finishes. It makes no network connections.

---

## Quick start

1. Download `vaspr.cmd` and put it in a folder you can write to (for example your Desktop or Documents).
2. **Right-click it and choose "Run as administrator"** for the most complete scan.
   - If you just double-click it, VASPR offers a Windows permission (UAC) prompt. If you decline or have no admin password, it carries on as a normal user with reduced coverage and lists what it could not check.
3. VASPR asks whether to **also search for recent screenshots and recordings**. This can reveal a hidden recorder but adds 1 to 3 minutes. If you don't answer within 20 seconds, it skips the search.
4. The scan shows what it is collecting, then a **summary**: the names of the monitoring, recording and remote-access tools **running right now**, plus counts of anything else it found. It usually takes under a minute.
5. By default the results are shown **on screen only**. No report file is saved.

Run it again with `/fullreport` to see everything. That includes the evidence for each tool, software that is installed but not running, leftovers, and settings worth reviewing.

### Saving a report file

A text report is saved only when you use `/fullreport`, `/out "<folder>"` or `/min`. It opens in Notepad (except with `/min`) and is named:

```txt
vaspr-report_<COMPUTERNAME>_<yyyy-MM-dd_HH-mm-ss>.txt
```

It is saved **in the same folder as `vaspr.cmd`**, or in the `/out` folder. If that folder cannot be written to, the report goes to your Desktop, then your user profile folder, then `%TEMP%`.

## Options

Run from a command prompt, for example `vaspr.cmd /fullreport` or `vaspr.cmd /min`.

| Option            | What it does                                                                                                                                                                                                                                                    |
| ----------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| _(none)_          | **Summary** (the default). Shows on screen the names of tools **running now** and counts of everything else it found. You are asked whether to search for recent screenshots and recordings. **No report file is saved.** |
| `/fullreport`     | **Full report**, saved as a text file. Shows everything: the evidence for each tool, active, installed and leftover software, organisation and browser settings, network findings, and every `[ok]` / `[info]` / `[REVIEW]` line. Also searches for screenshots and recordings unless `/skiprecordings` is given. |
| `/recordings`     | Search for recent screenshot and video files without asking.                                                                                                                                                                                                    |
| `/skiprecordings` | Do not search for screenshot and video files, and don't ask.                                                                                                                                                                                                    |
| `/longhistory`    | Full camera, microphone and screen-capture usage history (the default is the **last 30 days**), and screenshot/video files from the **last 7 days** (the default is the **last 24 hours**).                                                                     |
| `/min`            | Runs **minimised and unattended**: no questions, no admin prompt, no Notepad. It closes by itself and just leaves a report file (a summary, or the full report with `/fullreport`). The recordings search is skipped unless `/recordings` or `/fullreport` is given. Good for scheduled or remote runs.               |
| `/out "<folder>"` | Save a report file in this folder (a summary, or the full report with `/fullreport`).                                                                                                                                                                                           |
| `/noelevate`      | Do not offer the admin (UAC) prompt.                                                                                                                                                                                                                            |
| `/nopause`        | Do not wait for a key press at the end.                                                                                                                                                                                                                         |
| `/nocolor`        | Plain console output (batch fallback mode only).                                                                                                                                                                                                                |

You can also choose the report folder with an environment variable:

```bat
set VAD_OUTDIR=D:\Reports
vaspr.cmd /min /fullreport
```

## What it looks for

About 105 product entries in seven groups, plus heuristics for tools it does not know by name.

| Group                                                                                       | Examples                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ------------------------------------------------------------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ |
| **Employee monitoring** (screen, keystroke, activity recording)                             | Teramind (including the hidden agent that poses as "Service Host"), Syteca / Ekran System, Veriato Vision / Cerebral / 360, InterGuard, ActivTrak, StaffCop, Kickidler, Proofpoint ITM / ObserveIT, DTEX, Controlio, Work Examiner, CurrentWare, CleverControl, Spyrix, Spytech SpyAgent, SentryPC, Refog / Mipko, Revealer Keylogger, Actual Spy, iMonitor EAM, EmpMonitor, Insightful / Workpuls, Time Champ, and more |
| **Freelance / VA time trackers**                                                            | Upwork Desktop App, Hubstaff, Time Doctor (including silent mode), TopTracker, Workstatus, DeskTime, TimeCamp, Toggl Track, Clockify, ScreenshotMonitor, Traqq, Apploye, WebWork, Jibble, RescueTime, and more                                                                                                                                                                                                           |
| **Classroom and parental monitoring**                                                       | NetSupport Manager / School, LanSchool, Impero, Faronics Insight, Veyon / iTALC, Qustodio, Net Nanny, Securly, GoGuardian, Lightspeed                                                                                                                                                                                                                                                                                    |
| **Data-loss prevention / insider risk / web inspection**                                    | Forcepoint, Digital Guardian, Symantec DLP, Trellix DLP, Netskope, Zscaler, Code42 Incydr, Safetica, Endpoint Protector, Cyberhaven                                                                                                                                                                                                                                                                                      |
| **Microsoft**                                                                               | Purview Client (Insider Risk screen capture), Intune Management Extension, Configuration Manager (SCCM) and its remote control, Intune Remote Help, Azure Monitor agent, Steps Recorder, Quick Assist, Game Bar recording, Windows Recall                                                                                                                                                                                |
| **Remote access / remote management**                                                       | TeamViewer, AnyDesk, ScreenConnect, ConnectWise Automate, Splashtop, NinjaOne, Kaseya, Datto RMM, N-able, Atera, GoTo / LogMeIn, Chrome Remote Desktop, RustDesk, VNC servers, Zoho Assist, BeyondTrust, Dameware, Radmin, MeshCentral, Tactical RMM, Action1, Syncro, Pulseway, SimpleHelp, ManageEngine, and more                                                                                                      |
| **Organisation security and inventory agents** (reported for context, not screen recorders) | CrowdStrike Falcon, SentinelOne, Lansweeper                                                                                                                                                                                                                                                                                                                                                                              |

### Where it looks

- Running programs, with their full path (needs admin for system programs)
- Services and drivers, including stopped ones and ones hidden from the Services list
- Installed programs, including entries hidden from "Apps & features"
- Scheduled tasks, start-up registry keys and Startup folders
- Known install folders, leftover files and registry keys
- Who made and digitally signed each running program and service file. This catches renamed programs, because a renamed file still carries its maker's signature.
- Browser extensions (Chrome, Edge, Brave, Vivaldi, Opera, Firefox) and extensions **force-installed by policy**
- Trusted certificates that allow **HTTPS (encrypted web) inspection**, plus proxy and PAC settings
- Recent DNS lookups of monitoring vendors, and open remote-access ports
- Windows settings:
  - Entra ID / domain join and MDM enrollment
  - Defender for Endpoint onboarding
  - Recall snapshots
  - Diagnostic data level and event-log forwarding
  - Remote Desktop status, plus **RDP shadowing without permission**
  - Remote Assistance

### Heuristics for disguised or unknown recorders

These are reported as `[REVIEW]`. They are worth a look but can be harmless.

- Programs with Windows system names (for example `svchost.exe`, `dwm.exe`) running from the wrong folder, or names that imitate them
- Running programs and service files with no valid digital signature
- Programs running from hidden folders, or from code-named (GUID) folders in ProgramData
- Third-party file-activity monitoring drivers
- Apps that Windows recorded using **screen capture**, the camera or the microphone, with dates
- Programs that have the Windows screen-capture component loaded right now
- Folders filling up with screenshots or videos
- Hidden start-up hooks: Winlogon changes, AppInit DLLs, IFEO hijacks, LSA and sign-in add-ons, WMI event triggers

## Reading the report

The default **summary** shows only the summary section: the names of `ACTIVE` tools, then a line such as _"Not shown in this summary: 2 installed but not running, 1 leftovers, 0 seen online only, 9 items to review"_, and the checks that were skipped. Run with `/fullreport` to see the details.

In the **full report**, each product found gets a status, a one-line description of what it does, and the evidence behind it.

| Status        | Meaning                                                                          |
| ------------- | -------------------------------------------------------------------------------- |
| `ACTIVE`      | Running right now                                                                |
| `INSTALLED`   | Installed or set to start, but not running at the moment                         |
| `REMNANTS`    | Only leftover folders, files or registry keys remain                             |
| `SEEN ONLINE` | No software found, but the PC recently looked up the vendor's website or service |
| `[REVIEW]`    | A heuristic finding worth checking                                               |

Example:

```txt
  [ACTIVE] AnyDesk
      What it does: Remote control; unattended password possible.
      - Running now: AnyDesk.exe (PID 4772)
      - Service "AnyDesk" (AnyDesk Service) state: Running - "C:\Program Files (x86)\AnyDesk\AnyDesk.exe" --service
      - Installed program: AnyDesk 9.6.11 (publisher: AnyDesk Software GmbH)
      - Folder/file present: C:\ProgramData\AnyDesk
```

The report ends with a summary, a list of checks that were skipped and why, and a list of things that cannot be detected from the PC at all.

**A finding is not proof that anyone is watching.** Many of these tools are legitimate, disclosed in a work contract, or installed by you. `SEEN ONLINE` can simply mean you visited a vendor's website.

## Administrator vs normal user

| Check                                                                  | Normal user | Administrator |
| ---------------------------------------------------------------------- | :---------: | :-----------: |
| Program names, services, drivers, installed programs, start-up entries |     Yes     |      Yes      |
| Full paths and signatures of SYSTEM programs                           |   Partial   |      Yes      |
| Protected folders such as `C:\Windows\Temp`                            |     No      |      Yes      |
| Loaded file-system filter drivers                                      |     No      |      Yes      |
| Hidden WMI event triggers                                              |     No      |      Yes      |
| Windows Recall feature state                                           |     No      |      Yes      |
| Your own browser extensions and usage history                          |     Yes     |      Yes      |

When an administrator approves the prompt on someone else's account, VASPR still checks the original user's profile, registry and Desktop.

## What VASPR cannot see

- Teams or Zoom meeting recording and transcripts. These happen in the cloud and are announced in the meeting.
- Microsoft 365 analytics (Productivity Score, Viva Insights) and audit logs of email and file access
- Recording inside a remote or cloud desktop (Windows 365, Azure Virtual Desktop, Citrix). **Run VASPR inside that desktop as well.**
- Monitoring done by a company network, firewall or router with no software on the PC
- Low-level keyboard hooks from unknown tools, and software renamed beyond recognition
- Users whose profiles are not loaded. VASPR never loads other users' registry files, to stay strictly read-only.

A clean report lowers the odds but does not guarantee that a PC is unmonitored. Monitoring software that is present may also record that VASPR was run.

## Requirements

- Windows 10 or Windows 11 (32-bit hosts are relaunched in 64-bit automatically)
- Windows PowerShell 5.1, which ships with Windows. If PowerShell is blocked, VASPR falls back to a basic batch-only keyword scan and says so in the report.
- Works under PowerShell **Constrained Language Mode** (common on company-managed PCs)
- No downloads, installs or internet access needed

## How it works

`vaspr.cmd` is a batch/PowerShell polyglot:

- The **batch section** handles elevation, the UAC prompt, options, the minimised relaunch, the report location and the temp folder. It also contains the batch-only fallback scanner.
- The **PowerShell section** (after the `#>` marker) is the main engine. The batch section reads the file and runs it with `Invoke-Expression`. It uses only standard cmdlets, so it works where PowerShell is restricted.
- Nothing is encoded, obfuscated or hidden. Read the file before you run it.

## Adding or correcting a product

Products are defined in the PowerShell section with one `Add-P` line each:

```powershell
Add-P -N 'Product name' -C MON `
      -P 'agent.exe,helper.exe' `            # exact program names (comma separated)
      -PP '\\VendorFolder\\' `               # regex on the program's full path
      -S '^(VendorService|vendordrv)$' `     # regex on service / driver names
      -F '%PF%\Vendor;%PD%\Vendor' `         # folders/files (; separated)
      -R 'HKLM\SOFTWARE\Vendor' `            # registry keys (; separated)
      -K 'Vendor Inc|VendorProduct' `        # keywords: program/publisher names, paths, signers
      -D 'vendor\.com' `                     # domains for the DNS check
      -T 'What it does, in one sentence.'
```

- **Categories:** `MON`, `VA`, `EDU`, `DLP`, `MS`, `RMM`, `ORG`.
- **Folder tokens:**
  - `%PF%` and `%PF86%`: the two Program Files folders
  - `%PD%`: ProgramData
  - `%WIN%`, `%SYS32%`, `%WOW%`: Windows, System32, SysWOW64
  - `%LAD%` and `%AD%`: the checked user's Local and Roaming AppData
  - `%UP%`: the user's profile folder
- **Avoid generic program names** such as `svc.exe`, `agent.exe` or `dwm.exe` in `-P`. Match them through `-PP` with a folder instead, or they will cause false positives.
- **Batch fallback patterns** are the `::K:` (keywords), `::X:` (program names), `::F:` (folders), `::D:` (domains) and `::C:` (certificate names) lines near the end of the batch section.
- **Line endings:** keep the file ASCII with Windows (CRLF) line endings, or batch labels break.

Corrections with a source are very welcome, such as a vendor's antivirus-exclusion page, which usually lists the exact files and folders.

## Disclaimer

VASPR is provided as-is for awareness and self-checking. It identifies software by names, paths, signatures and settings, so it can miss tools and can flag harmless ones. Use it on computers you are allowed to inspect, and talk to your employer or client before acting on a finding.

## License

VASPR is released under the [MIT License](LICENSE).
