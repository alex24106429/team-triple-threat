# Kestrel installer

`installer/dist/KestrelSetup.exe` is the self-contained Windows GUI installer for
the complete Kestrel product.  It works on a clean Windows 10/11 x64 VM with
no Python, PyQt, pywin32, pyetwkit or Sysmon preinstalled.

## What it installs

* **Sysmon 15.22** (`Sysmon64` service + `SysmonDrv` driver) using
  `sigmatch/config/sysmon-sigmatch.xml`, installed from a bundled
  `Sysmon64.exe` (no network access needed on the target VM).
* **Kestrel background service** (`sigmatch` Windows service, LocalSystem,
  automatic startup, dependent on `Sysmon64`, restart-on-failure).  The service
  is a standalone PyInstaller bundle; it does not use any system Python.
  It loads the bundled SigmaHQ rules and writes alerts to the Windows
  Application event log and `C:\ProgramData\sigmatch\alerts.jsonl`.
* **Kestrel GUI** (`C:\Program Files\Kestrel\kestrel-gui\kestrel-gui.exe`) with
  Start Menu and optional desktop shortcuts.
* **Automatic GUI startup**: a Task Scheduler task named `Kestrel` runs the GUI
  elevated (`--start-minimized`, tray mode) whenever the installing user logs
  on, so the administrator-only GUI starts without a UAC prompt.  The Kestrel
  settings window can enable or disable this task without affecting the
  background service, which still starts automatically.
* **Apps & Features entry** (`Kestrel`) with a working uninstaller.

The service only accepts connections from the installed `kestrel-gui.exe`
image (path, elevated/admin token, High integrity).  Authenticode signer
verification is disabled for the unsigned build (`gui_verify_signature: false`).

## Layout after installation

```
C:\Program Files\Kestrel\
  kestrel-gui\kestrel-gui.exe   (PyInstaller one-directory bundle)
  service\sigmatch-service.exe  (PyInstaller one-directory bundle)
  sigma\rules\                  (bundled SigmaHQ rules)
  sysmon\Sysmon64.exe
  sysmon\sysmon-sigmatch.xml
  uninstall-kestrel.ps1
  unins000.exe
C:\ProgramData\sigmatch\
  service.json, service.log, alerts.jsonl, llm.json (DPAPI-protected LLM settings)
```

## Build

Requires Python 3.10+ with `PyInstaller`, `PyQt6`, `PyYAML`, `pyetwkit` and
`pywin32`, plus Inno Setup 6 (`ISCC.exe`).  The build script downloads
`Sysmon64.exe` from `https://live.sysinternals.com/sysmon64.exe` into the
git-ignored `installer/vendor/` directory when it is not already present.

```powershell
powershell -ExecutionPolicy Bypass -File installer\build.ps1
```

This regenerates the service and GUI PyInstaller bundles and compiles
`installer\dist\KestrelSetup.exe` from `installer\kestrel.iss`.

## Install / uninstall

* Normal use: double-click `KestrelSetup.exe` and follow the wizard.
* Silent install: `KestrelSetup.exe /SILENT` (or `/VERYSILENT`).
* Uninstall: Settings → Apps → Installed apps → **Kestrel** → Uninstall, or
  Apps & Features / Control Panel, or the `Uninstall Kestrel` Start Menu
  shortcut.  Silent uninstall:
  `"C:\Program Files\Kestrel\unins000.exe" /SILENT`.

Uninstall stops the GUI and service, removes the `Kestrel` scheduled task,
uninstalls Sysmon (`-u force`) and deletes its leftover
`C:\Windows\Sysmon64.exe`, driver file, ETW sessions and dedicated Sysmon
event log file, removes the `sigmatch` service/event-log source, deletes
`C:\ProgramData\sigmatch`, the LocalSystem/user rule caches, shortcuts,
uninstall registry entry and `C:\Program Files\Kestrel`.

## Files

* `kestrel.iss` - Inno Setup script (wizard UI, files, shortcuts, uninstaller).
* `kestrel-install.ps1` - post-copy setup: Sysmon, service, startup task, GUI start.
* `uninstall-kestrel.ps1` - pre-delete cleanup run by the uninstaller.
* `sigmatch-service.spec` / `kestrel-gui.spec` - PyInstaller onedir specs.
* `sigmatch_service_entry.py` - frozen entry point using
  `sigmatch/sigmatch/frozen_service.py`.
