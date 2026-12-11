# sigmatch GUI

`sigmatch-gui` is the standalone PyQt6 desktop UI for
[`sigmatch`](../sigmatch).  It connects to the service's secured named pipe and
shows every live Sysmon event plus the Sigma rules it matched.

It is deliberately self-contained: it depends only on **PyQt6** and the Python
standard library.  It never imports the sigmatch engine, PyYAML, pyetwkit or
pywin32.

## Features

* Live Sysmon event table with an **Only events with Sigma matches** filter.
* Event fields, matched-rule details and reconstructed EventLog-style XML.
* Status totals, rule-loading progress and error banners with **Retry**.
* High and critical tray notifications.
* Strict, admin-only startup and service identity verification.

## Run from source

```powershell
cd sigmatch-gui
python -m pip install -r requirements.txt
python sigmatch-gui.py
```

The GUI always requests administrator rights through User Account Control.  It
never displays the window or connects to the pipe unelevated; there is no
`--no-elevate` escape hatch.  If UAC is cancelled, it exits.

The installed service runs as `NT AUTHORITY\SYSTEM`; the GUI verifies that the
pipe server is SYSTEM (SID `S-1-5-18`) before trusting it.  Use
`--server-account SID` if the service runs under a different account.  For
development with `python -m sigmatch run` (which runs as an elevated
administrator, not SYSTEM), start the GUI with `--allow-elevated-server`.

If the service is not running, the GUI shows an inline error with **Retry** and
keeps trying to reconnect.

## Build the executable

```powershell
cd sigmatch-gui
python -m pip install pyinstaller
pyinstaller sigmatch-gui.spec
```

The result is `dist/sigmatch-gui.exe`.  The spec embeds the
`requireAdministrator` manifest in `sigmatch-gui.manifest`, so the packaged
binary can never run unelevated.  Sign it before configuring the service:

```powershell
sigmatch service install `
  --rules "C:\Program Files\sigmatch\sigma" `
  --allowed-gui-exe "C:\Program Files\sigmatch\sigmatch-gui.exe" `
  --gui-thumbprint "<CERT_THUMBPRINT>"
```

## Tests

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
python -m pytest -v
```

Most tests drive the window with synthetic `hello`, `progress`, `status` and
`event` IPC payloads, so they need neither ETW nor Sysmon.  Three end-to-end
tests that import the sigmatch engine are skipped unless the suite runs on
Windows with administrator rights; the live ETW test additionally needs
`SIGMATCH_RUN_LIVE_TESTS=1`, pyetwkit and Sysmon.
