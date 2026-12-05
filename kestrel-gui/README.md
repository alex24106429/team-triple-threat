# Kestrel GUI

Kestrel GUI is the focused, tray-first desktop companion for Kestrel's **sigmatch**
engine.
It connects to the existing `sigmatch` named pipe and shows only **high** and
**critical** Sigma matches, grouping every rule that fired for the same Sysmon
event into one alert card.

Kestrel GUI is deliberately self-contained: it depends only on **PyQt6** and the
Python standard library.  It never imports the sigmatch engine, PyYAML,
pyetwkit or pywin32.

## Run from source

```powershell
cd kestrel-gui
python -m pip install -r requirements.txt
python kestrel-gui.py
```

The service pipe is protected by a SYSTEM/Administrators DACL, so source
launches request elevation once.  For development against `python -m sigmatch
run`, pass `--allow-elevated-server` (and optionally `--gui-token-file`).

## Build the executable

```powershell
python -m pip install pyinstaller
pyinstaller kestrel-gui.spec
```

The result is `dist/kestrel-gui.exe`.  Sign it before configuring the service:

```powershell
sigmatch service install `
  --rules "C:\Program Files\sigmatch\sigma" `
  --allowed-gui-exe "C:\Program Files\sigmatch\kestrel-gui.exe" `
  --gui-thumbprint "<CERT_THUMBPRINT>"
```

## Tests

```powershell
$env:QT_QPA_PLATFORM = "offscreen"
python -m pytest -v
```
