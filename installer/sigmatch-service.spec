# PyInstaller spec for the standalone sigmatch Windows service.
#
# Build from the repository root (or via installer/build.ps1):
#   pyinstaller --distpath installer/dist --workpath installer/build installer/sigmatch-service.spec
#
# The service is intentionally built as a one-directory bundle: the Windows
# Service Control Manager starts the executable directly, and a stable on-disk
# layout keeps the registered event-log message file valid.

from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
ENTRY = ROOT / "installer" / "sigmatch_service_entry.py"
PACKAGE = ROOT / "sigmatch" / "sigmatch"

a = Analysis(
    [str(ENTRY)],
    pathex=[str(ROOT / "sigmatch")],
    binaries=[],
    datas=[],
    hiddenimports=[
        "sigmatch.frozen_service",
        "pyetwkit._core",
        "win32service",
        "win32serviceutil",
        "win32evtlog",
        "win32evtlogutil",
        "win32api",
        "win32con",
        "win32timezone",
        "pywintypes",
        "pythoncom",
        "servicemanager",
    ],
    hookspath=[],
    runtime_hooks=[],
    excludes=[
        "PyQt6",
        "PyQt6.QtCore",
        "PyQt6.QtGui",
        "PyQt6.QtWidgets",
        "kestrel_gui",
        "sigmatch_gui",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="sigmatch-service",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=True,
    icon=str(PACKAGE / "assets" / "icon.ico"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="sigmatch-service",
)
