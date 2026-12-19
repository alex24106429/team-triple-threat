# PyInstaller spec for the Kestrel GUI (one-directory bundle for the installer).
#
# Build from the repository root (or via installer/build.ps1):
#   pyinstaller --distpath installer/dist --workpath installer/build installer/kestrel-gui.spec

from pathlib import Path

ROOT = Path(SPECPATH).resolve().parent
GUI_ROOT = ROOT / "kestrel-gui"
PACKAGE = GUI_ROOT / "kestrel_gui"

a = Analysis(
    [str(GUI_ROOT / "kestrel-gui.py")],
    pathex=[str(GUI_ROOT)],
    binaries=[],
    datas=[(str(PACKAGE / "assets"), "kestrel_gui/assets")],
    hiddenimports=[],
    hookspath=[],
    runtime_hooks=[],
    excludes=[
        "sigmatch",
        "yaml",
        "pyetwkit",
        "win32evtlog",
        "win32evtlogutil",
        "win32api",
    ],
    noarchive=False,
)
pyz = PYZ(a.pure)

exe = EXE(
    pyz,
    a.scripts,
    [],
    exclude_binaries=True,
    name="kestrel-gui",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(PACKAGE / "assets" / "kestrel.ico"),
    manifest=str(GUI_ROOT / "kestrel-gui.manifest"),
)

coll = COLLECT(
    exe,
    a.binaries,
    a.datas,
    strip=False,
    upx=False,
    name="kestrel-gui",
)
