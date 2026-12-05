# PyInstaller spec for Kestrel GUI.
#
# Build from this directory:
#   python -m pip install pyinstaller
#   pyinstaller kestrel-gui.spec
#
# The manifest requests administrator rights (requireAdministrator) so the
# packaged binary never runs unelevated.  Sign the resulting executable and
# point ServiceConfig.allowed_gui_exe / gui_thumbprint at it.

from pathlib import Path

ROOT = Path(SPECPATH).resolve()
PACKAGE = ROOT / "kestrel_gui"

a = Analysis(
    [str(ROOT / "kestrel-gui.py")],
    pathex=[str(ROOT)],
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
    a.binaries,
    a.datas,
    [],
    name="kestrel-gui",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(PACKAGE / "assets" / "kestrel.ico"),
    manifest=str(ROOT / "kestrel-gui.manifest"),
)
