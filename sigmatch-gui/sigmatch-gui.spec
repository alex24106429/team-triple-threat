# PyInstaller spec for the hardened sigmatch GUI.
#
# Build from this directory:
#   python -m pip install pyinstaller
#   pyinstaller sigmatch-gui.spec
#
# The manifest requests administrator rights (requireAdministrator) so the
# packaged binary never runs unelevated.  Sign the resulting executable and
# point ServiceConfig.allowed_gui_exe / gui_thumbprint at it.

from pathlib import Path

ROOT = Path(SPECPATH).resolve()
PACKAGE = ROOT / "sigmatch_gui"

a = Analysis(
    [str(ROOT / "sigmatch-gui.py")],
    pathex=[str(ROOT)],
    binaries=[],
    datas=[(str(PACKAGE / "assets" / "icon.ico"), "sigmatch_gui/assets")],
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
    name="sigmatch-gui",
    debug=False,
    bootloader_ignore_signals=False,
    strip=False,
    upx=False,
    console=False,
    icon=str(PACKAGE / "assets" / "icon.ico"),
    manifest=str(ROOT / "sigmatch-gui.manifest"),
)
