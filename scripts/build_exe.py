"""Build the portable PacketLens executable with PyInstaller.

    pip install -e ".[exe]"
    python scripts/build_exe.py

Produces dist/PacketLens.exe on Windows (dist/PacketLens elsewhere): one file,
no installer, no Python needed on the machine that runs it.
"""

from __future__ import annotations

import sys
from pathlib import Path

import PyInstaller.__main__

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "src"))

from packetlens import __version__  # noqa: E402

VERSION_INFO = """VSVersionInfo(
  ffi=FixedFileInfo(filevers={t}, prodvers={t}, mask=0x3f, flags=0x0, OS=0x40004, fileType=0x1, subtype=0x0),
  kids=[
    StringFileInfo([StringTable('040904B0', [
      StringStruct('CompanyName', 'Muhammad Nur Ikmal'),
      StringStruct('FileDescription', 'PacketLens - find attacks in packet captures'),
      StringStruct('FileVersion', '{v}'),
      StringStruct('InternalName', 'PacketLens'),
      StringStruct('LegalCopyright', 'Copyright (c) 2026 Muhammad Nur Ikmal. MIT License.'),
      StringStruct('OriginalFilename', 'PacketLens.exe'),
      StringStruct('ProductName', 'PacketLens'),
      StringStruct('ProductVersion', '{v}')])]),
    VarFileInfo([VarStruct('Translation', [1033, 1200])])
  ]
)
"""


def main() -> None:
    build = ROOT / "build"
    build.mkdir(exist_ok=True)
    parts = [int(p) for p in __version__.split(".")[:3]] + [0]
    version_file = build / "version_info.txt"
    version_file.write_text(VERSION_INFO.format(t=tuple(parts), v=__version__), encoding="utf-8")
    entry = build / "packetlens_entry.py"
    entry.write_text("import sys\nfrom packetlens.cli import main\n\nsys.exit(main())\n", encoding="utf-8")

    args = [
        str(entry),
        "--name=PacketLens",
        "--onefile",
        "--console",
        "--noconfirm",
        "--clean",
        f"--paths={ROOT / 'src'}",
        f"--distpath={ROOT / 'dist'}",
        f"--workpath={build / 'pyinstaller'}",
        f"--specpath={build}",
        "--collect-submodules=rich",
        "--exclude-module=scapy",
        "--exclude-module=pytest",
        "--exclude-module=matplotlib",
        "--exclude-module=numpy",
        "--exclude-module=PIL",
    ]
    if sys.platform == "win32":
        args += [f"--icon={ROOT / 'assets' / 'packetlens.ico'}", f"--version-file={version_file}"]
    PyInstaller.__main__.run(args)


if __name__ == "__main__":
    main()
