"""Generate Native Messaging manifest (strict extension ID allowlist) and register in HKCU."""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any


HOST_NAME = "com.spacewalk.native_host"
_EXT_ID_RE = re.compile(r"^[a-p]{32}$")

CHROME_REG_PATH = rf"SOFTWARE\Google\Chrome\NativeMessagingHosts\{HOST_NAME}"
EDGE_REG_PATH = rf"SOFTWARE\Microsoft\Edge\NativeMessagingHosts\{HOST_NAME}"
BRAVE_REG_PATH = rf"SOFTWARE\BraveSoftware\Brave-Browser\NativeMessagingHosts\{HOST_NAME}"


def validate_extension_id(ext_id: str) -> str:
    cleaned = ext_id.strip().lower()
    if not _EXT_ID_RE.match(cleaned):
        raise ValueError(
            f"Invalid Chrome/Edge extension ID '{ext_id}'. "
            "Must be 32 lowercase characters in [a-p] (no wildcards allowed)."
        )
    return cleaned


def build_native_manifest(
    *,
    extension_ids: list[str],
    launcher_path: Path,
) -> dict[str, Any]:
    if not extension_ids:
        raise ValueError("At least one exact extension ID must be allowlisted.")
    origins = [f"chrome-extension://{validate_extension_id(eid)}/" for eid in extension_ids]
    return {
        "name": HOST_NAME,
        "description": "Spacewalk Native Messaging Host (relays to user-restricted named pipe)",
        "path": str(launcher_path.resolve()),
        "type": "stdio",
        "allowed_origins": origins,
    }


def write_host_files(
    *,
    output_dir: Path,
    extension_ids: list[str],
    python_exe: Path | None = None,
) -> tuple[Path, Path]:
    """Write launcher .bat and native messaging manifest JSON."""
    output_dir.mkdir(parents=True, exist_ok=True)
    py_exe = (python_exe or Path(sys.executable)).resolve()
    host_script = (Path(__file__).resolve().parent / "host.py").resolve()
    launcher = output_dir / "spacewalk_native_host.bat"
    manifest_path = output_dir / f"{HOST_NAME}.json"

    allowed_csv = ",".join(validate_extension_id(e) for e in extension_ids)
    launcher.write_text(
        f"@echo off\r\n"
        f"set SPACEWALK_ALLOWED_EXTENSION_IDS={allowed_csv}\r\n"
        f"\"{py_exe}\" \"{host_script}\" %*\r\n",
        encoding="utf-8",
    )

    manifest = build_native_manifest(extension_ids=extension_ids, launcher_path=launcher)
    manifest_path.write_text(json.dumps(manifest, indent=2), encoding="utf-8")
    return manifest_path, launcher


def register_hkcu(manifest_path: Path) -> list[str]:
    """Register the Native Messaging manifest in HKCU for both Chrome and Edge."""
    if sys.platform != "win32":
        raise RuntimeError("Windows registry registration is only supported on Windows.")
    import winreg

    written: list[str] = []
    for reg_path in (CHROME_REG_PATH, EDGE_REG_PATH, BRAVE_REG_PATH):
        with winreg.CreateKey(winreg.HKEY_CURRENT_USER, reg_path) as key:
            winreg.SetValueEx(key, "", 0, winreg.REG_SZ, str(manifest_path.resolve()))
            written.append(f"HKCU\\{reg_path}")
    return written


def main() -> None:
    parser = argparse.ArgumentParser(description="Install Spacewalk Native Messaging Host")
    parser.add_argument(
        "--extension-id",
        action="append",
        required=True,
        help="Exact 32-char Chrome/Edge extension ID to allowlist (repeatable)",
    )
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path(__file__).resolve().parent / "generated",
    )
    parser.add_argument(
        "--register",
        action="store_true",
        help="Write HKCU registry entries for Chrome and Edge (omitted = dry-run file generation only)",
    )
    args = parser.parse_args()

    manifest_path, launcher = write_host_files(
        output_dir=args.output_dir,
        extension_ids=args.extension_id,
    )
    print(f"Generated manifest: {manifest_path}")
    print(f"Generated launcher: {launcher}")
    if args.register:
        keys = register_hkcu(manifest_path)
        print(f"Registered HKCU keys: {keys}")
    else:
        print("Dry-run: pass --register to write HKCU registry keys for Chrome and Edge.")


if __name__ == "__main__":
    main()
