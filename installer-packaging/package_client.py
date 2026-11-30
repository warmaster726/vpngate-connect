#!/usr/bin/env python3
"""Stage and archive a native VPN Gate Connect CLI/GUI build for one target."""

from __future__ import annotations

import argparse
import hashlib
import io
import json
import re
import tarfile
from pathlib import Path

TARGETS = {
    "windows-x64": (".exe", "windows"),
    "windows-arm64": (".exe", "windows"),
    "linux-x64": ("", "linux"),
    "macos-arm64": ("", "macos"),
}
VERSION_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9.-]*$")


def _copy_file(source: Path, destination: Path, executable: bool = False) -> None:
    if not source.is_file() or source.is_symlink():
        raise ValueError(f"required package input is not a regular file: {source}")
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_bytes(source.read_bytes())
    destination.chmod(0o755 if executable else 0o644)


def _stage_files(
    repository_root: Path,
    cli: Path,
    gui: Path,
    target: str,
    stage: Path,
) -> list[Path]:
    suffix, platform = TARGETS[target]
    _copy_file(cli, stage / "bin" / f"vpngate{suffix}", executable=True)
    _copy_file(gui, stage / "bin" / f"vpngate-gui{suffix}", executable=True)
    _copy_file(repository_root / "LICENSE", stage / "LICENSE")
    _copy_file(repository_root / "assets" / "vpngate.svg", stage / "assets" / "vpngate.svg")
    _copy_file(repository_root / "assets" / "vpngate-512.png", stage / "assets" / "vpngate-512.png")

    if platform == "windows":
        _copy_file(repository_root / "assets" / "vpngate.ico", stage / "assets" / "vpngate.ico")
        _copy_file(repository_root / "assets" / "vpngate-256.png", stage / "assets" / "vpngate-256.png")
    elif platform == "linux":
        icon_root = repository_root / "assets" / "icons" / "hicolor"
        if not icon_root.is_dir() or icon_root.is_symlink():
            raise ValueError(f"required Linux icon directory is missing: {icon_root}")
        icons = sorted(icon_root.rglob("*.png"))
        if not icons:
            raise ValueError("no Linux PNG application icons were found")
        for icon in icons:
            if icon.is_symlink():
                raise ValueError(f"refusing to package a symbolic-link icon: {icon}")
            relative = icon.relative_to(repository_root / "assets")
            _copy_file(icon, stage / "assets" / relative)

    files = sorted(path for path in stage.rglob("*") if path.is_file())
    hashes = []
    for path in files:
        relative = path.relative_to(stage).as_posix()
        hashes.append(
            {
                "path": relative,
                "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
            }
        )
    metadata = {
        "schema_version": 1,
        "version": None,
        "target": target,
        "files": hashes,
    }
    (stage / "package.json").write_text(
        json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    return sorted(path for path in stage.rglob("*") if path.is_file())


def build_package(
    repository_root: Path,
    cli: Path,
    gui: Path,
    target: str,
    version: str,
    output: Path,
) -> Path:
    if target not in TARGETS:
        raise ValueError(f"unsupported package target: {target}")
    if not VERSION_RE.fullmatch(version) or ".." in version:
        raise ValueError(f"invalid desktop version / release tag: {version!r}")
    repository_root = repository_root.resolve()
    declared_version = (repository_root / "assets" / "desktop-version.txt").read_text(
        encoding="utf-8"
    ).strip()
    if version != declared_version:
        raise ValueError(
            f"requested version {version!r} does not match assets/desktop-version.txt ({declared_version!r})"
        )

    import tempfile

    output.parent.mkdir(parents=True, exist_ok=True)
    with tempfile.TemporaryDirectory(prefix="vpngate-client-package-") as temporary:
        stage = Path(temporary)
        files = _stage_files(repository_root, cli, gui, target, stage)
        manifest_path = stage / "package.json"
        metadata = json.loads(manifest_path.read_text(encoding="utf-8"))
        metadata["version"] = version
        manifest_path.write_text(
            json.dumps(metadata, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        files = sorted(path for path in stage.rglob("*") if path.is_file())

        with output.open("wb") as output_file:
            with __import__("gzip").GzipFile(fileobj=output_file, mode="wb", mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
                    for path in files:
                        relative = path.relative_to(stage).as_posix()
                        data = path.read_bytes()
                        info = tarfile.TarInfo(name=relative)
                        info.size = len(data)
                        info.mode = 0o755 if relative.startswith("bin/") else 0o644
                        info.mtime = 0
                        info.uid = 0
                        info.gid = 0
                        info.uname = ""
                        info.gname = ""
                        archive.addfile(info, io.BytesIO(data))
    return output


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument("--cli", type=Path, required=True, help="prebuilt vpngate CLI executable")
    parser.add_argument("--gui", type=Path, required=True, help="prebuilt vpngate-gui executable")
    parser.add_argument("--target", choices=sorted(TARGETS), required=True)
    parser.add_argument("--version", required=True, help="must match assets/desktop-version.txt")
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    try:
        output = build_package(
            args.repository_root,
            args.cli,
            args.gui,
            args.target,
            args.version,
            args.output,
        )
    except (OSError, ValueError, json.JSONDecodeError) as error:
        parser.error(str(error))
    print(f"[ok] Created {args.target} client package {args.version}: {output} ({output.stat().st_size} bytes)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
