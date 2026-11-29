from __future__ import annotations

import json
import tarfile
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
from package_client import build_package


REPOSITORY_ROOT = Path(__file__).resolve().parents[1]
VERSION = (REPOSITORY_ROOT / "assets" / "desktop-version.txt").read_text(encoding="utf-8").strip()


class ClientPackageTests(unittest.TestCase):
    def test_linux_package_contains_prebuilt_binaries_assets_and_hash_manifest(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cli = root / "vpngate"
            gui = root / "vpngate-gui"
            output = root / "vpngate-client-linux-x64.tar.gz"
            cli.write_bytes(b"prebuilt-cli")
            gui.write_bytes(b"prebuilt-gui")

            build_package(REPOSITORY_ROOT, cli, gui, "linux-x64", VERSION, output)

            with tarfile.open(output, "r:gz") as archive:
                names = set(archive.getnames())
                self.assertIn("bin/vpngate", names)
                self.assertIn("bin/vpngate-gui", names)
                self.assertIn("assets/vpngate.svg", names)
                self.assertIn("assets/vpngate-512.png", names)
                self.assertTrue(any(name.startswith("assets/icons/hicolor/") for name in names))
                metadata = json.load(archive.extractfile("package.json"))
                self.assertEqual(metadata["schema_version"], 1)
                self.assertEqual(metadata["version"], VERSION)
                self.assertEqual(metadata["target"], "linux-x64")
                declared = {entry["path"] for entry in metadata["files"]}
                self.assertEqual(declared, names - {"package.json"})
                self.assertTrue(all(len(entry["sha256"]) == 64 for entry in metadata["files"]))
                cli_info = archive.getmember("bin/vpngate")
                self.assertEqual(cli_info.mode & 0o777, 0o755)

    def test_windows_package_uses_exe_names_and_rejects_version_mismatch(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cli = root / "vpngate.exe"
            gui = root / "vpngate-gui.exe"
            output = root / "vpngate-client-windows-x64.tar.gz"
            cli.write_bytes(b"prebuilt-windows-cli")
            gui.write_bytes(b"prebuilt-windows-gui")

            build_package(REPOSITORY_ROOT, cli, gui, "windows-x64", VERSION, output)
            with tarfile.open(output, "r:gz") as archive:
                self.assertIn("bin/vpngate.exe", archive.getnames())
                self.assertIn("bin/vpngate-gui.exe", archive.getnames())
                self.assertIn("assets/vpngate.ico", archive.getnames())
                self.assertIn("assets/vpngate-256.png", archive.getnames())

            with self.assertRaisesRegex(ValueError, "does not match"):
                build_package(REPOSITORY_ROOT, cli, gui, "windows-x64", "0.0.1", output)

    def test_targets_without_release_assets_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cli = root / "vpngate"
            gui = root / "vpngate-gui"
            output = root / "client.tar.gz"
            cli.write_bytes(b"cli")
            gui.write_bytes(b"gui")
            for target in ("linux-arm64", "windows-arm64"):
                with self.subTest(target=target):
                    with self.assertRaisesRegex(ValueError, "unsupported package target"):
                        build_package(REPOSITORY_ROOT, cli, gui, target, VERSION, output)

    def test_non_regular_binary_inputs_are_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            cli = root / "vpngate"
            gui = root / "vpngate-gui"
            cli.write_bytes(b"cli")
            gui.write_bytes(b"gui")
            output = root / "client.tar.gz"
            cli.unlink()
            cli.symlink_to(gui)
            with self.assertRaisesRegex(ValueError, "not a regular file"):
                build_package(REPOSITORY_ROOT, cli, gui, "linux-x64", VERSION, output)


if __name__ == "__main__":
    unittest.main()
