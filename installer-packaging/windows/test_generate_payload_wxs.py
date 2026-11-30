from __future__ import annotations

import subprocess
import sys
import tempfile
import unittest
import xml.etree.ElementTree as ET
from pathlib import Path

WIX_NS = "http://wixtoolset.org/schemas/v4/wxs"
WIX = f"{{{WIX_NS}}}"
SCRIPT = Path(__file__).with_name("generate-payload-wxs.py")
AUTHORING = Path(__file__).with_name("VpngateConnect.wxs")


class PayloadAuthoringTests(unittest.TestCase):
    def make_payload(self, payload: Path) -> None:
        nested = payload / "docs" / "examples"
        nested.mkdir(parents=True)
        (payload / "vpngate.exe").write_bytes(b"cli")
        (payload / "vpngate-gui.exe").write_bytes(b"gui")
        (payload / "LICENSE").write_text("license", encoding="utf-8")
        (nested / "sample.txt").write_text("sample", encoding="utf-8")

    def test_generated_components_install_direct_cli_and_gui_in_main_feature(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / "payload"
            payload.mkdir()
            self.make_payload(payload)
            output = root / "payload.wxs"

            subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--payload-dir",
                    str(payload),
                    "--output",
                    str(output),
                ],
                check=True,
                capture_output=True,
                text=True,
            )

            generated = ET.parse(output).getroot()
            fragment = generated.find(f"{WIX}Fragment")
            self.assertIsNotNone(fragment)
            assert fragment is not None
            directory_ref = fragment.find(f"{WIX}DirectoryRef")
            self.assertIsNotNone(directory_ref)
            assert directory_ref is not None
            components = directory_ref.findall(f".//{WIX}Component")
            component_ids = {component.get("Id") for component in components}
            self.assertEqual(len(component_ids), len(components))
            self.assertTrue(all("Feature" not in component.attrib for component in components))

            group = fragment.find(f"{WIX}ComponentGroup")
            self.assertIsNotNone(group)
            assert group is not None
            self.assertEqual(group.get("Id"), "DesktopPayloadComponents")
            references = {
                reference.get("Id")
                for reference in group.findall(f"{WIX}ComponentRef")
            }
            self.assertEqual(references, component_ids)

            self.assertIsNotNone(generated.find(f".//{WIX}File[@Id='CliExecutable']"))
            self.assertIsNotNone(generated.find(f".//{WIX}File[@Id='GuiExecutable']"))

            package = ET.parse(AUTHORING).getroot()
            main_feature = package.find(f".//{WIX}Feature[@Id='MainFeature']")
            self.assertIsNotNone(main_feature)
            assert main_feature is not None
            self.assertIsNotNone(
                main_feature.find(
                    f"{WIX}ComponentGroupRef[@Id='DesktopPayloadComponents']"
                )
            )
            shortcut = package.find(f".//{WIX}Shortcut[@Id='DesktopGuiShortcut']")
            self.assertIsNotNone(shortcut)
            assert shortcut is not None
            self.assertEqual(shortcut.get("Target"), "[#GuiExecutable]")
            self.assertEqual(shortcut.get("Name"), "VPN Gate Connect")
            self.assertIsNone(package.find(f".//{WIX}CustomAction"))

    def test_payload_requires_both_desktop_binaries_and_rejects_installer_app(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / "payload"
            payload.mkdir()
            (payload / "vpngate.exe").write_bytes(b"cli")
            output = root / "payload.wxs"

            missing_gui = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--payload-dir",
                    str(payload),
                    "--output",
                    str(output),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(missing_gui.returncode, 0)
            self.assertIn("vpngate-gui.exe", missing_gui.stderr)

            (payload / "vpngate-gui.exe").write_bytes(b"gui")
            (payload / "vpngate-installer-gui.exe").write_bytes(b"separate installer")
            installer_payload = subprocess.run(
                [
                    sys.executable,
                    str(SCRIPT),
                    "--payload-dir",
                    str(payload),
                    "--output",
                    str(output),
                ],
                capture_output=True,
                text=True,
            )
            self.assertNotEqual(installer_payload.returncode, 0)
            self.assertIn("separate installer application", installer_payload.stderr)


if __name__ == "__main__":
    unittest.main()
