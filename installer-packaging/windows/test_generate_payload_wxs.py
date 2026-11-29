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
    def test_generated_components_are_explicitly_included_in_main_feature(self) -> None:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            payload = root / "payload"
            nested = payload / "docs" / "examples"
            nested.mkdir(parents=True)
            (payload / "vpngate-installer.exe").write_bytes(b"cli")
            (payload / "vpngate-installer-gui.exe").write_bytes(b"gui")
            (payload / "LICENSE").write_text("license", encoding="utf-8")
            (nested / "sample.txt").write_text("sample", encoding="utf-8")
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
            self.assertEqual(group.get("Id"), "InstallerPayloadComponents")
            references = {
                reference.get("Id")
                for reference in group.findall(f"{WIX}ComponentRef")
            }
            self.assertEqual(references, component_ids)

            installer_file = generated.find(f".//{WIX}File[@Id='InstallerExecutable']")
            self.assertIsNotNone(installer_file)

            package = ET.parse(AUTHORING).getroot()
            main_feature = package.find(f".//{WIX}Feature[@Id='MainFeature']")
            self.assertIsNotNone(main_feature)
            assert main_feature is not None
            self.assertIsNotNone(
                main_feature.find(
                    f"{WIX}ComponentGroupRef[@Id='InstallerPayloadComponents']"
                )
            )


if __name__ == "__main__":
    unittest.main()
