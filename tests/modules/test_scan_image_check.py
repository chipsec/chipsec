# CHIPSEC: Platform Security Assessment Framework
#
# This program is free software; you can redistribute it and/or
# modify it under the terms of the GNU General Public License
# as published by the Free Software Foundation; Version 2.
#
# This program is distributed in the hope that it will be useful,
# but WITHOUT ANY WARRANTY; without even the implied warranty of
# MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
# GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with this program; if not, write to the Free Software
# Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA  02110-1301, USA.

"""Unit tests for tools.uefi.scan_image check error handling on invalid images."""

import json
import os
import shutil
import tempfile
import unittest
from unittest.mock import MagicMock, patch

from chipsec.library.returncode import ModuleResult
from chipsec.modules.tools.uefi import scan_image as scan_image_mod
from chipsec.modules.tools.uefi.scan_image import scan_image


def _new_scan_image() -> scan_image:
    module = scan_image.__new__(scan_image)
    module.logger = MagicMock()
    module.efi_list = {}
    module.suspect_modules = {}
    module.duplicate_list = []
    module.include_norm = False
    return module


class TestScanImageCheckInvalidInput(unittest.TestCase):
    """scan_image check must return ERROR for images it cannot scan."""

    def setUp(self):
        self.tmpdir = tempfile.mkdtemp()
        self.json_path = os.path.join(self.tmpdir, "good.json")
        with open(self.json_path, "w", encoding="utf-8") as f:
            json.dump({"deadbeef": {"name": "DummyDxe"}}, f)

    def tearDown(self):
        shutil.rmtree(self.tmpdir, ignore_errors=True)

    def test_check_missing_image_returns_error(self):
        """A path that does not exist returns ERROR."""
        module = _new_scan_image()
        missing = os.path.join(self.tmpdir, "missing.rom")
        res = module.run(["check", self.json_path, missing])
        self.assertEqual(res, ModuleResult.ERROR)

    def test_check_empty_image_returns_error(self):
        """A zero-byte image returns ERROR."""
        module = _new_scan_image()
        empty = os.path.join(self.tmpdir, "empty.rom")
        with open(empty, "wb"):
            pass
        res = module.run(["check", self.json_path, empty])
        self.assertEqual(res, ModuleResult.ERROR)

    def test_check_non_firmware_image_returns_error(self):
        """An image with no EFI executables returns ERROR."""
        module = _new_scan_image()
        non_fw = os.path.join(self.tmpdir, "random.rom")
        with open(non_fw, "wb") as f:
            f.write(b"not a valid uefi firmware image" * 64)
        res = module.run(["check", self.json_path, non_fw])
        self.assertEqual(res, ModuleResult.ERROR)

    def test_check_valid_image_with_matching_module_passes(self):
        """An image whose modules all match the JSON list still PASSES."""
        module = _new_scan_image()
        fw = os.path.join(self.tmpdir, "valid.rom")
        with open(fw, "wb") as f:
            f.write(bytes(64))

        def fake_search(*_args, **_kwargs):
            module.efi_list["deadbeef"] = {"name": "DummyDxe"}

        with patch.object(scan_image_mod, "build_efi_model", return_value=object()), \
             patch.object(scan_image_mod, "search_efi_tree", side_effect=fake_search):
            res = module.run(["check", self.json_path, fw])
        self.assertEqual(res, ModuleResult.PASSED)


if __name__ == "__main__":
    unittest.main()
