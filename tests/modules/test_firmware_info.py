# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2026, Intel Corporation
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
#
# Contact information:
# chipsec@intel.com
#

import unittest
from unittest.mock import Mock

from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.firmware_info import firmware_info


def _make_module() -> firmware_info:
    module = firmware_info.__new__(firmware_info)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.res = ModuleResult.PASSED
    return module


def _logged(module) -> str:
    return '\n'.join(str(c.args[0]) for c in module.logger.log.call_args_list)


class TestFirmwareInfo(unittest.TestCase):
    def test_is_supported(self) -> None:
        self.assertTrue(_make_module().is_supported())

    def test_run_reports_firmware_details(self) -> None:
        module = _make_module()
        module.cs.firmware_vendor.return_value = 'Vendor'
        module.cs.firmware_product.return_value = 'Product'
        module.cs.firmware_version.return_value = '1.2.3'
        module.cs.firmware_type.return_value = 'UEFI'

        self.assertEqual(module.run([]), ModuleResult.INFORMATION)

        out = _logged(module)
        self.assertIn('Type   : UEFI', out)
        self.assertIn('Vendor : Vendor', out)
        self.assertIn('Product: Product', out)
        self.assertIn('Version: 1.2.3', out)
        module.logger.start_test.assert_called_once_with('Firmware Information')
        module.logger.log_information.assert_called_once()

    def test_run_reports_unknown_for_missing_values(self) -> None:
        module = _make_module()
        module.cs.firmware_vendor.return_value = None
        module.cs.firmware_product.return_value = ''
        module.cs.firmware_version.return_value = None
        module.cs.firmware_type.return_value = None

        self.assertEqual(module.get_firmware_info(), ModuleResult.INFORMATION)

        out = _logged(module)
        self.assertEqual(out.count('Unknown'), 4)


if __name__ == '__main__':
    unittest.main()
