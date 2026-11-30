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

import unittest
from unittest.mock import MagicMock, Mock

from chipsec.library.register import ObjList
from chipsec.library.returncode import ModuleResult
from chipsec.modules.common.spd_wd import spd_wd


class TestSpdWd(unittest.TestCase):
    def setUp(self) -> None:
        self.module = Mock()

    def test_is_supported_without_spd_wd_field(self) -> None:
        hcfg = Mock()
        hcfg.has_field.return_value = False
        self.module.cs.register.get_list_by_name.return_value = ObjList([hcfg])

        self.assertFalse(spd_wd.is_supported(self.module))
        hcfg.has_field.assert_called_once_with('SPD_WD')
        self.assertEqual(self.module.hcfg, [])

    def test_is_supported_with_empty_hcfg_list(self) -> None:
        self.module.cs.register.get_list_by_name.return_value = ObjList()

        self.assertFalse(spd_wd.is_supported(self.module))
        self.module.cs.register.get_list_by_name.assert_called_once_with(
            'HCFG'
        )
        self.module.logger.log_important.assert_called_once_with(
            'SMBUS*.HCFG.SPD_WD is not available. Skipping test.'
        )

    def test_is_supported_with_enabled_smbus_and_hcfg(self) -> None:
        hcfg = Mock()
        hcfg.has_field.return_value = True
        self.module.cs.register.get_list_by_name.return_value = ObjList([hcfg])

        self.assertTrue(spd_wd.is_supported(self.module))
        hcfg.has_field.assert_called_once_with('SPD_WD')
        self.assertEqual(self.module.hcfg, [hcfg])
        self.module.logger.log_important.assert_not_called()

    def test_is_supported_filters_hcfg_without_spd_wd(self) -> None:
        hcfg_without_spd_wd = Mock()
        hcfg_without_spd_wd.has_field.return_value = False
        hcfg_with_spd_wd = Mock()
        hcfg_with_spd_wd.has_field.return_value = True
        self.module.cs.register.get_list_by_name.return_value = ObjList([
            hcfg_without_spd_wd, hcfg_with_spd_wd
        ])

        self.assertTrue(spd_wd.is_supported(self.module))
        self.assertEqual(self.module.hcfg, [hcfg_with_spd_wd])

    def _setup_check(self, spd_wd_set: bool, host_interface_available: bool = True, spds=None) -> Mock:
        hcfg_list = MagicMock()
        hcfg_list.__getitem__.return_value.get_field_mask.return_value = 0x10
        hcfg_list.is_all_value.return_value = spd_wd_set
        self.module.cs.register.get_list_by_name.return_value = hcfg_list
        self.module.result.getReturnCode.side_effect = lambda value, print_output=True: value
        spd = self.module.cs.hals.spd
        spd.smbus.is_host_interface_available.return_value = host_interface_available
        spd.detect.return_value = spds if spds is not None else []
        return spd

    def test_check_spd_wd_passes_when_set(self) -> None:
        spd = self._setup_check(spd_wd_set=True)

        self.assertEqual(spd_wd.check_spd_wd(self.module), ModuleResult.PASSED)
        spd.detect.assert_not_called()

    def test_check_spd_wd_fails_when_not_set_and_spds_detected(self) -> None:
        self._setup_check(spd_wd_set=False, spds=[0xA0])

        self.assertEqual(spd_wd.check_spd_wd(self.module), ModuleResult.FAILED)

    def test_check_spd_wd_information_when_not_set_and_no_spds(self) -> None:
        self._setup_check(spd_wd_set=False, spds=[])

        self.assertEqual(spd_wd.check_spd_wd(self.module), ModuleResult.INFORMATION)

    def test_check_spd_wd_warns_without_smbus_host_interface(self) -> None:
        spd = self._setup_check(spd_wd_set=False, host_interface_available=False)

        self.assertEqual(spd_wd.check_spd_wd(self.module), ModuleResult.WARNING)
        spd.detect.assert_not_called()
        self.module.result.setStatusBit.assert_called_once_with(self.module.result.status.VERIFY)


if __name__ == '__main__':
    unittest.main()
