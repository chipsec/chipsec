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
from unittest.mock import Mock, PropertyMock

from chipsec.library.exceptions import CSReadError, HALNotFoundError
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.bios_wp import bios_wp

BIOS_BASE = 0x00100000
BIOS_LIMIT = 0x01FFFFFF


def _pr(base, limit, wpe=1):
    return (base, limit, wpe, 0, 0, 0)


def _make_module(ble=1, bioswe=0, smmbwp=1, ranges=()):
    module = bios_wp.__new__(bios_wp)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.result.setStatusBit = Mock(wraps=module.result.setStatusBit)
    module.res = ModuleResult.PASSED
    module.instance = 0
    values = {'BiosLockEnable': ble, 'BiosWriteEnable': bioswe, 'SmmBiosWriteProtection': smmbwp}
    module.cs.control.get_instance_by_name.side_effect = lambda name, inst: Mock(value=values[name])
    module.spi = Mock()
    module.spi.get_SPI_region.return_value = (BIOS_BASE, BIOS_LIMIT, 0)
    module.spi.get_SPI_Protected_Ranges.return_value = list(ranges)
    return module


class TestBiosWpSupport(unittest.TestCase):

    def _module(self, defined=('BiosLockEnable', 'BiosWriteEnable', 'SmmBiosWriteProtection')):
        module = _make_module()
        module.cs.control.is_defined.side_effect = lambda name: name in defined
        return module

    def test_supported(self) -> None:
        module = self._module()
        self.assertTrue(module.is_supported())
        self.assertIs(module.spi, module.cs.hals.spi)

    def test_missing_control(self) -> None:
        for missing in ('BiosLockEnable', 'BiosWriteEnable', 'SmmBiosWriteProtection'):
            with self.subTest(missing=missing):
                defined = {'BiosLockEnable', 'BiosWriteEnable', 'SmmBiosWriteProtection'} - {missing}
                self.assertFalse(self._module(defined).is_supported())

    def test_no_spi_hal(self) -> None:
        module = self._module()
        type(module.cs.hals).spi = PropertyMock(side_effect=HALNotFoundError('spi'))
        self.assertFalse(module.is_supported())
        module.logger.log_important.assert_called_once()


class TestBiosWpSmmProtection(unittest.TestCase):

    def test_locked_with_smm_bwp(self) -> None:
        self.assertTrue(_make_module(1, 0, 1).check_BIOS_write_protection())

    def test_locked_without_smm_bwp_is_not_protected(self) -> None:
        module = _make_module(1, 0, 0)
        self.assertFalse(module.check_BIOS_write_protection())
        module.logger.log_important.assert_called_once()

    def test_unlocked_or_write_enabled(self) -> None:
        for ble, bioswe in ((0, 0), (1, 1), (0, 1)):
            with self.subTest(ble=ble, bioswe=bioswe):
                module = _make_module(ble, bioswe, 1)
                self.assertFalse(module.check_BIOS_write_protection())
                module.logger.log_bad.assert_called_once_with('BIOS region write protection is disabled!')


class TestBiosWpProtectedRanges(unittest.TestCase):

    def _check(self, *ranges):
        module = _make_module(ranges=ranges)
        return module.check_SPI_protected_ranges(), module

    def test_single_range_covers_bios(self) -> None:
        self.assertTrue(self._check(_pr(BIOS_BASE, BIOS_LIMIT))[0])
        self.assertTrue(self._check(_pr(0, 0x0FFFFFFF))[0])

    def test_adjacent_ranges_cover_bios(self) -> None:
        self.assertTrue(self._check(_pr(BIOS_BASE, 0x017FFFFF), _pr(0x01800000, BIOS_LIMIT))[0])
        self.assertTrue(self._check(_pr(0x01800000, BIOS_LIMIT), _pr(BIOS_BASE, 0x017FFFFF))[0])

    def test_middle_range_leaves_both_ends(self) -> None:
        covered, module = self._check(_pr(0x01000000, 0x01800000))
        self.assertFalse(covered)
        module.logger.log_important.assert_called_once_with(
            'SPI protected ranges write-protect parts of BIOS region (other parts of BIOS can be modified)')

    def test_gap_between_ranges(self) -> None:
        covered, _ = self._check(_pr(BIOS_BASE, 0x017FFFFF), _pr(0x01801000, BIOS_LIMIT))
        self.assertFalse(covered)

    def test_boot_block_only(self) -> None:
        covered, module = self._check(_pr(0x01FF0000, BIOS_LIMIT))
        self.assertFalse(covered)
        self.assertIn('parts of BIOS region', module.logger.log_important.call_args[0][0])

    def test_ranges_that_do_not_protect(self) -> None:
        for pr in (_pr(BIOS_BASE, BIOS_LIMIT, wpe=0), _pr(BIOS_LIMIT, BIOS_BASE), _pr(0, BIOS_BASE - 1)):
            with self.subTest(pr=pr):
                covered, module = self._check(pr)
                self.assertFalse(covered)
                module.logger.log_important.assert_called_once_with('None of the SPI protected ranges write-protect BIOS region')


class TestBiosWpRun(unittest.TestCase):

    def test_smm_protection_passes(self) -> None:
        module = _make_module(1, 0, 1)
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.result.setStatusBit.assert_called_once_with(module.result.status.SUCCESS)

    def test_protected_ranges_alone_pass(self) -> None:
        module = _make_module(0, 1, 0, ranges=[_pr(BIOS_BASE, BIOS_LIMIT)])
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.logger.log_passed.assert_called_once_with('SPI Protected Ranges are configured to write protect BIOS')

    def test_both_protections(self) -> None:
        module = _make_module(1, 0, 1, ranges=[_pr(BIOS_BASE, BIOS_LIMIT)])
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.logger.log_passed.assert_called_once_with('BIOS is write protected (by SMM and SPI Protected Ranges)')

    def test_unprotected_fails(self) -> None:
        for ble, bioswe, smmbwp in ((0, 0, 0), (1, 0, 0), (1, 1, 1)):
            with self.subTest(ble=ble, bioswe=bioswe, smmbwp=smmbwp):
                module = _make_module(ble, bioswe, smmbwp, ranges=[_pr(0x01FF0000, BIOS_LIMIT)])
                self.assertEqual(module.run([]), ModuleResult.FAILED)
                module.result.setStatusBit.assert_called_once_with(module.result.status.POTENTIALLY_VULNERABLE)
                module.logger.log_failed.assert_called_once_with('BIOS is NOT protected completely')

    def test_read_error_is_warning(self) -> None:
        module = _make_module()
        module.cs.control.get_instance_by_name.side_effect = CSReadError('BC')
        self.assertEqual(module.run([]), ModuleResult.WARNING)
        module.result.setStatusBit.assert_called_once_with(module.result.status.VERIFY)


if __name__ == '__main__':
    unittest.main()
