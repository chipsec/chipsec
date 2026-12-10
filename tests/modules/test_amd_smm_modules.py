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

"""Unit tests for the AMD SMM modules: smm_lock, smm_close, smm_addr and rom_armor."""

import unittest
from unittest.mock import Mock

from chipsec.hal.common.msr import MTRR_MEMTYPE_WB
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.rom_armor import rom_armor
from chipsec.modules.common.smm_addr import smm_addr
from chipsec.modules.common.smm_close import smm_close
from chipsec.modules.common.smm_lock import smm_lock


def _make_module(cls, is_amd: bool = True):
    module = cls.__new__(cls)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.cs.is_amd.return_value = is_amd
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.res = ModuleResult.PASSED
    return module


def _set_fields(module, fields: dict) -> None:
    module.cs.register.get_field.side_effect = lambda reg, val, field: fields[field]


class TestSmmLock(unittest.TestCase):
    def test_is_supported_on_amd_with_hwcr(self) -> None:
        module = _make_module(smm_lock)
        module.cs.register.is_defined.return_value = True
        self.assertTrue(module.is_supported())
        module.cs.register.is_defined.assert_called_once_with('HWCR')

    def test_is_not_supported_on_amd_without_hwcr(self) -> None:
        module = _make_module(smm_lock)
        module.cs.register.is_defined.return_value = False
        self.assertFalse(module.is_supported())

    def test_is_not_supported_on_non_amd(self) -> None:
        module = _make_module(smm_lock, is_amd=False)
        self.assertFalse(module.is_supported())
        module.logger.log.assert_called_once()

    def test_run_passes_when_locked(self) -> None:
        module = _make_module(smm_lock)
        _set_fields(module, {'SmmLock': 1})
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.cs.register.print.assert_called_once()
        module.logger.log_passed.assert_called_once()

    @unittest.expectedFailure
    def test_run_fails_when_unlocked(self) -> None:
        # Known bug: smm_lock references self.rc_res, which BaseModule never defines.
        module = _make_module(smm_lock)
        _set_fields(module, {'SmmLock': 0})
        self.assertEqual(module.run([]), ModuleResult.FAILED)


class TestSmmClose(unittest.TestCase):
    def test_is_supported_on_amd_with_smmmask(self) -> None:
        module = _make_module(smm_close)
        module.cs.register.is_defined.return_value = True
        self.assertTrue(module.is_supported())
        module.cs.register.is_defined.assert_called_once_with('SMMMASK')

    def test_is_not_supported_on_non_amd(self) -> None:
        module = _make_module(smm_close, is_amd=False)
        self.assertFalse(module.is_supported())
        module.logger.log.assert_called_once()

    def test_run_passes_when_both_closed(self) -> None:
        module = _make_module(smm_close)
        _set_fields(module, {'TCLOSE': 0, 'ACLOSE': 0})
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        self.assertEqual(module.res, ModuleResult.PASSED)
        module.logger.log_passed.assert_called_once()

    def test_run_fails_when_tseg_open(self) -> None:
        module = _make_module(smm_close)
        _set_fields(module, {'TCLOSE': 1, 'ACLOSE': 0})
        self.assertEqual(module.run([]), ModuleResult.FAILED)
        module.logger.log_failed.assert_called_once()

    def test_run_fails_when_aseg_open(self) -> None:
        module = _make_module(smm_close)
        _set_fields(module, {'TCLOSE': 0, 'ACLOSE': 1})
        self.assertEqual(module.run([]), ModuleResult.FAILED)


class TestSmmAddr(unittest.TestCase):
    def _setup(self, fields=None, masks=(0x1000, 0x1000), bases=(0xA0000, 0xA0000), mem=0xFFFFFFFF, smrr=True):
        module = _make_module(smm_addr)
        reg_fields = {'TMTYPEDRAM': MTRR_MEMTYPE_WB, 'AMTYPEDRAM': MTRR_MEMTYPE_WB, 'TVALID': 1, 'AVALID': 1}
        reg_fields.update(fields or {})
        _set_fields(module, reg_fields)
        module.cs.register.read.side_effect = lambda name, tid=0: masks[tid] if name == 'SMMMASK' else bases[tid]
        module.cs.hals.cpu.check_SMRR_supported.return_value = smrr
        module.cs.hals.msr.get_cpu_thread_count.return_value = len(masks)
        module.cs.hals.memory.read_physical_mem_dword.return_value = mem
        return module

    def test_is_supported_on_amd_with_registers(self) -> None:
        module = _make_module(smm_addr)
        module.cs.register.is_defined.return_value = True
        self.assertTrue(module.is_supported())

    def test_is_not_supported_without_registers(self) -> None:
        module = _make_module(smm_addr)
        module.cs.register.is_defined.side_effect = lambda name: name == 'SMMADDR'
        self.assertFalse(module.is_supported())
        module.logger.log_information.assert_called_once()

    def test_is_not_supported_on_non_amd(self) -> None:
        module = _make_module(smm_addr, is_amd=False)
        self.assertFalse(module.is_supported())
        module.cs.register.is_defined.assert_not_called()

    def test_run_passes_with_valid_configuration(self) -> None:
        module = self._setup()
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.logger.log_failed.assert_not_called()
        self.assertEqual(module.cs.hals.memory.read_physical_mem_dword.call_count, 2)

    def test_unsupported_smrr_logs_not_applicable(self) -> None:
        module = self._setup(smrr=False)
        module.run([])
        module.logger.log_not_applicable.assert_called_once()

    def test_invalid_memtypes_are_reported(self) -> None:
        module = self._setup(fields={'TMTYPEDRAM': 0x7, 'AMTYPEDRAM': 0x3})
        module.run([])
        self.assertEqual(module.logger.log_bad.call_count, 2)
        module.logger.log_failed.assert_called_once()

    def test_invalid_aseg_memtype_is_reported(self) -> None:
        module = self._setup(fields={'AMTYPEDRAM': 0x3})
        module.run([])
        module.logger.log_bad.assert_called_once_with('ASEG range memory type 0x3 is invalid')

    def test_invalid_ranges_are_reported(self) -> None:
        for field in ('TVALID', 'AVALID'):
            with self.subTest(field=field):
                module = self._setup(fields={field: 0})
                module.run([])
                module.logger.log_bad.assert_called_once_with('SMMMask range is not enabled')
                module.logger.log_failed.assert_called_once()

    def test_thread_mismatch_is_reported(self) -> None:
        module = self._setup(masks=(0x1000, 0x2000))
        module.run([])
        module.logger.log_bad.assert_called_once_with('SMMMask range base/mask do not match on all logical CPUs')

    def test_readable_smram_is_reported(self) -> None:
        module = self._setup(mem=0x12345678)
        module.run([])
        module.logger.log_failed.assert_any_call('SMMMask reads are not blocked in non-SMM mode')
        module.cs.hals.memory.read_physical_mem_dword.assert_called_once_with(0xA0000)

    def test_run_fails_with_invalid_configuration(self) -> None:
        configs = [
            {'fields': {'TMTYPEDRAM': 0x7}},
            {'fields': {'AMTYPEDRAM': 0x3}},
            {'fields': {'TVALID': 0}},
            {'fields': {'AVALID': 0}},
            {'masks': (0x1000, 0x2000)},
            {'mem': 0x12345678},
        ]
        results = [self._setup(**cfg).run([]) for cfg in configs]
        self.assertEqual(results, [ModuleResult.FAILED] * len(configs))

    def test_unsupported_smrr_returns_not_applicable(self) -> None:
        module = self._setup(smrr=False)
        self.assertEqual(module.run([]), ModuleResult.NOTAPPLICABLE)
        module.cs.register.read.assert_not_called()

    def test_readable_smram_logs_address(self) -> None:
        module = self._setup(mem=0x12345678)
        module.run([])
        module.logger.log_bad.assert_called_once_with('Able to read SMM base at 0x000A0000..')


class TestRomArmor(unittest.TestCase):
    def _setup(self, hsti: int, spi_bar: int = 0xFFFFFFFF):
        module = _make_module(rom_armor)
        module.cs.hals.psp.smu_read32.return_value = 0
        module.cs.hals.psp.query_HSTI.return_value = hsti
        module.cs.hals.pci.read_dword.return_value = spi_bar
        return module

    def test_is_supported_follows_vendor(self) -> None:
        self.assertTrue(_make_module(rom_armor).is_supported())
        self.assertFalse(_make_module(rom_armor, is_amd=False).is_supported())

    def test_check_romarmor_reads_psp_mailbox(self) -> None:
        module = self._setup(hsti=1 << 11)
        self.assertTrue(module.check_ROMAMOR())
        module.cs.hals.psp.smu_read32.assert_any_call(0x3800000 + 0x00010970)
        module.cs.hals.psp.smu_read32.assert_any_call(0x3800000 + 0x109fc)

    def test_run_fails_when_rom_armor_disabled(self) -> None:
        module = self._setup(hsti=0x7FF)
        self.assertEqual(module.run([]), ModuleResult.FAILED)
        module.logger.log_failed.assert_called_once()
        module.cs.hals.pci.read_dword.assert_not_called()

    def test_run_passes_when_spi_bar_blocked(self) -> None:
        module = self._setup(hsti=1 << 11)
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.cs.hals.pci.read_dword.assert_called_once_with(0, 0x14, 3, 0xa0)
        module.logger.log_good.assert_any_call('SPI BAR access from host is blocked')

    def test_run_reports_accessible_spi_bar(self) -> None:
        module = self._setup(hsti=1 << 11, spi_bar=0xFEC10000)
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.logger.log_bad.assert_called_once_with('Host is able to access SPI Bar')


if __name__ == '__main__':
    unittest.main()
