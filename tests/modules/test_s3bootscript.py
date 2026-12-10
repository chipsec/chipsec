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
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.library.uefi.sleep_states import S3BootScriptOpcode
from chipsec.modules.common.uefi import s3bootscript as s3mod
from chipsec.modules.common.uefi.s3bootscript import s3bootscript

SMRAM_BASE = 0x7B000000
SMRAM_LIMIT = 0x7F000000
SPI_ADDR = 0xFFF00000
DRAM_ADDR = 0x40000000
DISPATCH = S3BootScriptOpcode.EFI_BOOT_SCRIPT_DISPATCH_OPCODE


def _make_module() -> s3bootscript:
    module = s3bootscript.__new__(s3bootscript)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.cs.hals.cpu.get_SMRAM.return_value = (SMRAM_BASE, SMRAM_LIMIT, SMRAM_LIMIT - SMRAM_BASE)
    module.logger = Mock()
    module.logger.VERBOSE = False
    module.result = ReturnCode(module.cs)
    module.res = ModuleResult.PASSED
    module._uefi = Mock()
    module.smrambase = SMRAM_BASE
    module.smramlimit = SMRAM_LIMIT
    return module


def _entry(opcode, entrypoint=0, offset=0):
    decoded = None if opcode is None else SimpleNamespace(opcode=opcode, entrypoint=entrypoint)
    return SimpleNamespace(decoded_opcode=decoded, offset_in_script=offset)


class TestS3BootScriptHelpers(unittest.TestCase):
    def test_is_supported(self) -> None:
        module = _make_module()
        module.cs.helper.EFI_supported.return_value = True
        self.assertTrue(module.is_supported())
        module.cs.helper.EFI_supported.return_value = False
        self.assertFalse(module.is_supported())
        module.logger.log.assert_called_once_with('OS does not support UEFI Runtime API')

    def test_memory_ranges(self) -> None:
        module = _make_module()
        self.assertTrue(module.is_inside_SMRAM(SMRAM_BASE))
        self.assertFalse(module.is_inside_SMRAM(SMRAM_LIMIT))
        self.assertTrue(module.is_inside_SPI(SPI_ADDR))
        self.assertFalse(module.is_inside_SPI(0x100000000))
        self.assertFalse(module.is_inside_SPI(DRAM_ADDR))

    def test_check_dispatch_opcodes(self) -> None:
        module = _make_module()
        protected = [_entry(None), _entry(0x01), _entry(DISPATCH, SMRAM_BASE + 0x10), _entry(DISPATCH, SPI_ADDR)]
        self.assertTrue(module.check_dispatch_opcodes(protected))
        self.assertEqual(module.logger.log_good.call_count, 2)
        module.logger.log.assert_called_with('[*] Found 2 Dispatch opcodes')

        module = _make_module()
        self.assertFalse(module.check_dispatch_opcodes(protected + [_entry(DISPATCH, DRAM_ADDR, 0x20)]))
        module.logger.log_bad.assert_called_once()
        self.assertIn('off 0x0020', module.logger.log_bad.call_args.args[0])


class TestCheckS3BootScript(unittest.TestCase):
    def test_script_inside_smram(self) -> None:
        module = _make_module()
        self.assertEqual(module.check_s3_bootscript(SMRAM_BASE + 0x1000), s3mod.BOOTSCRIPT_INSIDE_SMRAM)
        module.cs.hals.memory.read_physical_mem.assert_not_called()

    def test_script_outside_smram(self) -> None:
        cases = [
            ([_entry(DISPATCH, SPI_ADDR)], s3mod.DISPATCH_OPCODES_PROTECTED),
            ([_entry(DISPATCH, DRAM_ADDR)], s3mod.DISPATCH_OPCODES_UNPROTECTED),
        ]
        for entries, flag in cases:
            with self.subTest(flag=flag):
                module = _make_module()
                with patch.object(s3mod, 'parse_script', return_value=entries) as parse:
                    res = module.check_s3_bootscript(DRAM_ADDR)
                self.assertEqual(res, s3mod.BOOTSCRIPT_OUTSIDE_SMRAM | flag)
                module.cs.hals.memory.read_physical_mem.assert_called_once_with(DRAM_ADDR, 0x100000)
                parse.assert_called_once_with(module.cs.hals.memory.read_physical_mem.return_value, False)

    def test_scripts_not_found(self) -> None:
        module = _make_module()
        module._uefi.find_s3_bootscript.return_value = (False, [])
        self.assertEqual(module.check_s3_bootscripts(), ModuleResult.WARNING)
        module.logger.log_warning.assert_called_once()

    def test_scripts_verdicts(self) -> None:
        cases = [
            (s3mod.BOOTSCRIPT_INSIDE_SMRAM, ModuleResult.WARNING),
            (s3mod.BOOTSCRIPT_OUTSIDE_SMRAM | s3mod.DISPATCH_OPCODES_PROTECTED, ModuleResult.WARNING),
            (s3mod.BOOTSCRIPT_OUTSIDE_SMRAM | s3mod.DISPATCH_OPCODES_UNPROTECTED, ModuleResult.FAILED),
        ]
        for flags, expected in cases:
            with self.subTest(flags=flags):
                module = _make_module()
                module._uefi.find_s3_bootscript.return_value = (True, [0, DRAM_ADDR])
                module.check_s3_bootscript = Mock(return_value=flags)
                self.assertEqual(module.check_s3_bootscripts(), expected)
                module.check_s3_bootscript.assert_called_once_with(DRAM_ADDR)

    def test_explicit_address_skips_variable_search(self) -> None:
        module = _make_module()
        module.check_s3_bootscript = Mock(return_value=s3mod.BOOTSCRIPT_INSIDE_SMRAM)
        module.check_s3_bootscripts(DRAM_ADDR)
        module._uefi.find_s3_bootscript.assert_not_called()
        module.check_s3_bootscript.assert_called_once_with(DRAM_ADDR)


class TestS3BootScriptRun(unittest.TestCase):
    def test_too_many_arguments(self) -> None:
        module = _make_module()
        self.assertEqual(module.run(['1', '2', '3']), ModuleResult.ERROR)
        module.logger.log_error.assert_called_once()

    def test_run_with_address(self) -> None:
        module = _make_module()
        module.check_s3_bootscripts = Mock(return_value=ModuleResult.FAILED)
        self.assertEqual(module.run(['BDE10000']), ModuleResult.FAILED)
        module.check_s3_bootscripts.assert_called_once_with(0xBDE10000)

    def test_run_searches_variables(self) -> None:
        module = _make_module()
        module.check_s3_bootscripts = Mock(return_value=ModuleResult.WARNING)
        self.assertEqual(module.run([]), ModuleResult.WARNING)
        module.check_s3_bootscripts.assert_called_once_with()
        self.assertIn('SMRAM: Base = 0x000000007B000000', module.logger.log.call_args.args[0])

    def test_run_reports_error_on_exception(self) -> None:
        module = _make_module()
        module.check_s3_bootscripts = Mock(side_effect=RuntimeError('boom'))
        self.assertEqual(module.run([]), ModuleResult.ERROR)
        module.logger.log_error.assert_called_once()

    def test_run_reraises_in_verbose_mode(self) -> None:
        module = _make_module()
        module.logger.VERBOSE = True
        module.check_s3_bootscripts = Mock(side_effect=RuntimeError('boom'))
        with self.assertRaises(RuntimeError):
            module.run([])


if __name__ == '__main__':
    unittest.main()
