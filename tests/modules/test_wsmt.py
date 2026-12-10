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

import struct
import unittest
from unittest.mock import Mock

from chipsec.library.acpi_tables import WSMT
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.tools.wsmt import wsmt


def _make_module(table_data) -> wsmt:
    module = wsmt.__new__(wsmt)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.res = ModuleResult.PASSED
    module._acpi = Mock()
    module._acpi.get_ACPI_table.return_value = table_data
    return module


def _table(mitigations: int):
    return [(None, struct.pack('<L', mitigations))]


class TestWsmt(unittest.TestCase):
    def test_is_supported(self) -> None:
        self.assertTrue(_make_module(None).is_supported())

    def test_missing_table_returns_warning(self) -> None:
        module = _make_module([])
        self.assertEqual(module.check_wsmt(), ModuleResult.WARNING)
        module.logger.log_warning.assert_called_once_with('WSMT table was not found.')

    def test_parse_error_returns_error(self) -> None:
        module = _make_module([(None, None)])
        self.assertEqual(module.check_wsmt(), ModuleResult.ERROR)
        module.logger.log_error.assert_called_once()

    def test_all_mitigations_pass(self) -> None:
        all_bits = WSMT.FIXED_COMM_BUFFERS | WSMT.COMM_BUFFER_NESTED_PTR_PROTECTION | WSMT.SYSTEM_RESOURCE_PROTECTION
        module = _make_module(_table(all_bits))
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.logger.log_passed.assert_called_once()
        module.logger.log_important.assert_not_called()
        module._acpi.get_ACPI_table.assert_called_once_with('WSMT')

    def test_missing_mitigation_warns(self) -> None:
        for bits in (0, WSMT.FIXED_COMM_BUFFERS, WSMT.FIXED_COMM_BUFFERS | WSMT.COMM_BUFFER_NESTED_PTR_PROTECTION):
            with self.subTest(bits=bits):
                module = _make_module(_table(bits))
                self.assertEqual(module.run([]), ModuleResult.WARNING)
                module.logger.log_warning.assert_called_once()
                module.logger.log_important.assert_called_once()

    def test_run_warns_when_table_missing(self) -> None:
        module = _make_module([])
        self.assertEqual(module.run([]), ModuleResult.WARNING)
        module.logger.log_important.assert_called_once()

    def test_run_errors_on_parse_failure(self) -> None:
        module = _make_module([(None, None)])
        self.assertEqual(module.run([]), ModuleResult.ERROR)


class TestWsmtTable(unittest.TestCase):
    def test_parse_sets_flags(self) -> None:
        table = WSMT()
        table.parse(struct.pack('<L', WSMT.COMM_BUFFER_NESTED_PTR_PROTECTION))
        self.assertFalse(table.fixed_comm_buffers)
        self.assertTrue(table.comm_buffer_nested_ptr_protection)
        self.assertFalse(table.system_resource_protection)
        self.assertIn('COMM_BUFFER_NESTED_PTR_PROTECTION   : True', str(table))

    def test_parse_ignores_short_table(self) -> None:
        table = WSMT()
        table.parse(b'\x07')
        self.assertFalse(table.fixed_comm_buffers)


if __name__ == '__main__':
    unittest.main()
