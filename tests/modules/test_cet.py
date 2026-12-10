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

from chipsec.library.defines import BIT7, BIT20
from chipsec.library.exceptions import HWAccessViolationError
from chipsec.library.register import ObjList
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.cet import cet

CET_FIELDS = ['SH_STK_EN', 'WR_SHSTK_EN', 'ENDBR_EN', 'LEG_IW_EN', 'NO_TRACK_EN', 'SUPPRESS_DIS', 'SUPPRESS']


class FakeReg:
    def __init__(self, fields):
        self._fields = fields

    def get_field(self, name, preserve_field_position=False):
        return self._fields.get(name, 0)


def _make_module(ecx: int) -> cet:
    module = cet.__new__(cet)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.cs.hals.cpu.cpuid.return_value = (0, 0, ecx, 0)
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.res = ModuleResult.PASSED
    module.cpuid_7_0__ecx_val = None
    return module


def _logged(module) -> str:
    return '\n'.join(str(c.args[0]) for c in module.logger.log.call_args_list)


class TestCet(unittest.TestCase):
    def test_is_supported_with_shadow_stack(self) -> None:
        module = _make_module(BIT7)
        self.assertTrue(module.is_supported())
        module.logger.log_important.assert_not_called()

    def test_is_not_supported_without_shadow_stack(self) -> None:
        module = _make_module(BIT20)
        self.assertFalse(module.is_supported())
        module.logger.log_important.assert_called_once()

    def test_cpuid_value_is_cached(self) -> None:
        module = _make_module(BIT7 | BIT20)
        self.assertTrue(module.support_shadow())
        self.assertTrue(module.support_ibt())
        module.cs.hals.cpu.cpuid.assert_called_once_with(7, 0)

    def test_support_ibt_reads_cpuid_when_uncached(self) -> None:
        module = _make_module(0)
        self.assertFalse(module.support_ibt())
        module.cs.hals.cpu.cpuid.assert_called_once_with(7, 0)

    def test_setting_enabled_all_threads(self) -> None:
        module = _make_module(0)
        module.setting_enabled(ObjList([FakeReg({'F': 1}), FakeReg({'F': 1})]), 'F', 'desc')
        module.logger.log.assert_called_once_with('  F: desc is ENABLED')

    def test_setting_enabled_some_threads(self) -> None:
        module = _make_module(0)
        module.setting_enabled(ObjList([FakeReg({'F': 1}), FakeReg({'F': 0})]), 'F', 'desc')
        module.logger.log.assert_called_once_with('  F: desc is ENABLED on 1 or more threads')

    def test_setting_not_enabled(self) -> None:
        module = _make_module(0)
        module.setting_enabled(ObjList([FakeReg({'F': 0})]), 'F', 'desc')
        module.logger.log.assert_called_once_with('  F: desc is NOT ENABLED')

    def test_print_cet_state_logs_every_field(self) -> None:
        module = _make_module(0)
        module.cs.register.get_list_by_name.return_value = ObjList([FakeReg({'SH_STK_EN': 1})])
        module.cs.register.get_def.return_value = Mock(fields={f: {'desc': f.lower()} for f in CET_FIELDS})

        module.print_cet_state('IA32_U_CET')

        out = _logged(module)
        self.assertIn('IA32_U_CET Settings:', out)
        self.assertIn('SH_STK_EN: sh_stk_en is ENABLED', out)
        self.assertIn('SUPPRESS: suppress is NOT ENABLED', out)
        self.assertEqual(module.logger.log.call_count, len(CET_FIELDS) + 1)

    def test_print_cet_state_handles_access_violation(self) -> None:
        module = _make_module(0)
        module.cs.register.get_list_by_name.side_effect = HWAccessViolationError('denied', 1)

        module.print_cet_state('IA32_S_CET')

        module.logger.log.assert_called_once_with('Unable to read IA32_S_CET')

    def test_run_reports_information_with_cet_msrs(self) -> None:
        module = _make_module(BIT7 | BIT20)
        module.cs.register.is_defined.return_value = True
        module.cs.register.get_list_by_name.return_value = ObjList([FakeReg({})])
        module.cs.register.get_def.return_value = Mock(fields={f: {'desc': ''} for f in CET_FIELDS})

        self.assertEqual(module.run([]), ModuleResult.INFORMATION)

        out = _logged(module)
        self.assertIn('CET Shadow Stack is supported', out)
        self.assertIn('CET Indirect Branch Tracking is supported', out)
        self.assertIn('IA32_U_CET Settings:', out)
        self.assertIn('IA32_S_CET Settings:', out)

    def test_run_without_cet_msrs(self) -> None:
        module = _make_module(0)
        module.cs.register.is_defined.return_value = False

        self.assertEqual(module.run([]), ModuleResult.INFORMATION)

        out = _logged(module)
        self.assertIn('CET Shadow Stack is unsupported', out)
        self.assertIn('CET Indirect Branch Tracking is unsupported', out)
        module.cs.register.get_list_by_name.assert_not_called()


if __name__ == '__main__':
    unittest.main()
