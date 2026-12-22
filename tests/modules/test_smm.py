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

from chipsec.library.register import ObjList
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.smm import smm


class Reg:
    def __init__(self, **fields):
        self.fields = fields

    def read(self):
        return 0

    def get_field(self, field, preserve_field_position=False):
        return self.fields[field]

    def print(self):
        pass


def _smramc(g_smrame=1, d_lck=1, d_open=0):
    return Reg(G_SMRAME=g_smrame, D_LCK=d_lck, D_OPEN=d_open)


def _make_module(*regs, core=True, defined=True):
    module = smm.__new__(smm)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.result.setStatusBit = Mock(wraps=module.result.setStatusBit)
    module.res = ModuleResult.PASSED
    module.cs.is_core.return_value = core
    module.cs.register.is_defined.return_value = defined
    module.cs.register.get_list_by_name.return_value = ObjList(regs)
    return module


class TestSmmSupport(unittest.TestCase):

    def test_supported(self) -> None:
        self.assertTrue(_make_module().is_supported())

    def test_not_core_or_not_defined(self) -> None:
        self.assertFalse(_make_module(core=False).is_supported())
        self.assertFalse(_make_module(defined=False).is_supported())


class TestSmmRun(unittest.TestCase):

    def test_locked_passes(self) -> None:
        module = _make_module(_smramc())
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.result.setStatusBit.assert_not_called()

    def test_not_locked_or_open_fails(self) -> None:
        for reg in (_smramc(d_lck=0), _smramc(d_open=1), _smramc(d_lck=0, d_open=1)):
            with self.subTest(fields=reg.fields):
                module = _make_module(reg)
                self.assertEqual(module.run([]), ModuleResult.FAILED)
                module.result.setStatusBit.assert_called_once_with(module.result.status.LOCKS)

    def test_one_unlocked_instance_fails(self) -> None:
        self.assertEqual(_make_module(_smramc(), _smramc(d_lck=0)).run([]), ModuleResult.FAILED)

    def test_compatible_smram_disabled(self) -> None:
        module = _make_module(_smramc(g_smrame=0, d_lck=0, d_open=1))
        self.assertEqual(module.run([]), ModuleResult.NOTAPPLICABLE)
        module.result.setStatusBit.assert_called_once_with(module.result.status.FEATURE_DISABLED)

    def test_enabled_on_one_instance_is_checked(self) -> None:
        module = _make_module(_smramc(d_lck=0), _smramc(g_smrame=0))
        self.assertEqual(module.run([]), ModuleResult.FAILED)


if __name__ == '__main__':
    unittest.main()
