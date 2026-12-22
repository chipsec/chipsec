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

from chipsec.library.exceptions import HWAccessViolationError
from chipsec.library.register import ObjList
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.memlock import memlock


class Reg:
    def __init__(self, instance, **fields):
        self.instance = instance
        self.fields = fields

    def read(self):
        return 0

    def get_field(self, field, preserve_field_position=False):
        return self.fields[field]

    def print(self):
        pass


def _regs(*locks):
    return ObjList(Reg(i, LT_LOCK=lock) for i, lock in enumerate(locks))


def _make_module(regs):
    module = memlock.__new__(memlock)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.result.setStatusBit = Mock(wraps=module.result.setStatusBit)
    module.res = ModuleResult.PASSED
    module.is_read_error = False
    module.cs.register.get_list_by_name.return_value = regs
    return module


class TestMemlockSupport(unittest.TestCase):

    def test_supported(self) -> None:
        module = _make_module(_regs(1))
        module.cs.is_atom.return_value = False
        module.cs.register.has_field.return_value = True
        self.assertTrue(module.is_supported())

    def test_atom_skipped(self) -> None:
        module = _make_module(_regs(1))
        module.cs.is_atom.return_value = True
        self.assertFalse(module.is_supported())
        module.cs.register.has_field.assert_not_called()

    def test_field_not_defined(self) -> None:
        module = _make_module(_regs(1))
        module.cs.is_atom.return_value = False
        module.cs.register.has_field.return_value = False
        self.assertFalse(module.is_supported())


class TestMemlockRun(unittest.TestCase):

    def test_locked_on_all_threads_passes(self) -> None:
        module = _make_module(_regs(1, 1, 1, 1))
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.result.setStatusBit.assert_not_called()

    def test_unlocked_fails(self) -> None:
        module = _make_module(_regs(0, 0))
        self.assertEqual(module.run([]), ModuleResult.FAILED)
        module.result.setStatusBit.assert_called_once_with(module.result.status.LOCKS)

    def test_one_unlocked_thread_fails(self) -> None:
        module = _make_module(_regs(1, 1, 0, 1))
        self.assertEqual(module.run([]), ModuleResult.FAILED)
        module.logger.log_failed.assert_called_once_with('LT_LOCK_MEMORY.LT_LOCK bit is not set on all logical processors')

    def test_no_instances_is_error(self) -> None:
        module = _make_module(ObjList())
        self.assertEqual(module.run([]), ModuleResult.ERROR)
        module.result.setStatusBit.assert_called_once_with(module.result.status.ACCESS_RW)

    def test_access_violation_is_error(self) -> None:
        regs = _regs(1)
        regs[0].read = Mock(side_effect=HWAccessViolationError('blocked', 1))
        module = _make_module(regs)
        self.assertEqual(module.run([]), ModuleResult.ERROR)
        module.result.setStatusBit.assert_called_once_with(module.result.status.ACCESS_RW)
        module.logger.log_error.assert_called_once_with('There was a problem reading LT_LOCK_MEMORY.')


if __name__ == '__main__':
    unittest.main()
