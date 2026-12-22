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

from chipsec.library.exceptions import CSReadError
from chipsec.library.register import ObjList
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.rtclock import rtclock


class RC:
    def __init__(self, ll=1, ul=1, value=None, error=False):
        self.fields = {'LL': ll, 'UL': ul}
        self.value = value if value is not None else (ll << 3) | (ul << 4)
        self.error = error

    def read(self):
        if self.error:
            raise CSReadError('RC')
        return self.value

    def get_field(self, field, preserve_field_position=False):
        return self.fields[field]

    def print(self):
        pass


class FakeCMOS:
    def __init__(self, low_locked, high_locked):
        self.mem = {'low': 0x11, 'high': 0x22}
        self.locked = {'low': low_locked, 'high': high_locked}
        self.writes = []

    def _write(self, bank, value):
        self.writes.append((bank, value))
        if not self.locked[bank]:
            self.mem[bank] = value

    def read_cmos_low(self, offset):
        return self.mem['low']

    def write_cmos_low(self, offset, value):
        self._write('low', value)

    def read_cmos_high(self, offset):
        return self.mem['high']

    def write_cmos_high(self, offset, value):
        self._write('high', value)


def _make_module(rc_list=(), cmos=None):
    module = rtclock.__new__(rtclock)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.result.setStatusBit = Mock(wraps=module.result.setStatusBit)
    module.res = ModuleResult.PASSED
    module.attempt_modify = False
    module.test_offset = 0x38
    module.test_value = 0xAA
    module.cmos = cmos
    module.rc_list = ObjList(rc_list)
    module.cs.register.get_list_by_name.return_value = module.rc_list
    return module


class TestRtclockSupport(unittest.TestCase):

    def test_core_with_rc(self) -> None:
        module = _make_module([RC()])
        module.cs.is_core.return_value = True
        self.assertTrue(module.is_supported())
        module.logger.log_important.assert_not_called()

    def test_core_without_rc_still_supported(self) -> None:
        module = _make_module()
        module.cs.is_core.return_value = True
        self.assertTrue(module.is_supported())
        module.logger.log_important.assert_called_once_with('RC register not defined for platform.')

    def test_not_core(self) -> None:
        module = _make_module()
        module.cs.is_core.return_value = False
        self.assertFalse(module.is_supported())


class TestRtclockRegister(unittest.TestCase):

    def test_locked_passes(self) -> None:
        module = _make_module([RC(), RC()])
        self.assertEqual(module.run([]), ModuleResult.PASSED)

    def test_unlocked_bank_warns(self) -> None:
        for ll, ul in ((0, 1), (1, 0), (0, 0)):
            with self.subTest(ll=ll, ul=ul):
                module = _make_module([RC(ll, ul)])
                self.assertEqual(module.run([]), ModuleResult.WARNING)
                module.result.setStatusBit.assert_called_once_with(module.result.status.POTENTIALLY_VULNERABLE)

    def test_one_unlocked_instance_warns(self) -> None:
        self.assertEqual(_make_module([RC(), RC(ll=0)]).run([]), ModuleResult.WARNING)

    def test_unreadable_instance_is_not_passed(self) -> None:
        for bad in (RC(value=0xFFFFFFFF), RC(error=True)):
            with self.subTest(value=bad.value, error=bad.error):
                module = _make_module([RC(), bad])
                self.assertEqual(module.run([]), ModuleResult.WARNING)
                module.result.setStatusBit.assert_called_once_with(module.result.status.VERIFY)
                module.logger.log_passed.assert_not_called()
                module.logger.log_warning.assert_any_call('Lock status of 1 RC instance(s) could not be read')

    def test_unreadable_and_unlocked_instances(self) -> None:
        module = _make_module([RC(ll=0), RC(error=True)])
        self.assertEqual(module.run([]), ModuleResult.WARNING)
        self.assertEqual([c[0][0] for c in module.result.setStatusBit.call_args_list],
                         [module.result.status.VERIFY, module.result.status.POTENTIALLY_VULNERABLE])

    def test_unreadable_register_needs_modify(self) -> None:
        for rc in (RC(value=0xFFFFFFFF), RC(error=True)):
            with self.subTest(value=rc.value, error=rc.error):
                module = _make_module([rc])
                self.assertEqual(module.run([]), ModuleResult.WARNING)
                module.result.setStatusBit.assert_called_once_with(module.result.status.VERIFY)

    def test_no_register_and_no_modify(self) -> None:
        module = _make_module()
        self.assertEqual(module.run([]), ModuleResult.NOTAPPLICABLE)
        module.result.setStatusBit.assert_called_once_with(module.result.status.NOT_APPLICABLE)


class TestRtclockModify(unittest.TestCase):

    def test_locked_cmos_passes(self) -> None:
        cmos = FakeCMOS(True, True)
        module = _make_module(cmos=cmos)
        self.assertEqual(module.run(['MODIFY']), ModuleResult.PASSED)
        self.assertEqual(cmos.writes, [('low', 0x11 ^ 0xAA), ('high', 0x22 ^ 0xAA)])

    def test_writable_cmos_warns_and_restores(self) -> None:
        cmos = FakeCMOS(False, True)
        module = _make_module([RC()], cmos=cmos)
        self.assertEqual(module.run(['modify']), ModuleResult.WARNING)
        self.assertEqual(cmos.mem['low'], 0x11)
        self.assertIn(('low', 0x11), cmos.writes)


if __name__ == '__main__':
    unittest.main()
