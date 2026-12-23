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
# Foundation, Inc., 51 Franklin Street, Fifth Floor,
# Boston, MA 02110-1301, USA.
#
# Contact information:
# chipsec@intel.com
#

import unittest
from types import SimpleNamespace
from unittest.mock import Mock

from chipsec.library.exceptions import CSReadError
from chipsec.library.returncode import ModuleResult
from chipsec.modules.common.bios_ts import bios_ts

RC_MASK = 0xFFFFFFFF
RC_BILD_SET = 0x80000008
RC_BILD_CLEAR = 0x00000008


class FakeControlList(list):
    def read_and_print(self):
        return None

    def is_any_value(self, value):
        return any(control_value == value for control_value in self)


class FakeRegister:
    def __init__(self, value):
        self.value = value

    def read(self):
        if isinstance(self.value, Exception):
            raise self.value
        return self.value

    def get_mask(self):
        return RC_MASK

    def get_field(self, field):
        return (self.value >> 31) & 1


class FakeRtcControl:
    field = 'BILD'

    def __init__(self, register):
        self.register = register

    def get_register_object(self):
        return self.register

    def get_register_name(self):
        return 'RC'


def _build_module(spi_lock_value, rtc_values=None):
    module = bios_ts.__new__(bios_ts)
    module.cs = Mock()
    module.logger = Mock()
    module.result = Mock()
    controls = {'BiosInterfaceLockDown': FakeControlList([spi_lock_value])}
    if rtc_values is not None:
        controls['RtcBiosInterfaceLockDown'] = FakeControlList(
            FakeRtcControl(FakeRegister(value)) for value in rtc_values
        )
    module.cs.control.is_defined.side_effect = lambda name: name in controls
    module.cs.control.get_list_by_name.side_effect = lambda name: controls[name]
    module.result.status = SimpleNamespace(
        LOCKS=object(), VERIFY=object(), ALL_FFS=object()
    )
    module.result.getReturnCode.side_effect = lambda result: result
    return module


def _status_bits(module):
    return [call.args[0] for call in module.result.setStatusBit.call_args_list]


class TestBiosTs(unittest.TestCase):
    def test_passes_without_rtc_control_when_spi_locked(self):
        module = _build_module(1)

        self.assertEqual(ModuleResult.PASSED, module.check_bios_iface_lock())
        self.assertEqual([], _status_bits(module))

    def test_fails_without_rtc_control_when_spi_unlocked(self):
        module = _build_module(0)

        self.assertEqual(ModuleResult.FAILED, module.check_bios_iface_lock())
        self.assertEqual([module.result.status.LOCKS], _status_bits(module))

    def test_fails_when_rtc_bios_interface_lock_is_clear(self):
        module = _build_module(1, [RC_BILD_CLEAR])

        self.assertEqual(ModuleResult.FAILED, module.check_bios_iface_lock())
        self.assertEqual([module.result.status.LOCKS], _status_bits(module))

    def test_warns_when_rtc_register_is_all_ffs(self):
        module = _build_module(1, [RC_MASK])

        self.assertEqual(ModuleResult.WARNING, module.check_bios_iface_lock())
        self.assertEqual([module.result.status.ALL_FFS], _status_bits(module))

    def test_warns_when_rtc_register_read_raises(self):
        module = _build_module(1, [CSReadError('read failed')])

        self.assertEqual(ModuleResult.WARNING, module.check_bios_iface_lock())
        self.assertEqual([module.result.status.VERIFY], _status_bits(module))

    def test_fails_on_clear_lock_with_another_all_ffs_instance(self):
        module = _build_module(1, [RC_MASK, RC_BILD_CLEAR])

        self.assertEqual(ModuleResult.FAILED, module.check_bios_iface_lock())
        self.assertIn(module.result.status.LOCKS, _status_bits(module))
        self.assertIn(module.result.status.ALL_FFS, _status_bits(module))

    def test_fails_on_clear_lock_with_another_read_error(self):
        module = _build_module(1, [CSReadError('read failed'), RC_BILD_CLEAR])

        self.assertEqual(ModuleResult.FAILED, module.check_bios_iface_lock())
        self.assertIn(module.result.status.LOCKS, _status_bits(module))
        self.assertIn(module.result.status.VERIFY, _status_bits(module))

    def test_passes_when_both_interface_locks_are_set(self):
        module = _build_module(1, [RC_BILD_SET])

        self.assertEqual(ModuleResult.PASSED, module.check_bios_iface_lock())
        self.assertEqual([], _status_bits(module))


if __name__ == '__main__':
    unittest.main()
