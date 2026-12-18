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

from chipsec.library.exceptions import ControlError
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.spi_lock import spi_lock


class FakeControl:
    def __init__(self, value=None, error=None):
        self._value = value
        self._error = error

    def read(self):
        if self._error:
            raise self._error
        return self._value

    def print(self):
        pass


def _make_module(instances, skipped=None, controls=None) -> spi_lock:
    # controls: {(control_name, instance): FakeControl}
    controls = controls or {}
    module = spi_lock.__new__(spi_lock)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.cs.hals.spi.instances = instances
    module.cs.hals.spi.skipped_instances = skipped or []
    module.cs.control.get_instance_by_name.side_effect = lambda name, inst: controls.get((name, inst))
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.res = ModuleResult.PASSED
    return module


def _locked(inst, flockdn=1, wrsdis=1):
    return {('FlashLockDown', inst): FakeControl(flockdn), ('SpiWriteStatusDis', inst): FakeControl(wrsdis)}


class TestSpiLock(unittest.TestCase):
    def test_not_supported_without_flockdn_on_any_controller(self) -> None:
        module = _make_module(['pch', 'soc'])
        self.assertFalse(module.is_supported())

    def test_controller_without_flockdn_is_not_checked(self) -> None:
        module = _make_module(['pch', 'soc'], controls=_locked('soc'))
        self.assertTrue(module.is_supported())
        self.assertEqual([c[0] for c in module.controllers], ['soc'])

    def test_all_controllers_locked_passes(self) -> None:
        module = _make_module(['pch', 'soc'], controls={**_locked('pch'), **_locked('soc')})
        self.assertTrue(module.is_supported())
        self.assertEqual(module.run([]), ModuleResult.PASSED)

    def test_second_controller_unlocked_fails(self) -> None:
        module = _make_module(['soc', 'pch'], controls={**_locked('soc'), **_locked('pch', flockdn=0, wrsdis=0)})
        self.assertTrue(module.is_supported())
        self.assertEqual(module.run([]), ModuleResult.FAILED)

    def test_skipped_controller_downgrades_pass_to_warning(self) -> None:
        module = _make_module(['soc'], skipped=[('pch', 'does not appear to be flash backed')], controls=_locked('soc'))
        self.assertTrue(module.is_supported())
        self.assertEqual(module.run([]), ModuleResult.WARNING)

    def test_skipped_controller_does_not_mask_failure(self) -> None:
        module = _make_module(['soc'], skipped=[('pch', 'unreadable')], controls=_locked('soc', flockdn=0))
        self.assertTrue(module.is_supported())
        self.assertEqual(module.run([]), ModuleResult.FAILED)

    def test_read_error_on_one_controller_is_warning(self) -> None:
        controls = {**_locked('soc'), ('FlashLockDown', 'pch'): FakeControl(error=ControlError('read failed'))}
        module = _make_module(['pch', 'soc'], controls=controls)
        self.assertTrue(module.is_supported())
        self.assertEqual(module.run([]), ModuleResult.WARNING)

    def test_read_error_does_not_mask_failure(self) -> None:
        controls = {**_locked('soc', flockdn=0), ('FlashLockDown', 'pch'): FakeControl(error=ControlError('read failed'))}
        module = _make_module(['pch', 'soc'], controls=controls)
        self.assertTrue(module.is_supported())
        self.assertEqual(module.run([]), ModuleResult.FAILED)


if __name__ == '__main__':
    unittest.main()
