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

from chipsec.library.defines import BIT11
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.debugenabled import debugenabled


class Reg:
    def __init__(self, **fields):
        self.fields = fields

    def get_field(self, name):
        return self.fields[name]


class Regs(list):
    def read_and_verbose_print(self):
        pass

    def is_all_field_value(self, value, field):
        return all(r.get_field(field) == value for r in self)

    def is_any_field_value(self, value, field):
        return any(r.get_field(field) == value for r in self)


def _msr(enable=0, lock=1, occurred=0, threads=2):
    return Regs(Reg(ENABLE=enable, LOCK=lock, DEBUG_OCCURRED=occurred) for _ in range(threads))


def _make_module(sdbg=True, msr=None, ectrl=None, sample_part=False):
    module = debugenabled.__new__(debugenabled)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.result.setStatusBit = Mock(wraps=module.result.setStatusBit)
    module.res = ModuleResult.PASSED
    module.is_enable_set = False
    module.is_debug_set = False
    module.is_lock_set = True
    module.sdbg_supported = True
    module.cs.hals.cpu.cpuid.return_value = (0, 0, BIT11 if sdbg else 0, 0)
    regs = {}
    if msr is not None:
        regs['IA32_DEBUG_INTERFACE'] = msr
    if ectrl is not None:
        regs['ECTRL'] = ectrl
    module.cs.register.is_defined.side_effect = lambda name: name in regs
    module.cs.register.get_list_by_name.side_effect = lambda name: regs.get(name, Regs())
    module.cs.control.is_defined.side_effect = lambda name: sample_part and name == 'SamplePart'
    module.cs.control.get_list_by_name.return_value.is_all_value.return_value = sample_part
    return module


def _run(module):
    if not module.is_supported():
        return None
    return module.run([])


class TestDebugEnabledSupport(unittest.TestCase):

    def test_sdbg_supported(self) -> None:
        self.assertTrue(_make_module(sdbg=True).is_supported())

    def test_dci_only_platform_is_supported(self) -> None:
        self.assertTrue(_make_module(sdbg=False, ectrl=Regs([Reg(ENABLE=0)])).is_supported())

    def test_nothing_to_check(self) -> None:
        module = _make_module(sdbg=False)
        self.assertFalse(module.is_supported())
        module.logger.log_important.assert_called_once()


class TestDebugEnabledCpu(unittest.TestCase):

    def test_disabled_and_locked_passes(self) -> None:
        self.assertEqual(_run(_make_module(msr=_msr())), ModuleResult.PASSED)

    def test_debug_enabled_fails(self) -> None:
        module = _make_module(msr=_msr(enable=1))
        self.assertEqual(_run(module), ModuleResult.FAILED)
        module.result.setStatusBit.assert_called_with(module.result.status.DEBUG_FEATURE)

    def test_one_thread_enabled_fails(self) -> None:
        msr = _msr()
        msr[1].fields['ENABLE'] = 1
        self.assertEqual(_run(_make_module(msr=msr)), ModuleResult.FAILED)

    def test_unlocked_fails(self) -> None:
        module = _make_module(msr=_msr(lock=0))
        self.assertEqual(_run(module), ModuleResult.FAILED)
        module.result.setStatusBit.assert_called_with(module.result.status.LOCKS)
        self.assertFalse(module.is_lock_set)

    def test_debug_occurred_warns(self) -> None:
        module = _make_module(msr=_msr(occurred=1))
        self.assertEqual(_run(module), ModuleResult.WARNING)
        self.assertTrue(module.is_debug_set)

    def test_debug_occurred_does_not_mask_failure(self) -> None:
        self.assertEqual(_run(_make_module(msr=_msr(enable=1, occurred=1))), ModuleResult.FAILED)

    def test_missing_msr_definition_warns(self) -> None:
        self.assertEqual(_run(_make_module()), ModuleResult.WARNING)


class TestDebugEnabledDci(unittest.TestCase):

    def test_dci_disabled_passes(self) -> None:
        self.assertEqual(_run(_make_module(msr=_msr(), ectrl=Regs([Reg(ENABLE=0)]))), ModuleResult.PASSED)

    def test_dci_enabled_fails(self) -> None:
        module = _make_module(msr=_msr(), ectrl=Regs([Reg(ENABLE=0), Reg(ENABLE=1)]))
        self.assertEqual(_run(module), ModuleResult.FAILED)
        module.logger.log_bad.assert_called_once_with('DCI Debug is enabled')

    def test_dci_enabled_on_platform_without_sdbg_fails(self) -> None:
        module = _make_module(sdbg=False, msr=_msr(), ectrl=Regs([Reg(ENABLE=1)]))
        self.assertEqual(_run(module), ModuleResult.FAILED)
        requested = [c[0][0] for c in module.cs.register.get_list_by_name.call_args_list]
        self.assertNotIn('IA32_DEBUG_INTERFACE', requested)

    def test_dci_defined_but_empty_warns(self) -> None:
        self.assertEqual(_run(_make_module(msr=_msr(), ectrl=Regs())), ModuleResult.WARNING)


class TestDebugEnabledConsistencyLogs(unittest.TestCase):

    def _logged(self, module, method):
        return [c[0][0] for c in getattr(module.logger, method).call_args_list]

    def test_consistent_bad_state_is_not_reported_good(self) -> None:
        module = _make_module(msr=_msr(enable=1, lock=0), ectrl=Regs([Reg(ENABLE=1), Reg(ENABLE=1)]))
        self.assertEqual(_run(module), ModuleResult.FAILED)
        self.assertFalse([m for m in self._logged(module, 'log_good') if 'consisten' in m])
        self.assertFalse([m for m in self._logged(module, 'log_important') if 'consistently' in m])

    def test_inconsistent_state_is_reported(self) -> None:
        msr = _msr()
        msr[1].fields.update(ENABLE=1, LOCK=0)
        module = _make_module(msr=msr, ectrl=Regs([Reg(ENABLE=0), Reg(ENABLE=1)]))
        self.assertEqual(_run(module), ModuleResult.FAILED)
        important = self._logged(module, 'log_important')
        self.assertIn('CPU debug enable is not set consistently across threads', important)
        self.assertIn('CPU debug lock is not set consistently across threads', important)
        self.assertIn('DCI debug enable is not set consistently across instances', important)


class TestDebugEnabledSamplePart(unittest.TestCase):

    def test_sample_part_is_information(self) -> None:
        module = _make_module(msr=_msr(enable=1, lock=0), sample_part=True)
        self.assertEqual(_run(module), ModuleResult.INFORMATION)
        module.logger.log_passed.assert_called_once_with('CPU is a Sample Part. Test is N/A.')


if __name__ == '__main__':
    unittest.main()
