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

from chipsec.library.defines import BIT26, BIT27, BIT29
from chipsec.library.exceptions import HWAccessViolationError
from chipsec.library.register import ObjList
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.cpu.spectre_v2 import spectre_v2


class Reg:
    def __init__(self, instance, **fields):
        self.instance = instance
        self.fields = fields

    def read(self):
        return 0

    def get_field(self, field, preserve_field_position=False):
        return self.fields[field]

    read_field = get_field


def _per_thread(**fields):
    return ObjList(Reg(i, **{k: v[i] for k, v in fields.items()}) for i in range(2))


def _make_module(vendor='intel', edx=BIT26 | BIT27 | BIT29, regs=None, retpoline=NotImplementedError):
    module = spectre_v2.__new__(spectre_v2)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.result.setStatusBit = Mock(wraps=module.result.setStatusBit)
    module.res = ModuleResult.PASSED
    module.cs.is_intel.return_value = vendor == 'intel'
    module.cs.is_amd.return_value = vendor == 'amd'
    module.cs.hals.msr.get_cpu_thread_count.return_value = 2
    module.cs.hals.cpu.cpuid.return_value = (0, 0, 0, edx)
    regs = regs or {}
    module.cs.register.is_defined.side_effect = lambda name: name in regs
    module.cs.register.get_list_by_name.side_effect = lambda name: regs[name]
    if isinstance(retpoline, bool):
        module.cs.helper.retpoline_enabled.return_value = retpoline
    else:
        module.cs.helper.retpoline_enabled.side_effect = retpoline
    return module


def _intel_regs(ibrs_all=(1, 1), ibrs=(1, 1), stibp=(0, 0)):
    return {
        'IA32_ARCH_CAPABILITIES': _per_thread(IBRS_ALL=ibrs_all),
        'IA32_SPEC_CTRL': _per_thread(IBRS=ibrs, STIBP=stibp),
    }


class TestSpectreV2Support(unittest.TestCase):

    def test_intel(self) -> None:
        self.assertTrue(_make_module(regs=_intel_regs()).is_supported())
        regs = _intel_regs()
        del regs['IA32_SPEC_CTRL']
        self.assertFalse(_make_module(regs=regs).is_supported())
        self.assertFalse(_make_module(regs={}).is_supported())

    def test_amd(self) -> None:
        self.assertTrue(_make_module('amd', regs={'SPEC_CTRL': ObjList()}).is_supported())
        self.assertFalse(_make_module('amd', regs={}).is_supported())

    def test_other_vendor(self) -> None:
        self.assertFalse(_make_module('other').is_supported())


class TestSpectreV2Intel(unittest.TestCase):

    def test_enhanced_ibrs_enabled_passes(self) -> None:
        module = _make_module(regs=_intel_regs())
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.result.setStatusBit.assert_not_called()

    def test_no_ibrs_fails(self) -> None:
        module = _make_module(edx=BIT27 | BIT29, regs=_intel_regs())
        self.assertEqual(module.run([]), ModuleResult.FAILED)
        module.result.setStatusBit.assert_called_once_with(module.result.status.MITIGATION)

    def test_no_enhanced_ibrs_warns(self) -> None:
        for edx, regs in ((BIT26 | BIT27, _intel_regs()), (BIT26 | BIT27 | BIT29, _intel_regs(ibrs_all=(1, 0)))):
            with self.subTest(edx=edx):
                module = _make_module(edx=edx, regs=regs)
                self.assertEqual(module.run([]), ModuleResult.WARNING)
                module.result.setStatusBit.assert_called_once_with(module.result.status.PROTECTION)

    def test_enhanced_ibrs_not_enabled_on_every_thread_warns(self) -> None:
        module = _make_module(regs=_intel_regs(ibrs=(1, 0)))
        self.assertEqual(module.run([]), ModuleResult.WARNING)
        module.result.setStatusBit.assert_called_once_with(module.result.status.MITIGATION)

    def test_no_stibp_warns(self) -> None:
        module = _make_module(edx=BIT26 | BIT29, regs=_intel_regs())
        self.assertEqual(module.run([]), ModuleResult.WARNING)

    def test_unreadable_arch_capabilities_warns(self) -> None:
        regs = _intel_regs()
        regs['IA32_ARCH_CAPABILITIES'][0].read = Mock(side_effect=HWAccessViolationError('blocked', 1))
        module = _make_module(regs=regs)
        self.assertEqual(module.run([]), ModuleResult.WARNING)
        module.logger.log_error.assert_called_once_with("Couldn't read IA32_ARCH_CAPABILITIES")

    def test_retpoline_overrides_hardware_result(self) -> None:
        module = _make_module(edx=BIT27 | BIT29, regs=_intel_regs(), retpoline=True)
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.logger.log_passed.assert_called_once_with('Retpoline is enabled by the OS')

    def test_retpoline_disabled_keeps_result(self) -> None:
        module = _make_module(regs=_intel_regs(ibrs=(0, 0)), retpoline=False)
        self.assertEqual(module.run([]), ModuleResult.WARNING)
        module.logger.log_bad.assert_any_call('Retpoline is NOT enabled by the OS')


class TestSpectreV2Amd(unittest.TestCase):

    def _module(self, **fields):
        values = {f: (1, 1) for f in ('IBRS', 'STIBP')}
        values.update(fields)
        return _make_module('amd', regs={'SPEC_CTRL': _per_thread(**values)})

    def test_all_mitigations_enabled_passes(self) -> None:
        module = self._module()
        self.assertEqual(module.run([]), ModuleResult.PASSED)
        module.logger.log.assert_any_call('[*]   cpu1: IBRS:1 STIBP:1')

    def test_any_mitigation_disabled_warns(self) -> None:
        for field in ('IBRS', 'STIBP'):
            with self.subTest(field=field):
                module = self._module(**{field: (1, 0)})
                self.assertEqual(module.run([]), ModuleResult.WARNING)
                module.result.setStatusBit.assert_called_once_with(module.result.status.MITIGATION)


if __name__ == '__main__':
    unittest.main()
