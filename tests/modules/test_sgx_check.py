# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2023, Intel Corporation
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

# To execute: python[3] -m unittest tests.modules.test_sgx_check

import unittest
import os
from types import SimpleNamespace
from unittest.mock import MagicMock, Mock, patch

from chipsec.testcase import  ExitCode
from chipsec.library.defines import BIT0, BIT1
from chipsec.library.exceptions import HWAccessViolationError
from chipsec.library.file import get_main_dir
from chipsec.library.register import NullRegister
from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.modules.common.sgx_check import sgx_check
from tests.modules.run_chipsec_module import setup_run_destroy_module

SGX_SUPPORTED_MSG = 'Intel SGX instructions are supported and available to use'
SGX_UNSUPPORTED_MSG = 'Intel SGX instructions are not supported on system'
STATUS = ReturnCode.status


class TestSgxCheck(unittest.TestCase):
    def test_missing_sgx_debug_mode_register_is_unverified(self) -> None:
        module = sgx_check.__new__(sgx_check)
        module.res = ModuleResult.PASSED
        module.logger = Mock()
        module.result = Mock()
        module.result.status = SimpleNamespace(
            VERIFY=object(), DEBUG_FEATURE=object(), CONFIGURATION=object(), LOCKS=object()
        )

        missing_debug_registers = MagicMock()
        missing_debug_registers.__bool__.return_value = False
        debug_interface_registers = MagicMock()
        debug_interface_registers.is_all_field_value.side_effect = lambda value, field: field == 'LOCK'

        module.cs = SimpleNamespace(register=Mock())
        module.cs.register.get_list_by_name.side_effect = {
            'SGX_DEBUG_MODE': missing_debug_registers,
            'IA32_DEBUG_INTERFACE': debug_interface_registers,
        }.__getitem__

        result, status = module.check_debug()

        self.assertEqual(ModuleResult.WARNING, result)
        self.assertEqual(module.result.status.VERIFY, status)
        good_messages = [call[0][0] for call in module.logger.log_good.call_args_list]
        self.assertNotIn('SGX debug mode is disabled', good_messages)
        module.logger.log_warning.assert_called_once()

    def test_sgx_check_warning(self) -> None:
        init_replay_file = os.path.join(get_main_dir(), "tests", "utilcmd", "adlenumerate2.json")
        sgx_replay_file = os.path.join(get_main_dir(), "tests", "modules", "sgx_check_2.json")
        retval = setup_run_destroy_module(init_replay_file, "common.sgx_check", module_replay_file=sgx_replay_file)

        self.assertEqual(retval, ExitCode.NOTAPPLICABLE)


class TestSgxCheckAffinityFailure(unittest.TestCase):
    """CPUID results must only be used from CPUs the module actually pinned to."""

    START_CPU = 'start'

    def _make_module(self, cpu_sgx1: dict, affinity_failures: dict) -> sgx_check:
        # cpu_sgx1: CPU -> SGX-1 support (START_CPU is where the process runs before any pinning).
        # affinity_failures: tid -> 'none' (helper returns None) or 'raise' (helper raises).
        module = sgx_check.__new__(sgx_check)
        module.cs = MagicMock()
        module.logger = MagicMock()
        module.result = MagicMock()
        module.res = ModuleResult.PASSED
        module.PRMRR = MagicMock(return_value=MagicMock(uniform=True))

        fc_list = MagicMock()
        fc_list.is_all_field_value.return_value = True
        mtrrcap_list = MagicMock()
        mtrrcap_list.is_any_field_value.return_value = False
        module.cs.register.get_list_by_name.side_effect = \
            lambda name: mtrrcap_list if name == 'MTRRCAP' else fc_list
        module.cs.register.is_defined.return_value = False
        module.cs.control.get_list_by_name.return_value.is_all_field_value.return_value = True
        module.cs.control.is_defined.return_value = False

        threads = [tid for tid in cpu_sgx1 if tid != self.START_CPU]
        module.cs.hals.msr.get_cpu_thread_count.return_value = len(threads)
        pinned = {'cpu': self.START_CPU}

        def set_affinity(tid):
            failure = affinity_failures.get(tid)
            if failure == 'raise':
                raise OSError(f'cannot pin CPU{tid}')
            if failure == 'none':
                return None
            pinned['cpu'] = tid
            return tid

        def cpuid(eax, ecx):
            return (BIT0 if cpu_sgx1[pinned['cpu']] else 0, 0, 0, 0)

        module.helper = MagicMock()
        module.helper.set_affinity.side_effect = set_affinity
        module.cs.hals.cpu.cpuid.side_effect = cpuid
        return module

    def _run(self, module: sgx_check) -> None:
        with patch.object(module, 'check_prmrr_values'), \
                patch.object(module, 'check_debug', return_value=(ModuleResult.PASSED, None)):
            module.check_sgx_config()

    def _good_msgs(self, module: sgx_check) -> list:
        return [c[0][0] for c in module.logger.log_good.call_args_list]

    def _bad_msgs(self, module: sgx_check) -> list:
        return [c[0][0] for c in module.logger.log_bad.call_args_list]

    def test_affinity_returning_none_skips_cpuid(self) -> None:
        module = self._make_module({self.START_CPU: True, 0: False}, {0: 'none'})
        self._run(module)

        module.cs.hals.cpu.cpuid.assert_not_called()
        self.assertIn(SGX_UNSUPPORTED_MSG, self._bad_msgs(module))
        self.assertNotIn(SGX_SUPPORTED_MSG, self._good_msgs(module))

    def test_affinity_raising_skips_cpuid(self) -> None:
        module = self._make_module({self.START_CPU: True, 0: False}, {0: 'raise'})
        self._run(module)

        module.cs.hals.cpu.cpuid.assert_not_called()
        self.assertIn(SGX_UNSUPPORTED_MSG, self._bad_msgs(module))
        self.assertNotIn(SGX_SUPPORTED_MSG, self._good_msgs(module))

    def test_failed_cpu_then_successful_cpu_uses_only_pinned_result(self) -> None:
        for failure in ('none', 'raise'):
            with self.subTest(failure=failure):
                module = self._make_module({self.START_CPU: True, 0: False, 1: False}, {0: failure})
                self._run(module)

                self.assertEqual(module.cs.hals.cpu.cpuid.call_count, 1)
                self.assertIn(SGX_UNSUPPORTED_MSG, self._bad_msgs(module))
                self.assertNotIn(SGX_SUPPORTED_MSG, self._good_msgs(module))

    def test_failed_cpu_then_successful_sgx_cpu_reports_supported(self) -> None:
        for failure in ('none', 'raise'):
            with self.subTest(failure=failure):
                module = self._make_module({self.START_CPU: False, 0: False, 1: True}, {0: failure})
                self._run(module)

                self.assertEqual(module.cs.hals.cpu.cpuid.call_count, 1)
                self.assertIn(SGX_SUPPORTED_MSG, self._good_msgs(module))
                self.assertNotIn(SGX_UNSUPPORTED_MSG, self._bad_msgs(module))


# Mock-driven coverage of SGX config verdicts, debug checks, and PRMRR checks.

def _make_module(threads: int = 1) -> sgx_check:
    module = sgx_check.__new__(sgx_check)
    module.cs = MagicMock()
    module.cs.using_return_codes = False
    module.cs.hals.msr.get_cpu_thread_count.return_value = threads
    module.logger = Mock()
    module.logger.VERBOSE = False
    module.result = ReturnCode(module.cs)
    module.res = ModuleResult.PASSED
    module.helper = Mock()
    module.helper.set_affinity.side_effect = lambda tid: tid
    return module


def _msgs(method: Mock) -> list:
    return [c.args[0] for c in method.call_args_list]


def _prmrr(**overrides) -> SimpleNamespace:
    values = dict(uniform=True, valid_config=0, base=0, mask=0, base_memtype=0x6, mask_vld=1, mask_lock=1,
                  locked=True, check_uncore_vals=False, uncore_base=0, uncore_mask=0, uncore_mask_vld=1,
                  uncore_mask_lock=1)
    values.update(overrides)
    return SimpleNamespace(**values)


class TestSgxCheckConfig(unittest.TestCase):
    def _setup(self, enabled=True, locked=True, prmrr_unsupported=False, sgx_eax=BIT0,
               sample_part=False, prmrr=None, prmrr_error=None):
        module = _make_module(threads=1)
        lists = {name: MagicMock(name=name) for name in ('IA32_FEATURE_CONTROL', 'MTRRCAP', 'BIOS_SE_SVN', 'BIOS_SE_SVN_STATUS')}
        lists['IA32_FEATURE_CONTROL'].is_all_field_value.return_value = enabled
        lists['MTRRCAP'].is_any_field_value.return_value = prmrr_unsupported
        module.cs.register.get_list_by_name.side_effect = lists.__getitem__
        module.cs.register.is_defined.return_value = False
        controls = {'Ia32FeatureControlLock': MagicMock(), 'SamplePart': MagicMock()}
        controls['Ia32FeatureControlLock'].is_all_value.return_value = locked
        controls['SamplePart'].is_all_value.return_value = sample_part
        module.cs.control.get_list_by_name.side_effect = controls.__getitem__
        module.cs.control.is_defined.return_value = sample_part
        module.cs.hals.cpu.cpuid.return_value = (sgx_eax, 0, 0, 0)
        prmrr_obj = MagicMock(uniform=True) if prmrr is None else prmrr
        if prmrr_error:
            prmrr_obj._check_prmrr.side_effect = prmrr_error
        module.PRMRR = Mock(return_value=prmrr_obj)
        return module

    def _run(self, module, debug=None):
        debug_side_effect = (lambda: debug) if debug else (lambda: (module.res, None))
        with patch.object(module, 'check_prmrr_values') as check_values, \
                patch.object(module, 'check_debug', side_effect=debug_side_effect):
            result = module.check_sgx_config()
        return result, check_values

    def test_fully_enabled(self) -> None:
        module = self._setup(sgx_eax=BIT0 | BIT1)
        result, check_values = self._run(module)
        self.assertEqual(result, ModuleResult.PASSED)
        check_values.assert_called_once()
        self.assertIn('Intel SGX is available to use', _msgs(module.logger.log_good))
        self.assertIn('[*] SGX-2 instructions are supported', _msgs(module.logger.log))

    def test_instructions_unsupported(self) -> None:
        module = self._setup(sgx_eax=0)
        result, _ = self._run(module)
        self.assertEqual(result, ModuleResult.FAILED)
        self.assertIn(SGX_UNSUPPORTED_MSG, _msgs(module.logger.log_bad))

    def test_disabled_by_firmware(self) -> None:
        module = self._setup(enabled=False)
        result, _ = self._run(module)
        self.assertEqual(result, ModuleResult.WARNING)
        self.assertIn('Intel SGX instructions disabled by firmware', _msgs(module.logger.log_important))
        module.cs.hals.cpu.cpuid.assert_not_called()

    def test_unlocked_feature_control(self) -> None:
        module = self._setup(locked=False)
        result, _ = self._run(module)
        self.assertEqual(result, ModuleResult.FAILED)
        self.assertIn('IA32_Feature_Control is unlocked', _msgs(module.logger.log_bad))
        self.assertIn('Intel SGX is not available to use', _msgs(module.logger.log_bad))

    def test_prmrr_unsupported(self) -> None:
        module = self._setup(prmrr_unsupported=True)
        result, _ = self._run(module)
        self.assertEqual(result, ModuleResult.FAILED)
        self.assertIn('Protected Memory Range configuration is not supported', _msgs(module.logger.log_bad))

    def test_prmrr_access_violation(self) -> None:
        for is_windows in (True, False):
            with self.subTest(is_windows=is_windows):
                module = self._setup(prmrr=MagicMock(uniform=False), prmrr_error=HWAccessViolationError('denied', 1))
                module.cs.os_helper.is_windows.return_value = is_windows
                result, check_values = self._run(module)
                module.prmrr.reset_variables.assert_called_once()
                check_values.assert_not_called()
                self.assertEqual(result, ModuleResult.FAILED)
                important = _msgs(module.logger.log_important)
                self.assertIn('Some PRMRR registers could not be read. Following results may not be accurate.', important)
                self.assertEqual(any('Linux' in m for m in important), is_windows)

    def test_sample_part_is_information(self) -> None:
        module = self._setup(locked=False, sample_part=True)
        result, _ = self._run(module)
        self.assertEqual(result, ModuleResult.INFORMATION)

    def test_debug_status_is_applied(self) -> None:
        module = self._setup()
        result, _ = self._run(module, debug=(ModuleResult.FAILED, STATUS.DEBUG_FEATURE))
        self.assertEqual(result, ModuleResult.FAILED)
        self.assertIn(STATUS.DEBUG_FEATURE.value[1], module.result._message)


class TestSgxCheckDebug(unittest.TestCase):
    def _run(self, sgx_debug=0, sgx_debug_defined=True, silicon_enabled=0, silicon_locked=1):
        module = _make_module()
        sgx_reg = MagicMock()
        sgx_reg.__bool__.return_value = sgx_debug_defined
        sgx_reg.all_has_field.return_value = sgx_debug_defined
        sgx_reg.is_all_field_value.side_effect = lambda value, field: value == sgx_debug
        dbg_reg = MagicMock()
        dbg_reg.is_all_field_value.side_effect = lambda value, field: value == {'ENABLE': silicon_enabled, 'LOCK': silicon_locked}[field]
        module.cs.register.get_list_by_name.side_effect = {'SGX_DEBUG_MODE': sgx_reg, 'IA32_DEBUG_INTERFACE': dbg_reg}.__getitem__
        return module, module.check_debug()

    def test_all_disabled_and_locked(self) -> None:
        module, (res, status) = self._run()
        self.assertEqual((res, status), (ModuleResult.PASSED, None))
        self.assertIn('SGX debug mode is disabled', _msgs(module.logger.log_good))

    def test_sgx_debug_enabled_without_silicon_debug(self) -> None:
        module, (res, status) = self._run(sgx_debug=1)
        self.assertEqual((res, status), (ModuleResult.FAILED, STATUS.CONFIGURATION))
        self.assertIn('SGX debug mode is enabled', _msgs(module.logger.log_bad))

    def test_silicon_debug_enabled(self) -> None:
        _, (res, status) = self._run(sgx_debug=1, silicon_enabled=1)
        self.assertEqual((res, status), (ModuleResult.FAILED, STATUS.DEBUG_FEATURE))

    def test_silicon_debug_unlocked(self) -> None:
        _, (res, status) = self._run(silicon_locked=0)
        self.assertEqual((res, status), (ModuleResult.FAILED, STATUS.LOCKS))

    def test_missing_sgx_debug_keeps_failed_result(self) -> None:
        module = _make_module()
        module.res = ModuleResult.FAILED
        sgx_reg = MagicMock()
        sgx_reg.__bool__.return_value = False
        dbg_reg = MagicMock()
        dbg_reg.is_all_field_value.side_effect = lambda value, field: field == 'LOCK'
        module.cs.register.get_list_by_name.side_effect = {'SGX_DEBUG_MODE': sgx_reg, 'IA32_DEBUG_INTERFACE': dbg_reg}.__getitem__
        self.assertEqual(module.check_debug(), (ModuleResult.FAILED, STATUS.VERIFY))


class TestSgxPrmrrValues(unittest.TestCase):
    def _run(self, bios_enabled=True, **prmrr):
        module = _make_module()
        module.bios_feature_control_enable = bios_enabled
        module.prmrr = _prmrr(**prmrr)
        module.check_prmrr_values()
        return module

    def test_not_uniform(self) -> None:
        module = self._run(uniform=False)
        self.assertEqual(module.res, ModuleResult.FAILED)
        module.logger.log_bad.assert_called_once_with('PRMRR config is not uniform across all CPUs')

    def test_configured_and_valid(self) -> None:
        module = self._run(valid_config=BIT0, base=0x80000000, mask=0xFF000000)
        self.assertEqual(module.res, ModuleResult.PASSED)
        good = _msgs(module.logger.log_good)
        self.assertIn('PRMRR memory type is WB as expected', good)
        self.assertIn('Mcheck marked PRMRR address as valid', good)
        self.assertIn('PRMRR MASK register is locked', good)

    def test_configured_failures(self) -> None:
        cases = [
            ({'base_memtype': 0x0}, 'Unexpected PRMRR memory type (not WB)', STATUS.CONFIGURATION),
            ({'mask_vld': 0}, 'Mcheck marked PRMRR address as invalid', STATUS.CONFIGURATION),
            ({'locked': False}, 'PRMRR MASK register is not locked', STATUS.LOCKS),
            ({'check_uncore_vals': True, 'uncore_mask_vld': 0}, 'Mcheck marked uncore PRMRR address as invalid', STATUS.CONFIGURATION),
            ({'check_uncore_vals': True, 'uncore_mask_lock': 0}, 'PMRR uncore MASK register is not locked', STATUS.LOCKS),
        ]
        for overrides, message, status in cases:
            with self.subTest(message=message):
                module = self._run(base=0x80000000, mask=0xFF000000, **overrides)
                self.assertEqual(module.res, ModuleResult.FAILED)
                self.assertIn(message, _msgs(module.logger.log_bad))
                self.assertIn(status.value[1], module.result._message)

    def test_invalid_mask_with_sgx_disabled_warns(self) -> None:
        module = self._run(bios_enabled=False, base=0x80000000, mask=0xFF000000, mask_vld=0)
        self.assertEqual(module.res, ModuleResult.WARNING)
        module.logger.log_warning.assert_called_once()

    def test_uncore_valid_and_locked(self) -> None:
        module = self._run(base=0x80000000, mask=0xFF000000, check_uncore_vals=True)
        good = _msgs(module.logger.log_good)
        self.assertIn('Mcheck marked uncore PRMRR address as valid', good)
        self.assertIn('PMRR uncore MASK register is locked', good)


class FakePrmrrReg:
    def __init__(self, value=0, fields=None):
        self.value = value
        self.fields = fields or {}

    def __bool__(self) -> bool:
        return True

    def read(self):
        return self.value

    def read_field(self, name, preserve=False):
        return self.fields[name]

    def get_field(self, name, preserve=False):
        return self.fields[name]


class TestSgxPrmrrScan(unittest.TestCase):
    def _prmrr(self, per_thread, uncore=False):
        cs = MagicMock()
        cs.hals.msr.get_cpu_thread_count.return_value = len(per_thread)
        cs.register.is_defined.return_value = uncore

        def get_instance(name, tid):
            cfg = per_thread[tid]
            if cfg is None:
                return NullRegister(name, tid)
            regs = {
                'PRMRR_VALID_CONFIG': FakePrmrrReg(cfg.get('valid', BIT0)),
                'PRMRR_PHYBASE': FakePrmrrReg(fields={'PRMRR_BASE_ADDRESS_FIELDS': cfg.get('base', 0x800), 'PRMRR_MEMTYPE': 6}),
                'PRMRR_MASK': FakePrmrrReg(fields={'PRMRR_MASK_BITS': 0xFF0, 'PRMRR_VLD': 1, 'PRMRR_LOCK': cfg.get('lock', 1)}),
                'PRMRR_UNCORE_PHYBASE': FakePrmrrReg(fields={'PRMRR_BASE_ADDRESS_FIELDS': 0x900}),
                'PRMRR_UNCORE_MASK': FakePrmrrReg(fields={'PRMRR_MASK_BITS': 0xFF0, 'PRMRR_VLD': 1, 'PRMRR_LOCK': 1}),
            }
            return regs[name]

        cs.register.get_instance_by_name.side_effect = get_instance
        logger = Mock()
        logger.VERBOSE = False
        with patch('chipsec.modules.common.sgx_check.SGX_Check_Sidekick'):
            prmrr = sgx_check.PRMRR(logger, cs)
        prmrr._check_prmrr()
        return prmrr, logger

    def test_uniform_and_locked(self) -> None:
        prmrr, _ = self._prmrr([{}, {}])
        self.assertTrue(prmrr.uniform)
        self.assertTrue(prmrr.locked)
        self.assertEqual((prmrr.valid_config, prmrr.base, prmrr.mask, prmrr.base_memtype), (BIT0, 0x800, 0xFF0, 6))

    def test_mismatch_and_unlocked(self) -> None:
        prmrr, _ = self._prmrr([{}, {'base': 0x1000, 'lock': 0}])
        self.assertFalse(prmrr.uniform)
        self.assertFalse(prmrr.locked)

    def test_uncore_values(self) -> None:
        prmrr, _ = self._prmrr([{}], uncore=True)
        self.assertTrue(prmrr.check_uncore_vals)
        self.assertEqual((prmrr.uncore_base, prmrr.uncore_mask, prmrr.uncore_mask_vld), (0x900, 0xFF0, 1))

    def test_undefined_registers_are_skipped(self) -> None:
        prmrr, _ = self._prmrr([None])
        self.assertTrue(prmrr.uniform)
        self.assertEqual(prmrr.base, 0)


if __name__ == '__main__':
    unittest.main()
