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
from unittest.mock import Mock, patch

from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.library.uefi.common import StatusCode
from chipsec.library.uefi.variables import (EFI_VARIABLE_NON_VOLATILE as NV, EFI_VARIABLE_BOOTSERVICE_ACCESS as BS,
                                            EFI_VARIABLE_RUNTIME_ACCESS as RT, EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS as AW,
                                            EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS as TA)
from chipsec.modules.common.uefi.access_uefispec import access_uefispec

GUID = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C'
VENDOR_GUID = '12345678-1234-1234-1234-123456789ABC'
MODULE = 'chipsec.modules.common.uefi.access_uefispec'


def make_module(is_efi=True):
    cs = Mock()
    cs.using_return_codes = False
    cs.os_helper.is_efi.return_value = is_efi

    def fake_base_init(self):
        self.cs = cs
        self.logger = Mock()

    with patch(f'{MODULE}.BaseModule.__init__', fake_base_init), patch(f'{MODULE}.UEFI'):
        module = access_uefispec()
    module.result = ReturnCode(cs)
    module._uefi = Mock()
    return module


def var(data, attrs, guid=GUID):
    return (0, None, None, data, guid, attrs)


def status_set(module, status):
    return bool(module.result._result & status.value[0])


class FakeVarStore:
    """set/get_EFI_variable backed by a dict; `writable` controls whether writes stick."""

    def __init__(self, values, writable=(), restorable=True):
        self.values = dict(values)
        self.writable = set(writable)
        self.restorable = restorable
        self.writes = []

    def set_EFI_variable(self, name, guid, data, size, attrs):
        self.writes.append((name, data, size, attrs))
        restoring = len([w for w in self.writes if w[0] == name]) > 1
        if name in self.writable and (self.restorable or not restoring):
            self.values[name] = data
            return StatusCode.EFI_SUCCESS
        return StatusCode.EFI_WRITE_PROTECTED

    def get_EFI_variable(self, name, guid):
        return self.values[name]


class TestCanModify(unittest.TestCase):
    def test_protected_variable_not_modified(self):
        module = make_module()
        store = FakeVarStore({'SecureBoot': b'\x01'})
        module._uefi = store
        self.assertFalse(module.can_modify('SecureBoot', GUID, b'\x01', BS | RT))
        self.assertEqual(store.writes, [('SecureBoot', b'Z', 1, BS | RT)])

    def test_pattern_is_bytes_and_differs_from_original(self):
        module = make_module()
        store = FakeVarStore({'Timeout': b'ZZ'})
        module._uefi = store
        module.can_modify('Timeout', GUID, b'ZZ', NV | BS | RT)
        self.assertEqual(store.writes[0][1], b'AA')

    def test_writable_variable_detected_and_restored(self):
        module = make_module()
        store = FakeVarStore({'SetupMode': b'\x00'}, writable={'SetupMode'})
        module._uefi = store
        self.assertTrue(module.can_modify('SetupMode', GUID, b'\x00', BS | RT))
        self.assertEqual(store.values['SetupMode'], b'\x00')
        self.assertEqual(store.writes[-1][1:3], (b'\x00', 1))
        module.logger.log_bad.assert_called_once()

    def test_failed_restore_is_reported(self):
        module = make_module()
        store = FakeVarStore({'SetupMode': b'\x00'}, writable={'SetupMode'}, restorable=False)
        module._uefi = store
        self.assertTrue(module.can_modify('SetupMode', GUID, b'\x00', BS | RT))
        self.assertIn('RECOVERY FAILED', module.logger.log_bad.call_args_list[-1][0][0])

    def test_diff_var(self):
        module = make_module()
        self.assertFalse(module.diff_var(b'\x01\x02', b'\x01\x02'))
        self.assertTrue(module.diff_var(b'\x01\x02', b'\x01\x03'))
        self.assertTrue(module.diff_var(None, b'\x01'))
        self.assertFalse(module.diff_var(None, None))


class TestCheckVarsAttributes(unittest.TestCase):
    def check(self, variables, do_modify=False, attribute=None, store=None):
        module = make_module()
        module._uefi = store or Mock()
        module._uefi.list_EFI_variables = Mock(return_value=variables)
        return module, module.check_vars(do_modify, attribute)

    def test_enumeration_failure_is_warning(self):
        module, res = self.check(None)
        self.assertEqual(res, ModuleResult.WARNING)
        self.assertTrue(status_set(module, ReturnCode.status.VERIFY))

    def test_spec_attributes_pass(self):
        _, res = self.check({'SecureBoot': [var(b'\x01', BS | RT)], 'BootOrder': [var(b'\x00\x00', NV | BS | RT)],
                             'PK': [var(b'', NV | BS | RT | TA)]})
        self.assertEqual(res, ModuleResult.PASSED)

    def test_non_spec_variable_ignored(self):
        _, res = self.check({'OemSetup': [var(b'\x00', NV | BS | RT | AW)]})
        self.assertEqual(res, ModuleResult.PASSED)

    def test_extra_access_attribute_fails(self):
        module, res = self.check({'SecureBoot': [var(b'\x01', NV | BS | RT)]})
        self.assertEqual(res, ModuleResult.FAILED)
        self.assertTrue(status_set(module, ReturnCode.status.VERIFY))

    def test_extra_authentication_attribute_only_warns(self):
        _, res = self.check({'KEK': [var(b'', NV | BS | RT | TA | AW)]})
        self.assertEqual(res, ModuleResult.WARNING)

    def test_missing_attribute_warns(self):
        _, res = self.check({'PK': [var(b'', NV | BS | RT)]})
        self.assertEqual(res, ModuleResult.WARNING)

    def test_failure_not_downgraded_by_later_warning(self):
        _, res = self.check({'SecureBoot': [var(b'\x01', NV | BS | RT)], 'PK': [var(b'', NV | BS | RT)]})
        self.assertEqual(res, ModuleResult.FAILED)

    def test_crypto_indications_variables_checked(self):
        for name in ('CryptoIndicationsSupported', 'CryptoIndicationsActivated'):
            with self.subTest(name=name):
                _, res = self.check({name: [var(b'\x00', NV | BS | RT)]})
                self.assertEqual(res, ModuleResult.FAILED)

    def test_empty_entry_skipped(self):
        _, res = self.check({'SecureBoot': None, 'BootOrder': [var(b'\x00\x00', NV | BS | RT)]})
        self.assertEqual(res, ModuleResult.PASSED)

    def test_numbered_variables_checked(self):
        for name in ('Boot0003', 'Boot00a1', 'Driver1000', 'Key0002', 'SysPrep0005'):
            with self.subTest(name=name):
                _, res = self.check({name: [var(b'', NV | BS | RT | AW)]})
                self.assertEqual(res, ModuleResult.WARNING)
                _, res = self.check({name: [var(b'', NV | BS | RT)]})
                self.assertEqual(res, ModuleResult.PASSED)

    def test_platform_recovery_attributes(self):
        _, res = self.check({'PlatformRecovery0000': [var(b'', NV | BS | RT)]})
        self.assertEqual(res, ModuleResult.FAILED)

    def test_dbr_default_attributes(self):
        _, res = self.check({'dbrDefault': [var(b'', NV | BS | RT)]})
        self.assertEqual(res, ModuleResult.FAILED)

    def test_numbered_pattern_requires_global_guid_and_four_hex_digits(self):
        for name, guid in (('Boot0003', VENDOR_GUID), ('Boot00031', GUID), ('BootABCG', GUID), ('XBoot0001', GUID)):
            with self.subTest(name=name, guid=guid):
                _, res = self.check({name: [var(b'', NV | BS | RT | AW, guid)]})
                self.assertEqual(res, ModuleResult.PASSED)


class TestCheckVarsModify(unittest.TestCase):
    def check(self, variables, writable, attribute=None, is_efi=True):
        module = make_module(is_efi)
        store = FakeVarStore({name: entries[0][3] for name, entries in variables.items()}, writable)
        store.list_EFI_variables = Mock(return_value=variables)
        module._uefi = store
        return module, store, module.check_vars(True, attribute)

    def test_writable_read_only_variable_fails(self):
        module, _, res = self.check({'SecureBoot': [var(b'\x01', BS | RT)]}, writable={'SecureBoot'})
        self.assertEqual(res, ModuleResult.FAILED)
        self.assertTrue(status_set(module, ReturnCode.status.POTENTIALLY_VULNERABLE))

    def test_protected_read_only_variable_passes(self):
        _, _, res = self.check({'SecureBoot': [var(b'\x01', BS | RT)]}, writable=())
        self.assertEqual(res, ModuleResult.PASSED)

    def test_writable_read_write_variable_only_reported(self):
        module, _, res = self.check({'BootOrder': [var(b'\x00\x00', NV | BS | RT)]}, writable={'BootOrder'})
        self.assertEqual(res, ModuleResult.PASSED)
        module.logger.log_unknown.assert_called_once()

    def test_attribute_override_used_for_writes(self):
        _, store, _ = self.check({'BootOrder': [var(b'\x00\x00', NV | BS | RT)]}, writable=(), attribute=BS)
        self.assertEqual(store.writes[0][3], BS)

    def test_os_indications_supported_read_only_outside_efi_shell(self):
        variables = {'OsIndicationsSupported': [var(b'\x00', BS | RT)]}
        _, _, res = self.check(variables, writable={'OsIndicationsSupported'}, is_efi=False)
        self.assertEqual(res, ModuleResult.FAILED)
        _, _, res = self.check(variables, writable={'OsIndicationsSupported'}, is_efi=True)
        self.assertEqual(res, ModuleResult.PASSED)

    def test_writable_read_only_numbered_and_default_variables_fail(self):
        for name in ('PlatformRecovery0000', 'dbrDefault'):
            with self.subTest(name=name):
                module, _, res = self.check({name: [var(b'\x01', BS | RT)]}, writable={name})
                self.assertEqual(res, ModuleResult.FAILED)
                self.assertTrue(status_set(module, ReturnCode.status.POTENTIALLY_VULNERABLE))

    def test_vendor_platform_recovery_not_treated_as_read_only(self):
        variables = {'PlatformRecovery0000': [var(b'\x01', BS | RT, VENDOR_GUID)]}
        module, _, res = self.check(variables, writable={'PlatformRecovery0000'})
        self.assertEqual(res, ModuleResult.PASSED)
        module.logger.log_unknown.assert_called_once()


class TestRun(unittest.TestCase):
    def test_arguments_parsed(self):
        cases = [([], (False, None)), (['modify'], (True, None)), (['modify', '0x7'], (True, 7))]
        for argv, expected in cases:
            with self.subTest(argv=argv):
                module = make_module()
                module.check_vars = Mock(return_value=ModuleResult.PASSED)
                module.result.getReturnCode = Mock(return_value=ModuleResult.PASSED)
                self.assertEqual(module.run(argv), ModuleResult.PASSED)
                module.check_vars.assert_called_once_with(*expected)


if __name__ == '__main__':
    unittest.main()
