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

from chipsec.library.returncode import ModuleResult, ReturnCode
from chipsec.library.uefi.common import StatusCode
from chipsec.library.uefi.variables import EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS, EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS
from chipsec.modules.common.secureboot.variables import variables

GLOBAL_GUID = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C'
DB_GUID = 'D719B2CB-3D3A-4596-A3BC-DAD00E67656F'
NV_BS_RT = 0x7
AUTH = NV_BS_RT | EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS


def _var(data, attrs=AUTH, guid=GLOBAL_GUID):
    return [(0, b'', 0, data, guid, attrs)]


def _vars(secure_boot=1, **overrides):
    sbvars = {
        'SecureBoot': _var(bytes([secure_boot]), 0x6),
        'SetupMode': _var(b'\x00', 0x6),
        'PK': _var(b'PKDATA'),
        'KEK': _var(b'KEKDATA'),
        'db': _var(b'DBDATA', guid=DB_GUID),
        'dbx': _var(b'DBXDATA', guid=DB_GUID),
    }
    for name, value in overrides.items():
        if value is None:
            del sbvars[name]
        else:
            sbvars[name] = value
    return sbvars


def _make_module(sbvars):
    module = variables.__new__(variables)
    module.cs = Mock()
    module.cs.using_return_codes = False
    module.logger = Mock()
    module.result = ReturnCode(module.cs)
    module.result.setStatusBit = Mock(wraps=module.result.setStatusBit)
    module.res = ModuleResult.PASSED
    module._uefi = Mock()
    module._uefi.list_EFI_variables.return_value = sbvars
    return module


def _check(sbvars, do_modify=False):
    module = _make_module(sbvars)
    return module.check_secureboot_variable_attributes(do_modify), module


class TestSecureBootVariableAttributes(unittest.TestCase):

    def test_all_authenticated_passes(self) -> None:
        res, module = _check(_vars())
        self.assertEqual(res, ModuleResult.PASSED)
        module.result.setStatusBit.assert_called_once_with(module.result.status.SUCCESS)

    def test_authenticated_write_access_attribute_accepted(self) -> None:
        res, _ = _check(_vars(PK=_var(b'PK', NV_BS_RT | EFI_VARIABLE_AUTHENTICATED_WRITE_ACCESS)))
        self.assertEqual(res, ModuleResult.PASSED)

    def test_unauthenticated_key_fails_when_enabled(self) -> None:
        for name in ('PK', 'KEK', 'db'):
            with self.subTest(name=name):
                res, module = _check(_vars(**{name: _var(b'X', NV_BS_RT)}))
                self.assertEqual(res, ModuleResult.FAILED)
                module.result.setStatusBit.assert_called_once_with(module.result.status.PROTECTION)

    def test_unauthenticated_dbx_fails_when_enabled(self) -> None:
        res, module = _check(_vars(dbx=_var(b'X', NV_BS_RT, DB_GUID)))
        self.assertEqual(res, ModuleResult.FAILED)
        module.logger.log_bad.assert_any_call(f'Variable {DB_GUID}:dbx is not authenticated')

    def test_unauthenticated_key_warns_when_disabled(self) -> None:
        res, module = _check(_vars(secure_boot=0, PK=_var(b'X', NV_BS_RT)))
        self.assertEqual(res, ModuleResult.WARNING)
        module.result.setStatusBit.assert_called_once_with(module.result.status.FEATURE_DISABLED)

    def test_missing_dbx_is_optional(self) -> None:
        res, module = _check(_vars(dbx=None))
        self.assertEqual(res, ModuleResult.PASSED)
        module.logger.log_important.assert_any_call('Secure Boot variable dbx is not found but is optional')

    def test_missing_required_variable_fails_when_enabled(self) -> None:
        res, module = _check(_vars(KEK=None))
        self.assertEqual(res, ModuleResult.FAILED)
        module.logger.log_bad.assert_any_call('Some required Secure Boot variables are missing')

    def test_no_secure_boot_variables(self) -> None:
        for sbvars in ({}, {'Boot0000': _var(b'x', NV_BS_RT)}):
            with self.subTest(sbvars=sbvars):
                res, module = _check(sbvars)
                self.assertEqual(res, ModuleResult.WARNING)
                module.logger.log_warning.assert_called_once_with('None of required Secure Boot variables found.')
                module.result.setStatusBit.assert_called_once_with(module.result.status.VERIFY)

    def test_duplicate_variable_fails(self) -> None:
        res, module = _check(_vars(PK=_var(b'A') + _var(b'B')))
        self.assertEqual(res, ModuleResult.FAILED)
        module.result.setStatusBit.assert_called_once_with(module.result.status.VERIFY)

    def test_enumeration_failure(self) -> None:
        res, module = _check(None)
        self.assertEqual(res, ModuleResult.WARNING)
        module.result.setStatusBit.assert_called_once_with(module.result.status.CONFIGURATION)


class TestSecureBootVariableModify(unittest.TestCase):

    def _module(self, writable, status=StatusCode.EFI_SUCCESS):
        module = _make_module(_vars())
        store = {}

        def set_var(name, guid, data):
            if writable:
                store[name] = data
            return status

        module._uefi.set_EFI_variable.side_effect = set_var
        module._uefi.get_EFI_variable.side_effect = lambda name, guid: store.get(name, _vars()[name][0][3])
        return module

    def test_write_protected_variables_pass(self) -> None:
        module = self._module(writable=False, status=StatusCode.EFI_WRITE_PROTECTED)
        self.assertEqual(module.check_secureboot_variable_attributes(True), ModuleResult.PASSED)
        self.assertEqual(module._uefi.set_EFI_variable.call_count, 6)

    def test_writable_variables_fail_and_are_restored(self) -> None:
        module = self._module(writable=True)
        self.assertEqual(module.check_secureboot_variable_attributes(True), ModuleResult.FAILED)
        module.logger.log_bad.assert_any_call('Some Secure Boot variables can be modified')
        restored = [c[0] for c in module._uefi.set_EFI_variable.call_args_list if c[0][2] == _vars()[c[0][0]][0][3]]
        self.assertEqual(len(restored), 6)

    def test_missing_status_does_not_crash(self) -> None:
        module = self._module(writable=False, status=None)
        self.assertEqual(module.check_secureboot_variable_attributes(True), ModuleResult.PASSED)
        module.logger.log.assert_any_call('    < Modification of PK returned no status')

    def test_can_modify_without_data(self) -> None:
        module = _make_module(_vars())
        self.assertFalse(module.can_modify('PK', GLOBAL_GUID, None))
        self.assertFalse(module.can_modify('PK', None, b'x'))
        module._uefi.set_EFI_variable.assert_not_called()

    def test_run_parses_modify_option(self) -> None:
        for argv, expected in (([], False), (['modify'], True), (['other'], False)):
            with self.subTest(argv=argv):
                module = _make_module(_vars())
                module.check_secureboot_variable_attributes = Mock(return_value=ModuleResult.PASSED)
                self.assertEqual(module.run(argv), ModuleResult.PASSED)
                module.check_secureboot_variable_attributes.assert_called_once_with(expected)


if __name__ == '__main__':
    unittest.main()
