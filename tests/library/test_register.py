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
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chipsec.library.exceptions import CSReadError, RegisterNotFoundError
from chipsec.library.register import (BaseConfigRegisterHelper, NullRegister, ObjList, RegData, Register,
                                      RegisterType)

FIELDS = {
    'LOCK': {'bit': 0, 'size': 1, 'desc': 'Lock'},
    'MODE': {'bit': 4, 'size': 4, 'desc': '', 'default': '0', 'access': 'RW'},
}


class FakeHelper(BaseConfigRegisterHelper):
    """Concrete helper backed by an in-memory value."""

    def __init__(self, cfg_obj, hw_value=0, enabled=True):
        super().__init__(cfg_obj)
        self.size = 4
        self.hw_value = hw_value
        self.enabled = enabled
        self.writes = []

    def is_enabled(self):
        return self.enabled

    def read(self):
        self.value = self.hw_value
        return self.value

    def write(self, value):
        self.writes.append(value)
        self.hw_value = value


def _helper(value=0, instance=None, enabled=True, fields=None, **extra):
    cfg = {'name': 'REG', 'desc': 'Test register', 'FIELDS': dict(fields or FIELDS)}
    if instance is not None:
        cfg['instance'] = instance
    cfg.update(extra)
    return FakeHelper(cfg, value, enabled)


class TestBaseConfigRegisterHelper(unittest.TestCase):
    def test_init_defaults(self) -> None:
        reg = _helper()
        self.assertIsNone(reg.instance)
        self.assertIsNone(reg.default)
        self.assertIsNone(reg.value)
        self.assertEqual(_helper(instance=3, default=0x5).default, 0x5)

    def test_abstract_read_write(self) -> None:
        reg = BaseConfigRegisterHelper({'name': 'R', 'desc': '', 'FIELDS': {}})
        self.assertTrue(reg.is_enabled())
        with self.assertRaises(NotImplementedError):
            reg.read()
        with self.assertRaises(NotImplementedError):
            reg.write(0)

    def test_str_and_print(self) -> None:
        reg = _helper()
        reg.set_value(7)
        self.assertEqual(str(reg), 'REG: 7')
        with patch.object(reg, 'logger') as log:
            reg.print()
        log.log.assert_called_once_with('REG: 7')

    def test_get_field_reads_when_value_missing(self) -> None:
        reg = _helper(value=0x51)
        self.assertEqual(reg.get_field('mode'), 0x5)
        self.assertEqual(reg.get_field('MODE', True), 0x50)
        self.assertEqual(reg.get_instance(), None)

    def test_set_field(self) -> None:
        reg = _helper()
        reg.set_value(0)
        self.assertEqual(reg.set_field('mode', 0xA), 0xA0)
        self.assertEqual(reg.set_field('LOCK', 1), 0xA1)

    def test_has_field_and_has_all_fields(self) -> None:
        reg = _helper()
        self.assertTrue(reg.has_field('lock'))
        self.assertFalse(reg.has_field('OTHER'))
        self.assertTrue(reg.has_all_fields(['LOCK', 'MODE']))
        self.assertFalse(reg.has_all_fields(['LOCK', 'OTHER']))
        self.assertFalse(reg.has_all_fields([]))

    def test_masks(self) -> None:
        reg = _helper()
        self.assertEqual(reg.get_mask(), 0xFFFFFFFF)
        self.assertEqual(reg.get_field_mask('mode'), 0xF)
        self.assertEqual(reg.get_field_mask('MODE', True), 0xF0)

    def test_write_field_reads_when_value_missing(self) -> None:
        reg = _helper(value=0x10)
        reg.write_field('LOCK', 1)
        self.assertEqual(reg.writes, [0x11])

    def test_write_field_with_update_value(self) -> None:
        reg = _helper(value=0x20)
        reg.set_value(0)
        reg.write_field('LOCK', 1, update_value=True)
        self.assertEqual(reg.writes, [0x21])

    def test_read_field(self) -> None:
        reg = _helper(value=0x31)
        self.assertEqual(reg.read_field('LOCK'), 1)
        self.assertEqual(reg.read_field('MODE'), 3)

    def test_register_fields_str(self) -> None:
        reg = _helper()
        reg.set_value(0x31)
        lines = reg._register_fields_str().strip().splitlines()
        self.assertEqual(len(lines), 2)
        self.assertTrue(lines[0].strip().startswith('[00] LOCK'))
        self.assertTrue(lines[0].strip().endswith('= 1 << Lock'))
        self.assertTrue(lines[1].strip().startswith('[04] MODE'))
        self.assertTrue(lines[1].strip().endswith('= 3'))
        verbose = reg._register_fields_str(verbose=True)
        self.assertIn('(access: RW)(default: 0)', verbose)

    def test_register_fields_str_without_value_or_fields(self) -> None:
        self.assertEqual(_helper()._register_fields_str(), '')
        self.assertEqual(_helper(FIELDS={})._register_fields_str(), '')


class TestObjList(unittest.TestCase):
    def test_read_skips_read_errors(self) -> None:
        bad = Mock()
        bad.read.side_effect = CSReadError('boom')
        self.assertEqual(ObjList([_helper(1), bad, _helper(2)]).read(), [1, 2])

    def test_read_and_print_variants(self) -> None:
        regs = ObjList([_helper(1)])
        with patch('chipsec.library.register.logger') as log:
            log.return_value.VERBOSE = False
            log.return_value.HAL = False
            self.assertEqual(regs.read_and_print(), [1])
            self.assertEqual(log.return_value.log.call_count, 1)
            regs.read_and_verbose_print()
            regs.read_and_hal_print()
            self.assertEqual(log.return_value.log.call_count, 1)
            log.return_value.VERBOSE = True
            log.return_value.HAL = True
            regs.read_and_verbose_print()
            regs.read_and_hal_print()
            self.assertEqual(log.return_value.log.call_count, 3)

    def test_field_accessors(self) -> None:
        regs = ObjList([_helper(0x11), _helper(0x20)])
        self.assertEqual(regs.read_field('LOCK'), [1, 0])
        self.assertEqual(regs.get_field('MODE'), [1, 2])

    def test_write_and_write_field(self) -> None:
        a, b = _helper(0), _helper(0x10)
        regs = ObjList([a, b])
        regs.write(0x5)
        self.assertEqual((a.writes, b.writes), ([0x5], [0x5]))
        regs.write_field('MODE', 2)
        self.assertEqual((a.writes[-1], b.writes[-1]), (0x25, 0x25))

    def test_write_on_empty_list_warns(self) -> None:
        with patch('chipsec.library.register.logger') as log:
            ObjList().write(1)
            ObjList().write_field('LOCK', 1)
        self.assertEqual(log.return_value.log_warning.call_count, 2)

    def test_value_comparisons(self) -> None:
        a, b = _helper(), _helper()
        a.set_value(0x1F)
        b.set_value(0x2F)
        regs = ObjList([a, b])
        self.assertFalse(regs.is_all_value(0x1F))
        self.assertTrue(regs.is_all_value(0xF, 0xF))
        self.assertTrue(regs.is_any_value(0x2F))
        self.assertFalse(regs.is_any_value(0x3F))
        self.assertTrue(regs.is_any_value(0x10, 0xF0))
        self.assertFalse(ObjList().is_all_value(0))

    def test_field_value_comparisons(self) -> None:
        a, b = _helper(), _helper()
        a.set_value(0x11)
        b.set_value(0x21)
        regs = ObjList([a, b])
        self.assertEqual(regs.get_field_value_if_equivalent('LOCK'), 1)
        self.assertIsNone(regs.get_field_value_if_equivalent('MODE'))
        self.assertIsNone(ObjList().get_field_value_if_equivalent('LOCK'))
        self.assertTrue(regs.is_all_field_value(1, 'LOCK'))
        self.assertFalse(regs.is_all_field_value(1, 'MODE'))
        self.assertTrue(regs.is_any_field_value(2, 'MODE'))
        self.assertFalse(ObjList().is_all_field_value(1, 'LOCK'))

    def test_filters(self) -> None:
        a = _helper(instance=0)
        b = _helper(instance=1, enabled=False, fields={'LOCK': FIELDS['LOCK']})
        regs = ObjList([a, b])
        self.assertIs(regs.filter_by_instance(None), regs)
        self.assertEqual(regs.filter_by_instance(1), [b])
        self.assertEqual(regs.filter_with_field('MODE'), [a])
        self.assertEqual(regs.filter_with_fields(['LOCK', 'MODE']), [a])
        self.assertEqual(regs.filter_enabled(), [a])
        self.assertTrue(regs.all_has_field('LOCK'))
        self.assertFalse(regs.all_has_field('MODE'))
        self.assertFalse(ObjList().all_has_field('LOCK'))


class TestRegDataAndNullRegister(unittest.TestCase):
    def test_regdata(self) -> None:
        data = RegData(5, 2)
        self.assertEqual((data.value, data.instance), (5, 2))

    def test_null_register(self) -> None:
        reg = NullRegister('MISSING', 3)
        self.assertFalse(reg)
        self.assertEqual(reg.get_instance(), 3)
        self.assertFalse(reg.has_field('ANY'))
        with patch('chipsec.library.register.logger') as log:
            self.assertEqual(reg.read(), 0)
            reg.write(0x10)
            self.assertEqual(reg.get_field('f'), 0)
            self.assertEqual(reg.read_field('f'), 0)
        self.assertEqual(log.return_value.log_warning.call_count, 4)


class BrokenFields:
    @property
    def fields(self):
        raise KeyError('fields')


class FakePlatformNode:
    def __init__(self, children=(), matches=()):
        self._children = list(children)
        self._matches = list(matches)

    def get_next_levels(self, _):
        return self._children

    def get_register_matches(self, name):
        return [m for m in self._matches if m.name == name]


class TestRegister(unittest.TestCase):
    def setUp(self) -> None:
        self.cs = Mock()
        self.register = Register(self.cs)

    def test_is_defined(self) -> None:
        self.cs.Cfg.get_reglist.return_value = ObjList([_helper()])
        self.assertTrue(self.register.is_defined('REG'))
        self.cs.Cfg.get_reglist.return_value = ObjList()
        self.assertFalse(self.register.is_defined('REG'))
        self.cs.Cfg.get_reglist.side_effect = RegisterNotFoundError('x')
        self.assertFalse(self.register.is_defined('REG'))

    def _set_def(self, reg_def) -> None:
        self.cs.Cfg.convert_platform_scope.return_value = ['8086', 'DEV', 'REG']
        self.cs.Cfg.platform.get_register_from_scope.return_value = reg_def

    def test_get_def_pci_from_register_type(self) -> None:
        reg_def = type('Def', (dict,), {'register_type': RegisterType.PCICFG})()
        self._set_def([reg_def])
        self.cs.Cfg.CONFIG_PCI = {'8086': {'DEV': SimpleNamespace(bus=1, dev=2, fun=3)}}
        result = self.register.get_def('8086.DEV.REG')
        self.assertEqual((result['bus'], result['dev'], result['fun']), (1, 2, 3))

    def test_get_def_mm_msgbus_from_get_type(self) -> None:
        reg_def = type('Def', (dict,), {'get_type': lambda self: RegisterType.MM_MSGBUS})()
        self._set_def(reg_def)
        self.cs.Cfg.MM_MSGBUS = {'8086': {'DEV': {'port': 0x56}}}
        self.assertEqual(self.register.get_def('8086.DEV.REG')['port'], 0x56)

    def test_get_def_indirect_from_type_name(self) -> None:
        reg_def = type(RegisterType.IMA, (dict,), {})()
        self._set_def(reg_def)
        self.cs.Cfg.IMA_REGISTERS = {'8086': {'DEV': {'base': '0x10', 'index': 'IDX', 'data': 'DATA'}}}
        self.cs.Cfg.REGISTERS = {'8086': {'DEV': {'IDX': [], 'DATA': []}}}
        result = self.register.get_def('8086.DEV.REG')
        self.assertEqual((result['base'], result['index'], result['data']), ('0x10', 'IDX', 'DATA'))

    def test_get_indirect_def_defaults_and_missing_registers(self) -> None:
        self.cs.Cfg.IMA_REGISTERS = {'8086': {'DEV': {'index': 'IDX', 'data': 'DATA'}}}
        self.cs.Cfg.REGISTERS = {'8086': {'DEV': {}}}
        with patch('chipsec.library.register.logger') as log:
            result = self.register._get_indirect_def({}, '8086', 'DEV')
        self.assertEqual(result, {'base': '0'})
        self.assertEqual(log.return_value.log_error.call_count, 2)

    def test_get_def_other_type_returned_as_is(self) -> None:
        reg_def = {'offset': 4}
        self._set_def(reg_def)
        self.assertIs(self.register.get_def('8086.DEV.REG'), reg_def)

    def test_get_list_by_name_filters_enabled(self) -> None:
        enabled, disabled = _helper(), _helper(enabled=False)
        self.cs.Cfg.get_reglist.return_value = ObjList([enabled, disabled])
        self.assertEqual(self.register.get_list_by_name('REG'), [enabled])

    def test_get_list_by_name_without_scope(self) -> None:
        hit = _helper()
        miss = _helper()
        miss.name = 'OTHER'
        self.cs.Cfg.platform = FakePlatformNode(children=[FakePlatformNode(matches=[hit, miss])], matches=[hit])
        self.assertEqual(self.register.get_list_by_name_without_scope('REG'), [hit, hit])
        self.assertEqual(self.register.get_list_by_name_without_scope('NONE'), [])

    def test_get_list_by_name_without_scope_without_platform(self) -> None:
        self.cs.Cfg.platform = None
        self.assertEqual(self.register.get_list_by_name_without_scope('REG'), [])
        register = Register(SimpleNamespace())
        with patch('chipsec.library.register.logger') as log:
            self.assertEqual(register.get_list_by_name_without_scope('REG'), [])
        log.return_value.log_warning.assert_called_once()

    def test_get_instance_by_name(self) -> None:
        inst0, inst1 = _helper(instance=0), _helper(instance=1)
        self.cs.Cfg.get_reglist.return_value = ObjList([inst0, inst1])
        self.assertIs(self.register.get_instance_by_name('REG', 1), inst1)
        missing = self.register.get_instance_by_name('REG', 5)
        self.assertIsInstance(missing, NullRegister)
        self.assertEqual(missing.get_instance(), 5)

    def test_get_instance_by_name_undefined_register(self) -> None:
        self.cs.Cfg.get_reglist.side_effect = RegisterNotFoundError('x')
        with patch('chipsec.library.register.logger') as log:
            self.assertIsInstance(self.register.get_instance_by_name('REG', 0), NullRegister)
        log.return_value.log_error.assert_called_once()

    def test_has_field_and_has_all_fields(self) -> None:
        self.cs.Cfg.get_reglist.return_value = ObjList([_helper(), _helper()])
        self.assertTrue(self.register.has_field('REG', 'lock'))
        self.assertFalse(self.register.has_field('REG', 'OTHER'))
        self.assertTrue(self.register.has_all_fields('REG', ['LOCK', 'MODE']))
        self.assertFalse(self.register.has_all_fields('REG', ['OTHER', 'LOCK']))
        self.cs.Cfg.get_reglist.return_value = ObjList()
        self.assertFalse(self.register.has_field('REG', 'LOCK'))

    def test_has_field_error_paths(self) -> None:
        self.cs.Cfg.get_reglist.return_value = ObjList([BrokenFields()])
        self.assertFalse(self.register.has_field('REG', 'LOCK'))
        self.cs.Cfg.get_reglist.side_effect = RegisterNotFoundError('x')
        self.assertFalse(self.register.has_field('REG', 'LOCK'))

    def _platform(self) -> SimpleNamespace:
        reg = SimpleNamespace(fields={'LOCK': {}, 'MODE': {}})
        device = SimpleNamespace(registers={'REG': [reg], 'REG2': SimpleNamespace(fields={'EN': {}})})
        return SimpleNamespace(vendors={'8086': SimpleNamespace(devices={'DEV': device, 'NOREGS': SimpleNamespace()})})

    def test_get_match_with_platform(self) -> None:
        self.cs.Cfg.platform = self._platform()
        cases = [
            (('*', '*', '*', '*'), ['8086.DEV.REG.LOCK', '8086.DEV.REG.MODE', '8086.DEV.REG2.EN']),
            (('8086', 'DEV', 'REG', 'MODE'), ['8086.DEV.REG.MODE']),
            (('8086', 'DEV', 'REG', 'NOPE'), []),
            (('8086', 'DEV', 'NOPE', None), []),
            (('8086', 'NOPE', None, None), []),
            (('1022', None, None, None), []),
        ]
        for scope, expected in cases:
            with self.subTest(scope=scope):
                self.cs.Cfg.convert_internal_scope.return_value = scope
                self.assertEqual(self.register.get_match('x'), expected)

    def test_get_match_legacy_registers(self) -> None:
        self.cs.Cfg.platform = None
        self.cs.Cfg.REGISTERS = {'8086': {'DEV': {'REG': [SimpleNamespace(fields={'LOCK': {}, 'MODE': {}})]}}}
        cases = [
            ((None, None, None, None), ['8086.DEV.REG.LOCK', '8086.DEV.REG.MODE']),
            (('8086', 'DEV', 'REG', 'LOCK'), ['8086.DEV.REG.LOCK']),
            (('8086', 'DEV', 'REG', 'NOPE'), []),
            (('8086', 'DEV', 'NOPE', '*'), []),
            (('8086', 'NOPE', '*', '*'), []),
            (('1022', '*', '*', '*'), []),
        ]
        for scope, expected in cases:
            with self.subTest(scope=scope):
                self.cs.Cfg.convert_internal_scope.return_value = scope
                self.assertEqual(self.register.get_match('x'), expected)


if __name__ == '__main__':
    unittest.main()
