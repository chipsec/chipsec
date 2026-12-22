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
from unittest.mock import MagicMock, patch

from chipsec.cfg.parsers.controls import CONTROLHelper
from chipsec.library.exceptions import ControlError


def make_cfg(**overrides):
    cfg = {'name': 'BiosLockEnable', 'field': 'BLE', 'register': 'BC'}
    cfg.update(overrides)
    return cfg


class FieldReg:
    """Register stub that stores field values like hardware would."""

    def __init__(self, name='BC', instance=0, value=0, enabled=True):
        self.name = name
        self.instance = instance
        self.fields = {'BLE': value}
        self.enabled = enabled

    def read_field(self, field):
        return self.fields[field]

    def write_field(self, field, value):
        self.fields[field] = value

    def is_enabled(self):
        return self.enabled


class StuckReg(FieldReg):
    """Register whose writes are silently dropped (e.g. a locked bit)."""

    def write_field(self, field, value):
        pass


class BareReg:
    name = 'BARE'
    instance = 7


def make_control(reg=None, **cfg):
    with patch('chipsec.cfg.parsers.controls.logger'):
        return CONTROLHelper(make_cfg(**cfg), reg if reg is not None else FieldReg())


class TestControlInit(unittest.TestCase):
    def test_missing_required_fields_raise(self):
        for key in ('name', 'field'):
            cfg = make_cfg()
            del cfg[key]
            with self.subTest(key=key), self.assertRaises(ControlError):
                CONTROLHelper(cfg, FieldReg())

    def test_non_dict_config_raises(self):
        with self.assertRaises(ControlError):
            CONTROLHelper(['name', 'field'], FieldReg())

    def test_default_description(self):
        self.assertEqual(make_control().desc, 'Control BiosLockEnable')

    def test_instance_uses_register_get_instance(self):
        reg = MagicMock()
        reg.get_instance.return_value = 2
        self.assertEqual(make_control(reg).get_instance(), 2)

    def test_instance_falls_back_to_attribute(self):
        self.assertEqual(make_control(BareReg()).get_instance(), 7)


class TestControlReadWrite(unittest.TestCase):
    def test_read_returns_and_caches_field(self):
        control = make_control(FieldReg(value=1))
        self.assertIsNone(control.get_current_value())
        self.assertEqual(control.read(), 1)
        self.assertEqual(control.get_current_value(), 1)

    def test_write_updates_register_and_cache(self):
        reg = FieldReg()
        control = make_control(reg)
        control.write(1)
        self.assertEqual(reg.fields['BLE'], 1)
        self.assertEqual(control.get_current_value(), 1)

    def test_read_failure_raises_control_error(self):
        reg = MagicMock()
        reg.read_field.side_effect = RuntimeError('bus error')
        control = make_control(reg)
        with self.assertRaises(ControlError):
            control.read()
        control.logger.log_error.assert_called_once()

    def test_register_without_field_access_raises(self):
        control = make_control(BareReg())
        with self.assertRaises(ControlError):
            control.read()
        with self.assertRaises(ControlError):
            control.write(1)

    def test_write_rejects_non_int(self):
        reg = FieldReg()
        control = make_control(reg)
        with self.assertRaises(ControlError):
            control.write('1')
        self.assertEqual(reg.fields['BLE'], 0)
        self.assertIsNone(control.get_current_value())


class TestControlState(unittest.TestCase):
    def test_is_set_requires_read(self):
        control = make_control(FieldReg(value=1))
        with self.assertRaises(ControlError):
            control.is_set()
        control.read()
        self.assertTrue(control.is_set())

    def test_is_set_false_for_zero(self):
        control = make_control(FieldReg(value=0))
        control.read()
        self.assertFalse(control.is_set())

    def test_toggle_flips_value(self):
        reg = FieldReg(value=1)
        control = make_control(reg)
        self.assertEqual(control.toggle(), 0)
        self.assertEqual(reg.fields['BLE'], 0)
        self.assertEqual(control.toggle(), 1)

    def test_reset_without_default_raises(self):
        with self.assertRaises(ControlError):
            make_control().reset_to_default()

    def test_is_enabled_follows_register(self):
        self.assertTrue(make_control(FieldReg(enabled=True)).is_enabled())
        self.assertFalse(make_control(FieldReg(enabled=False)).is_enabled())
        self.assertFalse(make_control(BareReg()).is_enabled())


class TestControlValidation(unittest.TestCase):
    def test_read_and_validate_match(self):
        self.assertEqual(make_control(FieldReg(value=1)).read_and_validate(1), 1)

    def test_read_and_validate_without_expectation(self):
        self.assertEqual(make_control(FieldReg(value=0)).read_and_validate(), 0)

    def test_read_and_validate_mismatch_raises(self):
        control = make_control(FieldReg(value=0))
        with self.assertRaises(ControlError):
            control.read_and_validate(1)
        control.logger.log_warning.assert_called_once()

    def test_safe_write_verifies_readback(self):
        reg = FieldReg()
        self.assertTrue(make_control(reg).safe_write(1))
        self.assertEqual(reg.fields['BLE'], 1)

    def test_safe_write_detects_dropped_write(self):
        with self.assertRaises(ControlError):
            make_control(StuckReg(value=0)).safe_write(1)

    def test_safe_write_without_verify_skips_readback(self):
        self.assertTrue(make_control(StuckReg(value=0)).safe_write(1, verify=False))


class TestControlIdentity(unittest.TestCase):
    def test_register_name_prefers_config(self):
        self.assertEqual(make_control(FieldReg(name='OTHER')).get_register_name(), 'BC')

    def test_register_name_falls_back_to_register(self):
        cfg = make_cfg()
        del cfg['register']
        with patch('chipsec.cfg.parsers.controls.logger'):
            control = CONTROLHelper(cfg, FieldReg(name='SPI_BC'))
        self.assertEqual(control.get_register_name(), 'SPI_BC')

    def test_equal_controls_hash_equal(self):
        a = make_control(FieldReg(instance=1))
        b = make_control(FieldReg(instance=1))
        self.assertEqual(a, b)
        self.assertEqual(len({a, b}), 1)

    def test_different_instance_not_equal(self):
        self.assertNotEqual(make_control(FieldReg(instance=0)), make_control(FieldReg(instance=1)))

    def test_not_equal_to_other_types(self):
        self.assertNotEqual(make_control(), 'BiosLockEnable')

    def test_string_forms_include_identity(self):
        control = make_control(FieldReg(value=1))
        control.read()
        self.assertIn('Control: BiosLockEnable', str(control))
        self.assertIn('Value: 1', str(control))
        self.assertEqual(repr(control), 'CONTROLHelper(name="BiosLockEnable", field="BLE", value=1, register="BC")')
        control.print()
        control.logger.log.assert_called_once_with(str(control))


if __name__ == '__main__':
    unittest.main()
