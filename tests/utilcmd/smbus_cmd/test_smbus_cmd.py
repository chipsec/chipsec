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
from unittest.mock import Mock, call, patch

from chipsec.command import toLoad
from chipsec.utilcmd.smbus_cmd import SMBusCommand


def _make_cmd(args: str) -> SMBusCommand:
    cmd = SMBusCommand(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    cmd.logger.VERBOSE = False
    cmd._smbus = Mock()
    return cmd


class TestSmbusCommandSetup(unittest.TestCase):
    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('scan').requirements(), toLoad.All)

    def test_configure_selects_hal(self) -> None:
        cmd = _make_cmd('scan --i2c')
        self.assertTrue(cmd.configure())
        self.assertIs(cmd._smbus, cmd.cs.hals.smbus)
        cmd._smbus.set_i2c_mode.assert_called_once_with(True)
        cmd._smbus.enable.assert_called_once()

        cmd = _make_cmd('scan --mmio')
        cmd.configure()
        self.assertIs(cmd._smbus, cmd.cs.hals.smbusmmio)
        cmd._smbus.set_i2c_mode.assert_called_once_with(False)

    def test_run_stops_when_unsupported(self) -> None:
        cmd = _make_cmd('read 0x50 0 1')
        cmd.cs.hals.smbus.is_SMBus_supported.return_value = False
        cmd.func = Mock()
        cmd.run()
        cmd.func.assert_not_called()

    def test_run_logs_list_result(self) -> None:
        cmd = _make_cmd('read 0xA0 0 1 --addr8b')
        cmd.logger.VERBOSE = True
        cmd.func = Mock(return_value=[0x1, 0xAB])
        cmd.run()
        self.assertEqual(cmd.dev_addr, 0x50)
        cmd.cs.hals.smbus.display_SMBus_info.assert_called_once()
        cmd.logger.log.assert_called_once_with('"read" command result: [ 0x01 0xAB ]')

    def test_run_logs_bool_result(self) -> None:
        for result, method in ((True, 'log_good'), (False, 'log_bad')):
            with self.subTest(result=result):
                cmd = _make_cmd('write 0x50 0 1 1')
                cmd.func = Mock(return_value=result)
                cmd.run()
                getattr(cmd.logger, method).assert_called_once_with('command "write" ' + ('succeeded' if result else 'failed'))


class TestSmbusCommandRead(unittest.TestCase):
    def test_read_range_uses_word_then_bytes(self) -> None:
        cmd = _make_cmd('read 0x50 0x10 4')
        cmd._smbus.read_word.return_value = [0x1, 0x2]
        cmd._smbus.read_byte.side_effect = [[0x3], [0x4]]
        self.assertEqual(cmd.func(), [1, 2, 3, 4])
        cmd._smbus.read_word.assert_called_once_with(0x50, 0x10)
        self.assertEqual(cmd._smbus.read_byte.call_args_list, [call(0x50, 0x12), call(0x50, 0x13)])

    def test_read_range_falls_back_from_block(self) -> None:
        cmd = _make_cmd('read 0x50 0 0x21')
        cmd._smbus.read_block.return_value = False
        cmd._smbus.read_word.return_value = False
        cmd._smbus.read_byte.return_value = [0xFF]
        self.assertEqual(cmd.func(), [0xFF] * 0x21)
        cmd._smbus.read_block.assert_called_once()
        cmd._smbus.read_word.assert_called_once()

    def test_read_range_uses_block(self) -> None:
        cmd = _make_cmd('read 0x50 0 0x23')
        cmd._smbus.read_block.return_value = list(range(32))
        cmd._smbus.read_word.return_value = [0xA, 0xB]
        cmd._smbus.read_byte.return_value = [0xC]
        self.assertEqual(cmd.func(), list(range(32)) + [0xA, 0xB, 0xC])

    def test_read_failure_returns_false(self) -> None:
        cmd = _make_cmd('read 0x50 0 1')
        cmd._smbus.read_byte.return_value = False
        self.assertFalse(cmd.func())

    def test_read_verbose_prints_buffer(self) -> None:
        cmd = _make_cmd('read 0x50 0 1')
        cmd.logger.VERBOSE = True
        cmd._smbus.read_byte.return_value = [0x41]
        with patch('chipsec.utilcmd.smbus_cmd.print_buffer') as printer:
            self.assertEqual(cmd.func(), [0x41])
        printer.assert_called_once_with(['A'])

    def test_read_onsemi(self) -> None:
        cmd = _make_cmd('read 0x50 0x5 1 --OnSemi')
        cmd._smbus.process_call.return_value = [0x1, 0x2]
        self.assertEqual(cmd.func(), [0x1, 0x2])
        cmd._smbus.process_call.assert_called_once_with(0x50, 0x00, 0x5, 0x01)

    def test_readblock(self) -> None:
        cmd = _make_cmd('readblock 0x50 0x0')
        cmd.logger.VERBOSE = True
        cmd._smbus.read_block.return_value = [0x41, 0x42]
        with patch('chipsec.utilcmd.smbus_cmd.print_buffer'):
            self.assertEqual(cmd.func(), [0x41, 0x42])
        cmd._smbus.read_block.return_value = [0x41, None]
        self.assertFalse(cmd.func())

    def test_readblock_returns_false_when_device_absent(self) -> None:
        cmd = _make_cmd('readblock 0x50 0x0')
        cmd._smbus.read_block.return_value = False
        self.assertFalse(cmd.func())

    def test_read_onsemi_returns_false_when_device_absent(self) -> None:
        cmd = _make_cmd('read 0x50 0x5 1 --OnSemi')
        cmd._smbus.process_call.return_value = False
        self.assertFalse(cmd.func())

    def test_dump_dev_default_range(self) -> None:
        cmd = _make_cmd('dump 0x50')
        self.assertEqual((cmd.r_min, cmd.r_max), (0x00, 0xFF))

    def test_dump_dev(self) -> None:
        cmd = _make_cmd('dump 0x50 0 4')
        cmd._smbus.read_word.return_value = [0x1, 0x2]
        cmd._smbus.read_byte.return_value = False
        with patch('chipsec.utilcmd.smbus_cmd.pretty_print_hex_buffer') as printer:
            self.assertTrue(cmd.func())
        printer.assert_called_once_with(bytearray([0x1, 0x2, 0x0, 0x0]))


class TestSmbusCommandWrite(unittest.TestCase):
    def test_write_single_byte_terminates(self) -> None:
        cmd = _make_cmd('write 0x50 0x10 0x1AB 1')
        cmd._smbus.write_byte.side_effect = [True, RuntimeError('write loop did not terminate')]
        self.assertTrue(cmd.func())
        cmd._smbus.write_byte.assert_called_once_with(0x50, 0x10, 0xAB)
        cmd._smbus.write_word.assert_not_called()

    def test_write_two_bytes_uses_word(self) -> None:
        cmd = _make_cmd('write 0x50 0x10 0x1234 2')
        cmd._smbus.write_word.return_value = True
        self.assertTrue(cmd.func())
        cmd._smbus.write_word.assert_called_once_with(0x50, 0x10, 0x12, 0x34)
        cmd._smbus.write_byte.assert_not_called()

    def test_write_words(self) -> None:
        cmd = _make_cmd('write 0x50 0x10 0x11223344 4')
        cmd._smbus.write_word.return_value = True
        self.assertTrue(cmd.func())
        self.assertEqual(cmd._smbus.write_word.call_args_list, [call(0x50, 0x10, 0x33, 0x44), call(0x50, 0x12, 0x11, 0x22)])
        cmd._smbus.write_byte.assert_not_called()

    def test_write_odd_size_ends_with_byte(self) -> None:
        cmd = _make_cmd('write 0x50 0x10 0x112233 3')
        cmd._smbus.write_word.return_value = True
        cmd._smbus.write_byte.side_effect = [True, RuntimeError('write loop did not terminate')]
        self.assertTrue(cmd.func())
        cmd._smbus.write_word.assert_called_once_with(0x50, 0x10, 0x22, 0x33)
        cmd._smbus.write_byte.assert_called_once_with(0x50, 0x12, 0x11)

    def test_write_word_failure_falls_back_to_bytes(self) -> None:
        cmd = _make_cmd('write 0x50 0 0x1234 3')
        cmd._smbus.write_word.return_value = False
        cmd._smbus.write_byte.return_value = True
        self.assertTrue(cmd.func())
        cmd._smbus.write_word.assert_called_once()
        self.assertEqual(cmd._smbus.write_byte.call_args_list, [call(0x50, 0, 0x34), call(0x50, 1, 0x12), call(0x50, 2, 0x00)])

    def test_write_failure_stops(self) -> None:
        cmd = _make_cmd('write 0x50 0 0x1234 2')
        cmd._smbus.write_word.return_value = False
        cmd._smbus.write_byte.return_value = False
        self.assertFalse(cmd.func())
        cmd._smbus.write_byte.assert_called_once()

    def test_write_zero_size_writes_nothing(self) -> None:
        cmd = _make_cmd('write 0x50 0 0x12 0')
        self.assertFalse(cmd.func())
        cmd._smbus.write_word.assert_not_called()
        cmd._smbus.write_byte.assert_not_called()

    def test_write_onsemi(self) -> None:
        cmd = _make_cmd('write 0x50 0x5 0xAB 1 --OnSemi')
        cmd._smbus.write_word.return_value = True
        self.assertTrue(cmd.func())
        cmd._smbus.write_word.assert_called_once_with(0x50, 0x2, 0xAB, 0x5)

    def test_process_call(self) -> None:
        cmd = _make_cmd('process_call 0x50 0x5 0x34')
        cmd._smbus.process_call.return_value = [0x41, 0x42]
        with patch('chipsec.utilcmd.smbus_cmd.print_buffer') as printer:
            self.assertTrue(cmd.func())
        cmd._smbus.process_call.assert_called_once_with(0x50, 0x5, 0x0, 0x34)
        printer.assert_called_once_with(['A', 'B'])
        cmd._smbus.process_call.return_value = False
        self.assertFalse(cmd.func())

    def test_process_call_sends_high_byte(self) -> None:
        cmd = _make_cmd('process_call 0x50 0x5 0x1234')
        cmd._smbus.process_call.return_value = [0, 0]
        with patch('chipsec.utilcmd.smbus_cmd.print_buffer'):
            cmd.func()
        cmd._smbus.process_call.assert_called_once_with(0x50, 0x5, 0x12, 0x34)


class TestSmbusCommandScan(unittest.TestCase):
    def test_scan_range_smbus(self) -> None:
        cmd = _make_cmd('scan')
        cmd._smbus.read_byte.return_value = [0x0]
        self.assertEqual(cmd.scan_range(0x52, 0x52), [0x52])
        cmd._smbus.read_byte.assert_called_once_with(0x52, 0)

    def test_scan_range_i2c_fallbacks(self) -> None:
        cases = [
            ({'read_byte': [1]}, True),
            ({'read_byte': False, 'process_call': [1, 0]}, True),
            ({'read_byte': False, 'process_call': False, 'write_byte': True}, True),
            ({'read_byte': False, 'process_call': False, 'write_byte': False}, False),
        ]
        for results, found in cases:
            with self.subTest(results=results):
                cmd = _make_cmd('scan --i2c')
                for method, value in results.items():
                    getattr(cmd._smbus, method).return_value = value
                self.assertEqual(cmd.scan_range(0x52, 0x52), [0x52] if found else [])

    def test_scan_range_i2c_onsemi(self) -> None:
        cmd = _make_cmd('scan --i2c')
        cmd._smbus.read_byte.return_value = False
        cmd._smbus.process_call.side_effect = [False, [0x7, 0x0]]
        self.assertEqual(cmd.scan_range(0x52, 0x52), [0x52])
        cmd._smbus.process_call.assert_called_with(0x52, 0x00, 0x00, 0x01)
        cmd._smbus.write_byte.assert_not_called()

    def test_scan_prints_found_devices(self) -> None:
        cmd = _make_cmd('scan')
        cmd._smbus.read_byte.side_effect = lambda addr, off: [0x0] if addr == 0x52 else False
        cmd._smbus.quick_write.return_value = False
        with patch('chipsec.utilcmd.smbus_cmd.sleep'):
            cmd.func()
        grid = cmd.logger.log.call_args.args[0]
        self.assertIn('52', grid)
        self.assertIn('--', grid)

    def test_scan_default_range_skips_reserved_addresses(self) -> None:
        cmd = _make_cmd('scan')
        cmd._smbus.read_byte.return_value = False
        cmd._smbus.quick_write.return_value = False
        cmd.func()
        probed = {c.args[0] for c in cmd._smbus.read_byte.call_args_list + cmd._smbus.quick_write.call_args_list}
        self.assertEqual(probed, set(range(0x08, 0x78)))

    def test_scan_reads_eeprom_ranges_instead_of_writing(self) -> None:
        cmd = _make_cmd('scan')
        cmd._smbus.read_byte.return_value = False
        cmd._smbus.quick_write.return_value = False
        cmd.func()
        written = {c.args[0] for c in cmd._smbus.quick_write.call_args_list}
        self.assertFalse(written & (set(range(0x30, 0x38)) | set(range(0x50, 0x58))))

    def test_scan_honors_requested_range(self) -> None:
        cmd = _make_cmd('scan 0x30 0x31')
        cmd._smbus.read_byte.return_value = False
        with patch('chipsec.utilcmd.smbus_cmd.sleep'):
            cmd.func()
        probed = {c.args[0] for c in cmd._smbus.read_byte.call_args_list}
        self.assertEqual(probed, {0x30, 0x31})


if __name__ == '__main__':
    unittest.main()
