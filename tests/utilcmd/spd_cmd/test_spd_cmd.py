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
from chipsec.utilcmd.spd_cmd import SPDCommand


def _make_cmd(args: str) -> SPDCommand:
    cmd = SPDCommand(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    cmd._spd = Mock()
    return cmd


def _logged(cmd) -> str:
    return '\n'.join(str(c.args[0]) for c in cmd.logger.log.call_args_list)


class TestSpdCommand(unittest.TestCase):
    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('detect').requirements(), toLoad.All)

    def test_detect(self) -> None:
        cmd = _make_cmd('detect')
        cmd._spd.detect.return_value = [0xA0, 0xA4]
        cmd.func()
        out = _logged(cmd)
        self.assertIn('DIMM0: 0xA0', out)
        self.assertIn('DIMM2: 0xA4', out)

    def test_detect_none(self) -> None:
        cmd = _make_cmd('detect')
        cmd._spd.detect.return_value = None
        cmd.func()
        self.assertIn('Unable to detect SPD devices.', _logged(cmd))

    def test_dump_all(self) -> None:
        cmd = _make_cmd('dump')
        cmd._spd.detect.return_value = [0xA0, 0xA2]
        cmd.func()
        self.assertEqual(cmd._spd.decode.call_args_list, [call(0xA0), call(0xA2)])

    def test_dump_by_name_and_address(self) -> None:
        for dev, addr in (('dimm1', 0xA2), ('A6', 0xA6)):
            with self.subTest(dev=dev):
                cmd = _make_cmd(f'dump {dev}')
                cmd._spd.isSPDPresent.return_value = True
                cmd.func()
                cmd._spd.isSPDPresent.assert_called_once_with(addr)
                cmd._spd.decode.assert_called_once_with(addr)

    def test_missing_dimm_is_reported(self) -> None:
        for args in ('dump DIMM3', 'read DIMM3 0', 'write DIMM3 0 AA'):
            with self.subTest(args=args):
                cmd = _make_cmd(args)
                cmd._spd.isSPDPresent.return_value = False
                cmd.func()
                self.assertIn('SPD for DIMM 0xA6 is not found', _logged(cmd))
                cmd._spd.decode.assert_not_called()
                cmd._spd.read_byte.assert_not_called()
                cmd._spd.write_byte.assert_not_called()

    def test_read(self) -> None:
        cmd = _make_cmd('read 0xA0 10')
        cmd._spd.isSPDPresent.return_value = True
        cmd._spd.read_byte.return_value = 0x0C
        cmd.func()
        cmd._spd.read_byte.assert_called_once_with(0x10, 0xA0)
        self.assertIn('SPD read: offset 0x10 = 0xC', _logged(cmd))

    def test_read_requires_offset(self) -> None:
        with patch('sys.stderr'), self.assertRaises(SystemExit):
            _make_cmd('read DIMM0')

    def test_write(self) -> None:
        cmd = _make_cmd('write DIMM0 2 AA')
        cmd._spd.isSPDPresent.return_value = True
        cmd.func()
        cmd._spd.write_byte.assert_called_once_with(0x2, 0xAA, 0xA0)
        self.assertIn('SPD write: offset 0x2 = 0xAA', _logged(cmd))

    def test_run_creates_hals_and_dispatches(self) -> None:
        cmd = _make_cmd('detect')
        cmd.func = Mock()
        with patch('chipsec.utilcmd.spd_cmd.smbus.SMBus') as smbus_cls, patch('chipsec.utilcmd.spd_cmd.spd.SPD') as spd_cls:
            smbus_cls.return_value.is_SMBus_supported.return_value = True
            cmd.run()
        smbus_cls.assert_called_once_with(cmd.cs)
        spd_cls.assert_called_once_with(smbus_cls.return_value)
        self.assertIs(cmd._spd, spd_cls.return_value)
        self.assertEqual(cmd.dev_addr, 0xA0)
        cmd.func.assert_called_once()

    def test_run_without_smbus_support(self) -> None:
        cmd = _make_cmd('detect')
        cmd.func = Mock()
        with patch('chipsec.utilcmd.spd_cmd.smbus.SMBus') as smbus_cls, patch('chipsec.utilcmd.spd_cmd.spd.SPD'):
            smbus_cls.return_value.is_SMBus_supported.return_value = False
            cmd.run()
        cmd.logger.log.assert_called_once_with('[CHIPSEC] SMBus controller is not supported')
        cmd.func.assert_not_called()

    def test_run_handles_hal_errors(self) -> None:
        cmd = _make_cmd('detect')
        cmd.func = Mock()
        with patch('chipsec.utilcmd.spd_cmd.smbus.SMBus', side_effect=RuntimeError('no smbus')):
            cmd.run()
        cmd.logger.log_error.assert_called_once()
        cmd.func.assert_not_called()


if __name__ == '__main__':
    unittest.main()
