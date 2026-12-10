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

from chipsec.command import toLoad
from chipsec.library.exceptions import MMIOBARNotFoundError
from chipsec.utilcmd.mmio_cmd import MMIOCommand

BASE = 0xFE010000


def _make_cmd(args: str) -> MMIOCommand:
    cmd = MMIOCommand(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    cmd._mmio = Mock()
    return cmd


def _logged(cmd) -> str:
    return '\n'.join(str(c.args[0]) for c in cmd.logger.log.call_args_list)


def _set_instances(cmd, *bdfs) -> list:
    instances = [SimpleNamespace(bus=b, dev=d, fun=f) for (b, d, f) in bdfs]
    cmd._mmio.cs.register.mmio.get_def.return_value = SimpleNamespace(instances=instances)
    return instances


class TestMmioCommand(unittest.TestCase):
    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('list').requirements(), toLoad.All)

    def test_set_up_creates_mmio_hal(self) -> None:
        cmd = MMIOCommand(['list'], cs=Mock())
        with patch('chipsec.utilcmd.mmio_cmd.mmio.MMIO') as hal:
            cmd.set_up()
        hal.assert_called_once_with(cmd.cs)
        self.assertIs(cmd._mmio, hal.return_value)

    def test_list(self) -> None:
        cmd = _make_cmd('list')
        cmd.func()
        cmd._mmio.list_MMIO_BARs.assert_called_once()

    def test_dump_bar_defaults(self) -> None:
        cmd = _make_cmd('dump spibar 10')
        cmd._mmio.get_MMIO_BAR_base_address.return_value = (BASE, 0x1000)
        cmd.func()
        cmd._mmio.get_MMIO_BAR_base_address.assert_called_once_with('SPIBAR', None)
        cmd._mmio.dump_MMIO.assert_called_once_with(BASE + 0x10, 0x1000 - 0x10)

    def test_dump_bar_with_length_and_instance(self) -> None:
        cmd = _make_cmd('dump MCHBAR 0 20 -i 00:00.0')
        inst = _set_instances(cmd, (1, 0, 0), (0, 0, 0))[1]
        cmd._mmio.get_MMIO_BAR_base_address.return_value = (BASE, 0x1000)
        cmd.func()
        cmd._mmio.get_MMIO_BAR_base_address.assert_called_once_with('MCHBAR', inst)
        cmd._mmio.dump_MMIO.assert_called_once_with(BASE, 0x20)

    def test_dump_abs(self) -> None:
        cmd = _make_cmd(f'dump-abs {BASE:X} 70')
        cmd.func()
        cmd._mmio.dump_MMIO.assert_called_once_with(BASE + 0x70, 0x1000)
        cmd = _make_cmd(f'dump-abs {BASE:X} 70 10')
        cmd.func()
        cmd._mmio.dump_MMIO.assert_called_once_with(BASE + 0x70, 0x10)

    def test_read_bar(self) -> None:
        cmd = _make_cmd('read spibar 74 4')
        cmd._mmio.read_MMIO_BAR_reg.return_value = 0x1234
        cmd.func()
        cmd._mmio.read_MMIO_BAR_reg.assert_called_once_with('SPIBAR', 0x74, 4, None)
        self.assertIn('Read SPIBAR + 0x74: 0x00001234', _logged(cmd))

    def test_read_abs_widths(self) -> None:
        for width, method in ((1, 'read_MMIO_reg_byte'), (2, 'read_MMIO_reg_word'), (4, 'read_MMIO_reg_dword')):
            with self.subTest(width=width):
                cmd = _make_cmd(f'read-abs {BASE:X} 74 {width}')
                getattr(cmd._mmio, method).return_value = 0xAB
                cmd.func()
                getattr(cmd._mmio, method).assert_called_once_with(BASE, 0x74)
                self.assertIn(f'Read 0x{BASE:X} + 0x74: 0x000000AB', _logged(cmd))

    def test_read_abs_qword(self) -> None:
        cmd = _make_cmd(f'read-abs {BASE:X} 70 8')
        cmd._mmio.read_MMIO_reg_dword.side_effect = [0x11223344, 0x55667788]
        cmd.func()
        self.assertEqual([c.args for c in cmd._mmio.read_MMIO_reg_dword.call_args_list], [(BASE, 0x70), (BASE, 0x74)])
        self.assertIn('0x5566778811223344', _logged(cmd))

    def test_read_abs_invalid_width(self) -> None:
        cmd = _make_cmd(f'read-abs {BASE:X} 70 4')
        cmd.width = 3
        cmd.func()
        cmd.logger.log_error.assert_called_once()

    def test_write_bar(self) -> None:
        cmd = _make_cmd('write spibar 74 4 FFFF0000')
        cmd.func()
        cmd._mmio.write_MMIO_BAR_reg.assert_called_once_with('SPIBAR', 0x74, 0xFFFF0000, 4, None)

    def test_write_abs_widths(self) -> None:
        cases = [(1, 'write_MMIO_reg_byte', 0x88), (2, 'write_MMIO_reg_word', 0x7788), (4, 'write_MMIO_reg_dword', 0x55667788)]
        for width, method, expected in cases:
            with self.subTest(width=width):
                cmd = _make_cmd(f'write-abs {BASE:X} 74 {width} 1122334455667788')
                cmd.func()
                getattr(cmd._mmio, method).assert_called_once_with(BASE, 0x74, expected)

    def test_write_abs_qword(self) -> None:
        cmd = _make_cmd(f'write-abs {BASE:X} 70 8 1122334455667788')
        cmd.func()
        self.assertEqual([c.args for c in cmd._mmio.write_MMIO_reg_dword.call_args_list],
                         [(BASE, 0x70, 0x55667788), (BASE, 0x74, 0x11223344)])

    def test_instance_errors_abort_quietly(self) -> None:
        for args in ('dump MCHBAR -i bogus', 'read MCHBAR 0 4 -i 00:01.0', 'write MCHBAR 0 4 1 -i 0:0'):
            with self.subTest(args=args):
                cmd = _make_cmd(args)
                _set_instances(cmd, (0, 0, 0))
                cmd.func()
                cmd.logger.log_error.assert_called_once()
                cmd._mmio.get_MMIO_BAR_base_address.assert_not_called()
                cmd._mmio.read_MMIO_BAR_reg.assert_not_called()
                cmd._mmio.write_MMIO_BAR_reg.assert_not_called()

    def test_instance_unknown_bar_raises(self) -> None:
        cmd = _make_cmd('read NOPE 0 4 -i 00:00.0')
        cmd._mmio.cs.register.mmio.get_def.return_value = None
        with self.assertRaises(MMIOBARNotFoundError):
            cmd.func()

    def test_resolve_instance_without_flag(self) -> None:
        cmd = _make_cmd('list')
        self.assertIsNone(cmd._resolve_instance('MCHBAR'))


if __name__ == '__main__':
    unittest.main()
