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
from chipsec.library.pci import PCI as pcilib
from chipsec.utilcmd.pci_cmd import PCICommand


def _make_cmd(args: str) -> PCICommand:
    cmd = PCICommand(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    return cmd


def _logged(cmd) -> str:
    return '\n'.join(str(c.args[0]) for c in cmd.logger.log.call_args_list)


class TestPciCommand(unittest.TestCase):
    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('enumerate').requirements(), toLoad.Driver)

    def test_enumerate(self) -> None:
        cmd = _make_cmd('enumerate')
        with patch.object(pcilib, 'print_pci_devices') as printer:
            cmd.func()
        printer.assert_called_once_with(cmd.cs.hals.pci.enumerate_devices.return_value)

    def test_read_widths(self) -> None:
        cases = [('', 'read_dword'), ('byte', 'read_byte'), ('word', 'read_word'), ('dword', 'read_dword'),
                 ('1', 'read_byte'), ('2', 'read_word'), ('4', 'read_dword')]
        for size, method in cases:
            with self.subTest(size=size):
                cmd = _make_cmd(f'read 0 1F 0 DC {size}'.strip())
                getattr(cmd.cs.hals.pci, method).return_value = 0xAB
                cmd.func()
                getattr(cmd.cs.hals.pci, method).assert_called_once_with(0, 0x1F, 0, 0xDC)
                self.assertIn('[CHIPSEC] PCI 00:1F.00 + 0xDC: 0xAB', _logged(cmd))

    def test_read_invalid_width(self) -> None:
        cmd = _make_cmd('read 0 0 0 0 3')
        cmd.func()
        cmd.logger.log_error.assert_called_once()
        cmd.logger.log.assert_not_called()

    def test_write_widths(self) -> None:
        for size, method in (('byte', 'write_byte'), ('2', 'write_word'), ('dword', 'write_dword')):
            with self.subTest(size=size):
                cmd = _make_cmd(f'write 0 1F 0 DC {size} 1')
                cmd.func()
                getattr(cmd.cs.hals.pci, method).assert_called_once_with(0, 0x1F, 0, 0xDC, 1)
                self.assertIn('Write 0x1 to PCI 00:1F.00 + 0xDC', _logged(cmd))

    def test_write_invalid_width(self) -> None:
        cmd = _make_cmd('write 0 0 0 0 8 1')
        cmd.func()
        cmd.logger.log_error.assert_called_once()
        cmd.cs.hals.pci.write_dword.assert_not_called()

    def test_dump_all(self) -> None:
        cmd = _make_cmd('dump')
        cmd.func()
        cmd.cs.hals.pci.print_pci_config_all.assert_called_once()

    def test_dump_single_device(self) -> None:
        cmd = _make_cmd('dump 0 1F 3')
        with patch('chipsec.utilcmd.pci_cmd.pretty_print_hex_buffer') as printer:
            cmd.func()
        cmd.cs.hals.pci.dump_pci_config.assert_called_once_with(0, 0x1F, 3)
        printer.assert_called_once_with(cmd.cs.hals.pci.dump_pci_config.return_value)
        cmd.cs.hals.pci.enumerate_devices.assert_not_called()

    def test_dump_bus(self) -> None:
        cmd = _make_cmd('dump 0')
        cmd.cs.hals.pci.enumerate_devices.return_value = [(0, 0, 0, 0x8086, 1, 0), (0, 2, 0, 0x8086, 2, 0)]
        with patch('chipsec.utilcmd.pci_cmd.pretty_print_hex_buffer'):
            cmd.func()
        cmd.cs.hals.pci.enumerate_devices.assert_called_once_with(0, None, None)
        self.assertEqual(cmd.cs.hals.pci.dump_pci_config.call_count, 2)

    def test_xrom_enumerate(self) -> None:
        cmd = _make_cmd('xrom')
        cmd.cs.hals.pci.enumerate_xroms.return_value = [Mock()]
        with patch.object(pcilib, 'print_pci_XROMs') as printer:
            cmd.func()
        cmd.cs.hals.pci.enumerate_xroms.assert_called_once_with(True, True, None)
        printer.assert_called_once()
        self.assertIn('found 1 PCI expansion ROMs', _logged(cmd))

    def test_xrom_enumerate_none_found(self) -> None:
        cmd = _make_cmd('xrom')
        cmd.cs.hals.pci.enumerate_xroms.return_value = []
        with patch.object(pcilib, 'print_pci_XROMs') as printer:
            cmd.func()
        printer.assert_not_called()

    def test_xrom_single_device(self) -> None:
        cmd = _make_cmd('xrom 3 0 0 FEDF0000')
        xrom = SimpleNamespace(en=1, base=0xFEDF0000, size=0x10000, header='HDR')
        cmd.cs.hals.pci.find_XROM.return_value = (True, xrom)
        cmd.func()
        cmd.cs.hals.pci.find_XROM.assert_called_once_with(3, 0, 0, True, True, 0xFEDF0000)
        out = _logged(cmd)
        self.assertIn('Found XROM of 03:00.00', out)
        self.assertIn('base = 0xFEDF0000, size = 0x00010000', out)
        self.assertIn('XROM header: HDR', out)

    def test_xrom_bus_not_found(self) -> None:
        cmd = _make_cmd('xrom 3')
        cmd.cs.hals.pci.enumerate_devices.return_value = [(3, 0, 0, 0x8086, 1, 0)]
        cmd.cs.hals.pci.find_XROM.return_value = (False, None)
        cmd.func()
        self.assertIn("Couldn't find XROM of 03:00.00", _logged(cmd))

    def test_cmd_filters(self) -> None:
        devices = [(0, 0, 0, 0x8086, 0x1, 0), (0, 2, 0, 0x8086, 0x2, 0), (0, 3, 0, 0x8086, 0x3, 0), (0, 4, 0, 0x8086, 0x4, 0)]
        config = {
            (0, pcilib.PCI_HDR_CLS_OFF): 0x6, (0, pcilib.PCI_HDR_SUB_CLS_OFF): 0x0,
            (2, pcilib.PCI_HDR_CLS_OFF): 0x3, (2, pcilib.PCI_HDR_SUB_CLS_OFF): 0x0,
            (3, pcilib.PCI_HDR_CLS_OFF): 0x6, (3, pcilib.PCI_HDR_SUB_CLS_OFF): 0x1,
            (4, pcilib.PCI_HDR_CLS_OFF): 0x6, (4, pcilib.PCI_HDR_SUB_CLS_OFF): 0x0,
        }
        commands = {0: 0x6, 4: 0x0}
        cmd = _make_cmd('cmd FFFF 6 0')
        cmd.cs.hals.pci.enumerate_devices.return_value = devices
        cmd.cs.hals.pci.read_byte.side_effect = lambda b, d, f, off: config[(d, off)]
        cmd.cs.hals.pci.read_word.side_effect = lambda b, d, f, off: commands[d]
        cmd.func()
        rows = [c.args[0] for c in cmd.logger.log.call_args_list[2:]]
        self.assertEqual(rows, ['00:00.0 | 8086:0001 | 0006 | 06  | 00'])


if __name__ == '__main__':
    unittest.main()
