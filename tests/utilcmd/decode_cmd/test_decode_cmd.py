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

import os
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

from chipsec.command import toLoad
from chipsec.library.intel.spi import BIOS, FLASH_DESCRIPTOR, ME
from chipsec.utilcmd.decode_cmd import DecodeCommand

ROM = bytes(range(256)) * 4


def _make_cmd(args: str, cwd: str = '') -> DecodeCommand:
    cmd = DecodeCommand(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    cmd.logger.LOG_FILE_NAME = 'orig.log'
    cmd.cs.os_helper.getcwd.return_value = cwd
    return cmd


def _region(name: str, base: int, limit: int) -> SimpleNamespace:
    return SimpleNamespace(name=name, base=base, limit=limit)


class TestDecodeCommand(unittest.TestCase):
    def setUp(self) -> None:
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)

    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('spi.bin').requirements(), toLoad.Config)

    def test_types(self) -> None:
        cmd = _make_cmd('TYPES')
        self.assertEqual(cmd.func, cmd.decode_types)
        cmd.func()
        self.assertIn('<fw_type> should be in [', cmd.logger.log.call_args.args[0])

    def test_parse_rom_and_fw_type(self) -> None:
        cmd = _make_cmd('spi.bin vss')
        self.assertEqual((cmd._rom, cmd._fwtype, cmd.func), ('spi.bin', 'vss', cmd.decode_rom))

    def test_unreadable_file(self) -> None:
        cmd = _make_cmd('spi.bin')
        with patch('chipsec.utilcmd.decode_cmd.read_file', return_value=b''):
            self.assertFalse(cmd.func())
        cmd.cs.hals.spidescriptor.get_spi_flash_descriptor.assert_not_called()

    def test_missing_flash_descriptor(self) -> None:
        for fd_result in ((-1, b'fd'), (0, None)):
            with self.subTest(fd_result=fd_result):
                cmd = _make_cmd('spi.bin')
                cmd.cs.hals.spidescriptor.get_spi_flash_descriptor.return_value = fd_result
                with patch('chipsec.utilcmd.decode_cmd.read_file', return_value=ROM):
                    self.assertFalse(cmd.func())
                cmd.logger.log_error.assert_called_once()
                cmd.cs.hals.spidescriptor.get_spi_regions.assert_not_called()

    def test_invalid_regions(self) -> None:
        cmd = _make_cmd('spi.bin')
        cmd.cs.hals.spidescriptor.get_spi_flash_descriptor.return_value = (0, b'fd')
        cmd.cs.hals.spidescriptor.get_spi_regions.return_value = None
        with patch('chipsec.utilcmd.decode_cmd.read_file', return_value=ROM):
            self.assertFalse(cmd.func())
        cmd.logger.log_error.assert_called_once_with('SPI Flash descriptor region is not valid')

    def test_decode_regions(self) -> None:
        cmd = _make_cmd('spi.bin vss', cwd=self.tmp.name)
        cmd.cs.hals.spidescriptor.get_spi_flash_descriptor.return_value = (0x10, b'fd')
        cmd.cs.hals.spidescriptor.get_spi_regions.return_value = {
            FLASH_DESCRIPTOR: _region('Flash Descriptor', 0x0, 0xFF),
            BIOS: _region('BIOS', 0x100, 0x1FF),
            ME: _region('Intel ME', 0x200, 0x2FF),
            3: _region('GBe', 0x7FFF, 0x0),
        }
        with patch('chipsec.utilcmd.decode_cmd.read_file', return_value=ROM), \
                patch('chipsec.utilcmd.decode_cmd.write_file') as write_file, \
                patch('chipsec.utilcmd.decode_cmd.decode_uefi_region') as decode_uefi:
            self.assertTrue(cmd.func())

        out_dir = os.path.join(self.tmp.name, 'spi.bin.dir')
        self.assertTrue(os.path.isdir(out_dir))
        written = {os.path.basename(c.args[0]): c.args[1] for c in write_file.call_args_list}
        self.assertEqual(sorted(written), ['0_0000-00FF_Flash Descriptor.bin', '1_0100-01FF_BIOS.bin', '2_0200-02FF_Intel ME.bin'])
        self.assertEqual(written['1_0100-01FF_BIOS.bin'], ROM[0x10:][0x100:0x200])
        cmd.cs.hals.spidescriptor.parse_spi_flash_descriptor.assert_called_once_with(ROM[0x10:][0x0:0x100])
        decode_uefi.assert_called_once_with(out_dir, os.path.join(out_dir, '1_0100-01FF_BIOS.bin'), 'vss')
        self.assertEqual(cmd.logger.set_log_file.call_args.args, ('orig.log',))


if __name__ == '__main__':
    unittest.main()
