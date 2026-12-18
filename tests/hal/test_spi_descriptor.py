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

import struct
import unittest
from unittest.mock import MagicMock

from chipsec.hal.intel.spi_descriptor import SpiDescriptor
from chipsec.library.intel.spi import SPI_FLASH_DESCRIPTOR_SIGNATURE, SPI_FLASH_DESCRIPTOR_SIZE

FRBA = 0x40
FMBA = 0x80
UNUSED_FLREG = 0x00007FFF  # base > limit

# FLREG = (limit_4k << 16) | base_4k
FLREGS = {
    0: 0x00000000,  # Flash Descriptor 0x0-0xFFF
    1: 0x07FF0200,  # BIOS 0x200000-0x7FFFFF
    2: 0x01FF0003,  # ME 0x3000-0x1FFFFF
    3: 0x00020002,  # GbE 0x2000-0x2FFF
}

# FLMSTR = (write_mask << 24) | (read_mask << 16)
FLMSTRS = [
    0x020B0000,  # CPU: read FD/BIOS/GbE, write BIOS
    0x040D0000,  # ME: read FD/ME/GbE, write ME
    0x08080000,  # GbE: read/write GbE
]


def build_descriptor(fd_limit_4k=0, sig_offset=0x10):
    fd = bytearray(SPI_FLASH_DESCRIPTOR_SIZE)
    fd[sig_offset:sig_offset + 4] = SPI_FLASH_DESCRIPTOR_SIGNATURE
    struct.pack_into('=I', fd, 0x14, ((FRBA >> 4) << 16) | (0x30 >> 4))
    struct.pack_into('=I', fd, 0x18, (0x12 << 24) | (0x10 << 16) | (len(FLMSTRS) << 8) | (FMBA >> 4))
    for r in range(16):
        struct.pack_into('=I', fd, FRBA + r * 4, FLREGS.get(r, UNUSED_FLREG))
    struct.pack_into('=I', fd, FRBA, fd_limit_4k << 16)
    for m, flmstr in enumerate(FLMSTRS):
        struct.pack_into('=I', fd, FMBA + m * 4, flmstr)
    struct.pack_into('=I', fd, 0xEFC, 0x000006EE)
    return bytes(fd)


def make_hal():
    hal = SpiDescriptor(MagicMock())
    hal.logger = MagicMock()
    return hal


def logged_lines(hal):
    return [c[0][0] for c in hal.logger.log.call_args_list if c[0]]


class TestGetSpiFlashDescriptor(unittest.TestCase):
    def test_finds_descriptor_embedded_in_rom(self):
        fd = build_descriptor()
        rom = b'\xFF' * 0x100 + fd + b'\xFF' * 0x100
        self.assertEqual(make_hal().get_spi_flash_descriptor(rom), (0x100, fd))

    def test_missing_signature(self):
        self.assertEqual(make_hal().get_spi_flash_descriptor(b'\xFF' * 0x2000), (-1, b''))

    def test_signature_too_close_to_start(self):
        rom = b'\x00' * 4 + SPI_FLASH_DESCRIPTOR_SIGNATURE + b'\x00' * 0x100
        self.assertEqual(make_hal().get_spi_flash_descriptor(rom), (-1, b''))


class TestGetSpiMaster(unittest.TestCase):
    def test_splits_requester_read_and_write(self):
        self.assertEqual(make_hal().get_SPI_master(0x040D1234), (0x1234, 0x0D, 0x04))


class TestGetSpiRegions(unittest.TestCase):
    def test_decodes_region_base_and_limit(self):
        regions = make_hal().get_spi_regions(build_descriptor())
        self.assertEqual(len(regions), 16)
        self.assertEqual((regions[0].base, regions[0].limit), (0x0, 0xFFF))
        self.assertEqual((regions[1].name, regions[1].base, regions[1].limit), ('BIOS', 0x200000, 0x7FFFFF))
        self.assertEqual((regions[2].base, regions[2].limit), (0x3000, 0x1FFFFF))
        self.assertEqual(regions[1].value, FLREGS[1])

    def test_unused_region_has_base_above_limit(self):
        regions = make_hal().get_spi_regions(build_descriptor())
        self.assertGreater(regions[5].base, regions[5].limit)

    def test_signature_not_at_0x10_rejected(self):
        self.assertIsNone(make_hal().get_spi_regions(b'\x00' * 0x10 + build_descriptor()))

    def test_descriptor_region_not_4kb_rejected(self):
        self.assertIsNone(make_hal().get_spi_regions(build_descriptor(fd_limit_4k=1)))


class TestParseSpiFlashDescriptor(unittest.TestCase):
    def access_row(self, lines, region, name):
        prefix = f'{region:2d} {name}'
        row = next(line for line in lines if line.startswith(prefix))
        return [cell.strip() for cell in row.split('|')[1:]]

    def test_invalid_type_logs_error(self):
        hal = make_hal()
        hal.parse_spi_flash_descriptor(1234)
        hal.logger.log_error.assert_called_once()
        hal.logger.log.assert_not_called()

    def test_missing_signature_logs_error(self):
        hal = make_hal()
        self.assertIsNone(hal.parse_spi_flash_descriptor(b'\xFF' * 0x2000))
        self.assertIn('0FF0A55A', hal.logger.log_error.call_args[0][0])

    def test_reports_descriptor_offset_and_map(self):
        hal = make_hal()
        hal.parse_spi_flash_descriptor(b'\xFF' * 0x200 + build_descriptor())
        lines = logged_lines(hal)
        self.assertIn('[spi_fd] Valid SPI flash descriptor found at offset 0x00000200', lines)
        self.assertIn('  Flash Component Base Address: 0x00000030', lines)
        self.assertIn('  Flash Region Base Address   : 0x00000040', lines)
        self.assertIn('  Number of Flash Components  : 1', lines)
        self.assertIn('  Flash Master Base Address   : 0x00000080', lines)
        self.assertIn('  Number of Masters           : 3', lines)
        self.assertIn('  VSCC Table Base Address    = 0x00000EE0', lines)
        self.assertIn('  VSCC Table Length          = 0x06', lines)

    def test_master_access_matrix(self):
        hal = make_hal()
        hal.parse_spi_flash_descriptor(build_descriptor())
        lines = logged_lines(hal)
        header = next(line for line in lines if line.startswith(' Region'))
        self.assertEqual([c.strip() for c in header.split('|')[1:]], ['CPU', 'ME', 'GBe'])
        self.assertEqual(self.access_row(lines, 0, 'Flash Descriptor'), ['R', 'R', ''])
        self.assertEqual(self.access_row(lines, 1, 'BIOS'), ['RW', '', ''])
        self.assertEqual(self.access_row(lines, 2, 'Intel ME'), ['', 'RW', ''])
        self.assertEqual(self.access_row(lines, 3, 'GBe'), ['R', 'R', 'RW'])
        self.assertEqual(self.access_row(lines, 4, 'Platform Data'), ['', '', ''])

    def test_str_input_rejected(self):
        hal = make_hal()
        hal.parse_spi_flash_descriptor(build_descriptor().decode('latin-1'))
        hal.logger.log_error.assert_called_once()
        hal.logger.log.assert_not_called()

    def test_bytearray_input_accepted(self):
        hal = make_hal()
        hal.parse_spi_flash_descriptor(bytearray(build_descriptor()))
        hal.logger.log_error.assert_not_called()
        self.assertIn('  Number of Masters           : 3', logged_lines(hal))

    def test_reserved_dump_has_all_16_bytes(self):
        fd = bytearray(build_descriptor())
        fd[0:0x10] = bytes(range(0x10))
        hal = make_hal()
        hal.parse_spi_flash_descriptor(bytes(fd))
        self.assertIn('+ 0x0000 Reserved : 0x000102030405060708090A0B0C0D0E0F', logged_lines(hal))

    def test_non_4kb_descriptor_region_skips_regions_but_decodes_masters(self):
        hal = make_hal()
        hal.parse_spi_flash_descriptor(build_descriptor(fd_limit_4k=1))
        hal.logger.log_warning.assert_called_once()
        lines = logged_lines(hal)
        self.assertEqual(self.access_row(lines, 1, 'BIOS'), ['RW', '', ''])
        self.assertIn('# END OF SPI FLASH DESCRIPTOR', lines)


if __name__ == '__main__':
    unittest.main()
