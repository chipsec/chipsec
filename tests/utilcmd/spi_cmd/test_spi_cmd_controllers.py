# CHIPSEC: Platform Security Assessment Framework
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

import os
import tempfile
import unittest

from chipsec.testcase import ExitCode
from chipsec.utilcmd.spi_cmd import SPICommand
from tests.hal.intel.fake_spi import BASES, SECOND, make_spi


class TestSPICommandControllerSelection(unittest.TestCase):
    def setUp(self):
        self.cs, _ = make_spi()
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.path = os.path.join(self.tmp.name, 'spi.bin')
        with open(self.path, 'wb') as f:
            f.write(b'\x01\x02\x03\x04')

    def run_command(self, argv):
        command = SPICommand(argv, cs=self.cs)
        command.parse_arguments()
        command.set_up()
        self.cs.mmio_log.clear()
        # run() swallows exceptions, so call the handler directly
        command.func()
        return command.ExitCode

    def flash_operations(self):
        return [['dump', self.path], ['read', '0', '4', self.path], ['write', '0', self.path], ['erase', '0'],
                ['disable-wp'], ['sfdp'], ['jedec'], ['jedec', 'decode']]

    def test_each_operation_reaches_the_requested_spibar(self):
        for argv in self.flash_operations():
            for selector in ('1', '80:1f.5'):
                with self.subTest(argv=argv, selector=selector):
                    self.assertEqual(self.run_command(argv + ['-c', selector]), ExitCode.OK)
                    self.assertLessEqual(self.cs.bases_accessed(), {BASES[SECOND]})
                    if argv != ['disable-wp']:
                        self.assertTrue(self.cs.mmio_log)

    def test_flash_operations_require_a_controller(self):
        for argv in self.flash_operations():
            with self.subTest(argv=argv):
                self.assertEqual(self.run_command(argv), ExitCode.ERROR)
                self.assertEqual(self.cs.mmio_log, [])

    def test_sole_controller_is_selected_automatically(self):
        self.cs, _ = make_spi(instances=(SECOND,))
        for argv in self.flash_operations():
            with self.subTest(argv=argv):
                self.assertEqual(self.run_command(argv), ExitCode.OK)
                self.assertLessEqual(self.cs.bases_accessed(), {BASES[SECOND]})
                if argv != ['disable-wp']:
                    self.assertTrue(self.cs.mmio_log)

    def test_dump_covers_every_region_without_a_bios_region(self):
        self.cs.set_region(SECOND, 'FREG1_BIOS')
        self.cs.set_region(SECOND, 'FREG2_ME', 0x4000, 0x8FFF)
        out_file = os.path.join(self.tmp.name, 'dump.bin')
        self.assertEqual(self.run_command(['dump', out_file, '-c', '1']), ExitCode.OK)
        self.assertEqual(os.path.getsize(out_file), 0x9000)

    def test_unknown_controller(self):
        self.assertEqual(self.run_command(['erase', '0', '-c', '7']), ExitCode.ERROR)
        self.assertEqual(self.cs.mmio_log, [])

    def test_list(self):
        self.assertEqual(self.run_command(['list']), ExitCode.OK)


if __name__ == '__main__':
    unittest.main()
