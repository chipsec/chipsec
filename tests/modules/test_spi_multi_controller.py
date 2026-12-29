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

import unittest
from unittest.mock import Mock

from chipsec.library.intel.spi import GBE
from chipsec.library.returncode import ModuleResult
from chipsec.modules.common.bios_wp import bios_wp
from chipsec.modules.common.spi_access import spi_access
from chipsec.modules.common.spi_desc import spi_desc
from chipsec.modules.common.spi_lock import spi_lock
from chipsec.modules.tools.uefi.scan_blocked import scan_blocked
from chipsec.modules.tools.uefi.scan_image import scan_image
from tests.hal.intel.fake_spi import FIRST, SECOND, make_spi


def make_module(module_class, cs):
    module = module_class.__new__(module_class)
    module.cs = cs
    module.logger = Mock()
    module.result = Mock()
    module.result.getReturnCode.side_effect = lambda res: res
    module.res = ModuleResult.PASSED
    return module


class TestAuditModulesAggregateControllers(unittest.TestCase):
    def run_module(self, module_class, configure):
        results = []
        for insecure in (None, FIRST, SECOND):
            cs, spi = make_spi()
            for controller in spi.get_controllers():
                configure(cs, controller, controller.instance == insecure)
            module = make_module(module_class, cs)
            self.assertTrue(module.is_supported())
            results.append(module.run([]))
        return results

    def assert_any_insecure_controller_fails(self, results):
        self.assertEqual(results, [ModuleResult.PASSED, ModuleResult.FAILED, ModuleResult.FAILED])

    def test_spi_access(self):
        def configure(cs, controller, insecure):
            cs.get_register('FRAP', controller.instance).read_field.return_value = 0b1 if insecure else 0
            controller.display_SPI_Ranges_Access_Permissions = Mock()
        self.assert_any_insecure_controller_fails(self.run_module(spi_access, configure))

    def test_spi_desc(self):
        def configure(cs, controller, insecure):
            cs.get_register('FRAP', controller.instance).get_field.return_value = 0b1 if insecure else 0
        self.assert_any_insecure_controller_fails(self.run_module(spi_desc, configure))

    def test_spi_lock(self):
        def configure(cs, controller, insecure):
            cs.get_control('FlashLockDown', controller.instance).read.return_value = 0 if insecure else 1
            cs.get_control('SpiWriteStatusDis', controller.instance).read.return_value = 1
        self.assert_any_insecure_controller_fails(self.run_module(spi_lock, configure))

    def test_bios_wp(self):
        def configure(cs, controller, insecure):
            controller.ble.value = 1
            controller.bioswe.value = 1 if insecure else 0
            controller.smmbwp.value = 1
            controller.get_SPI_region = Mock(return_value=(0x1000, 0x1FFF, 0))
            controller.display_SPI_Protected_Ranges = Mock()
            controller.get_SPI_Protected_Ranges = Mock(return_value=[])
        self.assert_any_insecure_controller_fails(self.run_module(bios_wp, configure))


class TestModulesUseFlashRegions(unittest.TestCase):
    def setUp(self):
        self.cs, self.spi = make_spi()
        self.cs.set_region(SECOND, 'FREG1_BIOS')
        self.cs.set_region(SECOND, 'FREG3_GBE')

    def test_bios_wp_skips_a_controller_without_a_bios_region(self):
        module = make_module(bios_wp, self.cs)
        self.assertTrue(module.is_supported())
        self.assertEqual([c.instance for c in module.controllers], [FIRST])

    def test_bios_wp_is_not_applicable_without_any_bios_region(self):
        self.cs.set_region(FIRST, 'FREG1_BIOS')
        self.assertFalse(make_module(bios_wp, self.cs).is_supported())

    def test_spi_access_ignores_write_access_to_an_unused_region(self):
        for controller in self.spi.get_controllers():
            controller.display_SPI_Ranges_Access_Permissions = Mock()
        self.cs.get_register('FRAP', FIRST).read_field.return_value = 0
        self.cs.get_register('FRAP', SECOND).read_field.return_value = 1 << GBE
        module = make_module(spi_access, self.cs)
        self.assertTrue(module.is_supported())
        self.assertEqual(module.run([]), ModuleResult.PASSED)

    def test_scan_modules_reject_a_controller_without_a_bios_region(self):
        for controller in self.spi.get_controllers():
            controller.read_spi_to_file = Mock()
        for module_class, argv in ((scan_image, ['spi=1']), (scan_blocked, ['spi=1'])):
            with self.subTest(module=module_class.__name__):
                self.assertEqual(make_module(module_class, self.cs).run(argv), ModuleResult.ERROR)
                for controller in self.spi.get_controllers():
                    controller.read_spi_to_file.assert_not_called()


class TestScanRequiresController(unittest.TestCase):
    def test_dump_without_controller_is_an_error(self):
        cs, spi = make_spi()
        for controller in spi.get_controllers():
            controller.read_spi_to_file = Mock()
        module = make_module(scan_blocked, cs)
        self.assertEqual(module.run([]), ModuleResult.ERROR)
        for controller in spi.get_controllers():
            controller.read_spi_to_file.assert_not_called()


if __name__ == '__main__':
    unittest.main()
