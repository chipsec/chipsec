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
from unittest.mock import patch

from chipsec.cfg.parsers.ip.pci_device import PCIObj
from chipsec.hal.intel.spi import split_controller_arg
from chipsec.library.exceptions import HALInitializationError, UnimplementedAPIError
from chipsec.library.intel.spi import BIOS, ME
from tests.hal.intel.fake_spi import BASES, FIRST, SECOND, make_spi


class TestSPIDiscovery(unittest.TestCase):
    def test_no_controllers(self):
        with self.assertRaises(HALInitializationError):
            make_spi(instances=())

    def test_one_controller(self):
        _, spi = make_spi(instances=(FIRST,))
        self.assertEqual([c.instance for c in spi.get_controllers()], [FIRST])

    def test_enumeration_is_ordered_by_bdf_and_deduplicated(self):
        duplicate = PCIObj({'bus': 0, 'dev': 0x1F, 'fun': 5})
        no_bus = PCIObj({'bus': None, 'dev': 0x1F, 'fun': 5})
        _, spi = make_spi(instances=(SECOND, FIRST, duplicate, no_bus))
        self.assertEqual([c.bdf for c in spi.get_controllers()], ['00:1f.5', '80:1f.5'])

    def test_partial_initialization_reports_the_unavailable_controller(self):
        _, spi = make_spi(inaccessible=(FIRST,))
        with patch('chipsec.library.pci_instances.logger') as logger:
            self.assertEqual([c.instance for c in spi.get_controllers()], [SECOND])
        self.assertIn('00:1f.5', logger.return_value.log_important.call_args[0][0])
        with self.assertRaises(HALInitializationError):
            spi.get_controller(0)
        self.assertEqual(spi.get_controller(1).instance, SECOND)
        self.assertEqual(spi.describe_controllers(), '0 (00:1f.5, unavailable), 1 (80:1f.5)')

    def test_every_controller_inaccessible(self):
        with self.assertRaisesRegex(HALInitializationError, '00:1f.5.*80:1f.5'):
            make_spi(inaccessible=(FIRST, SECOND))


class TestSPISelection(unittest.TestCase):
    def test_selection_by_index_bdf_and_pciobj(self):
        _, spi = make_spi()
        for selector in (1, '1', '80:1f.5', '80:1F.5', SECOND):
            with self.subTest(selector=selector):
                self.assertIs(spi.get_controller(selector), spi.get_controllers()[1])

    def test_missing_and_unknown_selectors(self):
        _, spi = make_spi()
        unknown = PCIObj({'bus': 1, 'dev': 0, 'fun': 0})
        for selector in (None, 2, -1, '2', 'spi', '', '00:1f.6', unknown):
            with self.subTest(selector=selector), self.assertRaises(ValueError):
                spi.get_controller(selector)

    def test_sole_controller_needs_no_selector(self):
        _, spi = make_spi(instances=(SECOND,))
        self.assertEqual(spi.get_controller(None).instance, SECOND)

    def test_selector_is_needed_when_only_one_of_two_is_usable(self):
        _, spi = make_spi(inaccessible=(FIRST,))
        with self.assertRaisesRegex(ValueError, 'No SPI controller selected'):
            spi.get_controller(None)

    def test_ambiguous_bdf(self):
        other_rid = PCIObj({'bus': 0, 'dev': 0x1F, 'fun': 5, 'rid': 1})
        with patch.dict(BASES, {other_rid: 0xFC010000}):
            _, spi = make_spi(instances=(FIRST, other_rid))
        with self.assertRaisesRegex(ValueError, 'ambiguous'):
            spi.get_controller('00:1f.5')
        self.assertEqual(spi.get_controller(1).instance, other_rid)

    def test_manager_holds_no_controller_state(self):
        _, spi = make_spi()
        for name in ('instance', 'spi_base', 'frap', 'fdoc', 'fdod', 'read_spi', 'set_instance'):
            with self.subTest(name=name), self.assertRaises(UnimplementedAPIError):
                getattr(spi, name)

    def test_controller_identity_is_immutable(self):
        _, spi = make_spi()
        with self.assertRaises(AttributeError):
            spi.get_controller(0).instance = SECOND

    def test_split_controller_arg(self):
        self.assertEqual(split_controller_arg(['a', 'spi=00:1f.5', 'b']), ('00:1f.5', ['a', 'b']))
        self.assertEqual(split_controller_arg(['a']), (None, ['a']))
        with self.assertRaises(ValueError):
            split_controller_arg(['spi=0', 'spi=1'])


class TestSPIRegions(unittest.TestCase):
    def setUp(self):
        self.cs, self.spi = make_spi()
        self.cs.set_region(SECOND, 'FREG1_BIOS')
        self.second = self.spi.get_controller(1)

    def test_unused_region_is_absent(self):
        self.assertFalse(self.second.has_regions(BIOS))
        self.assertFalse(self.second.has_regions(ME, BIOS))
        self.assertTrue(self.second.has_regions(ME))
        self.assertTrue(self.spi.get_controller(0).has_regions(BIOS))

    def test_region_is_assumed_present_without_a_valid_descriptor(self):
        self.second.hsfs.get_field.side_effect = lambda field: 0
        self.assertTrue(self.second.has_regions(BIOS))

    def test_undefined_region_register_is_assumed_present(self):
        self.cs.register.is_defined.return_value = False
        self.assertTrue(self.second.has_regions(BIOS))

    def test_controllers_are_filtered_by_region(self):
        self.assertEqual([c.instance for c in self.spi.get_controllers(regions=(BIOS,))], [FIRST])
        self.assertEqual(len(self.spi.get_controllers()), 2)

    def test_selecting_a_controller_without_the_region_is_an_error(self):
        with self.assertRaisesRegex(ValueError, '80:1f.5 has no BIOS region'):
            self.spi.get_controller(1, regions=(BIOS,))
        self.assertIs(self.spi.get_controller(0, regions=(BIOS,)), self.spi.get_controllers()[0])


class TestSPIRouting(unittest.TestCase):
    def setUp(self):
        self.cs, self.spi = make_spi()
        self.first = self.spi.get_controller(0)
        self.second = self.spi.get_controller(1)

    def test_independent_spibar_and_register_caches(self):
        self.assertEqual(self.first.get_SPI_MMIO_base(), BASES[FIRST])
        self.assertEqual(self.second.get_SPI_MMIO_base(), BASES[SECOND])
        for name in ('hsfs', 'faddr', 'frap', 'fdoc', 'fdod', 'bioswe'):
            self.assertIsNot(getattr(self.first, name), getattr(self.second, name))

    def test_operations_only_touch_the_selected_spibar(self):
        operations = {
            'read': lambda c: c.read_spi(0x1000, 8),
            'write': lambda c: c.write_spi(0x1000, b'\x01\x02\x03\x04\x05'),
            'erase': lambda c: c.erase_spi_block(0x1000),
            'jedec': lambda c: c.get_SPI_JEDEC_ID(),
            'sfdp': lambda c: c.get_SPI_SFDP(),
        }
        for controller in (self.second, self.first, self.second):
            for name, operation in operations.items():
                with self.subTest(controller=controller.bdf, operation=name):
                    self.cs.mmio_log.clear()
                    operation(controller)
                    self.assertEqual(self.cs.bases_accessed(), {BASES[controller.instance]})

    def test_read_returns_data_from_the_selected_controller(self):
        self.assertEqual(self.second.read_spi(0, 4), BASES[SECOND].to_bytes(4, 'little'))

    def test_ptmesg_uses_register_offsets(self):
        self.cs.mmio_log.clear()
        self.first.ptmesg(0)
        base = BASES[FIRST]
        self.assertEqual(self.cs.mmio_log, [('write', base, 0xCC), ('read', base, 0xCC), ('read', base, 0xD0)])

    def test_disable_write_protection_writes_only_the_owned_control(self):
        self.assertTrue(self.second.disable_BIOS_write_protection())
        self.second.bioswe.write.assert_called_once_with(1)
        self.first.bioswe.write.assert_not_called()
        self.cs.control.get_list_by_name.assert_not_called()


if __name__ == '__main__':
    unittest.main()
