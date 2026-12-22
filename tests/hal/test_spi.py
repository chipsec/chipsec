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
from unittest.mock import Mock

from chipsec.hal.intel.spi import SPI
from chipsec.library.exceptions import HALInitializationError

HSFS_NAME = '8086.SPI.SPIBAR.HSFS'


class FakeHsfs:
    size = 4

    def __init__(self, value):
        self.name = HSFS_NAME
        self._value = value

    def read(self):
        return self._value


def _make_cs(hsfs_values):
    # hsfs_values: ordered {instance: HSFS value}, one SPI device per instance in config order
    cs = Mock()
    devices = []
    for inst in hsfs_values:
        dev = Mock()
        dev.instances = {0: inst}
        devices.append(dev)
    cs.device.get_list_by_name.return_value = devices
    cs.hals.mmio.is_MMIO_BAR_defined.return_value = False

    def get_reg(name, inst):
        if name == HSFS_NAME:
            return FakeHsfs(hsfs_values[inst])
        return Mock()
    cs.register.get_instance_by_name.side_effect = get_reg
    return cs


class TestSpiInstances(unittest.TestCase):
    def test_all_flash_backed_controllers_are_listed(self) -> None:
        spi = SPI(_make_cs({'soc': 0x0204E880, 'pch': 0x6000}))
        self.assertEqual(spi.instance, 'pch')
        self.assertEqual(spi.instances, ['pch', 'soc'])
        self.assertEqual(spi.skipped_instances, [])

    def test_unreadable_preferred_controller_falls_back_and_is_recorded(self) -> None:
        spi = SPI(_make_cs({'soc': 0x0204E880, 'pch': 0xFFFFFFFF}))
        self.assertEqual(spi.instance, 'soc')
        self.assertEqual(spi.instances, ['soc'])
        self.assertEqual([s[0] for s in spi.skipped_instances], ['pch'])

    def test_unreadable_secondary_controller_is_recorded(self) -> None:
        spi = SPI(_make_cs({'soc': 0xFFFFFFFF, 'pch': 0x6000}))
        self.assertEqual(spi.instance, 'pch')
        self.assertEqual(spi.instances, ['pch'])
        self.assertEqual([s[0] for s in spi.skipped_instances], ['soc'])

    def test_no_flash_backed_controller_raises(self) -> None:
        with self.assertRaises(HALInitializationError):
            SPI(_make_cs({'soc': 0xFFFFFFFF, 'pch': 0xFFFFFFFF}))


if __name__ == '__main__':
    unittest.main()
