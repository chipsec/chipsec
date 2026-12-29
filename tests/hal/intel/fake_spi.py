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

"""Fake chipset with independent registers, controls and SPIBAR per SPI controller."""

from unittest.mock import Mock

from chipsec.cfg.parsers.ip.pci_device import PCIObj
from chipsec.hal.intel.spi import SPI

FIRST = PCIObj({'bus': 0, 'dev': 0x1F, 'fun': 5})
SECOND = PCIObj({'bus': 0x80, 'dev': 0x1F, 'fun': 5})
BASES = {FIRST: 0xFE010000, SECOND: 0xFD010000}

OFFSETS = {'HSFS': 0x04, 'HSFC': 0x06, 'FADDR': 0x08, 'FDATA0': 0x10, 'FDATA1': 0x14,
           'BIOS_PTINX': 0xCC, 'BIOS_PTDATA': 0xD0, 'FDOC': 0xB4, 'FDOD': 0xB8}


class FakeChipset:
    def __init__(self, instances=(FIRST, SECOND), inaccessible=()):
        self.registers = {}
        self.controls = {}
        self.mmio_log = []
        self.inaccessible = list(inaccessible)

        self.device = Mock()
        self.device.get_list_by_name.return_value = [Mock(instances=dict(enumerate(instances)))]
        self.register = Mock()
        self.register.get_instance_by_name.side_effect = self.get_register
        self.register.is_defined.return_value = True
        self.control = Mock()
        self.control.get_instance_by_name.side_effect = self.get_control

        mmio = Mock()
        mmio.is_MMIO_BAR_defined.return_value = True
        mmio.get_MMIO_BAR_base_address.side_effect = lambda name, instance: (BASES[instance], 0x200)
        mmio.read_MMIO_reg.side_effect = self.read_mmio
        mmio.write_MMIO_reg.side_effect = self.write_mmio
        self.hals = Mock()
        self.hals.mmio = mmio

    def get_register(self, name, instance):
        key = (name.split('.')[-1], instance)
        if key not in self.registers:
            reg = Mock()
            reg.name = key[0]
            reg.offset = OFFSETS.get(key[0], 0x100)
            reg.size = 4
            reg.read.return_value = 0xFFFFFFFF if instance in self.inaccessible else 0
            reg.read_field.return_value = 1
            reg.get_field.return_value = 0
            if key[0] == 'HSFS':
                reg.get_field.side_effect = lambda field, *args: 1 if field == 'FDV' else 0
            self.registers[key] = reg
        return self.registers[key]

    def set_region(self, instance, name, base=None, limit=None):
        """Set a FREG register; omit base and limit to mark the region unused."""
        fields = {'RB': 0x7FFF, 'RL': 0} if base is None else {'RB': base >> 12, 'RL': limit >> 12}
        self.get_register(name, instance).get_field.side_effect = fields.__getitem__

    def get_control(self, name, instance):
        key = (name, instance)
        if key not in self.controls:
            control = Mock()
            control.read.return_value = 0
            control.write.side_effect = lambda value, c=control: setattr(c.read, 'return_value', value)
            self.controls[key] = control
        return self.controls[key]

    def read_mmio(self, base, offset, size=4):
        self.mmio_log.append(('read', base, offset))
        # Data registers identify the SPIBAR they were read from
        return base if offset >= OFFSETS['FDATA0'] else 0

    def write_mmio(self, base, offset, value, size=4):
        self.mmio_log.append(('write', base, offset))

    def bases_accessed(self):
        return {base for (_, base, _) in self.mmio_log}


def make_spi(**kwargs):
    cs = FakeChipset(**kwargs)
    spi = SPI(cs)
    cs.hals.spi = spi
    return cs, spi
