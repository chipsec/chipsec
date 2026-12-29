# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2010-2021, Intel Corporation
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


"""
The SPI Flash Descriptor indicates read/write permissions for devices to access regions of the flash memory.
This module simply reads the Flash Descriptor and checks that software cannot modify the Flash Descriptor itself.
If software can write to the Flash Descriptor, then software could bypass any protection defined by it.
While often used for debugging, this should not be the case on production systems.

This module checks that software cannot write to the flash descriptor.

Usage:
    ``chipsec_main -m common.spi_desc``

Examples:
    >>> chipsec_main.py -m common.spi_desc

Registers used:
    - FRAP.BRRA
    - FRAP.BRWA

"""

from chipsec.library.exceptions import CSReadError, HALInitializationError, HALNotFoundError
from chipsec.module_common import BaseModule, BIOS
from chipsec.library.returncode import ModuleResult
from chipsec.library.intel.spi import FLASH_DESCRIPTOR
from typing import List

TAGS = [BIOS]
METADATA_TAGS = ['OPENSOURCE', 'IA', 'COMMON', 'SPI_DESC']


class spi_desc(BaseModule):

    def __init__(self):
        BaseModule.__init__(self)
        self.cs.set_scope({
            "FRAP": "8086.SPI.SPIBAR",
        })

    def is_supported(self) -> bool:
        try:
            controllers = self.cs.hals.spi.get_controllers()
        except (HALNotFoundError, HALInitializationError, CSReadError) as err:
            self.logger.log_important(f'SPI HAL is not initialized ({err}). Skipping module.')
            return False
        self.controllers = []
        for controller in controllers:
            frap = self.cs.register.get_instance_by_name('FRAP', controller.instance)
            if frap.has_field('BRRA') and frap.has_field('BRWA'):
                self.controllers.append((controller, frap))
            else:
                self.logger.log_important(f'FRAP register or FRAP.BRWA/FRAP.BRRA fields not defined for {controller}.  Skipping controller.')
        return bool(self.controllers)

    def check_flash_access_permissions(self, frap) -> ModuleResult:
        res = ModuleResult.PASSED
        frap.read()
        frap.print()
        brra = frap.get_field('BRRA')
        brwa = frap.get_field('BRWA')

        self.logger.log(f'[*] Software access to SPI flash regions: read = 0x{brra:02X}, write = 0x{brwa:02X}')
        if brwa & (1 << FLASH_DESCRIPTOR):
            res = ModuleResult.FAILED
            self.result.setStatusBit(self.result.status.ACCESS_RW)
            self.logger.log_bad('Software has write access to SPI flash descriptor')

        self.logger.log('')
        if ModuleResult.PASSED == res:
            self.logger.log_passed('SPI flash permissions prevent SW from writing to flash descriptor')
        elif ModuleResult.FAILED == res:
            self.logger.log_failed('SPI flash permissions allow SW to write flash descriptor')
            self.logger.log_important('System may be using alternative protection by including descriptor region in SPI Protected Range Registers')

        return res

    def run(self, module_argv: List[str]) -> int:
        self.logger.start_test('SPI Flash Region Access Control')
        self.res = ModuleResult.PASSED
        for (controller, frap) in self.controllers:
            self.logger.log(f'[*] Checking {controller}')
            try:
                self.update_res(self.check_flash_access_permissions(frap))
            except CSReadError as err:
                self.logger.log_warning(f'Unable to read register: {err}')
                self.result.setStatusBit(self.result.status.VERIFY)
                self.update_res(ModuleResult.WARNING)
        return self.result.getReturnCode(self.res)
