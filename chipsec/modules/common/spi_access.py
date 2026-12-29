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
#
# Authors:
#  Yuriy Bulygin
#  Erik Bjorge
#


"""
SPI Flash Region Access Control

Checks SPI Flash Region Access Permissions programmed in the Flash Descriptor of every SPI controller

Usage:
    ``chipsec_main -m common.spi_access``

Examples:
    >>> chipsec_main.py -m common.spi_access

Registers used:
    - 8086.SPI.HSFS.FDV
    - 8086.SPI.FRAP.BRWA

.. important::
    - Some platforms may use alternate means of protecting these regions.
      Consider this when assessing results.

"""

from chipsec.library.exceptions import CSReadError, HALInitializationError, HALNotFoundError
from chipsec.module_common import BaseModule, BIOS
from chipsec.library.returncode import ModuleResult, max_result_priority
from chipsec.library.intel.spi import GBE, PLATFORM_DATA, ME, FLASH_DESCRIPTOR
from typing import List

TAGS = [BIOS]
METADATA_TAGS = ['OPENSOURCE', 'IA', 'COMMON', 'SPI_ACCESS']


class spi_access(BaseModule):

    def __init__(self):
        BaseModule.__init__(self)
        self.cs.set_scope({
            "HSFS": "8086.SPI.SPIBAR",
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
            hsfs = self.cs.register.get_instance_by_name('HSFS', controller.instance)
            if frap and frap.has_field('BRWA') and hsfs and hsfs.has_field('FDV'):
                self.controllers.append((controller, frap, hsfs))
            else:
                self.logger.log_important(f'HSFS.FDV or FRAP.BRWA registers not defined for {controller}.  Skipping controller.')
        return bool(self.controllers)

    def check_flash_access_permissions(self, controller, frap, hsfs) -> ModuleResult:
        res = ModuleResult.PASSED
        brwa = frap.read_field('BRWA')
        fdv = hsfs.read_field('FDV') == 1

        if not fdv:
            self.logger.log("[*] Flash Descriptor Valid bit is not set")

        if brwa & (1 << PLATFORM_DATA) and controller.has_regions(PLATFORM_DATA):
            self.logger.log("[*] Software has write access to Platform Data region in SPI flash (it's platform specific)")

        if brwa & (1 << GBE) and controller.has_regions(GBE):
            res = max_result_priority(res, ModuleResult.WARNING)
            self.result.setStatusBit(self.result.status.ACCESS_RW)
            self.logger.log_warning("Software has write access to GBe region in SPI flash")

        if brwa & (1 << FLASH_DESCRIPTOR):
            res = max_result_priority(res, ModuleResult.FAILED)
            self.result.setStatusBit(self.result.status.ACCESS_RW)
            self.logger.log_bad("Software has write access to SPI flash descriptor")

        if brwa & (1 << ME) and controller.has_regions(ME):
            res = max_result_priority(res, ModuleResult.FAILED)
            self.result.setStatusBit(self.result.status.ACCESS_RW)
            self.logger.log_bad("Software has write access to Management Engine (ME) region in SPI flash")

        if fdv:
            if ModuleResult.PASSED == res:
                self.logger.log_good("SPI Flash Region Access Permissions in flash descriptor look ok")
            elif ModuleResult.FAILED == res:
                self.logger.log_failed('SPI Flash Region Access Permissions are not programmed securely in flash descriptor')
                self.logger.log_important('System may be using alternative protection by including descriptor region in SPI Protected Range Registers')
                self.logger.log_important('If using alternative protections, this can be considered a WARNING')
            elif ModuleResult.WARNING == res:
                self.logger.log_warning("Certain SPI flash regions are writeable by software")
        else:
            res = max_result_priority(res, ModuleResult.WARNING)
            self.result.setStatusBit(self.result.status.UNSUPPORTED_FEATURE)
            self.logger.log_warning("Either flash descriptor is not valid or not present on this system")

        return res

    def run(self, module_argv: List[str]) -> int:
        self.logger.start_test('SPI Flash Region Access Control')
        self.res = ModuleResult.PASSED
        for (controller, frap, hsfs) in self.controllers:
            self.logger.log(f'[*] Checking {controller}')
            try:
                controller.display_SPI_Ranges_Access_Permissions()
                self.update_res(self.check_flash_access_permissions(controller, frap, hsfs))
            except CSReadError as err:
                self.logger.log_warning(f'Unable to read register: {err}')
                self.result.setStatusBit(self.result.status.VERIFY)
                self.update_res(ModuleResult.WARNING)
        return self.result.getReturnCode(self.res)
