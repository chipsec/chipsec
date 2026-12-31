# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2010-2020, Intel Corporation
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
The configuration of the SPI controller, including protected ranges (PR0-PR4), is locked by HSFS[FLOCKDN] until reset.
If not locked, the controller configuration may be bypassed by reprogramming these registers.

This vulnerability (not setting FLOCKDN) is also checked by other tools, including  `flashrom <http://www.flashrom.org/>`_
and Copernicus by MITRE.

This module checks that the SPI Flash Controller configuration is locked.

Reference:
    - `flashrom <http://www.flashrom.org/>`_
    - `Copernicus: Question Your Assumptions about BIOS Security <http://www.mitre.org/capabilities/cybersecurity/overview/cybersecurity-blog/copernicus-question-your-assumptions-about>`_

Usage:
    ``chipsec_main -m common.spi_lock``

Examples:
    >>> chipsec_main.py -m common.spi_lock

Registers used:
    - FlashLockDown (control)
    - SpiWriteStatusDis (control)

"""

from chipsec.library.exceptions import CSReadError, HALInitializationError, HALNotFoundError
from chipsec.module_common import BaseModule, BIOS
from chipsec.library.returncode import ModuleResult
from typing import List

TAGS = [BIOS]
METADATA_TAGS = ['OPENSOURCE', 'IA', 'COMMON', 'SPI_LOCK']


class spi_lock(BaseModule):

    def __init__(self):
        super(spi_lock, self).__init__()

    def is_supported(self) -> bool:
        try:
            controllers = self.cs.hals.spi.get_controllers()
        except (HALNotFoundError, HALInitializationError, CSReadError) as err:
            self.logger.log_important(f'SPI HAL is not initialized ({err}). Skipping module.')
            return False
        self.controllers = []
        for controller in controllers:
            flockdn = self.cs.control.get_instance_by_name('FlashLockDown', controller.instance)
            if not flockdn:
                self.logger.log_important(f'FlashLockDown control not defined for {controller}.  Skipping controller.')
                continue
            wrsdis = self.cs.control.get_instance_by_name('SpiWriteStatusDis', controller.instance)
            self.controllers.append((controller, flockdn, wrsdis))
        return bool(self.controllers)

    def check_spi_lock(self, flockdn, wrsdis) -> ModuleResult:
        res = ModuleResult.PASSED
        if wrsdis:
            wsrdis_value = wrsdis.read()
            wrsdis.print()
            if wsrdis_value == 1:
                self.logger.log_good('SPI write status disable set.')
            else:
                res = ModuleResult.FAILED
                self.result.setStatusBit(self.result.status.ACCESS_RW)
                self.logger.log_bad('SPI write status disable not set.')

        vlockdn_value = flockdn.read()
        flockdn.print()
        if vlockdn_value == 1:
            self.logger.log_good('SPI Flash Controller configuration is locked')
        else:
            res = ModuleResult.FAILED
            self.result.setStatusBit(self.result.status.LOCKS)
            self.logger.log_bad('SPI Flash Controller configuration is not locked')

        if res == ModuleResult.FAILED:
            self.logger.log_failed('SPI Flash Controller not locked correctly.')
        elif res == ModuleResult.PASSED:
            self.logger.log_passed('SPI Flash Controller locked correctly.')
        else:
            self.logger.log_warning('Unable to determine if SPI Flash Controller is locked correctly.')

        return res

    def run(self, module_argv: List[str]) -> int:
        self.logger.start_test('SPI Flash Controller Configuration Locks')
        self.res = ModuleResult.PASSED
        for (controller, flockdn, wrsdis) in self.controllers:
            self.logger.log(f'[*] Checking {controller}')
            try:
                self.update_res(self.check_spi_lock(flockdn, wrsdis))
            except CSReadError as err:
                self.logger.log_warning(f'Unable to read register: {err}')
                self.result.setStatusBit(self.result.status.VERIFY)
                self.update_res(ModuleResult.WARNING)
        return self.result.getReturnCode(self.res)
