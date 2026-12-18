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

from chipsec.library.exceptions import ControlError, CSReadError, HALInitializationError, HALNotFoundError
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
            spi = self.cs.hals.spi
        except (HALNotFoundError, HALInitializationError, CSReadError) as err:
            self.logger.log_important(f'SPI HAL is not initialized ({err}). Skipping module.')
            return False
        self.skipped_instances = spi.skipped_instances
        self.controllers = []
        for instance in spi.instances:
            flockdn = self.cs.control.get_instance_by_name('FlashLockDown', instance)
            if flockdn:
                wrsdis = self.cs.control.get_instance_by_name('SpiWriteStatusDis', instance)
                self.controllers.append((instance, flockdn, wrsdis))
        if not self.controllers:
            self.logger.log_important('FlashLockDown control not defined for any SPI controller.  Skipping module.')
            return False
        return True

    def check_controller_lock(self, flockdn, wrsdis) -> int:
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
        return res

    def check_spi_lock(self) -> int:
        res = ModuleResult.PASSED
        for instance, flockdn, wrsdis in self.controllers:
            self.logger.log(f'[*] SPI controller: {instance}')
            try:
                if self.check_controller_lock(flockdn, wrsdis) == ModuleResult.FAILED:
                    res = ModuleResult.FAILED
            except (CSReadError, ControlError) as err:
                self.logger.log_warning(f'Unable to read register: {err}')
                self.result.setStatusBit(self.result.status.VERIFY)
                if res == ModuleResult.PASSED:
                    res = ModuleResult.WARNING

        for instance, reason in self.skipped_instances:
            self.logger.log_warning(f'SPI controller [{instance}] was not checked: {reason}')
        if self.skipped_instances and res == ModuleResult.PASSED:
            self.result.setStatusBit(self.result.status.VERIFY)
            res = ModuleResult.WARNING

        if res == ModuleResult.FAILED:
            self.logger.log_failed('SPI Flash Controller not locked correctly.')
        elif res == ModuleResult.PASSED:
            self.logger.log_passed('SPI Flash Controller locked correctly.')
        else:
            self.logger.log_warning('Unable to determine if all SPI Flash Controllers are locked correctly.')

        return self.result.getReturnCode(res)

    def run(self, module_argv: List[str]) -> int:
        self.logger.start_test('SPI Flash Controller Configuration Locks')
        self.res = self.check_spi_lock()
        return self.res
