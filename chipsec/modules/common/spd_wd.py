# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2019, Eclypsium, Inc.
# Copyright (c) 2019-2021, Intel Corporation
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

"""
This module checks that SPD Write Disable bit in SMBus controller has been set

References:
    Intel 8 Series/C220 Series Chipset Family Platform Controller Hub datasheet
    Intel 300 Series Chipset Families Platform Controller Hub datasheet

This module checks the following:

    HCFG.SPD_WD

The module returns the following results:

    PASSED : HCFG.SPD_WD is set

    FAILED : HCFG.SPD_WD is not set and SPDs were detected

    INFORMATION: HCFG.SPD_WD is not set, but no SPDs were detected

    WARNING: HCFG.SPD_WD is not set, and SPDs cannot be detected because the SMBus host interface is not available

Hardware registers used:

    HCFG

Usage:
    ``chipsec_main -m common.spd_wd``

Examples:
    >>> chipsec_main.py -m common.spd_wd

.. NOTE::
    This module will only run if:
        - SMBUS device is enabled
        - HCFG.SPD_WD is defined for the platform
"""

from chipsec.module_common import BaseModule, BIOS
from chipsec.library.returncode import ModuleResult
from typing import List

TAGS = [BIOS]
METADATA_TAGS = ['OPENSOURCE', 'IA', 'COMMON', 'SPD_WD']


class spd_wd(BaseModule):

    def __init__(self):
        BaseModule.__init__(self)
        self.cs.set_scope({
            'HCFG': '8086.SMBUS*',
            'SMBUS': '8086',
        })

    def is_supported(self) -> bool:
        self.hcfg = self.cs.register.get_list_by_name('HCFG').filter_with_field('SPD_WD')
        if self.hcfg:
            return True
        self.logger.log_important('SMBUS*.HCFG.SPD_WD is not available. Skipping test.')
        return False

    def check_spd_wd(self) -> int:
        try:
            _spd = self.cs.hals.spd
        except BaseException as msg:
            self.logger.log_error(msg)
            self.result.setStatusBit(self.result.status.INFORMATION)
            self.res = self.result.getReturnCode(ModuleResult.ERROR)
            return self.res
        spd_wd_reg = self.cs.register.get_list_by_name('HCFG')
        spd_wd_reg.read_and_print()
        spd_wd_mask = spd_wd_reg[0].get_field_mask("SPD_WD", True)

        if spd_wd_reg.is_all_value(spd_wd_mask, spd_wd_mask):
            self.logger.log_passed('SPD Write Disable is set')
            self.res = ModuleResult.PASSED
        else:
            if not _spd.smbus.is_host_interface_available():
                self.logger.log_warning('SPD Write Disable is not set, and SPDs cannot be detected: '
                                        'the SMBus host interface is not available')
                self.result.setStatusBit(self.result.status.VERIFY)
                self.res = ModuleResult.WARNING
            elif _spd.detect():
                self.logger.log_failed('SPD Write Disable is not set and SPDs were detected')
                self.result.setStatusBit(self.result.status.POTENTIALLY_VULNERABLE)
                self.res = ModuleResult.FAILED
            else:
                self.logger.log_information('SPD Write Disable is not set, but no SPDs detected')
                self.result.setStatusBit(self.result.status.INFORMATION)
                self.res = ModuleResult.INFORMATION

        return self.result.getReturnCode(self.res)

    def run(self, module_argv: List[str]) -> int:
        self.logger.start_test('SPD Write Disable')
        self.logger.log('')
        return self.check_spd_wd()
