# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2026, 3mdeb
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

"""Run common.pltrst_gpio_lock end to end against emulated platforms.

The platform and PCH are detected from the emulated PCI IDs, so these tests
cover the platform XML mapping (sideband port, register offsets and SBREG_BAR)
in addition to the module logic.
"""

import unittest
from typing import Dict, List, Optional, Tuple, Type
from unittest.mock import patch

import chipsec_main
from chipsec import chipset
from chipsec.module import Module
from chipsec.testcase import ExitCode
from tests.software import mock_helper

# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset
ADL_P_PADCFGLOCK_GPP_B = 0xFD6E0080
ADL_P_PADCFGLOCKTX_GPP_B = 0xFD6E0084
GPP_B13 = 1 << 13

# SBREG_BAR fixed_address from pch_5xxlp.xml (0xFD000000) + (port 0x6E << 16) + offset
TGL_U_PADCFGLOCK_GPP_B = 0xFD6E0080
TGL_U_PADCFGLOCKTX_GPP_B = 0xFD6E0084

# SBREG_BAR fixed_address from the arl.xml IOE P2SBC (0x5FF0000000) + (port 0x6D << 16) + offset.
# pch_8xx.xml declares the same address, but that entry is not the one used here.
ARL_S_PADCFGLOCK_GPP_B = 0x5FF06D0120
ARL_S_PADCFGLOCKTX_GPP_B = 0x5FF06D0124

# mtl.xml has no fixed SBREG_BAR, so it is read from the P2SB after unhiding it:
# SBREG_BAR (MTL_SBREG_BAR) + (port 0xD5 << 16) + offset
MTL_SBREG_BAR = 0xFD000000
MTL_PADCFGLOCK_GPP_B = 0xFDD50110
MTL_PADCFGLOCKTX_GPP_B = 0xFDD50114
P2SB_BDF = (0, 0x1F, 1)
# HIDE bit per P2SB register offset (P2SB/p2sbc0.xml): P2SBC (word) and P2SB_HIDE (byte).
# The HAL currently writes P2SBC; P2SB_HIDE is modelled too so the tests also accept a HAL that uses it.
P2SB_HIDE_BITS = {0xE0: 1 << 8, 0xE1: 1}


class AdlPHelper(mock_helper.TestHelper):
    """ADL-P/H host bridge (0x4621) with an ADL-P 600 Series PCH (0x5182)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockAdlP(unittest.TestCase):
    def setUp(self) -> None:
        chipset._chipset = None
        patcher = patch.object(Module, 'update_module_ids_file')
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        chipset._chipset = None

    def _run(self, padcfglock: int, padcfglocktx: int) -> int:
        args = ['-m', 'common.pltrst_gpio_lock']
        csm = chipsec_main.ChipsecMain(chipsec_main.parse_args(args), args)
        self.helper = AdlPHelper({ADL_P_PADCFGLOCK_GPP_B: padcfglock,
                                  ADL_P_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(ADL_P_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(ADL_P_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_only_padcfglock_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, 0), ExitCode.FAIL)

    def test_fails_when_only_padcfglocktx_set(self) -> None:
        self.assertEqual(self._run(0, GPP_B13), ExitCode.FAIL)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)

    def test_ignores_other_pads_in_group(self) -> None:
        others = 0xFFFFFFFF & ~GPP_B13
        self.assertEqual(self._run(others, others), ExitCode.FAIL)


class PlatformHelper(mock_helper.TestHelper):
    """Emulated host bridge and 00:1F.0 device IDs, CPUID signature and MMIO contents.

    A device ID of None makes that function read as absent.
    """

    HOST_DID: int
    LPC_DID: Optional[int]
    CPUID_EAX: Optional[int] = None

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        ids = {(0, 0, 0): self.HOST_DID, (0, 0x1F, 0): self.LPC_DID}
        if (bus, device, function) in ids:
            did = ids[(bus, device, function)]
            if did is None:
                return self._generate_size_ffs(size)
            if address == 0:
                return {1: 0x86, 2: 0x8086}.get(size, (did << 16) | 0x8086)
        return super().read_pci_reg(bus, device, function, address, size)

    def cpuid(self, eax: int, ecx: int):
        regs = super().cpuid(eax, ecx)
        if self.CPUID_EAX is not None and (eax, ecx) == (1, 0):
            return (self.CPUID_EAX, regs[1], regs[2], regs[3])
        return regs

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TglUHelper(PlatformHelper):
    """TGL UP3 host bridge (0x9A14) with a 500 Series PCH-LP (0xA082).

    tglu.xml has no CPUID detection value. The default TestHelper CPUID (0x906A2) is in
    adl.xml's range, so detection relies on the host DID; the tests assert the detected platform.
    """

    HOST_DID = 0x9A14
    LPC_DID = 0xA082


class ArlSHelper(PlatformHelper):
    """Arrow Lake S host bridge (0x7D1A) with an 800 Series PCH (Z890, 0x7F04)."""

    HOST_DID = 0x7D1A
    LPC_DID = 0x7F04
    CPUID_EAX = 0xC0662


class MtlHelper(PlatformHelper):
    """MTL-U host bridge (0x7D00), SoC configuration only (req_pch="False").

    00:1F.0 reads as absent so no PCH configuration is layered on top. The P2SB starts
    hidden; clearing its HIDE bit makes it respond, and SBREG_BAR then reads MTL_SBREG_BAR.
    With unhide_blocked, HIDE writes are ignored and the P2SB stays hidden. Any other PCI
    write goes to TestHelper, which rejects it.
    """

    HOST_DID = 0x7D00
    LPC_DID = None
    CPUID_EAX = 0xA06A4

    def __init__(self, mmio: Dict[int, int], unhide_blocked: bool = False) -> None:
        super().__init__(mmio)
        self.unhide_blocked = unhide_blocked
        self.p2sb_hidden = True
        self.hide_transitions: List[bool] = []
        self.p2sb_writes: List[Tuple[int, int]] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == P2SB_BDF:
            if self.p2sb_hidden:
                return self._generate_size_ffs(size)
            return MTL_SBREG_BAR if address == 0x10 else 0
        return super().read_pci_reg(bus, device, function, address, size)

    def write_pci_reg(self, bus: int, device: int, function: int, address: int, value: int, size: int) -> bool:
        if (bus, device, function) != P2SB_BDF or address not in P2SB_HIDE_BITS:
            return super().write_pci_reg(bus, device, function, address, value, size)
        self.p2sb_writes.append((address, value))
        hidden = bool(value & P2SB_HIDE_BITS[address])
        if not self.unhide_blocked and hidden != self.p2sb_hidden:
            self.p2sb_hidden = hidden
            self.hide_transitions.append(hidden)
        return True


class PltrstPlatformTests:
    """End-to-end checks shared by each emulated platform.

    Subclasses set the helper, the expected register addresses and DETECTED_PLATFORM, the
    (code, longname) of the platform XML sku entry that detection must select.
    """

    HELPER: Type[PlatformHelper]
    PADCFGLOCK: int
    PADCFGLOCKTX: int
    DETECTED_PLATFORM: Tuple[str, str]

    def setUp(self) -> None:
        chipset._chipset = None
        patcher = patch.object(Module, 'update_module_ids_file')
        patcher.start()
        self.addCleanup(patcher.stop)

    def tearDown(self) -> None:
        chipset._chipset = None

    def _run_helper(self, helper: PlatformHelper) -> int:
        args = ['-m', 'common.pltrst_gpio_lock', '-nl']
        csm = chipsec_main.ChipsecMain(chipsec_main.parse_args(args), args)
        self.helper = helper
        csm._helper = helper
        return csm.main()

    def _run(self, padcfglock: int, padcfglocktx: int) -> int:
        return self._run_helper(self.HELPER({self.PADCFGLOCK: padcfglock, self.PADCFGLOCKTX: padcfglocktx}))

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        cfg = chipset.cs().Cfg
        # longname tells a host DID match apart from the CPUID fallback, which reports '<code> Generic'
        self.assertEqual((cfg.code, cfg.longname), self.DETECTED_PLATFORM)
        self.assertIn(self.PADCFGLOCK, self.helper.mmio_reads)
        self.assertIn(self.PADCFGLOCKTX, self.helper.mmio_reads)

    def test_fails_when_only_padcfglock_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, 0), ExitCode.FAIL)

    def test_fails_when_only_padcfglocktx_set(self) -> None:
        self.assertEqual(self._run(0, GPP_B13), ExitCode.FAIL)

    def test_ignores_other_pads_in_padcfglock(self) -> None:
        self.assertEqual(self._run(0xFFFFFFFF & ~GPP_B13, GPP_B13), ExitCode.FAIL)

    def test_ignores_other_pads_in_padcfglocktx(self) -> None:
        self.assertEqual(self._run(GPP_B13, 0xFFFFFFFF & ~GPP_B13), ExitCode.FAIL)

    def test_errors_when_registers_read_all_ones(self) -> None:
        self.assertEqual(self._run_helper(self.HELPER({})), ExitCode.ERROR)
        self.assertIn(self.PADCFGLOCK, self.helper.mmio_reads)


class TestPltrstGpioLockTglU(PltrstPlatformTests, unittest.TestCase):
    HELPER = TglUHelper
    PADCFGLOCK = TGL_U_PADCFGLOCK_GPP_B
    PADCFGLOCKTX = TGL_U_PADCFGLOCKTX_GPP_B
    DETECTED_PLATFORM = ('TGLU', 'TGL UP3 4 Cores')


class TestPltrstGpioLockArlS(PltrstPlatformTests, unittest.TestCase):
    HELPER = ArlSHelper
    PADCFGLOCK = ARL_S_PADCFGLOCK_GPP_B
    PADCFGLOCKTX = ARL_S_PADCFGLOCKTX_GPP_B
    DETECTED_PLATFORM = ('ARL', 'Arrow Lake S 8-16')


class TestPltrstGpioLockMtl(PltrstPlatformTests, unittest.TestCase):
    HELPER = MtlHelper
    PADCFGLOCK = MTL_PADCFGLOCK_GPP_B
    PADCFGLOCKTX = MTL_PADCFGLOCKTX_GPP_B
    DETECTED_PLATFORM = ('MTL', 'MTL-U 282')

    def test_p2sb_is_hidden_again_after_run(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertEqual(self.helper.hide_transitions, [False, True])
        for address, value in self.helper.p2sb_writes:
            self.assertEqual(value & ~P2SB_HIDE_BITS[address], 0)

    def test_errors_when_p2sb_cannot_be_unhidden(self) -> None:
        mmio = {MTL_PADCFGLOCK_GPP_B: GPP_B13, MTL_PADCFGLOCKTX_GPP_B: GPP_B13}
        self.assertEqual(self._run_helper(MtlHelper(mmio, unhide_blocked=True)), ExitCode.ERROR)
        self.assertEqual(self.helper.mmio_reads, [])


if __name__ == '__main__':
    unittest.main()
