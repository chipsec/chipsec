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
from typing import Dict, List
from unittest.mock import patch

import chipsec_main
from chipsec import chipset
from chipsec.module import Module
from chipsec.testcase import ExitCode
from tests.software import mock_helper

# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset
ADL_P_PADCFGLOCK_GPP_B = 0xFD6E0080
ADL_P_PADCFGLOCKTX_GPP_B = 0xFD6E0084

# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (ADL-N / 600 Series PCH)
ADL_N_PADCFGLOCK_GPP_B = 0xFD6E0080
ADL_N_PADCFGLOCKTX_GPP_B = 0xFD6E0084
# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (TGL LP / 500 Series PCH-LP)
TGL_LP_PADCFGLOCK_GPP_B = 0xFD6E0080
TGL_LP_PADCFGLOCKTX_GPP_B = 0xFD6E0084
# SBREG_BAR (0xFD000000) + (port 0xAF << 16) + PADCFGLOCK/PADCFGLOCKTX offset (KBL-LP / SPT-LP)
KBL_LP_PADCFGLOCK_GPP_B = 0xFDAF00A8
KBL_LP_PADCFGLOCKTX_GPP_B = 0xFDAF00AC

# SBREG_BAR (0xFD000000) + (port 0xAF << 16) + PADCFGLOCK/PADCFGLOCKTX offset (SPT-LP / 100 Series LP PCH)
SPT_LP_PADCFGLOCK_GPP_B = 0xFDAF00A8
SPT_LP_PADCFGLOCKTX_GPP_B = 0xFDAF00AC
# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (RPL-P / 700 Series OP PCH)
RPL_P_PADCFGLOCK_GPP_B = 0xFD6E0080
RPL_P_PADCFGLOCKTX_GPP_B = 0xFD6E0084
# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (CML-U LP / 400 Series LP PCH)
CML_LP_PADCFGLOCK_GPP_B = 0xFD6E0088
CML_LP_PADCFGLOCKTX_GPP_B = 0xFD6E008C
# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (CML-H / 400 Series PCH-H)
CML_H_PADCFGLOCK_GPP_B = 0xFD6E0088
CML_H_PADCFGLOCKTX_GPP_B = 0xFD6E008C
# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (CNP-LP / 300 Series On-Package PCH)
CNP_LP_PADCFGLOCK_GPP_B = 0xFD6E0088
CNP_LP_PADCFGLOCKTX_GPP_B = 0xFD6E008C
# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (CFL S/H / 300 Series PCH-H)
CFL_H_PADCFGLOCK_GPP_B = 0xFD6E0088
CFL_H_PADCFGLOCKTX_GPP_B = 0xFD6E008C
GPP_B13 = 1 << 13

# SBREG_BAR (0xFD000000) + (port 0xAF << 16) + PADCFGLOCK/PADCFGLOCKTX offset (SKL/KBL S/H / 100/200 Series SPT-H/KBP-H PCH)
SPT_H_PADCFGLOCK_GPP_B = 0xFDAF0098
SPT_H_PADCFGLOCKTX_GPP_B = 0xFDAF009C

# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (JSL PCH)
JSL_PADCFGLOCK_GPP_B = 0xFD6E0090
JSL_PADCFGLOCKTX_GPP_B = 0xFD6E0094

# SBREG_BAR (0xFD000000) + (port 0x6E << 16) + PADCFGLOCK/PADCFGLOCKTX offset (EHL PCH)
EHL_PADCFGLOCK_GPP_B = 0xFD6E0080
EHL_PADCFGLOCKTX_GPP_B = 0xFD6E0084

# SBREG_BAR (0xD0000000) + (port 0xC5 << 16) + PADCFGLOCK/PADCFGLOCKTX offset (GLK NORTH community)
GLK_PADCFGLOCK = 0xD0C50080
GLK_PADCFGLOCKTX = 0xD0C50084
GLK_PLTRST = 1 << 22

# SBREG_BAR (0xE0000000) + (port 0x6D << 16) + PADCFGLOCK/PADCFGLOCKTX offset (ADL-S/RPL-S / 700 Series PCH)
ADL_S_PADCFGLOCK_GPP_B = 0xE06D0110
ADL_S_PADCFGLOCKTX_GPP_B = 0xE06D0114
# SBREG_BAR (0xE0000000) + (port 0x6D << 16) + PADCFGLOCK/PADCFGLOCKTX offset (ARL-S PCH, PoC a29f5bd)
ARL_S_PADCFGLOCK_GPP_B = 0xE06D0120
ARL_S_PADCFGLOCKTX_GPP_B = 0xE06D0124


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


class AdlPDidRangeHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621) with an ADL-P 600 Series PCH at the 0x5180 boundary DID."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x51808086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockAdlPDidRange(unittest.TestCase):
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
        self.helper = AdlPDidRangeHelper({ADL_P_PADCFGLOCK_GPP_B: padcfglock,
                                          ADL_P_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(ADL_P_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(ADL_P_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class AdlNHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621) with an ADL-N 600 Series PCH (0x5481)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x54818086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockAdlN(unittest.TestCase):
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
        self.helper = AdlNHelper({ADL_N_PADCFGLOCK_GPP_B: padcfglock,
                                  ADL_N_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(ADL_N_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(ADL_N_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class KblLpHelper(mock_helper.TestHelper):
    """KBL-U host bridge (0x5904), no PCH requirement (req_pch False)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x59048086
        if (bus, device, function) == (0, 0x1f, 0):
            return self._generate_size_ffs(size)
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockKblLp(unittest.TestCase):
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
        self.helper = KblLpHelper({KBL_LP_PADCFGLOCK_GPP_B: padcfglock,
                                   KBL_LP_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(KBL_LP_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(KBL_LP_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class SptLpHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621) with an SPT-LP 100 Series LP PCH (0x9D53)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x9D538086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockSptLp(unittest.TestCase):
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
        self.helper = SptLpHelper({SPT_LP_PADCFGLOCK_GPP_B: padcfglock,
                                   SPT_LP_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(SPT_LP_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(SPT_LP_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class RplPHelper(mock_helper.TestHelper):
    """RPL-P host bridge (0xA709) with a 700 Series On-Package PCH (0x519D)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0xA7098086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x519D8086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockRplP(unittest.TestCase):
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
        self.helper = RplPHelper({RPL_P_PADCFGLOCK_GPP_B: padcfglock,
                                  RPL_P_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(RPL_P_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(RPL_P_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class CmlULpHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with a CML-U/LP 400 Series PCH (0x0284).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config (no GPIO_COM0 conflict)
    while PCH auto-detection selects PCH_4XXLP by DID 0x0284 (real Jinlon hw).
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x02848086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockCmlULp(unittest.TestCase):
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
        self.helper = CmlULpHelper({CML_LP_PADCFGLOCK_GPP_B: padcfglock,
                                    CML_LP_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(CML_LP_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(CML_LP_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class CmlHHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with a CML-H 400 Series PCH (0x0684).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config (no GPIO_COM0 conflict)
    while PCH auto-detection selects PCH_4XXH by DID 0x0684.
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x06848086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockCmlH(unittest.TestCase):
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
        self.helper = CmlHHelper({CML_H_PADCFGLOCK_GPP_B: padcfglock,
                                  CML_H_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(CML_H_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(CML_H_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class CnpLpHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with a CNP-LP 300 Series On-Package PCH (0x9D84).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config while PCH
    auto-detection selects PCH_3XXOP by DID 0x9D84 (CNP-LP / PoC range).
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x9D848086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockCnpLp(unittest.TestCase):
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
        self.helper = CnpLpHelper({CNP_LP_PADCFGLOCK_GPP_B: padcfglock,
                                   CNP_LP_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(CNP_LP_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(CNP_LP_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class CflHHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with a CFL S/H 300 Series PCH (0xA306).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config while PCH
    auto-detection selects PCH_3XX by DID 0xA306.
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0xA3068086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockCflH(unittest.TestCase):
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
        self.helper = CflHHelper({CFL_H_PADCFGLOCK_GPP_B: padcfglock,
                                  CFL_H_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(CFL_H_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(CFL_H_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)



class SptHHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with a SPT-H 100 Series PCH (0xA143).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config while PCH
    auto-detection selects PCH_1XX by DID 0xA143 (SKL/KBL S/H / 100/200 Series).
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0xA1438086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockSptH(unittest.TestCase):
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
        self.helper = SptHHelper({SPT_H_PADCFGLOCK_GPP_B: padcfglock,
                                  SPT_H_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(SPT_H_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(SPT_H_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class JslHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with a JSL PCH (0x4D87).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config while PCH
    auto-detection selects PCH_JSL by DID 0x4D87.
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x4D878086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockJsl(unittest.TestCase):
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
        self.helper = JslHelper({JSL_PADCFGLOCK_GPP_B: padcfglock,
                                 JSL_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(JSL_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(JSL_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class EhlHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with an EHL PCH (0x4B00).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config while PCH
    auto-detection selects PCH_EHL by DID 0x4B00.
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x4B008086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockEhl(unittest.TestCase):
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
        self.helper = EhlHelper({EHL_PADCFGLOCK_GPP_B: padcfglock,
                                 EHL_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(EHL_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(EHL_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class GlkHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621, recognized CPU) with a GLK LPC PCH (0x31E8).

    Uses ADL-P CPU ID so chipsec2 loads a known CPU config while PCH
    auto-detection selects PCH_GLK by DID 0x31E8.
    """

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x31E88086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockGlk(unittest.TestCase):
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
        self.helper = GlkHelper({GLK_PADCFGLOCK: padcfglock,
                                 GLK_PADCFGLOCKTX: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GLK_PLTRST, GLK_PLTRST), ExitCode.OK)
        self.assertIn(GLK_PADCFGLOCK, self.helper.mmio_reads)
        self.assertIn(GLK_PADCFGLOCKTX, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class AdlSHelper(mock_helper.TestHelper):
    """ADL-S host bridge (0x4660) with a 700 Series PCH (0x7A8A, pch_7xx)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46608086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x7A8A8086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TglLpHelper(mock_helper.TestHelper):
    """TGL-U host bridge (0x9A14) with a 500 Series LP PCH (0xA08F, extended DID)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x9A148086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0xA08F8086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockTglLp(unittest.TestCase):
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
        self.helper = TglLpHelper({TGL_LP_PADCFGLOCK_GPP_B: padcfglock,
                                   TGL_LP_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(TGL_LP_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(TGL_LP_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class TestPltrstGpioLockAdlS(unittest.TestCase):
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
        self.helper = AdlSHelper({ADL_S_PADCFGLOCK_GPP_B: padcfglock,
                                  ADL_S_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(ADL_S_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(ADL_S_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


class ArlSHelper(mock_helper.TestHelper):
    """ADL-P host bridge (0x4621) with an ARL-S PCH (0x7E20)."""

    def __init__(self, mmio: Dict[int, int]) -> None:
        super().__init__()
        self.mmio = mmio
        self.mmio_reads: List[int] = []

    def read_pci_reg(self, bus: int, device: int, function: int, address: int, size: int) -> int:
        if (bus, device, function) == (0, 0, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x46218086
        if (bus, device, function) == (0, 0x1f, 0):
            if size == 1:
                return 0x86
            if size == 2:
                return 0x8086
            return 0x7E208086
        return super().read_pci_reg(bus, device, function, address, size)

    def read_mmio_reg(self, phys_address: int, size: int) -> int:
        self.mmio_reads.append(phys_address)
        return self.mmio.get(phys_address, 0xFFFFFFFF)


class TestPltrstGpioLockArlS(unittest.TestCase):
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
        self.helper = ArlSHelper({ARL_S_PADCFGLOCK_GPP_B: padcfglock,
                                  ARL_S_PADCFGLOCKTX_GPP_B: padcfglocktx})
        csm._helper = self.helper
        return csm.main()

    def test_passes_when_both_locks_set(self) -> None:
        self.assertEqual(self._run(GPP_B13, GPP_B13), ExitCode.OK)
        self.assertIn(ARL_S_PADCFGLOCK_GPP_B, self.helper.mmio_reads)
        self.assertIn(ARL_S_PADCFGLOCKTX_GPP_B, self.helper.mmio_reads)

    def test_fails_when_unlocked(self) -> None:
        self.assertEqual(self._run(0, 0), ExitCode.FAIL)


if __name__ == '__main__':
    unittest.main()
