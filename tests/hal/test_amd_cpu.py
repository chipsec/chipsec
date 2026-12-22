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
from unittest.mock import MagicMock, Mock, patch

from chipsec.hal.amd.cpu import CPU
from chipsec.library.acpi_tables import ACPI_TABLE_APIC_PROCESSOR_LAPIC
from chipsec.library.cpu import VMM_NONE, VMM_KVM

TSEG_BASE = 0x7F000000
TSEG_MASK_8MB = 0xFFFFFF800000  # TSEGMASK [47:17], field position preserved


def make_amd_cpu():
    cs = MagicMock()
    cs.is_intel.return_value = False
    cs.is_amd.return_value = True
    return CPU(cs)


def lapic(proc_id, apic_id, flags=1):
    return ACPI_TABLE_APIC_PROCESSOR_LAPIC(0x00, 8, proc_id, apic_id, flags)


class TestAmdCpuApicTable(unittest.TestCase):
    @patch('chipsec.hal.amd.cpu.acpi.ACPI')
    def test_counts_enabled_unique_local_apics(self, mock_acpi):
        structs = [lapic(0, 0), lapic(1, 1), lapic(2, 1), lapic(3, 2, flags=0), Mock(Type=0x01), lapic(4, 3)]
        mock_acpi.return_value.get_parse_ACPI_table.return_value = [(None, Mock(apic_structs=structs), None, None)]
        self.assertEqual(make_amd_cpu().get_number_threads_from_APIC_table(), 3)

    @patch('chipsec.hal.amd.cpu.acpi.ACPI')
    def test_sockets_from_apic_table(self, mock_acpi):
        structs = [lapic(i, i) for i in range(16)]
        mock_acpi.return_value.get_parse_ACPI_table.return_value = [(None, Mock(apic_structs=structs), None, None)]
        cpu = make_amd_cpu()
        cpu.helper.cpuid.return_value = (0, 8, 0, 0)
        self.assertEqual(cpu.get_number_sockets_from_APIC_table(), 2)


class TestAmdCpuSmram(unittest.TestCase):
    def test_tseg_from_smmaddr_and_smmmask(self):
        cpu = make_amd_cpu()
        cpu.cs.register.read_field.side_effect = [TSEG_BASE, TSEG_MASK_8MB]
        self.assertEqual(cpu.get_TSEG(), (TSEG_BASE, TSEG_BASE + 0x7FFFFF, 0x800000))
        self.assertEqual([c[0][:2] for c in cpu.cs.register.read_field.call_args_list],
                         [('SMMADDR', 'TSEGBASE'), ('SMMMASK', 'TSEGMASK')])

    def test_tseg_size_matches_limit(self):
        cpu = make_amd_cpu()
        cpu.cs.register.read_field.side_effect = [0x80000000, 0xFFFFFFFE0000]  # 128KB
        base, limit, size = cpu.get_TSEG()
        self.assertEqual(size, 0x20000)
        self.assertEqual(limit - base + 1, size)

    def test_smrr_reads_smm_base_and_mask(self):
        cpu = make_amd_cpu()
        cpu.cs.register.read_field.side_effect = [TSEG_BASE, TSEG_MASK_8MB]
        self.assertEqual(cpu.get_SMRR(), (TSEG_BASE, TSEG_MASK_8MB))
        self.assertEqual([c[0][:2] for c in cpu.cs.register.read_field.call_args_list],
                         [('SMM_BASE', 'SMMBASE'), ('SMMMASK', 'TSEGMASK')])

    def test_smrr_smram_masks_base(self):
        cpu = make_amd_cpu()
        cpu.cs.register.read_field.side_effect = [TSEG_BASE | 0x6, TSEG_MASK_8MB]
        self.assertEqual(cpu.get_SMRR_SMRAM(), (TSEG_BASE, TSEG_BASE + 0x7FFFFF, 0x800000))

    def test_smrr_supported_requires_both_valid_bits(self):
        for avalid, tvalid, expected in [(1, 1, True), (1, 0, False), (0, 1, False)]:
            cpu = make_amd_cpu()
            cpu.cs.register.get_field.side_effect = lambda reg, val, field, a=avalid, t=tvalid: {'AVALID': a, 'TVALID': t}[field]
            with self.subTest(avalid=avalid, tvalid=tvalid):
                self.assertIs(cpu.check_SMRR_supported(), expected)

    def test_smram_prefers_smrr(self):
        cpu = make_amd_cpu()
        cpu.check_SMRR_supported = Mock(return_value=True)
        cpu.get_SMRR_SMRAM = Mock(return_value=(1, 2, 3))
        cpu.get_TSEG = Mock()
        self.assertEqual(cpu.get_SMRAM(), (1, 2, 3))
        cpu.get_TSEG.assert_not_called()

    def test_smram_falls_back_to_tseg_on_smrr_error(self):
        cpu = make_amd_cpu()
        cpu.check_SMRR_supported = Mock(side_effect=RuntimeError('no SMMMASK'))
        cpu.get_TSEG = Mock(return_value=(4, 5, 6))
        self.assertEqual(cpu.get_SMRAM(), (4, 5, 6))

    def test_smram_falls_back_to_tseg_when_smrr_unsupported(self):
        cpu = make_amd_cpu()
        cpu.check_SMRR_supported = Mock(return_value=False)
        cpu.get_TSEG = Mock(return_value=(4, 5, 6))
        self.assertEqual(cpu.get_SMRAM(), (4, 5, 6))

    def test_smram_zero_when_everything_fails(self):
        cpu = make_amd_cpu()
        cpu.check_SMRR_supported = Mock(return_value=False)
        cpu.get_TSEG = Mock(side_effect=RuntimeError('no SMMADDR'))
        self.assertEqual(cpu.get_SMRAM(), (0, 0, 0))


class TestAmdCpuTopology(unittest.TestCase):
    def test_vmm_detection(self):
        cpu = make_amd_cpu()
        cpu.helper.cpuid.side_effect = [(0, 0, 0x80000000, 0), (0, 0x4B4D564B, 0x564B4D56, 0x4D)]
        self.assertEqual(cpu.check_vmm(), VMM_KVM)
        cpu.helper.cpuid.side_effect = [(0, 0, 0, 0)]
        self.assertEqual(cpu.check_vmm(), VMM_NONE)

    def test_processor_counts(self):
        cpu = make_amd_cpu()
        cpu.helper.cpuid.side_effect = lambda eax, ecx: (0, {0: 2, 1: 16}[ecx], 0, 0)
        self.assertTrue(cpu.is_HT_active())
        self.assertEqual(cpu.get_number_physical_processor_per_package(), 8)

    def test_topology_groups_threads(self):
        cpu = make_amd_cpu()
        cpu.cs.helper.get_threads_count.return_value = 4
        # per thread: leaf 0xB ecx=1 (pkg shift 4), then ecx=0 (core shift 1)
        cpu.helper.cpuid.side_effect = [(4, 0, 0, 0), (1, 0, 0, 0), (4, 0, 0, 1), (1, 0, 0, 1),
                                        (4, 0, 0, 2), (1, 0, 0, 2), (4, 0, 0, 3), (1, 0, 0, 3)]
        self.assertEqual(cpu.get_cpu_topology(),
                         {'packages': {0: [0, 1, 2, 3]}, 'cores': {0: [0, 1], 1: [2, 3]}, 'threads': 4})


if __name__ == '__main__':
    unittest.main()
