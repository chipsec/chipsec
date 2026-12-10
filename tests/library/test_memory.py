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

from chipsec.library import memory


class TestMemoryConstants(unittest.TestCase):
    def test_boundaries_are_powers_of_two(self) -> None:
        for name in dir(memory):
            if name.startswith('BOUNDARY_'):
                with self.subTest(name=name):
                    value = getattr(memory, name)
                    self.assertEqual(value & (value - 1), 0)

    def test_alignment_masks(self) -> None:
        self.assertEqual(memory.ALIGNED_4KB + 1, memory.BOUNDARY_4KB)
        self.assertEqual(memory.ALIGNED_1MB + 1, memory.SIZE_1MB)
        self.assertEqual(memory.ALIGNED_256MB + 1, memory.SIZE_256MB)

    def test_sizes(self) -> None:
        self.assertEqual(memory.SIZE_1_5GB, memory.SIZE_1GB + memory.SIZE_512MB)
        self.assertEqual(memory.SIZE_4GB, memory.BOUNDARY_4GB)
        self.assertEqual(memory.MASK_64b, (1 << 64) - 1)


if __name__ == '__main__':
    unittest.main()
