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

import os
import tempfile
import unittest
from unittest.mock import MagicMock

from chipsec.hal.common.uefi import UEFI

GUID = '8BE4DF61-93CA-11D2-AA0D-00E098032B8C'


class TestSetEfiVariableFromFile(unittest.TestCase):
    def setUp(self):
        self.uefi = UEFI(MagicMock())
        self.uefi.helper = MagicMock()
        self.uefi.helper.set_EFI_variable.return_value = 0
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name

    def _file(self, data):
        path = os.path.join(self.tmp, 'var.bin')
        with open(path, 'wb') as f:
            f.write(data)
        return path

    def test_writes_file_contents(self):
        self.assertEqual(self.uefi.set_EFI_variable_from_file('db', GUID, self._file(b'\x01\x02')), 0)
        self.uefi.helper.set_EFI_variable.assert_called_once_with('db', GUID, b'\x01\x02', None, None)

    def test_missing_file_does_not_write(self):
        missing = os.path.join(self.tmp, 'missing.bin')
        self.assertIsNone(self.uefi.set_EFI_variable_from_file('db', GUID, missing))
        self.uefi.helper.set_EFI_variable.assert_not_called()

    def test_no_filename_does_not_write(self):
        self.assertIsNone(self.uefi.set_EFI_variable_from_file('db', GUID, None))
        self.uefi.helper.set_EFI_variable.assert_not_called()

    def test_existing_empty_file_is_written(self):
        self.uefi.set_EFI_variable_from_file('db', GUID, self._file(b''))
        self.uefi.helper.set_EFI_variable.assert_called_once_with('db', GUID, b'', None, None)


if __name__ == '__main__':
    unittest.main()
