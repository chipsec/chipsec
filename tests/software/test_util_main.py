# CHIPSEC: Platform Security Assessment Framework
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
from unittest.mock import Mock, patch

import chipsec_util
from chipsec.library.exceptions import CSReadError
from chipsec.testcase import ExitCode


class TestUtilSetUpFailure(unittest.TestCase):
    """A command whose set_up() raises must fail the run and unload the driver."""

    def run_util(self, *flags):
        chipset = Mock()
        command = Mock()
        command.return_value.requirements.return_value.load_driver.return_value = '-n' not in flags
        command.return_value.set_up.side_effect = CSReadError('No SPI device found')
        with patch('chipsec_util.cs', return_value=chipset), patch('chipsec_util.logger'):
            util = chipsec_util.ChipsecUtil({
                'commands': {'spi': command}, '_cmd': 'spi', '_cmd_args': ['info'],
                'verbose': False, 'hal': False, 'debug': False, 'vverbose': False, 'log': None,
                '_autolog_disable': True, '_return_codes': False, '_show_banner': False,
                '_no_driver': '-n' in flags, '_load_config': True, '_platform': None, '_pch': None,
                '_helper': None, '_ignore_platform': False, '_mfgid': None}, [])
            code = util.main()
        command.return_value.run.assert_not_called()
        return code, chipset

    def test_exit_code_and_driver_unloaded(self):
        code, chipset = self.run_util()
        self.assertEqual(ExitCode.EXCEPTION, code)
        chipset.destroy_helper.assert_called_once_with()

    def test_no_driver_to_unload(self):
        code, chipset = self.run_util('-n')
        self.assertEqual(ExitCode.EXCEPTION, code)
        chipset.destroy_helper.assert_not_called()


if __name__ == '__main__':
    unittest.main()
