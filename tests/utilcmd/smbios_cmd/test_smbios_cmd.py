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
from unittest.mock import Mock, patch

from chipsec.command import toLoad
from chipsec.utilcmd.smbios_cmd import smbios_cmd


def _make_cmd(args: str) -> smbios_cmd:
    cmd = smbios_cmd(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    cmd.smbios = Mock()
    return cmd


def _logged(cmd) -> list:
    return [c.args[0] for c in cmd.logger.log.call_args_list]


class TestSmbiosCommand(unittest.TestCase):
    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('entrypoint').requirements(), toLoad.All)

    def test_parse_get_arguments(self) -> None:
        cmd = _make_cmd('get decoded 17 -f')
        self.assertEqual((cmd.method, cmd.type, cmd._force_32), ('decoded', 17, True))
        cmd = _make_cmd('get')
        self.assertIsNone(cmd.type)
        self.assertFalse(cmd._force_32)

    def test_entrypoint_logs_present_structures(self) -> None:
        cmd = _make_cmd('entrypoint')
        cmd.smbios.smbios_2_pa = 0xF0000
        cmd.smbios.smbios_3_pa = None
        cmd.func()
        self.assertEqual(_logged(cmd), ['[CHIPSEC] SMBIOS Entry Point Structures', cmd.smbios.smbios_2_ep])

        cmd = _make_cmd('entrypoint')
        cmd.smbios.smbios_2_pa = None
        cmd.smbios.smbios_3_pa = 0xF1000
        cmd.func()
        self.assertEqual(_logged(cmd)[1:], [cmd.smbios.smbios_3_ep])

    def test_get_raw(self) -> None:
        cmd = _make_cmd('get raw 0')
        cmd.smbios.get_raw_structs.return_value = [b'\x00\x01', b'\x02\x03']
        cmd.smbios.get_header.side_effect = ['HEADER0', None]
        with patch('chipsec.utilcmd.smbios_cmd.print_buffer_bytes') as printer:
            cmd.func()
        cmd.smbios.get_raw_structs.assert_called_once_with(0, False)
        self.assertEqual(printer.call_count, 2)
        logged = _logged(cmd)
        self.assertIn('HEADER0', logged)
        self.assertEqual(logged.count('[CHIPSEC] Raw Data'), 2)

    def test_get_decoded(self) -> None:
        cmd = _make_cmd('get decoded 1 --force')
        cmd.smbios.get_decoded_structs.return_value = ['SYSTEM INFO']
        cmd.func()
        cmd.smbios.get_decoded_structs.assert_called_once_with(1, True)
        self.assertIn('SYSTEM INFO', _logged(cmd))

    def test_get_errors_and_empty(self) -> None:
        for structs, message in ((None, '[CHIPSEC] Error getting data'), ([], '[CHIPSEC] Structures not found')):
            with self.subTest(structs=structs):
                cmd = _make_cmd('get raw')
                cmd.smbios.get_raw_structs.return_value = structs
                cmd.func()
                self.assertEqual(_logged(cmd)[-1], message)

    def test_run_dispatches_when_table_found(self) -> None:
        cmd = _make_cmd('entrypoint')
        cmd.func = Mock()
        with patch('chipsec.utilcmd.smbios_cmd.SMBIOS') as smbios_cls:
            smbios_cls.return_value.find_smbios_table.return_value = True
            cmd.run()
        smbios_cls.assert_called_once_with(cmd.cs)
        self.assertIs(cmd.smbios, smbios_cls.return_value)
        cmd.func.assert_called_once()

    def test_run_stops_when_table_missing(self) -> None:
        cmd = _make_cmd('entrypoint')
        cmd.func = Mock()
        with patch('chipsec.utilcmd.smbios_cmd.SMBIOS') as smbios_cls:
            smbios_cls.return_value.find_smbios_table.return_value = False
            cmd.run()
        self.assertIn('[CHIPSEC] Unable to detect SMBIOS structure(s)', _logged(cmd))
        cmd.func.assert_not_called()

    def test_run_handles_exceptions(self) -> None:
        cmd = _make_cmd('entrypoint')
        cmd.func = Mock()
        error = RuntimeError('boom')
        with patch('chipsec.utilcmd.smbios_cmd.SMBIOS', side_effect=error):
            cmd.run()
        self.assertIs(_logged(cmd)[-1], error)
        cmd.func.assert_not_called()


if __name__ == '__main__':
    unittest.main()
