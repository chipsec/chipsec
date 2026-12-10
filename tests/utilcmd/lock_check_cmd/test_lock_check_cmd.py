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
from unittest.mock import Mock

from chipsec.command import toLoad
from chipsec.hal.common.locks import LockResult
from chipsec.utilcmd.lock_check_cmd import LOCKCHECKCommand

READABLE = LockResult.DEFINED | LockResult.HAS_CONFIG | LockResult.CAN_READ


def _make_cmd(args: str, hal: bool = False, verbose: bool = False) -> LOCKCHECKCommand:
    cmd = LOCKCHECKCommand(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    cmd.logger.HAL = hal
    cmd.logger.VERBOSE = verbose
    cmd.cs.lock.get.return_value.is_access_type.return_value = False
    return cmd


def _row(line: str):
    return [col.strip() for col in line.split('|')]


class TestLockCheckCommand(unittest.TestCase):
    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('list').requirements(), toLoad.All)

    def test_list(self) -> None:
        cmd = _make_cmd('list')
        cmd.cs.hals.locks.get_locks.return_value = ['LockA', 'LockB']
        cmd.func()
        logged = [c.args[0] for c in cmd.logger.log.call_args_list]
        self.assertEqual(logged, ['Locks identified within the configuration:', 'LockA', 'LockB', ''])

    def test_check_log_states(self) -> None:
        cases = [
            (0, False, 'Undefined', 'N/A'),
            (LockResult.DEFINED, False, 'Undoc', 'N/A'),
            (LockResult.DEFINED | LockResult.HAS_CONFIG, False, 'Hidden', 'N/A'),
            (READABLE, True, 'RW/O', 'Yes'),
            (READABLE | LockResult.LOCKED, False, 'Locked', 'Yes'),
            (READABLE | LockResult.LOCKED | LockResult.INCONSISTENT, False, 'Locked', 'No'),
            (READABLE, False, 'UnLocked', 'Yes'),
            (READABLE | LockResult.INCONSISTENT, False, 'UnLocked', 'No'),
        ]
        for result, rwo, state, consistent in cases:
            with self.subTest(state=state, consistent=consistent):
                cmd = _make_cmd('list')
                cmd.cs.lock.get.return_value.is_access_type.return_value = rwo
                row = cmd.check_log('SomeLock', result)
                self.assertEqual(_row(row), ['SomeLock', state, consistent])
                cmd.logger.log.assert_called_once_with(row)

    def test_check_log_truncates_long_names(self) -> None:
        cmd = _make_cmd('list')
        row = cmd.check_log('X' * 40, 0)
        self.assertEqual(_row(row)[0], 'X' * 26)

    def test_check_lock_multiple(self) -> None:
        cmd = _make_cmd('lock LockA LockB', verbose=True)
        cmd.cs.hals.locks.is_locked.side_effect = [READABLE | LockResult.LOCKED, READABLE]
        cmd.func()
        self.assertEqual([c.args[0] for c in cmd.cs.hals.locks.is_locked.call_args_list], ['LockA', 'LockB'])
        logged = [c.args[0] for c in cmd.logger.log.call_args_list]
        self.assertIn('KEY:', logged[0])
        self.assertIn('Lock Name', logged[1])
        self.assertEqual(_row(logged[2])[1], 'Locked')
        self.assertEqual(_row(logged[3])[1], 'UnLocked')

    def test_check_lock_hal_mode_logs_table_once(self) -> None:
        cmd = _make_cmd('lock LockA', hal=True)
        cmd.cs.hals.locks.is_locked.return_value = READABLE | LockResult.LOCKED
        cmd.func()
        cmd.logger.log.assert_called_once()
        table = cmd.logger.log.call_args.args[0]
        self.assertIn('Lock Name', table)
        self.assertIn('LockA', table)

    def test_checkall_without_locks(self) -> None:
        cmd = _make_cmd('all')
        cmd.cs.hals.locks.get_locks.return_value = []
        cmd.func()
        cmd.logger.log.assert_called_once_with('Did not find any locks')
        cmd.cs.hals.locks.is_locked.assert_not_called()

    def test_checkall(self) -> None:
        for hal in (False, True):
            with self.subTest(hal=hal):
                cmd = _make_cmd('all', hal=hal, verbose=True)
                cmd.cs.hals.locks.get_locks.return_value = ['LockA', 'LockB']
                cmd.cs.hals.locks.is_locked.return_value = READABLE | LockResult.LOCKED
                cmd.func()
                self.assertEqual(cmd.cs.hals.locks.is_locked.call_count, 2)
                out = '\n'.join(c.args[0] for c in cmd.logger.log.call_args_list)
                self.assertIn('LockA', out)
                self.assertIn('LockB', out)


if __name__ == '__main__':
    unittest.main()
