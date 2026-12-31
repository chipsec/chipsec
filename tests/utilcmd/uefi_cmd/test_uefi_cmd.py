# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2024, Intel Corporation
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
To execute: python[3] -m unittest tests.utilcmd.uefi_cmd.test_uefi_cmd
"""

import os
import shutil
import tempfile
import unittest
import uuid
from unittest.mock import Mock, patch

from chipsec.library.logger import logger
from chipsec.library.file import get_main_dir
from chipsec.library.uefi.spi import CMD_UEFI_FILE_INSERT_AFTER, CMD_UEFI_FILE_INSERT_BEFORE, CMD_UEFI_FILE_REMOVE, CMD_UEFI_FILE_REPLACE
from chipsec.testcase import ExitCode
from chipsec.command import toLoad
from chipsec.utilcmd.uefi_cmd import UEFICommand
from tests.utilcmd.run_chipsec_util import setup_run_destroy_util


class TestUEFIDecodeChipsecUtil(unittest.TestCase):
    """Test the 'uefi decode' command exposed by chipsec_util."""

    def setUp(self):
        self.init_replay_file = os.path.join(get_main_dir(), "tests", "utilcmd", "adlenumerate.json")
        self._tmpfiles = []

    def tearDown(self):
        for path in self._tmpfiles:
            try:
                if os.path.isfile(path):
                    os.remove(path)
                elif os.path.isdir(path):
                    shutil.rmtree(path)
            except OSError as exc:
                logger().log_error(f"Failed to remove temporary path {path}: {exc}")

    def _make_temp_file(self, content: bytes, suffix: str = ".bin") -> str:
        """Create a temporary file and register it for cleanup."""
        fd, path = tempfile.mkstemp(suffix=suffix)
        os.write(fd, content)
        os.close(fd)
        self._tmpfiles.append(path)
        # Register derived paths that decode_uefi_region may create
        self._tmpfiles.append(path + ".dir")
        self._tmpfiles.append(path + ".UEFI.json")
        self._tmpfiles.append(path + ".UEFI.lst")
        return path

    def test_decode_non_firmware_file_returns_error(self):
        """'uefi decode' must return ExitCode.ERROR for non-firmware input.

        Verifies that parsing a file that contains no EFI firmware volumes
        and no recognizable NVRAM (e.g. a plain-text file) causes the command
        to exit with ExitCode.ERROR rather than ExitCode.OK.
        """
        non_fw_file = self._make_temp_file(b"This is not EFI firmware content.\n")
        retval = setup_run_destroy_util(
            self.init_replay_file, "uefi", f"decode {non_fw_file}"
        )
        self.assertEqual(retval, ExitCode.ERROR)

    def test_decode_missing_file_returns_error(self):
        """'uefi decode' must return ExitCode.ERROR when the input file is absent."""
        missing_path = os.path.join(
            tempfile.gettempdir(), f"chipsec_nonexistent_fw_{uuid.uuid4().hex}.bin"
        )
        retval = setup_run_destroy_util(
            self.init_replay_file, "uefi", f"decode {missing_path}"
        )
        self.assertEqual(retval, ExitCode.ERROR)


class TestUEFIDbxCheckCommand(unittest.TestCase):
    """Test command registration and argument handling for uefi dbx-check."""

    def test_dbx_check_is_registered_as_a_driver_command(self):
        command = UEFICommand(
            ['dbx-check', 'x64', 'dbx_info_msft_latest.json']
        )
        command.parse_arguments()

        self.assertEqual(command.architecture, 'x64')
        self.assertEqual(command.reference_file, 'dbx_info_msft_latest.json')
        self.assertEqual(command.func.__name__, 'dbx_check')
        self.assertEqual(command.requirements(), toLoad.Driver)


# Mock-driven unit tests for subcommand decision logic (no replay files or hardware).

GUID = '8be4df61-93ca-11d2-aa0d-00e098032b8c'
MOD = 'chipsec.utilcmd.uefi_cmd'


class _UefiCmdTestCase(unittest.TestCase):
    def setUp(self) -> None:
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.tmp = tmp.name
        cwd = os.getcwd()
        os.chdir(self.tmp)
        self.addCleanup(os.chdir, cwd)

    def _cmd(self, args: str) -> UEFICommand:
        cmd = UEFICommand(args.split(), cs=Mock())
        cmd.parse_arguments()
        cmd.logger = Mock()
        cmd._uefi = Mock()
        cmd.cs.os_helper.getcwd.return_value = self.tmp
        return cmd

    def _file(self, name: str, data: bytes = b'data') -> str:
        path = os.path.join(self.tmp, name)
        with open(path, 'wb') as f:
            f.write(data)
        return path

    @staticmethod
    def _logged(cmd) -> str:
        return '\n'.join(str(c.args[0]) for c in cmd.logger.log.call_args_list)


class TestUEFIDbxCheck(_UefiCmdTestCase):
    def _run(self, reference=None, secure_boot=b'\x01', dbx=b'dbx', missing=None, parse_error=None, json_error=None):
        ref_file = self._file('dbx.json', b'{}')
        cmd = self._cmd(f'dbx-check x64 {ref_file}')
        cmd._uefi.get_EFI_variable.side_effect = [secure_boot, dbx]
        reference = reference if reference is not None else {'sha256': {b'\xAA'}}
        with patch(f'{MOD}.parse_microsoft_dbx_json', return_value=reference, side_effect=json_error), \
                patch(f'{MOD}.parse_dbx_entries', return_value={}, side_effect=parse_error), \
                patch(f'{MOD}.find_missing_entries', return_value=missing or {}):
            cmd.func()
        return cmd

    def test_missing_reference_file(self) -> None:
        cmd = self._cmd(f'dbx-check x64 {os.path.join(self.tmp, "nope.json")}')
        cmd.func()
        self.assertEqual(cmd.ExitCode, ExitCode.ERROR)
        cmd.logger.log_error.assert_called_once()

    def test_invalid_reference(self) -> None:
        cmd = self._run(json_error=ValueError('bad json'))
        self.assertEqual(cmd.ExitCode, ExitCode.ERROR)
        self.assertIn('bad json', cmd.logger.log_error.call_args.args[0])

    def test_all_entries_present(self) -> None:
        cmd = self._run()
        self.assertEqual(cmd.ExitCode, ExitCode.OK)
        self.assertIn('Secure Boot is enabled', self._logged(cmd))
        cmd.logger.log_good.assert_called_once()

    def test_missing_entries(self) -> None:
        missing = {'sha256': {bytes([i]) for i in range(7)}, 'x509_sha1': {b'\x01'}, 'other': {b'\x02'}}
        cmd = self._run(secure_boot=b'\x00', missing=missing)
        cmd.logger.log_important.assert_any_call('Secure Boot is disabled or its state could not be read.')
        self.assertIn('9 supplied reference entries are absent', cmd.logger.log_warning.call_args.args[0])
        out = self._logged(cmd)
        self.assertIn('Missing SHA-256 hashes: 7', out)
        self.assertIn('Missing X.509 certificate thumbprints: 1', out)
        self.assertIn('Missing other: 1', out)
        self.assertNotIn('    05', out)

    def test_dbx_unreadable_or_invalid(self) -> None:
        cmd = self._run(dbx=None)
        self.assertEqual(cmd.ExitCode, ExitCode.ERROR)
        cmd.logger.log_error.assert_called_once_with('Could not read the UEFI dbx variable.')
        cmd = self._run(parse_error=ValueError('truncated'))
        self.assertEqual(cmd.ExitCode, ExitCode.ERROR)
        self.assertIn('truncated', cmd.logger.log_error.call_args.args[0])


class TestUEFINvram(_UefiCmdTestCase):
    def test_nvram_and_nvram_auth(self) -> None:
        rom = self._file('nvram.bin')
        for sub, authvars in (('nvram', 0), ('nvram-auth', 1)):
            with self.subTest(sub=sub):
                cmd = self._cmd(f'{sub} {rom} vss')
                with patch(f'{MOD}.parse_EFI_variables', side_effect=lambda *a, lst_lines: lst_lines.append('v')) as parse, \
                        patch(f'{MOD}.write_file') as write_file:
                    cmd.func()
                self.assertEqual(parse.call_args.args, (rom, b'data', authvars, 'vss'))
                write_file.assert_called_once_with(rom + '.nv.lst', 'v')

    def test_nvram_errors(self) -> None:
        rom = self._file('nvram.bin')
        for sub in ('nvram', 'nvram-auth'):
            for args, identified in ((f'{sub} {rom}', None), (f'{sub} {rom} bogus', 'vss')):
                with self.subTest(args=args):
                    cmd = self._cmd(args)
                    with patch(f'{MOD}.identify_EFI_NVRAM', return_value=identified), patch(f'{MOD}.parse_EFI_variables') as parse:
                        cmd.func()
                    cmd.logger.log_error.assert_called_once()
                    parse.assert_not_called()


class TestUEFIImageModification(_UefiCmdTestCase):
    def test_insert_replace_remove(self) -> None:
        rom = self._file('rom.bin', b'ROM')
        efi = self._file('new.efi', b'EFI')
        cases = [
            (f'insert-before {GUID} {rom} out.bin {efi}', CMD_UEFI_FILE_INSERT_BEFORE, (b'EFI',)),
            (f'insert-after {GUID} {rom} out.bin {efi}', CMD_UEFI_FILE_INSERT_AFTER, (b'EFI',)),
            (f'replace {GUID} {rom} out.bin {efi}', CMD_UEFI_FILE_REPLACE, (b'EFI',)),
            (f'remove {GUID} {rom} out.bin', CMD_UEFI_FILE_REMOVE, ()),
        ]
        for args, command, extra in cases:
            with self.subTest(args=args.split()[0]):
                cmd = self._cmd(args)
                with patch(f'{MOD}.modify_uefi_region', return_value=b'NEW') as modify, patch(f'{MOD}.write_file') as write_file:
                    cmd.func()
                modify.assert_called_once_with(b'ROM', command, uuid.UUID(GUID), *extra)
                write_file.assert_called_once_with('out.bin', b'NEW')

    def test_modification_input_errors(self) -> None:
        rom = self._file('rom.bin')
        efi = self._file('new.efi')
        missing = os.path.join(self.tmp, 'missing.bin')
        for sub in ('insert-before', 'insert-after', 'replace'):
            for args in (f'{sub} not-a-guid {rom} out.bin {efi}', f'{sub} {GUID} {missing} out.bin {efi}', f'{sub} {GUID} {rom} out.bin {missing}'):
                with self.subTest(args=args):
                    cmd = self._cmd(args)
                    with patch(f'{MOD}.modify_uefi_region') as modify:
                        cmd.func()
                    cmd.logger.log_bad.assert_called_once()
                    modify.assert_not_called()
        for args in (f'remove not-a-guid {rom} out.bin', f'remove {GUID} {missing} out.bin'):
            with self.subTest(args=args):
                cmd = self._cmd(args)
                with patch(f'{MOD}.modify_uefi_region') as modify:
                    cmd.func()
                cmd.logger.log_bad.assert_called_once()
                modify.assert_not_called()

    def test_assemble_uncompressed(self) -> None:
        raw = self._file('raw.bin', b'\x90' * 10)
        cmd = self._cmd(f'assemble {GUID} freeform none {raw} out.efi')
        cmd.func()
        with open(os.path.join(self.tmp, 'out.efi'), 'rb') as f:
            image = f.read()
        self.assertEqual(image[:16], uuid.UUID(GUID).bytes_le)
        self.assertIn(b'\x90' * 10, image)
        self.assertIn('successfully assembled', self._logged(cmd))

    def test_assemble_errors(self) -> None:
        raw = self._file('raw.bin')
        cases = [
            f'assemble not-a-guid freeform none {raw} out.efi',
            f'assemble {GUID} freeform none {os.path.join(self.tmp, "missing.bin")} out.efi',
            f'assemble {GUID} freeform zip {raw} out.efi',
            f'assemble {GUID} driver none {raw} out.efi',
        ]
        for args in cases:
            with self.subTest(args=args):
                cmd = self._cmd(args)
                cmd.func()
                cmd.logger.log_bad.assert_called_once()
                self.assertFalse(os.path.exists(os.path.join(self.tmp, 'out.efi')))


# var-write / var-delete status reporting
class TestUEFIVarWriteDelete(_UefiCmdTestCase):
    def test_write_success(self) -> None:
        cmd = self._cmd(f'var-write db {GUID} {self._file("db.bin")}')
        cmd._uefi.set_EFI_variable_from_file.return_value = 0
        cmd.func()
        self.assertIn('EFI_SUCCESS', self._logged(cmd))
        cmd.logger.log_error.assert_not_called()

    def test_write_not_attempted_reports_failure(self) -> None:
        cmd = self._cmd(f'var-write db {GUID} missing.bin')
        cmd._uefi.set_EFI_variable_from_file.return_value = None
        cmd.func()
        cmd.logger.log_error.assert_called_once_with('writing EFI variable failed')
        self.assertNotIn('successful', self._logged(cmd))

    def test_write_error_status_reported(self) -> None:
        cmd = self._cmd(f'var-write db {GUID} {self._file("db.bin")}')
        cmd._uefi.set_EFI_variable_from_file.return_value = 8
        cmd.func()
        self.assertIn('EFI_WRITE_PROTECTED', self._logged(cmd))
        cmd.logger.log_error.assert_called_once()

    def test_delete_unknown_and_none_status(self) -> None:
        for status, expected in ((0x1234, 'UNKNOWN(0x1234)'), (None, 'UNKNOWN(None)')):
            with self.subTest(status=status):
                cmd = self._cmd(f'var-delete db {GUID}')
                cmd._uefi.delete_EFI_variable.return_value = status
                cmd.func()
                self.assertIn(expected, self._logged(cmd))
                cmd.logger.log_error.assert_called_once()


if __name__ == "__main__":
    unittest.main()
