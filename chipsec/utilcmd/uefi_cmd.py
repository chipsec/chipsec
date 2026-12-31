# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2010-2021, Intel Corporation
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
The uefi command provides access to UEFI variables, both on the live system and in a SPI flash image file.

>>> chipsec_util uefi types
>>> chipsec_util uefi var-list
>>> chipsec_util uefi var-list-spi [rom_file] [-c <spi_controller>]
>>> chipsec_util uefi var-find <name>|<GUID>
>>> chipsec_util uefi var-read|var-write|var-delete <name> <GUID> <efi_variable_file>
>>> chipsec_util uefi dbx-check <architecture> <microsoft_dbx_json>
>>> chipsec_util uefi decode <rom_file> [filetypes]
>>> chipsec_util uefi nvram[-auth] <rom_file> [fwtype]
>>> chipsec_util uefi keys <keyvar_file>
>>> chipsec_util uefi tables
>>> chipsec_util uefi s3bootscript [script_address]
>>> chipsec_util uefi assemble <GUID> freeform none|lzma|tiano <raw_file> <uefi_file>
>>> chipsec_util uefi insert_before|insert_after|replace|remove <GUID> <rom> <new_rom> <uefi_file>

Examples:

>>> chipsec_util uefi types
>>> chipsec_util uefi var-list
>>> chipsec_util uefi var-list-spi
>>> chipsec_util uefi var-list-spi -c 0
>>> chipsec_util uefi var-find PK
>>> chipsec_util uefi var-read db D719B2CB-3D3A-4596-A3BC-DAD00E67656F db.bin
>>> chipsec_util uefi var-write db D719B2CB-3D3A-4596-A3BC-DAD00E67656F db.bin
>>> chipsec_util uefi var-delete db D719B2CB-3D3A-4596-A3BC-DAD00E67656F
>>> chipsec_util uefi dbx-check x64 dbx_info_msft_latest.json
>>> chipsec_util uefi dbx-check aarch64 C:\\dbx\\dbx_info_msft_latest.json
>>> chipsec_util uefi decode uefi.rom
>>> chipsec_util uefi decode uefi.rom FV_MM
>>> chipsec_util uefi nvram uefi.rom vss_auth
>>> chipsec_util uefi keys db.bin
>>> chipsec_util uefi tables
>>> chipsec_util uefi s3bootscript
>>> chipsec_util uefi assemble AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE freeform lzma uefi.raw mydriver.efi
>>> chipsec_util uefi replace  AAAAAAAA-BBBB-CCCC-DDDD-EEEEEEEEEEEE bios.bin new_bios.bin mydriver.efi
"""

import os
import uuid
from argparse import ArgumentParser

from chipsec.command import BaseCommand, toLoad
from chipsec.testcase import ExitCode
from chipsec.library.exceptions import HALInitializationError, HALNotFoundError
from chipsec.library.uefi.common import EFI_STATUS_DICT
from chipsec.library.file import write_file, read_file
from chipsec.library.uefi.spi import decode_uefi_region, modify_uefi_region, compress_image, CMD_UEFI_FILE_REPLACE
from chipsec.library.uefi.spi import CMD_UEFI_FILE_INSERT_AFTER, CMD_UEFI_FILE_INSERT_BEFORE, CMD_UEFI_FILE_REMOVE
from chipsec.hal.common.uefi import UEFI
from chipsec.library.uefi.variables import SECURE_BOOT_KEY_VARIABLES, get_attr_string
from chipsec.library.uefi.sleep_states import parse_script
from chipsec.library.uefi.varstore import parse_efivar_file, decode_EFI_variables, identify_EFI_NVRAM, parse_EFI_variables
from chipsec.library.uefi.fv import get_guid_bin, assemble_uefi_file, assemble_uefi_section, assemble_uefi_raw
from chipsec.library.uefi.fv import FILE_TYPE_NAMES
from chipsec.library.uefi.platform import fw_types
from chipsec.library.uefi.dbx import DBX_ARCHITECTURES, find_missing_entries
from chipsec.library.uefi.dbx import parse_dbx_entries, parse_microsoft_dbx_json
from chipsec.library.uefi.variables import EFI_GLOBAL_VARIABLE_GUID
from chipsec.library.uefi.variables import EFI_IMAGE_SECURITY_DATABASE_GUID


# Unified Extensible Firmware Interface (UEFI)
class UEFICommand(BaseCommand):

    def requirements(self) -> toLoad:
        req_all = ['var-list-spi', 'tables']
        if 'decode' in self.argv:
            return toLoad.Nil
        elif any(x in self.argv for x in req_all):
            return toLoad.All
        return toLoad.Driver

    def parse_arguments(self) -> None:
        parser = ArgumentParser(prog='chipsec_util uefi', usage=__doc__)
        subparsers = parser.add_subparsers()

        # types command args
        parser_types = subparsers.add_parser('types')
        parser_types.set_defaults(func=self.print_uefi_types)

        # var-read command args
        parser_var_read = subparsers.add_parser('var-read')
        parser_var_read.add_argument('name', type=str, help='name of variable to read')
        parser_var_read.add_argument('guid', type=str, help='guid of variable to read')
        parser_var_read.add_argument('filename', type=str, nargs='?', default=None, help='output file to store read variable contents to')
        parser_var_read.set_defaults(func=self.var_read)

        # var-write command args
        parser_var_write = subparsers.add_parser('var-write')
        parser_var_write.add_argument('name', type=str, help='name of variable to write')
        parser_var_write.add_argument('guid', type=str, help='guid of variable to write')
        parser_var_write.add_argument('filename', type=str, help='input file containing data to write to variable')
        parser_var_write.set_defaults(func=self.var_write)

        # var-delete command args
        parser_var_delete = subparsers.add_parser('var-delete')
        parser_var_delete.add_argument('name', type=str, help='name of variable to delete')
        parser_var_delete.add_argument('guid', type=str, help='guid of variable to delete')
        parser_var_delete.set_defaults(func=self.var_delete)

        # var-list command args
        parser_var_list = subparsers.add_parser('var-list')
        parser_var_list.set_defaults(func=self.var_list)

        # var-list-spi command args
        parser_var_read = subparsers.add_parser('var-list-spi')
        parser_var_read.add_argument('filename', type=str, nargs='?', default=None, help='Binary file of dumped rom if you have it')
        parser_var_read.add_argument('-c', '--controller', type=str, default=None,
                                     help='SPI controller index or BDF, needed if there are several (see "spi list")')
        parser_var_read.set_defaults(func=self.var_list_spi)

        # var-find command args
        parser_var_find = subparsers.add_parser('var-find')
        parser_var_find.add_argument('name_guid', type=str, help='name or guid of variable to find')
        parser_var_find.set_defaults(func=self.var_find)

        # dbx reference check arguments
        parser_dbx_check = subparsers.add_parser('dbx-check')
        parser_dbx_check.add_argument(
            'architecture', choices=DBX_ARCHITECTURES,
            help='Target firmware architecture'
        )
        parser_dbx_check.add_argument(
            'reference_file', type=str,
            help='Local Microsoft dbx_info_msft_latest.json; download it first'
        )
        parser_dbx_check.set_defaults(func=self.dbx_check)

        # nvram command args
        parser_nvram = subparsers.add_parser('nvram')
        parser_nvram.add_argument('romfilename', type=str, help='nvram image')
        parser_nvram.add_argument('fwtype', type=str, nargs='?', default=None)
        parser_nvram.set_defaults(func=self.nvram)

        # nvram-auth command args
        parser_nvram_auth = subparsers.add_parser('nvram-auth')
        parser_nvram_auth.add_argument('romfilename', type=str, help='nvram image')
        parser_nvram_auth.add_argument('fwtype', type=str, nargs='?', default=None)
        parser_nvram_auth.set_defaults(func=self.nvram_auth)

        # decode command args
        parser_decode = subparsers.add_parser('decode')
        parser_decode.add_argument('filename', type=str, help='bios image to decompress')
        parser_decode.add_argument('--fwtype', dest='fwtype', type=str, nargs='?', default=None)
        parser_decode.add_argument('filetypes', type=str, nargs='*', default=[], help=FILE_TYPE_NAMES.values())
        parser_decode.set_defaults(func=self.decode)

        # keys command args
        parser_keys = subparsers.add_parser('keys')
        parser_keys.add_argument('filename', type=str, help='name of file containing variables')
        parser_keys.set_defaults(func=self.keys)

        # tables command args
        parser_tables = subparsers.add_parser('tables')
        parser_tables.set_defaults(func=self.tables)

        # s3bootscript command args
        parser_bootscript = subparsers.add_parser('s3bootscript')
        parser_bootscript.set_defaults(func=self.s3bootscript)
        parser_bootscript.add_argument('bootscript_pa', type=lambda x: int(x, 0), nargs='?', help='')

        # insert-before command args
        parser_insert_before = subparsers.add_parser('insert-before')
        parser_insert_before.add_argument('guid', type=str, help='guid')
        parser_insert_before.add_argument('filename', type=str, help='')
        parser_insert_before.add_argument('new_file', type=str, help='')
        parser_insert_before.add_argument('efi_file', type=str, help='')
        parser_insert_before.set_defaults(func=self.insert_before)

        # insert-after command args
        parser_insert_after = subparsers.add_parser('insert-after')
        parser_insert_after.add_argument('guid', type=str, help='guid')
        parser_insert_after.add_argument('filename', type=str, help='')
        parser_insert_after.add_argument('new_file', type=str, help='')
        parser_insert_after.add_argument('efi_file', type=str, help='')
        parser_insert_after.set_defaults(func=self.insert_after)

        # replace command args
        parser_replace = subparsers.add_parser('replace')
        parser_replace.add_argument('guid', type=str, help='guid')
        parser_replace.add_argument('filename', type=str, help='')
        parser_replace.add_argument('new_file', type=str, help='')
        parser_replace.add_argument('efi_file', type=str, help='')
        parser_replace.set_defaults(func=self.replace)

        # remove command args
        parser_remove = subparsers.add_parser('remove')
        parser_remove.add_argument('guid', type=str, help='guid')
        parser_remove.add_argument('filename', type=str, help='')
        parser_remove.add_argument('new_file', type=str, help='')
        parser_remove.set_defaults(func=self.remove)

        # assemble command args
        parser_assemble = subparsers.add_parser('assemble')
        parser_assemble.add_argument('guid', type=str, help='guid')
        parser_assemble.add_argument('file_type', type=str, help='')
        parser_assemble.add_argument('comp', type=str, help='')
        parser_assemble.add_argument('raw_file', type=str, help='')
        parser_assemble.add_argument('efi_file', type=str, help='')
        parser_assemble.set_defaults(func=self.assemble)

        parser.parse_args(self.argv, namespace=self)

    def set_up(self) -> None:
        self._uefi = UEFI(self.cs)

    def print_uefi_types(self):
        self.logger.log(f"The <fwtype> should be one of: {fw_types}")

    def var_read(self):
        self.logger.log(f"[CHIPSEC] Reading EFI variable Name='{self.name}' GUID={{{self.guid}}} to '{self.filename}' via Variable API..")
        var = self._uefi.get_EFI_variable(self.name, self.guid, self.filename)

    def var_write(self):
        self.logger.log(f"[CHIPSEC] writing EFI variable Name='{self.name}' GUID={{{self.guid}}} from '{self.filename}' via Variable API..")
        status = self._uefi.set_EFI_variable_from_file(self.name, self.guid, self.filename)
        self.logger.log(f"[CHIPSEC] status: {EFI_STATUS_DICT.get(status, f'UNKNOWN(0x{status:X})')}")
        if status == 0:
            self.logger.log("[CHIPSEC] writing EFI variable was successful")
        else:
            self.logger.log_error("writing EFI variable failed")

    def var_delete(self):
        self.logger.log(f"[CHIPSEC] Deleting EFI variable Name='{self.name}' GUID={{{self.guid}}} via Variable API..")
        status = self._uefi.delete_EFI_variable(self.name, self.guid)
        self.logger.log(f"Returned {EFI_STATUS_DICT.get(status, f'UNKNOWN(0x{status:X})')}")

        if status == 0:
            self.logger.log("[CHIPSEC] deleting EFI variable was successful")
        else:
            self.logger.log_error("deleting EFI variable failed")

    def var_list(self):
        self.logger.log("[CHIPSEC] Enumerating all EFI variables via OS specific EFI Variable API..")
        efi_vars = self._uefi.list_EFI_variables()
        if efi_vars is None:
            self.logger.log_important("[CHIPSEC] Could not enumerate EFI Variables. You can try using the `var-list-spi` subcommand. Exit..")
            return
        self.logger.log("[CHIPSEC] Decoding EFI Variables..")
        nvram_pth = 'efi_variables.dir'
        if not os.path.exists(nvram_pth):
            os.makedirs(nvram_pth)
        lst_lines = []
        decode_EFI_variables(efi_vars, nvram_pth, lst_lines=lst_lines)
        if lst_lines:
            write_file('efi_variables.lst', '\n'.join(lst_lines))
        self.logger.log("[CHIPSEC] Variables are in efi_variables.lst log and efi_variables.dir directory")

    def var_list_spi(self):
        self.logger.log("[CHIPSEC] Enumerating all EFI variables via OS specific EFI Variable API..")
        try:
            efi_vars = self._uefi.list_EFI_variables_spi(self.filename, self.controller)
        except (ValueError, HALNotFoundError, HALInitializationError) as err:
            self.logger.log_error(f'{err} (use -c <controller>)')
            self.ExitCode = ExitCode.ERROR
            return
        if efi_vars is None:
            self.logger.log("[CHIPSEC] Could not enumerate EFI Variables (Legacy OS?). Exit..")
            return
        self.logger.log("[CHIPSEC] Decoding EFI Variables..")
        nvram_pth = 'efi_variables.dir'
        if not os.path.exists(nvram_pth):
            os.makedirs(nvram_pth)
        lst_lines = []
        decode_EFI_variables(efi_vars, nvram_pth, lst_lines=lst_lines)
        if lst_lines:
            write_file('efi_variables.lst', '\n'.join(lst_lines))
        self.logger.log("[CHIPSEC] Variables are in efi_variables.lst log and efi_variables.dir directory")

    def var_find(self):
        _vars = self._uefi.list_EFI_variables()
        if _vars is None:
            self.logger.log_warning('Could not enumerate UEFI variables (non-UEFI OS?)')
            return
        is_guid = 0
        try:
            _input_var = str(uuid.UUID(self.name_guid))
            is_guid = 1
        except ValueError:
            _input_var = self.name_guid

        if is_guid:
            self.logger.log(f"[*] Searching for UEFI variable with GUID {{{_input_var}}}..")
            for name in _vars:
                n = 0
                for (off, buf, hdr, data, guid, attrs) in _vars[name]:
                    if _input_var == guid:
                        var_fname = f'{name}_{guid}_{get_attr_string(attrs).strip()}_{n:d}.bin'
                        self.logger.log_good(f"Found UEFI variable {guid}:{name}. Dumped to '{var_fname}'")
                        write_file(var_fname, data)
                    n += 1
        else:
            self.logger.log(f"[*] Searching for UEFI variable with name {_input_var}..")
            name = _input_var
            if name in list(_vars.keys()):
                n = 0
                for (off, buf, hdr, data, guid, attrs) in _vars[name]:
                    var_fname = f'{name}_{guid}_{get_attr_string(attrs).strip()}_{n:d}.bin'
                    self.logger.log_good(f"Found UEFI variable {guid}:{name}. Dumped to '{var_fname}'")
                    write_file(var_fname, data)
                    n += 1

    def dbx_check(self):
        if not os.path.isfile(self.reference_file):
            self.logger.log_error(
                f"Could not find reference file '{self.reference_file}'. "
                'Download dbx_info_msft_latest.json from Microsoft '
                'secureboot_objects and retry.'
            )
            self.ExitCode = ExitCode.ERROR
            return

        try:
            with open(
                self.reference_file, 'r', encoding='ascii'
            ) as reference_file:
                reference = parse_microsoft_dbx_json(
                    reference_file.read(), self.architecture
                )
        except (OSError, UnicodeError, ValueError) as error:
            self.logger.log_error(
                f'Unable to read Microsoft DBX reference: {error}'
            )
            self.ExitCode = ExitCode.ERROR
            return

        secure_boot = self._uefi.get_EFI_variable(
            'SecureBoot', EFI_GLOBAL_VARIABLE_GUID
        )
        if secure_boot == b'\x01':
            self.logger.log('[CHIPSEC] Secure Boot is enabled.')
        else:
            self.logger.log_important(
                'Secure Boot is disabled or its state could not be read.'
            )

        dbx_data = self._uefi.get_EFI_variable(
            'dbx', EFI_IMAGE_SECURITY_DATABASE_GUID
        )
        if dbx_data is None:
            self.logger.log_error('Could not read the UEFI dbx variable.')
            self.ExitCode = ExitCode.ERROR
            return

        try:
            dbx_entries = parse_dbx_entries(dbx_data)
        except ValueError as error:
            self.logger.log_error(f'Unable to parse the UEFI dbx variable: {error}')
            self.ExitCode = ExitCode.ERROR
            return

        missing = find_missing_entries(reference, dbx_entries)
        self.logger.log(
            f'[CHIPSEC] Comparing Microsoft DBX entries for {self.architecture}.'
        )
        if missing:
            missing_count = sum(len(values) for values in missing.values())
            self.logger.log_warning(
                f'{missing_count} supplied reference entries are absent from dbx.'
            )
            for kind, values in missing.items():
                kind_name = {
                    'sha256': 'SHA-256 hashes',
                    'x509_sha1': 'X.509 certificate thumbprints',
                }.get(kind, kind)
                self.logger.log(f'  Missing {kind_name}: {len(values)}')
                for value in sorted(values)[:5]:
                    self.logger.log(f'    {value.hex()}')
        else:
            entry_count = sum(len(values) for values in reference.values())
            self.logger.log_good(
                f'All {entry_count} {self.architecture} image hashes and '
                'certificate thumbprints from the supplied reference are present.'
            )

        self.logger.log_important(
            'This checks only the supplied local JSON snapshot; SVN records '
            'are not checked. CHIPSEC does not download updates or inspect '
            'the active bootloader.'
        )

    def nvram(self):
        authvars = 0
        rom = read_file(self.romfilename)
        if self.fwtype is None:
            self.fwtype = identify_EFI_NVRAM(rom)
            if self.fwtype is None:
                self.logger.log_error("Could not automatically identify EFI NVRAM type")
                return
        elif self.fwtype not in fw_types:
            self.logger.log_error(f"Unrecognized EFI NVRAM type '{self.fwtype}'")
            return

        nvram_lines = []
        parse_EFI_variables(self.romfilename, rom, authvars, self.fwtype, lst_lines=nvram_lines)
        if nvram_lines:
            write_file(self.romfilename + '.nv.lst', '\n'.join(nvram_lines))

    def nvram_auth(self):
        authvars = 1
        rom = read_file(self.romfilename)
        if self.fwtype is None:
            self.fwtype = identify_EFI_NVRAM(rom)
            if self.fwtype is None:
                self.logger.log_error("Could not automatically identify EFI NVRAM type")
                return
        elif self.fwtype not in fw_types:
            self.logger.log_error(f"Unrecognized EFI NVRAM type '{self.fwtype}'")
            return

        nvram_lines = []
        parse_EFI_variables(self.romfilename, rom, authvars, self.fwtype, lst_lines=nvram_lines)
        if nvram_lines:
            write_file(self.romfilename + '.nv.lst', '\n'.join(nvram_lines))

    def decode(self):
        if not os.path.exists(self.filename):
            self.logger.log_error(f"Could not find file '{self.filename}'")
            self.ExitCode = ExitCode.ERROR
            return

        self.logger.log(f"[CHIPSEC] Parsing EFI volumes from '{self.filename}'..")
        cur_dir = self.cs.os_helper.getcwd()
        ftypes = []
        inv_filetypes = {v: k for k, v in FILE_TYPE_NAMES.items()}
        if self.filetypes:
            for mtype in self.filetypes:
                if mtype in inv_filetypes.keys():
                    if inv_filetypes[mtype] not in ftypes:
                        ftypes.append(inv_filetypes[mtype])
                else:
                    self.logger.log_warning(f"Unknown file type '{mtype}'. Valid types: {list(FILE_TYPE_NAMES.values())}")
        if not decode_uefi_region(cur_dir, self.filename, self.fwtype, ftypes):
            self.ExitCode = ExitCode.ERROR
            self.logger.log_error(f"Could not parse EFI firmware volumes from '{self.filename}'")

    def keys(self):
        if not os.path.exists(self.filename):
            self.logger.log_error(f"Could not find file '{self.filename}'")
            return
        self.logger.log(f"<keyvar_file> should contain one of the following EFI variables\n[ {' | '.join(SECURE_BOOT_KEY_VARIABLES)} ]")
        self.logger.log(f"[CHIPSEC] Parsing EFI variable from '{self.filename}'..")
        parse_efivar_file(self.filename)

    def tables(self):
        self.logger.log("[CHIPSEC] Searching memory for and dumping EFI tables (this may take a minute)..\n")
        self._uefi.dump_EFI_tables()

    def s3bootscript(self):
        self.logger.log("[CHIPSEC] Searching for and parsing S3 resume bootscripts..")
        if self.bootscript_pa is not None:
            self.logger.log(f'[*] Reading S3 boot-script from memory at 0x{self.bootscript_pa:016X}..')
            script_all = self.cs.hals.memory.read_physical_mem(self.bootscript_pa, 0x100000)
            self.logger.log('[*] Decoding S3 boot-script opcodes..')
            script_entries = parse_script(script_all, True)
        else:
            (bootscript_PAs, parsed_scripts) = self._uefi.get_s3_bootscript(True)

    def insert_before(self):
        if get_guid_bin(self.guid) == b'':
            self.logger.log_bad(f'*** Error *** Invalid GUID: {self.guid}')
            return

        if not os.path.isfile(self.filename):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.filename}")
            return

        if not os.path.isfile(self.efi_file):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.efi_file}")
            return

        rom_image = read_file(self.filename)
        efi_image = read_file(self.efi_file)
        new_image = modify_uefi_region(rom_image, CMD_UEFI_FILE_INSERT_BEFORE, uuid.UUID(self.guid), efi_image)
        write_file(self.new_file, new_image)

    def insert_after(self):
        if get_guid_bin(self.guid) == b'':
            self.logger.log_bad(f'*** Error *** Invalid GUID: {self.guid}')
            return

        if not os.path.isfile(self.filename):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.filename}")
            return

        if not os.path.isfile(self.efi_file):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.efi_file}")
            return

        rom_image = read_file(self.filename)
        efi_image = read_file(self.efi_file)
        new_image = modify_uefi_region(rom_image, CMD_UEFI_FILE_INSERT_AFTER, uuid.UUID(self.guid), efi_image)
        write_file(self.new_file, new_image)

    def replace(self):
        if get_guid_bin(self.guid) == b'':
            self.logger.log_bad(f'*** Error *** Invalid GUID: {self.guid}')
            return

        if not os.path.isfile(self.filename):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.filename}")
            return

        if not os.path.isfile(self.efi_file):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.efi_file}")
            return

        rom_image = read_file(self.filename)
        efi_image = read_file(self.efi_file)
        new_image = modify_uefi_region(rom_image, CMD_UEFI_FILE_REPLACE, uuid.UUID(self.guid), efi_image)
        write_file(self.new_file, new_image)

    def remove(self):
        if get_guid_bin(self.guid) == b'':
            self.logger.log_bad(f'*** Error *** Invalid GUID: {self.guid}')
            return

        if not os.path.isfile(self.filename):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.filename}")
            return

        rom_image = read_file(self.filename)
        new_image = modify_uefi_region(rom_image, CMD_UEFI_FILE_REMOVE, uuid.UUID(self.guid))
        write_file(self.new_file, new_image)

    def assemble(self):
        compression = {'none': 0, 'tiano': 1, 'lzma': 3}

        if get_guid_bin(self.guid) == b'':
            self.logger.log_bad(f'*** Error *** Invalid GUID: {self.guid}')
            return

        if not os.path.isfile(self.raw_file):
            self.logger.log_bad(f"*** Error *** File doesn't exist: {self.raw_file}")
            return

        if self.comp not in compression:
            self.logger.log_bad(f'*** Error *** Unknown compression: {self.comp}')
            return

        compression_type = compression[self.comp]

        if self.file_type == 'freeform':
            raw_image = read_file(self.raw_file)
            wrap_image = assemble_uefi_raw(raw_image)
            if compression_type > 0:
                comp_image = compress_image(wrap_image, compression_type)
                wrap_image = assemble_uefi_section(comp_image, len(wrap_image), compression_type)
            uefi_image = assemble_uefi_file(self.guid, wrap_image)
            write_file(self.efi_file, uefi_image)
        else:
            self.logger.log_bad(f'*** Error *** Unknow file type: {self.file_type}')
            return

        self.logger.log(f"[CHIPSEC]  UEFI file was successfully assembled! Binary file size: {len(raw_image):d}, compressed UEFI file size: {len(uefi_image):d}")


commands = {'uefi': UEFICommand}
