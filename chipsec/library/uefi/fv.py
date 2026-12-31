# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2020-2021, Intel Corporation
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
UEFI Firmware Volume Parsing/Modification Functionality
"""

import bisect
import hashlib
import heapq
import struct
from typing import List, Optional, Tuple
from uuid import UUID
from chipsec.library.defines import bytestostring
from chipsec.library.uefi.common import get_3b_size, bit_set, align
from chipsec.library.logger import logger

################################################################################################
#
# EFI Firmware Volume Defines
#
################################################################################################

FFS_ATTRIB_LARGE_FILE = 0x01
FFS_ATTRIB_DATA_ALIGNMENT2 = 0x02
FFS_ATTRIB_FIXED = 0x04
FFS_ATTRIB_DATA_ALIGNMENT = 0x38
FFS_ATTRIB_CHECKSUM = 0x40

# PI spec Vol III, "Firmware Storage Code Definitions" - FFS file data alignment values.
# Index into this table is bits [5:3] of Attributes; when FFS_ATTRIB_DATA_ALIGNMENT2 is set, add 8
FFS_ALIGNMENT_TABLE = [
    1, 16, 128, 512, 1024, 4096, 32768, 65536,          # base (ALIGNMENT2=0)
    131072, 262144, 524288, 1048576, 2097152, 4194304, 8388608, 16777216  # extended (ALIGNMENT2=1)
]

EFI_FILE_HEADER_CONSTRUCTION = 0x01
EFI_FILE_HEADER_VALID = 0x02
EFI_FILE_DATA_VALID = 0x04
EFI_FILE_MARKED_FOR_UPDATE = 0x08
EFI_FILE_DELETED = 0x10
EFI_FILE_HEADER_INVALID = 0x20

FFS_FIXED_CHECKSUM = 0xAA

EFI_FVB2_ERASE_POLARITY = 0x00000800

EFI_FV_FILETYPE_ALL = 0x00
EFI_FV_FILETYPE_RAW = 0x01
EFI_FV_FILETYPE_FREEFORM = 0x02
EFI_FV_FILETYPE_SECURITY_CORE = 0x03
EFI_FV_FILETYPE_PEI_CORE = 0x04
EFI_FV_FILETYPE_DXE_CORE = 0x05
EFI_FV_FILETYPE_PEIM = 0x06
EFI_FV_FILETYPE_DRIVER = 0x07
EFI_FV_FILETYPE_COMBINED_PEIM_DRIVER = 0x08
EFI_FV_FILETYPE_APPLICATION = 0x09
EFI_FV_FILETYPE_MM = 0x0a
EFI_FV_FILETYPE_FIRMWARE_VOLUME_IMAGE = 0x0b
EFI_FV_FILETYPE_COMBINED_MM_DXE = 0x0c
EFI_FV_FILETYPE_MM_CORE = 0x0d
EFI_FV_FILETYPE_MM_STANDALONE = 0x0e
EFI_FV_FILETYPE_MM_CORE_STANDALONE = 0x0f
EFI_FV_FILETYPE_FFS_PAD = 0xf0

FILE_TYPE_NAMES = {
    0x00: 'FV_ALL',
    0x01: 'FV_RAW',
    0x02: 'FV_FREEFORM',
    0x03: 'FV_SECURITY_CORE',
    0x04: 'FV_PEI_CORE',
    0x05: 'FV_DXE_CORE',
    0x06: 'FV_PEIM',
    0x07: 'FV_DRIVER',
    0x08: 'FV_COMBINED_PEIM_DRIVER',
    0x09: 'FV_APPLICATION',
    0x0A: 'FV_MM',
    0x0B: 'FV_FVIMAGE',
    0x0C: 'FV_COMBINED_MM_DXE',
    0x0D: 'FV_MM_CORE',
    0x0E: 'FV_MM_STANDALONE',
    0x0F: 'FV_MM_CORE_STANDALONE',
    0xF0: 'FV_FFS_PAD'
}

# PI spec Vol III Table 3: OEM file types 0xC0-0xDF, Debug/test types 0xE0-0xEF
for _i in range(0xC0, 0xE0):
    FILE_TYPE_NAMES[_i] = f'FV_OEM_{_i:02X}'
for _i in range(0xE0, 0xF0):
    FILE_TYPE_NAMES[_i] = f'FV_DEBUG_{_i:02X}'

EFI_SECTION_ALL = 0x00
EFI_SECTION_COMPRESSION = 0x01
EFI_SECTION_GUID_DEFINED = 0x02
EFI_SECTION_PE32 = 0x10
EFI_SECTION_PIC = 0x11
EFI_SECTION_TE = 0x12
EFI_SECTION_DXE_DEPEX = 0x13
EFI_SECTION_VERSION = 0x14
EFI_SECTION_USER_INTERFACE = 0x15
EFI_SECTION_COMPATIBILITY16 = 0x16
EFI_SECTION_FIRMWARE_VOLUME_IMAGE = 0x17
EFI_SECTION_FREEFORM_SUBTYPE_GUID = 0x18
EFI_SECTION_RAW = 0x19
EFI_SECTION_PEI_DEPEX = 0x1B
EFI_SECTION_MM_DEPEX = 0x1C

# PI spec Vol III, "Firmware Storage Code Definitions" (EFI_SECTION_TYPE):
# EFI_SECTION_DISPOSABLE is an encapsulation section type defined as 0x03.
# 0x1A is not an assigned section type.
EFI_SECTION_DISPOSABLE = 0x03

SECTION_NAMES = {
    0x00: 'S_ALL',
    0x01: 'S_COMPRESSION',
    0x02: 'S_GUID_DEFINED',
    0x03: 'S_DISPOSABLE',
    0x10: 'S_PE32',
    0x11: 'S_PIC',
    0x12: 'S_TE',
    0x13: 'S_DXE_DEPEX',
    0x14: 'S_VERSION',
    0x15: 'S_USER_INTERFACE',
    0x16: 'S_COMPATIBILITY16',
    0x17: 'S_FV_IMAGE',
    0x18: 'S_FREEFORM_SUBTYPE_GUID',
    0x19: 'S_RAW',
    0x1B: 'S_PEI_DEPEX',
    0x1C: 'S_MM_DEPEX'
}

EFI_SECTIONS_EXE = [EFI_SECTION_PE32, EFI_SECTION_TE, EFI_SECTION_PIC, EFI_SECTION_COMPATIBILITY16]

EFI_FIRMWARE_VOLUME_HEADER = "<16s16sQIIHHHBB"
EFI_FIRMWARE_VOLUME_HEADER_size = struct.calcsize(EFI_FIRMWARE_VOLUME_HEADER)
EFI_FV_BLOCK_MAP_ENTRY = "<II"

# PI spec Vol III, Section 3.2.1 - EFI_FIRMWARE_VOLUME_EXT_HEADER
EFI_FIRMWARE_VOLUME_EXT_HEADER = "<16sI"
EFI_FIRMWARE_VOLUME_EXT_HEADER_size = struct.calcsize(EFI_FIRMWARE_VOLUME_EXT_HEADER)

# PI spec Vol III, Section 3.2.1 - EFI_FIRMWARE_VOLUME_EXT_ENTRY
EFI_FIRMWARE_VOLUME_EXT_ENTRY = "<HH"
EFI_FIRMWARE_VOLUME_EXT_ENTRY_size = struct.calcsize(EFI_FIRMWARE_VOLUME_EXT_ENTRY)
EFI_FV_EXT_TYPE_OEM_TYPE = 0x01
EFI_FV_EXT_TYPE_GUID_TYPE = 0x02
EFI_FV_EXT_TYPE_USED_SIZE_TYPE = 0x03

EFI_FFS_FILE_HEADER = "<16sHBB3sB"
EFI_FFS_FILE_HEADER2 = "<16sHBB3sBQ"
EFI_COMMON_SECTION_HEADER = "<3sB"
EFI_COMPRESSION_SECTION = "<IB"
EFI_COMPRESSION_SECTION_size = struct.calcsize(EFI_COMPRESSION_SECTION)
EFI_GUID_DEFINED_SECTION = "<16sHH"
EFI_GUID_DEFINED_SECTION_size = struct.calcsize(EFI_GUID_DEFINED_SECTION)

# PI spec Vol III, Section 2.4.1.4 - EFI_SECTION_VERSION has BuildNumber (UINT16) after common header
EFI_VERSION_SECTION = "<H"
EFI_VERSION_SECTION_size = struct.calcsize(EFI_VERSION_SECTION)

# PI spec Vol III, Section 2.4.1.8 - EFI_FREEFORM_SUBTYPE_GUID_SECTION has SubTypeGuid after common header
EFI_FREEFORM_SUBTYPE_GUID_SECTION = "<16s"
EFI_FREEFORM_SUBTYPE_GUID_SECTION_size = struct.calcsize(EFI_FREEFORM_SUBTYPE_GUID_SECTION)
EFI_SECTION_BROTLI_PARAM_LGWIN = 20
EFI_SECTION_BROTLI_HEADER_FORMAT = '<QQ'
EFI_SECTION_BROTLI_HEADER_LENGTH = struct.calcsize(EFI_SECTION_BROTLI_HEADER_FORMAT)
EFI_SECTION_ZLIB_AMD_HEADER_FORMAT = '<20xI232x'
EFI_SECTION_ZLIB_AMD_HEADER_LENGTH = struct.calcsize(EFI_SECTION_ZLIB_AMD_HEADER_FORMAT)

WIN_CERTIFICATE = "<IHH16s"
WIN_CERTIFICATE_size = struct.calcsize(WIN_CERTIFICATE)

WIN_CERT_TYPE_PKCS_SIGNED_DATA = 0x0002
WIN_CERT_TYPE_EFI_PKCS115 = 0x0EF0
WIN_CERT_TYPE_EFI_GUID = 0x0EF1

EFI_CRC32_GUIDED_SECTION_EXTRACTION_PROTOCOL_GUID = UUID("FC1BCDB0-7D31-49AA-936A-A4600D9DD083")
EFI_CERT_TYPE_RSA_2048_SHA256_GUID = UUID("A7717414-C616-4977-9420-844712A735BF")
EFI_CERT_TYPE_RSA_2048_SHA256_GUID_size = struct.calcsize("16s256s256s")
EFI_FIRMWARE_CONTENTS_SIGNED_GUID = UUID("0F9D89E8-9259-4F76-A5AF-0C89E34023DF")
EFI_FIRMWARE_FILE_SYSTEM_GUID = UUID("7A9354D9-0468-444A-81CE-0BF617D890DF")
EFI_FIRMWARE_FILE_SYSTEM2_GUID = UUID("8C8CE578-8A3D-4F1C-9935-896185C32DD3")
EFI_FIRMWARE_FILE_SYSTEM3_GUID = UUID("5473C07A-3DCB-4DCA-BD6F-1E9689E7349A")

EFI_FS_GUIDS = [EFI_FIRMWARE_FILE_SYSTEM3_GUID, EFI_FIRMWARE_FILE_SYSTEM2_GUID, EFI_FIRMWARE_FILE_SYSTEM_GUID]

EFI_GUIDED_SECTION_BROTLI = UUID('3D532050-5CDA-4FD0-879E-0F7F630D5AFB')
EFI_GUIDED_SECTION_GZIP = UUID('1D301FE9-BE79-4353-91C2-D23BC959AE0C')
EFI_GUIDED_SECTION_LZMA = UUID('EE4E5898-3914-4259-9D6E-DC7BD79403CF')
EFI_GUIDED_SECTION_LZMAF86 = UUID('D42AE6BD-1352-4BFB-909A-CA72A6EAE889')
EFI_GUIDED_SECTION_LZMA_HP = UUID('0ED85E23-F253-413F-A03C-901987B04397')
EFI_GUIDED_SECTION_LZMA_MS = UUID('BD9921EA-ED91-404A-8B2F-B4D724747C8C')
EFI_GUIDED_SECTION_TIANO = UUID('A31280AD-481E-41B6-95E8-127F4C984779')
EFI_GUIDED_SECTION_ZLIB_AMD1 = UUID('CE3233F5-2CD6-4D87-9152-4A238BB6D1C4')
EFI_GUIDED_SECTION_ZLIB_AMD2 = UUID('991EFAC0-E260-416B-A4B8-3B153072B804')

# Vendor-proprietary GUID-defined sections (signed/compressed wrappers)
EFI_GUIDED_SECTION_AMI_SIGNED = UUID('3049C727-2C23-4EC4-8CC0-1DCFA3428358')  # AMI Aptio signed section
EFI_GUIDED_SECTION_PHOENIX = UUID('5A537A18-83C6-4E91-86C1-CA5A4C3E48A7')     # Phoenix proprietary
EFI_GUIDED_SECTION_INSYDE_SIGNED = UUID('0F9D89E8-9259-4F76-A5AF-0C89E34023DF')  # Insyde signed (same as EFI_FIRMWARE_CONTENTS_SIGNED_GUID)

FIRMWARE_VOLUME_GUID = UUID("24400798-3807-4A42-B413-A1ECEE205DD8")
VOLUME_SECTION_GUID = UUID("367AE684-335D-4671-A16D-899DBFEA6B88")
EFI_FFS_VOLUME_TOP_FILE_GUID = UUID("1BA0062E-C779-4582-8566-336AE8F78F09")

# Fault Tolerant Write (FTW) GUIDs (PI spec)
EFI_FTW_WORKING_BLOCK_GUID = UUID('9E21FD93-9C72-4C15-8C4B-E77F1DB2D792')
EFI_FTW_SPARE_BLOCK_GUID = UUID('EF718A3E-80B3-4029-80EB-D4B8EA0F8C48')
EFI_FTW_GUIDS = [EFI_FTW_WORKING_BLOCK_GUID, EFI_FTW_SPARE_BLOCK_GUID]

# Apriori file GUIDs — PEI dispatch order (PI spec Vol I §6.3) and DXE dispatch order (PI spec Vol II §10.1)
EFI_PEI_APRIORI_FILE_GUID = UUID('1B45CC0A-156A-428A-AF62-49864DA0E6E6')
EFI_DXE_APRIORI_FILE_GUID = UUID('FC510EE7-FFDC-11D4-BD41-0080C73C8881')
EFI_APRIORI_GUIDS = [EFI_PEI_APRIORI_FILE_GUID, EFI_DXE_APRIORI_FILE_GUID]

# UEFI Spec Section 8.5 - EFI_CAPSULE_HEADER
# typedef struct {
#   EFI_GUID  CapsuleGuid;      // 16 bytes
#   UINT32    HeaderSize;        // offset to capsule body
#   UINT32    Flags;
#   UINT32    CapsuleImageSize;  // total capsule size including header
# } EFI_CAPSULE_HEADER;
EFI_CAPSULE_HEADER_FMT = '<16sIII'
EFI_CAPSULE_HEADER_SIZE = struct.calcsize(EFI_CAPSULE_HEADER_FMT)  # 28 bytes

# Well-known capsule GUIDs
EFI_CAPSULE_GUID = UUID('3B6686BD-0D76-4030-B70E-B5519E2FC5A0')
EFI_FMP_CAPSULE_GUID = UUID('6DCBD5ED-E82D-4C44-BDA1-7194199AD92A')
EFI_CAPSULE_GUIDS = [EFI_CAPSULE_GUID, EFI_FMP_CAPSULE_GUID]

# Dependency expression opcodes.
# PI spec Vol II, Section 10.7 (DXE) and Vol I, Section 5.7.1.1 (PEI):
# "Dependency Expression Opcode Summary"
DEPEX_OPCODE_BEFORE = 0x00
DEPEX_OPCODE_AFTER = 0x01
DEPEX_OPCODE_PUSH = 0x02
DEPEX_OPCODE_AND = 0x03
DEPEX_OPCODE_OR = 0x04
DEPEX_OPCODE_NOT = 0x05
DEPEX_OPCODE_TRUE = 0x06
DEPEX_OPCODE_FALSE = 0x07
DEPEX_OPCODE_END = 0x08
DEPEX_OPCODE_SOR = 0x09

# Opcodes followed by a 16-byte GUID operand
DEPEX_OPCODES_WITH_GUID = (DEPEX_OPCODE_BEFORE, DEPEX_OPCODE_AFTER, DEPEX_OPCODE_PUSH)

# DXE and MM dependency expressions use the full opcode set
DEPEX_OPCODE_NAMES = {
    DEPEX_OPCODE_BEFORE: 'BEFORE',
    DEPEX_OPCODE_AFTER: 'AFTER',
    DEPEX_OPCODE_PUSH: 'PUSH',
    DEPEX_OPCODE_AND: 'AND',
    DEPEX_OPCODE_OR: 'OR',
    DEPEX_OPCODE_NOT: 'NOT',
    DEPEX_OPCODE_TRUE: 'TRUE',
    DEPEX_OPCODE_FALSE: 'FALSE',
    DEPEX_OPCODE_END: 'END',
    DEPEX_OPCODE_SOR: 'SOR',
}

# Opcodes not defined for PEI dependency expressions. These are still decoded when
# found in a PEI DEPEX section, but flagged, since firmware in the wild is not
# always conformant and the deviation itself is worth reporting.
PEI_UNDEFINED_DEPEX_OPCODES = (DEPEX_OPCODE_BEFORE, DEPEX_OPCODE_AFTER, DEPEX_OPCODE_SOR)


def decode_depex(data: bytes, section_type: int = EFI_SECTION_DXE_DEPEX) -> str:
    """Decode a dependency expression (DEPEX) section into human-readable form.

    Opcode encodings are defined by the PI specification:
      - DXE: Volume II, Section 10.7 'Dependency Expression Instruction Set'
      - PEI: Volume I, Section 5.7.1.1 'Dependency Expression Instruction Set'

    MM dependency expressions reuse the DXE opcode set. PEI does not define the
    BEFORE, AFTER or SOR opcodes.

    Decoding always uses the full opcode table so that non-conforming images stay
    visible: an opcode that is not valid for the section type is still decoded but
    tagged '!non-PEI'. Real firmware does contain such deviations and silently
    dropping them would hide content from analysis.
    """
    result = []
    offset = 0
    while offset < len(data):
        opcode = data[offset]
        offset += 1
        if opcode not in DEPEX_OPCODE_NAMES:
            # Operand length is unknown, so the stream cannot be resynchronised.
            # Report how much was left undecoded instead of dropping it silently.
            remaining = len(data) - offset
            result.append(f'UNKNOWN(0x{opcode:02X})')
            if remaining:
                result.append(f'<{remaining} undecoded bytes>')
            break
        name = DEPEX_OPCODE_NAMES[opcode]
        if section_type == EFI_SECTION_PEI_DEPEX and opcode in PEI_UNDEFINED_DEPEX_OPCODES:
            name += '!non-PEI'
        if opcode in DEPEX_OPCODES_WITH_GUID:
            if offset + 16 > len(data):
                result.append(f'{name} <TRUNCATED>')
                break
            guid = UUID(bytes_le=data[offset:offset + 16])
            result.append(f'{name} {{{guid}}}')
            offset += 16
        else:
            result.append(name)
            if opcode == DEPEX_OPCODE_END:
                # Anything after END is outside the expression. Surface non-blank
                # trailing data rather than discarding it.
                trailing = data[offset:]
                if trailing.strip(b'\xff') and trailing.strip(b'\x00'):
                    result.append(f'<{len(trailing)} trailing bytes after END>')
                break
    return ' '.join(result)


DEF_INDENT = "    "

#
# Rebase-0 normalization of PE32/PE32+ and TE images.
#
# The per-module SHA256 covers an executable section exactly as it sits in the
# image, after the module was placed at its load address and its relocations were
# applied, so it only matches another image with the same layout. The functions
# below undo that placement: they reverse each base relocation fixup and zero the
# header fields that record the load address. A module placed at two different
# addresses then yields the same bytes, which can be compared across images and
# against a build-time hash of the module at base 0.
#
# The rules, including every case that must produce no value, follow the
# uefi-pe-rebase0.v1 and uefi-te-rebase0.v1 profiles:
# https://github.com/houdini91/uefi-supply-chain/blob/0f70ed4/docs/normalized-module-hash-profile.md
#
IMAGE_NT_OPTIONAL_HDR32_MAGIC = 0x10B   # PE32
IMAGE_NT_OPTIONAL_HDR64_MAGIC = 0x20B   # PE32+
IMAGE_DIRECTORY_ENTRY_BASERELOC = 5
IMAGE_FILE_RELOCS_STRIPPED = 0x0001     # FileHeader.Characteristics
IMAGE_SIZEOF_SECTION_HEADER = 40

IMAGE_REL_BASED_ABSOLUTE = 0            # padding, no fixup
IMAGE_REL_BASED_HIGHLOW = 3             # 32-bit fixup
IMAGE_REL_BASED_DIR64 = 10              # 64-bit fixup

# EFI_TE_IMAGE_HEADER (MdePkg/Include/IndustryStandard/PeImage.h). Defined here
# rather than imported from chipsec/modules/tools/secureboot/te.py, which pulls in
# BaseModule: nothing under chipsec/library imports from chipsec/modules.
TE_IMAGE_HEADER_SIZE = 40
TE_OFF_NUM_SECTIONS = 4                 # uint8
TE_OFF_STRIPPED_SIZE = 6                # uint16
TE_OFF_IMAGE_BASE = 16                  # uint64
TE_OFF_BASERELOC_DIR = 24               # DataDirectory[0] = {VirtualAddress, Size}

NORM_PROFILE_PE = 'uefi-pe-rebase0.v1'
NORM_PROFILE_TE = 'uefi-te-rebase0.v1'


def _read_sections(data: bytes, table: int, count: int) -> Optional[List[Tuple[int, int, int]]]:
    """(VirtualAddress, SizeOfRawData, PointerToRawData) per section; None if the table overruns."""
    if table + count * IMAGE_SIZEOF_SECTION_HEADER > len(data):
        return None
    sections = []
    for i in range(count):
        header = table + i * IMAGE_SIZEOF_SECTION_HEADER
        va, raw_size, raw_ptr = struct.unpack_from('<III', data, header + 12)
        sections.append((va, raw_size, raw_ptr))
    return sections


def _prepare_sections(sections: List[Tuple[int, int, int]]) -> Tuple[list, list]:
    """Resolve the section table into disjoint RVA ranges for repeated lookups.

    Every fixup needs a lookup, so scanning the table for each one costs
    sections x fixups: minutes on an image that declares thousands of each, and an
    image can declare up to 65535 sections. The ranges are built once instead, and a
    lookup bisects them.

    Only sections with bytes in the file take part. Where sections overlap the first
    one in table order owns the overlap, so the ranges are resolved by a sweep that
    keeps the lowest table index covering each span -- the same answer a scan of the
    table gives, without the per-fixup cost.

    Returns (range_starts, ranges), each range being (start, end, va, raw_ptr).
    """
    usable = [(va, raw_size, raw_ptr, i)
              for i, (va, raw_size, raw_ptr) in enumerate(sections) if raw_size and raw_ptr]
    if not usable:
        return ([], [])
    by_start = sorted(usable)
    bounds = set()
    for va, size, _ptr, _i in usable:
        bounds.update((va, va + size))
    bounds = sorted(bounds)
    active: list = []          # heap of (table index, end, va, raw_ptr)
    ranges: list = []
    nxt = 0
    for lo, hi in zip(bounds, bounds[1:]):
        while nxt < len(by_start) and by_start[nxt][0] <= lo:
            va, size, raw_ptr, i = by_start[nxt]
            heapq.heappush(active, (i, va + size, va, raw_ptr))
            nxt += 1
        while active and active[0][1] <= lo:
            heapq.heappop(active)
        if not active:
            continue
        _i, _end, va, raw_ptr = active[0]
        if ranges and ranges[-1][1] == lo and ranges[-1][2:] == [va, raw_ptr]:
            ranges[-1][1] = hi                  # same mapping, contiguous: extend
        else:
            ranges.append([lo, hi, va, raw_ptr])
    return ([r[0] for r in ranges], ranges)


def _rva_to_offset(rva: int, prepared: Tuple[list, list], te_adjust: int = 0) -> Optional[int]:
    """Map an RVA to a file offset, or None.

    Only a section with bytes in the file maps an RVA, and only within
    SizeOfRawData: an RVA in the part of a section that exists only once loaded has
    nothing on disk. te_adjust is (StrippedSize - 40) for a TE image, whose section
    table keeps the coordinates of the PE it was converted from.
    """
    starts, ranges = prepared
    i = bisect.bisect_right(starts, rva) - 1
    if i < 0:
        return None
    _lo, hi, va, raw_ptr = ranges[i]
    if rva >= hi:
        return None
    offset = raw_ptr + (rva - va) - te_adjust
    return offset if offset >= 0 else None


def _reverse_fixups(buf: bytearray, start: int, size: int, prepared: Tuple[list, list],
                    image_base: int, te_adjust: int = 0) -> bool:
    """Subtract image_base at every fixup in the relocation directory at buf[start:start + size].

    Everything is read from buf as it is being patched, one fixup at a time, so a
    fixup that lands on bytes read later is seen by that later read. Returns False
    for anything that cannot be reversed exactly; buf is then partly patched and
    must be discarded. The blocks must cover the declared size exactly, unless one of
    them ends the directory with a zero BlockSize: bytes left over are a directory
    that cannot be read, not one that is finished.
    """
    pos = start
    end = start + size
    while pos + 8 <= end:
        page_rva, block_size = struct.unpack_from('<II', buf, pos)
        if block_size == 0:
            return True                 # the documented end of the directory
        if block_size < 8 or pos + block_size > end or (block_size - 8) % 2:
            return False
        for entry_off in range(pos + 8, pos + block_size, 2):
            entry = struct.unpack_from('<H', buf, entry_off)[0]
            reloc_type = entry >> 12
            if reloc_type == IMAGE_REL_BASED_ABSOLUTE:
                continue
            if reloc_type == IMAGE_REL_BASED_HIGHLOW:
                fmt, mask = '<I', 0xFFFFFFFF
            elif reloc_type == IMAGE_REL_BASED_DIR64:
                fmt, mask = '<Q', 0xFFFFFFFFFFFFFFFF
            else:
                return False
            target = _rva_to_offset(page_rva + (entry & 0x0FFF), prepared, te_adjust)
            if target is None or target + struct.calcsize(fmt) > len(buf):
                return False
            value = struct.unpack_from(fmt, buf, target)[0]
            struct.pack_into(fmt, buf, target, (value - image_base) & mask)
        pos += block_size
    return pos == end


def _zero_section_pointers(buf: bytearray, table: int, count: int) -> None:
    """Zero PointerToRelocations and PointerToLinenumbers in every section header.

    Both are zero in a linked image, but GenFw's rebase writes the load address
    across the pair in the first non-code section, which would otherwise survive
    normalization.
    """
    for i in range(count):
        struct.pack_into('<Q', buf, table + i * IMAGE_SIZEOF_SECTION_HEADER + 24, 0)


def normalize_pe_rebase0(data: bytes) -> Optional[bytes]:
    """Return a PE32/PE32+ image as it would be at ImageBase 0, or None.

    Reverses every base relocation fixup, then zeroes ImageBase, TimeDateStamp,
    CheckSum and the section headers' PointerToRelocations/PointerToLinenumbers.
    Returns None whenever that cannot be done exactly, including an image whose
    relocations were stripped after being applied.
    """
    try:
        if len(data) < 0x40 or data[:2] != b'MZ':
            return None
        e_lfanew = struct.unpack_from('<I', data, 0x3C)[0]
        if e_lfanew + 24 > len(data) or data[e_lfanew:e_lfanew + 4] != b'PE\x00\x00':
            return None
        coff = e_lfanew + 4
        opt = coff + 20
        if opt + 68 > len(data):
            return None
        magic = struct.unpack_from('<H', data, opt)[0]
        if magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC:
            base_fmt, base_off, dir_count_off, dir_off = '<I', opt + 28, opt + 92, opt + 96
        elif magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC:
            base_fmt, base_off, dir_count_off, dir_off = '<Q', opt + 24, opt + 108, opt + 112
        else:
            return None
        image_base = struct.unpack_from(base_fmt, data, base_off)[0]
        num_sections = struct.unpack_from('<H', data, coff + 2)[0]
        sec_table = opt + struct.unpack_from('<H', data, coff + 16)[0]
        sections = _read_sections(data, sec_table, num_sections)
        if sections is None:
            return None
        prepared = _prepare_sections(sections)

        buf = bytearray(data)
        if image_base != 0:
            reloc_rva = reloc_size = 0
            if struct.unpack_from('<I', data, dir_count_off)[0] > IMAGE_DIRECTORY_ENTRY_BASERELOC:
                reloc_entry = dir_off + IMAGE_DIRECTORY_ENTRY_BASERELOC * 8
                reloc_rva, reloc_size = struct.unpack_from('<II', data, reloc_entry)
            if reloc_rva == 0 or reloc_size == 0:
                # No relocations to reverse. That is only safe if the module never had
                # any: if they were applied and then stripped, the code still holds
                # the load address and nothing records where.
                characteristics = struct.unpack_from('<H', data, coff + 18)[0]
                if characteristics & IMAGE_FILE_RELOCS_STRIPPED:
                    return None
            else:
                start = _rva_to_offset(reloc_rva, prepared)
                if start is None or start + reloc_size > len(buf):
                    return None
                if not _reverse_fixups(buf, start, reloc_size, prepared, image_base):
                    return None

        # Only after the fixups: one of them may have landed on these fields.
        struct.pack_into(base_fmt, buf, base_off, 0)     # OptionalHeader.ImageBase
        struct.pack_into('<I', buf, coff + 4, 0)         # FileHeader.TimeDateStamp
        struct.pack_into('<I', buf, opt + 64, 0)         # OptionalHeader.CheckSum
        _zero_section_pointers(buf, sec_table, num_sections)
        return bytes(buf)
    except struct.error:
        return None


def normalize_te_rebase0(data: bytes) -> Optional[bytes]:
    """Return a TE image as it would be at ImageBase 0, or None.

    The TE counterpart of normalize_pe_rebase0. A TE header has no TimeDateStamp or
    CheckSum, so ImageBase and the section-header pointers are the only fields to
    zero. A TE has no Characteristics either: an all-zero relocation directory is
    how it records that relocations were stripped.
    """
    try:
        if len(data) < TE_IMAGE_HEADER_SIZE or data[:2] != b'VZ':
            return None
        num_sections = data[TE_OFF_NUM_SECTIONS]
        stripped_size = struct.unpack_from('<H', data, TE_OFF_STRIPPED_SIZE)[0]
        if stripped_size <= TE_IMAGE_HEADER_SIZE:
            return None
        te_adjust = stripped_size - TE_IMAGE_HEADER_SIZE
        image_base = struct.unpack_from('<Q', data, TE_OFF_IMAGE_BASE)[0]
        reloc_rva, reloc_size = struct.unpack_from('<II', data, TE_OFF_BASERELOC_DIR)
        sections = _read_sections(data, TE_IMAGE_HEADER_SIZE, num_sections)
        if sections is None:
            return None
        prepared = _prepare_sections(sections)

        buf = bytearray(data)
        if image_base != 0:
            if reloc_size == 0:
                # GenFw writes a non-zero VirtualAddress with Size 0 to mean
                # "relocatable, no fixups". Both zero means stripped.
                if reloc_rva == 0:
                    return None
            else:
                start = _rva_to_offset(reloc_rva, prepared, te_adjust)
                if start is None or start + reloc_size > len(buf):
                    return None
                if not _reverse_fixups(buf, start, reloc_size, prepared, image_base, te_adjust):
                    return None

        _zero_section_pointers(buf, TE_IMAGE_HEADER_SIZE, num_sections)
        struct.pack_into('<Q', buf, TE_OFF_IMAGE_BASE, 0)
        return bytes(buf)
    except struct.error:
        return None


def normalized_sha256(section_type: int, payload: bytes) -> Optional[str]:
    """'<profile>:sha256:<hex>' for an EFI_SECTION_PE32 or EFI_SECTION_TE payload, else None.

    The profile name is part of the value because a PE32 digest and a TE digest of
    the same module never match, and for a module already at ImageBase 0 the digest
    can equal the plain SHA-256: without the prefix the two would be indistinguishable.
    """
    if section_type == EFI_SECTION_PE32:
        profile, normalized = NORM_PROFILE_PE, normalize_pe_rebase0(payload)
    elif section_type == EFI_SECTION_TE:
        profile, normalized = NORM_PROFILE_TE, normalize_te_rebase0(payload)
    else:
        return None
    if normalized is None:
        return None
    return f'{profile}:sha256:{hashlib.sha256(normalized).hexdigest()}'


class EFI_MODULE:
    def __init__(self, Offset: int, Guid: Optional[UUID], HeaderSize: int, Attributes: int, Image: bytes):
        self.Offset = Offset
        self.Guid = Guid
        self.HeaderSize = HeaderSize
        self.Attributes = Attributes
        self.Image = Image
        self.ui_string = ''
        self.isNVRAM = False
        self.NVRAMType = ''

        self.indent = ''

        self.MD5 = None
        self.SHA1 = None
        self.SHA256 = None

        # a list of children EFI_MODULE nodes to build the EFI_MODULE object model
        self.children = []

    def name(self) -> str:
        _name = type(self).__name__.encode('ascii', 'ignore')
        _guid = str(self.Guid).upper()
        _ui_str = self.ui_string.encode('ascii', 'ignore') if self.ui_string else ''
        return f'{_name} {{{_guid}}} {_ui_str}'

    def __str__(self) -> str:
        _ind = self.indent + DEF_INDENT
        _s = ''
        if self.MD5:
            _s = f'\n{_ind}MD5   : {self.MD5}'
        if self.SHA1:
            _s += f'\n{_ind}SHA1  : {self.SHA1}'
        if self.SHA256:
            _s += f'\n{_ind}SHA256: {self.SHA256}'
        return bytestostring(_s)

    def calc_hashes(self, off: int = 0) -> None:
        if self.Image is None:
            return
        hmd5 = hashlib.md5()
        hmd5.update(self.Image[off:])
        self.MD5 = hmd5.hexdigest()
        hsha1 = hashlib.sha1()
        hsha1.update(self.Image[off:])
        self.SHA1 = hsha1.hexdigest()
        hsha256 = hashlib.sha256()
        hsha256.update(self.Image[off:])
        self.SHA256 = hsha256.hexdigest()


class EFI_FV(EFI_MODULE):
    def __init__(self, Offset: int, Guid: UUID, Size: int, Attributes: int, HeaderSize: int, Checksum: int, ExtHeaderOffset: int, Image: bytes, CalcSum: int,
                 FvNameGuid: Optional[UUID] = None, UsedSize: Optional[int] = None, ExtEntries: Optional[list] = None,
                 FvLength: Optional[int] = None):
        super(EFI_FV, self).__init__(Offset, Guid, HeaderSize, Attributes, Image)
        self.Size = Size
        self.Checksum = Checksum
        self.ExtHeaderOffset = ExtHeaderOffset
        self.CalcSum = CalcSum
        self.FvNameGuid = FvNameGuid  # FV Name GUID from extended header (PI spec Vol III, Section 3.2.1)
        self.UsedSize = UsedSize      # Actual used size from ext entry type 0x03
        self.ExtEntries = ExtEntries  # List of parsed ext header entry dicts
        self.FvLength = Size if FvLength is None else FvLength  # Size stated in the header, larger than Size if the FV is cut short

    def is_cut_short(self) -> bool:
        return self.FvLength > self.Size

    def __str__(self) -> str:
        schecksum = f'{self.Checksum:04X}h ({self.CalcSum:04X}h) *** checksum mismatch ***' if self.CalcSum != self.Checksum else f'{self.Checksum:04X}h'
        _s = f'\n{self.indent}{type(self).__name__} +{self.Offset:08X}h {{{self.Guid}}}: '
        _s += f"Size {self.Size:08X}h, Attr {self.Attributes:08X}h, HdrSize {self.HeaderSize:04X}h, ExtHdrOffset {self.ExtHeaderOffset:08X}h, Checksum {schecksum}"
        if self.FvNameGuid:
            _s += f", FvName {{{self.FvNameGuid}}}"
        if self.UsedSize is not None:
            _s += f", UsedSize {self.UsedSize:08X}h"
        if self.is_cut_short():
            _s += f", cut short (header states {self.FvLength:08X}h)"
        _s += super(EFI_FV, self).__str__()
        return bytestostring(_s)


class EFI_FILE(EFI_MODULE):
    def __init__(self, Offset: int, Guid: UUID, Type: int, Attributes: int, State: int, Checksum: int, Size: int, Image: bytes, HeaderSize: int, UD: bool, CalcSum: int):
        super(EFI_FILE, self).__init__(Offset, Guid, HeaderSize, Attributes, Image)
        self.Name = Guid
        self.Type = Type
        self.State = State
        self.Size = Size
        self.Checksum = Checksum
        self.UD = UD
        self.CalcSum = CalcSum

    def __str__(self) -> str:
        schecksum = f'{self.Checksum:04X}h ({self.CalcSum:04X}h) *** checksum mismatch ***' if self.CalcSum != self.Checksum else f'{self.Checksum:04X}h'
        _s = f'\n{self.indent}+{self.Offset:08X}h {self.name()}\n{self.indent}Type {self.Type:02X}h, Attr {self.Attributes:08X}h, State {self.State:02X}h, Size {self.Size:06X}h, Checksum {schecksum}'
        # Decode data alignment from attributes (PI spec Vol III, EFI_FFS_FILE_HEADER Attributes)
        align_idx = (self.Attributes & FFS_ATTRIB_DATA_ALIGNMENT) >> 3
        if self.Attributes & FFS_ATTRIB_DATA_ALIGNMENT2:
            align_idx += 8
        if align_idx < len(FFS_ALIGNMENT_TABLE):
            required_align = FFS_ALIGNMENT_TABLE[align_idx]
            if required_align > 1:
                _s += f', Align {required_align}'
        if self.UD:
            _s += ' [DELETED/MARKED_FOR_UPDATE]'
        if self.Name == EFI_FFS_VOLUME_TOP_FILE_GUID:
            _s += ' [VTF - Volume Top File]'
        _s += (super(EFI_FILE, self).__str__() + '\n')
        return bytestostring(_s)


class EFI_SECTION(EFI_MODULE):
    def __init__(self, Offset: int, Name: str, Type: int, Image: bytes, HeaderSize: int, Size: int):
        super(EFI_SECTION, self).__init__(Offset, None, HeaderSize, 0, Image)
        self.Name = Name
        self.Type = Type
        self.DataOffset = 0
        self.Comments = ''
        self.Size = Size

        # parent GUID used in search, export to JSON/log
        self.parentGuid = None

    def name(self) -> str:
        _name = self.Name.encode('ascii', 'ignore')
        _guid = self.parentGuid
        _ui_str = self.ui_string.encode('ascii', 'ignore') if self.ui_string else ''
        return f'{_name} section of binary {{{_guid}}} {_ui_str}'

    def __str__(self) -> str:
        _s = f'{self.indent}+{self.Offset:08X}h {self.name()}: Type {self.Type:02X}h'
        if self.Guid:
            _s += f' GUID {{{self.Guid}}}'
        if self.Attributes:
            _s += f' Attr {self.Attributes:04X}h'
        if self.DataOffset:
            _s += f' DataOffset {self.DataOffset:04X}h'
        if self.Comments:
            _s += f' Comments {self.Comments}'
        _s += super(EFI_SECTION, self).__str__()
        return bytestostring(_s)


def FvSum8(buffer: bytes) -> int:
    sum8 = 0
    for b in buffer:
        sum8 = (sum8 + b) & 0xff
    return sum8


def FvChecksum8(buffer: bytes) -> int:
    return ((0x100 - FvSum8(buffer)) & 0xff)


def FvSum16(buffer: bytes) -> int:
    sum16 = 0
    blen = len(buffer) // 2
    for i in range(blen):
        el16 = buffer[2 * i] | (buffer[2 * i + 1] << 8)
        sum16 = (sum16 + el16) & 0xffff
    return sum16


def FvChecksum16(buffer: bytes) -> int:
    return ((0x10000 - FvSum16(buffer)) & 0xffff)


def ValidateFwVolumeHeader(FsGuid: UUID, FvLength: int, HeaderLength: int, ExtHeaderOffset: int, Reserved: int,
                           size: int, Calcsum: int, Checksum: int) -> bool:
    fv_rsvd = Reserved == 0
    if not fv_rsvd:
        logger().log_hal(f'WARNING: Firmware Volume {{{FsGuid}}} header has non-zero reserved values 0b{Reserved:b}')

    fv_len = FvLength <= size
    if not fv_len:
        logger().log_hal(f'WARNING: Firmware Volume {{{FsGuid}}} data length 0x{FvLength:X} '
                         f'exceeds total image length 0x{size:X}')

    fv_header_len = (ExtHeaderOffset < FvLength) and (HeaderLength < FvLength)
    if not fv_header_len:
        logger().log_hal(f'WARNING: Firmware Volume {{{FsGuid}}} header length 0x{HeaderLength:X} '
                         f'exceeds or matches volume data length 0x{FvLength:X}')

    if Checksum != Calcsum:
        logger().log_hal(f'WARNING: Firmware Volume {{{FsGuid}}} checksum 0x{Checksum:X} '
                         f'does not match calculated checksum 0x{Calcsum:X}')

    return fv_rsvd and fv_len and fv_header_len


def GetCutFvSize(buffer: bytes, off: int) -> int:
    """Return how much of a firmware volume that runs past the end of buffer is there, or 0 if it can't be trusted.

    Some images (e.g. Intel IFWI 2.0) have the free space at the end of the last volume cut off, while the header
    still states the full size. Such a volume has an intact header and complete files, and covers those files
    and the free space left after them.
    """
    header_length = struct.unpack_from('<H', buffer, off + 0x30)[0]
    if header_length < EFI_FIRMWARE_VOLUME_HEADER_size + struct.calcsize(EFI_FV_BLOCK_MAP_ENTRY) or off + header_length > len(buffer):
        return 0
    if FvSum16(buffer[off:off + header_length]) != 0:
        return 0
    fv_length, file_offset, attributes = GetFvHeader(buffer, off)
    if fv_length <= len(buffer) - off:
        return 0

    image = buffer[off:]
    polarity = bit_set(attributes, EFI_FVB2_ERASE_POLARITY)
    end = 0
    fwbin = NextFwFile(image, fv_length, file_offset, polarity)
    while fwbin is not None and fwbin.Offset == align(file_offset, 8):
        file_offset = fwbin.Offset + fwbin.Size
        header_checksum_ok = (fwbin.Checksum & 0xFF) == (fwbin.CalcSum & 0xFF)
        if not header_checksum_ok:
            break
        if file_offset > len(image):
            if fwbin.Type != EFI_FV_FILETYPE_FFS_PAD:
                logger().log_warning(f'File {{{fwbin.Guid}}} in the firmware volume at offset 0x{off:08X} is cut off '
                                     'by the end of the image and is left out')
            break
        end = file_offset
        fwbin = NextFwFile(image, fv_length, file_offset, polarity)
    if end == 0:
        return 0
    free_space = image[end:]
    return len(image) - len(free_space.lstrip(b'\xff' if polarity else b'\x00'))


def NextFwVolume(buffer: bytes, off: int = 0, last_fv_size: int = 0) -> Optional[EFI_FV]:
    """Find and parse the next firmware volume in buffer starting after the previous one."""
    fof = off if last_fv_size == 0 else off + max(last_fv_size, EFI_FIRMWARE_VOLUME_HEADER_size)
    size = len(buffer)
    while (fof + EFI_FIRMWARE_VOLUME_HEADER_size) < size:
        fof = buffer.find(b"_FVH", fof)
        if fof == -1 or size - fof < EFI_FIRMWARE_VOLUME_HEADER_size:
            break
        elif fof < 0x28:
            # continue searching for signature if header is not valid
            fof += 0x4
            continue
        fof = fof - 0x28
        ZeroVector, FileSystemGuid0, \
            FvLength, Signature, Attributes, HeaderLength, Checksum, ExtHeaderOffset,    \
            Reserved, Revision = struct.unpack(EFI_FIRMWARE_VOLUME_HEADER, buffer[fof:fof + EFI_FIRMWARE_VOLUME_HEADER_size])
        fvh = struct.pack(EFI_FIRMWARE_VOLUME_HEADER, ZeroVector,
                          FileSystemGuid0,
                          FvLength, Signature, Attributes, HeaderLength, 0, ExtHeaderOffset,
                          Reserved, Revision)
        if (len(fvh) < HeaderLength):
            tail = buffer[fof + len(fvh):fof + HeaderLength]
            fvh = fvh + tail
        CalcSum = FvChecksum16(fvh)
        FsGuid = UUID(bytes_le=FileSystemGuid0)
        FvSize = FvLength
        if FvLength > size - fof:
            FvSize = GetCutFvSize(buffer, fof) or FvLength
            if FvSize != FvLength:
                logger().log_hal(f'WARNING: Firmware Volume {{{FsGuid}}} at offset 0x{fof:08X} is cut short: '
                                 f'header states 0x{FvLength:X} bytes, 0x{FvSize:X} are there')
        FvImage = buffer[fof:fof + FvSize]
        if ValidateFwVolumeHeader(FsGuid, FvSize, HeaderLength, ExtHeaderOffset, Reserved, len(FvImage), CalcSum, Checksum):
            # Parse the FV extended header if present (PI spec Vol III, Section 3.2.1)
            fv_name_guid = None
            fv_used_size = None
            fv_ext_entries = None
            actual_header_size = HeaderLength
            if ExtHeaderOffset != 0 and (fof + ExtHeaderOffset + EFI_FIRMWARE_VOLUME_EXT_HEADER_size) <= len(buffer):
                ext_hdr_data = FvImage[ExtHeaderOffset:ExtHeaderOffset + EFI_FIRMWARE_VOLUME_EXT_HEADER_size]
                if len(ext_hdr_data) == EFI_FIRMWARE_VOLUME_EXT_HEADER_size:
                    fv_name_guid_raw, ext_hdr_size = struct.unpack(EFI_FIRMWARE_VOLUME_EXT_HEADER, ext_hdr_data)
                    fv_name_guid = UUID(bytes_le=fv_name_guid_raw)
                    # Parse ext header entries (PI spec Vol III, Section 3.2.1)
                    fv_ext_entries = []
                    entry_off = EFI_FIRMWARE_VOLUME_EXT_HEADER_size
                    while entry_off + EFI_FIRMWARE_VOLUME_EXT_ENTRY_size <= ext_hdr_size:
                        entry_data = FvImage[ExtHeaderOffset + entry_off:ExtHeaderOffset + entry_off + EFI_FIRMWARE_VOLUME_EXT_ENTRY_size]
                        if len(entry_data) < EFI_FIRMWARE_VOLUME_EXT_ENTRY_size:
                            break
                        entry_size, entry_type = struct.unpack(EFI_FIRMWARE_VOLUME_EXT_ENTRY, entry_data)
                        if entry_size < EFI_FIRMWARE_VOLUME_EXT_ENTRY_size or entry_off + entry_size > ext_hdr_size:
                            break
                        entry_info = {'type': entry_type, 'size': entry_size}
                        if entry_type == EFI_FV_EXT_TYPE_OEM_TYPE and entry_size >= EFI_FIRMWARE_VOLUME_EXT_ENTRY_size + 4:
                            oem_data = FvImage[ExtHeaderOffset + entry_off + EFI_FIRMWARE_VOLUME_EXT_ENTRY_size:ExtHeaderOffset + entry_off + entry_size]
                            entry_info['oem_type'] = struct.unpack_from('<I', oem_data)[0] if len(oem_data) >= 4 else None
                        elif entry_type == EFI_FV_EXT_TYPE_GUID_TYPE and entry_size >= EFI_FIRMWARE_VOLUME_EXT_ENTRY_size + 16:
                            guid_data = FvImage[ExtHeaderOffset + entry_off + EFI_FIRMWARE_VOLUME_EXT_ENTRY_size:ExtHeaderOffset + entry_off + EFI_FIRMWARE_VOLUME_EXT_ENTRY_size + 16]
                            entry_info['guid'] = UUID(bytes_le=guid_data)
                        elif entry_type == EFI_FV_EXT_TYPE_USED_SIZE_TYPE and entry_size >= EFI_FIRMWARE_VOLUME_EXT_ENTRY_size + 4:
                            used_data = FvImage[ExtHeaderOffset + entry_off + EFI_FIRMWARE_VOLUME_EXT_ENTRY_size:ExtHeaderOffset + entry_off + EFI_FIRMWARE_VOLUME_EXT_ENTRY_size + 4]
                            fv_used_size = struct.unpack_from('<I', used_data)[0]
                            entry_info['used_size'] = fv_used_size
                        fv_ext_entries.append(entry_info)
                        entry_off += entry_size
                    if not fv_ext_entries:
                        fv_ext_entries = None
                    # Per EDK2: first file starts at max(HeaderLength, align8(ExtHeaderOffset + ExtHeaderSize))
                    ext_end = align(ExtHeaderOffset + ext_hdr_size, 8)
                    if ext_end > actual_header_size:
                        actual_header_size = ext_end
                        logger().log_hal(f'[uefi] FV extended header extends past HeaderLength: file start adjusted to 0x{actual_header_size:X}')
            return EFI_FV(fof, FsGuid, FvSize, Attributes, actual_header_size, Checksum, ExtHeaderOffset, FvImage, CalcSum, fv_name_guid, fv_used_size, fv_ext_entries, FvLength)
        else:
            logger().log_hal(f'Candidate FV header at offset 0x{fof:08X} GUID={{{FsGuid}}} failed validation, skipping')
            fof += 0x2C
    return None


def GetFvHeader(buffer: bytes, off: int = 0) -> Tuple[int, int, int]:
    """Parse and display a firmware volume header. Returns (size, header_size, attributes)."""
    EFI_FV_BLOCK_MAP_ENTRY_SZ = struct.calcsize(EFI_FV_BLOCK_MAP_ENTRY)
    header_size = EFI_FIRMWARE_VOLUME_HEADER_size + struct.calcsize(EFI_FV_BLOCK_MAP_ENTRY)
    if (len(buffer) < header_size):
        return (0, 0, 0)
    size = 0
    fof = off + EFI_FIRMWARE_VOLUME_HEADER_size
    ZeroVector, FileSystemGuid0, \
        FvLength, _, Attributes, HeaderLength, Checksum, ExtHeaderOffset,    \
        Reserved, Revision = struct.unpack(EFI_FIRMWARE_VOLUME_HEADER, buffer[off:off + EFI_FIRMWARE_VOLUME_HEADER_size])
    numblocks, lenblock = struct.unpack(EFI_FV_BLOCK_MAP_ENTRY, buffer[fof:fof + struct.calcsize(EFI_FV_BLOCK_MAP_ENTRY)])
    fv_header_str = f'''
    \nFV volume offset: 0x{fof:08X}
    \tFvLength:         0x{FvLength:08X}
    \tAttributes:       0x{Attributes:08X}
    \tHeaderLength:     0x{HeaderLength:04X}
    \tChecksum:         0x{Checksum:04X}
    \tRevision:         0x{Revision:02X}
    \tExtHeaderOffset:  0x{ExtHeaderOffset:02X}
    \tReserved:         0x{Reserved:02X}
    FFS Guid:    {UUID(bytes_le=FileSystemGuid0)}
    '''
    logger().log_hal(fv_header_str)

    while not (numblocks == 0 and lenblock == 0):
        fof += EFI_FV_BLOCK_MAP_ENTRY_SZ
        if (fof + EFI_FV_BLOCK_MAP_ENTRY_SZ) >= len(buffer):
            return (0, 0, 0)
        if numblocks != 0:
            logger().log_hal(f'Num blocks:   0x{numblocks:08X}\n')
            logger().log_hal(f'block Len:    0x{lenblock:08X}\n')
            size = size + (numblocks * lenblock)
        numblocks, lenblock = struct.unpack(EFI_FV_BLOCK_MAP_ENTRY, buffer[fof:fof + EFI_FV_BLOCK_MAP_ENTRY_SZ])
    if FvLength != size:
        logger().log_hal("ERROR: Volume Size not consistent with Block Maps")
        return (0, 0, 0)
    if size >= 0x40000000 or size == 0:
        logger().log_hal("ERROR: Volume is corrupted")
        return (0, 0, 0)
    # Compute actual file start offset accounting for extended header (PI spec Vol III, Section 3.2.1)
    file_start = HeaderLength
    if ExtHeaderOffset != 0 and (off + ExtHeaderOffset + EFI_FIRMWARE_VOLUME_EXT_HEADER_size) <= len(buffer):
        ext_data = buffer[off + ExtHeaderOffset:off + ExtHeaderOffset + EFI_FIRMWARE_VOLUME_EXT_HEADER_size]
        if len(ext_data) == EFI_FIRMWARE_VOLUME_EXT_HEADER_size:
            _, ext_hdr_size = struct.unpack(EFI_FIRMWARE_VOLUME_EXT_HEADER, ext_data)
            ext_end = align(ExtHeaderOffset + ext_hdr_size, 8)
            if ext_end > file_start:
                file_start = ext_end
    return (size, file_start, Attributes)


def NextFwFile(FvImage: bytes, FvLength: int, fof: int, polarity: bool) -> Optional[EFI_FILE]:
    """Find and parse the next FFS file in a firmware volume image."""
    file_header_size = struct.calcsize(EFI_FFS_FILE_HEADER)
    fof = align(fof, 8)
    cur_offset = fof
    res = None
    update_or_deleted = False

    while cur_offset + file_header_size < min(FvLength, len(FvImage)):
        fsize = 0
    # if (fof + file_header_size) <= min(FvLength, len(FvImage)):
        # Check for a blank header
        if polarity:
            blank = b"\xff" * file_header_size
        else:
            blank = b"\x00" * file_header_size

        if (blank == FvImage[cur_offset:cur_offset + file_header_size]):
            # next_offset = fof + 8
            cur_offset += 8
            continue
        Name0, IntegrityCheck, Type, Attributes, Size, State = struct.unpack(EFI_FFS_FILE_HEADER, FvImage[cur_offset:cur_offset + file_header_size])
        # Get File Header Size
        if Attributes & FFS_ATTRIB_LARGE_FILE:
            header_size = struct.calcsize(EFI_FFS_FILE_HEADER2)
        else:
            header_size = struct.calcsize(EFI_FFS_FILE_HEADER)

        # Get File size
        if Attributes & FFS_ATTRIB_LARGE_FILE and len(FvImage) > cur_offset + struct.calcsize(EFI_FFS_FILE_HEADER2):
            fsize = struct.unpack("<Q", FvImage[cur_offset + file_header_size:cur_offset + file_header_size + struct.calcsize("<Q")])[0]
            fsize &= 0xFFFFFFFF
        if fsize == 0 or fsize > FvLength - cur_offset:
            fsize = get_3b_size(Size)

        # Validate fsize is a legal value
        if fsize == 0 or fsize > FvLength - cur_offset:
            logger().log_hal(f'Corrupt FFS file header at offset 0x{cur_offset:08X} (invalid size 0x{fsize:X}), skipping')
            break
        # Get next_offset
        update_or_deleted = (bit_set(State, EFI_FILE_MARKED_FOR_UPDATE, polarity)) or (bit_set(State, EFI_FILE_DELETED, polarity))
        if not ((bit_set(State, EFI_FILE_DATA_VALID, polarity)) or update_or_deleted):
            # else:
            cur_offset = align(cur_offset + 1, 8)
            continue
        Name = UUID(bytes_le=Name0)
        # Header checksum: per the PI spec the IntegrityCheck and State fields are treated
        # as zero. Checksum the header bytes straight from the image so that large-file
        # headers cover their real ExtendedSize field.
        if len(FvImage) < cur_offset + header_size:
            # Not enough room for this header. Keep sliding the scan window rather than
            # aborting: a bogus LARGE_FILE attribute in non-file data must not stop the
            # search for content placed outside the normal file chain.
            logger().log_hal(f'Truncated FFS file header at offset 0x{cur_offset:08X}, continuing scan')
            cur_offset = align(cur_offset + 1, 8)
            continue
        fheader = bytearray(FvImage[cur_offset:cur_offset + header_size])
        fheader[0x10:0x12] = b'\x00\x00'  # IntegrityCheck
        fheader[0x17] = 0  # State
        hsum = FvChecksum8(bytes(fheader))
        if (Attributes & FFS_ATTRIB_CHECKSUM):
            fsum = FvChecksum8(FvImage[cur_offset + header_size:cur_offset + fsize])
        else:
            fsum = FFS_FIXED_CHECKSUM
        CalcSum = (hsum | (fsum << 8))
        _image = FvImage[cur_offset:cur_offset + fsize]
        res = EFI_FILE(cur_offset, Name, Type, Attributes, State, IntegrityCheck, fsize, _image, header_size, update_or_deleted, CalcSum)
        break
    return res


def NextFwFileSection(sections: bytes, ssize: int, sof: int, polarity: bool) -> Optional[EFI_SECTION]:
    """Find and parse the next section within an FFS file."""
    EFI_COMMON_SECTION_HEADER_size = struct.calcsize(EFI_COMMON_SECTION_HEADER)
    res = None
    curr_offset = sof
    ssize = min(ssize, len(sections))
    while curr_offset + EFI_COMMON_SECTION_HEADER_size < ssize:
        Size, Type = struct.unpack(EFI_COMMON_SECTION_HEADER, sections[curr_offset:curr_offset + EFI_COMMON_SECTION_HEADER_size])
        Size = get_3b_size(Size)
        Header_Size = EFI_COMMON_SECTION_HEADER_size
        if Size == 0xFFFFFF and (curr_offset + EFI_COMMON_SECTION_HEADER_size + struct.calcsize("I")) < ssize:
            _start = curr_offset + EFI_COMMON_SECTION_HEADER_size
            _finish = _start + struct.calcsize("I")
            Size = struct.unpack("I", sections[_start:_finish])[0]
            Header_Size = EFI_COMMON_SECTION_HEADER_size + struct.calcsize("I")
        if Type in SECTION_NAMES.keys():
            sec_name = SECTION_NAMES[Type]
        else:
            sec_name = f'S_UNKNOWN_{Type:02X}'
        if (Size == 0xffffff and Type == 0xff) or (Size == 0):
            logger().log_hal(f'Skipping invalid section at offset 0x{curr_offset:08X} (Size=0x{Size:X}, Type=0x{Type:02X})')
            curr_offset = align(curr_offset + 4, 4)
            continue
        sec_body = sections[curr_offset:curr_offset + Size]
        res = EFI_SECTION(curr_offset, sec_name, Type, sec_body, Header_Size, align(Size, 4))
        break
    return res

# #################################################################################################
#
# UEFI Firmware Volume Parsing/Modification Functionality
#
# #################################################################################################


def align_image(image: bytes, size: int = 8, fill: bytes = b'\x00') -> bytes:
    return image.ljust(((len(image) + size - 1) // size) * size, fill)


def get_guid_bin(guid: UUID) -> bytes:
    values = str(guid).split('-')
    if [len(x) for x in values] == [8, 4, 4, 4, 12]:
        values = values[0:3] + [values[3][0:2], values[3][2:4]] + [values[4][x:x + 2] for x in range(0, 12, 2)]
        values = [int(x, 16) for x in values]
        return struct.pack('<LHHBBBBBBBB', *tuple(values))
    return b''


def assemble_uefi_file(guid: UUID, image: bytes) -> bytes:
    """Assemble a UEFI FFS file (type FREEFORM) with proper checksums."""
    # Local struct format packs Size (3 bytes) + State (1 byte) as a single L (uint32)
    # for easier arithmetic assembly, unlike the module-level "<16sHBB3sB" used for parsing.
    EFI_FFS_FILE_HEADER = "<16sHBBL"
    FileHeaderSize = struct.calcsize(EFI_FFS_FILE_HEADER)

    Type = EFI_FV_FILETYPE_FREEFORM
    CheckSum = 0x0000
    Attributes = 0x40
    Size = FileHeaderSize + len(image)
    State = 0xF8

    SizeState = (Size & 0x00FFFFFF) | (State << 24)
    FileHeader = struct.pack(EFI_FFS_FILE_HEADER, get_guid_bin(guid), CheckSum, Type, Attributes, (Size & 0x00FFFFFF))

    hsum = FvChecksum8(FileHeader)
    if (Attributes & FFS_ATTRIB_CHECKSUM):
        fsum = FvChecksum8(image)
    else:
        fsum = FFS_FIXED_CHECKSUM
    CheckSum = (hsum | (fsum << 8))

    return struct.pack(EFI_FFS_FILE_HEADER, get_guid_bin(guid), CheckSum, Type, Attributes, SizeState) + image


def assemble_uefi_section(image: bytes, uncomressed_size: int, compression_type: int) -> bytes:
    """Assemble a UEFI compression section wrapping the given (compressed) image."""
    EFI_COMPRESSION_SECTION_HEADER = "<LLB"
    SectionType = EFI_SECTION_COMPRESSION
    SectionSize = struct.calcsize(EFI_COMPRESSION_SECTION_HEADER) + len(image)
    # Map internal compression type to PI-spec CompressionType (PI spec Vol III, Section 2.4.1.2):
    # 0x00 = EFI_NOT_COMPRESSED, 0x01 = EFI_STANDARD_COMPRESSION
    if compression_type == 0:
        pi_comp_type = 0x00
    else:
        pi_comp_type = 0x01
    SectionHeader = struct.pack(EFI_COMPRESSION_SECTION_HEADER, (SectionSize & 0x00FFFFFF) | (SectionType << 24), uncomressed_size, pi_comp_type)
    return SectionHeader + image


def assemble_uefi_raw(image: bytes) -> bytes:
    """Assemble a UEFI raw section from image data, with 8-byte alignment padding."""
    return align_image(struct.pack('<L', ((len(image) + 4) & 0x00FFFFFF) + (EFI_SECTION_RAW << 24)) + image)
