# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2017, Google Inc
# Copyright (c) 2019-2021, Intel Corporation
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

"""
Trusted Platform Module Event Log

Based on the following specifications:

`TCG EFI Platform Specification For TPM Family 1.1 or 1.2 <https://trustedcomputinggroup.org/wp-content/uploads/TCG_EFI_Platform_1_22_Final_-v15.pdf>`_

`TCG PC Client Specific Implementation Specification for Conventional BIOS", version 1.21 <https://trustedcomputinggroup.org/wp-content/uploads/TCG_PCClientImplementation_1-21_1_00.pdf>`_

`TCG EFI Protocol Specification, Family "2.0" <https://trustedcomputinggroup.org/wp-content/uploads/EFI-Protocol-Specification-rev13-160330final.pdf>`_

`TCG PC Client Platform Firmware Profile Specification <https://trustedcomputinggroup.org/wp-content/uploads/PC-ClientSpecific_Platform_Profile_for_TPM_2p0_Systems_v51.pdf>`_
"""

import struct

from typing import Any, Dict, BinaryIO, Optional, Type, TypeVar
from chipsec.library.logger import logger

EventType = TypeVar('EventType', bound='TcgPcrEvent')

# A TPM 2.0 (crypto agile) log starts with an EV_NO_ACTION event holding this signature
SPEC_ID_EVENT03_SIGNATURE = b'Spec ID Event03\x00'

# TPM_ALG_ID values from the TCG Algorithm Registry
TPM_ALG_NAMES: Dict[int, str] = {0x4: 'sha1', 0xB: 'sha256', 0xC: 'sha384', 0xD: 'sha512', 0x12: 'sm3_256'}


def _read_exact(log: BinaryIO, size: int) -> bytes:
    data = log.read(size)
    if len(data) != size:
        raise EOFError
    return data


class TcgPcrEvent:
    """An Event (TPM 1.2 format) as recorded in the SML."""

    _header_fmt = "II20sI"
    _header_size = struct.calcsize(_header_fmt)

    def __init__(self, pcr_index: int, event_type: int, digest: bytes, event_size: int, event: Any):
        self.pcr_index = pcr_index
        self.event_type = event_type
        name = SML_EVENT_TYPE.get(self.event_type)
        self.event_type_name = name if isinstance(name, str) else None
        self.digest = digest
        self.digests: Dict[int, bytes] = {}  # per algorithm, TPM 2.0 logs only
        self.event_size = event_size
        self.event = event

    @classmethod
    def parse(cls: Type[EventType], log: BinaryIO) -> Optional[EventType]:
        """Try to read an event from the log.

        Args:
            log (file-like): Log where the event is stored.

        Returns:
            An instance of the created event. If a subclass
            exists for such event_type, an object of this class
            is returned. Otherwise, a TcgPcrEvent is returned.
        """
        header = log.read(cls._header_size)
        if not header:
            return None
        if len(header) != cls._header_size:
            logger().log_warning("[tpm_eventlog] log ends in the middle of an event header")
            return None
        fields = struct.unpack(cls._header_fmt, header)
        pcr_index, event_type, digest, event_size = fields
        return cls._create(log, pcr_index, event_type, digest, event_size)

    @classmethod
    def parse_crypto_agile(cls: Type[EventType], log: BinaryIO, digest_sizes: Dict[int, int]) -> Optional[EventType]:
        """Try to read a TCG_PCR_EVENT2 (TPM 2.0 format) event from the log.

        Args:
            log (file-like): Log where the event is stored.
            digest_sizes: Digest size of each algorithm the log header declares.

        Returns:
            An instance of the created event, or None at the end of the log.
        """
        header = log.read(8)
        # Unused space at the end of a firmware log area is filled with 0xFF
        if not header or header == b'\xff' * 8:
            return None
        digests = {}
        try:
            pcr_index, event_type = struct.unpack('<II', header + _read_exact(log, 8 - len(header)))
            for _ in range(struct.unpack('<I', _read_exact(log, 4))[0]):
                alg_id = struct.unpack('<H', _read_exact(log, 2))[0]
                if alg_id not in digest_sizes:
                    logger().log_warning(f"[tpm_eventlog] unknown digest algorithm 0x{alg_id:x}, cannot parse further")
                    return None
                digests[alg_id] = _read_exact(log, digest_sizes[alg_id])
            event_size = struct.unpack('<I', _read_exact(log, 4))[0]
        except EOFError:
            logger().log_warning("[tpm_eventlog] log ends in the middle of an event header")
            return None
        event = cls._create(log, pcr_index, event_type, next(iter(digests.values()), b''), event_size)
        event.digests = digests
        return event

    @classmethod
    def _create(cls: Type[EventType], log: BinaryIO, pcr_index: int, event_type: int,
                digest: bytes, event_size: int) -> EventType:
        event = log.read(event_size)
        if len(event) != event_size:
            logger().log_warning("[tpm_eventlog] event data length does not match the expected size")
        name = SML_EVENT_TYPE.get(event_type)
        kls = name if isinstance(name, type) else cls
        return kls(pcr_index, event_type, digest, event_size, event)

    def __str__(self) -> str:
        if self.event_type_name:
            t = self.event_type_name
        else:
            t = f'0x{self.event_type:x}'
        if self.digests:
            digest = ' '.join(f'{TPM_ALG_NAMES.get(alg, hex(alg))}:{value.hex()}' for alg, value in self.digests.items())
        else:
            digest = self.digest.hex()
        return f'PCR: {self.pcr_index:d}\ttype: {t.ljust(EVENT_TYPE_MAX_LENGTH)}\tsize: 0x{self.event_size:x}\tdigest: {digest}'


class SCRTMVersion(TcgPcrEvent):
    def __init__(self, *args: Any):
        super(SCRTMVersion, self).__init__(*args)
        self.event_type_name = "EV_S_CRTM_VERSION"
        self.version: bytes = self.event

    def __str__(self) -> str:
        _str = super(SCRTMVersion, self).__str__()
        try:
            _str += f'\n\t+ version: {self.version.decode("utf-16")}'
        except UnicodeDecodeError:
            if logger().HAL:
                logger().log_warning("[tpm_eventlog] CRTM Version is not a valid string")
        return _str


class EFIFirmwareBlob(TcgPcrEvent):
    # Although [4] 9.2.5 mentions UNIT64 for the length, [1] 7.7 uses
    # a UINTN, which is 8 or 4 bytes depending on the firmware that wrote
    # the log, not on the system that parses it.
    _event_fmts = {16: "<QQ", 12: "<QI"}

    def __init__(self, *args: Any):
        super(EFIFirmwareBlob, self).__init__(*args)
        self.event_type_name = "EV_EFI_PLATFORM_FIRMWARE_BLOB"
        fmt = self._event_fmts.get(len(self.event))
        self.base, self.length = struct.unpack(fmt, self.event) if fmt else (None, None)

    def __str__(self) -> str:
        _str = super(EFIFirmwareBlob, self).__str__()
        if self.base is not None:
            _str += f'\n\t+ base: 0x{self.base:x}\tlength: 0x{self.length:x}'
        return _str


SML_EVENT_TYPE: Dict[int, Any] = {
    # From reference [2]
    0x0: "EV_PREBOOT_CERT",
    0x1: "EV_POST_CODE",
    0x2: "EV_UNUSED",
    0x3: "EV_NO_ACTION",
    0x4: "EV_SEPARATOR",
    0x5: "EV_ACTION",
    0x6: "EV_EVENT_TAG",
    0x7: "EV_S_CRTM_CONTENTS",
    0x8: SCRTMVersion,
    0x9: "EV_CPU_MICROCODE",
    0xA: "EV_PLATFORM_CONFIG_FLAGS",
    0xB: "EV_TABLE_OF_DEVICES",
    0xC: "EV_COMPACT_HASH",
    0xD: "EV_IPL",
    0xE: "EV_IPL_PARTITION_DATA",
    0xF: "EV_NONHOST_CODE",
    0x10: "EV_NONHOST_CONFIG",
    0x11: "EV_NONHOST_INFO",
    0x12: "EV_OMIT_BOOT_DEVICE_EVENTS",

    # From reference [1]
    0x80000000: "EV_EFI_EVENT_BASE",
    0x80000001: "EV_EFI_VARIABLE_DRIVER_CONFIG",
    0x80000002: "EV_EFI_VARIABLE_BOOT",
    0x80000003: "EV_EFI_BOOT_SERVICES_APPLICATION",
    0x80000004: "EV_EFI_BOOT_SERVICES_DRIVER",
    0x80000005: "EV_EFI_RUNTIME_SERVICES_DRIVER",
    0x80000006: "EV_EFI_GPT_EVENT",
    0x80000007: "EV_EFI_ACTION",
    0x80000008: EFIFirmwareBlob,
    0x80000009: "EV_EFI_HANDOFF_TABLES",
    0x800000E0: "EV_EFI_VARIABLE_AUTHORITY"
}

EVENT_TYPE_MAX_LENGTH: int = max([len(v) for v in SML_EVENT_TYPE.values()
                                 if isinstance(v, str)])


class PcrLogParser:
    """Iterator over the events of a log."""

    def __init__(self, log: BinaryIO):
        self.log = log
        self.digest_sizes: Dict[int, int] = {}  # filled in by a TPM 2.0 log header

    def __iter__(self) -> 'PcrLogParser':
        return self

    def __next__(self) -> TcgPcrEvent:
        if self.digest_sizes:
            event = TcgPcrEvent.parse_crypto_agile(self.log, self.digest_sizes)
        else:
            event = TcgPcrEvent.parse(self.log)
        if not event:
            raise StopIteration()
        # EV_NO_ACTION with the Spec ID signature: the events that follow are crypto agile
        if event.event_type == 0x3 and event.event.startswith(SPEC_ID_EVENT03_SIGNATURE):
            self.digest_sizes = self._parse_digest_sizes(event.event)
        return event

    @staticmethod
    def _parse_digest_sizes(spec_id: bytes) -> Dict[int, int]:
        """Read the digest algorithms listed in a TCG_EfiSpecIDEvent."""
        # signature[16], platformClass, 4 version bytes, then numberOfAlgorithms
        try:
            count = struct.unpack_from('<I', spec_id, 24)[0]
            return dict(struct.unpack_from('<HH', spec_id, 28 + 4 * i) for i in range(count))
        except struct.error:
            logger().log_warning("[tpm_eventlog] Spec ID event is truncated")
            return {}

    def next(self) -> TcgPcrEvent:
        return self.__next__()


def parse(log: BinaryIO) -> None:
    """Simple wrapper around PcrLogParser."""
    for event in PcrLogParser(log):
        logger().log(str(event))
