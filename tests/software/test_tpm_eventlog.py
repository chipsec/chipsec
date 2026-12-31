# CHIPSEC: Platform Security Assessment Framework
# Copyright (c) 2017, Google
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

import hashlib
import os
import struct
import tempfile
import unittest

import chipsec_util
from chipsec.testcase import ExitCode
from tests.software import util


class TestTpmEventLogChipsecUtil(util.TestChipsecUtil):
    """Test the tpm commands exposed by chipsec_utils."""

    def _tpm12_event(self, pcr_index, event_type, digest, event):
        _fmt = "II20sI"
        event_size = len(event)
        header = struct.pack(_fmt, pcr_index, event_type, digest, event_size)
        return header + event

    def _parse_eventlog(self, events):
        fileno, binary_event_log = tempfile.mkstemp()
        for event in events:
            os.write(fileno, event)
        os.close(fileno)
        self._chipsec_util("tpm parse_log {}".format(binary_event_log))
        os.remove(binary_event_log)

    def _tpm20_header(self):
        algorithms = struct.pack("<HHHH", 0x4, 20, 0xB, 32)
        version = struct.pack("<IBBBBI", 0, 0, 2, 0, 2, 2)
        spec_id = b"Spec ID Event03\x00" + version + algorithms + b"\x00"
        return self._tpm12_event(0x0, 0x3, b"\x00" * 20, spec_id)

    def _tpm20_event(self, pcr_index, event_type, event):
        digests = struct.pack("<H20sH32s", 0x4, hashlib.sha1(event).digest(),
                              0xB, hashlib.sha256(event).digest())
        header = struct.pack("<III", pcr_index, event_type, 2)
        return header + digests + struct.pack("<I", len(event)) + event

    def test_tpm_eventlog_basic(self):
        empty_event = self._tpm12_event(0x0, 0x0, b"\x00" * 20, b"")
        self._parse_eventlog([empty_event])
        self.assertIn(b"EV_PREBOOT_CERT", self.log)

    def test_tpm_eventlog_firmware_blob(self):
        data = struct.pack("QL", 0xABABABABFEFEFEFE, 0x12345678)
        blob_event = self._tpm12_event(0x0, 0x80000008, b"\x00" * 20, data)
        self._parse_eventlog([blob_event])
        self.assertIn(b"EV_EFI_PLATFORM_FIRMWARE_BLOB", self.log)
        self._assertLogValue("base", "0xababababfefefefe")
        self._assertLogValue("length", "0x12345678")

    def test_tpm_eventlog_firmware_blob_64bit_uintn(self):
        data = struct.pack("<QQ", 0xFF000000, 0x100000)
        self._parse_eventlog([self._tpm12_event(0x0, 0x80000008, b"\x00" * 20, data)])
        self._assertLogValue("base", "0xff000000")
        self._assertLogValue("length", "0x100000")

    def test_tpm_eventlog_unknown_type_does_not_end_log(self):
        self._parse_eventlog([self._tpm12_event(0x0, 0x80000010, b"\x00" * 20, b"HCRTM"),
                              self._tpm12_event(0x7, 0x4, b"\x00" * 20, b"\x00" * 4)])
        self.assertIn(b"0x80000010", self.log)
        self.assertIn(b"EV_SEPARATOR", self.log)

    def test_tpm_eventlog_crypto_agile(self):
        self._parse_eventlog([self._tpm20_header(),
                              self._tpm20_event(0x7, 0x80000001, b"SecureBoot"),
                              self._tpm20_event(0x4, 0x4, b"\x00" * 4),
                              b"\xff" * 64])
        self.assertIn(b"EV_EFI_VARIABLE_DRIVER_CONFIG", self.log)
        self.assertIn(b"EV_SEPARATOR", self.log)
        self.assertIn(b"sha256:" + hashlib.sha256(b"SecureBoot").hexdigest().encode(), self.log)
        self.assertEqual(self.log.count(b"PCR: "), 3)

    def test_tpm_eventlog_truncated(self):
        self._parse_eventlog([self._tpm20_header(), self._tpm20_event(0x7, 0x4, b"abcd")[:30]])
        self.assertIn(b"log ends in the middle of an event header", self.log)
        self.assertEqual(self.log.count(b"PCR: "), 1)

    def test_tpm_eventlog_needs_no_driver(self):
        fileno, binary_event_log = tempfile.mkstemp()
        os.write(fileno, self._tpm12_event(0x0, 0x4, b"\x00" * 20, b""))
        os.close(fileno)
        args = ["-n", "tpm", "parse_log", binary_event_log]
        util_ = chipsec_util.ChipsecUtil(chipsec_util.parse_args(args), args)
        util_.logger.set_log_file(self.log_file)
        try:
            self.assertEqual(util_.main(), ExitCode.OK)
        finally:
            util_.logger.close()
            os.remove(binary_event_log)
        with open(self.log_file, "rb") as log:
            self.assertIn(b"EV_SEPARATOR", log.read())


if __name__ == '__main__':
    unittest.main()
