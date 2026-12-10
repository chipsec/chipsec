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

import gzip
import lzma
import struct
import unittest
import zlib
from unittest.mock import Mock, patch

from chipsec.library.uefi import compression as comp
from chipsec.library.uefi.compression import UefiCompression
from chipsec.library.uefi.fv import EFI_SECTION_ZLIB_AMD_HEADER_FORMAT, EFI_SECTION_ZLIB_AMD_HEADER_LENGTH

PAYLOAD = b'CHIPSEC compression test payload ' * 16


def _efi_blob(decompressed_size: int, body: bytes = b'\x00' * 8) -> bytes:
    return struct.pack('<II', len(body), decompressed_size) + body


class _CompressionTestCase(unittest.TestCase):
    def setUp(self) -> None:
        self.uc = UefiCompression()
        log_patch = patch('chipsec.library.uefi.compression.logger')
        self.log = log_patch.start().return_value
        self.addCleanup(log_patch.stop)

    def _fake_efi_compressor(self) -> Mock:
        fake = Mock()
        for patcher in (patch.object(comp, 'EfiCompressor', fake, create=True), patch.dict(comp.modules, {'EfiCompressor': True})):
            patcher.start()
            self.addCleanup(patcher.stop)
        return fake


class TestIsEfiCompressed(_CompressionTestCase):
    def test_valid_header(self) -> None:
        self.assertTrue(UefiCompression._is_efi_compressed(_efi_blob(0x100)))

    def test_invalid_headers(self) -> None:
        cases = [
            _efi_blob(0x4),
            struct.pack('<II', 0, 0x100),
            _efi_blob(0x100) + b'\x00',
        ]
        for data in cases:
            with self.subTest(data=data):
                self.assertFalse(UefiCompression._is_efi_compressed(data))


class TestDecompress(_CompressionTestCase):
    def test_unknown_type_logs_error(self) -> None:
        self.assertEqual(self.uc.decompress_efi_binary(PAYLOAD, 0x42), b'')
        self.log.log_error.assert_called_once()

    def test_none_returns_input(self) -> None:
        self.assertEqual(self.uc.decompress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_NONE), PAYLOAD)

    def test_lzma(self) -> None:
        for data in (lzma.compress(PAYLOAD), lzma.compress(PAYLOAD, format=lzma.FORMAT_ALONE)):
            with self.subTest(data=data[:4]):
                self.assertEqual(self.uc.decompress_efi_binary(data, comp.COMPRESSION_TYPE_LZMA), PAYLOAD)

    def test_lzma_retries_with_patched_size(self) -> None:
        with patch.object(comp.lzma, 'decompress', side_effect=[lzma.LZMAError('bad size'), PAYLOAD]) as decompress:
            self.assertEqual(self.uc.decompress_efi_binary(b'\x5D' + b'\x00' * 20, comp.COMPRESSION_TYPE_LZMA), PAYLOAD)
        patched = decompress.call_args_list[1].args[0]
        self.assertEqual(patched[5:13], b'\xFF' * 8)

    def test_lzma_invalid_data(self) -> None:
        self.assertEqual(self.uc.decompress_efi_binary(b'not lzma data at all', comp.COMPRESSION_TYPE_LZMA), b'')
        self.log.log_hal.assert_any_call('Failed to decompress EFI data of type 0x3')

    def test_lzmaf86(self) -> None:
        fake = self._fake_efi_compressor()
        fake.LZMAf86Decompress.return_value = PAYLOAD
        data = self.uc.decompress_efi_binary(lzma.compress(b'x86'), comp.COMPRESSION_TYPE_LZMAF86)
        self.assertEqual(data, PAYLOAD)
        fake.LZMAf86Decompress.assert_called_once_with(b'x86')

    def test_lzmaf86_failures(self) -> None:
        fake = self._fake_efi_compressor()
        fake.LZMAf86Decompress.side_effect = RuntimeError('boom')
        self.assertEqual(self.uc.decompress_efi_binary(lzma.compress(b'x86'), comp.COMPRESSION_TYPE_LZMAF86), b'')
        with patch.dict(comp.modules, {'EfiCompressor': False}):
            self.assertEqual(self.uc.decompress_efi_binary(lzma.compress(b'x86'), comp.COMPRESSION_TYPE_LZMAF86), b'')

    def test_tiano_and_uefi(self) -> None:
        fake = self._fake_efi_compressor()
        fake.TianoDecompress.return_value = b'tiano'
        fake.UefiDecompress.return_value = b'uefi'
        blob = _efi_blob(0x100)
        self.assertEqual(self.uc.decompress_efi_binary(blob, comp.COMPRESSION_TYPE_TIANO), b'tiano')
        self.assertEqual(self.uc.decompress_efi_binary(blob, comp.COMPRESSION_TYPE_UEFI), b'uefi')

    def test_tiano_and_uefi_errors(self) -> None:
        fake = self._fake_efi_compressor()
        fake.TianoDecompress.side_effect = RuntimeError('bad')
        fake.UefiDecompress.side_effect = RuntimeError('bad')
        blob = _efi_blob(0x100)
        self.assertEqual(self.uc.decompress_efi_binary(blob, comp.COMPRESSION_TYPE_TIANO), b'')
        self.assertEqual(self.uc.decompress_efi_binary(blob, comp.COMPRESSION_TYPE_UEFI), b'')

    def test_tiano_skips_data_without_efi_header(self) -> None:
        fake = self._fake_efi_compressor()
        self.assertEqual(self.uc.decompress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_TIANO), b'')
        fake.TianoDecompress.assert_not_called()

    def test_zlib_amd(self) -> None:
        body = zlib.compress(PAYLOAD)
        data = struct.pack(EFI_SECTION_ZLIB_AMD_HEADER_FORMAT, len(body)) + body
        self.assertEqual(self.uc.decompress_efi_binary(data, comp.COMPRESSION_TYPE_ZLIB_AMD), PAYLOAD)

    def test_zlib_amd_size_mismatch_and_errors(self) -> None:
        body = zlib.compress(PAYLOAD)
        mismatched = struct.pack(EFI_SECTION_ZLIB_AMD_HEADER_FORMAT, len(body) + 1) + body
        self.assertEqual(self.uc.decompress_efi_binary(mismatched, comp.COMPRESSION_TYPE_ZLIB_AMD), b'')
        corrupt = struct.pack(EFI_SECTION_ZLIB_AMD_HEADER_FORMAT, 4) + b'\x00' * 4
        self.assertEqual(self.uc.decompress_efi_binary(corrupt, comp.COMPRESSION_TYPE_ZLIB_AMD), b'')
        self.assertEqual(self.uc.decompress_efi_binary(b'short', comp.COMPRESSION_TYPE_ZLIB_AMD), b'')

    def test_gzip(self) -> None:
        self.assertEqual(self.uc.decompress_efi_binary(gzip.compress(PAYLOAD), comp.COMPRESSION_TYPE_GZIP), PAYLOAD)
        self.assertEqual(self.uc.decompress_efi_binary(b'not gzip', comp.COMPRESSION_TYPE_GZIP), b'')

    def test_brotli_with_fake_module(self) -> None:
        fake = Mock()
        fake.decompress.return_value = PAYLOAD
        header = struct.pack('<QQ', len(PAYLOAD), 0)
        with patch.object(comp, 'brotli', fake, create=True), patch.dict(comp.modules, {'brotli': True}):
            self.assertEqual(self.uc.decompress_efi_binary(header + b'body', comp.COMPRESSION_TYPE_BROTLI), PAYLOAD)
            fake.decompress.assert_called_once_with(b'body')
            bad_header = struct.pack('<QQ', len(PAYLOAD) + 1, 0)
            self.assertEqual(self.uc.decompress_efi_binary(bad_header + b'body', comp.COMPRESSION_TYPE_BROTLI), PAYLOAD)
        self.log.log_hal.assert_any_call('Cannot decompress BROTLI data: Could not validate decompressed BROTLI data length')

    def test_unknown_tries_each_algorithm(self) -> None:
        with patch.dict(comp.modules, {'EfiCompressor': False}):
            self.assertEqual(self.uc.decompress_efi_binary(gzip.compress(PAYLOAD), comp.COMPRESSION_TYPE_UNKNOWN), PAYLOAD)
            self.assertEqual(self.uc.decompress_efi_binary(b'garbage', comp.COMPRESSION_TYPE_UNKNOWN), b'')

    def test_efi_standard_only_tries_efi_algorithms(self) -> None:
        fake = self._fake_efi_compressor()
        fake.TianoDecompress.return_value = b''
        fake.UefiDecompress.return_value = b'uefi'
        self.assertEqual(self.uc.decompress_efi_binary(_efi_blob(0x100), comp.COMPRESSION_TYPE_EFI_STANDARD), b'uefi')
        self.assertEqual(self.uc.decompress_efi_binary(gzip.compress(PAYLOAD), comp.COMPRESSION_TYPE_EFI_STANDARD), b'')


class TestCompress(_CompressionTestCase):
    def test_unknown_type_logs_error(self) -> None:
        self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, 0x42), b'')
        self.log.log_error.assert_called_once()

    def test_none_returns_input(self) -> None:
        self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_NONE), PAYLOAD)

    def test_round_trips(self) -> None:
        for ctype in (comp.COMPRESSION_TYPE_LZMA, comp.COMPRESSION_TYPE_ZLIB_AMD, comp.COMPRESSION_TYPE_GZIP):
            with self.subTest(ctype=ctype):
                data = self.uc.compress_efi_binary(PAYLOAD, ctype)
                self.assertTrue(data)
                self.assertEqual(self.uc.decompress_efi_binary(data, ctype), PAYLOAD)

    def test_zlib_amd_header(self) -> None:
        data = self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_ZLIB_AMD)
        size = struct.unpack_from(EFI_SECTION_ZLIB_AMD_HEADER_FORMAT, data)[0]
        self.assertEqual(size + EFI_SECTION_ZLIB_AMD_HEADER_LENGTH, len(data))

    def test_tiano_and_uefi(self) -> None:
        fake = self._fake_efi_compressor()
        fake.TianoCompress.return_value = _efi_blob(0x100)
        fake.UefiCompress.return_value = _efi_blob(0x100)
        self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_TIANO), _efi_blob(0x100))
        self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_UEFI), _efi_blob(0x100))

    def test_tiano_and_uefi_reject_invalid_output(self) -> None:
        fake = self._fake_efi_compressor()
        fake.TianoCompress.return_value = b'bad'
        fake.UefiCompress.return_value = b'bad'
        self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_TIANO), b'')
        self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_UEFI), b'')
        self.log.log_hal.assert_any_call('Cannot compress TIANO data: Failed to validate EFI compression header')
        self.log.log_hal.assert_any_call('Cannot compress UEFI data: Failed to validate EFI compression header')

    def test_lzmaf86(self) -> None:
        fake = self._fake_efi_compressor()
        fake.LZMAf86Compress.return_value = b'filtered'
        data = self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_LZMAF86)
        self.assertEqual(lzma.decompress(data), b'filtered')
        fake.LZMAf86Compress.assert_called_once_with(PAYLOAD)

    def test_lzma_error(self) -> None:
        with patch.object(comp.lzma, 'compress', side_effect=lzma.LZMAError('boom')):
            self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_LZMA), b'')
        self.log.log_hal.assert_called_once_with('Cannot compress LZMA data: boom')

    def test_brotli_with_fake_module(self) -> None:
        fake = Mock()
        fake.compress.return_value = b'compressed'
        with patch.object(comp, 'brotli', fake, create=True), patch.dict(comp.modules, {'brotli': True}):
            data = self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_BROTLI)
        size, window = struct.unpack_from('<QQ', data)
        self.assertEqual((size, window, data[16:]), (len(PAYLOAD), 1 << 22, b'compressed'))

    def test_unavailable_module_returns_empty(self) -> None:
        with patch.dict(comp.modules, {'gzip': False}):
            self.assertEqual(self.uc.compress_efi_binary(PAYLOAD, comp.COMPRESSION_TYPE_GZIP), b'')


if __name__ == '__main__':
    unittest.main()
