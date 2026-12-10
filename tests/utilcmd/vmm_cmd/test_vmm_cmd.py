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
from chipsec.hal.common.vmm import VIRTIO_VID
from chipsec.utilcmd.vmm_cmd import VMMCommand


def _make_cmd(args: str) -> VMMCommand:
    cmd = VMMCommand(args.split(), cs=Mock())
    cmd.parse_arguments()
    cmd.logger = Mock()
    return cmd


def _logged(cmd) -> str:
    return '\n'.join(str(c.args[0]) for c in cmd.logger.log.call_args_list)


class TestVmmCommand(unittest.TestCase):
    def test_requirements(self) -> None:
        self.assertEqual(_make_cmd('virtio').requirements(), toLoad.Driver)

    def test_hypercall_logs_registers(self) -> None:
        cmd = _make_cmd('hypercall 1 2 3 4 5 6 7 8 9 A')
        cmd.cs.hals.vmm.hypercall.return_value = 0x1234
        cmd.run()
        out = _logged(cmd)
        self.assertIn('RAX: 0x0000000000000001', out)
        self.assertIn('RDI: 0x0000000000000005', out)
        self.assertIn('RSI: 0x0000000000000006', out)
        self.assertIn('R11: 0x000000000000000A', out)
        self.assertIn('< RAX: 0x0000000000001234', out)

    def test_hypercall_optional_registers_default_to_zero(self) -> None:
        cmd = _make_cmd('hypercall 20 0 0 0 0 0')
        self.assertEqual((cmd.r8, cmd.r9, cmd.r10, cmd.r11), (0, 0, 0, 0))

    def test_hypercall_passes_rdi_and_rsi_in_order(self) -> None:
        cmd = _make_cmd('hypercall 1 2 3 4 5 6 7 8 9 A')
        cmd.cs.hals.vmm.hypercall.return_value = 0
        cmd.func()
        cmd.cs.hals.vmm.hypercall.assert_called_once_with(1, 2, 3, 4, 5, 6, 7, 8, 9, 0xA)

    def test_pt_and_ept_dump(self) -> None:
        for sub in ('pt', 'ept'):
            with self.subTest(sub=sub):
                cmd = _make_cmd(f'{sub} 524B01E')
                cmd.func()
                cmd.cs.hals.vmm.dump_EPT_page_tables.assert_called_once_with(0x524B01E, 'ept_0524B01E')

    def test_pt_without_pointer(self) -> None:
        cmd = _make_cmd('pt 0')
        cmd.eptp = None
        cmd.func()
        cmd.logger.log_error.assert_called_once()
        cmd.cs.hals.vmm.dump_EPT_page_tables.assert_not_called()

    def test_enumerate_dumps_virtio_devices(self) -> None:
        cmd = _make_cmd('virtio')
        cmd.cs.hals.pci.enumerate_devices.return_value = [(0, 3, 0, VIRTIO_VID, 0x1000, 0), (0, 4, 0, 0x8086, 0x1234, 0)]
        with patch('chipsec.utilcmd.vmm_cmd.pcilib.print_pci_devices') as printer, \
                patch('chipsec.utilcmd.vmm_cmd.VirtIO_Device') as virtio_dev:
            cmd.func()
        printer.assert_called_once_with([(0, 3, 0, VIRTIO_VID, 0x1000, 0)])
        virtio_dev.assert_called_once_with(cmd.cs, 0, 3, 0)
        virtio_dev.return_value.dump_device.assert_called_once()

    def test_enumerate_without_virtio_devices(self) -> None:
        cmd = _make_cmd('virtio')
        cmd.cs.hals.pci.enumerate_devices.return_value = [(0, 4, 0, 0x8086, 0x1234, 0)]
        cmd.func()
        self.assertIn('No VirtIO devices found', _logged(cmd))

    def test_is_virtio(self) -> None:
        for vid, found in ((VIRTIO_VID, True), (0x8086, False)):
            with self.subTest(vid=vid):
                cmd = _make_cmd('is_virtio 0 6 0')
                cmd.cs.hals.pci.get_DIDVID.return_value = (0x1001, vid)
                with patch('chipsec.utilcmd.vmm_cmd.pcilib.print_pci_devices'), \
                        patch('chipsec.utilcmd.vmm_cmd.VirtIO_Device') as virtio_dev:
                    cmd.func()
                cmd.cs.hals.pci.get_DIDVID.assert_called_once_with(0, 6, 0)
                self.assertEqual(virtio_dev.called, found)


if __name__ == '__main__':
    unittest.main()
