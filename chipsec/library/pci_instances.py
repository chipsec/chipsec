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

"""
Support for HALs which give each PCI instance of a device its own object
"""

import re
from typing import Any, Callable, Iterable, List, Optional, Tuple, Type, Union

from chipsec.cfg.parsers.ip.pci_device import PCIObj
from chipsec.library.exceptions import HALInitializationError
from chipsec.library.logger import logger

BDF_PATTERN = re.compile(r'^([0-9a-fA-F]{1,2}):([0-9a-fA-F]{1,2})\.([0-7])$')


def bdf_tuple(instance: PCIObj) -> Tuple[int, ...]:
    return tuple(int(v, 0) if isinstance(v, str) else v for v in instance.get_bdf_tuple())


def bdf_string(instance: PCIObj) -> str:
    (bus, dev, fun) = bdf_tuple(instance)
    return f'{bus:02x}:{dev:02x}.{fun:x}'


def unique_instances(instances: Iterable[PCIObj]) -> List[PCIObj]:
    """Return the instances which have a bus, without duplicates, ordered by BDF."""
    present = (instance for instance in instances if instance is not None and instance.bus is not None)
    return sorted(dict.fromkeys(present), key=bdf_tuple)


class PCIInstanceObject:
    """Read-only identity of an object bound to one PCI instance. Subclasses set _instance."""

    kind = 'PCI device'
    _instance: PCIObj

    def __str__(self) -> str:
        return f'{self.kind} {self.bdf}'

    @property
    def instance(self) -> PCIObj:
        return self._instance

    @property
    def bdf(self) -> str:
        return bdf_string(self._instance)


class PCIInstanceSelector:
    """Creates one object per PCI instance and selects among them. There is deliberately no default object."""

    def __init__(self, kind: str, instances: Iterable[PCIObj], create: Callable[[PCIObj], Any],
                 errors: Tuple[Type[Exception], ...], none_usable_message: str):
        self.kind = kind
        # (instance, object or None, initialization error or None), ordered by BDF
        self._entries = []
        for instance in unique_instances(instances):
            try:
                self._entries.append((instance, create(instance), None))
            except errors as err:
                logger().log_hal(f'{kind} {bdf_string(instance)} is not usable: {err}')
                self._entries.append((instance, None, err))
        if all(obj is None for (_, obj, _) in self._entries):
            details = ''.join(f' [{bdf_string(instance)}: {err}]' for (instance, _, err) in self._entries)
            raise HALInitializationError(f'{none_usable_message}{details}')

    def usable(self) -> List[Tuple[int, Any]]:
        """Return (index, object) for every usable object, reporting the ones which are not."""
        objects = []
        for (index, (instance, obj, error)) in enumerate(self._entries):
            if obj is None:
                logger().log_important(f'Skipping unavailable {self.kind} {index} [{bdf_string(instance)}]: {error}')
            else:
                objects.append((index, obj))
        return objects

    def status(self) -> List[Tuple[int, str, Optional[Exception]]]:
        """Return (index, BDF, initialization error) for every discovered instance."""
        return [(index, bdf_string(instance), error) for (index, (instance, _, error)) in enumerate(self._entries)]

    def describe(self) -> str:
        return ', '.join(f"{index} ({bdf}{', unavailable' if error else ''})" for (index, bdf, error) in self.status())

    def select(self, selector: Union[int, str, PCIObj, None]) -> Any:
        """Return the object selected by index, 'bus:dev.fun' string (hex) or PCIObj.

        The selector may be None only if a single instance was discovered.

        Raises:
            ValueError: the selector is missing, unknown or ambiguous
            HALInitializationError: the selected instance is not usable
        """
        if selector is None:
            # Unusable instances count too, so a failed one never redirects an operation to another
            if len(self._entries) != 1:
                raise ValueError(f'No {self.kind} selected. {self.available()}')
            selector = 0
        matches = self._find(selector)
        if not matches:
            raise ValueError(f'Unknown {self.kind} "{selector}". {self.available()}')
        if len(matches) > 1:
            raise ValueError(f'{self.kind} "{selector}" is ambiguous, select it by index. {self.available()}')
        (instance, obj, error) = matches[0]
        if obj is None:
            raise HALInitializationError(f'{self.kind} {bdf_string(instance)} is not available: {error}')
        return obj

    def available(self) -> str:
        """Return the listing used in selection errors."""
        return f'Available {self.kind}s: {self.describe()}'

    def _find(self, selector: Union[int, str, PCIObj]) -> list:
        if isinstance(selector, PCIObj):
            return [entry for entry in self._entries if entry[0] == selector]
        if isinstance(selector, str):
            bdf = BDF_PATTERN.match(selector)
            if bdf:
                target = tuple(int(value, 16) for value in bdf.groups())
                return [entry for entry in self._entries if bdf_tuple(entry[0]) == target]
            if not selector.isdecimal():
                return []
            selector = int(selector)
        if 0 <= selector < len(self._entries):
            return [self._entries[selector]]
        return []
