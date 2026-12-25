"""Disk engines (Stage 4a): read-only image reader, MBR and GPT partition tables. Standard library only, our own
code. See docs/DISK_FORMAT.md and gap G39."""
from __future__ import annotations

from . import ewf, reader  # noqa: F401
from .partitions import analyze_image, disk_kind, filesystem_boot_sector  # noqa: F401
from .reader import DeviceRefused, ImageReader, device_problem  # noqa: F401
