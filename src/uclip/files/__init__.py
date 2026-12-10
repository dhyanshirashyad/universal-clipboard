"""Dedicated streaming file and folder transfer subsystem."""

from uclip.files.manager import FileTransferManager
from uclip.files.models import (
    FileEntrySpec,
    FileSecurityError,
    TransferDirection,
    TransferLimitError,
    TransferManifest,
    TransferProgress,
    TransferState,
    compute_manifest_sha256,
)
from uclip.files.security import (
    check_available_disk_space,
    is_reparse_point_or_symlink,
    safe_resolve_within,
    validate_filename_component,
    validate_manifest_dict,
    validate_relative_path,
    walk_source_selection,
)
from uclip.files.staging import StagingManager, resolve_non_colliding_destination

__all__ = [
    "FileEntrySpec",
    "FileSecurityError",
    "FileTransferManager",
    "StagingManager",
    "TransferDirection",
    "TransferLimitError",
    "TransferManifest",
    "TransferProgress",
    "TransferState",
    "check_available_disk_space",
    "compute_manifest_sha256",
    "is_reparse_point_or_symlink",
    "resolve_non_colliding_destination",
    "safe_resolve_within",
    "validate_filename_component",
    "validate_manifest_dict",
    "validate_relative_path",
    "walk_source_selection",
]
