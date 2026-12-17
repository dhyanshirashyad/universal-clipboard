"""Isolated temporary staging, collision-safe finalization, and orphan cleanup."""

from __future__ import annotations

import os
from pathlib import Path
import shutil
import sys
import time

from uclip.files.models import FileSecurityError, TransferManifest
from uclip.files.security import (
    check_available_disk_space,
    safe_resolve_within,
    validate_filename_component,
)


def resolve_non_colliding_destination(parent_dir: Path, name: str) -> Path:
    """Return a destination path inside `parent_dir` without ever overwriting existing items."""
    clean = validate_filename_component(name)
    candidate = parent_dir / clean
    if not os.path.lexists(candidate):
        return candidate
    p = Path(clean)
    stem, suffix = (p.stem, p.suffix) if p.suffix else (clean, "")
    idx = 1
    while True:
        alt = parent_dir / f"{stem} ({idx}){suffix}"
        if not os.path.lexists(alt):
            return alt
        idx += 1


class StagingManager:
    """Manages temporary `.incomplete/<id>` writes and verified `ready/<id>` directories."""

    def __init__(
        self,
        staging_root: Path,
        *,
        max_storage_bytes: int = 1_073_741_824,  # 1 GiB staging quota
        disk_reserve_bytes: int = 67_108_864,  # 64 MiB free headroom required
    ) -> None:
        root_p = Path(staging_root).resolve()
        if sys.platform == "win32" and len(str(root_p)) >= 160 and not str(root_p).startswith("\\\\?\\"):
            root_p = Path("\\\\?\\" + str(root_p))
        self.staging_root = root_p
        self.incomplete_root = self.staging_root / ".incomplete"
        self.ready_root = self.staging_root / "ready"
        self.max_storage_bytes = max_storage_bytes
        self.disk_reserve_bytes = disk_reserve_bytes

        self.incomplete_root.mkdir(parents=True, exist_ok=True)
        self.ready_root.mkdir(parents=True, exist_ok=True)
        self._cached_ready_bytes: int | None = None
        self.cleanup_incomplete_on_startup()

    def cleanup_incomplete_on_startup(self) -> int:
        """Delete orphaned partial transfers left behind by crashes/power loss."""
        removed = 0
        if not self.incomplete_root.exists():
            return 0
        for child in list(self.incomplete_root.iterdir()):
            try:
                shutil.rmtree(child, ignore_errors=True)
                removed += 1
            except OSError:
                pass
        return removed

    def prepare_incomplete_dir(self, transfer_id: str, required_bytes: int) -> Path:
        """Validate disk space & quota before creating isolated `.incomplete/<transfer_id>`."""
        clean_id = validate_filename_component(transfer_id)
        if required_bytes > self.max_storage_bytes:
            raise FileSecurityError(
                f"Transfer ({required_bytes} B) exceeds staging quota ({self.max_storage_bytes} B)"
            )
        self.prune_ready_to_fit(required_bytes)
        check_available_disk_space(
            self.staging_root,
            required_bytes,
            reserve_bytes=self.disk_reserve_bytes,
        )
        inc_dir = safe_resolve_within(self.incomplete_root, clean_id)
        if inc_dir.exists():
            shutil.rmtree(inc_dir, ignore_errors=True)
        inc_dir.mkdir(parents=True, exist_ok=True)
        # Create declared directory tree upfront safely inside `inc_dir`.
        return inc_dir

    def create_directory_tree(self, inc_dir: Path, manifest: TransferManifest) -> None:
        for entry in manifest.entries:
            if entry.is_dir:
                target = safe_resolve_within(inc_dir, entry.rel_path)
                target.mkdir(parents=True, exist_ok=True)

    def cleanup_incomplete(self, transfer_id: str) -> None:
        try:
            clean_id = validate_filename_component(transfer_id)
            inc_dir = safe_resolve_within(self.incomplete_root, clean_id)
        except FileSecurityError:
            return
        if inc_dir.exists():
            shutil.rmtree(inc_dir, ignore_errors=True)

    def finalize_transfer(self, manifest: TransferManifest, inc_dir: Path) -> tuple[str, ...]:
        """Atomically promote verified files/dirs into `ready/<transfer_id>/` cleanly."""
        clean_id = validate_filename_component(manifest.transfer_id)
        dest_bucket = safe_resolve_within(self.ready_root, clean_id)
        if dest_bucket.exists():
            dest_bucket = resolve_non_colliding_destination(self.ready_root, clean_id)
        dest_bucket.mkdir(parents=True, exist_ok=True)

        # Ensure every directory exists (including empty folders).
        self.create_directory_tree(inc_dir, manifest)

        staged_roots: list[str] = []
        for root_name in manifest.root_items:
            src_root = safe_resolve_within(inc_dir, root_name)
            dst_root = resolve_non_colliding_destination(dest_bucket, root_name)
            os.replace(src_root, dst_root)
            staged_roots.append(str(dst_root.resolve()))

        shutil.rmtree(inc_dir, ignore_errors=True)
        if self._cached_ready_bytes is not None:
            self._cached_ready_bytes += max(0, manifest.total_bytes)
        return tuple(staged_roots)

    @staticmethod
    def _dir_size_scandir(root: Path) -> int:
        total = 0
        stack = [str(root)]
        while stack:
            cur = stack.pop()
            try:
                with os.scandir(cur) as it:
                    for entry in it:
                        try:
                            if entry.is_dir(follow_symlinks=False):
                                stack.append(entry.path)
                            elif entry.is_file(follow_symlinks=False):
                                total += entry.stat(follow_symlinks=False).st_size
                        except OSError:
                            pass
            except OSError:
                pass
        return total

    def ready_usage_bytes(self) -> int:
        if self._cached_ready_bytes is not None:
            return self._cached_ready_bytes
        if not self.ready_root.exists():
            self._cached_ready_bytes = 0
            return 0
        total = self._dir_size_scandir(self.ready_root)
        self._cached_ready_bytes = total
        return total

    def prune_ready_to_fit(
        self,
        incoming_bytes: int,
        *,
        protected_dirs: set[str] | None = None,
    ) -> int:
        """Evict oldest completed staging buckets if total exceeds `max_storage_bytes`."""
        protected = protected_dirs or set()
        if not self.ready_root.exists():
            self._cached_ready_bytes = 0
            return 0
        buckets = []
        for child in self.ready_root.iterdir():
            if not child.is_dir() or str(child.resolve()) in protected:
                continue
            try:
                mtime = os.lstat(child).st_mtime
            except OSError:
                mtime = time.time()
            buckets.append((mtime, child))
        buckets.sort(key=lambda item: item[0])

        removed = 0
        cur_bytes = self.ready_usage_bytes()
        for _mtime, bucket in buckets:
            if cur_bytes + incoming_bytes <= self.max_storage_bytes:
                break
            bsize = self._dir_size_scandir(bucket)
            shutil.rmtree(bucket, ignore_errors=True)
            cur_bytes = max(0, cur_bytes - bsize)
            removed += 1
        self._cached_ready_bytes = cur_bytes
        return removed

    def clear_all_ready(self) -> int:
        """Explicitly clear all finished staging buckets."""
        removed = 0
        if not self.ready_root.exists():
            self._cached_ready_bytes = 0
            return 0
        for child in list(self.ready_root.iterdir()):
            shutil.rmtree(child, ignore_errors=True)
            removed += 1
        self._cached_ready_bytes = 0
        return removed
