"""Ensure Tkinter variables and asyncio coroutines finalize deterministically between tests."""

from __future__ import annotations

import gc
import pytest


@pytest.fixture(autouse=True)
def _deterministic_gc_between_tests():
    yield
    gc.collect()
