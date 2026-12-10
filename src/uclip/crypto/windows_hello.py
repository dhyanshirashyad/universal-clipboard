"""Desktop Windows Hello verification through the WinRT consent verifier."""

from __future__ import annotations

from contextlib import ExitStack
import ctypes as ct
from ctypes import wintypes
import sys
import time
import uuid

_VERIFIER = "Windows.Security.Credentials.UI.UserConsentVerifier"
_INTEROP = uuid.UUID("39e050c3-4e74-441a-8dc0-b81104df949c")
_ASYNC_INFO = uuid.UUID("00000036-0000-0000-c000-000000000046")
# Windows Runtime parameterized IID for IAsyncOperation<UserConsentVerificationResult>.
_VERIFICATION = uuid.uuid5(
    uuid.UUID("11f47ad5-7b73-42c0-abae-878b1e16adee"),
    "pinterface({9fc2b0bb-e446-44e2-aa61-9cab8f636af2};"
    "enum(Windows.Security.Credentials.UI.UserConsentVerificationResult;i4))",
)
_RESULTS = {
    0: "windows_hello_verified",
    1: "windows_hello_device_unavailable",
    2: "windows_hello_not_configured",
    3: "windows_hello_disabled_by_policy",
    4: "windows_hello_busy",
    5: "windows_hello_retries_exhausted",
    6: "cancelled_by_user",
}


def _iid(value: uuid.UUID) -> ct.Array:
    return (ct.c_ubyte * 16).from_buffer_copy(value.bytes_le)


def _check(hr: int) -> None:
    if hr < 0:
        raise OSError(f"Windows Hello HRESULT 0x{hr & 0xffffffff:08x}")


def _com_method(obj: ct.c_void_p, slot: int, result_type, *arg_types):
    if not obj.value:
        raise OSError("Windows Hello returned an empty COM interface")
    vtable = ct.cast(obj, ct.POINTER(ct.POINTER(ct.c_void_p))).contents
    return ct.WINFUNCTYPE(result_type, ct.c_void_p, *arg_types)(vtable[slot])


def _release(obj: ct.c_void_p) -> None:
    if obj.value:
        _com_method(obj, 2, wintypes.ULONG)(obj)


def verify_user(parent_hwnd: int, message: str) -> tuple[bool, str]:
    """Run on a worker thread, with an active window owned by the caller."""
    if sys.platform != "win32" or sys.getwindowsversion().build < 22000:
        return False, "windows_hello_unsupported"
    if not parent_hwnd:
        return False, "windows_hello_window_required"

    ptr = ct.c_void_p
    out_ptr = ct.POINTER(ptr)
    hresult = ct.c_long
    int_out = ct.POINTER(ct.c_int)
    try:
        runtime = ct.WinDLL("combase.dll", winmode=0x800)  # System32
        runtime.RoInitialize.argtypes = [ct.c_int]
        runtime.RoInitialize.restype = hresult
        runtime.RoUninitialize.argtypes = []
        runtime.RoUninitialize.restype = None
        runtime.WindowsCreateString.argtypes = [ct.c_wchar_p, ct.c_uint32, out_ptr]
        runtime.WindowsCreateString.restype = hresult
        runtime.WindowsDeleteString.argtypes = [ptr]
        runtime.WindowsDeleteString.restype = hresult
        runtime.RoGetActivationFactory.argtypes = [ptr, ptr, out_ptr]
        runtime.RoGetActivationFactory.restype = hresult

        with ExitStack() as cleanup:
            _check(runtime.RoInitialize(1))  # RO_INIT_MULTITHREADED
            cleanup.callback(runtime.RoUninitialize)
            verifier_name, prompt = ptr(), ptr()
            _check(runtime.WindowsCreateString(_VERIFIER, len(_VERIFIER), ct.byref(verifier_name)))
            cleanup.callback(runtime.WindowsDeleteString, verifier_name)
            _check(runtime.WindowsCreateString(message, len(message.encode("utf-16-le")) // 2, ct.byref(prompt)))
            cleanup.callback(runtime.WindowsDeleteString, prompt)

            factory, operation, info = ptr(), ptr(), ptr()
            _check(runtime.RoGetActivationFactory(verifier_name, ct.byref(_iid(_INTEROP)), ct.byref(factory)))
            cleanup.callback(_release, factory)
            request = _com_method(factory, 6, hresult, wintypes.HWND, ptr, ptr, out_ptr)
            _check(request(factory, parent_hwnd, prompt, ct.byref(_iid(_VERIFICATION)), ct.byref(operation)))
            cleanup.callback(_release, operation)
            query_interface = _com_method(operation, 0, hresult, ptr, out_ptr)
            _check(query_interface(operation, ct.byref(_iid(_ASYNC_INFO)), ct.byref(info)))
            cleanup.callback(_release, info)

            status = ct.c_int()
            get_status = _com_method(info, 7, hresult, int_out)
            deadline = time.monotonic() + 90
            while time.monotonic() < deadline:
                _check(get_status(info, ct.byref(status)))
                if status.value == 1:  # Completed
                    result = ct.c_int(-1)
                    _check(_com_method(operation, 8, hresult, int_out)(operation, ct.byref(result)))
                    return result.value == 0, _RESULTS.get(result.value, "windows_hello_failed")
                if status.value != 0:  # Started
                    return False, "cancelled_by_user" if status.value == 2 else "windows_hello_failed"
                time.sleep(0.05)

            _com_method(info, 9, hresult)(info)  # IAsyncInfo::Cancel
            return False, "windows_hello_timeout"
    except (OSError, ValueError, AttributeError):
        return False, "windows_hello_unavailable"
