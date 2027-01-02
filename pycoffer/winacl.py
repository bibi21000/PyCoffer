"""Access rights of a file on Windows (ACL), where the posix mode means nothing.

A file is private when only its user, the system and the administrators
have access to it. The security descriptor is read and written in its text
form (SDDL).
"""
import ctypes
import re

SYSTEM = 'S-1-5-18'
ADMINISTRATORS = 'S-1-5-32-544'
OWNER_RIGHTS = 'S-1-3-4'

_OWNER = 0x1
_DACL = 0x4
_PROTECTED_DACL = 0x80000000


def unsafe_accounts(sddl, user, canonical=str):
    """The accounts, other than the trusted ones, which can access a file.

    :param sddl: The owner and DACL of the file, in SDDL.
    :param user: The SID of the current user.
    :param canonical: Returns the SID of an SDDL alias (``WD``, ``SY``, ...).
    :returns: A sorted list of SIDs. Anything which is not understood is unsafe."""
    trusted = {user, SYSTEM, ADMINISTRATORS, OWNER_RIGHTS}
    owner = re.search(r'O:(.+?)(?=G:|D:|S:|$)', sddl)
    dacl = re.search(r'D:([A-Z_]*)((?:\(.*?\))*)(?=S:|$)', sddl)
    if owner is None or dacl is None or 'NO_ACCESS_CONTROL' in dacl.group(1):
        # No DACL : everyone has all the rights
        return ['S-1-1-0']
    found = {canonical(owner.group(1))}
    for ace in re.findall(r'\(([^()]*)\)', dacl.group(2)):
        fields = ace.split(';')
        if len(fields) != 6:
            return ['unknown']
        kind, flags, sid = fields[0], fields[1], fields[5]
        # Denies give no access, "inherit only" entries don't apply to the file
        if kind == 'D' or 'IO' in re.findall('..', flags):
            continue
        found.add(canonical(sid) if kind == 'A' else 'unknown')
    # A conditional entry has nested parentheses : not analysed
    if dacl.group(2).count('(') != len(re.findall(r'\([^()]*\)', dacl.group(2))):
        found.add('unknown')
    return sorted(found - trusted)


def _api():
    """advapi32 and kernel32, with the prototypes (pointers are 64 bits)"""
    from ctypes import wintypes as w
    advapi = ctypes.WinDLL('advapi32', use_last_error=True)
    kernel = ctypes.WinDLL('kernel32', use_last_error=True)
    ptr = ctypes.c_void_p
    out = ctypes.POINTER(ptr)
    kernel.GetCurrentProcess.argtypes = []
    kernel.GetCurrentProcess.restype = w.HANDLE
    kernel.CloseHandle.argtypes = [w.HANDLE]
    kernel.LocalFree.argtypes = [ptr]
    kernel.LocalFree.restype = ptr
    advapi.OpenProcessToken.argtypes = [w.HANDLE, w.DWORD, ctypes.POINTER(w.HANDLE)]
    advapi.GetTokenInformation.argtypes = [w.HANDLE, ctypes.c_int, ptr, w.DWORD,
        ctypes.POINTER(w.DWORD)]
    advapi.ConvertSidToStringSidW.argtypes = [ptr, out]
    advapi.ConvertStringSidToSidW.argtypes = [w.LPCWSTR, out]
    advapi.GetNamedSecurityInfoW.argtypes = [w.LPCWSTR, ctypes.c_int, w.DWORD,
        out, out, out, out, out]
    advapi.GetNamedSecurityInfoW.restype = w.DWORD
    advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW.argtypes = [
        ptr, w.DWORD, w.DWORD, out, ctypes.POINTER(w.ULONG)]
    advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW.argtypes = [
        w.LPCWSTR, w.DWORD, out, ctypes.POINTER(w.ULONG)]
    advapi.SetFileSecurityW.argtypes = [w.LPCWSTR, w.DWORD, ptr]
    return advapi, kernel


def _check(ok):
    if not ok:
        raise ctypes.WinError(ctypes.get_last_error())


def _sid_string(advapi, kernel, sid):
    text = ctypes.c_void_p()
    _check(advapi.ConvertSidToStringSidW(sid, ctypes.byref(text)))
    try:
        return ctypes.wstring_at(text)
    finally:
        kernel.LocalFree(text)


def _current_user(advapi, kernel):
    from ctypes import wintypes as w
    token = w.HANDLE()
    # TOKEN_QUERY
    _check(advapi.OpenProcessToken(kernel.GetCurrentProcess(), 0x8, ctypes.byref(token)))
    try:
        size = w.DWORD()
        # TokenUser : the first call gives the size
        advapi.GetTokenInformation(token, 1, None, 0, ctypes.byref(size))
        buf = ctypes.create_string_buffer(size.value)
        _check(advapi.GetTokenInformation(token, 1, buf, size, ctypes.byref(size)))
        return _sid_string(advapi, kernel, ctypes.cast(buf, ctypes.POINTER(ctypes.c_void_p))[0])
    finally:
        kernel.CloseHandle(token)


def check_private(filename):
    """Raise a PermissionError if other users can access the file"""
    advapi, kernel = _api()

    def canonical(alias):
        sid = ctypes.c_void_p()
        _check(advapi.ConvertStringSidToSidW(alias, ctypes.byref(sid)))
        try:
            return _sid_string(advapi, kernel, sid)
        finally:
            kernel.LocalFree(sid)

    descriptor = ctypes.c_void_p()
    # SE_FILE_OBJECT
    error = advapi.GetNamedSecurityInfoW(str(filename), 1, _OWNER | _DACL,
        None, None, None, None, ctypes.byref(descriptor))
    if error:
        raise ctypes.WinError(error)
    try:
        text = ctypes.c_void_p()
        _check(advapi.ConvertSecurityDescriptorToStringSecurityDescriptorW(
            descriptor, 1, _OWNER | _DACL, ctypes.byref(text), None))
        try:
            sddl = ctypes.wstring_at(text)
        finally:
            kernel.LocalFree(text)
    finally:
        kernel.LocalFree(descriptor)
    others = unsafe_accounts(sddl, _current_user(advapi, kernel), canonical)
    if others:
        raise PermissionError(
            f'File {filename} must be accessible by its user only, also by : {", ".join(others)} !!! '
            f'(icacls "{filename}" /inheritance:r /grant:r "%USERNAME%:F")')


def make_private(filename):
    """Give access to the user, the system and the administrators only"""
    advapi, kernel = _api()
    user = _current_user(advapi, kernel)
    descriptor = ctypes.c_void_p()
    _check(advapi.ConvertStringSecurityDescriptorToSecurityDescriptorW(
        f'D:P(A;;FA;;;{user})(A;;FA;;;SY)(A;;FA;;;BA)', 1, ctypes.byref(descriptor), None))
    try:
        _check(advapi.SetFileSecurityW(str(filename), _DACL | _PROTECTED_DACL, descriptor))
    finally:
        kernel.LocalFree(descriptor)
