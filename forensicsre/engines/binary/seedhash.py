"""Function names hidden as numbers with the program's own start value or own final XOR number (rx-03, gap G66); x86, x64, ARM and ARM64.

Analogy: a lock with a secret starting position. We do not guess the position: each of these recipes can be run backwards. For every
number in the code and every common function name we work out which start value would fit. One fit means nothing; when several different
names agree on the same start value, that is no chance any more.
"""
from __future__ import annotations

import binascii
import math
import re
import struct
import time
from collections import Counter
from functools import lru_cache

from . import callmap, disasm, obfuscation, tablehash, wordhashes

M = 0xFFFFFFFF
W = (1 << 64) - 1
WINDOW = 4096                     # bytes of code looked at together
MAX_IN_WINDOW = 120               # more strange numbers than this: a table of a cipher or packed data
MAX_NUMBERS = 200_000
TIME_LIMIT = 15.0
MIN_NAMES = 3
MIN_COMMON = 2
CROWDED = 60                      # so many different numbers around a group: one more name is asked for
REACH = 1 << 16                   # names this far around the group are read with the start value that was found

# names that programs with hidden names ask for most often; a start value is searched with these only
COMMON = """LoadLibraryA LoadLibraryW LoadLibraryExA LoadLibraryExW GetProcAddress GetModuleHandleA GetModuleHandleW GetModuleFileNameA GetModuleFileNameW FreeLibrary
VirtualAlloc VirtualAllocEx VirtualFree VirtualProtect VirtualProtectEx VirtualQuery HeapAlloc HeapFree HeapCreate HeapReAlloc GetProcessHeap LocalAlloc LocalFree GlobalAlloc GlobalFree
CreateProcessA CreateProcessW CreateProcessAsUserW OpenProcess ExitProcess TerminateProcess GetCurrentProcess GetCurrentProcessId GetCurrentThread GetCurrentThreadId CreateThread ExitThread
ResumeThread SuspendThread OpenThread TerminateThread CreateRemoteThread WriteProcessMemory ReadProcessMemory GetThreadContext SetThreadContext QueueUserAPC WaitForSingleObject WaitForMultipleObjects
CreateFileA CreateFileW ReadFile WriteFile CloseHandle DeleteFileA DeleteFileW CopyFileA CopyFileW MoveFileA MoveFileW MoveFileExW SetFileAttributesW GetFileAttributesA GetFileAttributesW GetFileSize
GetFileSizeEx SetFilePointer SetFilePointerEx SetEndOfFile FindFirstFileA FindFirstFileW FindNextFileA FindNextFileW FindClose CreateDirectoryA CreateDirectoryW GetTempPathA GetTempPathW GetTempFileNameW
CreateFileMappingA CreateFileMappingW MapViewOfFile UnmapViewOfFile FlushFileBuffers GetLogicalDrives GetDriveTypeW GetDiskFreeSpaceExW GetSystemDirectoryA GetSystemDirectoryW GetWindowsDirectoryA GetWindowsDirectoryW
CreateMutexA CreateMutexW OpenMutexA OpenMutexW ReleaseMutex CreateEventA CreateEventW SetEvent ResetEvent Sleep SleepEx GetTickCount GetTickCount64 QueryPerformanceCounter GetSystemTime GetLocalTime
GetSystemTimeAsFileTime GetLastError SetLastError SetErrorMode GetCommandLineA GetCommandLineW GetEnvironmentVariableA GetEnvironmentVariableW ExpandEnvironmentStringsA ExpandEnvironmentStringsW
GetVersionExA GetVersionExW GetSystemInfo GetNativeSystemInfo GetComputerNameA GetComputerNameW GetUserNameA GetUserNameW GlobalMemoryStatusEx IsDebuggerPresent CheckRemoteDebuggerPresent OutputDebugStringA
CreateToolhelp32Snapshot Process32First Process32Next Process32FirstW Process32NextW Module32First Module32Next Thread32First Thread32Next IsWow64Process CreatePipe PeekNamedPipe CreateNamedPipeA
MultiByteToWideChar WideCharToMultiByte lstrlenA lstrlenW lstrcpyA lstrcpyW lstrcatA lstrcatW lstrcmpiA lstrcmpiW WinExec GetStartupInfoA GetStartupInfoW InitializeCriticalSection EnterCriticalSection
LeaveCriticalSection DeleteCriticalSection TlsAlloc TlsGetValue TlsSetValue FlushInstructionCache FindResourceA FindResourceW LoadResource LockResource SizeofResource DeviceIoControl GetModuleHandleExW
NtAllocateVirtualMemory NtProtectVirtualMemory NtFreeVirtualMemory NtWriteVirtualMemory NtReadVirtualMemory NtCreateThreadEx NtOpenProcess NtClose NtQueryInformationProcess NtQuerySystemInformation
NtMapViewOfSection NtUnmapViewOfSection NtCreateSection NtOpenSection NtDelayExecution NtWaitForSingleObject NtQueueApcThread NtResumeThread NtSuspendThread NtSetContextThread NtGetContextThread NtCreateFile
NtOpenFile NtReadFile NtWriteFile NtSetInformationThread NtSetInformationProcess NtQueryVirtualMemory NtTerminateProcess NtTestAlert NtContinue NtOpenProcessToken NtQueryInformationToken NtRaiseHardError
RtlAllocateHeap RtlFreeHeap RtlMoveMemory RtlZeroMemory RtlCreateUserThread RtlInitUnicodeString RtlDecompressBuffer RtlGetVersion RtlAdjustPrivilege RtlExitUserThread RtlAddFunctionTable LdrLoadDll LdrGetProcedureAddress
LdrGetDllHandle EtwEventWrite DbgPrint
RegOpenKeyExA RegOpenKeyExW RegSetValueExA RegSetValueExW RegQueryValueExA RegQueryValueExW RegCreateKeyExA RegCreateKeyExW RegDeleteKeyA RegDeleteValueA RegDeleteValueW RegEnumKeyExA RegEnumValueA RegCloseKey
OpenProcessToken AdjustTokenPrivileges LookupPrivilegeValueA LookupPrivilegeValueW GetTokenInformation DuplicateTokenEx ImpersonateLoggedOnUser OpenSCManagerA OpenSCManagerW CreateServiceA CreateServiceW OpenServiceA
OpenServiceW StartServiceA StartServiceW ControlService DeleteService CloseServiceHandle CryptAcquireContextA CryptAcquireContextW CryptGenRandom CryptCreateHash CryptHashData CryptDeriveKey CryptEncrypt CryptDecrypt
CryptImportKey CryptGenKey CryptExportKey CryptDestroyKey CryptDestroyHash CryptReleaseContext CryptGetHashParam SystemFunction032 SystemFunction036
MessageBoxA MessageBoxW FindWindowA FindWindowW GetForegroundWindow GetWindowTextA GetWindowTextW GetAsyncKeyState GetKeyState GetKeyboardState SetWindowsHookExA SetWindowsHookExW CallNextHookEx UnhookWindowsHookEx
GetMessageA GetMessageW PeekMessageA TranslateMessage DispatchMessageA DispatchMessageW PostMessageA SendMessageA RegisterClassExA CreateWindowExA DefWindowProcA ShowWindow EnumWindows GetWindowThreadProcessId GetDC
ReleaseDC GetDesktopWindow GetSystemMetrics SystemParametersInfoA SystemParametersInfoW wsprintfA wsprintfW OpenClipboard GetClipboardData CloseClipboard GetCursorPos BitBlt CreateCompatibleDC CreateCompatibleBitmap
SelectObject DeleteObject DeleteDC GetDIBits
WSAStartup WSACleanup WSASocketA WSASocketW WSAConnect WSAGetLastError WSASend WSARecv WSAIoctl socket connect bind listen accept send recv sendto recvfrom closesocket select shutdown htons htonl ntohs inet_addr inet_ntoa
gethostbyname gethostname getaddrinfo freeaddrinfo ioctlsocket setsockopt
InternetOpenA InternetOpenW InternetConnectA InternetConnectW InternetOpenUrlA InternetOpenUrlW InternetReadFile InternetWriteFile InternetCloseHandle InternetSetOptionA InternetQueryOptionA HttpOpenRequestA HttpOpenRequestW
HttpSendRequestA HttpSendRequestW HttpQueryInfoA HttpAddRequestHeadersA InternetCrackUrlA URLDownloadToFileA URLDownloadToFileW WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSendRequest WinHttpReceiveResponse
WinHttpReadData WinHttpQueryHeaders WinHttpQueryDataAvailable WinHttpSetOption WinHttpCloseHandle
ShellExecuteA ShellExecuteW ShellExecuteExA ShellExecuteExW SHGetFolderPathA SHGetFolderPathW SHGetKnownFolderPath CoInitialize CoInitializeEx CoCreateInstance CoUninitialize CoTaskMemFree CryptStringToBinaryA
CryptBinaryToStringA CryptUnprotectData CryptProtectData EnumProcesses EnumProcessModules GetModuleBaseNameA GetAdaptersInfo GetAdaptersAddresses GetIpAddrTable NetUserEnum NetShareEnum WNetOpenEnumW WNetEnumResourceW
DnsQuery_A MiniDumpWriteDump BCryptOpenAlgorithmProvider BCryptGenRandom BCryptEncrypt BCryptDecrypt PathFileExistsA PathFileExistsW PathCombineW StrStrIA StrStrIW""".split()
# functions of the C library, for ELF programs
LIBC = """open openat close read write lseek stat fstat lstat access unlink unlinkat rename mkdir rmdir opendir readdir closedir chmod chown dup dup2 dup3 pipe pipe2 fcntl ioctl mmap munmap mprotect mremap memfd_create
fork vfork execve execv execvp execl execlp fexecve system popen pclose posix_spawn waitpid wait kill raise signal sigaction exit _exit abort getpid getppid getuid geteuid setuid setgid setsid daemon prctl ptrace
socket connect bind listen accept accept4 send recv sendto recvfrom sendmsg recvmsg setsockopt getsockopt shutdown getaddrinfo freeaddrinfo gethostbyname gethostname inet_addr inet_ntoa inet_pton inet_ntop htons poll select
epoll_create epoll_ctl epoll_wait malloc calloc realloc free memcpy memmove memset memcmp strlen strcpy strncpy strcat strcmp strncmp strchr strrchr strstr strdup strtol strtoul atoi sprintf snprintf vsnprintf printf puts
fopen fclose fread fwrite fgets fputs fseek ftell fflush fprintf sscanf getenv setenv unsetenv sleep usleep nanosleep time gettimeofday clock_gettime localtime srand rand random getrandom syscall dlopen dlsym dlclose dladdr
dl_iterate_phdr pthread_create pthread_join pthread_detach pthread_mutex_lock pthread_mutex_unlock getpwuid getpwnam uname sysinfo readlink realpath symlink chdir getcwd ftruncate sendfile process_vm_writev process_vm_readv
inotify_init inotify_add_watch mount umount setns unshare capset init_module finit_module delete_module reboot sethostname shmget shmat tcgetattr tcsetattr isatty openpty forkpty""".split()


# --- recipes that can be run backwards: forward(text, start) and backward(text, number) -> start

def _turn(bits: int, size: int = 32):
    full, down = (1 << size) - 1, size - bits

    def forward(text: bytes, v: int) -> int:
        for c in text:
            v = (v >> bits | v << down) + c & full
        return v

    def backward(text: bytes, v: int) -> int:
        for c in reversed(text):
            v = v - c & full
            v = (v << bits | v >> down) & full
        return v
    return forward, backward


def _turn_xor(bits: int, size: int = 32):
    full, down = (1 << size) - 1, size - bits

    def forward(text: bytes, v: int) -> int:
        for c in text:
            v = (v >> bits | v << down) & full ^ c
        return v

    def backward(text: bytes, v: int) -> int:
        for c in reversed(text):
            v ^= c
            v = (v << bits | v >> down) & full
        return v
    return forward, backward


def _times(factor: int, how: str, size: int = 32):
    full = (1 << size) - 1
    back = pow(factor, -1, 1 << size)

    def forward(text: bytes, v: int) -> int:
        if how == "add":
            for c in text:
                v = v * factor + c & full
        elif how == "then xor":
            for c in text:
                v = v * factor & full ^ c
        else:
            for c in text:
                v = (v ^ c) * factor & full
        return v

    def backward(text: bytes, v: int) -> int:
        if how == "add":
            for c in reversed(text):
                v = (v - c) * back & full
        elif how == "then xor":
            for c in reversed(text):
                v = (v ^ c) * back & full
        else:
            for c in reversed(text):
                v = v * back & full ^ c
        return v
    return forward, backward


def _crc_back() -> list:
    table = [binascii.crc32(bytes([i]), M) ^ M for i in range(256)]       # the usual table, taken from the library
    table = [t ^ 0 for t in table]
    out = [0] * 256
    for i, t in enumerate(table):
        out[t >> 24] = (t << 8 & M) ^ i
    return out


_CRC_BACK = _crc_back()


def _crc_forward(text: bytes, v: int) -> int:
    """Without turning over the bits at the start or at the end: those are part of the start value and of the final XOR number."""
    return binascii.crc32(text, v ^ M) ^ M


def _crc_backward(text: bytes, v: int) -> int:
    for c in reversed(text):
        v = (v << 8 & M) ^ _CRC_BACK[v >> 24] ^ c
    return v


_INV1025, _INV9, _INV32769 = pow(1025, -1, 1 << 32), pow(9, -1, 1 << 32), pow(32769, -1, 1 << 32)


def _unshift(v: int, by: int) -> int:
    """Takes back v ^= v >> by."""
    out = v
    while v := v >> by:
        out ^= v
    return out


def _jenkins(text: bytes, v: int) -> int:
    for c in text:
        v = (v + c) * 1025 & M
        v ^= v >> 6
    v = v * 9 & M
    return (v ^ v >> 11) * 32769 & M


def _jenkins_back(text: bytes, v: int) -> int:
    v = _unshift(v * _INV32769 & M, 11) * _INV9 & M
    for c in reversed(text):
        v ^= v >> 6 ^ v >> 12 ^ v >> 18 ^ v >> 24 ^ v >> 30
        v = v * _INV1025 - c & M
    return v


_MM, _MM_BACK = 0x5BD1E995, pow(0x5BD1E995, -1, 1 << 32)


@lru_cache(maxsize=20000)
def _murmur2_parts(text: bytes) -> tuple:
    whole, parts = len(text) & ~3, []
    for i in range(0, whole, 4):
        k = int.from_bytes(text[i:i + 4], "little") * _MM & M
        parts.append((k ^ k >> 24) * _MM & M)
    return tuple(parts), int.from_bytes(text[whole:], "little"), len(text) - whole


def _murmur2(text: bytes, v: int) -> int:
    parts, rest, some = _murmur2_parts(text)
    v ^= len(text)
    for k in parts:
        v = v * _MM & M ^ k
    if some:
        v = (v ^ rest) * _MM & M
    v = (v ^ v >> 13) * _MM & M
    return v ^ v >> 15


def _murmur2_back(text: bytes, v: int) -> int:
    parts, rest, some = _murmur2_parts(text)
    v = (v ^ v >> 15 ^ v >> 30) * _MM_BACK & M
    v ^= v >> 13 ^ v >> 26
    if some:
        v = v * _MM_BACK & M ^ rest
    for k in reversed(parts):
        v = (v ^ k) * _MM_BACK & M
    return v ^ len(text)


_INV5, _F1, _F2 = pow(5, -1, 1 << 32), pow(0x85EBCA6B, -1, 1 << 32), pow(0xC2B2AE35, -1, 1 << 32)


@lru_cache(maxsize=20000)
def _murmur3_parts(text: bytes) -> tuple:
    def mix(k: int) -> int:
        k = k * 0xCC9E2D51 & M
        return (k << 15 | k >> 17) * 0x1B873593 & M
    whole = len(text) & ~3
    return tuple(mix(int.from_bytes(text[i:i + 4], "little")) for i in range(0, whole, 4)), mix(int.from_bytes(text[whole:], "little"))


def _murmur3(text: bytes, v: int) -> int:
    parts, rest = _murmur3_parts(text)
    for k in parts:
        v ^= k
        v = ((v << 13 | v >> 19) & M) * 5 + 0xE6546B64 & M
    v ^= rest ^ len(text)
    v = (v ^ v >> 16) * 0x85EBCA6B & M
    v = (v ^ v >> 13) * 0xC2B2AE35 & M
    return v ^ v >> 16


def _murmur3_back(text: bytes, v: int) -> int:
    parts, rest = _murmur3_parts(text)
    v = (v ^ v >> 16) * _F2 & M
    v = (v ^ v >> 13 ^ v >> 26) * _F1 & M
    v ^= v >> 16 ^ rest ^ len(text)
    for k in reversed(parts):
        v = (v - 0xE6546B64) * _INV5 & M
        v = (v >> 13 | v << 19) & M ^ k
    return v


def _xx_way(size: int):
    """xxHash of short texts (under 16 letters for 32 bits, under 32 for 64 bits) run backwards (reva-final-06). Longer texts start from four numbers at once: only forwards."""
    p, full, bits = (wordhashes.P32, M, 32) if size == 4 else (wordhashes.P64, W, 64)
    turns, ends, block = ((13,), (15, 13, 16), 16) if size == 4 else ((31,), (33, 29, 32), 32)
    back = [pow(x, -1, 1 << bits) for x in p]

    def turn(v: int, n: int) -> int:
        return (v << n | v >> bits - n) & full

    def lane(k: int) -> int:
        return turn(k * p[1] & full, 31) * p[0] & full

    @lru_cache(maxsize=20000)
    def steps(text: bytes) -> tuple:
        """What each piece of the text does: (how, number)."""
        out, at = [], 0
        while size == 8 and at + 8 <= len(text):
            out.append((0, lane(int.from_bytes(text[at:at + 8], "little"))))
            at += 8
        while at + 4 <= len(text):
            k = int.from_bytes(text[at:at + 4], "little")
            out.append((1, k * p[0] & full) if size == 8 else (2, k * p[2] & full))
            at += 4
        return (*out, *((3, c * p[4] & full) if size == 8 else (4, c * p[4] & full) for c in text[at:]))
    # how: (joined with XOR?, bits turned, times, plus)
    how = [(True, 27, 0, p[3]), (True, 23, 1, p[2]), (False, 17, 3, 0), (True, 11, 0, 0), (False, 11, 0, 0)]

    def forward(text: bytes, v: int) -> int:
        if len(text) >= block:
            return wordhashes._xx(text, p, size, turns, ends, v)
        h = v + p[4] + len(text) & full
        for kind, k in steps(text):
            mix, by, times, plus = how[kind]
            h = turn(h ^ k if mix else h + k & full, by) * p[times] + plus & full
        h = (h ^ h >> ends[0]) * p[1] & full
        h = (h ^ h >> ends[1]) * p[2] & full
        return h ^ h >> ends[2]

    def backward(text: bytes, v: int) -> int:
        if len(text) >= block:
            return v ^ binascii.crc32(text)                               # no start value can be named: every text gives another one, so they never agree
        h = _unshift(v, ends[2]) * back[2] & full
        h = _unshift(h, ends[1]) * back[1] & full
        h = _unshift(h, ends[0])
        for kind, k in reversed(steps(text)):
            mix, by, times, plus = how[kind]
            h = turn((h - plus) * back[times] & full, bits - by)
            h = h ^ k if mix else h - k & full
        return h - p[4] - len(text) & full
    return forward, backward


_M6, _M6_BACK = 0xC6A4A7935BD1E995, pow(0xC6A4A7935BD1E995, -1, 1 << 64)


@lru_cache(maxsize=20000)
def _murmur6_parts(text: bytes) -> tuple:
    whole, parts = len(text) & ~7, []
    for i in range(0, whole, 8):
        k = int.from_bytes(text[i:i + 8], "little") * _M6 & W
        parts.append((k ^ k >> 47) * _M6 & W)
    return tuple(parts), int.from_bytes(text[whole:], "little"), len(text) - whole


def _murmur6(text: bytes, v: int) -> int:
    parts, rest, some = _murmur6_parts(text)
    v ^= len(text) * _M6 & W
    for k in parts:
        v = (v ^ k) * _M6 & W
    if some:
        v = (v ^ rest) * _M6 & W
    v = (v ^ v >> 47) * _M6 & W
    return v ^ v >> 47


def _murmur6_back(text: bytes, v: int) -> int:
    parts, rest, some = _murmur6_parts(text)
    v = (v ^ v >> 47) * _M6_BACK & W
    v ^= v >> 47
    if some:
        v = v * _M6_BACK & W ^ rest
    for k in reversed(parts):
        v = v * _M6_BACK & W ^ k
    return v ^ len(text) * _M6 & W


# name: (recipe, ordinary start value, ordinary final XOR number)
WAYS = {"ROR-13": (_turn(13), 0, 0), "djb2": (_times(33, "add"), 5381, 0), "FNV-1a": (_times(0x01000193, "xor first"), 0x811C9DC5, 0), "CRC-32": ((_crc_forward, _crc_backward), M, M),
        "sdbm": (_times(65599, "add"), 0, 0), "djb2 with XOR": (_times(33, "then xor"), 5381, 0), "ROR-8": (_turn(8), 0, 0), "ROR-8 with XOR": (_turn_xor(8), 0, 0), "ROR-13 with XOR": (_turn_xor(13), 0, 0),
        "ROL-5": (_turn(27), 0, 0), "ROL-7": (_turn(25), 0, 0), "ROL-5 with XOR": (_turn_xor(27), 0, 0), "ROL-7 with XOR": (_turn_xor(25), 0, 0), "ROR-7": (_turn(7), 0, 0),
        "FNV-1": (_times(0x01000193, "then xor"), 0x811C9DC5, 0), "times 31": (_times(31, "add"), 0, 0), "times 131": (_times(131, "add"), 0, 0),
        "one-at-a-time (Jenkins)": ((_jenkins, _jenkins_back), 0, 0), "MurmurHash2": ((_murmur2, _murmur2_back), 0, 0), "MurmurHash3": ((_murmur3, _murmur3_back), 0, 0),
        "ROR-11": (_turn(11), 0, 0), "ROR-15": (_turn(15), 0, 0), "ROL-13": (_turn(19), 0, 0), "xxHash32": (_xx_way(4), 0, 0)}
WAYS64 = {"FNV-1a, 64 bits": (_times(0x100000001B3, "xor first", 64), 0xCBF29CE484222325, 0), "djb2, 64 bits": (_times(33, "add", 64), 5381, 0), "FNV-1, 64 bits": (_times(0x100000001B3, "then xor", 64), 0xCBF29CE484222325, 0),
          "djb2 with XOR, 64 bits": (_times(33, "then xor", 64), 5381, 0), "sdbm, 64 bits": (_times(65599, "add", 64), 0, 0), "ROR-13, 64 bits": (_turn(13, 64), 0, 0),
          "xxHash64": (_xx_way(8), 0, 0), "MurmurHash64A": ((_murmur6, _murmur6_back), 0, 0)}
MAX_OWN = 40                      # so many multipliers and turns that stand in the code itself are tried (reva-final-06)
OWN_WINDOWS = 12                  # in so many places, those with the most numbers first
OWN_TIME = 5.0
SMALL = 37, 65, 127, 129, 137, 257, 263, 1313, 13131, 131313           # a compiler writes some of these as shifts and sums, so they stand nowhere
XOR_LIKE = {"CRC-32", "ROR-8 with XOR", "ROR-13 with XOR", "ROL-5 with XOR", "ROL-7 with XOR"}
ADD_LIKE = {"djb2", "sdbm", "times 31", "times 131", "djb2, 64 bits", "sdbm, 64 bits"}
SHAPES = {"": lambda t: t, ", name in small letters": bytes.lower, ", name in capitals": bytes.upper, ", with the ending zero": lambda t: t + b"\0"}


# --- the numbers in the code

_X86 = re.compile(rb"(?s)(?:[\x68\xb8-\xbf\x3d\x35\x05\x2d]|\x81[\xc0-\xff]|\x81[\x78-\x7f\x70-\x77].|\xc7[\x00-\x03\x06\x07]|\xc7[\x40-\x43\x45-\x47].|\xc7\x04\x24|\xc7\x44\x24.|\xc7\x85.{4}|\xc7\x84\x24.{4})(?=(.{4}))")
_X64 = re.compile(rb"(?s)[\x48\x49][\xb8-\xbf](?=(.{8}))")


def _real(code: bytes, start: int, end: int, bits: int) -> bool:
    """Is there really an instruction from start to end? Read from a bit earlier on: after a few instructions the reader falls into step."""
    for back in (40, 33):
        at = max(0, start - back)
        while at < start:
            try:
                at += max(1, disasm.decode(code, at, 0, bits).size)
            except (disasm.Bad, IndexError, ValueError):
                at += 1
        if at == start:
            try:
                return start + disasm.decode(code, start, 0, bits).size == end
            except (disasm.Bad, IndexError, ValueError):
                return False
    return False


def _arm64(code: bytes) -> tuple:
    """Numbers made by MOVZ and MOVK, and numbers behind the code that LDR fetches."""
    short, long, regs = [], [], {}
    words = struct.unpack(f"<{len(code) // 4}I", code[:len(code) // 4 * 4])
    for i, w in enumerate(words):
        kind = w >> 23 & 0x1FF
        if kind in (0x0A5, 0x1A5, 0x0E5, 0x1E5, 0x025, 0x125):              # movz, movk, movn
            wide, shift, value, reg = w >> 31, (w >> 21 & 3) * 16, w >> 5 & 0xFFFF, w & 31
            op = w >> 29 & 3
            if op == 3:
                if reg not in regs or i - regs[reg][1] > 12:
                    continue
                v = regs[reg][0] & ~(0xFFFF << shift) | value << shift
            else:
                v = value << shift if op == 2 else ~(value << shift)
            v &= W if wide else M
            regs[reg] = v, i
            if op == 3:
                (long if v >> 32 else short).append((i * 4, v))
        elif w >> 24 in (0x18, 0x58) and 0 < (d := w >> 5 & 0x7FFFF) < 0x40000 and i + d + (w >> 30 & 1) < len(words):
            if w >> 24 == 0x18:
                short.append(((i + d) * 4, words[i + d]))
            else:
                v = words[i + d] | words[i + d + 1] << 32
                (long if v >> 32 else short).append(((i + d) * 4, v))
    return short, long


def _arm32(code: bytes) -> tuple:
    """The same for 32-bit ARM and Thumb: MOVW and MOVT, and the pools behind the code."""
    short, regs = [], {}

    def half(reg, value, top, at):
        if not top:
            regs[reg] = value, at
        elif reg in regs and at - regs[reg][1] <= 48:
            short.append((at, regs[reg][0] & 0xFFFF | value << 16))
    for at in range(0, len(code) - 3, 2):
        a, b = struct.unpack_from("<HH", code, at)
        if a & 0xFB70 == 0xF240 and not b & 0x8000:                          # Thumb movw, movt
            half(("t", b >> 8 & 15), (a & 15) << 12 | (a >> 10 & 1) << 11 | (b >> 12 & 7) << 8 | b & 255, a & 0x80, at)
        elif a & 0xF800 == 0x4800 and (spot := (at + 4 & ~3) + (a & 255) * 4) + 4 <= len(code):
            short.append((spot, int.from_bytes(code[spot:spot + 4], "little")))
        elif a == 0xF8DF and (spot := (at + 4 & ~3) + (b & 0xFFF)) + 4 <= len(code):
            short.append((spot, int.from_bytes(code[spot:spot + 4], "little")))
        if at % 4 == 0:
            w = a | b << 16
            if w & 0x0FB00000 == 0x03000000 and w >> 28 < 15:                # movw, movt
                half(("a", w >> 12 & 15), (w >> 4 & 0xF000) | w & 0xFFF, w & 0x400000, at)
            elif w & 0x0F7F0000 == 0x051F0000 and w >> 28 < 15:
                spot = at + 8 + ((w & 0xFFF) if w & 0x800000 else -(w & 0xFFF))
                if 0 <= spot <= len(code) - 4:
                    short.append((spot, int.from_bytes(code[spot:spot + 4], "little")))
    return sorted(set(short)), []


def _processor(data: bytes) -> str:
    if obfuscation.is_x86(data):
        return "x86"
    if data[:4] == b"\x7fELF":
        return {b"\x28\0": "arm", b"\xb7\0": "arm64"}.get(data[18:20], "") if data[5:6] == b"\x01" else ""
    at = int.from_bytes(data[60:64], "little")
    return {b"\x64\xaa": "arm64", b"\xc4\x01": "arm", b"\xc0\x01": "arm", b"\xc2\x01": "arm"}.get(data[at + 4:at + 6], "")


def _mixes(k: int, bits: int) -> bool:
    """Does multiplying with this number stir the letters well? 0x7FFFFFFF, 32767 or 0x64830001 only shift them, and then unlike names agree by chance."""
    if k < 1000:
        return True
    edges = bin((3 * k ^ k) & (1 << bits) - 1).count("1")                 # so many shifts and sums it is worth
    return k & 0xFFF not in (1, 0xFFF) and edges >= (4 if k < 65536 else 6 if bits == 32 else 10)


def own_ways(data: bytes, parsed: dict, plain: list = (), short: list = (), long: bool = True) -> tuple:
    """Recipes with a multiplier or a number of turned bits that stands in the code (reva-final-06): (32 bits, 64 bits, were there too many to try?,
    and the same three for recipes that use a table, reva-more-02)."""
    kind, times, turned, wide = _processor(data), Counter(), Counter(), Counter()
    image = callmap.Image(data, parsed)
    for _base, _offset, code in image.code:
        if kind == "x86":
            times.update(int.from_bytes(m[1], "little") for m in re.finditer(rb"(?s)\x69(?:[\xc0-\xff]|[\x40-\x43\x45-\x47].)(.{4})", code))
            times.update(m[1][0] for m in re.finditer(rb"(?s)\x6b[\xc0-\xff](.)", code) if m[1][0] < 128)
            for m in re.finditer(rb"(?s)(\x48|\x49)?\xc1([\xc0-\xcf])(.)", code):
                n = m[3][0]
                if 0 < n < (64 if m[1] else 32):
                    turned[(64 if m[1] else 32, n if m[2][0] >= 0xC8 else (64 if m[1] else 32) - n)] += 1
            if image.bits == 64:
                wide.update(int.from_bytes(m[1], "little") for m in _X64.finditer(code))
        elif kind == "arm64":
            words, regs = struct.unpack(f"<{len(code) // 4}I", code[:len(code) // 4 * 4]), {}
            for i, w in enumerate(words):
                if w & 0x7F800000 in (0x52800000, 0x72800000):            # movz, movk
                    reg, shift, more = w & 31, (w >> 21 & 3) * 16, w >> 29 & 1
                    regs[reg] = (regs.get(reg, 0) & ~(0xFFFF << shift) if more else 0) | (w >> 5 & 0xFFFF) << shift
                elif w >> 24 in (0x18, 0x58) and 0 < (d := w >> 5 & 0x7FFFF) < 0x40000 and i + d + 1 < len(words):
                    regs[w & 31] = words[i + d] | (words[i + d + 1] << 32 if w >> 24 == 0x58 else 0)
                elif w & 0x7FE00000 == 0x1B000000:                        # mul, madd: the number was put into a register before
                    for v in {regs.get(w >> 5 & 31, 0), regs.get(w >> 16 & 31, 0)}:
                        (wide if v >> 32 else times)[v] += 1
                elif w & 0x7FE00000 == 0x4AC00000 and w >> 10 & 63:       # eor with a turned register
                    turned[(64 if w >> 31 else 32, w >> 10 & 63)] += 1
                elif w & 0x7FA00000 == 0x13800000 and w >> 16 & 31 == w >> 5 & 31:
                    turned[(64 if w >> 31 else 32, w >> 10 & 63)] += 1
        elif kind == "arm":
            for at in range(0, len(code) - 3, 2):
                a, b = struct.unpack_from("<HH", code, at)
                if a & 0xFFF0 == 0xFB00 and not b & 0xF0 or a & 0x00F0 == 0x0090 and b & 0x0FC0 == 0:      # mul, mla in Thumb and ARM
                    near = code[max(0, at - 240 & ~3):at]
                    times.update(v for _, v in _arm32(near)[0])
                    for x in range(0, len(near) - 3, 2):                  # movw alone: a number under 65536
                        c, d = struct.unpack_from("<HH", near, x)
                        if c & 0xFBF0 == 0xF240 and not d & 0x8000:
                            times[(c & 15) << 12 | (c >> 10 & 1) << 11 | (d >> 12 & 7) << 8 | d & 255] += 1
                        elif d & 0x0FF0 == 0x0300 and not x % 4:
                            times[(d & 15) << 12 | c & 0xFFF] += 1
                    times.update(x & 255 for x, in struct.iter_unpack("<H", code[max(0, at - 60):at]) if x & 0xF800 == 0x2000)
                elif a >> 9 == 0x75 and b & 0x30 == 0x30 and (n := b >> 10 & 28 | b >> 6 & 3):
                    turned[(32, n)] += 1
                elif b & 0x0E00 == 0 and b >> 12 == 14 and a & 0x70 == 0x60 and (n := a >> 7 & 31) and not at % 4:
                    turned[(32, n)] += 1
    known = {33, 65599, 0x01000193, 31, 131}
    factors = [k for k, _ in sorted(times.items(), key=lambda x: (x[1], x[0])) if k & 1 and k > 2 and k not in known and k != M and _mixes(k, 32)]
    narrow, broad = {}, {}
    for k in (*SMALL, *factors[:MAX_OWN]):
        for how, name in (("add", "times {} and add"), ("then xor", "times {}, then XOR"), ("xor first", "XOR, then times {}")):
            narrow[name.format(k if k < 65536 else hex(k))] = _times(k, how), 0, 0
    turns = {32: {13, 8, 27, 25, 7, 11, 15, 19}, 64: {13}}
    # turned by 16 (or 8, 24 ...) the letters fall on 2 (or 4) places only, and unlike names agree by chance
    useful = Counter({(bits, n): c for (bits, n), c in turned.items() if bits // math.gcd(n, bits) >= 8})
    for (bits, n), _count in useful.most_common(MAX_OWN):
        for plus, make in (("", _turn), (" with XOR", _turn_xor)):
            if n not in turns[bits] or plus and (bits == 64 or n not in (8, 13, 27, 25)):
                (narrow if bits == 32 else broad)[f"ROR-{n}{plus}" + (", 64 bits" if bits == 64 else "")] = make(n, bits), 0, 0
    large = [k for k, n in sorted(wide.items(), key=lambda x: (-x[1], x[0])) if k & 1 and k >> 33 and k != 0x100000001B3 and _mixes(k, 64)]
    for k in large[:MAX_OWN // 2]:
        for how, name in (("add", "times {:#x} and add, 64 bits"), ("then xor", "times {:#x}, then XOR, 64 bits"), ("xor first", "XOR, then times {:#x}, 64 bits")):
            broad[name.format(k)] = _times(k, how, 64), 0, 0
    ordinary = {n: WAYS[n] for n in ("djb2", "djb2 with XOR", "FNV-1a", "FNV-1", "ROR-13", "ROR-13 with XOR", "sdbm", "times 31", "ROL-5", "ROL-7", "ROL-5 with XOR", "CRC-32")} | \
        {n: WAYS64[n] for n in ("FNV-1a, 64 bits", "djb2, 64 bits")}
    seen = Counter(v for _, v in short)
    starts = [v for v, _ in Counter(v for _, v in plain).most_common(200) if v not in seen] + list(seen)
    tables = tablehash.ways(data, image, kind, _arm32, plain, starts, factors, turned, ordinary, long) if kind else ({}, {}, False)
    return narrow, broad, len(factors) > MAX_OWN or len(large) > MAX_OWN // 2, *tables


def _strange(v: int) -> bool:
    """Does a 32-bit number look like a fingerprint? (Not a size, an address, a flag, an error code or four letters.)"""
    raw = v.to_bytes(4, "little")
    return 0x01000000 <= v < 0xFF000000 and raw.count(0) < 2 and raw.count(255) < 2 and len(set(raw)) > 2 and v >> 16 not in (0x8007, 0x8004, 0x8000, 0xC000) \
        and not all(0x20 <= b < 0x7F for b in raw)


def numbers(data: bytes, parsed: dict, deadline: float = float("inf")) -> tuple:
    """([(offset in the file, number)] of 32 bits, the same of 64 bits, all other 32-bit numbers): constants in the code, the first two look like fingerprints."""
    kind = _processor(data)
    if not kind:
        return [], [], []
    image = callmap.Image(data, parsed)
    low, high = image.parts[0][0] if image.parts else 0, max((a + n for a, n, _ in image.parts), default=0) + 0x10000
    short, long, plain = [], [], []
    for _base, offset, code in image.code:
        if kind == "x86":
            s, last = [], -1 << 30
            row = [(m.start(1), int.from_bytes(m[1], "little"), m.start()) for m in _X86.finditer(code)]
            plain += [(offset + at, v) for at, v, _ in row if v > M >> 16]
            row = [x for x in row if _strange(x[1]) and not low <= x[1] < high]
            for i, (at, v, start) in enumerate(row):
                if i % 500 == 0 and time.monotonic() > deadline:
                    break                      # single numbers are of no use: only groups are looked at closely
                if at - last < WINDOW // 2 or i + 2 < len(row) and row[i + 2][0] - at < WINDOW:
                    last = at
                    if _real(code, start, at + 4, image.bits):
                        s.append((at, v))
            g = [(m.start(1), int.from_bytes(m[1], "little")) for m in _X64.finditer(code)] if image.bits == 64 else []
        else:
            s, g = (_arm64 if kind == "arm64" else _arm32)(code)
            plain += [(offset + at, v) for at, v in s if v > M >> 16]
        short += [(offset + at, v) for at, v in s if _strange(v) and not low <= v < high]
        long += [(offset + at, v) for at, v in g if v >> 40 and v >> 40 != 0xFFFFFF and len(set(v.to_bytes(8, "little"))) > 5 and not low <= v < high]
        if len(short) > MAX_NUMBERS:
            break
    if kind == "arm" or kind == "x86" and image.bits == 32:               # reva-final-06: a 64-bit number is given to a 32-bit processor in two halves
        row = sorted(set(plain))[:MAX_NUMBERS]
        for i, (at, v) in enumerate(row):
            for to, u in row[i + 1:i + 3]:
                if to - at <= 12 and not (low <= v < high or low <= u < high):
                    long += [(at, w) for w in (v | u << 32, u | v << 32) if len(set(w.to_bytes(8, "little"))) > 5]
    often = Counter(v for _, v in short)
    return [(at, v) for at, v in short[:MAX_NUMBERS] if often[v] <= 8], long, plain


# --- the search

def _alike(a: str, b: str) -> bool:
    """CreateFileA and CreateFileW, close and fclose: such names give numbers that lie close together, so they say the same thing twice."""
    if len(a) == len(b) and sum(x != y for x, y in zip(a, b)) <= 2:
        return True
    i = next((k for k, (x, y) in enumerate(zip(a, b)) if x != y), min(len(a), len(b)))
    j = next((k for k, (x, y) in enumerate(zip(a[:i - 1 if i else None:-1], b[:i - 1 if i else None:-1])) if x != y), min(len(a), len(b)) - i)
    return max(len(a), len(b)) - i - j <= 3


def _different(names, enough: int) -> bool:
    """Are there at least so many names that are not alike?"""
    kept = []
    for n in sorted(set(names)):
        if not any(_alike(n, k) for k in kept):
            kept.append(n)
            if len(kept) >= enough:
                return True
    return False


def _agree(values: list, names: list, window: list) -> dict:
    """{start value: {name: number}} for start values that fit more than once. values: for each name one list, in the order of the window."""
    flat = [v for row in values for v in row]
    if len(set(flat)) == len(flat):
        return {}
    twice = {v for v, n in Counter(flat).items() if n > 1}
    out = {}
    for name, row in zip(names, values):
        for v, number in zip(row, window):
            if v in twice:
                out.setdefault(v, {})[name] = number
    return out


def _backwards(way: str, recipe: tuple, texts: list, window: list, kind: str | None = None, start: int = 0) -> list:
    """For each text the start values that would give the numbers of the window."""
    backward, full = recipe[1], W if way.endswith("64 bits") or way in WAYS64 else M
    if kind == "fixed":                                                   # one start value only: a number that does not fit gives an answer nothing agrees with
        made = [recipe[0](t, start) for t in texts]
        return [[start if x == f else -1 - i * len(window) - k for k, x in enumerate(window)] for i, f in enumerate(made)]
    if kind is None:
        kind = "xor" if way in XOR_LIKE or way.startswith("ROR-") and "with XOR" in way else "add" if way in ADD_LIKE or " and add" in way else ""
    if not kind:
        return [[backward(t, x) for x in window] for t in texts]
    # these recipes fall into two parts: what the letters do, and what the length does with the number. Each part is worked out once
    by_length = {}
    for n in {len(t) for t in texts}:
        none = backward(bytes(n), 0)                                      # 0, but for a table that does not begin with 0
        by_length[n] = [backward(bytes(n), x) ^ none if kind == "xor" else backward(bytes(n), x) - none for x in window]
    if kind == "xor":
        return [[v ^ c for v in by_length[len(t)]] for t in texts for c in (backward(t, 0),)]
    return [[v + c & full for v in by_length[len(t)]] for t in texts for c in (backward(t, 0),)]


def _tries(window: list, names: list, way: str, recipe: tuple, shapes):
    """Candidates of one recipe in one window: (shape, start value, final XOR number, {name: number})."""
    parts, start, end = recipe[:3]
    if way not in WAYS and way not in WAYS64:                             # an own multiplier, turn or table: the letters are worked out for this program only
        texts, kind = _texts("", names is LIBC), recipe[3] if len(recipe) > 3 else None
        if kind == "letters":
            texts, kind, way = [t.translate(recipe[4]) for t in texts], None, way.split(", letters")[0]
        window = [x ^ end for x in window] if end else window
        for v, found in _agree(_backwards(way, parts, texts, window, kind, start), names, window).items():
            yield "", v, end, {n: x ^ end for n, x in found.items()}
        return
    plain_window = [x ^ end for x in window]
    for shape in shapes:
        texts = _texts(shape, names is LIBC)
        for v, found in _agree(_backwards(way, parts, texts, plain_window), names, window).items():
            yield shape, v, end, found
        for v, found in _agree([[h ^ x for x in window] for h in _forward(way, shape, names is LIBC)], names, window).items():
            if v != end:                                                  # that is the ordinary way, found above
                yield shape, start, v, found


@lru_cache(maxsize=16)
def _texts(shape: str, elf: bool) -> list:
    return [SHAPES[shape](n.encode()) for n in (LIBC if elf else COMMON)]


@lru_cache(maxsize=200)
def _forward(way: str, shape: str, elf: bool) -> list:
    (forward, _), start, _end = (WAYS.get(way) or WAYS64[way])
    return [forward(t, start) for t in _texts(shape, elf)]


def scan(data: bytes, parsed: dict, all_names: dict, notes: list | None = None, skip: set = frozenset()) -> list:
    """Groups like lookups._hashes. skip: offsets that the search for ordinary ways has explained already."""
    last, out, done = time.monotonic() + TIME_LIMIT, [], False
    deadline = last
    short, long, plain = numbers(data, parsed, deadline - TIME_LIMIT / 2)
    elf = parsed["format"] == "elf"
    common = LIBC if elf else COMMON
    every = {n: "C library" for n in LIBC} if elf else {**all_names, **{n: all_names.get(n, "") for n in COMMON}}
    done = time.monotonic() > deadline - TIME_LIMIT / 2
    long, short = (sorted(x for x in row if x[0] not in skip) for row in (long, short))
    own_short, own_long, many, table_short, table_long, more = own_ways(data, parsed, plain, short, bool(long)) if long or len(short) >= MIN_NAMES else ({}, {}, False, {}, {}, False)
    if many and notes is not None:
        notes.append(f"names hidden as numbers with a multiplier of their own: the program has many multipliers, only {MAX_OWN} of them were tried")
    if more and notes is not None:
        notes.append(f"names hidden as numbers with a CRC of their own: only {tablehash.MAX_POLYNOMIALS} numbers of the code were tried as its polynomial")
    for found, ways, least in ((long, WAYS64, 2), (short, WAYS, MIN_NAMES), (long, own_long, 3), (short, own_short, MIN_NAMES + 1), (long, table_long, 3), (short, table_short, MIN_NAMES + 1)):
        rare = ways is not WAYS and ways is not WAYS64
        if rare:
            told = {n["offset"] for g in out for n in g["names"]}
            found = [x for x in found if x[0] not in told]
        windows, i = [], 0
        while i < len(found):
            j = i
            while j < len(found) and found[j][0] - found[i][0] < WINDOW:
                j += 1
            values = {v for _, v in found[i:j]}
            if least <= len(values) <= MAX_IN_WINDOW:
                windows.append((len(values), i, j))
            half = found[i][0] + WINDOW // 2                              # windows overlap by half
            i = max(i + 1, next((k for k in range(i, j) if found[k][0] >= half), j))
        windows.sort(key=lambda w: -w[0])
        if rare and ways and windows and not done:
            deadline = min(last, time.monotonic() + OWN_TIME)
            if len(windows) > OWN_WINDOWS and notes is not None and not any("places with many numbers" in n for n in notes):
                notes.append(f"names hidden as numbers with a multiplier of their own: only the {OWN_WINDOWS} places with many numbers were tried")
            del windows[OWN_WINDOWS:]
        known = []                                                        # (way, shape, start, end) that worked: tried everywhere first
        for shapes in (("",), (", name in small letters", ", name in capitals", ", with the ending zero")):
            for way, recipe in ways.items():
                if shapes != ("",) and way not in ("ROR-13", "djb2", "FNV-1a", "CRC-32", "djb2, 64 bits", "FNV-1a, 64 bits", "ROL-5", "sdbm"):
                    continue
                if shapes != ("",) and rare:
                    continue
                for n, i, j in windows:
                    if time.monotonic() > deadline:
                        done = True
                        break
                    window = list({v for at, v in found[i:j] if not any(at in k["seen"] for k in known)})
                    if len(window) < least:
                        continue
                    explained = set()
                    for shape, start, end, hit in sorted(_tries(window, common, way, recipe, shapes), key=lambda c: -len(c[3])):
                        if explained.issuperset(hit.values()):            # a start value that fits only the names of one length
                            continue
                        if (way, shape, start, end) in {(k["way"], k["shape"], k["start"], k["end"]) for k in known} or len(set(hit.values())) < MIN_COMMON or not _different(hit, MIN_COMMON):
                            continue
                        lo, hi = found[i][0] - REACH, found[j - 1][0] + REACH
                        near = {}
                        for at, v in found:
                            if lo <= at <= hi:
                                near.setdefault(v, []).append(at)
                        for at, v in plain if found is not long else ():  # fingerprints that look like ordinary numbers, close by only
                            if lo + REACH - WINDOW <= at <= hi - REACH + WINDOW and at not in near.get(v, ()):
                                near.setdefault(v, []).append(at)
                        forward, change = recipe[0][0], (lambda t: t.translate(recipe[4])) if len(recipe) > 4 else SHAPES[shape]
                        places = sorted((at, name) for name in every for at in near.get(forward(change(name.encode()), start) ^ end, ()))
                        # reva-more-02: among many numbers a third name fits by chance now and then (uexfat.dll of Windows 11), so one more is asked for
                        if _different((x for _, x in places), least + (ways is WAYS and len(near) > CROWDED)):
                            explained |= {v for at, v in found if at in {a for a, _ in places}}
                            known.append({"way": way, "shape": shape, "start": start, "end": end, "seen": {at for at, _ in places}, "places": places})
                if done:
                    break
            if done:
                break
        for k in known:
            _f, start, end = ways[k["way"]][:3]
            own = [f"start value {k['start']:#x}"] if k["start"] != start else []
            own += [f"result XOR {k['end']:#x}"] if k["end"] != end else []
            own = own or ["the usual start value"]
            out.append({"way": k["way"] + k["shape"] + ", " + " and ".join(own), "own": own != ["the usual start value"] or ways is not WAYS and ways is not WAYS64, "seed": k["start"] if k["start"] != start else k["end"],
                        "names": [{"offset": at, "name": n, "library": every.get(n, "")} for at, n in k["places"]]})
    if done and notes is not None:
        notes.append("names hidden as numbers with their own start value: the time limit was reached; not every way was tried")
    return _best(out)


def _best(groups: list) -> list:
    """The same numbers can fit in two ways by their build (a start value and a final XOR number of names with one length): the one with more names stays."""
    out, used = [], set()
    for g in sorted(groups, key=lambda g: -len({n["name"] for n in g["names"]})):
        spots = {n["offset"] for n in g["names"]}
        if len(spots - used) * 2 > len(spots):
            out.append(g)
            used |= spots
    return out
