# awe-stash

AWE (Address Windowing Extensions) physical-page staging for local file transfer.

## Description

awe-stash uses the Windows AWE API surface to stage file data through
locked physical pages that have no virtual-address mapping.  During the
"dark period" between unmap and remap, the data exists only as orphaned
physical page frames -- invisible to `NtQueryVirtualMemory`,
`ReadProcessMemory`, working-set enumeration, minidump capture, and the
pagefile.

Three operational modes cover common staging patterns:

| Mode | Name  | Flow |
|------|-------|------|
| 0    | stash | source file &#8594; dark period &#8594; destination file |
| 1    | load  | source file &#8594; dark period &#8594; beacon output |
| 2    | drop  | C2 payload  &#8594; dark period &#8594; destination file |

Requires **SeLockMemoryPrivilege** (present in SYSTEM tokens; not granted
to standard administrators by default).  x64 only.

## How It Works

1. **Reserve virtual window** --
   `NtAllocateVirtualMemory(MEM_RESERVE | MEM_PHYSICAL)` creates an AWE
   address window backed by no commit charge and no working-set list
   entries (WSLEs).

2. **Allocate locked physical pages** --
   `NtAllocateUserPhysicalPages` obtains physical page frames that are
   pinned in RAM (never paged to disk) and tracked only by the returned
   PFN array, not by any VAD or WSLE.

3. **Map pages into window** --
   `NtMapUserPhysicalPages` (or `NtMapUserPhysicalPagesScatter`) maps
   the PFNs into the reserved window so the data can be read or written
   through ordinary virtual addresses.

4. **Read source data** --
   `NtReadFile` fills the mapped view from a source file (modes 0, 1) or
   the payload is copied from the C2 channel (mode 2).

5. **Unmap -- dark period begins** --
   `NtMapUserPhysicalPages(VA, count, NULL)` removes the virtual mapping.
   The physical pages persist in RAM with their data intact, but no
   virtual address points to them.  During this window the staged data is
   not reachable through any user-mode memory query.

6. **Remap -- dark period ends** --
   `NtMapUserPhysicalPages` re-establishes the mapping, making the data
   accessible again.

7. **Write or output** --
   `NtWriteFile` writes the recovered data to the destination (modes 0, 2)
   or `BeaconOutput` sends it to the operator (mode 1).

8. **Cleanup** --
   Pages are unmapped, freed with `NtFreeUserPhysicalPages`, the virtual
   window is released, and the PFN array is zeroed and freed.  Privilege
   state is restored to its original value.

## Arguments

| # | Type   | Name    | Description |
|---|--------|---------|-------------|
| 1 | short  | mode    | `0` = stash, `1` = load, `2` = drop |
| 2 | string | path    | Source path (modes 0, 1) or destination path (mode 2) |
| 3 | string | dst     | Destination path (mode 0 only) |
| 4 | file   | data    | Binary payload from C2 (mode 2 only) |

Maximum file/payload size: 16 MiB.

## Usage

### Cobalt Strike (inline-execute)

```
# Mode 0 -- stash: file to file through dark period
inline-execute /path/to/awe_stash.x64.o 0 C:\source.bin C:\dest.bin

# Mode 1 -- load: file to beacon output
inline-execute /path/to/awe_stash.x64.o 1 C:\target.bin

# Mode 2 -- drop: C2 payload to file
inline-execute /path/to/awe_stash.x64.o 2 C:\dest.bin /local/payload.bin
```

### Sliver (coff-loader)

```
# Mode 0
awe-stash 0 C:\source.bin C:\dest.bin

# Mode 1
awe-stash 1 C:\target.bin

# Mode 2
awe-stash 2 C:\dest.bin /local/payload.bin
```

### COFFLoader (standalone)

```
COFFLoader64.exe go awe_stash.x64.o short:0 z:C:\source.bin z:C:\dest.bin
COFFLoader64.exe go awe_stash.x64.o short:1 z:C:\target.bin
COFFLoader64.exe go awe_stash.x64.o short:2 z:C:\dest.bin b:/path/to/payload
```

### cli4bofs

```
cli4bofs exec awe_stash.x64.o short:0 z:C:\source.bin z:C:\dest.bin
cli4bofs exec awe_stash.x64.o short:1 z:C:\target.bin
cli4bofs exec awe_stash.x64.o short:2 z:C:\dest.bin b:/path/to/payload
```

## Output

On success the BOF prints a one-character status code followed by the
byte count:

| Prefix | Meaning |
|--------|---------|
| `S`    | Stash complete (mode 0), bytes written to destination |
| `L`    | Load complete (mode 1), bytes sent to beacon |
| `D`    | Drop complete (mode 2), bytes written to destination |

## OPSEC Profile

### ETW-TI Kernel Events

All operations target the **current process** (handle `-1`).  No
cross-process handle or memory operations occur.

| Event | Triggered | Notes |
|-------|-----------|-------|
| `ALLOCVM_REMOTE` | No | Local allocation only |
| `WRITEVM_REMOTE` | No | No `NtWriteVirtualMemory` used |
| `PROTECTEXECVM`  | No | No executable memory; `PAGE_READWRITE` only |
| `SetContextThread` | No | No thread context manipulation |
| `QueueApcThread` | No | No APC usage |
| `MapViewRemote`  | No | No section mapping; AWE pages use a different path |

The AWE APIs (`NtAllocateUserPhysicalPages`, `NtMapUserPhysicalPages`)
do not have dedicated ETW-TI instrumentation points as of Windows 11
24H2 (build 26100).

### Minifilter IRPs

| IRP | Trigger | Context |
|-----|---------|---------|
| `IRP_MJ_CREATE` | Yes | `CreateFileW` on source and destination files |
| `IRP_MJ_READ`   | Yes | `NtReadFile` reading source file (modes 0, 1) |
| `IRP_MJ_WRITE`  | Yes | `NtWriteFile` writing destination file (modes 0, 2) |
| `IRP_MJ_CLOSE`  | Yes | Handle close on all file handles |

File I/O is fully visible to kernel minifilters.  The staging primitive
protects data **in memory** between read and write; it does not conceal
the file operations themselves.

### Kernel Callbacks

| Callback | Triggered |
|----------|-----------|
| `PsSetCreateProcessNotifyRoutine` | No |
| `PsSetCreateThreadNotifyRoutine`  | No |
| `PsSetLoadImageNotifyRoutine`     | No |
| `ObRegisterCallbacks`             | No (no cross-process handles) |

### Access Masks

| Handle | Access | Value |
|--------|--------|-------|
| Source file  | `GENERIC_READ`  | `0x80000000` |
| Destination file | `GENERIC_WRITE` | `0x40000000` |
| Process (self) | Current-process pseudo-handle | `-1` |

No process or thread handles are opened to other processes.

### Hook Evasion

- NT syscalls resolved at runtime via **Hell's Hall** (Tartarus Gate
  variant) with no hardcoded SSNs.
- Syscall instruction executed from a legitimate `syscall; ret` gadget
  inside ntdll (**indirect syscall**).
- Return addresses spoofed via trampoline to present frames consistent
  with `.pdata` unwind information.
- Module and export resolution via **PEB walk + DJB2 hash** -- zero
  plaintext API name or DLL name strings in the binary.
- No DFR symbols (`NTDLL$...`, `KERNEL32$...`) in the COFF object.
- `objcopy --strip-unneeded` applied; compiler identification sections
  removed.

### Privilege Footprint

`RtlAdjustPrivilege(SE_LOCK_MEMORY_PRIVILEGE)` is called to enable the
privilege if not already held.  This call is visible to any ETW provider
monitoring privilege adjustments.  The privilege is restored to its
original state on exit.

### Known Detection Surfaces

- **SeLockMemoryPrivilege activation** in a non-database process is
  anomalous.  Security products that log privilege adjustments will
  record this event.
- **AWE API calls** (`NtAllocateUserPhysicalPages`,
  `NtMapUserPhysicalPages`) are legitimate but rare outside SQL Server,
  large-cache applications, and hypervisors.  Behavioral analytics that
  baseline per-process API patterns may flag novel AWE usage.
- **BOF memory provenance**: the COFF runs from `MEM_PRIVATE` heap
  memory, which is flagged by memory provenance scanners (Moneta,
  Patriot, vmemscan) as unbacked executable memory.  This is a
  structural property of all BOFs and cannot be avoided.
- **File I/O patterns**: the read-then-write sequence through minifilter
  IRPs is indistinguishable from normal file copy operations.

### Sigma / Detection Rule Mapping

No public Sigma rules specifically target AWE-based staging as of
December 2026.  Related detection opportunities:

- `RtlAdjustPrivilege` with `SE_LOCK_MEMORY_PRIVILEGE` (privilege
  adjustment monitoring)
- Unusual callers of `NtAllocateUserPhysicalPages` (API call frequency
  baselines)

## Compatibility

| Component | Requirement |
|-----------|-------------|
| Architecture | x64 only |
| OS | Windows 10 1607+, Windows 11, Windows Server 2016+ |
| Privilege | SeLockMemoryPrivilege (SYSTEM token or explicit policy grant) |
| Cobalt Strike | 4.0+ (inline-execute) |
| Sliver | 1.5+ with coff-loader extension |
| COFFLoader | TrustedSec COFFLoader64 |
| cli4bofs | Supported |

## Build

Requires MinGW-w64 (x86\_64-w64-mingw32-gcc).

```
make            # Build awe_stash.x64.o
make verify     # OPSEC verification (DFR symbols, strings, CRT helpers)
make clean      # Remove build artifacts
```

## Disclaimer

This tool is provided for authorized red-team engagements and security research only. Unauthorized use against systems you do not own or have explicit written permission to test is prohibited. The author assumes no responsibility for misuse or damage caused by this software.

## License

MIT, see [LICENSE](LICENSE).
