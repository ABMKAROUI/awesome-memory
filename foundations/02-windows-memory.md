# 02 — Understanding Windows memory

[Roadmap](../README.md) · Previous: [Introduction](01-introduction.md) · Next: [Windows processes](03-windows-processes.md)

## Physical and virtual addresses

Physical addresses identify memory locations in the machine's physical address map. Virtual addresses are the addresses used by running code. Each process has a virtual address space, with OS-managed page tables that map virtual pages to physical frames (or describe nonresident state). Different processes can use the same virtual address and refer to different physical pages; shared mappings can refer to the same frame. On x86/x64, a base page is commonly 4 KiB; large pages and architecture-specific layouts exist.

```mermaid
flowchart TD
    A[Process A virtual address] --> P[Page tables A]
    B[Process B virtual address] --> Q[Page tables B]
    P --> R[Physical frame 1]
    Q --> S[Physical frame 2]
    P --> T[Shared mapped frame]
    Q --> T
    P -. nonresident .-> U[Backing file or pagefile]
```

A memory analyzer reconstructs translation using kernel information such as a directory-table base (DTB). A virtual address is not a raw file offset; even a physical address may not equal a file offset in a container or sparse capture. Record the address type and layer whenever you save an offset.

## User and kernel space

User-mode code runs with restricted privileges; kernel-mode code can access privileged resources. Windows isolates processes using address translation and access checks. The kernel uses paged and nonpaged pools to allocate structures. Paged pool can be moved out of RAM; nonpaged pool should remain resident while allocated. A pool scanner can find residual allocation patterns, including objects no longer linked into an active list.

| Concept | Meaning | Forensic implication |
| --- | --- | --- |
| Reserve | Set aside virtual address range | No physical bytes necessarily exist |
| Commit | Promise backing for pages | Not equivalent to being present in RAM |
| Working set | Pages currently resident for a process | Only a portion of all virtual memory |
| Copy-on-write | Shared page becomes private on modification | Image-backed pages can differ from disk |
| ASLR | Randomizes mapping locations | Addresses vary between boots/processes |
| DEP/NX | Controls whether pages may execute | Executable permission is a clue, not a verdict |
| Memory compression | OS stores compressed pages in memory | Tool support and recovery may vary |

## Processes and threads

A process is a container for an address space, resources and security context. A thread is an execution unit scheduled by the OS; threads within a process share its address space but have their own stacks, registers and thread-local state. A process can have several threads and open handles to other objects. Tokens describe security identity, groups and privileges; an impersonating thread can use a different effective token.

When a program is launched, Windows creates process/thread objects, establishes an address space, maps the image and initializes user-mode structures. The loader resolves dependencies, maps DLLs and runs initialization before application code. Actual creation internals and ordering vary. A parent identifier records the selected parent at creation, not necessarily the process whose code initiated creation; a parent can exit and its PID can be reused.

## Important structures

| Structure | Context | Key evidence |
| --- | --- | --- |
| `_EPROCESS` / `_KPROCESS` | Kernel | PID, inherited parent ID, timestamps, active links, token, address translation, VAD root, short image name |
| `_ETHREAD` / `_KTHREAD` | Kernel | Thread ID, owning process, state and start-address information |
| PEB | User mode | Process parameters, image base, loader data |
| TEB | User mode per thread | Stack bounds, thread-local storage, PEB pointer |
| `_RTL_USER_PROCESS_PARAMETERS` | User mode | Command line, image path, current directory, environment |
| `_PEB_LDR_DATA` / loader entries | User mode | Module lists, bases, names and sizes |
| `_MMVAD` family | Kernel | Virtual range, allocation and protection metadata, mapped backing |
| `_TOKEN` | Kernel | User/group SIDs, privileges, integrity context |
| `_HANDLE_TABLE`, `_OBJECT_HEADER` | Kernel | Per-process handle mappings and object metadata |
| `_FILE_OBJECT` | Kernel | File name, cache/section association, device context |
| `_CMHIVE` | Kernel | Registry hive identity and access to registry layers |
| `_LDR_DATA_TABLE_ENTRY` | Kernel/user variants | Loaded image mapping metadata |

Structure offsets are build-dependent. Symbols are needed to interpret them; do not assume a fixed offset from another Windows build. `_EPROCESS.ImageFileName` is short and may truncate a name. PEB strings and loader lists can be manipulated; cross-check against kernel-backed mappings and available disk data. WOW64 processes may have both native and 32-bit structures.

## Layout of a typical process

```mermaid
flowchart TB
    E[EPROCESS in kernel] --> P[PEB in user space]
    E --> V[VAD tree]
    E --> H[Handle table]
    E --> T[ETHREAD objects]
    E --> K[Access token]
    P --> L[Loader lists and process parameters]
    V --> M[Image, mapped files, heaps, stacks, private regions]
    T --> B[TEB and per-thread stack]
```

PE images have headers and sections such as `.text` (usually code), `.data` and `.rdata`. DLLs are PE modules that supply reusable code; a DLL being mapped does not establish that any particular export ran. The stack holds call and local state, while heaps support dynamic allocations. Secrets or commands can reside anywhere, not only on the heap or stack. A VAD describes a range, not every actual page permission at capture time.

**Example:** A process called `notepad.exe` may have a normal main image and a private executable region. That region could be generated code, instrumentation or unauthorized injection. Inspect its bytes, backing and thread context, compare with the image on disk, and do not infer injection from permissions alone.

Further reading: [Microsoft virtual address spaces](https://learn.microsoft.com/en-us/windows-hardware/drivers/gettingstarted/virtual-address-spaces), [Windows memory management](https://learn.microsoft.com/en-us/windows/win32/memory/about-memory-management).

<details><summary>Field-level reference for reading plugin implementations</summary>

- `_EPROCESS.UniqueProcessId` and `InheritedFromUniqueProcessId`: identity and recorded parent; neither is globally unique across time. `ActiveProcessLinks` enables list traversal. `ImageFileName` is a bounded short name. `Peb` refers to the process's PEB; `VadRoot` provides a route to mapping metadata. Creation/exit fields describe object lifetime.
- PEB `ImageBaseAddress`, `Ldr`, and `ProcessParameters` connect the process image to loader records and launch data. `BeingDebugged` indicates a user-mode debugging flag, not evidence of malicious activity; it can be manipulated.
- `_ETHREAD.Cid` stores process/thread identifiers, while `Win32StartAddress` can point to a user-mode start routine. TEB `NtTib.StackBase` and `StackLimit` describe stack boundaries, not a complete execution history. Thread start addresses differ from the current instruction pointer.

Names and layouts can change by build. Use matching symbols and confirm the specific plugin's implementation rather than hardcoding field offsets.

</details>
