# 02 — Processes, identity, handles and modules

[Manual](README.md) · Previous: [01-setup](01-setup.md) · Next: [03-network-registry](03-network-registry.md)

Start with list/scan/tree and then pivot by observed PID. The examples use PID 4242 only as a stand-in. Full paths may be derived from user-mode structures and may be unavailable or altered. Compare time and object addresses before joining reports. See [Windows process baseline](../foundations/03-windows-processes.md).

## `windows.pslist.PsList`

**Status:** Direct; optional PID and dump. **Purpose and mechanism:** Walks the kernel active-process list to enumerate process objects.

```bash
vol -f memory.raw windows.pslist.PsList
```

**Interpret the output:** PID, PPID, short ImageFileName, object offset, thread/handle counts, session, WOW64, CreateTime, ExitTime, file output when requested. Missing or unreadable fields are not necessarily zero.

**Investigation:** Establish the active-list baseline. Do not interpret it as a complete history of processes. **CTF pivot:** Find a named process or its PID and launch time.

**Complement with:** psscan, pstree, cmdline.

## `windows.psscan.PsScan`

**Status:** Direct. **Purpose and mechanism:** Scans pools for process objects using signatures and constraints independently of the active list.

```bash
vol -f memory.raw windows.psscan.PsScan
```

**Interpret the output:** PID, PPID, name, object offset, timestamps and other process metadata. Compare offset layer before matching with pslist.

**Investigation:** Investigate historical or unlinked candidates; stale objects and false positives are normal possibilities. **CTF pivot:** Find a vanished process or historical parent.

**Complement with:** pslist, psxview, threads.

## `windows.pstree.PsTree`

**Status:** Direct. **Purpose and mechanism:** Organizes active-list process records according to recorded parent identifiers.

```bash
vol -f memory.raw windows.pstree.PsTree
```

**Interpret the output:** Indentation represents reconstructed ancestry; PID, PPID, image and time fields help validate a branch. A missing parent or incorrect apparent branch can reflect termination or reuse.

**Investigation:** Spot unusual chains such as a script interpreter following a document reader; verify timestamps and actual origin. **CTF pivot:** Identify which parent or child process is relevant to a challenge.

**Complement with:** pslist, psscan, cmdline.

## `windows.malware.psxview.PsXView`

**Status:** Conditional namespace/build. **Purpose and mechanism:** Compares several process enumeration sources; the exact views depend on release.

```bash
vol -f memory.raw windows.malware.psxview.PsXView
```

**Interpret the output (2.28.0):** The offset identifies the process object (virtual by default; `--physical-offsets` requests physical addresses). `Name`, `PID` and `Exit Time` provide context; the four Boolean columns describe discovery by each method.

| Column | What it tests | Why a negative can be normal |
| --- | --- | --- |
| `pslist` | Membership in the active-process list | A process may have exited |
| `psscan` | Discovery through process pool scanning | Allocation constraints or unreadable data can prevent a match |
| `thrdscan` | Discovery through the owning process of a scanned thread | Threads may be gone or their owner unreadable |
| `csrss` | Discovery through process handles held by `csrss.exe` | Not every process is referenced by CSRSS |

The implementation filters invalid objects and some unusual names. These four views are not identical to Volatility 2's cross-view methods, and they are not fully independent. For example, an object present only in the pool scan with an exit time is consistent with a terminated process. A discrepancy without a recorded exit time merits validation, not an automatic hidden-process verdict. Compare the object address, lifetime, threads and other evidence. Source: [PsXView implementation](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/malware/psxview.html).

**Investigation:** Investigate discrepancies and validate object consistency before claiming hiding. **CTF pivot:** Narrow a hidden-process question to candidates.

**Complement with:** pslist, psscan, threads.

## `windows.cmdline.CmdLine`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Reads command-line strings from process parameters in the PEB.

```bash
vol -f memory.raw windows.cmdline.CmdLine --pid 4242
```

**Interpret the output:** PID, process and arguments. Unreadable values can be due to missing PEB/pages. Command line is mutable and may include quoted arguments or sensitive data.

**Investigation:** Understand invocation, file paths and unusual flags; verify using file and event evidence. **CTF pivot:** Locate a script name or application argument.

**Complement with:** pstree, envars, handles, consoles.

## `windows.envars.Envars`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Reads the process environment block through user-mode parameters.

```bash
vol -f memory.raw windows.envars.Envars --pid 4242
```

**Interpret the output:** PID, process, block address, variable and value; USERPROFILE, TEMP, PATH and COMPUTERNAME give context but can be overridden.

**Investigation:** Investigate staging locations, account context and launch environment; do not treat variables as authoritative identity. **CTF pivot:** Find a user directory or host-name lead.

**Complement with:** getsids, cmdline, registry.printkey.

## `windows.getsids.GetSIDs`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Reads SIDs from process access tokens and resolves familiar identities where possible.

```bash
vol -f memory.raw windows.getsids.GetSIDs --pid 4242
```

**Interpret the output:** PID, process, SID and resolved name where available. Groups and integrity labels may appear; unknown domain SIDs need mapping.

**Investigation:** Establish account/group context and compare against session and expected service account. **CTF pivot:** Identify the account associated with a suspicious process.

**Complement with:** privileges, sessions, pslist.

## `windows.privileges.Privs`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Enumerates token privilege information.

```bash
vol -f memory.raw windows.privileges.Privs --pid 4242
```

**Interpret the output:** Privilege name, attributes and descriptions distinguish present/enabled/default state where exposed; a privilege does not prove use.

**Investigation:** Evaluate whether a process had a capability relevant to an incident; corroborate actual actions with logs. **CTF pivot:** Explain the privilege context of a process.

**Complement with:** getsids, handles.

## `windows.handles.Handles`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Walks a process handle table and resolves referenced kernel object metadata.

```bash
vol -f memory.raw windows.handles.Handles --pid 4242
```

**Interpret the output:** Object offset, handle value, type, granted access and name. Mutant means mutex; handle values are process-local; masks are object-type specific.

**Investigation:** Find open files, named synchronization objects, registry keys or references to other processes. Access does not prove activity. **CTF pivot:** Locate an interesting filename, mutex or named object.

**Complement with:** filescan, dumpfiles, getsids.

## `windows.dlllist.DllList`

**Status:** Targeted; PID optional. **Purpose and mechanism:** Walks user-mode loader records to enumerate loaded image modules.

```bash
vol -f memory.raw windows.dlllist.DllList --pid 4242
```

**Interpret the output:** Base, size, name, path and load time when available. PEB lists can omit manually mapped images or be unreadable.

**Investigation:** Investigate user-writable DLL paths, unexpected modules and versions; validate mapping and signer separately. **CTF pivot:** Find a DLL name or base in a suspect process.

**Complement with:** vadinfo, ldrmodules, verinfo.

## `windows.malware.ldrmodules.LdrModules`

**Status:** Conditional namespace; direct. **Purpose and mechanism:** Compares mapped executable images against PEB loader lists.

```bash
vol -f memory.raw windows.malware.ldrmodules.LdrModules
```

**Interpret the output:** Base, mapped path and list-membership columns such as InLoad, InInit, InMem. Main executable and transitional loading can cause normal differences.

**Investigation:** Investigate unlinked or manually mapped modules with backing and content checks. **CTF pivot:** Locate a module that is absent from a loader list.

**Complement with:** dlllist, vadinfo, malfind.

## `windows.threads.Threads`

**Status:** Conditional build; direct. **Purpose and mechanism:** Enumerates thread metadata associated with processes.

```bash
vol -f memory.raw windows.threads.Threads
```

**Interpret the output:** Process/thread IDs, times and start-address information where available. A reported start routine may be a wrapper or thunk rather than actual current execution.

**Investigation:** Correlate unusual thread addresses with VADs and modules; do not assume an address alone proves injection. **CTF pivot:** Find a thread associated with an anomalous memory region.

**Complement with:** vadinfo, suspicious_threads, pslist.

## `windows.sessions.Sessions`

**Status:** Conditional build; direct. **Purpose and mechanism:** Derives session-related process and user context.

```bash
vol -f memory.raw windows.sessions.Sessions
```

**Interpret the output:** Session identifier, process and user-related fields where recoverable. Session 0 is not the same as all privileged activity.

**Investigation:** Separate service activity from interactive and remote-session candidates. **CTF pivot:** Identify which session was associated with a process.

**Complement with:** getsids, pslist, envars.

## `windows.consoles.Consoles`

**Status:** Conditional build and symbols. **Purpose and mechanism:** Recovers console-related structures and buffers where supported.

```bash
vol -f memory.raw windows.consoles.Consoles
```

**Interpret the output:** Console host, attached processes, history and screen-buffer fields can vary. Sensitive data may be present; record only relevant excerpts.

**Investigation:** Correlate console artifacts with launch command lines and logs; absence is common on unsupported builds. **CTF pivot:** Recover a benign typed command or console text in a lab.

**Complement with:** cmdscan, cmdline.

## `windows.cmdscan.CmdScan`

**Status:** Conditional build and symbols. **Purpose and mechanism:** Searches supported console command-history structures.

```bash
vol -f memory.raw windows.cmdscan.CmdScan
```

**Interpret the output:** History entries and console/process context when recoverable. History is not proof a command completed.

**Investigation:** Review sequence of commands without assuming all entries are chronological or executed. **CTF pivot:** Find a command entered after the shell launched.

**Complement with:** consoles, cmdline.

## Focused workflow

```bash
vol -f memory.raw -r csv windows.pslist > active.csv
vol -f memory.raw -r csv windows.psscan > scanned.csv
vol -f memory.raw windows.cmdline --pid 4242
vol -f memory.raw windows.handles --pid 4242
vol -f memory.raw windows.dlllist --pid 4242
```

Compare object identity, not just process name. If you need an executable, use the [file/recovery manual](05-files.md). The [volx companion](../tools/volx.md) is useful for full process inventories, not arbitrary per-plugin PID filters.

[Versioned Windows plugin index](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.html) · [Malware plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.malware.html) · [Registry plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.registry.html)
