# 03 — Network, registry and persistence

[Manual](README.md) · Previous: [02-processes](02-processes.md) · Next: [04-memory](04-memory.md)

See [artifact theory](../foundations/06-artifacts.md) for network semantics, hive paths and caveats. Registry key examples are relative to hive roots; resolve the correct control set and hive owner first.

## `windows.netscan.NetScan`

**Status:** Conditional Windows network symbols/build. **Purpose and mechanism:** Scans pools for TCP and UDP objects, including remnants not necessarily active.

```bash
vol -f memory.raw windows.netscan.NetScan
```

**Interpret the output:** Protocol, local and foreign addresses/ports, state, PID, owner, creation time and object offset when available. UDP generally lacks a TCP state; wildcard bindings are normal.

**Investigation:** Tie an endpoint to the correct process lifetime and independent network telemetry; scan artifacts can be stale. **CTF pivot:** Find a remote address/port or owning PID.

**Complement with:** netstat, pslist, cmdline.

## `windows.netstat.NetStat`

**Status:** Conditional build. **Purpose and mechanism:** Walks supported network tracking structures rather than scanning all pools.

```bash
vol -f memory.raw windows.netstat.NetStat
```

**Interpret the output:** Endpoint and owner fields similar to netscan; indexed objects may differ from residual pool objects.

**Investigation:** Cross-check active network views; do not assume the plugin supports every Windows build. **CTF pivot:** Validate an endpoint seen in netscan.

**Complement with:** netscan, psscan.

## `windows.registry.hivelist.HiveList`

**Status:** Direct; optional filter/dump. **Purpose and mechanism:** Enumerates loaded registry hives from kernel-maintained structures.

```bash
vol -f memory.raw windows.registry.hivelist.HiveList
```

**Interpret the output:** Virtual hive offset, path/name and file output status when dumping. Identify SOFTWARE, SYSTEM or user hive and keep the virtual offset.

**Investigation:** Find configuration sources and select the correct hive before querying. **CTF pivot:** Identify a user profile or hive path.

**Complement with:** hivescan, printkey.

## `windows.registry.hivescan.HiveScan`

**Status:** Direct. **Purpose and mechanism:** Scans memory for registry hive structures.

```bash
vol -f memory.raw windows.registry.hivescan.HiveScan
```

**Interpret the output:** Hive object offset and any identifying metadata exposed; a scanned candidate may be stale or unreadable.

**Investigation:** Find hive candidates outside the linked list, then validate usability. **CTF pivot:** Find a missing hive candidate.

**Complement with:** hivelist, printkey.

## `windows.registry.printkey.PrintKey`

**Status:** Targeted; key/offset optional. **Purpose and mechanism:** Traverses registry cells to recover a requested key, subkeys and values.

```bash
vol -f memory.raw windows.registry.printkey.PrintKey --key 'Microsoft\Windows\CurrentVersion\Run'
```

**Interpret the output:** Hive offset, key path, type, value name/data, last-write time and volatility status if available. Key time is not per-value time.

**Investigation:** Investigate startup or configuration. Use --offset with a discovered virtual hive address to disambiguate; --recurse can be very verbose. **CTF pivot:** Find a startup entry or configuration value.

**Complement with:** hivelist, svcscan, scheduled_tasks.

## `windows.registry.userassist.UserAssist`

**Status:** Conditional supported hive/layout. **Purpose and mechanism:** Decodes Explorer UserAssist values from user hives.

```bash
vol -f memory.raw windows.registry.userassist.UserAssist
```

**Interpret the output:** Hive, value/name, Count, Focus Count, Time Focused and Last Updated where format supports them. Count is not duration.

**Investigation:** Build user activity leads; corroborate with process, event or disk artifacts. **CTF pivot:** Find evidence of application launch or focus in a lab.

**Complement with:** printkey, sessions, timeliner.

## `windows.svcscan.SvcScan`

**Status:** Conditional service structures. **Purpose and mechanism:** Scans for Windows service records.

```bash
vol -f memory.raw windows.svcscan.SvcScan
```

**Interpret the output:** Service name/display name, PID, start mode, state, type and binary path where available. Service PID can be shared by multiple services.

**Investigation:** Compare against SYSTEM Services configuration and svchost groups; stopped services and remnants may appear. **CTF pivot:** Identify a suspicious service or associated executable path.

**Complement with:** printkey, pslist, dlllist.

## `windows.registry.scheduled_tasks.ScheduledTasks`

**Status:** Conditional version/hive layout. **Purpose and mechanism:** Parses supported TaskCache registry structures.

```bash
vol -f memory.raw windows.registry.scheduled_tasks.ScheduledTasks
```

**Interpret the output:** Task name/path, action and trigger information, principal and times where available; fields vary with recovery.

**Investigation:** Investigate task persistence; compare task XML and Task Scheduler logs rather than treating a definition as proof of execution. **CTF pivot:** Locate a scheduled task name or action.

**Complement with:** printkey, cmdline, svcscan.

## `windows.shimcachemem.ShimcacheMem`

**Status:** Conditional OS layout. **Purpose and mechanism:** Examines application compatibility cache structures in memory.

```bash
vol -f memory.raw windows.shimcachemem.ShimcacheMem
```

**Interpret the output:** File path, cache ordering and timestamps if available. The timestamp may describe file modification rather than execution.

**Investigation:** Develop file presence or compatibility-activity leads and corroborate execution separately. **CTF pivot:** Find a historical executable path.

**Complement with:** filescan, amcache, timeliner.

## `windows.registry.amcache.Amcache`

**Status:** Conditional loaded hive/build. **Purpose and mechanism:** Parses supported Amcache inventory records.

```bash
vol -f memory.raw windows.registry.amcache.Amcache
```

**Interpret the output:** Entry type, file/program/driver information, paths, publisher or hashes and timestamps when present.

**Investigation:** Build software inventory and provenance hypotheses; not every Amcache entry proves execution. **CTF pivot:** Identify a program or path from inventory data.

**Complement with:** shimcachemem, filescan, timeliner.

## Resolve specific registry paths

```bash
vol -f memory.raw windows.registry.hivelist
vol -f memory.raw windows.registry.printkey --key 'Select'
vol -f memory.raw windows.registry.printkey --key 'ControlSet001\Services'
vol -f memory.raw windows.registry.printkey --key 'Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles' --recurse
```

`ControlSet001` is illustrative: use `Select\Current` to identify the active set. In a selected hive use `--offset` followed by its actual virtual offset. For user Run keys use `Software\Microsoft\Windows\CurrentVersion\Run`. Recover hives only as authorized and hash them:

```bash
mkdir -p hives
vol -f memory.raw -o hives windows.registry.hivelist --dump
```

Use a compatible offline registry parser for deeper work. Authentication-related registry parsers exist in the framework; this guide emphasizes identity and exposure investigation rather than recovering reusable secrets. Sensitive outputs require separate access controls.

[Versioned Windows plugin index](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.html) · [Malware plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.malware.html) · [Registry plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.registry.html)
