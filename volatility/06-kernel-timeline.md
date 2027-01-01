# 06 — Kernel objects and timelines

[Manual](README.md) · Previous: [05-files](05-files.md) · Next: [legacy](legacy.md)

Kernel module and driver views are complementary. The module list does not by itself prove a driver is trusted, and a scanned driver object is not necessarily a currently loaded module. See [kernel analysis](../foundations/05-process-analysis.md).

## `windows.modules.Modules`

**Status:** Direct. **Purpose and mechanism:** Walks the kernel loaded-module list.

```bash
vol -f memory.raw windows.modules.Modules
```

**Interpret the output:** Module offset, base, size, name/path and file-output status if present. Ranges identify expected code ownership.

**Investigation:** Inventory loaded kernel images and compare against a comparable host and trusted driver metadata. **CTF pivot:** Find the base or name of a kernel module.

**Complement with:** modscan, driverscan, callbacks.

## `windows.modscan.ModScan`

**Status:** Direct. **Purpose and mechanism:** Scans for kernel module records rather than relying solely on loaded links.

```bash
vol -f memory.raw windows.modscan.ModScan
```

**Interpret the output:** Object offset, module base/size, path/name. Scanned records can be historical or damaged.

**Investigation:** Investigate module list discrepancies before concluding a hidden driver. **CTF pivot:** Find a kernel module absent from the active list.

**Complement with:** modules, unloadedmodules.

## `windows.driverscan.DriverScan`

**Status:** Direct. **Purpose and mechanism:** Scans for DRIVER_OBJECT allocations.

```bash
vol -f memory.raw windows.driverscan.DriverScan
```

**Interpret the output:** Object offset, name, driver start/size and service-related fields where available. Driver object is distinct from a PE module.

**Investigation:** Correlate drivers with mapped ranges and service configuration. **CTF pivot:** Locate a driver object or name.

**Complement with:** modules, driverirp, svcscan.

## `windows.driverirp.DriverIrp`

**Status:** Conditional build. **Purpose and mechanism:** Enumerates driver dispatch routines and attempts address/module association.

```bash
vol -f memory.raw windows.driverirp.DriverIrp
```

**Interpret the output:** Driver name/object, IRP major-function index/name and target address/module/symbol. Legitimate drivers can share routines.

**Investigation:** Investigate dispatch targets outside expected mappings and verify against trusted modules. **CTF pivot:** Identify a driver associated with unusual dispatch addresses.

**Complement with:** driverscan, modules, callbacks.

## `windows.callbacks.Callbacks`

**Status:** Conditional build. **Purpose and mechanism:** Enumerates supported kernel callback registrations.

```bash
vol -f memory.raw windows.callbacks.Callbacks
```

**Interpret the output:** Callback type, address, module/symbol and detail where available. Missing symbols do not establish an unknown driver.

**Investigation:** Investigate unusual registration targets with module ranges and driver provenance. **CTF pivot:** Identify callback owner or address.

**Complement with:** modules, modscan, driverscan.

## `windows.ssdt.SSDT`

**Status:** Direct; symbols needed. **Purpose and mechanism:** Enumerates system service table entries and resolves target ownership.

```bash
vol -f memory.raw windows.ssdt.SSDT
```

**Interpret the output:** Index, address, module and symbol where available. Expected targets vary by build; this is not an automatic hook verdict.

**Investigation:** Compare service addresses with legitimate mappings and known-good references. **CTF pivot:** Identify a service entry or module.

**Complement with:** modules, modscan.

## `windows.unloadedmodules.UnloadedModules`

**Status:** Conditional build. **Purpose and mechanism:** Reads supported unloaded-driver/module bookkeeping.

```bash
vol -f memory.raw windows.unloadedmodules.UnloadedModules
```

**Interpret the output:** Name, start/end and unload time when recoverable; limited history and overwritten records.

**Investigation:** Establish historical driver presence and correlate service/log events. **CTF pivot:** Locate a driver no longer loaded.

**Complement with:** modules, modscan, driverscan.

## `timeliner.Timeliner`

**Status:** Conditional plugin support; direct. **Purpose and mechanism:** Runs timeline-capable plugins and aggregates their timestamped records.

```bash
vol -f memory.raw timeliner.Timeliner
```

**Interpret the output:** Plugin, description and created/modified/accessed/changed or equivalent time columns depending on implementation. Null times are not events.

**Investigation:** Build a first-pass timeline and verify each pivotal event with its native plugin and source semantics. **CTF pivot:** Order challenge-relevant events across artifacts.

**Complement with:** pslist, netscan, mftscan, userassist.

## Build a defensible timeline

```bash
vol -f memory.raw -r csv timeliner.Timeliner > timeline.csv
```

This may run many supported timeline plugins and take significant time. Local help lists available filters and output options. Save source plugin reports separately. Sort by normalized UTC without replacing missing timestamps with zero. Distinguish process creation, connection creation, key last-write and file timestamps. Corroborate with external Windows event logs, EDR or disk timelines when available. See [methodology](../foundations/08-methodology.md).

Advanced optional plugins in the versioned index include `windows.malware.drivermodule`, `windows.malware.svcdiff`, `windows.malware.direct_system_calls` and `windows.malware.indirect_system_calls`; their heuristics and dependencies differ. Consult local help and source before use. Vol2 `apihooks` and `idt` are not blanket equivalents of core Vol3 plugins.

[Versioned Windows plugin index](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.html) · [Malware plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.malware.html) · [Registry plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.registry.html)
