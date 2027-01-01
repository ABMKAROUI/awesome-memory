# 05 — Cached files, MFT and strings

[Manual](README.md) · Previous: [04-memory](04-memory.md) · Next: [06-kernel-timeline](06-kernel-timeline.md)

Prefer structured recovery before carving. Offsets have types: `filescan` in this release reports the file-object offset from the scanned object layer, normally a virtual object address. A file object is not the start of file contents. Inspect headers/help and layer metadata before using an address.

## `windows.filescan.FileScan`

**Status:** Direct. **Purpose and mechanism:** Scans for file objects in memory.

```bash
vol -f memory.raw windows.filescan.FileScan
```

**Interpret the output:** Object offset and file name/path; multiple objects can reference the same file. A recovered name is not the file content.

**Investigation:** Locate document, browser DB, archive or executable cache candidates. **CTF pivot:** Find the offset of a file named in a question.

**Complement with:** handles, dumpfiles, mftscan.

## `windows.dumpfiles.DumpFiles`

**Status:** Targeted address; create output directory first. **Purpose and mechanism:** Reads a specified file object and attempts to reconstruct cached file streams. The illustrative virtual object address must be replaced.

```bash
vol -f memory.raw -o recovered windows.dumpfiles.DumpFiles --virtaddr 0xffff800012345000
```

**Interpret the output:** Cache type, file object, file name and output file/status. DataSectionObject, ImageSectionObject and SharedCacheMap may produce different files.

**Investigation:** Recover needed bytes and validate completeness; if using a physical object address use --physaddr instead, not a guessed conversion. **CTF pivot:** Recover a document or challenge file from a discovered file object.

**Complement with:** filescan, handles, external carving.

## `windows.mftscan.MFTScan`

**Status:** Conditional; compatible YARA backend and supported memory layer required (see [setup](01-setup.md)). No user-supplied YARA rule is needed. **Purpose and mechanism:** Scans the underlying physical-memory layer for NTFS record signatures and interprets recoverable attributes.

```bash
vol -f memory.raw windows.mftscan.MFTScan
```

**Interpret the output (2.28.0):**

| Fields | Interpretation |
| --- | --- |
| `Offset` | Address of the parsed attribute data structure in the scanned memory layer, not the start of the MFT record or a disk offset |
| `Record Type`, `Record Number` | Record signature and NTFS record number; numbers may be reused and are volume-specific |
| `Link Count`, `MFT Type` | Recorded hard-link count and record flags, such as file/directory and in-use state |
| `Permissions` | Parsed filename attribute flags, not the object's ACL |
| `Attribute Type` | Distinguishes `STANDARD_INFORMATION` from `FILE_NAME` |
| `Created`, `Modified`, `Updated`, `Accessed` | Attribute-specific times; `Updated` is the metadata-change time |
| `Filename` | Name from a filename attribute; not necessarily a complete path |

A single record may produce several rows at different offsets. Compare attribute types before interpreting timestamp differences, and corroborate record identity using disk evidence where available.

**Investigation:** Build file-history leads from cached records and correlate disk evidence. **CTF pivot:** Find file names and metadata timestamps even if contents are unavailable.

**Complement with:** filescan, timeliner, ResidentData.

## `windows.mftscan.ResidentData`

**Status:** Conditional; compatible YARA backend required through MFTScan. No separate rule file is needed. **Purpose and mechanism:** Parses recoverable resident data in MFT records.

```bash
vol -f memory.raw windows.mftscan.ResidentData
```

**Interpret the output:** `Offset` points to the parsed data attribute structure, not the record start. `Record Type` is the signature, `Record Number` the containing record number, `MFT Type` the attribute type in this plugin, `Filename` the recovered name, and `Hexdump` renders available resident bytes. This release selects the first resident data attribute per record; missing or partial data is possible.

**Investigation:** Recover small inline data fragments; verify record association and validate bytes. **CTF pivot:** Find a small text fragment in a cached record.

**Complement with:** MFTScan, ADS, dumpfiles.

## `windows.mftscan.ADS`

**Status:** Conditional; compatible YARA backend required through MFTScan. No separate rule file is needed. **Purpose and mechanism:** Examines available named alternate data streams in scanned records, with content recovery limited to available resident bytes.

```bash
vol -f memory.raw windows.mftscan.ADS
```

**Interpret the output:** The offset again refers to the parsed data attribute structure. `Record Type`, `Record Number`, `MFT Type` and `Filename` describe the containing record and attribute; `ADS Filename` identifies the named stream and `Hexdump` renders recoverable content. A stream name can survive without its bytes. Missing nonresident data is expected. See [MFTScan, ResidentData and ADS source](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/mftscan.html) for the exact column definitions.

**Investigation:** Investigate hidden or alternate streams and corroborate disk evidence. **CTF pivot:** Identify a named stream or its recoverable content.

**Complement with:** MFTScan, ResidentData.

## `windows.strings.Strings`

**Status:** External preprocessing required. **Purpose and mechanism:** Maps externally generated offset-prefixed strings to memory mappings/processes.

```bash
vol -f memory.raw windows.strings.Strings --strings-file strings-ascii.txt
```

**Interpret the output (2.28.0):** `String` contains parsed text, `Physical Address` is the supplied decimal input offset displayed in hexadecimal, and `Result` contains matching kernel/process mapping references. The plugin looks up the page containing the string's starting address (4 KiB granularity). Shared pages can appear in several address spaces. This is a mapping lead, not proof that a process created or used the string; the displayed mapping address is not necessarily the exact virtual address of the string. `FREE MEMORY` means no mapping was found in the constructed reverse map, not that the OS has proven the page is free. PID filters, missing pages and unsupported mappings affect the result. Verify using the process layer or other evidence. Source: [Strings implementation](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/strings.html).

**Investigation:** Associate an interesting string with process context rather than assuming the first occurrence is definitive. **CTF pivot:** Find which process may contain a marker.

**Complement with:** memmap, vadyarascan, external strings.

## End-to-end recovery

```bash
mkdir -p recovered
vol -f memory.raw windows.filescan > filescan.txt
# Replace the example address with a verified virtual FILE_OBJECT address.
vol -f memory.raw -o recovered windows.dumpfiles --virtaddr 0xffff800012345000
# Or recover cached file objects associated with an observed process:
vol -f memory.raw -o recovered windows.dumpfiles --pid 4242
# Reconstruct the main executable image, not all process memory:
vol -f memory.raw -o recovered windows.pslist --pid 4242 --dump
```

`dumpfiles` also supports physical-object addressing with `--physaddr` where appropriate. Do not pass a VAD base or arbitrary file offset. Read [DumpFiles implementation](https://volatility3.readthedocs.io/en/v2.28.0/_modules/volatility3/plugins/windows/dumpfiles.html). A recovered executable's signature/hash may differ from the original file; validate separately. Keep distinct cache variants and hash each.

## Strings preprocessing (GNU binutils; raw linear image)

```bash
strings -a -t d memory.raw > strings-ascii.txt
strings -a -t d -e l memory.raw > strings-utf16le.txt
vol -f memory.raw windows.strings --strings-file strings-ascii.txt
vol -f memory.raw windows.strings --strings-file strings-utf16le.txt
```

Decimal offsets are expected by this parser. A raw file's offsets must correspond to the physical layer for accurate attribution; container images may need conversion or layer-aware processing. Treat strings from process dumps differently and retain the memmap output. For browser/mail databases use external format-aware tools, not imaginary native plugins. See [carving](../foundations/07-recovery.md).

[Versioned Windows plugin index](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.html) · [Malware plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.malware.html) · [Registry plugins](https://volatility3.readthedocs.io/en/v2.28.0/volatility3.plugins.windows.registry.html)
