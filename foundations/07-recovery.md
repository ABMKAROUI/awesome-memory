# 07 — Recovering files and carving memory

[Roadmap](../README.md) · Previous: [Artifacts](06-artifacts.md) · Next: [Methodology](08-methodology.md)

## Start with structured evidence

Windows may retain `_FILE_OBJECT` metadata and cache/section data after a file is closed. `filescan` finds file objects; `dumpfiles` tries to reconstruct cached content. It may recover different streams (data section, image section, shared cache map), each with missing bytes. Preserve all relevant variants and record source object address, cache type, resulting size and hash. Duplicate filenames or objects are normal, not proof of multiple executions. A discovered path is not a guarantee that contents survive.

A process executable dump reconstructs a PE from mappings, whereas a process memory dump recovers mapped readable pages and may contain unrelated data. A VAD dump targets a range. These are not interchangeable. Reconstructed files can include zero-filled holes, relocations or altered sections; a hash mismatch with an original disk binary is expected in some cases.

## MFT artifacts

NTFS records file metadata in the Master File Table. A record may include `$STANDARD_INFORMATION`, `$FILE_NAME`, and `$DATA` attributes. Small resident data can live within the record; nonresident data uses allocation references and needs the corresponding disk/cache content. Timestamps in both attributes have distinct update semantics; a mismatch may suggest normal filesystem behavior or tampering. Record sequence number, filename and timestamps when available. Memory scans can yield partial/stale records; they do not reconstruct the entire filesystem or prove deletion. See `mftscan` in [file plugins](../volatility/05-files.md); Volatility 2 `mftparser` is not identical.

## When to carve

Carving recovers content by byte signatures or format structure when reliable allocation metadata is absent. A physical memory dump is not a disk image; adjacent physical pages may belong to unrelated processes, and a file's virtual pages may be physically noncontiguous. Prefer a targeted mapped-region or cache dump before blind scanning.

```mermaid
flowchart TD
    A[Need a file or fragment] --> B{File object or mapped range available?}
    B -->|Yes| C[Structured extraction]
    B -->|No| D[Scan selected memory bytes]
    C --> E{Content complete enough?}
    E -->|No| D
    E -->|Yes| F[Validate and hash]
    D --> G[Carve candidate ranges]
    G --> F
    F --> H[Record provenance and gaps]
```

| Tool | Best fit | Important limitations |
| --- | --- | --- |
| Foremost | Header/footer and supported format carving | Configuration and max size affect results; poor fragmentation recovery |
| Scalpel | Configurable two-pass signature carving | Enable desired types in config; no dependable general fragmentation recovery |
| binwalk | Signature/entropy discovery in binary blobs | Signature hit not necessarily a boundary; options differ between v2/v3; automatic extraction can invoke parsers |
| PhotoRec | Format-aware recovery, especially disk media | File names and filesystem times generally lost; memory layout can reduce success |
| Hex editor + `dd` | Exact known byte range | Requires known offsets/length and correct source layer |
| The Sleuth Kit / Autopsy | Separate NTFS/disk evidence with usable metadata | Not a filesystem parser for a RAM image |

Example on a copy in an isolated Linux analysis VM; install trusted tools separately. Choose unused output directories.

```bash
foremost -t jpg,png,pdf -i region.bin -o carved-foremost
scalpel region.bin -c ./scalpel.conf -o carved-scalpel
binwalk region.bin
# Interactive PhotoRec: choose the input image and separate output destination.
photorec region.bin
```

Check installed help before using extraction/recursive options. Restrict type selection to the question to reduce false hits. Do not automatically execute embedded content. PhotoRec is primarily disk-oriented and may reject certain arbitrary blobs; use a suitable targeted carver instead.

### Manual carving example

Suppose a hex editor shows a candidate starting at decimal offset 4096 and the first byte **after** the format's confirmed end at 8192 in `region.bin`. The length is 4096 bytes. This is an illustrative byte range, not an assertion about a real file.

```bash
dd if=region.bin of=candidate.bin bs=1 skip=4096 count=4096
file candidate.bin
sha256sum candidate.bin
exiftool candidate.bin
```

Use byte offsets, not a virtual address or file-object pointer. PNG ends with an IEND chunk (including CRC), JPEG often uses FF D9, PDF may contain multiple EOF markers, ZIP requires structure-aware boundary handling. Magic bytes alone are not sufficient; validate with an offline parser appropriate to the format, and treat metadata as possibly forged. If the file is fragmented, do not silently concatenate unrelated ranges.

<details><summary>When you also have a disk image</summary>

Use The Sleuth Kit before blind carving. For example, `mmls disk.img` identifies partition offsets in sectors; replace the illustrative `2048` with the actual start, and `42` with the actual metadata address.

```bash
fsstat -o 2048 disk.img
fls -o 2048 -r -d disk.img
istat -o 2048 disk.img 42
icat -o 2048 disk.img 42 > recovered.bin
blkls -o 2048 disk.img > unallocated.raw
foremost -i unallocated.raw -o carved-disk
```

`blkcat` extracts identified data units; `tsk_recover` recovers accessible files in bulk; `fls -m` with `mactime` can produce a filesystem timeline. Preserve sector size and offset mapping: concatenated unallocated blocks have a different coordinate space from the disk. Slack, unallocated blocks and deleted-but-referenced files are distinct. These commands are for disk evidence, not RAM.

</details>

## Validate the result

Record original image hash, source layer and offset/range, extraction command/version, output hash, parsing results and known gaps. Compare contested artifacts using independent methods when possible. A recovered fragment can answer a CTF question without being a complete evidentiary file. Do not report recovered content as authentic just because it opens.

References: [The Sleuth Kit](https://www.sleuthkit.org/sleuthkit/), [PhotoRec](https://www.cgsecurity.org/wiki/PhotoRec), [binwalk](https://github.com/ReFirmLabs/binwalk), [Foremost](https://foremost.sourceforge.net/).
