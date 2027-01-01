# 04 — Memory acquisition and preparation

[Roadmap](../README.md) · Previous: [Processes](03-windows-processes.md) · Next: [Analysis concepts](05-process-analysis.md)

## Decide before collecting

A live acquisition is not perfectly atomic or non-invasive. The collector and its driver consume memory, change system state and may create disk/network activity. Pages can change during the acquisition (memory smear); objects recovered from different pages may never have coexisted in exactly the observed state. Prioritize urgent safety/containment needs with the incident commander, then volatile evidence. Do not reboot merely to simplify collection. Do not delay urgent capture just to find an ideal low-activity window.

| Input | Scope | Considerations |
| --- | --- | --- |
| Raw physical capture (`.raw`, `.mem`) | Readable physical ranges | Size and holes vary; missing ranges may be padded; image not necessarily all installed RAM |
| Windows crash dump (`.dmp`) | Configured subset or complete dump | Small/kernel/active/complete dump policies differ; user-mode pages may be missing |
| Process minidump/full user dump | One process, selected streams or memory | Not a physical image for general OS plugins |
| VMware memory/snapshot | Guest physical state | `.vmem` may need `.vmss`/`.vmsn` metadata depending on format |
| Hyper-V/VirtualBox saved state | Guest state in platform container | Format and version support differ; do not rename to `.raw` and assume success |
| `hiberfil.sys` | Compressed saved state | OS-specific format; fast startup may exclude interactive sessions |
| `pagefile.sys` / `swapfile.sys` | Paging-backed data | Supplement, not a complete capture; encrypted/overwritten pages may be unreadable |

## Acquisition tools

| Tool | Use | Trade-offs |
| --- | --- | --- |
| [WinPmem](https://github.com/Velocidex/WinPmem) | Windows physical-memory capture | Command syntax and supported Windows/driver signing vary by release |
| [FTK Imager](https://www.exterro.com/digital-forensics-software/ftk-imager) | GUI acquisition and imaging | Useful for manual capture; confirm version support and settings |
| [DumpIt](https://www.magnetforensics.com/resources/magnet-dumpit-for-windows/) | Windows memory capture | Check product/version, output format and privileges |
| Hypervisor snapshot tooling | Guest memory with less guest-side footprint | May pause guest, require metadata, affect VM disk chains and capture consistency |
| [ProcDump](https://learn.microsoft.com/en-us/sysinternals/downloads/procdump) | Targeted diagnostic process dump | Not a replacement for physical RAM; use only approved non-sensitive test processes |

Volatility analyzes images; it is not a general live acquisition utility. Linux LiME, macOS collectors and cloud-specific mechanisms require their own platform-specific procedures. Cloud disk snapshots generally do **not** include live guest RAM. A provider's memory acquisition capability must be checked for the service in question.

## Practical capture checklist

Before: obtain authorization, identify asset/VM and collector version, record UTC and local timezone, note OS/build, RAM size, encryption, containment state and known security restrictions. Prepare sufficient space on authorized encrypted destination media; validate trusted collector/hash and test the same configuration on a lab host. Confirm privileges and driver compatibility; do not weaken production security controls to force a capture.

During: record start/end time, operator, exact options, destination, warnings and system impact. With FTK Imager on a controlled Windows lab host, use its Capture Memory function (typically under File), select a separate destination and filename, select paging-file collection only when required and supported, then record the actual options. Consult the installed version's manual. Do not expect the capture to be pristine.

After: hash immediately, copy to restricted storage, verify each transfer, preserve collector logs and any VM companion files, and work from a verified copy. Restrict access to recovered content and apply retention rules. A hash establishes byte equality, not authenticity or completeness at acquisition time.

```powershell
Get-FileHash -Algorithm SHA256 -LiteralPath 'E:\Evidence\memory.raw'
Copy-Item -LiteralPath 'E:\Evidence\memory.raw' -Destination 'D:\Cases\Case001\memory.raw'
$a = (Get-FileHash -Algorithm SHA256 -LiteralPath 'E:\Evidence\memory.raw').Hash
$b = (Get-FileHash -Algorithm SHA256 -LiteralPath 'D:\Cases\Case001\memory.raw').Hash
if ($a -ne $b) { throw 'Evidence copy hash mismatch' }
```

```bash
sha256sum memory.raw > memory.raw.sha256
sha256sum -c memory.raw.sha256
```

Prefer SHA-256 to MD5 for integrity. If a legacy exercise supplies MD5, verify it too but compute SHA-256 for your own evidence record. Do not store the only hash next to the only copy.

## Chain of custody

Record case ID, evidence ID, source asset, authorization, operator, acquisition start/end (UTC and original zone), source format and size, tool/version/config, SHA-256, errors, storage/access controls, and each handoff (from/to, purpose, time, hash verification). Record whether an artifact was carved, reconstructed or copied. Keep outputs separate from original evidence.

## Identify and prepare the image

Use file metadata, acquisition logs and a compatible parser; on Linux `file memory.raw` may report only `data`. Start with `vol -f memory.raw windows.info` on a Windows image. This identifies kernel architecture/build-related data, not necessarily the hostname. See [setup and symbols](../volatility/01-setup.md). For old supported images, Volatility 2 `imageinfo` suggests profiles; validate the choice with additional checks. Never force an unrelated profile just to get plausible-looking rows.

Keep separate directories for original, working copy, results, recovered artifacts and logs. Never open recovered executables or documents on an everyday workstation. Use an isolated analysis VM, disable unnecessary network access, and avoid uploading dumps or sensitive fragments to public services. See [methodology](08-methodology.md).
