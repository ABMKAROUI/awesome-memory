# Glossary

[Roadmap](../README.md)

| Term | Meaning |
| --- | --- |
| ASLR | Address space layout randomization |
| CTF | Capture the flag; controlled challenge environment |
| DFIR | Digital forensics and incident response |
| DKOM | Direct kernel object manipulation |
| DTB | Directory-table base used to anchor address translation |
| EPROCESS / ETHREAD | Executive kernel structures for processes/threads |
| ISF | Intermediate Symbol Format used by Volatility 3 |
| KDBG | Kernel debugger data block, useful in certain legacy analyses |
| MFT | Master File Table, an NTFS metadata structure |
| PDB | Program database symbol file; exact build identity matters |
| PE | Portable Executable format used for Windows EXE/DLL images |
| PEB / TEB | Process / Thread Environment Block, user-mode structures |
| PID / PPID | Process identifier / recorded parent process identifier |
| PPL | Protected Process Light |
| Pool scan | Searching kernel allocations for candidate structures |
| SID | Security identifier for a principal/group or related security context |
| SSDT | System Service Descriptor Table |
| VAD | Virtual address descriptor, describes an allocated/mapped virtual range |
| VBS | Virtualization-based security |
| WOW64 | Windows compatibility environment for 32-bit applications on 64-bit Windows |
| YARA | Pattern-matching rule language and scanner |

**Offset rule:** record whether an address is a virtual address, a physical address or a file-relative offset, and the layer/process to which it belongs. They are not interchangeable.
