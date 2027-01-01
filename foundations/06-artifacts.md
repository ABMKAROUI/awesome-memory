# 06 — Network, registry, authentication and user activity

[Roadmap](../README.md) · Previous: [Process analysis](05-process-analysis.md) · Next: [Recovery](07-recovery.md)

## Network artifacts

Windows network objects may hold protocol, local/remote endpoint, state, owner and creation time. TCP connections and listeners differ from UDP endpoints; a listener has no established remote peer. `0.0.0.0` or `::` denotes wildcard binding, not an attacker address. Loopback traffic stays local. Pool scanning can find remnants of closed connections; an active table walk may miss those but better reflects indexed state. Neither is a packet capture. A remote port is not automatically evidence of a particular application protocol or traffic direction.

Correlate owner PID with process creation/exit time and object identity, then inspect command line, token and executable/module paths. Check DNS, firewall, proxy or PCAP evidence if available. Threat-intelligence reputation is time-dependent; CDN/cloud/shared IPs can host unrelated services. Search a public indicator only when disclosure is authorized; do not upload raw dumps. Record lookup time, source, confidence and whether the indicator was shared infrastructure.

### Common investigative scenarios

| Lead | Correlate | Avoid overclaiming |
| --- | --- | --- |
| Suspected command-and-control | Repeated remote endpoint, process context, configuration strings, network logs | One IP hit is not a confirmed beacon |
| RDP / remote admin | Remote session IDs, logon events, service context, network endpoints | Port 3389 alone does not prove an interactive logon |
| WMI / WinRM / SMB | Provider or service process children, service/task state, event logs | Legitimate administration uses the same mechanisms |
| WebDAV / UNC paths | Command-line remote path, WebClient/service activity, HTTP/SMB telemetry | WebDAV is HTTP-based; a UNC path alone does not distinguish WebDAV from SMB |
| Legitimate remote-control product | Installed service, signer, user, authorization and connection timing | A valid binary can be abused; product presence alone is not compromise |
| Archive staging | Command-line references, archive file objects, cache, transfer telemetry | Compression does not establish exfiltration |

## Registry in memory

The registry is a hierarchical configuration store. Hives contain keys, values, types and key last-write times. `HKLM` and `HKCU` are logical views; memory plugins expose individual hive roots. `HKCU` corresponds to a user's loaded `NTUSER.DAT`; `UsrClass.dat` provides additional per-user class/shell data. Identify the hive and its owner before interpreting a value. A memory-resident hive can include changes not yet flushed to disk or missing pages.

| Hive | Relative path / artifact | Why examine it |
| --- | --- | --- |
| SYSTEM | `Select` | Resolve active `ControlSet00x`; `CurrentControlSet` is a live alias |
| SYSTEM | `ControlSet001\Services` (replace control set as needed) | Service ImagePath, Start, Type, ObjectName, Parameters\ServiceDll |
| SYSTEM | `ControlSet001\Control\Lsa` | Authentication package/configuration context |
| SOFTWARE | `Microsoft\Windows\CurrentVersion\Run` and `RunOnce` | Machine-wide logon startup candidates |
| NTUSER.DAT | `Software\Microsoft\Windows\CurrentVersion\Run` and `RunOnce` | User-specific startup entries |
| SOFTWARE | `Microsoft\Windows NT\CurrentVersion\Winlogon` | Shell and Userinit configuration |
| SOFTWARE | `Microsoft\Windows NT\CurrentVersion\Schedule\TaskCache` | Scheduled-task references; corroborate task files/events |
| SOFTWARE | `Microsoft\Windows NT\CurrentVersion\NetworkList\Profiles` | ProfileName, description, category and dates; not necessarily current network |
| SOFTWARE | `Microsoft\Windows NT\CurrentVersion\NetworkList\Signatures\Unmanaged` and `Managed` | Correlate signature ProfileGuid, gateway MAC and network context |
| NTUSER.DAT | `Software\Microsoft\Windows\CurrentVersion\Explorer\UserAssist` | Explorer-mediated usage indicators |

NetworkList dates may be encoded as binary SYSTEMTIME data; interpret with a suitable parser and note time basis. UserAssist values commonly have ROT13 names, version-dependent counts and focus statistics. Count is not minutes, and focus time is not total runtime or proof of human interaction. A key's last-write time describes the key, not a precise per-value modification time. Run keys describe configuration; verify whether the corresponding process actually executed. Shimcache and Amcache indicate application/file inventory or compatibility activity; their ability to establish execution depends on version and context.

## Authentication and credential-related evidence

LSASS handles security policy, authentication sessions and token-related functions. SAM stores local account information, SECURITY holds policy and secrets, SYSTEM contains configuration needed by certain parsers. Domain authentication, cached logons, local account verifiers and live authentication material are distinct artifact categories. Credential Guard, protected-process policies and build configuration affect visibility; absence of sensitive material is not evidence that no account authenticated.

For defensive investigation, prioritize user/session context, unusual access to authentication processes, loaded authentication modules, logon events and account changes. Credential-related artifacts are exceptionally sensitive: restrict access, avoid copying secrets into reports or CTF write-ups, and follow incident response procedures for rotation when exposure is confirmed. A credential-theft tool name or command-line string is an investigative lead; validate actual execution and access using independent telemetry. See [identity plugins](../volatility/02-processes.md).

## Applications and file activity

- Outlook: a process and cached OST/PST names may indicate mail activity. Recover available file data, then use an offline compatible parser such as libpff/pffexport. A partial mail header or HTML fragment may be from quoted or cached content, not proof of delivery or a click. Correlate with mail gateway records and attachments.
- Browsers: recover cached history database and sidecar data if present, parse copies with a suitable SQLite/history tool, and compare URL strings with downloads and process lineage. The legacy Volatility 2 `iehistory` plugin targets Internet Explorer Index.dat, not modern Chromium/Firefox. Do not assume core Volatility 3 has Chrome/Firefox history plugins.
- Office: document and template filenames in handles or cache may tie a process to a suspected attachment. A macro-enabled extension does not establish execution. Examine recovered document metadata and independent execution evidence in isolation.
- Console activity: command line describes launch arguments, whereas command-history/console-buffer artifacts may show commands typed later. Build-dependent recovery is incomplete and does not guarantee commands succeeded. Clipboard content is also transient and sensitive.
- Temporary directories: names in AppData, Downloads or Temp can suggest staging; normal installers use these locations too. Resolve the actual file and correlate timestamps, signer, process and network activity.

See [network and registry manual](../volatility/03-network-registry.md), [file recovery](07-recovery.md), and [timeline methods](../volatility/06-kernel-timeline.md).
