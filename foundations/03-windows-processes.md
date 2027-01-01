# 03 — Core Windows processes and genealogy

[Roadmap](../README.md) · Previous: [Windows memory](02-windows-memory.md) · Next: [Acquisition](04-acquisition.md)

Know normal before labeling evil. These patterns describe typical modern Windows 10/11 desktop systems; servers, older versions, custom shells, remote sessions, security products and configuration changes can legitimately differ. `%SystemRoot%` is often `C:\Windows` but not universally. `System32` and, for certain 32-bit programs, `SysWOW64` are common legitimate directories; verify the actual file and architecture rather than applying one path rule to everything.

## Process genealogy

Solid arrows show common creation relationships; dashed arrows show conditional or implementation-dependent relationships. Per-session `smss.exe` instances normally exit; `userinit.exe` also exits after initialization. Idle is a scheduler pseudo-process, not a normal creator of System. The diagram groups by context, not by privilege inheritance; arrows do not establish causality in a particular image.

```mermaid
flowchart TD
    subgraph Boot[Kernel and boot]
        IDLE[System Idle Process PID 0]
        SYS[System PID 4]
        SMSS[smss.exe master]
        S0[smss.exe temporary session 0]
        SN[smss.exe temporary session N]
        SYS --> SMSS
        SMSS --> S0
        SMSS --> SN
    end
    subgraph Services[Session 0 and services]
        C0[csrss.exe session 0]
        WI[wininit.exe]
        SCM[services.exe]
        LSA[lsass.exe]
        ISO[LSAIso.exe]
        SV[svchost.exe groups or services]
        SP[spoolsv.exe]
        SI[SearchIndexer.exe]
        MP[MsMpEng.exe]
        WMI[WmiPrvSE.exe]
        DH[dllhost.exe]
        WI --> SCM
        WI --> LSA
        WI -.-> ISO
        SCM --> SV
        SCM -.-> SP
        SCM -.-> SI
        SCM -.-> MP
        SV -.-> WMI
        SV -.-> DH
    end
    subgraph Session[Interactive session N]
        CN[csrss.exe session N]
        WL[winlogon.exe]
        LU[LogonUI.exe]
        UI[userinit.exe temporary]
        EX[explorer.exe]
        AP[User applications]
        DW[dwm.exe]
        FD[fontdrvhost.exe]
        RB[RuntimeBroker.exe]
        TH[taskhostw.exe]
        SH[ShellExperienceHost.exe and StartMenuExperienceHost.exe]
        WL -.-> LU
        WL --> UI
        UI --> EX
        EX -.-> AP
        WL -.-> DW
        WL -.-> FD
    end
    S0 --> C0
    S0 --> WI
    SN --> CN
    SN --> WL
    WI -.-> FD
    SV -.-> RB
    SV -.-> TH
    SV -.-> SH
    subgraph Console[Console host context varies]
        CO[conhost.exe or modern terminal host]
    end
    CN -.-> CO
    AP -.-> CO
    classDef boot fill:#dbeafe,stroke:#3862a1,color:#172b4d;
    classDef svc fill:#ede9fe,stroke:#7950aa,color:#281c42;
    classDef user fill:#d1fae5,stroke:#28785b,color:#16382c;
    class IDLE,SYS,SMSS,S0,SN boot;
    class C0,WI,SCM,LSA,ISO,SV,SP,SI,MP,WMI,DH svc;
    class CN,WL,LU,UI,EX,AP,DW,FD,RB,TH,SH,CO user;
```

## Boot and security processes

Criticality here means the role is fundamental to the OS/session, not a promise about the `BreakOnTermination` flag for every build. Never terminate a process to test criticality. All entries need path, timestamp, token, session, ancestry and memory validation.

| Process | Role / criticality | Typical parent → children | Normal profile and forensic outliers |
| --- | --- | --- | --- |
| System Idle Process | Scheduler idle accounting; kernel pseudo-process | None → none | PID 0; no ordinary user executable or PEB. Not necessarily listed by a memory plugin. A file claiming to be the idle process is anomalous. |
| System | Kernel threads; essential | Kernel-created, PPID often 0 → master smss | PID 4 on modern Windows, no regular executable or PEB; boot-time singleton. Drivers run in kernel context. Investigate lookalike `system.exe` or suspicious driver mappings. |
| smss.exe | Session Manager; essential master | System → temporary smss; temporary smss → csrss and wininit/winlogon | System32, SYSTEM. Master persists; additional instances can appear during new sessions. Unexpected persistent replicas or user token warrant review. |
| csrss.exe | Win32 subsystem, session and process/thread support; critical | Temporary smss (often exited) → console-host relationships on some versions | System32, SYSTEM, normally one per initialized session. Do not assume exactly two instances. Check unusual paths and unmatched session IDs. |
| wininit.exe | Session 0 initialization; critical | Temporary smss → services, lsass, conditional LSAIso | System32, SYSTEM, one early instance. User-session copy or unexpected user-writable image is suspect. |
| services.exe | Service Control Manager; essential | wininit → service hosts and service executables | System32, SYSTEM, session 0. Review service names, image paths, configuration and children, not only the count. |
| lsass.exe | Local Security Authority, authentication and policy; critical | wininit → normally few or no routine child processes | System32, SYSTEM, session 0, typically one; may be PPL. Suspicious module, unusual child, impersonated `lsass.exe`/`lsas.exe`, unexpected access from another process: correlate with EDR and authentication events. |
| LSAIso.exe | Isolated LSA used with Credential Guard; security component, conditional | wininit commonly → none expected | System32, session 0, isolated trustlet context; absence is normal without the feature. Ordinary RAM may not expose protected contents. |

## Interactive session and services

| Process | Role / criticality | Typical parent → children | Normal context and forensic outliers |
| --- | --- | --- | --- |
| svchost.exe | DLL-based service host; criticality depends on hosted service | services → service-dependent workers | System32 or legitimate architecture-specific path, SYSTEM/LocalService/NetworkService or per-user service context. Many instances normal; `-k` group and often `-s` service. Validate `ServiceDll` and command line; `scvhost.exe`, user-writable path or unexpected child are pivots. |
| winlogon.exe | Interactive logon/logoff and secure attention; session-critical | Temporary smss → LogonUI, userinit, session components | System32, SYSTEM, one per interactive session. Session 0 or altered Winlogon configuration deserves scrutiny. |
| LogonUI.exe | Credential-provider UI; session component | winlogon → normally none | System32, SYSTEM, transient or session-dependent. Inspect abnormal replicas or credential-provider modules. |
| userinit.exe | Initializes user environment and launches shell; transient | winlogon → explorer/custom shell | System32, logged-on user, exits normally. Persistent instance or unexpected shell child merits review; scripts and configured alternate shells may be legitimate. |
| explorer.exe | Desktop shell and file manager; restartable | userinit (often exited), relaunch varies → user apps | `%SystemRoot%\explorer.exe`, user session; multiple windows/processes can occur. SYSTEM context, odd path, script children require context. |
| taskhostw.exe | DLL-based task/background host; not universally critical | Task Scheduler service host commonly → task-specific activity | System32, user or service identity, multiple instances normal. Examine loaded DLLs, task definitions and unexpected child activity. |
| RuntimeBroker.exe | Mediates app permissions; restartable | DCOM/service host commonly → usually few children | System32, user sessions, variable count. Unknown path or unusual network/child activity is a pivot. |
| dllhost.exe | COM surrogate; not universally critical | DCOM launch service host commonly → COM-dependent workers | System32 or SysWOW64, various identities, may carry `/Processid:{GUID}`. Resolve COM registration and modules; unexpected user-writable DLLs matter. |
| conhost.exe | Console host; not normally system-critical | Console creation subsystem or launching application, varies → generally few children | System32, multiple instances normal; modern Windows Terminal/ConPTY may alter ancestry. Correlate console histories with actual process and session. |
| dwm.exe | Desktop Window Manager; important graphical component | winlogon commonly → few children | System32, per interactive session, often `Window Manager\DWM-*` identity. Unexpected binary, token or execution context warrants review. |
| fontdrvhost.exe | User-mode font driver host; important session/security component | wininit or winlogon commonly → few children | System32, session-specific `Font Driver Host\UMFD-*` identities. Inspect anomalous image and session. |
| spoolsv.exe | Print Spooler service; optional for host role | services → print workers, e.g. PrintIsolationHost in relevant setups | System32, SYSTEM, session 0; absent if disabled. Unknown print DLL, service path or unexpected outbound connection is investigative context. |
| SearchIndexer.exe | Windows Search indexing; optional service | services → SearchProtocolHost, SearchFilterHost | System32, service context. Inspect unknown filters, unexpected path or children. |
| MsMpEng.exe | Microsoft Defender antimalware engine; security component | services commonly → engine-specific workers | Defender platform directory under ProgramData or other legitimate Defender install path; often SYSTEM/PPL. Verify version and signer, not simply System32. |
| WmiPrvSE.exe | WMI provider host; infrastructure, restartable | DCOM/service host commonly → provider-specific children | System32\wbem or SysWOW64\wbem, various service/user identities. Unexpected interpreter child can be remote admin or abuse; correlate WMI logs and user context. |
| ShellExperienceHost.exe / StartMenuExperienceHost.exe | Modern UI components; restartable | App activation/service host, varies → app-related activity | Often under Windows SystemApps, user context, version-dependent. Unexpected path or token is a pivot. |
| audiodg.exe | Audio engine isolation; optional for audio | Audio service-associated launch, varies → few children | System32, service/session context. Inspect abnormal image paths or injected modules. |
| wsmprovhost.exe | WinRM provider host; conditional | WinRM/service infrastructure → remote-session commands | System32, identity depends on remote session. Correlate authorized remote administration and logs. |

### Additional version-dependent processes

| Process | Role / criticality | Typical parent and children | Context and anomalies |
| --- | --- | --- | --- |
| sihost.exe | Shell infrastructure, session component | Often service-host initiated; few routine children | System32, user session; abnormal path or script-launch activity merits review |
| ctfmon.exe | Text input services, restartable | Task/service infrastructure or user session; few children | System32 or legitimate architecture-specific path, user context; validate unexpected path or token |
| lsm.exe | Legacy Local Session Manager, important on older builds | wininit on older Windows; generally few children | On newer Windows the functionality may be hosted as a service DLL; do not demand this process on modern systems |
| mstsc.exe | Remote Desktop client, user application | Explorer or another launching process; related client components vary | System32 or legitimate Windows path; correlate endpoint, session and authorization, not port alone |

## Normal versus suspicious: the decision

1. Check the **actual** kernel short name, full path, command line, token and session. A trusted basename is easy to mimic, including spelling variants (`svch0st.exe`, `lsasss.exe`), misleading extensions and Unicode lookalikes. A legitimate binary can also host malicious code.
2. Resolve the PPID using both timestamp and object identity. The absence of `smss.exe` or `userinit.exe` from `pslist` does not establish that their children were hidden or created maliciously. Search residual objects and logs; if a reused PID started after the child, it cannot represent the historical parent.
3. Validate module backing and file signer on an independently recovered disk binary where possible. In-memory reconstruction can invalidate a signature even when the original file was signed.
4. Compare against a clean system with similar build, role, enabled services, users and boot age. Counts alone are weak indicators.

Live reference (not for modifying a target): [Process Explorer](https://learn.microsoft.com/en-us/sysinternals/downloads/process-explorer), [System Informer](https://systeminformer.sourceforge.io/). On a controlled baseline machine, PowerShell `Get-CimInstance Win32_Process | Select-Object Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine` is more useful for ancestry than `Get-Process` alone. Do not run live commands on evidence hosts without authorization and acquisition planning.

<details><summary>Worked reasoning: orphan explorer.exe</summary>

An explorer process in Session 1 has a PPID absent from the active list. That is compatible with normal userinit termination. If its full image path, user token and creation time align with interactive logon, confidence in normality increases. If instead it started from a user-writable directory and has unexpected executable private regions, investigate those independently. The missing parent alone is not sufficient.

</details>

References: [SANS Find Evil / Hunt Evil resources](https://www.sans.org/posters/), [WinProcs](https://winprocs.dfir.tips/), [Windows service host grouping](https://learn.microsoft.com/en-us/windows/application-management/svchost-service-refactoring), [Credential Guard](https://learn.microsoft.com/en-us/windows/security/identity-protection/credential-guard/).
