/**
 * Curated Offline SOC Reference Cheat Sheet:
 * Windows Security Event IDs, All 29 Sysmon Event IDs, Logon Types, MITRE ATT&CK, and LOLBins.
 */

export const SOC_REF_CATEGORIES = Object.freeze([
  { id: 'all', label: 'All' },
  { id: 'win_event', label: 'Win Events' },
  { id: 'sysmon', label: 'Sysmon' },
  { id: 'logon_type', label: 'Logon Types' },
  { id: 'mitre', label: 'MITRE' },
  { id: 'lolbin', label: 'LOLBins' },
]);

export const SOC_REF_ITEMS = Object.freeze([
  // Windows Security / System / PowerShell Event IDs
  { id: '4624', cat: 'win_event', title: 'Successful Logon', level: 'info', meta: 'Security', summary: 'Account successfully logged on. Check LogonType and Source IP.', tip: 'Correlate LogonType 3 (network) or 10 (RDP) with unusual source IPs or off-hours.' },
  { id: '4625', cat: 'win_event', title: 'Failed Logon', level: 'warn', meta: 'Security', summary: 'An account failed to log on. Look at Status/SubStatus codes.', tip: '0xC000006A = bad password; 0xC0000064 = nonexistent user. Burst across accounts = password spray.' },
  { id: '4634', cat: 'win_event', title: 'Account Logoff', level: 'info', meta: 'Security', summary: 'Logoff completed for an active logon session.', tip: 'Match TargetLogonId back to 4624 to measure interactive or RDP session duration.' },
  { id: '4648', cat: 'win_event', title: 'Logon Using Explicit Credentials', level: 'warn', meta: 'Security', summary: 'Process/user attempted logon specifying different credentials (runas, mapped drive, RDP).', tip: 'Verify SubjectUserName vs TargetUserName; common during lateral movement.' },
  { id: '4662', cat: 'win_event', title: 'Operation Performed on AD Object', level: 'warn', meta: 'Security', summary: 'Access to Active Directory object (GPO, user, domain root).', tip: 'DS-Replication-Get-Changes properties (1131f6aa / 1131f6ad) from non-DC = DCSync attack!' },
  { id: '4663', cat: 'win_event', title: 'Attempt Made to Access an Object', level: 'info', meta: 'Security', summary: 'File system, registry, or SAM object access attempt.', tip: 'Check ObjectName for sensitive shares, LSASS, or SAM hive access.' },
  { id: '4672', cat: 'win_event', title: 'Special Privileges Assigned to New Logon', level: 'warn', meta: 'Security', summary: 'Admin-equivalent privileges (SeDebugPrivilege, SeBackupPrivilege) granted.', tip: 'Normal for admins/SYSTEM; unexpected user account = privilege escalation review.' },
  { id: '4688', cat: 'win_event', title: 'A New Process Has Been Created', level: 'info', meta: 'Security', summary: 'Windows process execution log (enable command-line auditing for full visibility).', tip: 'Inspect ParentProcessName -> NewProcessName and CommandLine for LOLBins/encoded scripts.' },
  { id: '4697', cat: 'win_event', title: 'A Service Was Installed in the System', level: 'danger', meta: 'Security', summary: 'New Windows service installed (often PsExec, Cobalt Strike, or persistence).', tip: 'Inspect ServiceFileName for cmd/powershell, temp paths, or random 4-8 char service names.' },
  { id: '4698', cat: 'win_event', title: 'A Scheduled Task Was Created', level: 'warn', meta: 'Security', summary: 'Scheduled task registered for persistence or privilege escalation.', tip: 'Parse TaskContent XML for Action/Exec Command and Author.' },
  { id: '4702', cat: 'win_event', title: 'A Scheduled Task Was Updated', level: 'warn', meta: 'Security', summary: 'Existing scheduled task modified.', tip: 'Attackers modify legitimate tasks to blend persistence in.' },
  { id: '4719', cat: 'win_event', title: 'System Audit Policy Was Changed', level: 'danger', meta: 'Security', summary: 'Windows audit logging policy modified (possible defense evasion).', tip: 'Alert on any unexpected reduction in Process Creation or Logon auditing.' },
  { id: '4720', cat: 'win_event', title: 'A User Account Was Created', level: 'warn', meta: 'Security', summary: 'New local or domain user account created.', tip: 'Verify change ticket; check if followed immediately by 4728/4732 admin group add.' },
  { id: '4722', cat: 'win_event', title: 'A User Account Was Enabled', level: 'warn', meta: 'Security', summary: 'Previously disabled account re-enabled.', tip: 'Watch for dormant/old employee accounts re-enabled outside HR onboarding.' },
  { id: '4724', cat: 'win_event', title: 'Attempt Made to Reset Account Password', level: 'warn', meta: 'Security', summary: 'Password reset initiated by another account.', tip: 'Confirm SubjectUserName is an authorized IT helpdesk admin.' },
  { id: '4728', cat: 'win_event', title: 'Member Added to Security-Enabled Global Group', level: 'danger', meta: 'Security', summary: 'Account added to AD global group (e.g., Domain Admins).', tip: 'Immediate Tier-1 escalation if TargetUserName is Domain Admins or privileged group.' },
  { id: '4732', cat: 'win_event', title: 'Member Added to Security-Enabled Local Group', level: 'danger', meta: 'Security', summary: 'Account added to local Administrators or Remote Desktop Users.', tip: 'Check TargetSid S-1-5-32-544 (Administrators).' },
  { id: '4756', cat: 'win_event', title: 'Member Added to Security-Enabled Universal Group', level: 'danger', meta: 'Security', summary: 'Account added to Enterprise Admins / Universal security group.', tip: 'Verify change management approval immediately.' },
  { id: '4768', cat: 'win_event', title: 'Kerberos Authentication Ticket (TGT) Requested', level: 'info', meta: 'Security', summary: 'AS-REQ ticket request to Domain Controller.', tip: 'Status 0x18 = bad password; PreAuthType 0 = AS-REP Roasting risk; RC4 (0x17) = inspect.' },
  { id: '4769', cat: 'win_event', title: 'Kerberos Service Ticket (TGS) Requested', level: 'warn', meta: 'Security', summary: 'TGS request for service SPN.', tip: 'High volume of RC4 (0x17) requests from one host = Kerberoasting.' },
  { id: '4771', cat: 'win_event', title: 'Kerberos Pre-Authentication Failed', level: 'warn', meta: 'Security', summary: 'Failed AD password attempt via Kerberos.', tip: 'Check FailureCode 0x18 (wrong password) and IpAddress for brute-force/spray source.' },
  { id: '4776', cat: 'win_event', title: 'Domain Controller Attempted Credential Validation', level: 'info', meta: 'Security', summary: 'NTLM authentication validation event.', tip: 'Error 0xC000006A across many accounts = NTLM password spray.' },
  { id: '4778', cat: 'win_event', title: 'Session Reconnected to Window Station', level: 'info', meta: 'Security', summary: 'User reconnected to existing RDP/console session.', tip: 'Useful to trace RDP session hijacking or lateral movement resume.' },
  { id: '4798', cat: 'win_event', title: 'User Local Group Membership Enumerated', level: 'info', meta: 'Security', summary: 'Process queried local group memberships.', tip: 'Frequently triggered by BloodHound/SharpHound or discovery commands.' },
  { id: '4799', cat: 'win_event', title: 'Security-Enabled Local Group Enumerated', level: 'info', meta: 'Security', summary: 'Process enumerated Administrators/RDP group members.', tip: 'Check CallerProcessName for unexpected scripts or net.exe.' },
  { id: '5140', cat: 'win_event', title: 'Network Share Object Was Accessed', level: 'info', meta: 'Security', summary: 'SMB share connection opened (IPC$, ADMIN$, C$).', tip: 'ADMIN$ / C$ access from non-admin workstation suggests PsExec/WMI lateral movement.' },
  { id: '5145', cat: 'win_event', title: 'Network Share Detailed File Access', level: 'warn', meta: 'Security', summary: 'Specific file/pipe accessed on SMB share.', tip: 'Look for \\srvsvc, \\samr, \\lsarpc, or dropped .exe/.dll on ADMIN$.' },
  { id: '1102', cat: 'win_event', title: 'Audit Log Was Cleared', level: 'danger', meta: 'Security', summary: 'Windows Security event log cleared (wevtutil / Clear-EventLog).', tip: 'High-severity anti-forensics indicator; preserve EDR & SIEM logs immediately.' },
  { id: '7045', cat: 'win_event', title: 'New Service Installed', level: 'danger', meta: 'System', summary: 'System log equivalent of service installation (even when Security 4697 is off).', tip: 'Check ImagePath for powershell, cmd, rundll32, or encoded arguments.' },
  { id: '7036', cat: 'win_event', title: 'Service Entered Running/Stopped State', level: 'info', meta: 'System', summary: 'Tracks service start/stop (e.g. AV/EDR or Volume Shadow Copy).', tip: 'Unexpected stop of Defender, WinDefend, or backup services precedes ransomware.' },
  { id: '104', cat: 'win_event', title: 'System/App Event Log Cleared', level: 'danger', meta: 'System', summary: 'Non-Security Windows event log cleared.', tip: 'Check SubjectUserName and correlate with 1102.' },
  { id: '4103', cat: 'win_event', title: 'PowerShell Module Logging', level: 'info', meta: 'PowerShell/Op', summary: 'Pipeline execution details and invoked cmdlet parameters.', tip: 'Search Payload for Invoke-WebRequest, Net.WebClient, or decoded commands.' },
  { id: '4104', cat: 'win_event', title: 'PowerShell Script Block Logging', level: 'warn', meta: 'PowerShell/Op', summary: 'Full deobfuscated PowerShell script block captured at runtime.', tip: 'Captures Stage-2 payloads even when launched via -EncodedCommand or IEX.' },

  // All 29 Sysmon Event IDs
  { id: 'Sysmon 1', cat: 'sysmon', title: 'Process Creation', level: 'info', meta: 'Sysmon ID 1', summary: 'Full process command line, hashes, parent process, and user.', tip: 'Check ParentImage -> Image anomalies (e.g. winword.exe -> powershell.exe).' },
  { id: 'Sysmon 2', cat: 'sysmon', title: 'Process Changed File Creation Time', level: 'danger', meta: 'Sysmon ID 2', summary: 'Timestomping detected (CreationUtcTime altered).', tip: 'Rare in normal software; strong indicator of anti-forensics.' },
  { id: 'Sysmon 3', cat: 'sysmon', title: 'Network Connection', level: 'info', meta: 'Sysmon ID 3', summary: 'TCP/UDP connection initiated by a process.', tip: 'Flag cmd/powershell/rundll32/regsvr32 making outbound internet connections.' },
  { id: 'Sysmon 4', cat: 'sysmon', title: 'Sysmon Service State Changed', level: 'warn', meta: 'Sysmon ID 4', summary: 'Sysmon driver/service started or stopped.', tip: 'Unexpected stop indicates potential defense evasion.' },
  { id: 'Sysmon 5', cat: 'sysmon', title: 'Process Terminated', level: 'info', meta: 'Sysmon ID 5', summary: 'Process exited.', tip: 'Short-lived execution bursts (<1s) common in scripted discovery.' },
  { id: 'Sysmon 6', cat: 'sysmon', title: 'Driver Loaded', level: 'warn', meta: 'Sysmon ID 6', summary: 'Kernel driver loaded with signature status and hash.', tip: 'Watch for unsigned or vulnerable BYOVD (Bring Your Own Vulnerable Driver) drivers.' },
  { id: 'Sysmon 7', cat: 'sysmon', title: 'Image Loaded', level: 'info', meta: 'Sysmon ID 7', summary: 'DLL/module loaded into a process.', tip: 'Detect DLL sideloading or clr.dll loaded inside non-.NET processes (unmanaged C# injection).' },
  { id: 'Sysmon 8', cat: 'sysmon', title: 'CreateRemoteThread', level: 'danger', meta: 'Sysmon ID 8', summary: 'One process created a thread in another process.', tip: 'Classic process injection signal; inspect SourceImage -> TargetImage.' },
  { id: 'Sysmon 9', cat: 'sysmon', title: 'RawAccessRead', level: 'danger', meta: 'Sysmon ID 9', summary: 'Direct raw read of disk volume bypassing NTFS permissions.', tip: 'Used to steal NTDS.dit, SAM, or shadow copies without file locks.' },
  { id: 'Sysmon 10', cat: 'sysmon', title: 'ProcessAccess', level: 'danger', meta: 'Sysmon ID 10', summary: 'Process opened handle to another process (GrantedAccess mask).', tip: 'TargetImage = lsass.exe with GrantedAccess 0x1010/0x1410/0x1FFFFF = credential dump.' },
  { id: 'Sysmon 11', cat: 'sysmon', title: 'FileCreate', level: 'info', meta: 'Sysmon ID 11', summary: 'File created or overwritten on disk.', tip: 'Track executables/scripts dropped in AppData, Temp, ProgramData, or Startup.' },
  { id: 'Sysmon 12', cat: 'sysmon', title: 'RegistryEvent (Object Create/Delete)', level: 'info', meta: 'Sysmon ID 12', summary: 'Registry key or value created or deleted.', tip: 'Monitor Run/RunOnce keys, Services, and Image File Execution Options.' },
  { id: 'Sysmon 13', cat: 'sysmon', title: 'RegistryEvent (Value Set)', level: 'warn', meta: 'Sysmon ID 13', summary: 'Registry value data modified.', tip: 'Watch Run keys, AppInit_DLLs, Winlogon Shell/Userinit, and Defender exclusions.' },
  { id: 'Sysmon 14', cat: 'sysmon', title: 'RegistryEvent (Key/Value Rename)', level: 'info', meta: 'Sysmon ID 14', summary: 'Registry key or value renamed.', tip: 'Check TargetObject/NewName in persistence paths.' },
  { id: 'Sysmon 15', cat: 'sysmon', title: 'FileCreateStreamHash', level: 'warn', meta: 'Sysmon ID 15', summary: 'NTFS Alternate Data Stream (ADS) created (e.g. Zone.Identifier).', tip: 'Reveals Mark-of-the-Web (HostUrl/ReferrerUrl) of downloaded phishing files!' },
  { id: 'Sysmon 16', cat: 'sysmon', title: 'Service Configuration Change', level: 'warn', meta: 'Sysmon ID 16', summary: 'Sysmon XML config updated or weakened.', tip: 'Verify hash against approved IT deployment.' },
  { id: 'Sysmon 17', cat: 'sysmon', title: 'PipeEvent (Pipe Created)', level: 'warn', meta: 'Sysmon ID 17', summary: 'Named pipe created for IPC / C2.', tip: 'Match default Cobalt Strike / Sliver / PsExec named pipe patterns.' },
  { id: 'Sysmon 18', cat: 'sysmon', title: 'PipeEvent (Pipe Connected)', level: 'warn', meta: 'Sysmon ID 18', summary: 'Process connected to a named pipe.', tip: 'Pair with Sysmon 17 to identify SMB lateral movement or C2 pivoting.' },
  { id: 'Sysmon 19', cat: 'sysmon', title: 'WmiEvent (WmiEventFilter)', level: 'danger', meta: 'Sysmon ID 19', summary: 'WMI Event Filter registered.', tip: 'First stage of fileless WMI persistence (pair with IDs 20 & 21).' },
  { id: 'Sysmon 20', cat: 'sysmon', title: 'WmiEvent (WmiEventConsumer)', level: 'danger', meta: 'Sysmon ID 20', summary: 'WMI Event Consumer registered (CommandLine/ActiveScript).', tip: 'Inspect Destination for payload command or VBScript/JScript.' },
  { id: 'Sysmon 21', cat: 'sysmon', title: 'WmiEvent (FilterToConsumerBinding)', level: 'danger', meta: 'Sysmon ID 21', summary: 'Binds WMI filter trigger to consumer execution.', tip: 'Confirms active WMI subscription persistence.' },
  { id: 'Sysmon 22', cat: 'sysmon', title: 'DNSEvent (DNS Query)', level: 'info', meta: 'Sysmon ID 22', summary: 'DNS query logged per originating process.', tip: 'Check QueryName for DGA domains, C2, or DNS tunneling from unusual binaries.' },
  { id: 'Sysmon 23', cat: 'sysmon', title: 'FileDelete (Archived)', level: 'info', meta: 'Sysmon ID 23', summary: 'Deleted file archived to Sysmon ArchiveDirectory.', tip: 'Great for recovering self-deleting malware droppers.' },
  { id: 'Sysmon 24', cat: 'sysmon', title: 'ClipboardChange', level: 'info', meta: 'Sysmon ID 24', summary: 'Clipboard content changed.', tip: 'Can detect clipboard hijackers or scripted credential copying.' },
  { id: 'Sysmon 25', cat: 'sysmon', title: 'ProcessTampering', level: 'danger', meta: 'Sysmon ID 25', summary: 'Process image replaced/hollowed in memory (Process Hollowing / Herpaderping).', tip: 'Immediate Tier-2 escalation; inspect Image and Type.' },
  { id: 'Sysmon 26', cat: 'sysmon', title: 'FileDeleteDetected', level: 'info', meta: 'Sysmon ID 26', summary: 'File deletion logged without archiving.', tip: 'Track cleanup of staging archives or logs.' },
  { id: 'Sysmon 27', cat: 'sysmon', title: 'FileBlockExecutable', level: 'warn', meta: 'Sysmon ID 27', summary: 'Sysmon actively blocked PE executable creation.', tip: 'Verify what parent process tried to write the blocked binary.' },
  { id: 'Sysmon 28', cat: 'sysmon', title: 'FileBlockShredding', level: 'danger', meta: 'Sysmon ID 28', summary: 'Sysmon blocked secure file-wiping/shredding tool.', tip: 'Strong anti-forensics or wiper indicator.' },
  { id: 'Sysmon 29', cat: 'sysmon', title: 'FileExecutableDetected', level: 'info', meta: 'Sysmon ID 29', summary: 'PE executable file write observed.', tip: 'Inspect TargetFilename in user-writable temp/AppData folders.' },

  // Windows Logon Types
  { id: 'Logon 2', cat: 'logon_type', title: 'Interactive (Local Console)', level: 'info', meta: 'Logon Type 2', summary: 'Physical keyboard/console logon or Hyper-V VM console.', tip: 'Expect WorkStationName to match local host.' },
  { id: 'Logon 3', cat: 'logon_type', title: 'Network (SMB / WinRM / Kerberos)', level: 'info', meta: 'Logon Type 3', summary: 'Remote network auth (file shares, WMI, PsExec, IIS).', tip: 'Very noisy; look for unusual SourceIP -> DC/server jumps.' },
  { id: 'Logon 4', cat: 'logon_type', title: 'Batch (Scheduled Task)', level: 'info', meta: 'Logon Type 4', summary: 'Scheduled task execution.', tip: 'Pair with 4698 to trace malicious scheduled task runs.' },
  { id: 'Logon 5', cat: 'logon_type', title: 'Service', level: 'info', meta: 'Logon Type 5', summary: 'Windows Service startup logon.', tip: 'Unexpected user account starting a service warrants review.' },
  { id: 'Logon 7', cat: 'logon_type', title: 'Unlock', level: 'info', meta: 'Logon Type 7', summary: 'Workstation screen unlocked.', tip: 'Verify physical presence if combined with off-hours activity.' },
  { id: 'Logon 8', cat: 'logon_type', title: 'NetworkCleartext', level: 'warn', meta: 'Logon Type 8', summary: 'Cleartext password sent over network (IIS Basic Auth, RunAs).', tip: 'Legacy/insecure auth flow; check for exposed web portals.' },
  { id: 'Logon 9', cat: 'logon_type', title: 'NewCredentials (runas /netonly)', level: 'danger', meta: 'Logon Type 9', summary: 'Process cloned token with alternate outbound credentials (Pass-the-Hash / Overpass-the-Hash).', tip: 'Classic Mimikatz sekurlsa::pth & Cobalt Strike make_token artifact!' },
  { id: 'Logon 10', cat: 'logon_type', title: 'RemoteInteractive (RDP / Terminal Services)', level: 'warn', meta: 'Logon Type 10', summary: 'RDP / interactive remote session.', tip: 'Check IpAddress — external/unknown IPs indicate exposed RDP or pivoting.' },
  { id: 'Logon 11', cat: 'logon_type', title: 'CachedInteractive', level: 'info', meta: 'Logon Type 11', summary: 'Cached domain credentials used offline (e.g. laptop off-VPN).', tip: 'Normal on traveling laptops; unusual on always-on servers.' },

  // Common MITRE ATT&CK Techniques
  { id: 'T1566', cat: 'mitre', title: 'Phishing', level: 'danger', meta: 'Initial Access', summary: 'Adversary sends deceptive emails to gain initial access.', tip: 'Pivot to sub-techniques T1566.001 (Attachment) or T1566.002 (Link).' },
  { id: 'T1566.001', cat: 'mitre', title: 'Spearphishing Attachment', level: 'danger', meta: 'Initial Access', summary: 'Malicious attachment (ISO, LNK, OneNote, macro doc, HTML smuggling).', tip: 'Check Mark-of-the-Web (Sysmon 15) and child processes of Office/browsers.' },
  { id: 'T1566.002', cat: 'mitre', title: 'Spearphishing Link', level: 'danger', meta: 'Initial Access', summary: 'Credential harvesting or AitM reverse-proxy link.', tip: 'Unwrap SafeLinks/Proofpoint first; check browser sign-in logs immediately.' },
  { id: 'T1059.001', cat: 'mitre', title: 'PowerShell', level: 'danger', meta: 'Execution', summary: 'Abuse of PowerShell commands/scripts for execution.', tip: 'Decode -EncodedCommand (UTF-16LE) and inspect Script Block Log 4104.' },
  { id: 'T1059.003', cat: 'mitre', title: 'Windows Command Shell', level: 'warn', meta: 'Execution', summary: 'cmd.exe execution of OS commands or batch scripts.', tip: 'Watch for unusual parents like Office, browsers, w3wp.exe, or sqlservr.exe.' },
  { id: 'T1059.005', cat: 'mitre', title: 'Visual Basic', level: 'warn', meta: 'Execution', summary: 'VBA macros, VBScript (.vbs), or HTA execution.', tip: 'Check wscript.exe / cscript.exe spawning PowerShell or curl.' },
  { id: 'T1053.005', cat: 'mitre', title: 'Scheduled Task', level: 'warn', meta: 'Persistence / Exec', summary: 'schtasks.exe or Task Scheduler API used to run payloads.', tip: 'Review Security 4698 / 4702 and XML Action path.' },
  { id: 'T1543.003', cat: 'mitre', title: 'Windows Service', level: 'danger', meta: 'Persistence / PrivEsc', summary: 'Creating or modifying a Windows service to execute as SYSTEM.', tip: 'Review Security 4697 and System 7045.' },
  { id: 'T1547.001', cat: 'mitre', title: 'Registry Run Keys / Startup Folder', level: 'warn', meta: 'Persistence', summary: 'Adding binaries to Run/RunOnce or user Startup directory.', tip: 'Audit Sysmon 11 / 13 in HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run.' },
  { id: 'T1078', cat: 'mitre', title: 'Valid Accounts', level: 'danger', meta: 'Initial Access / Persist', summary: 'Using stolen legitimate local, domain, or cloud credentials.', tip: 'Check impossible travel, new MFA devices, and off-hours Logon Type 3/10.' },
  { id: 'T1110', cat: 'mitre', title: 'Brute Force', level: 'warn', meta: 'Credential Access', summary: 'Automated credential guessing or password spraying (T1110.003).', tip: 'Correlate bursts of 4625/4771 followed by a single 4624 success.' },
  { id: 'T1003.001', cat: 'mitre', title: 'LSASS Memory', level: 'danger', meta: 'Credential Access', summary: 'Dumping credentials from lsass.exe via Mimikatz, procdump, or comsvcs.dll.', tip: 'Investigate Sysmon 10 targeting lsass.exe immediately.' },
  { id: 'T1003.003', cat: 'mitre', title: 'NTDS', level: 'danger', meta: 'Credential Access', summary: 'Extracting Active Directory NTDS.dit database (ntdsutil, vssadmin, DCSync).', tip: 'Verify Security 4662 replication permissions and vssadmin shadow creation.' },
  { id: 'T1021.001', cat: 'mitre', title: 'Remote Desktop Protocol (RDP)', level: 'warn', meta: 'Lateral Movement', summary: 'Interactive lateral movement via RDP.', tip: 'Trace Logon Type 10 and Event 4778/1149 across hosts.' },
  { id: 'T1021.002', cat: 'mitre', title: 'SMB / Windows Admin Shares', level: 'warn', meta: 'Lateral Movement', summary: 'Lateral movement using ADMIN$, C$, or IPC$ (PsExec, Impacket).', tip: 'Correlate Event 5140/5145 with 7045 service creation.' },
  { id: 'T1021.006', cat: 'mitre', title: 'Windows Remote Management (WinRM)', level: 'warn', meta: 'Lateral Movement', summary: 'Remote command execution via WinRM (wsmprovhost.exe).', tip: 'Look for wsmprovhost.exe spawning shells on target endpoints.' },
  { id: 'T1047', cat: 'mitre', title: 'Windows Management Instrumentation', level: 'warn', meta: 'Execution', summary: 'Local/remote execution via wmic.exe or WMI providers.', tip: 'Look for wmiprvse.exe spawning cmd.exe or powershell.exe.' },
  { id: 'T1055', cat: 'mitre', title: 'Process Injection', level: 'danger', meta: 'Defense Evasion', summary: 'Injecting shellcode/DLL into another running process.', tip: 'Check Sysmon 8 (CreateRemoteThread) and Sysmon 25 (ProcessTampering).' },
  { id: 'T1218.005', cat: 'mitre', title: 'Mshta', level: 'danger', meta: 'Defense Evasion', summary: 'Proxy execution of HTA/VBScript/JScript via mshta.exe.', tip: 'Inspect command line for remote http(s) URLs or inline vbscript:.' },
  { id: 'T1218.011', cat: 'mitre', title: 'Rundll32', level: 'warn', meta: 'Defense Evasion', summary: 'Executing DLL exports or JavaScript via rundll32.exe.', tip: 'Watch for comsvcs.dll MiniDump, javascript:, or Temp-path DLLs.' },
  { id: 'T1105', cat: 'mitre', title: 'Ingress Tool Transfer', level: 'warn', meta: 'Command & Control', summary: 'Downloading tools/malware from external infrastructure into target.', tip: 'Extract URLs/IPs from certutil, bitsadmin, curl, or PowerShell commands.' },
  { id: 'T1071.001', cat: 'mitre', title: 'Web Protocols (C2)', level: 'warn', meta: 'Command & Control', summary: 'C2 beaconing over HTTP/HTTPS.', tip: 'Look for periodic beacon intervals, strange User-Agents, or raw IP URLs.' },
  { id: 'T1070.001', cat: 'mitre', title: 'Clear Windows Event Logs', level: 'danger', meta: 'Defense Evasion', summary: 'Deleting Security/System/PowerShell logs to hide tracks.', tip: 'Triggers Event 1102 or 104.' },
  { id: 'T1486', cat: 'mitre', title: 'Data Encrypted for Impact', level: 'danger', meta: 'Impact', summary: 'Ransomware file encryption.', tip: 'Isolate host immediately; check T1490 (shadow copy deletion) right before.' },
  { id: 'T1490', cat: 'mitre', title: 'Inhibit System Recovery', level: 'danger', meta: 'Impact', summary: 'Deleting Volume Shadow Copies (vssadmin, wmic shadowcopy, wbadmin).', tip: 'Pre-ransomware precursor — trigger immediate host containment.' },
  { id: 'T1562.001', cat: 'mitre', title: 'Disable or Modify Tools', level: 'danger', meta: 'Defense Evasion', summary: 'Tampering with AV/EDR, Defender exclusions, or Sysmon.', tip: 'Check Set-MpPreference exclusions or service stops (7036).' },
  { id: 'T1558.003', cat: 'mitre', title: 'Kerberoasting', level: 'danger', meta: 'Credential Access', summary: 'Requesting RC4 TGS tickets for SPNs to crack offline.', tip: 'Look for Event 4769 with TicketEncryptionType 0x17 across multiple SPNs.' },

  // Common LOLBins (Living Off the Land Binaries)
  { id: 'certutil.exe', cat: 'lolbin', title: 'Certificate Utility Abused for Download/Decode', level: 'danger', meta: 'LOLBin · T1105', summary: 'Native Windows cert tool abused via -urlcache -split -f or -decode/-encode.', tip: 'Legitimate admins rarely use certutil.exe -urlcache to download files from HTTP.' },
  { id: 'mshta.exe', cat: 'lolbin', title: 'Microsoft HTML Application Host', level: 'danger', meta: 'LOLBin · T1218.005', summary: 'Runs remote .hta files or inline vbscript:/javascript: payloads.', tip: 'Extract embedded URL and check child processes (powershell/cmd).' },
  { id: 'rundll32.exe', cat: 'lolbin', title: 'Run a DLL Entry Point', level: 'warn', meta: 'LOLBin · T1218.011', summary: 'Commonly abused to run malicious DLLs or dump LSASS (comsvcs.dll, MiniDump).', tip: 'Inspect DLL path (Temp/AppData) and unusual arguments like MiniDump or javascript:.' },
  { id: 'regsvr32.exe', cat: 'lolbin', title: 'COM Scriptlet / DLL Registration (Squiblydoo)', level: 'danger', meta: 'LOLBin · T1218.010', summary: 'Abused with /s /n /u /i:http://.../file.sct scrobj.dll to fetch & execute remote scripts.', tip: 'Any /i:http or scrobj.dll invocation is high confidence malicious.' },
  { id: 'bitsadmin.exe', cat: 'lolbin', title: 'BITS File Transfer Utility', level: 'warn', meta: 'LOLBin · T1197', summary: 'Downloads/uploads payloads via Background Intelligent Transfer Service.', tip: 'Check /transfer, /addfile, or /SetNotifyCmdLine persistence.' },
  { id: 'vssadmin.exe', cat: 'lolbin', title: 'Volume Shadow Copy Admin', level: 'danger', meta: 'LOLBin · T1490', summary: 'Abused by ransomware via "vssadmin delete shadows /all /quiet".', tip: 'Shadow deletion = immediate ransomware containment alert.' },
  { id: 'nltest.exe', cat: 'lolbin', title: 'AD Trust & Domain Controller Discovery', level: 'warn', meta: 'LOLBin · T1482', summary: 'Flags /domain_trusts, /dclist, or /all_trusts discovery.', tip: 'When spawned by non-IT user/shell, strong sign of post-exploitation recon.' },
  { id: 'wmic.exe', cat: 'lolbin', title: 'WMI Command-Line Utility', level: 'warn', meta: 'LOLBin · T1047', summary: 'Used for process call create, lateral execution (/node:), and shadowcopy delete.', tip: 'Check /node: remote targets and "shadowcopy delete" or "process call create".' },
  { id: 'msiexec.exe', cat: 'lolbin', title: 'Windows Installer Remote MSI Exec', level: 'warn', meta: 'LOLBin · T1218.007', summary: 'Can silently install/execute remote MSI payloads via /q /i http://...', tip: 'Flag /i pointing to http(s) URLs or UNC shares.' },
  { id: 'curl.exe', cat: 'lolbin', title: 'Built-in Windows/Unix HTTP Transfer', level: 'warn', meta: 'LOLBin · T1105', summary: 'Used for C2 staging (-o/-O) or data exfiltration (-F/-d).', tip: 'Extract target URL/IP and inspect parent process.' },
  { id: 'whoami.exe', cat: 'lolbin', title: 'User & Privilege Enumeration', level: 'info', meta: 'Recon · T1033', summary: 'Often the very first command run after web-shell or RCE access (whoami /all).', tip: 'Alert if parent is IIS (w3wp.exe), Apache, Tomcat, or SQL server.' },
  { id: 'net.exe', cat: 'lolbin', title: 'Network / User / Group Enumeration', level: 'info', meta: 'Recon · T1087', summary: 'net user /domain, net group "Domain Admins", net use \\\\host\\C$.', tip: 'Check parent shell and follow-on lateral movement.' },
]);

/**
 * Search offline SOC reference items by category and keyword/ID.
 */
export function searchSocRef(query = '', category = 'all') {
  const q = String(query ?? '').trim().toLowerCase();
  const pool = category === 'all' ? SOC_REF_ITEMS : SOC_REF_ITEMS.filter((i) => i.cat === category);

  if (!q) return pool;

  const matches = [];
  for (const item of pool) {
    const idLower = item.id.toLowerCase();
    const hay = `${idLower} ${item.title} ${item.meta} ${item.summary} ${item.tip}`.toLowerCase();
    if (!hay.includes(q)) continue;

    // Score exact ID match highest
    let score = 1;
    if (idLower === q) score = 100;
    else if (idLower.startsWith(q) || idLower.endsWith(` ${q}`)) score = 50;
    else if (item.title.toLowerCase().includes(q)) score = 10;
    matches.push({ item, score });
  }

  matches.sort((a, b) => b.score - a.score);
  return matches.map((m) => m.item);
}
