# Pass-the-Hash in an Active Directory Home Lab

This writeup continues my Active Directory home lab series — following [cybercertprep.com's AD Home Lab guide](https://cybercertprep.com/blog/active-directory-home-lab-windows-server) — covering **Pass-the-Hash (PTH)**, an attack that moves away from Kerberos entirely and into NTLM, Windows' older network authentication protocol.

## A Different Kind of Weakness

Kerberoasting and AS-REP Roasting both exploit Kerberos tickets: you capture some ciphertext, then try to *crack* it offline to recover the real password. Pass-the-Hash is fundamentally different, and understanding why took a bit of back-and-forth for me to really land.

**NTLM, in one sentence:**  NTLM is Windows' legacy fallback authentication protocol, still used for local logons, workgroup (non-domain) machines, connections by IP address, and legacy applications in situations where Kerberos isn't available or supported.
it's an authentication protocol where a machine proves your identity to another machine using a challenge based on your password's *hash*, rather than sending or checking the plaintext password itself.

That design choice is exactly what makes Pass-the-Hash possible. With a Kerberos ticket, the hash is only useful as a stepping stone toward guessing the real password — if the password is strong, cracking it can take effectively forever. With NTLM, **the hash doesn't need to be cracked at all — it *is* the credential.** Windows machines authenticate each other by checking whether a given hash is correct, not by checking the plaintext behind it. So possessing the hash is functionally the same as possessing the password, no brute-forcing required.

That reframes the whole attack: Pass-the-Hash isn't a cracking technique, it's a **lateral movement** technique. The goal isn't "guess the password" — it's "reuse what I already have, somewhere else it's still valid."

## The Setup: Why This Works at All

The vulnerability PTH exploits isn't a flaw in NTLM by itself — it's a common real-world misconfiguration: **the same local Administrator password reused across multiple machines.**

Worth being precise about terms here, since it's easy to conflate two different things:
- **Domain Administrator** — an account living in Active Directory, managed centrally on the DC, with authority that can span the domain.
- **Local Administrator** — every Windows machine (domain-joined or not) has its *own* built-in Administrator account, stored in that machine's own local SAM database. It only has authority on that one machine.

Organizations often clone the same disk image across workstations, or set things up the "easy way," and end up giving every machine's local Administrator account the exact same password — and therefore the exact same NTLM hash. The accounts are technically separate (WS01's local admin isn't the same AD object as WS02's), but if the secret is identical, an attacker who steals one machine's hash can authenticate as "admin" on the other, purely because the password happens to match.

### Lab setup

Two Windows 11 VMs on the same network:

| Hostname | IP address |
|---|---|
| DESKTOP-S7I7D1T (WS01) | 192.168.10.129 |
| DESKTOP-S7I7D2T (WS02) | 192.168.10.134 |

Activate the built-in local Administrator account and set the same password on **both** machines:
```powershell
net user administrator /active:yes
net user administrator "password123"
```
(On Windows 11, the built-in Administrator account is deliberately hidden from the Settings app's account management — it has to be enabled via `net user`, Local Users and Groups (`lusrmgr.msc`), or PowerShell's `Enable-LocalUser` instead.)

Temporarily disable the Windows Firewall on both machines so SMB (port 445) is reachable:
```powershell
Test-NetConnection -ComputerName <other-machine-IP> -Port 445
```
`Test-NetConnection` here is just a way to confirm a specific port is reachable on a remote host — useful for checking SMB connectivity before attempting anything else.

## Where Password Hashes Actually Live

Before dumping any hashes, it's worth understanding *where* they're stored — there are two separate places, protected in two different ways:

1. **SAM hive (on disk)** — the persistent, always-there copy. Exists whether or not anyone is currently logged in. It's encrypted, and decrypting it requires the **bootkey**, which itself is stored in the separate **SYSTEM** hive. You can't just open `HKLM\SAM` in `regedit` and read it directly — the hive is actively locked by the OS, and even with Administrator rights, the contents are meaningless without the bootkey.

2. **LSASS memory (in RAM)** — a *live* copy, but only for accounts that are currently or recently logged in. If nobody's logged into an account right now, its hash won't be sitting in LSASS — only in SAM. This is protected differently: by OS-enforced process isolation, requiring the **SeDebugPrivilege** (only available to Administrators) to even open a handle to another process's memory.

Neither protection is designed to stop an attacker who's *already* Administrator — both are bypassable with the right tool, given admin rights. What they actually stop is a non-admin user or unprivileged malware from casually reading credentials off disk or out of memory. In a domain environment, this also determines the "blast radius": if either were readable by anyone, a single unprivileged compromised process would expose every cached credential on the box.

A useful practical distinction between the two sources:
- **SAM** gives you *every local account's hash on that machine*, logged in or not — it's the full stored database.
- **LSASS** only gives you hashes for accounts with an *active or cached session right now* — but it can also expose *domain* account hashes that logged in there, which SAM (local-accounts-only) wouldn't have at all.

## Attempt #1: Mimikatz (and Hitting a Wall)

Mimikatz reads credentials directly out of LSASS memory on the machine it runs on — simulating the realistic scenario of "I've already compromised this box, now I harvest what's cached in its memory."

```powershell
# Needed first, since Mimikatz gets flagged on sight otherwise
Set-MpPreference -DisableRealtimeMonitoring $true
```
Download from the official repo (`gentilkiwi/mimikatz`), extract, then run elevated:
```powershell
.\mimikatz.exe
privilege::debug
sekurlsa::logonpasswords
```

**What this automates**, step by step, since it's easy to think this is "just reading a file":
1. Requests `SeDebugPrivilege` (via `privilege::debug`) — the door that allows reading another process's memory at all.
2. Locates the LSASS process by PID.
3. Opens a handle to its memory space.
4. Parses LSASS's internal memory structures to find where credential blobs live — these structures differ between Windows versions and aren't publicly documented, which is the genuinely hard, research-heavy part Mimikatz automates.
5. Locates and uses LSASS's own internal decryption key (also living in its memory) to decrypt those credential blobs.
6. Formats the result into readable NTLM hashes (and plaintext passwords too, if a legacy provider like WDigest happens to be enabled).

**This failed in my lab** with an `acquireLSA` error. The cause: **LSASS Protection (RunAsPPL)** was enabled.
```powershell
Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\Lsa" -Name "RunAsPPL"
```
This returned `2` — meaning PPL is enabled **and locked at the UEFI/firmware level**, not just via a registry flag. A value of `1` can be disabled with a simple registry edit and reboot; `2` is enforced at boot regardless of the registry, and disabling it means going into the VM's firmware settings directly — a meaningfully bigger step than a quick config change, and one I decided not to chase down for this exercise. Modern LSASS protection running as a Protected Process Light blocks even debug-privileged processes from opening it through Mimikatz's basic module, which needs a kernel-driver-level bypass (`mimidrv.sys`) to get around — out of scope here, but worth knowing exists.

## Attempt #2: secretsdump (The One That Worked)

Since PPL only protects *LSASS memory specifically*, it has no effect on the SAM hive route — a completely different mechanism. `impacket-secretsdump`, run from Kali, extracts hashes remotely over SMB without touching LSASS at all.

```bash
impacket-secretsdump administrator:'password123'@192.168.10.129
```

**What this automates:**
1. Connects to the remote machine over SMB, authenticating with the given credentials.
2. Uses that session to remotely pull the **SAM**, **SYSTEM**, and often **SECURITY** registry hives (via the Remote Registry service) — equivalent to running `reg save` locally, but over the network.
3. Extracts the **bootkey** from the SYSTEM hive.
4. Decrypts SAM's contents using that bootkey.
5. Decrypts each account's hash individually — SAM encrypts every hash with a key derived from that account's **RID**, so this step has to be repeated per account.
6. Formats the output as `username:RID:LM_hash:NTLM_hash:::` lines.

(If pointed at a Domain Controller instead of a workstation, it can also pull the entire domain's `NTDS.dit` database via the DC's own replication protocol — the same idea applied to every domain account at once, not just one machine's local accounts.)

**Result:**
```
Administrator:500:aad3b435b51404eeaad3b435b51404ee:146bffa66b4e7f65c6bec41eb96e6d70:::
Guest:501:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
DefaultAccount:503:aad3b435b51404eeaad3b435b51404ee:31d6cfe0d16ae931b73c59d7e0c089c0:::
WDAGUtilityAccount:504:aad3b435b51404eeaad3b435b51404ee:2132d5bdd271a55362a56323b5b1e1c9:::
mariem:1001:aad3b435b51404eeaad3b435b51404ee:146bffa66b4e7f65c6bec41eb96e6d70:::
```

A couple of details worth unpacking from that output:

- **The format is `username:RID:LM_hash:NTLM_hash:::`.** The **RID** (Relative Identifier) is the last chunk of a full SID — a number identifying the account *locally* on this machine. A few RIDs are fixed across every Windows install: `500` is always the built-in Administrator, `501` is always Guest. Regular accounts start at `1000+` and increment as they're created — `mariem` at `1001` is simply the first custom account made after the built-ins.
- **Each account shows two hash values, separated by a colon: the LM hash, then the NTLM hash.** LM (LAN Manager) is a legacy, extremely weak 1990s-era hashing scheme. The value `aad3b435b51404eeaad3b435b51404ee` showing up identically for *every account* isn't real data — it's a constant representing an empty/disabled LM hash, since LM is turned off by default on every modern Windows version. The **NTLM hash** (the second value) is the real, current, usable credential — the one that actually matters for Pass-the-Hash.
- **`mariem` and `Administrator` share the exact same NTLM hash** (`146bffa66b4e7f65c6bec41eb96e6d70`) — a direct, visible illustration of password reuse showing up in a hash dump, with no cracking needed to spot it.

## The Actual Pass-the-Hash

With the NTLM hash in hand, authenticate to WS02 — no password typed anywhere:

```bash
impacket-wmiexec -hashes aad3b435b51404eeaad3b435b51404ee:146bffa66b4e7f65c6bec41eb96e6d70 administrator@192.168.10.134
```

**wmiexec** uses **WMI (Windows Management Instrumentation)** — a built-in Windows management framework — to execute commands remotely over DCOM/RPC, after authenticating via the supplied hash. It's one of a few "remote exec" options Impacket offers (alongside `psexec`, which drops a service binary via SMB, and `atexec`, which uses Task Scheduler); `wmiexec` is relatively quieter since it doesn't drop a file to disk or register a new service.

This dropped me into a semi-interactive shell on WS02, authenticated as Administrator purely via the hash. Confirming the access:
```cmd
whoami
hostname
net user
dir C:\Windows\System32\config
```
`whoami` returned `ws02\administrator`, proving successful authentication with no password ever used. Listing `C:\Windows\System32\config` (the folder holding WS02's own SAM/SYSTEM hives) made for a nice full-circle moment — having started by dumping one machine's SAM, I now had admin access to another machine's SAM too.

## Detection

This attack leaves a distinct trail in WS02's Security log:

- **Event ID 4624** ("An account was successfully logged on") fires with **Logon Type: 3** (network logon) — expected, since `wmiexec` authenticates remotely rather than at the console. The **Logon Process** field shows `NtLmSsp`, confirming NTLM was used — in a domain environment that should normally favor Kerberos for network access, seeing NTLM used at all is itself a signal worth investigating. The **Source Network Address** shows the attacking machine's IP, not anything internal to WS02's normal operation.
- **Event ID 4672** ("Special privileges assigned to new logon") follows immediately after, in the same logon session — not before, as I initially assumed. It fires because the account that just logged on (Administrator) holds elevated privileges like `SeDebugPrivilege` and `SeBackupPrivilege`.

The pairing — a **4624 Type 3** logon via **NTLM**, immediately followed by a **4672** granting privileged rights, both in the same session — is a well-known detection pattern for Pass-the-Hash and admin-level lateral movement. A non-interactive, network-based logon that instantly carries full admin rights is unusual enough on its own to flag, especially from a source IP that doesn't normally manage that machine.

## The Real Fix

The root issue is that **the same local Administrator password is reused across machines**, and the fix is the same underlying principle as the gMSA fix from Kerberoasting, just applied to local accounts instead of service accounts: **every machine's local Administrator password needs to be unique, randomized, and automatically rotated** — so that stealing one machine's hash gets an attacker nothing on any other machine. That's exactly what **LAPS (Local Administrator Password Solution)** provides, which I'll cover in a separate writeup.

## What I Took Away From This

- **NTLM's "the hash is the credential" design is categorically different from a crackable Kerberos ticket.** A strong password offers zero protection against Pass-the-Hash, because the attacker was never trying to recover the plaintext in the first place — they just replay what they already have.
- **"Administrator" is not one account — it's many, one per machine**, and conflating local admin with domain admin is an easy mistake that obscures why this attack works at all.
- **Both SAM and LSASS are protected, but only from non-admins.** Neither is designed to stop someone who's already Administrator — they exist to stop unprivileged access, and to control blast radius in a domain context.
- **Hitting a real obstacle (LSASS PPL) and pivoting to a different tool (secretsdump) was more valuable than if everything had worked on the first try** — it forced me to actually understand *why* two different credential-dumping techniques exist, rather than treating them as interchangeable.
- **Detection again comes down to event *details*, not event IDs alone** — 4624 is routine; what makes it suspicious is the logon type, the auth package, and the source address, read together.

---
*Part of an ongoing Active Directory home lab, following [cybercertprep.com's AD Home Lab guide](https://cybercertprep.com/blog/active-directory-home-lab-windows-server). Previous entries: [Kerberoasting](./06-kerberoasting.md), [AS-REP Roasting](./07-asrep-roasting.md). Next up: LAPS, as the actual fix for this vulnerability.*
