# LAPS: The Fix for Pass-the-Hash in an Active Directory Home Lab

This writeup closes out the lateral-movement arc of my Active Directory home lab series — following [cybercertprep.com's AD Home Lab guide](https://cybercertprep.com/blog/active-directory-home-lab-windows-server) — by implementing **Windows LAPS (Local Administrator Password Solution)**, the actual structural fix for the vulnerability behind [Pass-the-Hash](./08-pass-the-hash.md).

## The Goal

**Generate a unique, robust, and automatically rotated password for the local Administrator account of each machine. Passwords are stored centrally in Active Directory.**

This directly addresses the root cause from the Pass-the-Hash exercise: WS01 and WS02 deliberately shared the same local Administrator password, meaning one stolen hash was valid as "admin" on both machines. LAPS removes that condition entirely — every machine gets its own independent, random password, rotated on a schedule, with no human ever setting or memorizing it.

## Getting Two Domain-Joined Machines in Place

Before LAPS can manage anything, both workstations need to actually be domain members, in a dedicated OU (more on why that matters below).

```powershell
Add-Computer -DomainName "test.local" -Credential (Get-Credential) -Restart
```
Worth noting: this command joins the domain, but the resulting computer object lands in the default `Computers` **container** — not an OU. That distinction matters a lot for the next step.

## Moving Machines Into an OU — and Why It's Required, Not Optional

It's tempting to think OU placement is just organizational tidiness. It isn't — it's a hard requirement for two separate reasons:

1. **Group Policy Objects (GPOs) cannot be linked to the default `Computers` container at all** — only to OUs (or broader scopes like the domain root, which is far wider than needed here). Since LAPS behavior is configured via GPO, machines that stay in the default container simply cannot receive LAPS settings.
2. **Permissions should be scoped as narrowly as possible.** Granting the LAPS self-write permission at the OU level means only the machines inside that OU get it — rather than, say, every computer object in the entire domain (including domain controllers and anything else that ever joins later).

So both WS01 and WS02 were moved into a dedicated `LabComputers` OU before continuing.

## Extending the AD Schema

By default, Active Directory has no concept of a `msLAPS-Password` attribute at all — it simply isn't part of the schema (the blueprint defining every object type and attribute AD is capable of storing). Before any machine can write a LAPS password anywhere, the schema itself needs to be extended, once, domain-wide:

```powershell
Update-LapsADSchema
```

This is a deliberate, one-time, forest-wide operation — unlike a routine GPO setting, schema changes are close to permanent and require Schema Admins privileges specifically, which is why it's treated as its own distinct setup step rather than folded into general configuration.

## Granting the Self-Write Permission

Once the attribute exists, computer objects still need explicit permission to *write* to their own copy of it. This is where LAPS's permission model is worth paying attention to:

**LAPS scopes the permission narrowly: each computer object is only allowed to write to its own attribute.** WS01 can update WS01's `msLAPS-Password` — but has no ability to touch WS02's, or any other machine's.

```powershell
Set-LapsADComputerSelfPermission -Identity "OU=LabComputers,DC=test,DC=local"
```

This command is literally granting exactly that: *"every computer object in this OU gets permission to write to its own LAPS attribute, and nothing else's."* It's a direct application of the **least privilege principle** — the same pattern seen earlier in this lab series with gMSA accounts. The alternative (one central account with write access to every machine's password attribute) would turn that single account into a domain-wide single point of failure; scoping the permission to "self" removes that risk entirely.

Confirmed the grant took effect with:
```powershell
Get-LapsADComputerSelfPermission -Identity "OU=LabComputers,DC=test,DC=local"
```

## Configuring and Applying the GPO

With the schema extended and permissions in place, a GPO linked to the `LabComputers` OU tells machines to actually *use* LAPS — how often to rotate, password complexity, and which account to manage.

Key settings configured under `Computer Configuration → Policies → Administrative Templates → System → LAPS`:
- **Configure password backup directory** → Active Directory
- **Password Settings** → length, complexity, and age (rotation interval)
- **Name of administrator account to manage** → left as the default built-in Administrator account

After *any* GPO change affecting a machine or user, the client needs to pick it up — either on its normal refresh cycle, or immediately via:
```powershell
gpupdate /force
```
And to verify a specific policy actually applied on the client side:
```powershell
gpresult /r
```

## Proof of Concept: Forcing Rotation and Reading the Result

Rather than waiting for the scheduled rotation interval, LAPS can be told to rotate immediately:
```powershell
Invoke-LapsPolicyProcessing
```
Run on both WS01 and WS02.

Then, from DC01, the current password for a given machine can be retrieved directly from Active Directory:
```powershell
Get-LapsADPassword -Identity "DESKTOP-S7I7D2T" -AsPlainText
```

**Result for WS02:**
```
ComputerName        : DESKTOP-S7I7D2T
DistinguishedName   : CN=DESKTOP-S7I7D2T,OU=LapsComputers,DC=test,DC=Local
Account             : Administrator
Password             : 141m!wi0(8.PiY
PasswordUpdateTime  : 12/13/2026 12:30:07 AM
ExpirationTimestamp : 1/12/2027 12:30:07 AM
Source              : EncryptedPassword
DecryptionStatus    : Success
AuthorizedDecryptor  : TEST\Domain Admins
```

**Result for WS01:**
```
ComputerName        : DESKTOP-S7I7D1T
DistinguishedName   : CN=DESKTOP-S7I7D1T,OU=LapsComputers,DC=test,DC=Local
Account             : Administrator
Password             : yQ5@9F7;m2R%;0
PasswordUpdateTime  : 12/13/2026 12:37:52 AM
ExpirationTimestamp : 1/12/2027 12:37:52 AM
Source              : EncryptedPassword
DecryptionStatus    : Success
AuthorizedDecryptor  : TEST\Domain Admins
```

A few fields worth reading closely:

- **`Source: EncryptedPassword`** — confirms this is **Windows LAPS**, the modern version, reading from the encrypted `msLAPS-Password` attribute rather than legacy LAPS's plaintext `ms-Mcs-AdmPwd` attribute. Even if someone with insufficient rights managed to read the raw AD attribute, they'd get encrypted data, not a usable password.
- **`DecryptionStatus: Success`** paired with **`AuthorizedDecryptor: TEST\Domain Admins`** — only members of `Domain Admins` are permitted to decrypt this specific machine's password. Anyone outside that group querying the same attribute gets back unreadable ciphertext.
- **`PasswordUpdateTime` / `ExpirationTimestamp`** are exactly 30 days apart on both machines — confirming the configured rotation interval is active and will fire again automatically, with no manual step required.

**The actual proof of concept:** WS01's password (`yQ5@9F7;m2R%;0`) and WS02's password (`141m!wi0(8.PiY`) are two completely independent, unrelated random strings — a direct contrast to the Pass-the-Hash setup, where both machines were deliberately given the identical password `password123`. Stealing WS01's current NTLM hash today would authenticate to WS01 and nothing else; it wouldn't touch WS02 at all, and even that access window closes automatically in 30 days when the password rotates again.

## Why This Actually Fixes the Problem

It's worth being precise about *what* LAPS fixes, since it's not what it might first appear to be. Pass-the-Hash isn't fixed by switching protocols (NTLM to Kerberos), and it isn't fixed by stronger password complexity alone — the actual vulnerability was that **one secret, once stolen, was valid everywhere**. LAPS doesn't make that secret harder to steal from a given machine; it makes stealing it **worthless anywhere else**, and worthless again after 30 days even on the same machine. That's a structural fix to the underlying exposure, not a patch on top of the symptom.

## What I Took Away From This

- **A GPO cannot apply to a container, only an OU** — a detail that initially cost me time looking for machines in the wrong place in AD, and that turned "move the computers into an OU" from a tidiness step into a hard requirement.
- **The self-permission model (`Set-LapsADComputerSelfPermission`) is the same least-privilege pattern as gMSA**, just applied to a different problem: narrow, self-scoped write access beats one powerful central account every time, because it removes the single point of failure entirely rather than just making it harder to reach.
- **Seeing two genuinely different, independently-generated passwords side by side** made the fix concrete in a way reading about LAPS beforehand didn't — this is the exact field (`Password`) that was identical across both machines before, now visibly, provably not.

---
*Part of an ongoing Active Directory home lab, following [cybercertprep.com's AD Home Lab guide](https://cybercertprep.com/blog/active-directory-home-lab-windows-server). Previous entries: [Kerberoasting](./06-kerberoasting.md), [AS-REP Roasting](./07-asrep-roasting.md), [Pass-the-Hash](./08-pass-the-hash.md).*
