# AS-REP Roasting in an Active Directory Home Lab

This writeup continues my Active Directory home lab series — following [cybercertprep.com's AD Home Lab guide](https://cybercertprep.com/blog/active-directory-home-lab-windows-server) — this time covering **AS-REP Roasting**, a close cousin of Kerberoasting that targets a completely different misconfiguration.

## Background Concepts

Before getting into the attack, a couple of building blocks worth defining clearly:

**Key Distribution Center (KDC):** the Kerberos service running on each Active Directory Domain Controller. It's the component responsible for authenticating users and computers, and for issuing every ticket involved in that process.

**etype (encryption type):** the numeric identifier Kerberos uses to say *which algorithm* was used to encrypt a given ticket. Every time the KDC encrypts something — a TGT, a service ticket, an AS-REP — it picks an algorithm, and etype is the official code for that choice. This number shows up directly in captured hashes (the number right after the prefix, e.g. `$krb5asrep$23$...`).

| etype number | Algorithm |
|---|---|
| 17 | AES128-CTS-HMAC-SHA1 |
| 18 | AES256-CTS-HMAC-SHA1 |
| 23 | RC4-HMAC-MD5 |

As a quick recap, **Kerberoasting** exploits the Kerberos authentication protocol by stealing a *service ticket* — recovering a service account's plaintext password offline to gain access and potentially move laterally. It specifically targets accounts that have a **Service Principal Name (SPN)** registered.

AS-REP Roasting is a different attack on the same protocol, targeting a different weak point entirely.

## What Is AS-REP Roasting?

AS-REP Roasting exploits a **configuration weakness**: an account with Kerberos **pre-authentication disabled**.

**Normal login flow (pre-authentication enabled, no vulnerability):**
1. A user sends an **AS-REQ** containing pre-authentication data — a timestamp encrypted using a key derived from the user's password.
2. The KDC checks whether that proof is valid (it tries to decrypt the timestamp using the account's real password).
3. Only if that proof checks out does the KDC reply with an **AS-REP**.

**With the vulnerability (pre-authentication disabled):**
1. Anyone on the network can send an AS-REQ for the vulnerable account — the only requirement is knowing its **username**.
2. The KDC **skips the proof check entirely** and sends the AS-REP directly, no password needed to get this far.
3. That AS-REP contains data encrypted with a key derived from the account's real password.
4. The attacker takes that encrypted blob and cracks it offline with hashcat — same offline-brute-force principle as Kerberoasting, just against a different piece of ciphertext.

The critical insight: **this attack requires no valid credentials up front** — only a username. That makes it even more exposed than Kerberoasting, which at minimum requires one authenticated domain account to even ask for a service ticket.

## Setting Up and Running the Attack

### Disabling pre-authentication (simulating the misconfiguration)
```powershell
Set-ADAccountControl -Identity alice -DoesNotRequirePreAuth $true
```

### Auditing for this misconfiguration across the domain
```powershell
Get-ADUser -Filter * -Properties DoesNotRequirePreAuth |
Where-Object { $_.DoesNotRequirePreAuth -eq $true }
```
This pulls every account in the domain with pre-auth disabled — useful both as the attacker (to find targets) and as a defender (to find and fix exposure proactively).

### Harvesting AS-REP hashes
```bash
impacket-GetNPUsers -request test.local/ -dc-ip 192.168.10.10 -usersfile /usr/share/wordlists/usernames.txt > bruteforce_users.txt
cat bruteforce_users.txt | grep "TEST.LOCAL"
```
This brute-forces a list of candidate usernames against the KDC — any account found with pre-auth disabled returns a crackable hash directly, no valid password required to reach this point.

**Result:**
```
$krb5asrep$23$alice@TEST.LOCAL:cdf7c2ca2f01dbe8432a8846c1d6f81f$ee656ad7f248792173e1d7b865f36ce3c8085ba4bb9e6f9e6dea4ec149b3abc8afbb9de479cb6da4e36189f5c0dd56d86d137d996e343898a5fc99e598225c1fd590d18a1bb4f385771b5743633d980a1e84ab3f5316e2d1d5b458c694b49a039b8cd2796118b67f80e62ad91ea34cd665e6895c4d5e2a4ffd94ea5731db38fa899cf0d2eff19729dbf71242555e95c25c9407c149ddb591e6d2b9b4a9a0e5fada5b92420cd9c8c9326a2e595ecdb4474a248fdd10ac2a92a515c3dc170571cfe51d64ea82a9e6f4d72832ed7f99a5082abf3a5d4ed686e2657b6b4bc54f1ae7fcf075
```
Note the `23` after the prefix — this hash was generated under RC4-HMAC. Switching the account to AES256 instead produces an etype `18` hash (`$krb5asrep$18$...`) — same attack, same vulnerability, just a different encryption algorithm wrapping the data.

### Cracking with hashcat
```bash
hashcat -m 18200 alice-ciphertext.hash mywordlist.txt
```
Mode `18200` corresponds to AS-REP with RC4 (etype 23). If the account were AES256 instead, the mode would need to change to `32200` to match etype 18 — each encryption algorithm requires a different hashcat mode because the key derivation and cipher math differ completely.

**Tip:** if the Kerberos encryption type is unknown, omit the `-m` flag entirely — hashcat will auto-detect the hash mode from the hash string itself.

### Why AES256 doesn't fix this
It's tempting to think switching to a stronger encryption type (AES256 over RC4) solves the problem — it doesn't. AES256 only makes the *cracking* slower; it does nothing to the actual vulnerability, which is that **no password proof is required to get the AS-REP in the first place**. The only real fix is re-enabling pre-authentication, which forces an attacker to already know the password before the KDC will respond at all.

## Detection

Unlike Kerberoasting — where the attack itself leaves an identifiable 4769 event with a notable ticket encryption type — AS-REP Roasting is trickier: a roasted account's **normal, legitimate login** generates the exact same signature as an attack attempt (`Event ID 4768`, `Pre-Authentication Type: 0`), because the vulnerable configuration removes the pre-auth step for every request, not just malicious ones. You can't tell "alice logging in normally" apart from "someone roasting alice" by looking at a single event.

What *does* stand out is the **brute-force reconnaissance step** that usually precedes a successful roast — attackers scanning a username list to find which accounts are vulnerable in the first place. Watch for:

- A burst of **"Audit Failure" 4768 events** (failed AS-REQs for usernames that don't exist or aren't vulnerable)
- Followed by one or more **"Audit Success" 4768 events** around the same time (the accounts that *are* vulnerable, responding without a proof check)

That pattern — many failures clustered with a handful of successes in a short window — is a strong signal of a username brute-force/roasting sweep, even though no single event in isolation proves it.

**Fix:** ensure pre-authentication is enabled for all accounts, and periodically audit for `DoesNotRequirePreAuth` accounts domain-wide rather than relying on catching the attack in the log stream in real time.

## Synthesis: Kerberoasting vs. AS-REP Roasting

| Feature | AS-REP Roasting | Kerberoasting |
|---|---|---|
| Hashcat mode | 18200 (RC4) / 32200 (AES256) | 13100 (RC4) |
| Ticket | AS-REP response | TGS service ticket |
| Target | Account without pre-authentication | Account associated with an SPN |
| Exchange | Authentication (AS) | Service ticket (TGS) |
| Hash prefix | `$krb5asrep$` | `$krb5tgs$` |
| Credentials needed to attack | None — just a valid username | One authenticated domain account |
| Root cause | Pre-auth disabled on the account | Weak password on a service account |
| Real fix | Re-enable pre-authentication | Strong password, AES, or gMSA |

Despite targeting different Kerberos exchanges, both attacks converge on the exact same underlying idea: **Kerberos hands back ciphertext that's encrypted with a key derived from someone's password, and nothing stops an attacker from taking that ciphertext home and guessing passwords against it offline, with no lockout policy and no further contact with the DC.** Kerberoasting reaches that ciphertext through a *service* ticket request (requires being an authenticated user, targets *services*); AS-REP Roasting reaches it through the *initial login* exchange itself (requires nothing but a username, targets *user accounts* with a specific misconfiguration).

That's also why switching encryption type (RC4 → AES256) "fixes" neither attack on its own — it only changes which hashcat mode is needed, not whether the ciphertext exists to be cracked in the first place. In both cases, the actual fix addresses the *configuration* (strong/managed passwords for Kerberoasting, pre-auth enabled for AS-REP Roasting) rather than the encryption algorithm.

## What I Took Away From This

A few concepts that clicked for me working through both attacks back to back:

- **The event ID alone never tells the full story.** 4769 is normal for every service access; 4768 is normal for every login. The actual signal is always in the *details* of the event — ticket encryption type, pre-auth type — not the ID itself.
- **A GUI login is not a different mechanism from a command-line attack tool** — logging into Windows 11 at the lock screen triggers the exact same AS-REQ → TGT → TGS-REQ chain that `GetUserSPNs` or `GetNPUsers` trigger manually. The tools just expose and let you capture pieces of a process that normally runs silently in the background.
- **Offline cracking is only possible because of what's *not* protected:** the ciphertext itself travels freely (it has to, for the exchange to work), and nothing in Kerberos prevents an attacker from taking it elsewhere to brute-force at their own pace, with no DC involvement and no account lockout.
- **Stronger encryption ≠ fixed vulnerability.** Both attacks taught me the same lesson from two different angles: AES vs RC4 changes how *hard* a crack is, not whether the underlying misconfiguration exists.

---
*Part of an ongoing Active Directory home lab, following [cybercertprep.com's AD Home Lab guide](https://cybercertprep.com/blog/active-directory-home-lab-windows-server). Previous entry: [Kerberoasting](./06-kerberoasting.md).*
