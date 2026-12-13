# Active Directory Home Lab

A hands-on home lab built to learn Active Directory administration, common attack techniques, and detection — from the ground up.

## Lab Environment

- **DC01** — Windows Server, Domain Controller for `test.local`
- **WS01 / WS02** — Windows 11, domain-joined clients
- **Kali Linux** — attacker/analysis box
- All VMs on an isolated `VMnet8` virtual network

Built following the [AD Home Lab guide on cybercertprep.com](https://cybercertprep.com/blog/active-directory-home-lab-windows-server), extended with additional practice exercises and writeups.

## Writeups

| # | Topic | Status |
|---|---|---|
| 06 | [Kerberoasting](https://github.com/Mari-em23/ad-homelab/blob/main/06-kerberoasting.md) | ✅ Complete |
| 07 | [AS-REP Roasting](https://github.com/Mari-em23/ad-homelab/blob/main/07-asrep-roasting.md) | ✅ Complete |
| 08 | [Pass-the-Hash](https://github.com/Mari-em23/ad-homelab/blob/main/08-pass-the-hash.md) | ✅ Complete |
| 09 | [LAPS](https://github.com/Mari-em23/ad-homelab/blob/main/09-laps.md) | ✅ Complete |

## What's Covered

Each writeup documents: how the vulnerability was set up, the attack performed step by step (including real errors hit and how they were debugged), why the attack works, how to fix it, and how to detect it in the Domain Controller's event logs.

The last two entries form a connected pair: **Pass-the-Hash** exploits a shared local Administrator password across machines, and **LAPS** is the actual structural fix — demonstrated with before/after proof that each machine now gets its own unique, auto-rotated password.

## Tools Used

Impacket, hashcat, Mimikatz, PowerShell, Active Directory Users and Computers, Group Policy Management, Event Viewer.

---
*Work in progress — new writeups added as the lab grows.*
