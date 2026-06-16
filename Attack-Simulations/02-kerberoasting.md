# Attack Simulation 02 — Kerberoasting

> ⚠️ **Authorized lab only.** `corp.local` is an isolated lab I own.

| | |
|---|---|
| **ATT&CK** | T1558.003 — Steal or Forge Kerberos Tickets: Kerberoasting |
| **Attacker** | `KALI01`, authenticated as `jsmith` (any valid domain user) |
| **Target** | `svc-sql` — a user account with a registered SPN |
| **Detections** | DET-0005 |
| **Seeded weakness** | W1 — `svc-sql` is a standard account with an SPN and a weak password (`Summer2024!`), RC4 enabled |

## 1. Objective

Show that **any authenticated domain user** can request a service ticket for any account that has a
Service Principal Name (SPN), and that if that account's password is weak, the ticket can be cracked
offline to recover the plaintext — with no traffic to the target service and no elevated rights.

## 2. Background (the why)

When a user requests a Kerberos service ticket (TGS), the DC encrypts part of it with the **service
account's password hash**. If the account supports **RC4** (`0x17`), the encryption is fast to brute
force offline. So an attacker:
1. Asks the DC for TGS tickets for SPN-bearing accounts (legitimate Kerberos traffic — 4769).
2. Takes the RC4-encrypted tickets offline.
3. Cracks them with a wordlist; success = the service account's plaintext password.

This is dangerous because service accounts are often over-privileged and have stale, human-chosen
passwords.

## 3. Methodology

### 3.1 Find Kerberoastable accounts
```bash
# Impacket - list user accounts with SPNs and request their tickets in one step
impacket-GetUserSPNs corp.local/jsmith:'Password123!' -dc-ip 10.10.10.10 -request -outputfile tgs.hashes
```
Result: `svc-sql` (SPN `MSSQLSvc/sql01.corp.local:1433`) → an RC4 (`$krb5tgs$23$...`) hash written
to `tgs.hashes`.

### 3.2 Crack offline (on the attacker box, no contact with the domain)
```bash
hashcat -m 13100 tgs.hashes /usr/share/wordlists/rockyou.txt
# -> svc-sql:Summer2024!
```

### 3.3 Impact
`svc-sql`'s plaintext is recovered. If `svc-sql` were a local admin on servers or a member of a
privileged group, this is a direct path to escalation/lateral movement.

## 4. Detection

| Signal | Event | Detection |
|---|---|---|
| TGS requested with **RC4** for a non-machine SPN account | 4769, `Ticket_Encryption_Type=0x17`, `Ticket_Options=0x40810000` | **DET-0005** |
| One user requesting TGS for **many** SPNs quickly | burst 4769 | DET-0005 (volume variant) / DET-0016 |

**Example Wazuh alert (DET-0005):**
```
Rule 100005 (level 12) - DET-0005 Kerberoasting: RC4 service ticket for svc-sql by jsmith
  MITRE: T1558.003   Ticket_Encryption_Type: 0x17   src_ip: 10.10.30.66
```

> **Key detection insight:** the *cracking* is invisible (offline), so detection must catch the
> *request*. The tell is **RC4** (`0x17`) tickets for service accounts in an AES-capable domain —
> legitimate modern services should request AES (`0x12`). RC4 TGS for a user-SPN account = roasting.

## 5. Investigation

1. **DET-0005 fires:** requester `jsmith`, target SPN `svc-sql`, RC4. One ticket or many?
2. **Behavioural check:** does `jsmith` ever legitimately use `MSSQLSvc`? (No — a Finance analyst.)
   Single RC4 TGS for a service account they don't use = roasting.
3. **Correlate:** was `jsmith` recently compromised (Sim 1 → DET-0003)? Did recon (DET-0016) precede
   this? Build the chain: spray → user → enumerate SPNs → roast.
4. **Assess exposure:** what can `svc-sql` access? Check its group memberships (`AuditReport.ps1`
   Kerberoastable section flags it and whether it's AES-only). Assume the password is now known.
5. **Decide:** if `svc-sql` is privileged, escalate to IR; rotate immediately.

## 6. Remediation

| Control | Action |
|---|---|
| **Migrate to gMSA** | Replace `svc-sql` with a **group Managed Service Account** — 240-bit, auto-rotated password that no human knows and is effectively uncrackable |
| **If gMSA impossible** | Set a **25+ character random** password; long enough that offline cracking is infeasible |
| **Force AES** | Set `msDS-SupportedEncryptionTypes` to AES-only; stop issuing RC4 tickets for the account |
| **Least privilege** | Remove the service account from any privileged group; grant only the rights the service needs |
| **Detect** | Keep DET-0005; alert on *any* RC4 TGS for a service account and on accounts still lacking AES |
| **Hygiene** | `AuditReport.ps1` weekly lists all SPN accounts + whether AES-only + password age |

### Verification
After migrating `svc-sql` to a gMSA (or 25-char password + AES): re-run `GetUserSPNs -request` —
the issued ticket is AES (`0x12`), hashcat fails on the wordlist, and `AuditReport.ps1` shows the
account AES-only with no weak-password finding. Evidence: `Screenshots/sim02-*`.

## 7. Interview soundbite

> "Kerberoasting works because any user can request a service ticket and the DC encrypts it with the
> service account's key. The fix isn't blocking the request — it's making the key uncrackable: gMSA
> or a 25+ char password, plus AES so there's no RC4 to roast. Detection-wise, an RC4 service ticket
> for a user-SPN account in an AES domain is the signature."
