# Attack Simulation 03 — AS-REP Roasting

> ⚠️ **Authorized lab only.** `corp.local` is an isolated lab I own.

| | |
|---|---|
| **ATT&CK** | T1558.004 — Steal or Forge Kerberos Tickets: AS-REP Roasting |
| **Attacker** | `KALI01` (works **even without credentials** for enumeration) |
| **Target** | `jlegacy` — a user with Kerberos pre-authentication disabled |
| **Detections** | DET-0006 |
| **Seeded weakness** | W2 — `jlegacy` has *"Do not require Kerberos pre-authentication"* set |

## 1. Objective

Show that any account configured **without Kerberos pre-authentication** lets an attacker obtain an
offline-crackable blob **without knowing any password** — and that the lab both detects the request
and flags the misconfiguration proactively.

## 2. Background (the why)

Normally, Kerberos **pre-authentication** requires the client to prove it knows the password (by
encrypting a timestamp) *before* the DC returns anything. If pre-auth is disabled, the DC returns an
**AS-REP** containing data encrypted with the user's password hash to *anyone who asks*. That blob
is crackable offline — same idea as Kerberoasting, but it needs **no prior credentials**, only the
username.

## 3. Methodology

### 3.1 Find preauth-disabled accounts and roast them
```bash
# Impacket - with no creds, supply a username list; with creds, it can enumerate from AD
impacket-GetNPUsers corp.local/ -dc-ip 10.10.10.10 -usersfile users.txt -no-pass -format hashcat -outputfile asrep.hashes

# With a valid user, enumerate the flag directly:
impacket-GetNPUsers corp.local/jsmith:'Password123!' -dc-ip 10.10.10.10 -request -format hashcat
```
Result: `jlegacy` returns a `$krb5asrep$23$...` (RC4) hash.

### 3.2 Crack offline
```bash
hashcat -m 18200 asrep.hashes /usr/share/wordlists/rockyou.txt
# -> jlegacy:<password>
```

## 4. Detection

| Signal | Event | Detection |
|---|---|---|
| AS-REQ with **no pre-auth** | 4768, `Pre_Authentication_Type=0` | **DET-0006** |
| Proactive: account *exists* with preauth disabled | AD attribute scan | `AuditReport.ps1` (ASREPRoastable section) |

**Example Wazuh alert (DET-0006):**
```
Rule 100006 (level 12) - DET-0006 AS-REP roasting: pre-auth-less TGT for jlegacy
  MITRE: T1558.004   Pre_Authentication_Type: 0   src_ip: 10.10.30.66
```

> **Two layers:** the detection (DET-0006) catches the *request*, but the stronger control is
> **prevention by inventory** — `AuditReport.ps1` lists every account with `DoesNotRequirePreAuth`
> so the misconfiguration is caught before an attacker uses it. Ideally that list is always empty.

## 5. Investigation

1. **DET-0006 fires** for `jlegacy` from 10.10.30.66.
2. **Is the flag legit?** Check why `jlegacy` has pre-auth off — almost always a legacy/app
   workaround that was never cleaned up. There's rarely a good reason today.
3. **Correlate** with the source host and whether `jsmith` (compromised in Sim 1) drove it. Same
   attacker chain: foothold → enumerate preauth-disabled → roast.
4. **Assess** `jlegacy`'s privileges and whether the (now likely cracked) password is reused.

## 6. Remediation

| Control | Action |
|---|---|
| **Re-enable pre-auth** | Clear *"Do not require Kerberos pre-authentication"* on `jlegacy` (`Set-ADAccountControl -DoesNotRequirePreAuth $false`) |
| **Reset password** | Assume the hash was cracked → reset to a strong/long password |
| **Eliminate org-wide** | Scan and remediate every preauth-disabled account; make "0 accounts" the standard |
| **AES** | Ensure AES so even legitimately-issued material isn't RC4 |
| **Detect + inventory** | DET-0006 for requests; `AuditReport.ps1` weekly so the flag can't silently return |

### Verification
After clearing the flag: `GetNPUsers` returns *no* roastable hash for `jlegacy`
(`KDC_ERR_PREAUTH_REQUIRED`), `AuditReport.ps1` ASREPRoastable count = 0. Evidence:
`Screenshots/sim03-*`.

## 7. Interview soundbite

> "AS-REP roasting is Kerberoasting's no-credential cousin — it only works on accounts with pre-auth
> disabled, so the fix is mostly hygiene: don't disable pre-auth, and audit for it continuously. The
> detection is a 4768 with PreAuthType 0, but the better control is that the audit report should
> never show an account configured that way in the first place."
