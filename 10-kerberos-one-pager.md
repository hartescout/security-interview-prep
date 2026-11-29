# 10 — Kerberos & AD Authentication: One-Pager

The ticket flow, the attacks, and the events that catch them — each item in under a minute. Then the NTLM fallback and where the secrets actually live. The one sentence to open with: **everything hinges on which key encrypts which blob** — get that wrong and the attacks don't make sense.

## The flow
1. **AS-REQ → AS-REP.** The client encrypts a timestamp with the user's key (the NT hash) to prove it knows the password. The KDC returns a **TGT** encrypted with `krbtgt`'s key. If "do not require pre-authentication" is set, no proof is needed and the AS-REP comes back crackable — that's AS-REP roasting.
2. **TGS-REQ → TGS-REP.** Present the TGT plus the target **SPN**. The KDC returns a **service ticket** encrypted with the *service account's* key. Present that ticket to the service; no password is ever sent over the wire.
3. **The PAC.** Every ticket carries the **Privilege Attribute Certificate** — the user's group SIDs — which the target validates. A forged ticket must also forge a valid PAC (or land on a target that skips validation).

## The attacks (mechanism → the event that catches it)
4. **Kerberoasting.** Request a service ticket for an SPN whose account has a weak password; the ticket is encrypted with the *service* hash, so crack it offline. Detect: **4769** with RC4 (0x17) encryption types and unusual SPN-request volume.
5. **AS-REP roasting.** No pre-auth account → crackable AS-REP encrypted with the *user's* hash. Detect: **4768** with pre-authentication type 0.
6. **Golden ticket.** Forge a TGT using the `krbtgt` hash (requires domain admin). Detect: 4768 with an anomalous ticket lifetime (golden is often 10 years) or PAC anomalies.
7. **Silver ticket.** Forge a *service* ticket using a service-account hash — no DC contact, so it never shows up in 4769. Detect: logon anomalies at the target service instead.
8. **Pass-the-ticket / pass-the-key.** Inject a stolen ticket (Rubeus `ptt`) or a hash-derived key into a session — no new ticket request is logged at all.
9. **Delegation.** **Unconstrained** — the service holds users' TGTs, so a compromised host leaks them from LSASS. **Constrained** — protocol transition via **S4U2Self/S4U2Proxy**. **RBCD (resource-based)** — write `msDS-AllowedToActOnBehalfOfOtherIdentity` on a computer object, then S4U2Self as a machine account. Detect RBCD: **5136 / 4741 / 4742** on that attribute.
10. **DCSync.** `DRSGetNCChanges` pulls hashes as if you were a replica DC. Detect: **4662** with replication GUIDs from a non-DC.

## NTLM fallback (and why relay matters)
11. **The hashes.** **NT** = MD4 of the UTF-16LE password; **LM** = DES-based (mostly gone). NTLM is challenge-response: the server sends an 8-byte challenge; **v1** DES-encrypts it with the hash (crackable), **v2** adds a client nonce + timestamp with HMAC-MD5 (no replay, still crackable offline).
12. **Pass-the-hash** = supply the NT hash directly in the response. **Overpass-the-hash** = trade the hash for a Kerberos TGT (Rubeus `asktgt`).
13. **NTLM relay.** Forward the victim's challenge-response to a different target — works when SMB signing is off and LDAP signing + channel binding (EPA) are off. The chain: coerce auth (**PetitPotam** MS-EFSRPC, **PrinterBug** MS-RPRN, **DFSCoerce** MS-DFSNM) → relay to LDAP/AD CS → DCSync rights or a DC machine certificate. Detect: **4624** logon type 3 with NTLM where `WorkstationName` ≠ source IP; also **4776**, **8004**, **4648**.

## Where the secrets live
14. **lsass.** Cached hashes, tickets, and plaintext (if WDigest is on). Dump via `MiniDumpWriteDump`, handle duplication, or direct read. Guarded by **RunAsPPL** (PPL-Lsa) and **Credential Guard** (secrets move to `LsaIso.exe`, so a dump yields nothing).
15. **Registry hives.** **SAM** holds NT hashes — decrypted with a **boot key** assembled from the class names of `Lsa\JD`, `Skew1`, `GBG`, `Data`. **SECURITY** holds LSA secrets and DCC2 cached domain logons. `reg save` then decrypt offline.
16. **DPAPI.** Master keys under `%APPDATA%\Microsoft\Protect\<SID>\`, encrypted with **PBKDF2 over (password SHA1-or-NT-hash + SID + 16-byte salt)**. Domain users also have a **domain backup key** (recoverable via RPC). **CREDHIST** holds old password hashes. Browser credential theft chains off this (Chrome/Edge `v10` = DPAPI, `v11` = App-Bound Encryption).

## Numbers to know cold
| What | Value |
|---|---|
| NT hash | MD4(UTF-16LE password) |
| Kerberoasting | 4769, RC4 = 0x17 |
| AS-REP roasting | 4768, pre-auth type 0 |
| Golden ticket | forged TGT with krbtgt hash, ~10-yr lifetime |
| DCSync | 4662, replication GUIDs from a non-DC |
| NTLM relay | 4624 type 3, `WorkstationName` ≠ source IP |
| RBCD attribute | `msDS-AllowedToActOnBehalfOfOtherIdentity` (5136/4741/4742) |
| SAM boot key | class names of `Lsa\JD`, `Skew1`, `GBG`, `Data` |
| DPAPI key | PBKDF2(password SHA1-or-NT-hash + SID + salt) |
