# ta-kc — Threat Actor Kill Chains

A daily index that maps threat actors to the MITRE ATT&CK techniques attributed
to them, grouped by the ATT&CK Enterprise tactics in kill-chain order. One
machine-readable file, `takc.json`, rebuilt every day from public sources.

![Techniques per tactic for the broadest actors](assets/matrix.svg)

<!-- stats:start -->
**229 actors** · **542 distinct techniques** ·
170 from MITRE ATT&CK ·
69 from ransomware.live ·
10 in both · 69 ransomware crews

<sub>Data last rebuilt on 2026-12-25.</sub>
<!-- stats:end -->

## What is in the file

`takc.json` is a JSON array. Each element is one actor:

```json
{
  "threat-actor": "APT28",
  "aliases": [
    "FROZENLAKE",
    "Fancy Bear",
    "Forest Blizzard",
    "..."
  ],
  "sources": [
    "attack"
  ],
  "ransomware": false,
  "attack-id": "G0007",
  "killchain": {
    "reconnaissance": [
      "T1589.001",
      "T1591",
      "T1595.002",
      "..."
    ],
    "resource-development": [
      "T1583.001",
      "T1583.003",
      "T1583.006",
      "..."
    ],
    "initial-access": [
      "T1078",
      "T1078.004",
      "T1091",
      "..."
    ]
  }
}
```

- **`threat-actor`** — the canonical name. Names from different sources are
  reconciled through MISP galaxy synonyms, so an actor appears once.
- **`aliases`** — every other name seen for the actor across the sources.
- **`sources`** — which feeds carry technique data for it: `attack`,
  `ransomware.live`, or both.
- **`ransomware`** — true when a ransomware crew.
- **`attack-id`** — the ATT&CK group id (`Gxxxx`) when the actor is a named
  ATT&CK group.
- **`killchain`** — tactic slug to the sorted list of ATT&CK technique ids
  (`Txxxx`, sub-techniques as `Txxxx.yyy`) the actor uses in that tactic.

## Tactics

Tactics and their kill-chain order are read live from the ATT&CK matrix, so an
ATT&CK change carries through without editing code. ATT&CK v20 renamed Defense
Evasion to **Stealth** (`stealth`) and split out **Defense Impairment**
(`defense-impairment`); both appear below.

<!-- tactics:start -->
| Tactic | Actors | Techniques |
|---|---:|---:|
| `reconnaissance` | 54 | 36 |
| `resource-development` | 125 | 45 |
| `initial-access` | 183 | 26 |
| `execution` | 192 | 50 |
| `persistence` | 156 | 70 |
| `privilege-escalation` | 150 | 66 |
| `stealth` | 194 | 103 |
| `defense-impairment` | 119 | 34 |
| `credential-access` | 128 | 55 |
| `discovery` | 158 | 49 |
| `lateral-movement` | 115 | 23 |
| `collection` | 122 | 38 |
| `command-and-control` | 163 | 42 |
| `exfiltration` | 95 | 16 |
| `impact` | 94 | 21 |
<!-- tactics:end -->

## Most attributed techniques

<!-- toptech:start -->
| Technique | Actors |
|---|---:|
| `T1078` Valid Accounts | 238 |
| `T1053.005` Scheduled Task | 168 |
| `T1547.001` Registry Run Keys / Startup Folder | 133 |
| `T1059.001` PowerShell | 110 |
| `T1078.002` Domain Accounts | 97 |
| `T1204.002` Malicious File | 96 |
| `T1105` Ingress Tool Transfer | 93 |
| `T1566.001` Spearphishing Attachment | 91 |
| `T1059.003` Windows Command Shell | 88 |
| `T1082` System Information Discovery | 85 |
| `T1588.002` Tool | 85 |
| `T1083` File and Directory Discovery | 80 |
<!-- toptech:end -->

## Annual exploitation (CISA KEV)

CISA KEV names no actor, so it adds no technique to the index. It does anchor the
timeline: how many vulnerabilities enter the catalogue each year and how many are
flagged as used in ransomware campaigns.

![CISA KEV additions per year](assets/annual.svg)

<!-- years:start -->
| Year | KEV added | Ransomware-linked |
|---|---:|---:|
| 2021 | 311 | 84 |
| 2022 | 555 | 132 |
| 2023 | 187 | 44 |
| 2024 | 186 | 44 |
| 2025 | 245 | 32 |
| 2026 | 383 | 30 |
<!-- years:end -->

<sub>KEV catalogue version 2026.12.23, 1,867 entries.</sub>

## Sources

- **MITRE ATT&CK** (Enterprise STIX, `attack-stix-data`) — named Groups and the
  techniques attributed to them. The authoritative technique source.
- **ransomware.live** (v2 API) — ransomware crews and their mapped TTPs, for the
  crews ATT&CK does not track as Groups.
- **MISP galaxy** `threat-actor` cluster — synonyms, used only to merge names so
  the same actor is not listed twice.
- **CISA KEV** — the annual exploitation statistics above.

## Build it yourself

```sh
python3 generate_takc.py          # fetches every source, writes takc.json
```

Pass `--attack`, `--ransomware`, `--misp` or `--kev` to read a local copy of a
source instead of fetching it.

## Credits & license

Built and maintained by [dogasantos](https://github.com/dogasantos). The index
is derived from the sources above; each keeps its own terms. MITRE ATT&CK is
© The MITRE Corporation, released under the ATT&CK terms of use. ransomware.live
data is by Julien Mousqueton. MISP galaxy is by the MISP community. CISA KEV is
public-domain U.S. government work.

Released under the MIT License. See `LICENSE`.
