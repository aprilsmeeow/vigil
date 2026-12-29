# Third-Party Notices & Bundled Detection Datasets

Vigil is licensed under **GNU GPL-3.0-or-later**. All bundled detection datasets below were selected strictly from upstream projects with explicit GPL-3.0-compatible licenses.

## 1. Bundled Community YARA Rules (`scanner-core/data/community_rules.yar`)

Curated from **YARA-Forge Core** (release `20261227`, https://github.com/YARAHQ/yara-forge, licensed under **GNU GPL-3.0**). Only upstream repositories with an explicit GPL-3.0-compatible license (MIT, BSD, Apache-2.0, GPL-3.0) and rules compatible with Vigil's pure-Rust YARA engine are included (535 rules in the data file, of which 295 pass the runtime quality filter; all unlicensed repositories were excluded).

| Repository | License | Bundled Rules | Source & Commit |
| --- | --- | ---: | --- |
| Signature Base | MIT | 221 | https://github.com/Neo23x0/signature-base (`1e703c529e`) |
| SEKOIA | MIT | 146 | https://github.com/SEKOIA-IO/Community (`81d6998261`) |
| Volexity | BSD | 82 | https://github.com/volexity/threat-intel (`0cac0a16ff`) |
| DitekSHen | BSD | 41 | https://github.com/ditekshen/detection (`e76c93dcde`) |
| ESET | BSD | 14 | https://github.com/eset/malware-ioc (`b32ec0c4fb`) |
| WithSecureLabs | BSD | 13 | https://github.com/WithSecureLabs/iocs (`1a8384468d`) |
| CAPE | Apache-2.0 | 8 | https://github.com/kevoreilly/CAPEv2 (`750b10513f`) |
| GCTI | Apache-2.0 | 6 | https://github.com/chronicle/GCTI (`1c5fd42b18`) |
| FireEye-RT | BSD | 2 | https://github.com/mandiant/red_team_tool_countermeasures/ (`3561b71724`) |
| Telekom Security | MIT | 1 | https://github.com/telekom-security/malware_analysis/ (`755efb6658`) |
| Elceef | MIT | 1 | https://github.com/elceef/yara-rulz (`5683b294a1`) |

Vigil also bundles 8 first-party cheat-harm YARA rules (`scanner-core/data/vigil_cheat_harm.yar`) under **GPL-3.0-or-later**.

## 2. Bundled Malware SHA-256 Hash List (`scanner-core/data/malware_hashes.txt`)

- **Source:** `romainmarcoux/malicious-hash` (https://github.com/romainmarcoux/malicious-hash) — aggregates active malware SHA-256 hashes from abuse.ch / MalwareBazaar and other public threat intelligence feeds, ordered by multi-source frequency.
- **License:** MIT License.
- **Snapshot:** 15,000 multi-source active malware SHA-256 hashes (2026-12-28). Users can trigger a manual refresh at any time from Settings (and optionally pair it with a free abuse.ch Auth-Key for direct MalwareBazaar recent-hash pulls).

## 3. Bundled Vulnerable Driver Database (`scanner-core/data/loldrivers.json`)

- **Source:** Living Off The Land Drivers — **LOLDrivers** (https://www.loldrivers.io/, https://github.com/magicsword-io/LOLDrivers).
- **License:** Apache License 2.0.
- **Snapshot:** 2,246 unique vulnerable driver samples across 720 driver families (2026-12-28). Users can trigger a manual refresh at any time from Settings.
