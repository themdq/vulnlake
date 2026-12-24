# 7. Four signal tiers, with missing SSVC as a flag

Status: accepted, 2026-12-24

**Context.** The first design had an "Unknown" tier above "Severe". Few CVEs published before 2024 have SSVC, so that tier would hold most of them and could hide a CVSS 9.8.

**Decision.** The tiers, checked in order:
1. **Exploited:** in KEV, or SSVC exploitation is `active`.
2. **Likely:** EPSS >= 0.10, or SSVC `poc` and automatable.
3. **Severe:** CVSS >= 9.0 with no signal above.
4. **Backlog:** everything else.

`ssvc_missing` is a separate flag. Missing never means "no exploitation". Every row stores the reason for its tier and the `rule_version`.

**Trade-offs.** Readers must look at the flag as well as the tier. The thresholds are judgement calls, so they live in `config/rules/`.

**Rule.** Never compare EPSS scores across model versions. v5 replaced v4 on 2026-06-15.
