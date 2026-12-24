# 3. Report workload with recall, and freeze the rules

Status: accepted, 2026-12-24

**Context.** A rule that flags every CVE catches 100% of KEV additions. The first result, 38 of 189, has a 95% interval of about 15% to 26%. The EPSS rule also changed after results were seen.

**Decision.**
- Always report the share caught, its interval and the number of CVEs flagged per day.
- Compare against CVSS >= 9.0, EPSS alone and SSVC alone.
- Commit `config/rules/v1.yml` before the backtest runs. A changed rule gets a new version.
- Treat 2026-06-16 to the freeze date as exploratory. Score later KEV additions separately, and make that the final number.
- Report CVEs not yet published before listing as their own group.

**Why.** Teams need to know what a rule costs as well as what it catches.

**Trade-offs.** The final number waits until late March 2027, and its sample will still be small.

**Disclosure.** A check on 2026-12-24 already looked at the exploratory window. EPSS >= 0.10 alone caught 29 of the 164 additions with a score the day before, and flagged about 17,300 of 378,600 CVEs on a median day.

**Limit.** KEV listing is not first exploitation. The write-up must say so.
