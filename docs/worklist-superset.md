<!-- Example output of `uv run vulnlake worklist superset`. Superset stands in for a real inventory. Advisories: OSV.dev. -->
# Worklist for superset

As of 2026-12-25 00:00 UTC: 24 packages to upgrade for 127 CVEs, 1 overdue.

| # | Package | Now | Upgrade to | CVEs | No fix | First due | Top tier |
|---|---|---|---|---|---|---|---|
| 1 | brotli | 1.1.0 | 1.2.1 | 2 | 0 | 2026-10-30 | Exploited |
| 2 | pillow | 11.3.0 | 13.0.0 | 60 | 1 | 2026-12-27 | Likely |
| 3 | pyjwt | 2.10.1 | 2.15.0 | 16 | 1 | 2026-12-27 | Likely |
| 4 | pyarrow | 16.1.0 | 23.0.1 | 2 | 0 | 2026-12-27 | Severe |
| 5 | pyasn1 | 0.6.1 | 0.6.5 | 9 | 0 | 2027-01-07 | Likely |
| 6 | cryptography | 44.0.3 | 50.0.0 | 5 | 0 | 2027-01-07 | Likely |
| 7 | flask-cors | 4.0.2 | 6.0.0 | 3 | 0 | 2027-01-07 | Likely |
| 8 | dnspython | 2.7.0 | 2.9.2 | 2 | 0 | 2027-01-07 | Likely |
| 9 | markdown | 3.8 | 3.8.1 | 1 | 0 | 2027-01-07 | Likely |
| 10 | certifi | 2025.6.15 | 2026.10.18 | 1 | 0 | 2027-01-07 | Severe |
| 11 | urllib3 | 2.5.0 | 2.8.0 | 6 | 0 | 2027-01-07 | Backlog |
| 12 | werkzeug | 3.1.3 | 3.1.9 | 4 | 0 | 2027-01-07 | Backlog |
| 13 | mako | 1.3.10 | 1.4.2 | 3 | 0 | 2027-01-07 | Backlog |
| 14 | msgpack | 1.0.8 | 1.2.3 | 2 | 0 | 2027-01-07 | Backlog |
| 15 | pyopenssl | 25.1.0 | 26.0.0 | 2 | 0 | 2027-01-07 | Backlog |
| 16 | idna | 3.10 | 3.15 | 1 | 0 | 2027-01-07 | Backlog |
| 17 | marshmallow | 3.26.1 | 3.26.2 | 1 | 0 | 2027-01-07 | Backlog |
| 18 | python-dotenv | 1.1.0 | 1.2.2 | 1 | 0 | 2027-01-07 | Backlog |
| 19 | flask | 2.3.3 | 3.1.3 | 1 | 0 | 2027-02-22 | Backlog |
| 20 | geopy | 2.4.1 | 2.5.0 | 1 | 0 | 2027-02-22 | Backlog |
| 21 | paramiko | 3.5.1 | 5.0.0 | 1 | 0 | 2027-02-22 | Backlog |
| 22 | pygments | 2.19.1 | 2.20.0 | 1 | 0 | 2027-02-22 | Backlog |
| 23 | pynacl | 1.5.0 | 1.6.2 | 1 | 0 | 2027-02-22 | Backlog |
| 24 | requests | 2.32.4 | 2.33.0 | 1 | 0 | 2027-02-22 | Backlog |

## CVEs

| Package | CVE | Due | BOD 26-04 | Tier | Why | Fixed in |
|---|---|---|---|---|---|---|
| brotli | CVE-2026-111497 | 2026-10-30 | 3DF | Exploited | kev_listed | 1.2.1 |
| brotli | CVE-2025-6176 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 1.2.0 |
| pillow | CVE-2026-112900 | 2026-12-27 | 3D | Severe | cvss_at_least 9.0 | 13.0.0 |
| pillow | CVE-2026-96639 | 2026-12-27 | 3D | Severe | cvss_at_least 9.0 | 13.0.0 |
| pillow | CVE-2026-25990 | 2026-12-27 | 3D | Backlog |  | 12.1.1 |
| pillow | CVE-2026-42311 | 2026-12-27 | 3D | Backlog |  | 12.2.0 |
| pillow | CVE-2026-112390 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112392 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112394 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112395 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112397 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112399 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112400 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112402 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112404 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112893 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112894 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112896 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112898 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-114501 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-54059 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-54060 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-55379 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-55380 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-59197 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-59199 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-59200 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-59204 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-59205 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 12.3.0 |
| pillow | CVE-2026-96640 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 13.0.0 |
| pillow | CVE-2026-112393 | 2027-01-07 | 14D | Severe | cvss_at_least 9.0 | 13.0.0 |
| pillow | CVE-2026-112398 | 2027-01-07 | 14D | Severe | cvss_at_least 9.0 | 13.0.0 |
| pillow | CVE-2026-112403 | 2027-01-07 | 14D | Severe | cvss_at_least 9.0 | 13.0.0 |
| pillow | CVE-2026-112401 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112406 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112891 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112895 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112901 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-40192 | 2027-01-07 | 14D | Backlog |  | 12.2.0 |
| pillow | CVE-2026-96637 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-96643 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-96778 | 2027-01-07 | 14D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112391 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112396 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112892 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112897 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112899 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-112902 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-128066 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-128067 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-137940 | 2027-02-22 | 60D | Backlog |  | none |
| pillow | CVE-2026-42308 | 2027-02-22 | 60D | Backlog |  | 12.2.0 |
| pillow | CVE-2026-42309 | 2027-02-22 | 60D | Backlog |  | 12.2.0 |
| pillow | CVE-2026-42310 | 2027-02-22 | 60D | Backlog |  | 12.2.0 |
| pillow | CVE-2026-54058 | 2027-02-22 | 60D | Backlog |  | 12.3.0 |
| pillow | CVE-2026-55798 | 2027-02-22 | 60D | Backlog |  | 12.3.0 |
| pillow | CVE-2026-59198 | 2027-02-22 | 60D | Backlog |  | 12.3.0 |
| pillow | CVE-2026-96636 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-96638 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-96641 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-96642 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pillow | CVE-2026-96644 | 2027-02-22 | 60D | Backlog |  | 13.0.0 |
| pyjwt | CVE-2026-102268 | 2026-12-27 | 3D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 2.14.0 |
| pyjwt | CVE-2026-101917 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 2.14.0 |
| pyjwt | CVE-2026-101918 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 2.15.0 |
| pyjwt | CVE-2026-32597 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 2.12.0 |
| pyjwt | CVE-2026-48525 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 2.13.0 |
| pyjwt | CVE-2026-102267 | 2027-01-07 | 14D | Backlog |  | 2.14.0 |
| pyjwt | CVE-2026-102271 | 2027-01-07 | 14D | Backlog |  | 2.14.0 |
| pyjwt | CVE-2026-48526 | 2027-01-07 | 14D | Backlog |  | 2.13.0 |
| pyjwt | CVE-2025-45768 | 2027-02-22 | 60D | Backlog |  | none |
| pyjwt | CVE-2026-102269 | 2027-02-22 | 60D | Backlog |  | 2.14.0 |
| pyjwt | CVE-2026-102270 | 2027-02-22 | 60D | Backlog |  | 2.14.0 |
| pyjwt | CVE-2026-102274 | 2027-02-22 | 60D | Backlog |  | 2.14.0 |
| pyjwt | CVE-2026-102275 | 2027-02-22 | 60D | Backlog |  | 2.15.0 |
| pyjwt | CVE-2026-48522 | 2027-02-22 | 60D | Backlog |  | 2.13.0 |
| pyjwt | CVE-2026-48523 | 2027-02-22 | 60D | Backlog |  | 2.13.0 |
| pyjwt | CVE-2026-48524 | 2027-02-22 | 60D | Backlog |  | 2.13.0 |
| pyarrow | CVE-2024-52338 | 2026-12-27 | 3D | Severe | cvss_at_least 9.0 | 17.0.0 |
| pyarrow | CVE-2026-25087 | 2027-02-22 | 60D | Backlog |  | 23.0.1 |
| pyasn1 | CVE-2026-119194 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 0.6.5 |
| pyasn1 | CVE-2026-119195 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 0.6.5 |
| pyasn1 | CVE-2026-119196 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 0.6.5 |
| pyasn1 | CVE-2026-23490 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 0.6.2 |
| pyasn1 | CVE-2026-30922 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 0.6.3 |
| pyasn1 | CVE-2026-119197 | 2027-01-07 | 14D | Backlog |  | 0.6.5 |
| pyasn1 | CVE-2026-59884 | 2027-01-07 | 14D | Backlog |  | 0.6.4 |
| pyasn1 | CVE-2026-59885 | 2027-01-07 | 14D | Backlog |  | 0.6.4 |
| pyasn1 | CVE-2026-59886 | 2027-01-07 | 14D | Backlog |  | 0.6.4 |
| cryptography | CVE-2026-69249 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 49.0.0 |
| cryptography | CVE-2026-26007 | 2027-02-22 | 60D | Backlog |  | 46.0.5 |
| cryptography | CVE-2026-34073 | 2027-02-22 | 60D | Backlog |  | 46.0.6 |
| cryptography | CVE-2026-69247 | 2027-02-22 | 60D | Backlog |  | 50.0.0 |
| cryptography | CVE-2026-69248 | 2027-02-22 | 60D | Backlog |  | 49.0.0 |
| flask-cors | CVE-2024-6844 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 6.0.0 |
| flask-cors | CVE-2024-6839 | 2027-02-22 | 60D | Backlog |  | 6.0.0 |
| flask-cors | CVE-2024-6866 | 2027-02-22 | 60D | Backlog |  | 6.0.0 |
| dnspython | CVE-2026-128089 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 2.9.2 |
| dnspython | CVE-2026-114605 | 2027-01-07 | 14D | Backlog |  | 2.9.0 |
| markdown | CVE-2025-69534 | 2027-01-07 | 14D | Likely | ssvc_exploitation poc, ssvc_automatable yes | 3.8.1 |
| certifi | CVE-2026-144304 | 2027-01-07 | 14D | Severe | cvss_at_least 9.0 | 2026.10.18 |
| urllib3 | CVE-2026-97687 | 2027-01-07 | 14D | Backlog |  | 2.8.0 |
| urllib3 | CVE-2025-66418 | 2027-02-22 | 60D | Backlog |  | 2.6.0 |
| urllib3 | CVE-2025-66471 | 2027-02-22 | 60D | Backlog |  | 2.6.0 |
| urllib3 | CVE-2026-21441 | 2027-02-22 | 60D | Backlog |  | 2.6.3 |
| urllib3 | CVE-2026-44431 | 2027-02-22 | 60D | Backlog |  | 2.7.0 |
| urllib3 | CVE-2026-97689 | 2027-02-22 | 60D | Backlog |  | 2.8.0 |
| werkzeug | CVE-2025-66221 | 2027-01-07 | 14D | Backlog |  | 3.1.4 |
| werkzeug | CVE-2026-102598 | 2027-01-07 | 14D | Backlog |  | 3.1.9 |
| werkzeug | CVE-2026-21860 | 2027-02-22 | 60D | Backlog |  | 3.1.5 |
| werkzeug | CVE-2026-27199 | 2027-02-22 | 60D | Backlog |  | 3.1.6 |
| mako | CVE-2026-44307 | 2027-01-07 | 14D | Backlog |  | 1.3.12 |
| mako | CVE-2026-102991 | 2027-02-22 | 60D | Backlog |  | 1.4.2 |
| mako | CVE-2026-41205 | 2027-02-22 | 60D | Backlog |  | 1.3.11 |
| msgpack | CVE-2026-114613 | 2027-01-07 | 14D | Backlog |  | 1.2.3 |
| msgpack | CVE-2026-57585 | 2027-01-07 | 14D | Backlog |  | 1.2.1 |
| pyopenssl | CVE-2026-27459 | 2027-01-07 | 14D | Backlog |  | 26.0.0 |
| pyopenssl | CVE-2026-27448 | 2027-02-22 | 60D | Backlog |  | 26.0.0 |
| idna | CVE-2026-45409 | 2027-01-07 | 14D | Backlog |  | 3.15 |
| marshmallow | CVE-2025-68480 | 2027-01-07 | 14D | Backlog |  | 3.26.2 |
| python-dotenv | CVE-2026-28684 | 2027-01-07 | 14D | Backlog |  | 1.2.2 |
| flask | CVE-2026-27205 | 2027-02-22 | 60D | Backlog |  | 3.1.3 |
| geopy | CVE-2026-77387 | 2027-02-22 | 60D | Backlog |  | 2.5.0 |
| paramiko | CVE-2026-44405 | 2027-02-22 | 60D | Backlog |  | 5.0.0 |
| pygments | CVE-2026-4539 | 2027-02-22 | 60D | Backlog |  | 2.20.0 |
| pynacl | CVE-2025-69277 | 2027-02-22 | 60D | Backlog |  | 1.6.2 |
| requests | CVE-2026-25645 | 2027-02-22 | 60D | Backlog |  | 2.33.0 |

## Advisories without a CVE

Nothing to rank these by. Read them.

- cryptography: GHSA-537c-gmf6-5ccf Vulnerable OpenSSL included in cryptography wheels
- pillow: GHSA-78g4-xqwv-q3g8 Pillow: Bundled libopenjp2 2.5.4 in all wheels since 11.1.0 carries OSV-2025-219 heap-buffer-overflow write reachable from Image.open().load()
- pyjwt: GHSA-pxh4-856f-4h89 PyJWT: HS256/384/512 verify accepts empty HMAC key via oct JWK (PyJWK/PyJWKClient) enabling token forgery

0 of 127 deadlines assume a missing SSVC value: the worst case for CVEs in KEV, the best case otherwise.
Upgrades are the first fixed release in each advisory. Check for breaking changes.
Deadlines are our reading of CISA BOD 26-04, not compliance advice.

