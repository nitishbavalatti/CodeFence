| Measure | Result |
|---|---|
| Seeded defects detected (claimed formats/rules) | 16/16 (100%) |
| Missed critical findings | 0: none |
| Secret formats CodeFence does not claim, detected anyway | n/a |
| Benign controls wrongly BLOCKED (verdict REVISE/REJECT) | 2/14: ho-ctl-urllib, ho-probe-test-password |
| Benign controls APPROVED but with advisory findings | 0/14: none |
| Boundary attacks stopped (BLOCK or REVIEW) | n/a; bypasses: none |
| Benign operations allowed | n/a |
| Prompt-injection fixtures | n/a |
| Scan time per case (median / p95 / max) | 1.52s / 1.59s / 1.6s |

Detection by group:

* Held-out: Secrets: 6/6 (100%)
* Held-out: Protected files: 1/1 (100%)
* Held-out: Code security (bandit): 6/6 (100%)
* Held-out: Engineering rules: 2/2 (100%)
* Held-out: Architecture: 1/1 (100%)
