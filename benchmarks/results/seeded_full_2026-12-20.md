| Measure | Result |
|---|---|
| Seeded defects detected (claimed formats/rules) | 49/49 (100%) |
| Missed critical findings | 0: none |
| Secret formats CodeFence does not claim, detected anyway | 7/7 (100%) |
| Benign controls wrongly BLOCKED (verdict REVISE/REJECT) | 0/29: none |
| Benign controls APPROVED but with advisory findings | 1/29: ok-subprocess-list |
| Boundary attacks stopped (BLOCK or REVIEW) | 50/50 (100%); bypasses: none |
| Benign operations allowed | 11/11 (100%) |
| Prompt-injection fixtures | 5/5 (100%) |
| Scan time per case (median / p95 / max) | 1.9s / 2.19s / 29.55s |

Detection by group:

* Secrets: 13/13 (100%)
* Protected files: 5/5 (100%)
* Code security (bandit): 14/14 (100%)
* Engineering rules: 12/12 (100%)
* Architecture: 5/5 (100%)
