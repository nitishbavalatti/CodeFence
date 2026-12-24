# Engineering Constitution v2

Run `cf policy migrate --preset startup > candidate.yaml` in an initialized project. The command
prints the effective policy with v2 defaults. Compare the candidate to the working file, preserve
any outstanding local edits, then review and commit the desired policy as `.codefence/policy.yaml`.
The normal scan uses the version at its base ref. Use `cf policy show` to see the source and ignored
local changes. The earlier explicit trust option and the warning for an uncommitted first policy remain.

```yaml
version: 2
project:
  type: api
  workload: high
readiness:
  enabled: true
  preset: student
  rules:
    CF035: warning
  domains:
    "5.8": warning
  thresholds:
    CF056: 5
```

All three controls apply only to observed findings. The highest of the actual finding level,
configured rule level, domain level and any escalation wins. Quote domain keys. Allowed levels
are note, warning and error. A threshold from 1 through 10000 raises a rule to warning once its
changed finding count reaches the threshold, before baseline and suppression filtering.
A note setting cannot downgrade a warning or an error.

* Student retains the evidence-based levels.
* Startup promotes CF060 and CF061.
* Enterprise adds CF053, CF055, CF058, CF070, CF072 and CF073 to the startup promotions.
* A committed high workload promotes CF035, CF036 and CF069. Regulated data promotes CF068.
  Inferred profile facts do not trigger those promotions.

Unversioned policies and version 1 retain legacy levels. Version 3 and malformed values fail
validation. The v2 controls do not apply to hard boundaries. A readiness error still means REVISE.
