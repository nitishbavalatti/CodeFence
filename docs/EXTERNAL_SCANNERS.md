# Additional local scanners

Install Semgrep and detect-secrets into a trusted tools environment and put its executables
on PATH. Validate the executables outside the project. Commit these settings to the policy
used at the scan base.

```yaml
security:
  semgrep: true
  detect_secrets: true
timeouts:
  external_seconds: 60
```

Both are off in the compatibility defaults. An enabled scanner is required. A missing tool,
nonzero exit, timeout, malformed output or invalid result path triggers CF013 and at least
REVISE. Scanning uses copies of permitted changed files with temporary names and a scrubbed
environment. The input budget is 1,000 files and 50 MB per tool. A deleted file is not scanned.

* Semgrep checks Python eval and exec calls using an inline offline configuration. It requires
  a scan receipt for every submitted file. Matches enter CF008 as medium findings.
* detect-secrets runs with all-files and no-verify. Matches enter CF018 as heuristic candidates,
  with redacted excerpts. The existing hard-secret detector remains active independently.
  The tool does not return per-file receipts for clean inputs. File renaming, binary inputs,
  scanner exclusions and inline allowlists can affect recall.
* CodeQL is not integrated. This is a limited local profile. It cannot replace full-project SAST.

These tools are trusted local executables. No scanner-provided excerpts or diagnostics are
copied to findings. A temporary directory isolates project configuration from the tool but
does not prevent the executable from accessing host resources.

On Ubuntu WSL2 a real Semgrep 1.190.0 run detected one synthetic evaluation call and a real
detect-secrets run detected one synthetic literal. Each returned zero hits on a benign assignment.
The subprocess regression suite uses fixture binaries for deterministic failure cases.
