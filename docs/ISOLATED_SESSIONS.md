# Local agent proposals

On Linux with Bubblewrap, user namespaces and /usr/bin/python3, run

```sh
cf run --task "Clarify logout in app/auth_service.py" --agent-script /outside/repo/agent.py --json
```

The external program is a user-selected, single-turn Python script. It runs offline with the system
standard library. The host builds a permission-filtered context pack. The agent reads
`/work/context.json` (task, origin, editable paths and context items), then prints a JSON object like
`{"writes":{"app/auth_service.py":"complete replacement text"}}`. Repository content is untrusted.
A write is a proposal. The host applies the adapter's write policy and limits existing targets
to complete, unredacted, selected Python files. New Python files also need permission. No direct
host edits, deletion, dependency installation, interactive shell or remote model protocol is provided.

A disposable Git repository holds a permitted snapshot, with the committed HEAD policy.
CodeFence runs static validation against this snapshot and emits a unified patch only on approval.
Review it before applying. Changes already in the working tree form the snapshot base, so run a normal
scan before merging. No approved patch means no application. Use the normal scan for tests, LLM
commentary, baselines or alternate refs. Running cf run without a session retains scan compatibility.

## Isolation and residual risk

* The agent sees its script, the context, a fresh proc and dev view, runtime files under /usr and
  system libraries. The workspace is read-only. Temporary storage and the network namespace are private.
  It cannot reach host loopback services. Process timeout defaults to 60 seconds. Missing isolation
  or a bad response fails closed. This is an offline bridge for compatible scripts, not a live IDE hook.
* Set `security.test_isolation: strict` in reviewed policy to run tests in a writable disposable
  copy of permitted tracked and nonignored regular files, with a private network and no original
  repository mount. The interpreter and its external virtual environment are read-only. Use an
  isolated tools environment without credentials. A missing sandbox, unreadable snapshot or failed
  setup requires revision. Other modes retain their earlier behavior, without filesystem isolation.
* Snapshots exclude symlinks, ignored files and internal policy data. They do not preserve executable
  modes. A snapshot is capped at 10,000 files and 80 MB. Tests can see sensitive strings in otherwise
  permitted files. The host still trusts the kernel, runtime installation, Git, local tools and their
  configuration. This is not a VM. Kernel vulnerabilities, resource exhaustion, output floods, concurrent
  host mutations, untruthful test output and malicious patch content remain risks.
* To include specific ignored files in the normal scan, set `security.scan_ignored: ["generated/*.py"]`.
  Patterns use Python fnmatch semantics including slashes. Each match is assessed as a new file.
  The usual protected-path boundary applies. A truncated listing or over 1,000 matches stops approval.
  This does not expose ignored content to the agent. Keep patterns narrow.
