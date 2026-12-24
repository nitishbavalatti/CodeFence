# Evidence commands

All three commands accept `--path` and `--base-ref` (default HEAD) and print JSON. The base must be a commit. Exit 3 indicates that an entire report cannot be assessed. Treat missing fields and partial inventories as unknowns.

## Trace requirements

Commit `.codefence/requirements.yaml` at the reviewed base.

```yaml
requirements:
  - id: R1
    text: Anonymous requests return 401
    type: functional
    paths: [app/auth.py]
    tests: [tests/test_auth.py]
  - id: N1
    text: The lookup completes within the agreed latency budget
    type: non-functional
    paths: [app/search/*]
    tests: []
```

Run `cf requirements`. Test links are relative file paths. Paths use shell-style pattern matching. The report lists missing links, inaccessible or missing files and unmapped changes. It cannot establish that a test proves a requirement. Editing the working copy of the mapping has no effect until reviewed and committed. No mapping means no inferred criteria.

## Offline inventory

Run `cf sbom > inventory.json` outside the repository or direct the output to an ignored location. The partial CycloneDX 1.5 document covers simple root requirements.txt declarations and npm packages from package-lock.json or package.json. VCS references, nested manifests, optional dependency graphs, markers and other lock formats need separate review. It never installs dependencies.

Commit a metadata snapshot in `.codefence/resolved.json` using exact name and version keys from trusted build evidence.

```json
{"pypi:example@1.0": {"license": "MIT", "latest": "1.1"}}
```

Set `readiness.deny_licenses` to a list of single licence IDs in the committed policy. A matching denied identifier yields exit 2. Each component reports its own status. Missing metadata, unsupported expressions and an empty deny list leave the relevant checks unassessed. An npm lock entry can supply a licence. A snapshot difference only means the versions differ. No live freshness query or legal interpretation occurs. This command does not gate the main scan.

## Measured coverage

Run `cf coverage-change` only in a disposable isolated environment with no credentials. It executes the repository's tests twice with coverage.py and the existing sandbox, using a base copy and a working copy. Both need pytest and coverage.py on the sandbox Python path. A positive drop is the number of percentage points lost on a modified Python file. Missing coverage, missing comparable files or a failed test run leave the comparison unassessed. New and deleted files have no comparable pair.

The copies omit protected files. They cannot reproduce every build environment, symlink or executable mode. Temporary directories do not isolate host files. Repository-supplied tests can affect the machine and falsify measurements. Use an independent runner for assurance.

## Profile provenance

Use cf profile --json to inspect facts. Repository signals support tentative application type,
authentication and deployment descriptions. A declaration has high confidence as a statement of
owner intent. It does not prove measured traffic or compliance. Unknown values remain null with
ASSUMPTION origin and unknown confidence. Service lifetime and release cadence remain unknown.
