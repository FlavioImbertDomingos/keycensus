# KeyCensus in CI: a quantum gate on every merge request

The default pack grades `quantum-vulnerable` low, so `--fail-on high` never stops a change that adds RSA or
ECDSA. A merge request needs a different question: does this change make the quantum exposure worse? Two
gates answer it against a baseline, the last scan of the main branch:

| Flag | Fails (exit 3) when |
|---|---|
| `--fail-on-new-rule quantum-vulnerable` | the change adds a finding of that rule, whatever its severity. Any rule id works, and shell patterns such as `'quantum-*'`; repeat the flag for several. A rule that matches nothing is refused, so a typo cannot make a gate that always passes. |
| `--fail-on-quantum-increase` | there are more quantum-vulnerable crypto calls in code, outside tests, than in the baseline. |

Both are needed because the `code` collector keeps one asset per algorithm and repository. The first RSA call
in a repository is a new asset and a new `quantum-vulnerable` finding; the tenth is one more call site on the
same asset and adds no finding. `--fail-on-quantum-increase` counts the call sites, so it catches the tenth.
It compares totals, so moving a call to another file, or replacing one RSA call with one ECDSA call, passes.

With `--baseline`, every scan also writes `review.md`, a summary short enough to post on the pull or merge
request: the gates' result, the crypto calls added and removed by file and line, the net change in
quantum-vulnerable calls, and the new and fixed findings. `keycensus diff BEFORE AFTER -f review` writes the
same summary from two saved inventories.

```bash
keycensus scan -c keycensus.yml -o out -f json --baseline main/inventory.json \
  --fail-on-new-rule quantum-vulnerable --fail-on-quantum-increase
keycensus diff main/inventory.json out/inventory.json -f review --fail-on-quantum-increase
```

A minimal `keycensus.yml` for a repository:

```yaml
sources:
  - name: app
    type: code
    paths: ["."]
```

Add a `dependencies` source to catch a change that brings in a cryptography package, and gate on its rules:

```yaml
  - name: deps
    type: dependencies
    paths: ["."]
```

```bash
keycensus scan -c keycensus.yml -o out -f json --baseline main/inventory.json \
  --fail-on-new-rule quantum-vulnerable --fail-on-new-rule 'crypto-dependency-*' --fail-on-quantum-increase
```

Scan from the same checkout path on main and in merge requests: code assets are keyed by the repository's
path, so a different path makes every asset look new. Both examples below keep the CI system's default path.

## GitHub Actions

Main keeps its last inventory as an artifact; a pull request downloads it, scans, comments `review.md` and fails
when a gate does. `.github/workflows/keycensus.yml`:

```yaml
name: keycensus
on:
  push:
    branches: [main]
  pull_request:
permissions:
  contents: read
  actions: read
  pull-requests: write
jobs:
  scan:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: actions/setup-python@v5
        with:
          python-version: "3.13"
      - run: pip install keycensus
      - name: Baseline from main's last scan
        if: github.event_name == 'pull_request'
        env:
          GH_TOKEN: ${{ github.token }}
        run: |
          id=$(gh run list --workflow keycensus.yml --branch main --status success --limit 1 \
               --json databaseId --jq '.[0].databaseId')
          if [ -n "$id" ]; then gh run download "$id" --name keycensus-inventory --dir baseline; fi
      - name: Scan
        run: |
          if [ -f baseline/inventory.json ]; then
            keycensus scan -c keycensus.yml -o out -f json --baseline baseline/inventory.json \
              --fail-on-new-rule quantum-vulnerable --fail-on-quantum-increase
          else
            keycensus scan -c keycensus.yml -o out -f json
          fi
      - name: Comment on the pull request
        if: always() && github.event_name == 'pull_request' && hashFiles('out/review.md') != ''
        env:
          GH_TOKEN: ${{ github.token }}
          PR: ${{ github.event.pull_request.number }}
        run: gh pr comment "$PR" --body-file out/review.md --edit-last || gh pr comment "$PR" --body-file out/review.md
      - uses: actions/upload-artifact@v4
        if: github.ref == 'refs/heads/main'
        with:
          name: keycensus-inventory
          path: out/inventory.json
```

`--edit-last` updates the bot's earlier comment instead of adding one per push. Pull requests from forks get a
read-only token and cannot comment; the gate still fails the check.

## GitLab CI

The merge request job reads main's last `inventory.json` through the job artifacts API with the job token. A
comment needs a project access token with the `api` scope, in a masked variable (`KEYCENSUS_NOTE_TOKEN` here);
without it the job still gates and keeps `review.md` as an artifact. In `.gitlab-ci.yml`:

```yaml
keycensus:
  image: python:3.13
  rules:
    - if: $CI_PIPELINE_SOURCE == "merge_request_event"
    - if: $CI_COMMIT_BRANCH == $CI_DEFAULT_BRANCH
  script:
    - pip install keycensus
    - |
      rc=0
      if [ -n "$CI_MERGE_REQUEST_IID" ]; then
        curl -sf -o baseline.json --header "JOB-TOKEN: $CI_JOB_TOKEN" \
          "$CI_API_V4_URL/projects/$CI_PROJECT_ID/jobs/artifacts/$CI_DEFAULT_BRANCH/raw/out/inventory.json?job=keycensus" || true
      fi
      if [ -s baseline.json ]; then
        keycensus scan -c keycensus.yml -o out -f json -f gitlab-sast --baseline baseline.json \
          --fail-on-new-rule quantum-vulnerable --fail-on-quantum-increase || rc=$?
        if [ -n "$KEYCENSUS_NOTE_TOKEN" ] && [ -f out/review.md ]; then
          curl -sf --request POST --header "PRIVATE-TOKEN: $KEYCENSUS_NOTE_TOKEN" \
            --data-urlencode "body@out/review.md" \
            "$CI_API_V4_URL/projects/$CI_PROJECT_ID/merge_requests/$CI_MERGE_REQUEST_IID/notes" > /dev/null || true
        fi
      else
        keycensus scan -c keycensus.yml -o out -f json -f gitlab-sast || rc=$?
      fi
      exit $rc
  artifacts:
    when: always
    paths: [out/]
    reports:
      sast: out/gl-sast-report.json
```

`-f gitlab-sast` writes `gl-sast-report.json` in GitLab's security report format (schema 15.0.7, accepted by
GitLab 15.4 and later), and `reports: sast:` hands it to GitLab. Code findings then show in the merge request's
security widget, at their file and line, and in the project's vulnerability report, as SARIF does on GitHub:

* one vulnerability per call site, so each weak call shows at its own line (up to 100 per finding);
* calls in test files are left out, as in `--fail-on-quantum-increase`;
* key and certificate files found by `pem` or `files` inside the repository show at the file;
* findings on keys in an HSM, a KMS or Vault have no file in the repository and stay in the other outputs.

The primary identifier is the KeyCensus rule (`weak-hash`, `quantum-vulnerable` ...), with a CWE added where one
fits, and each vulnerability keeps the same id from run to run. Scan from the repository root, as in the job
above: paths are written relative to the scan directory, and a file outside it is left out. The security
widget and the vulnerability report need GitLab Ultimate; on other tiers the job still gates and the report
is kept as an artifact.

## Other gates

The same scan can carry the other gates ([DIFF.md](DIFF.md#exit-codes-ci-gates)): `--fail-on-new high` for any
new high finding, `--require-complete` when a source must scan its whole scope. For code findings in GitHub's
code scanning view, add `-f sarif` ([SARIF.md](SARIF.md)).
