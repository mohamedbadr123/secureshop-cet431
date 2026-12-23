# audit/ - how the two reports were produced

This folder holds the tooling and the raw recordings behind `docs/Report1_Attack_Evidence.pdf`
and `docs/Report2_Defence.pdf`. Nothing here is imported by the application; the harness only
speaks HTTP to a running server and reads its SQLite file.

## What is here

| Path | What it is |
| --- | --- |
| `attack.py` | The eight attacks, one function each, plus the HTTP client and the evidence recorder |
| `runner.py` | Starts a server on a fresh database per attack, runs it, writes the evidence file |
| `make_vuln.py` | Builds the "Phase 1 baseline" copy by reverting six Phase 2 controls, and records the diff |
| `sqli.py` | SQL injection probe: thirteen payloads across every input that reaches the database, plus a scan for leaked SQL errors |
| `attacks/` | One script per attack from the course lab list (Labs 1-5, 7-9) plus the report findings; `attacks/run_all.py` runs them all. See `attacks/README.md` |
| `evidence/*.json` | The recordings used in the reports: request bodies, status codes, response excerpts, database readings |

`vuln-*.json` is the Phase 1 baseline (the finding reproducing), `cur-*.json` is the submitted
build (the finding blocked). Both are read by the report generators, which is why the numbers in
the PDFs and the numbers in these files match exactly.

## Requirements

Python 3.10 or newer, `requests`, and the project's own `requirements.txt` installed. On Linux or
macOS:

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt requests
```

## SQL injection probe

```bash
python audit/sqli.py                    # starts the app on a fresh database, runs 13 probes
python audit/sqli.py --base-url http://127.0.0.1:5000   # against an instance you started
```

It prints a table (payload, HTTP status, time, verdict) and writes
`audit/evidence/sqli-current.json`. Exit code 0 means nothing got through, 1 means something
did, so it can be used in a test run. `sqli-baseline.json` is the same run against the Phase 1
copy, which is also clean: the project has always talked to the database through the ORM, so
there was no SQL injection to find in either build.

## Reproducing a single attack

```bash
# 1. build the baseline copy once (any path outside the project)
python3 audit/make_vuln.py . /tmp/phase1-baseline

# 2. run one attack against it, then the same attack against the submitted code
python3 audit/runner.py /tmp/phase1-baseline baseline 5200 A1
python3 audit/runner.py . current 5400 A1
```

Each run prints one line with the verdict and writes
`audit/evidence/<build>-<attack>.json`. Attack ids are `A1` to `A8`; leave the id off to run all
eight. Use a different port per build so two runs never collide.

The two race conditions (A1, A2) are timing dependent. The harness releases the parallel requests
through a `threading.Barrier`, so they do overlap, but the number of winners can vary between
runs. The direction of the result does not.

## Note on the baseline copy

The Phase 1 source is not part of the submission, so the vulnerabilities could not be run against
it directly. `make_vuln.py` copies the current code and reverts exactly the six controls the Phase 2
changelog names, one per finding. It writes `PHASE1_BASELINE_PATCHES.txt` into the copy, listing
every removed and restored block, so the baseline is auditable rather than asserted.

CSRF (A6) and object ownership (A7) have no reversion: the changelog records them as already
correct in Phase 1, so both attacks were run against both builds unchanged and failed in both.
