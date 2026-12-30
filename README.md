# chartfetch

Audit a Helm chart before helm fetches anything for it.

chartfetch reads a chart (directory, `Chart.yaml`, or packaged `.tgz`) and reports what the chart can pull in from outside itself, and what it fails to pin down. It is one Python file, stdlib only, and fully offline.

## The pain

On Dec 6, 2026 Helm 4.3.3 and 3.22.2 shipped fixes for seven advisories. One of them, GHSA-93vf-7wpc-3qjq, is about `$ref` in `values.schema.json`: an external `$ref` made Helm fetch remote URLs and read local files during `install`, `upgrade`, `template` and `lint`. That happens outside chart digest and provenance, so a chart you thought was pinned could still reach out at load time.

The fix landed fast, and it was not painless. Argo CD 3.6.6 (Dec 10) bundles the fixed Helm, and real charts (Immich, Dagster, Authelia) broke on it. The practitioner advice was to unpack the chart and grep the schemas by hand.

Scanners that work on rendered manifests never see this surface, because the damage happens before anything renders. Two related gaps sit in the same place:

- Dependencies are pulled from registries that may receive your credentials.
- Without a `Chart.lock`, nothing pins what was fetched.

chartfetch checks all of this up front, before `helm dependency update`, `install` or `template` touches the network.

## What it checks

| Group | Codes | What it catches |
|---|---|---|
| Schema refs | `EXT-REF-FILE`, `EXT-REF-METADATA`, `EXT-REF-HTTP`, `EXT-REF-HTTPS`, `EXT-REF-SCHEME`, `EXT-REF-ESCAPE`, `EXT-REF-RELATIVE` | External `$ref` in `values.schema.json`, including in subcharts: `file://`, cloud metadata hosts, plain http, https, odd schemes, relative paths that climb out of the chart, other relative files. Also `BAD-SCHEMA` for invalid JSON. |
| Registries | `MULTI-REGISTRY`, `DEP-ALIAS`, `DEP-HTTP-REPO`, `DEP-RANGE`, `DEP-NO-REPO`, `DEP-FILE-REPO` | More than one distinct registry, `@alias` repositories, plain http repositories, version ranges instead of pins, missing repository, local path repositories. |
| Provenance | `NO-LOCK`, `LOCK-DIGEST`, `LOCK-MISSING-DEP`, `LOCK-VERSION-DRIFT`, `LOCK-REPO-DRIFT`, `LOCK-EXTRA-DEP` | No `Chart.lock`, missing or non-sha256 digest, lock and `Chart.yaml` disagreeing. |
| Home and icon | `UNSAFE-URL` | `javascript:`, `data:`, `file:` and other unexpected or non-https schemes in `home` and `icon`. |
| Archive shape | `ARCHIVE-SIZE`, `ARCHIVE-DEPTH`, `ARCHIVE-ENTRIES`, `ARCHIVE-TRAVERSAL`, `ARCHIVE-LINK` | Compared with Helm's limits (300 MiB decompressed, depth 30, 50,000 entries), plus path traversal and links that point outside the chart. |

Severities are CRITICAL, HIGH, MEDIUM and LOW. CRITICAL or HIGH gives verdict BLOCK. Only MEDIUM or LOW gives WARN. Nothing gives CLEAN.

A `.tgz` is audited in memory and never extracted.

## Demo

```
$ python3 chartfetch.py fixtures/broken
chartfetch: fixtures/broken
  CRITICAL EXT-REF-FILE     values.schema.json#/properties/local/$ref: $ref 'file:///etc/passwd' reads a local file at schema load; Helm versions before 4.3.3/3.22.2 fetched this during install/template/lint, outside chart digest/provenance; verify pinned Helm and prefer internal refs
  CRITICAL EXT-REF-METADATA charts/sub/values.schema.json#/properties/x/$ref: $ref 'http://169.254.169.254/latest/meta-data/' targets cloud metadata host 169.254.169.254; Helm versions before 4.3.3/3.22.2 fetched this during install/template/lint, outside chart digest/provenance; verify pinned Helm and prefer internal refs
  CRITICAL UNSAFE-URL       Chart.yaml: home 'javascript:alert(1)' uses dangerous scheme 'javascript' (scheme: javascript)
  CRITICAL UNSAFE-URL       Chart.yaml: icon 'file:///etc/passwd' uses dangerous scheme 'file' (scheme: file)
  HIGH     EXT-REF-HTTPS    values.schema.json#/properties/resources/$ref: $ref 'https://schemas.example.test/k8s/resourcerequirements.json' is fetched over https; Helm versions before 4.3.3/3.22.2 fetched this during install/template/lint, outside chart digest/provenance; verify pinned Helm and prefer internal refs
  HIGH     MULTI-REGISTRY   Chart.yaml: chart pulls from 2 distinct registries (charts.other.test, registry.example.test); credentials passed to helm on the command line or in repo config are not scoped per-dependency in the chart, confirm every host is intended to receive them
  MEDIUM   DEP-RANGE        Chart.yaml: dependency 'cache' version '>=1.0.0' is a range: it resolves at fetch time and the lock pins it only if the lock is current
  MEDIUM   NO-LOCK          Chart.yaml: no Chart.lock: no pinned versions or digest to verify what was fetched
8 finding(s): 4 CRITICAL, 2 HIGH, 2 MEDIUM, 0 LOW
verdict: BLOCK
```

Exit code 1.

```
$ python3 chartfetch.py fixtures/clean
chartfetch: fixtures/clean
  no findings
0 finding(s): 0 CRITICAL, 0 HIGH, 0 MEDIUM, 0 LOW
verdict: CLEAN
```

Exit code 0.

## Usage

```
python3 chartfetch.py <chart-dir | Chart.yaml | chart.tgz> [--json] [--strict] [--quiet]
```

- `--json` prints findings, a severity summary and the verdict as JSON.
- `--strict` also exits 1 on WARN, not only on BLOCK.
- `--quiet` prints only the verdict line.

Exit codes:

- `0` clean, or warnings only
- `1` block (or warnings with `--strict`)
- `2` usage error or unreadable input

In CI, one line before any helm command:

```
python3 chartfetch.py ./mychart --strict --quiet && helm dependency update ./mychart
```

## Install

Single file. Python 3.10+, standard library only. Copy `chartfetch.py` into your repo or clone this one. Nothing to install.

## Limits

- The YAML reader is a subset parser: scalars and `dependencies` in `Chart.yaml` and `Chart.lock`. It is not full YAML.
- It does not render templates.
- It does not verify signatures or provenance files cryptographically. It checks the presence and shape of the lock and its digest.
- It fetches nothing itself and works fully offline.
- A clean result is not a safety proof. It means these specific checks found nothing.

## Tests

```
python3 -m unittest discover -s tests
```

82 tests.

## License

MIT
