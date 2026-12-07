# hsts-header-check

Report whether one saved Strict-Transport-Security header would be stored, and for how many seconds.

![Checks](https://github.com/bde-labs/hsts-header-check/actions/workflows/checks.yml/badge.svg)
![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue)
![Zero dependencies](https://img.shields.io/badge/dependencies-zero-brightgreen)
![MIT](https://img.shields.io/badge/license-MIT-blue)

## Quickstart

```sh
uvx --from git+https://github.com/bde-labs/hsts-header-check hsts-header-check samples/clean-preload.txt --scheme https --host a.example
pipx install git+https://github.com/bde-labs/hsts-header-check
python3 -B -m hsts_header_check samples/clean-preload.txt --scheme https --host a.example
```

```sh
python3 -B -m hsts_header_check samples/clean-preload.txt --scheme https --host a.example
```

```text
scheme: https
host: a.example
finding: -
noted: yes
action: set
profiles-differ: no
preload-scope: header-only
preload-max-age: yes
preload-include-subdomains: yes
preload-token: yes
fields: 1
field 1 status: accepted
field 1 reason: -
field 1 max-age: 31536000
field 1 include-subdomains: yes
field 1 unknown: preload
field 1 rfc: 31536000
field 1 chromium: 31536000
field 1 firefox: 31536000
```

## What it checks

The tool parses the first Strict-Transport-Security field in a saved HTTP response, reports whether it is stored, and compares RFC, Chromium, and Firefox durations. Preload flags describe the header only. Use `--json` before the file name for JSON output.

## Scope and non-goals

The tool does not fetch a URL, does not read a certificate, and does not model Safari or curl. It does not check the preload list, redirects, or other headers.

## Contributing

Issues, fixtures, and pull requests are welcome. Run `bash check` before submitting changes.

Report bugs or request checks at https://github.com/bde-labs/hsts-header-check/issues. Ask questions and share fixtures at https://github.com/bde-labs/hsts-header-check/discussions.
