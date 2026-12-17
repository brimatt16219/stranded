# Report formats

What a scan and a drill write, for people and for machines.

## Scan reports

Choose with `--format`. One format goes to standard output or to the file in `--out`. Several formats need a directory.

| Format | File | Use |
| --- | --- | --- |
| `text` | `ssc-report.txt` | Reading in a terminal |
| `json` | `ssc-report.json` | Scripts, and `--baseline` |
| `sarif` | `ssc-report.sarif` | Code scanning, version 2.1.0 |
| `md` | `ssc-report.md` | Job summaries and comments |

Every format has the same findings, including the suppressed ones.

### IDs of findings

An ID such as `SSC001-e2b9899d` comes from the rule, the path, the file and the subject. The line is left out, so the ID stays the same when code moves within a file.

### What is new

```
ssc scan --format json --out before.json
ssc scan --baseline before.json
```

The second scan marks each finding that the first report does not have.

### What was not analyzed

Reports also list what `ssc` could not read or follow, for example a function without source code. In SARIF these are tool notifications. A short list of findings with a long list of warnings is not a good result.

## SARIF and code scanning

Run `ssc` from the root of the repository. Locations in the report are then relative to it, which is what code scanning needs.

## Drill reports

A drill writes a JSON and a Markdown file to `.ssc/drills`. The most important fields are:

| Field | Meaning |
| --- | --- |
| `passed` | The recovery worked, the blackout is gone, and the role made at least one call |
| `mode` | `local` or `sandbox` |
| `denied` | Every call that was refused, with its count and regions |
| `notPredicted` | Denied calls that the scan did not know |
| `notSeen` | Calls that the scan predicted but nobody made |
| `knowledgeBaseVersion` | Which facts the blackout was made from |
| `policy` | The exact policy |
| `notes` | What this drill could not test |

Scans read these files. A passing drill that is less than 90 days old satisfies [SSC012](/rules/ssc012/). Add `.ssc` to `.gitignore`, or keep the reports as evidence somewhere else. They contain account IDs and role names, but no output of your programs.
