# GitHub Action

Inputs, outputs and needs of the composite Action.

The Action is in the directory `action` of the repository. For a complete workflow, see [Scan every pull request](/guides/ci/).

## Inputs

| Input | Default | Meaning |
| --- | --- | --- |
| `config` | `ssc.yaml` | Configuration file, relative to the repository |
| `plan` | none | Terraform plan, binary or as JSON. A name that ends in `.json` counts as JSON |
| `fail-on` | from the configuration | Lowest severity that fails the job |
| `upload-sarif` | `true` | Upload the findings to code scanning |

## Outputs

| Output | Meaning |
| --- | --- |
| `sarif`, `json` | Paths of the reports |
| `exit-code` | Exit code of the scan |

## What it needs

- The repository is checked out.
- Permission `security-events: write` for the upload. Pull requests from forks do not have it, so turn the upload off for them.
- A C compiler. The runners that GitHub hosts have one.
- For a binary plan, `terraform` and an initialized directory.

The Action sets up Go and builds `ssc`. The first run takes a few minutes, and later ones use the build cache. The steps that follow in the same job see that version of Go.
