# Security policy

## Report a vulnerability

Please do not open a public issue for a vulnerability.

Report it in private through GitHub: open the [Security tab](https://github.com/brimatt16219/stranded/security) and choose "Report a vulnerability".

Include what you did, what happened, and which version or commit you used. Remove account IDs, credentials and other secrets from logs and plans first.

You can expect a first answer within seven days. We will tell you when a fix is available, and we will name you in the changelog if you want.

## Supported versions

There is no release yet. Fixes go to the `main` branch.

## What counts

We are especially interested in:

- A drill that changes anything in an account that is not marked as a sandbox
- A blackout that stays behind without a record for `ssc drill cleanup`
- A local drill that reaches AWS
- A scanned repository that makes `ssc` run code, read files outside the repository, or hang
- A scanned repository that injects markup into a report
- Secrets of a plan or a drill that end up in a report or a log

The safety model is described in the [documentation](https://brimatt16219.github.io/stranded/security/).
