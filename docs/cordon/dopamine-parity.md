# Feature parity with Dopamine DLP

Source: dope.security article, manual, release notes and pricing page, read 30 December 2026.
Status: `done` (built and tested), `built` (built, not tested against the real service), `todo`, `blocked` (needs something outside this repo).

## Design

- One Rust binary, `cordon-gate`, in three roles: `--data-dir` (the check behind the Cordon app), `agent` (whole laptop) and `console` (company server). They share the policy, detector and wire code.
- Every category has a mode: `block`, `warn`, `monitor` or `off`. Exceptions change the mode for named users or groups. The console resolves them, so a laptop receives one plain policy.
- `warn` approvals are remembered as salted hashes in memory. The value itself is never stored.
- The agent is a local proxy. It opens only traffic to known AI, file-sharing and account-controlled sites; for all others it sees the host name only.
- A chunked upload is refused at its last chunk, when the whole file can be read.

## Status

`tested`: checked with an automated run or a real browser. `built`: the code exists but was never used against the real thing, which the last column names.

| Feature | Status | Not tested |
|---|---|---|
| Block, warn, monitor, off per category | tested | |
| Exceptions per user and group | tested | |
| Trusted sites (DLP URL bypass) | tested | |
| Browser AI apps | tested on Perplexity and Gemini, both signed out | ChatGPT's real page (its robot check stops a test browser), Copilot, and every site while signed in |
| Desktop AI apps and command-line tools | built | Claude, ChatGPT and Copilot desktop apps, Office add-ins |
| File-sharing sites | built | Google Drive, OneDrive, Box, Dropbox and WeTransfer, which need accounts |
| Company-account control | built | needs business accounts at each service |
| AI, MCP and cloud app usage | tested | |
| Process name, block page, approval page | tested | |
| Windows notifications | built | runs after the agent is installed |
| Console: policies, assignment, inheritance, tester | tested | |
| Console: findings, summaries, reports, CSV | tested | |
| Console: roles, audit log, API keys, several companies | tested | |
| Log export: S3, Splunk, QRadar, Taegis, Sentinel, CrowdStrike, Datadog, any address | built | needs an account at each |
| User import: CSV | tested | |
| User import: Microsoft, Google | built | needs an app registration |
| Assistant | built | needs the local model |
| MCP server | tested | |
| Data anonymization | built | |
| Anti-tamper password, turning off from the console, diagnostics | tested | |
| Install, uninstall, silent install, Intune | built | changes the proxy and certificates of the laptop, so it needs a spare Windows computer |
| Fail open or closed | built | same |
| Signed updates | signature check tested | the swap on an installed laptop |
| Site categories (59) and own categories | tested | |
| Malware sites | tested as categories | |
| Malware in downloads | antivirus call tested | a real download through the agent |
| Cloud drive scan, make private, review comments | Microsoft tested against a stand-in | real Microsoft 365 and Google accounts |
| Connected apps review | built | same |
| Trusted installer signature | blocked | needs a signing certificate |
| Mac | blocked | needs a Mac |

## Differences that stay

- Dopamine has more than 80 site categories. The public lists have 59, and a company can add its own.
- Microsoft and Google sign-in for administrators needs an app registration in the owner's name. The console uses its own passwords.
- Cordon uses the Windows proxy settings, so a program that ignores them is not checked. See [deploy.md](deploy.md).
