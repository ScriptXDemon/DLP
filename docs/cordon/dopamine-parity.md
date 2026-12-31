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
| Browser AI apps | tested on Perplexity, Gemini and Duck.ai, all signed out | ChatGPT's real page (its robot check stops a test browser), Copilot, and every site while signed in |
| Desktop AI apps and command-line tools | built | Claude, ChatGPT and Copilot desktop apps, Office add-ins |
| File-sharing sites | tested with imitated uploads to Google Drive, OneDrive, Box, Dropbox and WeTransfer | the real sites while signed in |
| Company-account control | refusing a signed-out ChatGPT request tested | needs business accounts at each service |
| AI only in the Cordon app: other AI sites, services and programs refused | tested on a whole installed Windows 11 computer, with Chrome, Edge, Firefox, the Cordon app beside it and an employee without administrator rights | a person signed in at the screen |
| AI in Docker and WSL closed (not in Dopamine) | tested | Windows Sandbox, VirtualBox, VMware |
| Refusing web connections around the agent | tested on a whole installed Windows 11 computer | |
| AI, MCP and cloud app usage | tested | |
| Process name, block page, approval page | tested | |
| Windows notifications | built | runs after the agent is installed |
| Console: policies, assignment, inheritance, tester | tested | |
| Console: findings, summaries, reports, CSV | tested | |
| Console: roles, audit log, API keys, several companies | tested | |
| Log export: S3, Splunk, QRadar, Taegis, Sentinel, CrowdStrike, Datadog, any address | Splunk format tested against a stand-in, the rest built | needs an account at each |
| User import: CSV | tested | |
| User import: Microsoft, Google | built | needs an app registration |
| Assistant | tested with a stand-in model | the real local model |
| MCP server | tested | |
| Data anonymization | tested | |
| Protected files, record lists and company sites by fingerprint (not in Dopamine) | tested, also with text copied in real Chrome | pages of a signed-in company system, such as a CRM |
| Anti-tamper password, turning off from the console, diagnostics | tested | |
| Install, uninstall, silent install, Intune | silent install and uninstall tested on a whole Windows 11 computer | Intune |
| Fail open or closed | built | same |
| Signed updates | signature check tested | the swap on an installed laptop |
| Site categories (59) and own categories | tested | |
| Malware sites | tested as categories | |
| Malware in downloads | tested: a test virus file is stopped through the agent, a clean file passes | |
| Cloud drive scan, make private, review comments | Microsoft tested against a stand-in | real Microsoft 365 and Google accounts |
| Connected apps review | built | same |
| Trusted installer signature | blocked | needs a signing certificate |
| Mac | blocked | needs a Mac |

## Differences that stay

- Dopamine has more than 80 site categories. The public lists have 59, and a company can add its own.
- Microsoft and Google sign-in for administrators needs an app registration in the owner's name. The console uses its own passwords.
- Cordon uses the Windows proxy settings, so a program that ignores them is not checked. See [deploy.md](deploy.md).
