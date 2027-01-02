# How other products keep company data out of AI

Read on the web on 30 and 31 December 2026. No product was installed or tried. Vendor pages describe what a vendor claims, so "claims" below means nobody outside the vendor has shown it. "Not found" means that no public page says it, not that the product lacks it.

## The short answer

- The products watch AI use in many places and stop what looks private. Several large ones can refuse all AI **websites** except one: Microsoft's manual shows it with Copilot as an example. We found none that says it also closes unknown programs and local models. Cordon does that. From version 0.1.23 it is tested on a whole installed Windows 11 PC: AI websites, services and programs were refused, also renamed ones, and an employee without administrator rights could not remove it.
- There are four ways to look at the data: a browser extension, a program on the laptop, a network proxy, and hooks inside coding tools. Each one alone has holes. Cordon uses a program on the laptop with a proxy, and its own app.
- None of the products publishes a test of accuracy or speed that others can repeat. Our own is in [benchmarks.md](benchmarks.md), with its misses.
- Several large products let data pass when their check fails or a file is too big. Cordon blocks in both cases.

## The closest rivals

We found no product whose public pages describe all three: closing all other AI, giving staff the AI app, and checking with a model on the company's own hardware. Some describe two of them. Look at these before a sales talk:

- [AGAT Pragatix](https://agatsoftware.com/wp-content/uploads/2026/09/Pragatix_AI-Security-and-Enablement-Platform-Detailed-v7.pdf): own chat and coding assistant, control of public AI and of coding tools on the PC, installed in the company. Not stated: closing everything else, local models.
- [Wald](https://wald.ai/desktop-dlp-agent): a chat with several AI models for $19.99 a month, and a small checking model on the PC. Not stated: closing all other AI.
- [Bifrost Edge](https://docs.getbifrost.ai/edge/overview): blocks AI apps that nobody approved, if it knows them, and can use a self-hosted model. No chat app found. Early test version.
- [Aidome](https://aidome.co/): own chat, installed in the company, blocks AI sites in the browser. Programs not mentioned.

A table of 17 features and 13 products, with a source for each cell, is on the third page of [cordon.html](cordon.html).

## What each one does

| Product | Where it looks | What it does with AI | Known limits |
|---|---|---|---|
| [Microsoft Purview](https://learn.microsoft.com/en-us/purview/dlp-browser-dlp-learn) | Edge, Windows, network | Blocks text typed into a list of consumer AI sites; Claude is not on the list we read | Browser: text to 4 MB, files to 3 MB. Laptop: files to 64 MB, 3 levels of archives. Control of coding agents is a preview planned for January 2027 |
| [Zscaler](https://help.zscaler.com/zia/ranges-limitations) | Network proxy, [hooks for Claude Code, Cursor and Codex](https://github.com/zscaler/zguard-ai-integrations) | Blocks, warns, isolates | Files to 400 MB, 100 MB of text. The sample hook lets data pass on an error. Apps that accept only their own certificate are skipped by default |
| [Netskope](https://docs.netskope.com/en/certificate-pinned-applications) | Network proxy, MCP broker | Blocks, warns, tells company and private accounts apart | Cannot read files with a password, nor apps that accept only their own certificate |
| [Palo Alto Networks](https://docs.paloaltonetworks.com/ngfw/help/12-1/device/device-setup-dlp) | Firewall, browser, hooks | Blocks, warns | 20 MB in the firewall. Lets data pass by default on an error or a slow check |
| Cisco, Forcepoint, Symantec, Trellix, Proofpoint | Network and laptop | Block or warn on known kinds of data | Text or file limits from 1 to 50 MB. Proofpoint does not check prompts under 6 characters |
| CrowdStrike | Laptop, hooks, MCP proxy | Finds AI programs, can stop agents that are not approved | Desktop AI apps are only reported |
| [Google Chrome Enterprise](https://knowledge.workspace.google.com/admin/security/view-dlp-content-and-rule-size-limits) | Chrome only | Blocks paste and upload | First 10 MB of text, files to 50 MB. [Lets data pass when time runs out](https://knowledge.workspace.google.com/admin/security/set-up-timeout-deadlines-for-dlp-and-malware-scans) |
| Dopamine | Laptop | See [dopamine-parity.md](dopamine-parity.md) | |
| [Nightfall](https://nightfall.ai/blog/ai-agent-security-platforms-ai-coding-agents) | Laptop, browser, hooks, MCP | Blocks, coaches, redacts | Claims "up to 95% precision". Answers of the AI are only watched |
| [Cyberhaven](https://cyberhaven.com/blog/securing-agentic-coding-tools) | Laptop, browser | Follows where a piece of data came from; blocks paste and upload | Administrator manual is not public |
| [Harmonic](https://harmonic.security/solutions/endpoint-ai-security) | Browser, laptop, MCP | Small language models judge the text; claims 200 ms | Live control of desktop prompts on Windows only; local models are only found |
| [Island](https://island.io/blog/protecting-the-entire-device-from-browser-to-endpoint) | Its own browser, laptop | Blocks copy, print and screenshots in its browser | People must use its browser |
| [Prompt Security](https://sentinelone.com/platform/prompt-security-ai-usage-control/), [Check Point](https://sc1.checkpoint.com/documents/Workforce_AI_Security/Workforce_AI_Security_Admin_Guide.pdf), [Cato](https://catonetworks.com/blog/cato-ai-endpoint-secures-browser-ai-desktop-ai-and-coding-agents-on-every-endpoint/), [WitnessAI](https://witness.ai/workforce-protection/), LayerX, Strac, MIND, Lasso, Knostic, Polymer | Mixes of browser, laptop, hooks and proxy | Block, redact, coach | Check Point: files are not redacted. Cato: coding agents can be blocked or watched, not redacted. Knostic: other AI is only shown |

## Feature by feature

| What a company asks for | Seen elsewhere | Cordon | State |
|---|---|---|---|
| Only one approved AI app, all others closed | Websites: Microsoft, Zscaler, Netskope, Palo Alto, Harmonic. Programs and local models: not found | Console: "AI outside Cordon" → Block | Tested on a whole installed PC with Chrome, Edge and Firefox. Versions before 0.1.23 let Chrome and Edge open ChatGPT |
| Stop Codex, Claude Code, Cursor, Antigravity and the like, also when renamed | CrowdStrike, Microsoft (preview) | 33 programs, recognised by product name, signer or file name | Tested with copies of the real Codex, Claude Code, Antigravity, Cursor, Kiro, OpenCode and T3 Code, each also renamed. A new start was ended after about 1 second. VS Code kept running. The other programs on the list use the same method |
| Stop local models (Ollama, LM Studio) | Mostly only found, not stopped | Same list | Tested with the real Ollama, also renamed. LM Studio is stopped too. From version 0.1.22, any unknown program that offers AI models to the computer is ended too; tested with a stand-in |
| Stop programs that go around the proxy | Network products only for traffic they see | Windows filter that refuses direct web connections | Tested on a whole installed PC |
| Read prompts, Word, Excel, PDF, scans, pictures | Most, with size limits | Yes, to 200 MB a file | Tested. With pictures shown to Qwen, 16 of 16 private pictures that text recognition can hardly read were stopped, without it 3 of 16 |
| Read zip and mail with attachments | Some | Yes, 3 levels, 1,000 files | Tested, also a zip of 100 Word files |
| Understand business secrets without key words | Harmonic, Nightfall, Cyberhaven claim it | Qwen 4 on the company's own computer, with company rules in plain words | Measured, see [benchmarks.md](benchmarks.md) |
| Replace private values and send the rest | Nightfall, Harmonic, WitnessAI, Cato | Yes, for text | Tested. The cleaned text is checked again, up to 60 KB |
| Company accounts only | Netskope, Cyberhaven, Dopamine | Yes, for the large services | Partly tested |
| Block when the check itself fails | Check Point as an option | Always, unless the company changes it | Tested |
| Encoded data (base64, hex) | Microsoft names it as a gap | One layer is decoded; a pasted file is refused | Tested |
| Follow data by its origin, or match against a list of all customer records | Cyberhaven, Island, Nightfall | From version 0.1.25: fingerprints of protected files, record lists, and what is downloaded or copied from company websites | Tested. Not over USB, print or e-mail |
| Block screenshots, printing, USB sticks | Island, Strac, Microsoft | No | Missing: this is outside "leaks to AI" |
| Phones, Mac, Linux | Several | No, Windows only | Missing |
| Hooks in coding tools | Many | Not needed: those tools run only inside Cordon, behind its check | |

Prices, market size and what buyers complain about are on the second page of [cordon.html](cordon.html).

## Holes that all of them have

- A person can photograph the screen with a phone, or retype text at home. No program on the laptop can stop this.
- Hooks are weak alone. In [Claude Code](https://code.claude.com/docs/en/hooks) and [Cursor](https://cursor.com/docs/agent/hooks), a hook that crashes lets the action pass unless it is set otherwise.
- A person with administrator rights can remove any of these programs. Give people standard accounts.
- Cordon 0.1.22 also ends AI tools that run inside Node.js or Python; tested with the real Gemini CLI. From version 0.1.27, AI in Docker and WSL is ended too.
