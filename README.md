# Cordon

Cordon is a Windows app for working with AI assistants without giving them private or company data. It looks and works like a normal AI chat and coding app, and it uses the subscriptions people already have: Claude, ChatGPT (Codex), GitHub Copilot, Google Gemini (through Antigravity or Gemini CLI), and OpenCode.

Cordon is an unofficial fork of [T3 Code](https://github.com/pingdotgg/t3code). It is not made, endorsed, or supported by T3 Tools, Inc.

## What it checks

Every message and attachment is checked on the computer before it is sent. If something private is found, nothing is sent, and the person can edit the message or send a copy with the private parts replaced.

- **Rules** find card numbers, bank accounts, government IDs, phone numbers, email addresses, passwords and keys, and files marked confidential.
- **Company terms** are the names, projects, and patterns that you list.
- **A local model** (optional) finds what rules cannot, such as people's health, salaries, or unannounced plans. It runs on your own computer or network. While it is switched on, nothing is sent if it does not answer.

A second check sits between the assistants and the internet. It covers files that an assistant opens by itself.

## Set it up

1. Install `Cordon-<version>-x64.exe`.
2. Install and sign in to at least one assistant, for example Claude Code or Codex. **Settings > Providers** shows what is ready.
3. Open **Settings > Privacy** and add your company name and terms. To use a local model, enter its server address and name.

To set the rules for everyone, put a `policy.json` in `%ProgramData%\Cordon`. The app then shows the rules but does not let anyone change them. Give only administrators the right to write to that folder.

## Limits

- Without the local model, names, health details, and business plans written in plain words are not caught.
- Text in pictures is read automatically, but small or unclear text can be missed.
- Only traffic from Cordon is checked. Web browsers and other apps on the computer are not, and neither is Cordon's own built-in browser panel.
- An AI service that Cordon does not know must be added to `extraHosts` in the policy.

## Build it

You need Node, pnpm, Rust, and the Visual Studio C++ tools.

```sh
pnpm install
cargo build --release --manifest-path native/cordon-gate/Cargo.toml
node scripts/build-desktop-artifact.ts --platform win --target nsis --arch x64
```

The installer is written to `release/`. The check itself is in `native/cordon-gate`, and the app talks to it through `apps/server/src/privacy/PrivacyGate.ts`.

## License

MIT, see [LICENSE](./LICENSE). T3 Code is copyright T3 Tools, Inc. The T3 Code name and logos belong to T3 Tools, Inc. and are not covered by the license, see [TRADEMARK.md](./TRADEMARK.md).
