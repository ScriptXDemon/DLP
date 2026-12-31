# Cordon: how to use it

Cordon lets people work with AI without giving away private or company data. Everything they send is checked first. This guide goes from the first start on one PC to a whole company. Windows only.

A page with diagrams, tests, prices and a comparison with other products: download [cordon.html](cordon.html) and open it in a browser.

| I want to | Go to |
|---|---|
| try it on my own PC | [1](#1-install-the-app) to [3](#3-see-what-it-stops) |
| find business secrets too, not only cards and passwords | [4](#4-add-a-language-model) |
| close every other AI on company PCs | [5](#5-use-it-in-a-company) |
| know what it cannot do | [7](#7-what-it-cannot-do) |

## 1. Install the app

1. Open [Releases](https://github.com/ScriptXDemon/DLP/releases) and download `Cordon-<version>-x64.exe`.
2. Start it. Windows warns about an unknown publisher, because the installer is not signed yet. Choose **More info**, then **Run anyway**. The release page lists the SHA-256 of the file; compare it with `Get-FileHash` in PowerShell if you got the file from somebody else.
3. A welcome page explains what Cordon does. Choose **Continue**.
4. Sign in to at least one AI, for example Claude or Codex. If its program is missing, choose **Install and sign in**. The sign-in opens in your browser.

Later you find the accounts under **Settings > Providers**. You sign in to the AI service there; Cordon itself has no account.

## 2. Say what your company keeps private

Open **Settings > Privacy**.

- **Company name:** the name people see.
- **Blocked terms:** project names, customers, code words. One in each line.
- **Blocked patterns:** things with a fixed form, such as `Employee ID = EMP-[0-9]+`.
- **Always allowed:** public things that look private, such as your support address.
- **What is checked:** each kind of data can be stopped, be sent after a warning, only be recorded, or be ignored.

If a laptop agent or a `policy.json` sets the rules, you see them here but cannot change them.

## 3. See what it stops

Attach these files to a message. They are all invented.

| File | Expected |
|---|---|
| [samples/should-block](samples/should-block): memo, customer list, employee record, results, server settings | not sent |
| [samples/should-pass](samples/should-pass): recipe, public article | sent |

When something is found, nothing leaves the PC. Cordon shows what it found. Change the message, or send a copy in which the private parts are replaced.

## 4. Add a language model

Fixed rules know cards, passwords, addresses and marked documents. In our test they found 1 of 96 business secrets; with Qwen all 96 were found. The model runs on your own computer or network.

1. Start a server that speaks the OpenAI format, with a model that can look at pictures. We use Qwen 4 35B on a graphics card with 24 GB.
2. In **Settings > Privacy > Local model**, turn on **Check with a local model** and enter the server address, such as `http://10.0.0.5:8080/v1`, and the model name.
3. Turn on **Show pictures to the model**.
4. Under **Instructions**, say in plain words what is private and what is not: "Supplier prices and staffing plans are confidential. Published press releases are not."

While this is on, nothing is sent when the server does not answer. One such box serves 200 to 300 office workers. Use two if people depend on it.

## 5. Use it in a company

Two more parts are needed, and both are in the same program, `cordon-gate.exe`. You find it in the install folder of the app under `resources\resource-monitor`.

- The **console** is a web page for administrators: rules, people, findings, reports.
- The **agent** runs on every PC. It closes other AI and brings the rules.

Try this on one spare PC first. The full instructions are in [deploy.md](deploy.md). In short:

1. On a server:
   `cordon-gate console --data-dir D:\Cordon --listen 0.0.0.0:443 --cert cert.pem --key key.pem`
   Open its address and enter the setup code that the program printed.
2. In the console, open **Settings** and choose **Make an enrollment code**.
3. On the PC, as an administrator:
   `cordon-gate agent install --console https://cordon.example.com --token <code>`
   Then restart open programs.
4. In the console under **Policies**, set **AI outside Cordon** to **Allow and record** for a week. Look at **App use** to see what people use.
5. Then set it to **Block** and tick **Refuse web connections that go around the laptop agent**. AI websites, AI programs, local models, and AI in Docker and WSL are closed. The Cordon app goes on working.
6. Give people standard Windows accounts. Somebody with administrator rights can remove any program, this one too.

Under **Protected data** you can add your own files, customer lists and company websites. Cordon then recognises copied parts of them.

## 6. When something is wrong

| What you see | What to do |
|---|---|
| "The privacy check did not answer, so nothing was sent" | Is the model server running? Is its address right in **Settings > Privacy**? |
| A harmless text is stopped | Add the word to **Always allowed**, set that kind of data to warn, or say in **Instructions** that it is public |
| A company program no longer connects | Add it under **Never opened** in the policy |
| Websites do not open in WSL | Expected. See "Docker, WSL and virtual machines" in [deploy.md](deploy.md) |
| The web is gone on a PC with the agent | As administrator: `& "$env:ProgramFiles\Cordon\cordon-agent.exe" agent diagnose` |
| Remove the agent | As administrator: `& "$env:ProgramFiles\Cordon\cordon-agent.exe" agent uninstall` |

## 7. What it cannot do

- Nobody can stop a photo of the screen, or a text retyped at home.
- E-mail, USB sticks and printing are not checked. Mac, Linux PCs and phones are not supported.
- It makes mistakes in both directions. Test it with your own documents before you rely on it.
- No company has used it in daily work yet.

## 8. Build it yourself

You need Node, pnpm, Rust and the Visual Studio C++ tools.

```sh
pnpm install
cargo build --release --manifest-path native/cordon-gate/Cargo.toml
node scripts/build-desktop-artifact.ts --platform win --target nsis --arch x64
```

The installer is then in `release`.
