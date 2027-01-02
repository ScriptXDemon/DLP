# Cordon for a whole company

Cordon has three parts: the desktop app, an agent that checks every browser and AI app on a laptop, and a console where administrators set the rules. This page covers the console and the agent. Both are the same program, `cordon-gate.exe`. It comes with the desktop app, in its install folder under `resources\resource-monitor`.

On a laptop with the agent, the desktop app follows the console too: its rules come from there and its findings go there.

## 1. Start the console

Use a server that laptops can reach, with a certificate for its name.

```
cordon-gate console --data-dir D:\Cordon --listen 0.0.0.0:443 --cert cert.pem --key key.pem
```

Open the address in a browser. The setup code is in the program's output. If another web server adds HTTPS, use `--behind-proxy` in place of `--cert` and `--key`.

Back up the data folder. It holds the rules, the findings and the sign-ins to your cloud services, so only administrators should be able to read it.

## 2. Install the agent

In the console, open Settings and make an enrollment code. On the laptop, as an administrator:

```
cordon-gate agent install --console https://cordon.example.com --token <code>
```

It asks nothing, so it works from Intune, Group Policy or any other tool. To see what it would change without changing anything, add `--dry-run`.

The agent adds its own certificate to Windows and becomes the laptop's proxy. Programs that were open must restart. If the agent is not running, web traffic stops. To let traffic pass instead, add `--fail-open`, or change this later in the console. Command-line tools always stop while the agent is down.

| Intune (Win32 app) | Value                                                                               |
| ------------------ | ----------------------------------------------------------------------------------- |
| Install command    | `cordon-gate.exe agent install --console https://cordon.example.com --token <code>` |
| Uninstall command  | `"%ProgramFiles%\Cordon\cordon-agent.exe" agent uninstall --password <password>`    |
| Install behavior   | System                                                                              |
| Detection rule     | File `%ProgramFiles%\Cordon\cordon-agent.exe` exists                                |

## 3. Allow AI in the Cordon app only

In the console, open the base policy and set **AI outside Cordon** to Block. Start with "Allow and record" for a week to see what people use.

- AI sites and AI services are refused in every browser and program. Signing in still works, because the tools inside Cordon sign in through the browser.
- AI programs such as Claude Code, Codex, Cursor, Antigravity, T3 Code and Ollama are ended within a few seconds, also when the file was renamed. The same tools keep running inside Cordon.
- AI tools that run inside Node.js or Python, such as Gemini CLI, are ended too.
- Any other program that offers AI models to this computer is ended, whatever its name is. To find it, the agent asks each program that waits for connections for `/v1/models`. If the model runs in a Docker container, that container is stopped and the others go on.
- A program your company needs goes under **Never opened**. If you run the checking model on laptops with a known program, add that there too, such as `ollama.exe`. An unknown program at the address of the checking model is left alone.
- **Refuse web connections that go around the laptop agent** also stops programs that ignore the Windows proxy. The agent recognizes the check inside the Cordon app by its hash. When the app has another version than the agent, add the hash of its `cordon-gate.exe` to the allowed versions first, or the app loses its connection.

### Docker, WSL and virtual machines

These rules work together with the two settings above.

- **Docker Desktop:** containers reach the web through a Windows program, so the same refusal holds for them. A container in which a known AI tool runs, such as Ollama, is stopped within about 15 seconds. The container is not deleted.
- **WSL:** its web traffic passes no Windows program. The agent therefore sets Windows' Hyper-V firewall, which closes ports 80 and 443 to the internet, and the WSL policies that keep a person from switching this off. AI tools in WSL are ended within about 30 seconds while the person is signed in. Company network addresses stay open.
- Expect ordinary websites to be closed in WSL too. Linux can reach them only through the agent, and that did not work in our tests yet.
- For sites that the agent opens, Linux must trust the agent's certificate. `sudo` drops the proxy settings unless it is run with `-E`.
- **Windows Sandbox** gets no network. The network bridges of **VirtualBox** and **VMware** are switched off.
- A Windows without the Hyper-V firewall (older than Windows 11 22H2) cannot close WSL's web, so WSL itself is switched off there.
- Settings that your company made itself under the WSL policies are left alone. Uninstalling, or turning direct connections back on, takes everything back.

Try this on one spare laptop before you give it to everybody.

## 4. Check with a language model

Fixed rules find cards, passwords and marked documents. Only a model finds a price floor or a planned merger. It must run on your own network.

- For one laptop: any OpenAI-compatible server on that laptop.
- For a company: one server with a graphics card. Set its address in the policy, with `https` and a key. A name that leads to an address on the internet is refused.
- Use a model that can look at pictures, such as Qwen 4 35B, start its server with pictures on (Basalt: `--vision dynamic`), and turn on "The model can look at pictures". Scans and screenshots then go to it as pictures as well as through text recognition. **Without this, a private picture that text recognition cannot read is let through:** of 16 upside-down, sideways, faint or busy pictures, 3 were stopped without it and 16 with it.
- Text in one message or file is read in full up to about 960,000 characters. Longer text is refused, unless you turn on "Let text of more than about 960,000 characters through" under **Local checking model**. The model then reads 80 pieces of it: the ones with the most words of private business, the lines with the most unusual words, and places spread over the rest. The fixed rules and the comparison with company files still read all of it. A secret told in ordinary words can be missed this way, so turn it on only if people really send such files, and update the agent on all laptops first: one from before 0.1.28 refuses a policy with this setting. From a longer table the model reads the start of every sheet, a sample of the rest and the rows with the most unusual words, while the fixed rules read every row.
- A file may have 200 MB, also when unpacked. Larger ones are refused. Checking one that large needs about 1 GB of memory on the laptop for some seconds.
- Tell the model what your company treats as private, under **Company rules in plain words**. The console has two examples to change, for a defence maker and for an AI software company. Say also what is *not* private, such as published press releases; that prevents false alarms.
- Common labels are found without the model: CONFIDENTIAL, RESTRICTED, SECRET, TLP:RED and AMBER, CUI, ITAR, NATO, EU and UK grades, legal privilege, some German, French, Spanish, Italian and Hindi ones, watermarks and Microsoft Purview labels. Add your own codes, such as `NF-C3`, to **Blocked words**. A Purview label that a file holds only as a number (`LabelInfo.xml`) is not recognised.
- When the model does not answer, nothing is sent. Run two servers if people depend on it, and enter both addresses with a comma between them.

## 5. Protect your own files and records

Open Protected data in the console. Cordon then recognises these files and records on every laptop, also when only a part was copied into another text or saved as another kind of file.

- **Files:** upload them, or name folders that the console reads every hour. Start the console with `--folders "D:\Contracts;\\server\plans"` to say where companies may read; the account that runs the console needs access.
- **Record lists:** a CSV or Excel file with headings in the first row, such as customers or staff. A text is stopped when it holds two values of the same row close together. Values that stand in more than 20 rows, such as a city, do not count.
- **Company sites:** for example `crm.example.com`. The agent opens connections to these sites. Files people download there, and text they copy from the pages, are protected from then on. It takes some seconds until all laptops know a new file.
- **Harmless wording:** mark files such as your standard contract as harmless, so that their text does not stop every document that contains it.
- **Copies on laptops:** when turned on, each laptop looks once a day through the Desktop, Documents, Downloads and OneDrive folders and reports copies. It does not delete anything.

"Where it went" shows who took a file, where copies lie and where somebody tried to send it. The console and the laptops keep fingerprints only, never the text.

About 20 copied words in a row are always enough; fewer can go unnoticed. Cordon does not recognise a text that was translated or retold; the language model judges those. One company can keep 4 million fingerprints, about 32 million characters of files.

## 6. Updates

Make a release key once and keep it off the console server. Someone who has only the console cannot make laptops run another program.

```
cordon-gate agent release-key --out release.key
```

Install laptops with the `--update-key` it prints. For each release:

```
cordon-gate agent release --key release.key --exe cordon-gate.exe --version 0.2.0 --out D:\Cordon\updates
```

Laptops look for a newer version every hour.

Laptops and apps older than 0.1.25 refuse a policy that names "Copies of protected company files and records" and keep their last one. Update them before you save a policy in a newer console.

## When something is wrong

- `cordon-agent agent diagnose` shows the state of the agent and its connection to the console.
- `cordon-agent agent disable --password <password>` turns checking off on one laptop. `enable` turns it on again.
- An app that refuses to connect may accept only its own certificate. Add its site or program under Never opened in the policy.

## Limits

- Windows only.
- The agent cannot pass traffic on to another company proxy. The installer stops if it finds one.
- A person with administrator rights on their laptop can remove any program, this one too. Give people standard accounts.
- A program that ignores the Windows proxy settings is not checked unless you refuse direct connections (see 3).
- AI programs inside a virtual machine are not ended. With direct connections refused, the machine cannot reach the web either (see 3). We tested WSL and Docker, but not Windows Sandbox, VirtualBox or VMware.
- An AI program nobody has heard of is not ended, but its traffic to known AI services is refused.
- Copying to a USB stick and printing are not checked.
- No program stops a photo of the screen.
