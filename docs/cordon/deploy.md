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

## 3. Updates

Make a release key once and keep it off the console server. Someone who has only the console cannot make laptops run another program.

```
cordon-gate agent release-key --out release.key
```

Install laptops with the `--update-key` it prints. For each release:

```
cordon-gate agent release --key release.key --exe cordon-gate.exe --version 0.2.0 --out D:\Cordon\updates
```

Laptops look for a newer version every hour.

## When something is wrong

- `cordon-agent agent diagnose` shows the state of the agent and its connection to the console.
- `cordon-agent agent disable --password <password>` turns checking off on one laptop. `enable` turns it on again.
- An app that refuses to connect may accept only its own certificate. Add its site or program under Never opened in the policy.

## Limits

- Windows only.
- The agent cannot pass traffic on to another company proxy. The installer stops if it finds one.
- A person with administrator rights on their laptop can remove any program, this one too. Give people standard accounts.
- A program that ignores the Windows proxy settings is not checked. Block direct outgoing connections in your firewall to close this gap.
