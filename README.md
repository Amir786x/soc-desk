# soc-desk

[![Tests](https://github.com/Amir786x/soc-desk/actions/workflows/tests.yml/badge.svg)](https://github.com/Amir786x/soc-desk/actions/workflows/tests.yml)

A desktop app for investigating security logs, built in Java. It reads logs from Linux, web servers, Windows and the Suricata intrusion detection system, finds attacks, and joins related alerts into one story so you can see how far an attacker got.

![One incident: an account taken over, with every step the attacker took in time order](docs/incidents.png)

## What it does

- **Joins alerts into incidents.** In the demo, 19 alerts become 6 incidents. One follows an attacker from guessing a password to deleting backups and wiping the log.
- **Runs Sigma rules**, the format security teams use to share detections. It comes with 19, and you can add your own.
- **Finds attacks** with 12 more built-in alerts for things one line cannot show, such as password guessing.
- **Links everything to MITRE ATT&CK** and shows which stages of an attack were reached.
- **Helps you investigate:** evidence, notes, status, search, and ignoring known-safe sources.
- **Works live**, by following a log file as it grows.
- **Exports an incident report** with timelines, evidence and the addresses involved.

![The dashboard](docs/dashboard.png)

## Run it

You need Java 17 or newer.

1. Open this folder in IntelliJ IDEA and let it load the Maven project.
2. Run `socdesk.Main`.
3. Click **Load demo** and open **Incidents**. Or click **Go live**, then **Play a demo attack**, to watch one unfold.

To use your own logs, click **Open logs** or drop them on the window. It reads:

| Log | Where it comes from |
|---|---|
| Linux `auth.log` or `secure`, also as `.gz` | SSH logins, `sudo` commands and new accounts |
| Apache or Nginx access logs | Requests, reply codes and browsers |
| Windows Security, System and Sysmon | Run `tools/export-windows-log.ps1` as administrator, then open the file it makes |
| Suricata `eve.json` | Network alerts from Suricata. Other kinds of eve event are skipped |
| Linux `audit.log` | Changes recorded by auditd rules that end in a key (`-k`), such as new accounts, sudo rules and cron jobs |

Only check computers you are allowed to check.

## Tested on real attacks

The [Sigma project](https://github.com/SigmaHQ/sigma) publishes its rules along with recordings of real attack events. I tested soc-desk against both in December 2026:

| Test | Result |
|---|---|
| Official Sigma rules it can run | 1,748 of 3,779 |
| Recorded attacks caught by their matching rule | 275 of 275 that it can read |
| Public SSH server log (2,000 lines) | 12 alerts, all password guessing |
| Public web server log (10,000 requests) | No alerts |
| Speed | 490,000 events checked in about 3 seconds |
| My own Ubuntu lab server, 31 December 2026: the real `eve.json` from Suricata | All 6 attacks from my test machine caught: SSH password guessing, port scan, path traversal, SQL injection, command injection and a PHP upload. 6 alerts, joined into 1 incident |
| The same server's real `audit.log` (11,573 lines) | 38 changes read, giving 9 alerts in 2 incidents: the backdoor account, its admin rights, the new sudo rule, the cron job and changed log files, each naming the person who logged in |
| Both logs read together | 44 events, 15 alerts, 3 incidents |

The other 2,031 rules are mostly for logs it does not read, such as cloud services. They are refused with a reason, never half-run.

## Add your own rule

Click **Rules**, then **Open my rules folder**, and save a `.yml` file there. Then click **Reload rules**.

```yaml
title: Someone opened the salary folder
level: medium
tags: [attack.collection, attack.t1005]
logsource: {product: windows, category: process_creation}
detection:
  selection:
    CommandLine|contains: '\Salaries\'
  finance:
    User|contains: 'finance'
  condition: selection and not finance
```

You can also copy in rules from the Sigma project. If a rule cannot be used, the Rules screen says why.

![The Rules screen](docs/rules.png)

## How it works

```
log file -> LogReader -> LogEvent -> DetectionEngine -> Alert -> IncidentBuilder -> Incident -> screens and report
```

| Package | Job |
|---|---|
| `parse` | Turns each kind of log into the same `LogEvent` |
| `detect` | The built-in rules, and joining alerts into incidents |
| `sigma` | Reads and runs Sigma rules |
| `model` | The data that is passed around |
| `store` | Remembers notes and settings |
| `report` | Writes the incident report |
| `ui` | The screens |

**How alerts are joined.** Two alerts are joined if they are less than 12 hours apart and share an address, or an account the attacker *used*. An account that was only guessed at does not count. Otherwise every attacker trying `admin` would become one incident.

## Handling hostile logs

Attackers control much of what ends up in a log, so the app treats every line as untrusted:

- A username cannot fake an address, and encoded attacks are decoded before checking.
- Text from logs is never treated as code in the app or in the report.
- Very long or broken lines are skipped without filling the memory.
- Rule files can only hold text and lists, so they cannot run code.

## Tests

Run the 47 tests in IntelliJ, or use `mvn test`. They also run on GitHub after every change.

## Limits

- It is a learning project, not a replacement for a SIEM such as Splunk, Microsoft Sentinel or Wazuh.
- Rules look for known patterns, so new or slow attacks can be missed.
- Two people behind one shared address can end up in the same incident.
- Web attacks sent in a form are not seen, because web servers do not log them.
- Linux only logs commands run with `sudo`, and Windows only logs commands if you turn that on.

## Demo data

The demo logs are made up. The attackers use addresses reserved for documentation, so they belong to nobody.
