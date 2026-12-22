# soc-desk

[![Tests](https://github.com/Amir786x/soc-desk/actions/workflows/tests.yml/badge.svg)](https://github.com/Amir786x/soc-desk/actions/workflows/tests.yml)

A desktop app for investigating security logs, built in Java. It reads logs from Linux, web servers and Windows, finds attacks, and gives you one place to investigate them and write a report.

![The dashboard, showing open alerts and activity through the day](docs/dashboard.png)

## What it does

- **Reads three kinds of log** and works out which is which: SSH logins, Apache or Nginx, and Windows Security
- **Finds attacks** with 12 types of alert, each linked to MITRE ATT&CK
- **Helps you investigate:** see the evidence, set a status, write notes, and ignore known-safe sources
- **Works live**, by following a log file as it grows
- **Exports an incident report** as a web page you can print or send

![An alert being investigated, with its evidence and notes](docs/alerts.png)

## Run it

You need Java 17 or newer.

1. Open this folder in IntelliJ IDEA and let it load the Maven project.
2. Run `socdesk.Main`.
3. Click **Load demo**, or click **Go live** and then **Play a demo attack** to watch one unfold.

To check a Windows computer that you are allowed to check, run `tools/export-windows-log.ps1` as administrator, then open the file it makes.

## What it detects

| Alert | Severity | MITRE ATT&CK |
|---|---|---|
| Login after password guessing | Critical | T1078 |
| Security log cleared | Critical | T1070.001 |
| Brute force | High | T1110.001 |
| Password spraying | High | T1110.003 |
| Attack from many addresses | High | T1110 |
| New administrator | High | T1098 |
| SQL injection, path traversal, command injection | High or Medium | T1190 |
| Cross-site scripting | High or Medium | T1059.007 |
| Website scanning | Medium | T1595.003 |
| New account | Low | T1136 |

Web attacks are High if the server gave a normal reply, and Medium if it did not.

## How it works

```
log file -> LogReader -> LogEvent -> DetectionEngine -> Alert -> screens and report
```

| Package | Job |
|---|---|
| `parse` | Turns each kind of log into the same `LogEvent` |
| `detect` | One class for each rule, all run by `DetectionEngine` |
| `model` | The data that is passed around |
| `store` | Remembers notes and settings |
| `report` | Writes the incident report |
| `ui` | The screens |

To support another log, add a `LogParser`. To detect something new, add a `Rule`. Nothing else has to change.

## Handling hostile logs

Attackers control much of what ends up in a log, so the app treats every line as untrusted:

- A username cannot fake an address, and encoded attacks are decoded before checking.
- Text from logs is never treated as code in the app or in the report.
- Very long or broken lines are skipped.

## Tests

Run the tests in IntelliJ, or use `mvn test`. They also run on GitHub after every change.

## Limits

- It is a learning project, not a replacement for a SIEM such as Splunk, Microsoft Sentinel or Wazuh.
- Rules look for known patterns, so new or slow attacks can be missed.
- Web attacks sent in a form are not seen, because web servers do not log them.
- Times are shown as written in each log. Logs from different time zones are not lined up.

## Demo data

The demo logs are made up. The attackers use addresses reserved for documentation, so they belong to nobody.
