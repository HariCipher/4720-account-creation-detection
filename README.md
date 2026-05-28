# New User Account Detection — Splunk (Event ID 4720)

---

## What this is

A Splunk detection for local Windows account creation using Event ID 4720. The rule catches new user account creation events by pulling the creator account and the newly created account from Windows Security logs.

The interesting part wasn't the SPL — it was learning how Windows separates account attribution inside the raw event, and why that matters before you write any detection logic.

---

## Environment

| Component | Details |
|-----------|---------|
| SIEM | Splunk Enterprise 10.2.3 |
| OS | Windows VM |
| Log source | Windows Security Logs |
| Event ID | 4720 |
| Forwarder | Splunk Universal Forwarder |

---

## Detection query

```spl
index=* EventCode=4720
| table _time host Account_Name SAM_Account_Name ComputerName
```

---

## What it detects

Windows logs Event ID 4720 whenever a new local user account is created. In this lab, a test account was created intentionally to generate telemetry for analysis.

Attackers create local accounts to:

- establish persistence after initial access
- set up backup administrator accounts
- maintain long-term access that survives password changes or account lockouts
- abuse local account creation after privilege escalation

---

## MITRE ATT&CK

| Technique | ID |
|-----------|-----|
| Create Account | T1136 |

---

## Test activity

Telemetry was generated using:

```powershell
net user TestUser123 Password123! /add
```

The event appeared in Splunk after querying `EventCode=4720`.

---

## Important fields observed

| Field | Purpose |
|-------|---------|
| `Account_Name` | Account that performed the creation |
| `SAM_Account_Name` | Newly created account name |
| `ComputerName` | Host that generated the event |
| `Message` | Raw event details |

---

## Interesting finding

The raw 4720 event clearly separates the creator account from the created account. That distinction matters — without inspecting the raw log first, it's easy to misread which field is which and build a detection that attributes the action to the wrong account.

---

## Alert creation

The detection query was turned into a Splunk alert:

```text
New Local User Account Created
```

Trigger condition:

```text
Number of Results > 0
```

The goal was to practice the full SOC workflow: generate telemetry, validate fields, write the query, convert it to an alert.

---

## Issues hit along the way

**Field naming wasn't obvious from the query alone.**  
`Account_Name` and `SAM_Account_Name` both exist in 4720 events and refer to different accounts. Raw event inspection was needed to figure out which was which before writing the rename logic.

---

## Cleanup

Test account was removed after validation:

```powershell
net user TestUser123 /delete
```

---

## Screenshots

| Screenshot | File |
|--|--|
| Raw event inspection | `screenshots/4720-raw-event.png` |
| Query results | `screenshots/4720-query-results.png` |
| Alert configuration | `screenshots/4720-alert-config.png` |

---

## What I took away from this

The SPL is simple. What took more thought was understanding how Windows account creation telemetry actually looks inside Splunk — which fields carry what, why raw inspection matters before writing any rename or table logic, and how the same event can be misread if you skip that step.

The alert creation was mostly procedural, but going through the full workflow from telemetry generation to alert config is worth doing even on a straightforward detection.

---