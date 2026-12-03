# Bastion

A local **security agent harness** for Linux, built with Python and GTK3. It runs offline and uses rules, not AI.

Six read-only agents scan the machine. Bastion then:
- **triages** each finding by exploitability,
- **resolves the owner** (person, team and manager) using the employee registry from [employee-onboarding](https://github.com/sagigol04-afk/employee-onboarding),
- **proposes a fix**, which runs only after you approve the exact command, and then re-runs the agent to verify the fix.

Every step is written to an audit trail.

| Agent | Checks |
|---|---|
| Network Exposure | listening ports, bind addresses, host firewall |
| Patch & Posture | security updates, reboot required, disk headroom |
| SSH Hardening | effective sshd config vs. hardening baseline |
| Identity & Access | sudo/docker privilege drift, expired contractors, unowned accounts, home perms |
| Secrets & Permissions | credential files & private keys readable by others (names/permissions only, contents never read) |
| Threat Hunter | SSH brute-force, accounts created outside onboarding, processes from /tmp, malicious cron, rogue SUID |

## Run
```bash
python3 bastion.py
```
Requirements: Ubuntu/Debian with `python3-gi` (preinstalled). Privileged fixes use `pkexec`.

```bash
python3 bastion.py --scan            # one headless scan (used by the timer)
python3 bastion.py --enable-timer    # hourly background scan (systemd user timer)
python3 bastion.py --disable-timer
```

## Safe remediation
- **Smart firewall:** enabling ufw shows every exposed service; SSH, DNS / Pi-hole and web stay open by default and you choose the rest.
- **Undo:** the inverse of each fix is captured before it runs (previous file mode, removed group, firewall state, sshd drop-in line). Use **Undo fix** on the finding or **Fix history** in the header.
- **Preview:** every confirmation shows the exact command and whether it can be undone.

## Monitoring
- **Background scan** switch (sidebar): runs all agents every hour, even when the window is closed, and sends a desktop notification for new HIGH/CRITICAL findings.
- **HISTORY** tab: posture score chart and every scan, manual or background.

## Files
- `audit.log`: JSON-lines audit trail of agent runs, decisions and fixes
- `state.json`: accepted and fixed findings
- `history.json`: one entry per full scan (score, counts, new alerts)
- `fixes.json`: applied fixes and their undo commands
- `reports/`: Markdown reports from **Export report**
- `site/index.html`: product landing page

Runtime files are git-ignored.
