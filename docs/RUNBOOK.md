# SNwebshield 1.0 runbook

The app runs from `C:\SNWebShield-Run` under the scheduled task "SNWebShield-Supervisor". Commands below run in PowerShell from `C:\SNWebShield-Run\backend` unless stated.

# Runbook: updating and backups

- After a merge to `main`: `C:\SNWebShield-Run\scripts\update-run.ps1`. It stops the app, makes a checked database backup in `%USERPROFILE%\SNWebShield-Backups`, updates, rebuilds, migrates, starts and checks health. If anything fails it restores the backup and starts the previous version.
- It refuses to start with less than 2 GB free on C:. Free space first (old files in the backup folder are one place to look).
- After a successful update it keeps the newest 10 of its own backups (`snwebshield-before-update-*`, `snwebshield-before-copy-*`) and deletes any older than 30 days. Other files there are left alone.
- To restore by hand: stop the task (`Stop-ScheduledTask SNWebShield-Supervisor`), copy the backup over `snwebshield_dev.db`, check out the code that matches it, start the task. Deleted accounts are then deleted again automatically (see "deleted accounts" below).
- Stop or start everything: `Stop-ScheduledTask SNWebShield-Supervisor` / `Start-ScheduledTask SNWebShield-Supervisor`. Health: Admin > Workers. Logs: `%USERPROFILE%\SNWebShield-Private\logs`.

# Runbook: two-factor sign-in

All commands are PowerShell, run in the `backend` folder of the copy that serves the app (normally `C:\SNWebShield-Run\backend`). Never paste the key, `.env` contents or backup codes into chat, tickets, commits or logs.

## Create the encryption key (once)

```powershell
cd C:\SNWebShield-Run\backend
.\.venv\Scripts\python.exe -m app.cli.create_mfa_key
Stop-ScheduledTask -TaskName SNWebShield-Supervisor; Start-ScheduledTask -TaskName SNWebShield-Supervisor
```

The command adds `MFA_ENCRYPTION_KEY` to `backend\.env` without showing it, and never replaces an existing value. Restart the app afterwards (an administrator window may be needed). Until the key exists, nobody can set up two-factor sign-in, so **staff accounts (admin, lead analyst, analyst) can sign in but cannot use anything else**. Create it right after updating.

## Back it up

The key encrypts the authenticator secrets in the database. Keep a copy **separately from the database and its backups** (for example in a password manager). Whoever has both can generate sign-in codes. Never put it in Git.

## If the key is lost or replaced

- Codes from authenticator apps can no longer be checked.
- Backup codes still work (they do not use the key).
- Put the old key back in `.env` if you have it, and restart.
- If you do not: create a new key, restart, then each user signs in with a backup code and uses **Settings > Two-factor sign-in > Move to a new phone**. A user with no backup codes needs the reset below. If a new key cannot be created because the old line is still there, empty its value first.

## A user lost the phone

1. Sign in with a backup code (each works once), then **Move to a new phone**.
2. No backup codes either: reset from the server's command line.

```powershell
.\.venv\Scripts\python.exe -m app.cli.reset_mfa --email someone@example.com
```

- There is no web page or API for this.
- It asks you to type the account's email address again.
- In production (`ENVIRONMENT=production`) it also refuses to run unless a person is typing at a terminal.
- It removes two-factor sign-in, ends every session of the account, writes an `mfa_reset` audit event and emails all administrators. It does not change the password.
- A staff account must set it up again at its next sign-in.

Confirm who is asking before you run it. If the request is unexpected, change that account's password as well.

# Runbook: webhooks

## Create the webhook encryption key (once)

```powershell
cd C:\SNWebShield-Run\backend
.\.venv\Scripts\python.exe -m app.cli.create_webhook_key
Stop-ScheduledTask -TaskName SNWebShield-Supervisor; Start-ScheduledTask -TaskName SNWebShield-Supervisor
```

It adds `WEBHOOK_ENCRYPTION_KEY` to `backend\.env` without showing it and never replaces an existing value. It is a different key from the two-factor key. Until it exists, webhooks cannot be added and nothing is sent; alerts already queued wait.

## Back it up

Keep a copy separately from the database and its backups. Whoever has both can read customers' webhook addresses and signing secrets.

## If it is lost or replaced

- Stored webhook addresses and secrets can no longer be read. Nothing is sent to them; the log says the server could not read the webhook.
- Put the old key back and restart, if you have it.
- Otherwise create a new key (empty the old line's value first), restart, and ask each customer to **remove their webhooks and add them again**. Generic webhooks get a new signing secret, which the receiving system needs.
- Two-factor sign-in, emails and the bell are not affected.

## If a key may have leaked

Create a new one as above, and ask customers to make a new Slack address (the old one still works for anyone who has it) and re-add their webhooks.


# Runbook: deleted accounts and database restores

- `SNWebShield-Private\\deleted-accounts.jsonl` (setting `DELETION_LEDGER_FILE`) lists deleted accounts by id and date only. Keep it with the server, not inside the database folder; do not delete it.
- After restoring a backup, start the app. Within 10 minutes the monitor deletes again every account in that file. Check the log for "Account deletion failed".
- Keep database backups no longer than 30 days.
- Staff accounts cannot delete themselves; another administrator deactivates them.
