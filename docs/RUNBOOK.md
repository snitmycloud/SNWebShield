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
