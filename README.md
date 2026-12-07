# go-sslchecker

[中文](README.zh-CN.md)

A TLS certificate monitor for domain names. One binary, a built-in web UI, and SQLite storage.

It checks the certificate chain, expiry, hostname match, and whether the system trust store can verify the chain. It also flags CA certificates that use ECDSA P-256. Chrome and Edge plan to stop trusting those CAs at 2027-03-15 00:00 UTC. Certificate problems, repeated check failures, and certificate replacements can be sent to a WeCom group robot.

## Build

Go 1.27, or the version in `go.mod`.

```bash
cd /root/go-sslchecker
CGO_ENABLED=0 go build -trimpath -ldflags "-s -w" -o go-sslchecker .
```

## Run

```bash
./go-sslchecker -data /var/lib/go-sslchecker -addr 127.0.0.1:8787
```

Open `http://127.0.0.1:8787`. On the first start, if the database has no password, the program prints a random initial password once in the terminal. The database stores only a PBKDF2 hash. After logging in with that password, you must change it before using the site.

The login page has an image captcha. MFA can be turned on in Settings: add the secret to an authenticator, then enter one code to enable it. Later logins also require the 6-digit code.

To serve other machines, change the listen address. Once a password exists, you do not need to set one again just to listen. You can also set the password yourself, which skips the forced first change:

```bash
SSLCHECKER_PASSWORD='a password of at least 8 characters' ./go-sslchecker -addr 0.0.0.0:8787 -data /var/lib/go-sslchecker
```

The password is written to the database. Later restarts do not need the variable again unless you want to change it. If the variable stays set, every start overwrites the password in the database.

If the password is forgotten, or the phone with MFA is lost, run this on the server:

```bash
./go-sslchecker -data /var/lib/go-sslchecker -password 'a new password of at least 8 characters' -apply
./go-sslchecker -data /var/lib/go-sslchecker -reset-mfa
```

The two flags can be combined in one command. They write the database and exit. A running process picks up the new password on the next login. Turning MFA off takes effect immediately. `-password` shows up in the process list, so the command should exit when it is done.

Check one host without starting the site:

```bash
./go-sslchecker -check example.com
```

Exit codes: 0 ok, 1 warning, 2 critical, 3 check failed, 4 bad arguments.

## Data

- `sslchecker.db`: domains, check history, settings, and notifications
- `backups/`: automatic and manual backups, 14 kept by default
- The first start writes a backup immediately. Later, during each check cycle, another backup is written after the configured local hour if that day does not already have one
- The Backups page can download a file, back up now, or upload a file to restore. A `pre-restore` backup is written before a restore

Backups contain the WeCom webhook, the password hash, and the MFA secret. The directory mode is `0700`. The database file mode is `0600`.

## WeCom

Add a group robot and paste its webhook into Settings. The program sends only to `qyapi.weixin.qq.com`.

It notifies on certificate warnings or critical findings, three consecutive check failures for the same domain, a problem that lasts past the reminder interval, a changed leaf fingerprint, and recovery from an abnormal state. A leaf key that is still P-256, or a handshake that did not negotiate hybrid ML-KEM, is shown on the page only.

## Checks

The overview is sorted by days remaining, fewest first. Domains with no expiry time are last. Scheduled checks and Check all follow that order and include only enabled domains. The default interval is 6 hours. If a connection or handshake fails, that domain is tried once more immediately. The round counts as a failure only when both tries fail. Fewer than 3 consecutive failures do not send WeCom. The overview and the detail page keep the last successful certificate result and show the failure streak. The third failure sends a notice, and later failures follow the reminder interval. The next successful check resets the streak.

The Check page probes one domain without saving it or sending a notice. A domain already in the list can be checked on its own. That single failure counts toward the streak and is not retried automatically.

How P-256 is decided, the vendor dates, and the replacement steps are on the Security advice page, based on public statements as of 2026-12-07.
