# Bosworth runbook (lobster)

How to deploy, check, back up, restore, roll back and revoke Bosworth on the owner's
always-on Linux host (design §4 Deployment, decisions D4, D5, D6). Every block is meant
to be pasted as is, after setting the variables in [Values you need](#values-you-need).
AT-F5 asks for each procedure here to be run once with notes; record those runs in
[Run log](#run-log).

Layout on the host:

| What | Where | Owner, mode |
|---|---|---|
| Code (git checkout) | `/opt/bosworth` | root, read-only to the service |
| Python and dependencies | `/opt/bosworth/.venv`, `/opt/bosworth-python` | root |
| Settings (no secrets) | `/etc/bosworth/bosworth.env` | root:bosworth 0640 |
| Vault key, sealed by systemd-creds | `/etc/credstore.encrypted/bosworth-vault-key` | root 0600 |
| Database | `/var/lib/bosworth/bosworth.db` | bosworth 0600 |
| Backups (encrypted, 14 kept) | `/var/lib/bosworth/backups` | bosworth 0600 |
| Units | `bosworth.service`, `bosworth-backup.service`, `bosworth-backup.timer` | |

The process listens on `127.0.0.1:8471` only. Tailscale Funnel publishes it at
`https://<host>.ts.net/bosworth/…` and strips `/bosworth` before forwarding, so the
public MCP URL is `https://<host>.ts.net/bosworth/mcp` while the process serves `/mcp`.

## Values you need

```sh
AUTHKIT=your-env.authkit.app          # AuthKit domain from the WorkOS dashboard
TSHOST=$(tailscale status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["Self"]["DNSName"].rstrip("."))')
echo "$TSHOST"                        # e.g. lobster.tail1234.ts.net
```

You need sudo on the host, `git`, `uv` (`command -v uv`; install from
https://docs.astral.sh/uv/ if missing), systemd 250 or later (`systemctl --version`)
and Tailscale with Funnel allowed for this machine in the tailnet policy.

## 1. Deploy (first time)

**1a. Check the port and what Funnel already publishes.**

```sh
ss -ltn 'sport = :8471'               # expect no listener
tailscale funnel status
```

If `https://$TSHOST` (port 443) is listed as *tailnet only*, stop: turning Funnel on for
443 would publish everything on that port. Use a free Funnel port (8443 or 10000)
instead, without a path (see [Funnel on its own port](#funnel-on-its-own-port)).

**1b. User, code and dependencies.**

```sh
sudo useradd --system --home-dir /var/lib/bosworth --no-create-home \
  --shell /usr/sbin/nologin bosworth
sudo git clone https://github.com/dhk/bosworth /opt/bosworth
cd /opt/bosworth
sudo env UV_PYTHON_INSTALL_DIR=/opt/bosworth-python UV_PYTHON_PREFERENCE=only-managed \
  UV_PROJECT_ENVIRONMENT=/opt/bosworth/.venv \
  "$(command -v uv)" sync --frozen --no-dev --no-editable --python 3.12
/opt/bosworth/.venv/bin/bosworth --version
```

`only-managed` keeps Python under `/opt/bosworth-python`, which the service can read;
a Python under a home directory would be hidden from it by `ProtectHome`.

**1c. Vault key.** 32 random bytes, sealed by systemd so only the units can read them.
`auto` binds the key to the TPM2 chip as well as the host key when lobster has one.

```sh
systemd-creds has-tpm2 | head -1      # "yes" or "partial" means TPM2 is used
sudo install -d -m 0700 /etc/credstore.encrypted
head -c 32 /dev/urandom | sudo systemd-creds encrypt --with-key=auto \
  --name=bosworth-vault-key - /etc/credstore.encrypted/bosworth-vault-key
```

The key is never shown and never written in clear. Backups are encrypted with a key
derived from it and stay on lobster (D5), so losing lobster's disk loses both together;
an offline copy of the key only becomes useful once backups also leave lobster.

**1d. Settings.**

```sh
sudo install -d -m 0750 -o root -g bosworth /etc/bosworth
sed -e "s/AUTHKIT_DOMAIN/$AUTHKIT/" -e "s/TAILNET_HOST/$TSHOST/" \
  /opt/bosworth/deploy/bosworth.env.example | sudo tee /etc/bosworth/bosworth.env >/dev/null
sudo chown root:bosworth /etc/bosworth/bosworth.env
sudo chmod 0640 /etc/bosworth/bosworth.env
grep -E 'ISSUER|RESOURCE' /etc/bosworth/bosworth.env
```

**1e. Units.** The service refuses to start on any bad setting (`check-config` runs
first) and creates the database on first start.

```sh
sudo install -m 0644 /opt/bosworth/deploy/systemd/bosworth.service \
  /opt/bosworth/deploy/systemd/bosworth-backup.service \
  /opt/bosworth/deploy/systemd/bosworth-backup.timer /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now bosworth.service bosworth-backup.timer
systemctl --no-pager status bosworth
curl -sS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8471/healthz; echo  # {"status":"ok",...}
```

**1f. Funnel.** Adds a path to port 443 beside what is there already.

```sh
sudo tailscale funnel --bg --https=443 --set-path=/bosworth http://127.0.0.1:8471
tailscale funnel status
curl -si -X POST "https://$TSHOST/bosworth/mcp" | grep -iE '^HTTP|www-authenticate'
curl -s "https://$TSHOST/bosworth/.well-known/oauth-protected-resource"; echo
```

Expect `401` with `resource_metadata="https://$TSHOST/bosworth/.well-known/oauth-protected-resource"`,
and a document whose `resource` is exactly `https://$TSHOST/bosworth/mcp` and whose
`authorization_servers` is `["https://$AUTHKIT"]`.

Also publish the RFC 9728 location at the root of the host. A client that ignores the
401 header looks there, and Wingman on the same host already needs the same route
(`/.well-known/oauth-protected-resource/shared/mcp`) for Claude to sign in:

```sh
sudo tailscale funnel --bg --https=443 \
  --set-path=/.well-known/oauth-protected-resource/bosworth/mcp \
  http://127.0.0.1:8471/.well-known/oauth-protected-resource/bosworth/mcp
curl -s "https://$TSHOST/.well-known/oauth-protected-resource/bosworth/mcp"; echo
```

The second `curl` should print the same document as the first.

**1g. AuthKit.** This step assumes the AuthKit environment is already set up as design
§5.1 describes: Google sign-in on, Client ID Metadata Documents and Dynamic Client
Registration on, and `bosworth:read` in the MCP default scopes. There is no redirect URI
list to fill in: clients registered by CIMD or DCR send their own `redirect_uris`
(RFC 7591 §2), and the dashboard shows no such list for MCP (checked on the first
deploy, 2026-12-12).

Then, in the WorkOS dashboard under Connect, Configuration, MCP tab, MCP resource
indicators, add exactly `https://$TSHOST/bosworth/mcp` and make sure it is badged
Default (its menu offers Set as default otherwise). WorkOS uses the default for
clients that register through CIMD or DCR, which is how Claude connects. Tokens are
then issued with that `aud`, which is what Bosworth checks.

**1h. Tenant, member and pack.** `bosworth-admin` runs `bosworth admin` as the service
user with the service's settings and vault key.

```sh
A="sudo /opt/bosworth/deploy/bosworth-admin"
$A add-tenant --name owner                 # prints tn_…
TENANT=tn_...                              # paste it
```

Your AuthKit user ID (`user_…`) is in the WorkOS dashboard under Users once you have
signed in through AuthKit. If you have not yet, do step 1i first: the sign-in works,
the tool call is refused, and the refusal shows your ID:

```sh
$A audit-tail --limit 5                    # issuer and subject of the refused call
SUBJECT=user_REPLACE_ME                    # the full subject from audit-tail
$A add-member --tenant "$TENANT" --issuer "https://$AUTHKIT" --subject "$SUBJECT"
$A enable-pack --tenant "$TENANT" --pack agent-coordination \
  --allow todoist=TODOIST_PROJECT_ID --allow github=OWNER/REPO
$A list-packs --tenant "$TENANT"
```

`add-member` refuses a subject or issuer that still holds a placeholder (`...`, `…`,
`<`, `>`), and an issuer other than `BOSWORTH_ISSUER`; policy matches both exactly, so
such a row could never let anyone in.

**1i. Connect from Claude (AT-B4).** Claude, Settings, Connectors, Add custom
connector, URL `https://$TSHOST/bosworth/mcp`, then Connect and sign in with Google.
In a chat, ask Claude to call Bosworth's `list_capabilities`. Record:

- the tools Claude lists (from PR 7 this build registers four: `list_capabilities`,
  `get_connection_status`, `find_work`, `get_work_trail`; AT-B4's "five" applies once
  `assemble_context` exists);
- the answer (every source reads unavailable until its adapter lands in PR 6 to 9);
- `$A audit-tail --limit 5`: an `allow` row with issuer `https://$AUTHKIT` and your
  `user_…` subject;
- `journalctl -u bosworth --since -10min`: any `access token refused` line, with its
  reason.

Two things the first sign-in settles (design §18 Q3): the token carries `bosworth:read`
(otherwise every call gets `403 insufficient_scope`), and its header says `typ: at+jwt`
(otherwise the log says `access token refused: typ not at+jwt`). Either one is a
code or AuthKit change, not a host fix.

A `deny not_permitted` row with your AuthKit issuer and `user_…` subject means the
sign-in and token passed every check (signature, issuer, audience, `typ`, scope) and
only membership was missing. That is what the first call looks like before 1h. On the
first deploy, AuthKit's staging tokens passed, so neither AuthKit question above needs
a change.

## 2. Update and roll back

The block runs in a subshell with `set -e`: if the backup, the pull or the install
fails, it stops there and the running service is left alone.

```sh
( set -eu
  cd /opt/bosworth
  sudo git rev-parse --short HEAD > /tmp/bosworth-previous  # remember where you were
  sudo systemctl start bosworth-backup.service           # fresh backup first, or stop
  sudo git pull --ff-only
  sudo env UV_PYTHON_INSTALL_DIR=/opt/bosworth-python UV_PYTHON_PREFERENCE=only-managed \
    UV_PROJECT_ENVIRONMENT=/opt/bosworth/.venv \
    "$(command -v uv)" sync --frozen --no-dev --no-editable --python 3.12 \
    --reinstall-package bosworth
  sudo systemctl restart bosworth
  curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8471/healthz; echo
) || echo "UPDATE STOPPED at the step above: read its error before going on"
```

The health check retries for up to ten seconds: the service counts as started as soon as
its program runs (`Type=exec`), a moment before it listens on its port.

`--reinstall-package bosworth` matters: Bosworth is installed as a copy
(`--no-editable`), and uv rebuilds that copy only when `pyproject.toml` changes, so
without it a pull leaves the old code running.

Roll back to the previous commit the same way, with
`sudo git checkout "$(cat /tmp/bosworth-previous)"` in place of `git pull`. A release
that migrated the database cannot run on an older schema (the older code refuses a
newer database): restore the backup taken before the update (section 3) after rolling
the code back.

If the unit files changed, reinstall them as in 1e and run `sudo systemctl daemon-reload`.

## 3. Backups and restore

The timer writes one encrypted backup a night and keeps 14. By hand:

```sh
sudo systemctl start bosworth-backup.service
sudo ls -l /var/lib/bosworth/backups
systemctl list-timers bosworth-backup.timer
```

Restore never writes over the live database. It writes a new file, checks it, and you
swap files with the service stopped:

The block runs in a subshell with `set -e`: if the restore fails (wrong key, damaged
backup, `restored.db` already there) it stops before the service is touched, and any
later failure stops it before the next step.

```sh
( set -eu
  A="sudo /opt/bosworth/deploy/bosworth-admin"
  B=$(sudo ls -1 /var/lib/bosworth/backups | grep -E '^bosworth-.*\.db\.enc$' | tail -1)
  test -n "$B"; echo "$B"
  $A --db /var/lib/bosworth/restored.db restore "/var/lib/bosworth/backups/$B"
  sudo systemctl stop bosworth
  TS=$(date +%Y%m%d%H%M%S)   # keep the replaced database, with its WAL, beside it
  for f in bosworth.db bosworth.db-wal bosworth.db-shm; do
    if sudo test -e "/var/lib/bosworth/$f"; then
      sudo mv "/var/lib/bosworth/$f" "/var/lib/bosworth/replaced-$TS-$f"
    fi
  done
  sudo mv /var/lib/bosworth/restored.db /var/lib/bosworth/bosworth.db
  sudo systemctl start bosworth
  curl -fsS --retry 10 --retry-connrefused --retry-delay 1 http://127.0.0.1:8471/healthz; echo
  $A list-tenants
) || echo "RESTORE STOPPED: read the error above before going on"
```

If it stopped after `systemctl stop`, the old files are still in place or beside it as
`replaced-…`; move them back and start the service before trying again.

Restore drill (AT-F4 on the real database, nothing swapped): run the `restore` line,
then `$A --db /var/lib/bosworth/restored.db list-tenants`, then
`sudo rm /var/lib/bosworth/restored.db*`.

## 4. Revoke access

- **One person:** `$A revoke-member --tenant "$TENANT" --issuer "https://$AUTHKIT" --subject user_…`.
  The next request is refused even with a valid token.
- **A client or session:** in the WorkOS dashboard, revoke the user's sessions so the
  refresh token stops working. An access token already issued lasts up to its lifetime
  (5 minutes by default); membership revocation covers that window.
- **Everything, now:** `sudo tailscale funnel --https=443 --set-path=/bosworth off`.

## 5. Sources (from PR 6)

From PR 7, Todoist's check reads `GET /user`, and the connection's account boundary
becomes the Todoist user ID. That is the "owner" in the Todoist manifest's
`task_waits_on_owner` rule. Until a check has run, no rule that names the owner fires;
`find_work` and `get_work_trail` run a check first when one is due (every 5 minutes).

`connect` reads the credential from standard input and seals it with the vault key;
`disconnect` deletes it. Both are written up with each source's adapter. Rotating the
vault key itself (re-sealing every credential) is not built yet.

`enable-pack` adds the `--allow` values you give to the pack's stored allowlist, so
allowing a new source only needs that source's values:

```sh
$A enable-pack --tenant "$TENANT" --pack agent-coordination \
  --allow github=OWNER/REPO --allow github=OWNER/OTHER_REPO
$A list-packs --tenant "$TENANT"          # the earlier todoist= value is still there
```

To make the allowlist exactly the values given, for example to remove a project, add
`--replace` and repeat every value to keep. It prints each value it removed. Before
this change, `enable-pack` always replaced the allowlist.

### GitHub (from PR 8)

Make the GitHub App first: issue [#26](https://github.com/dhk/bosworth/issues/26) has the steps. You need the app ID, the installation ID, and the private key copied to lobster as `/tmp/gh-app.pem` (mode 600). The IDs are not secret; the key is, so it goes in on standard input and never in a command argument.

```sh
APP_ID=1234567          # from the app's settings page
INSTALL_ID=76543210     # the number at the end of the installation's settings URL
{ echo "$APP_ID"; echo "$INSTALL_ID"; cat /tmp/gh-app.pem; } \
  | $A connect --tenant "$TENANT" --actor github
shred -u /tmp/gh-app.pem
$A enable-pack --tenant "$TENANT" --pack agent-coordination \
  --allow github=dhk/bosworth --allow github=dhk/computational-experiments
$A list-connections --tenant "$TENANT"
```

`connect` prints `cn_…<TAB>connected`, or `credential refused: …` naming the wrong part. Then ask Bosworth for `get_connection_status`: GitHub should show `ok` with your login as the account. `unauthorized` means the key, the app ID or the installation ID does not match, or the installation is suspended.

### Google Drive (from PR 9)

Make the service account first: issue [#27](https://github.com/dhk/bosworth/issues/27) has the steps. You need its JSON key copied to lobster as `/tmp/drive-sa.json` (mode 600), and the ID of the one folder shared with it as Viewer. The folder ID is not secret but stays out of the repository; the key is secret, so it goes in on standard input and never in a command argument.

```sh
$A connect --tenant "$TENANT" --actor drive < /tmp/drive-sa.json
shred -u /tmp/drive-sa.json
$A enable-pack --tenant "$TENANT" --pack agent-coordination --allow drive=FOLDER_ID
$A list-packs --tenant "$TENANT"          # todoist= and github= values are still there
```

`connect` prints `cn_…<TAB>connected`, or `credential refused: …` naming the wrong part of the key file. Then ask Bosworth for `get_connection_status`: Google Drive should show `ok` with the service account's address as the account. `unauthorized` means Google refused the key (deleted or disabled), the Drive API is not enabled on the project, or the folder is not shared with the service account. Bosworth reads only the folder's direct children: files in subfolders are not seen.

To rotate the key: make a new key in Google Cloud, run `connect` again with it, then delete the old key there.

## Funnel on its own port

If port 443 cannot be shared, publish Bosworth alone on 8443 or 10000, at the root:

```sh
sudo tailscale funnel --bg --https=8443 http://127.0.0.1:8471
sudo sed -i "s#^BOSWORTH_RESOURCE_URL=.*#BOSWORTH_RESOURCE_URL=https://$TSHOST:8443/mcp#" \
  /etc/bosworth/bosworth.env
sudo systemctl restart bosworth
```

The MCP URL, the AuthKit resource indicator and the connector URL then all become
`https://$TSHOST:8443/mcp`.

## Troubleshooting

| Symptom | Likely cause | Check |
|---|---|---|
| Service does not start | A setting is wrong; the log lists every problem | `journalctl -u bosworth -n 30` |
| `vault key file cannot be read` | Credential missing or sealed on another host | `ls -l /etc/credstore.encrypted/` |
| Claude loops back to sign-in | Token `aud` is not the exact MCP URL | AuthKit resource indicator (1g) |
| `403 insufficient_scope` | Token lacks `bosworth:read` | AuthKit MCP default scopes |
| `access token refused: typ not at+jwt` | AuthKit issues plain `JWT` tokens | Report it; needs a code decision |
| `421` or `400` from `/mcp` | Host header differs from the resource URL's host | `BOSWORTH_RESOURCE_URL` matches `$TSHOST` |
| Tool call refused, sign-in fine | Not a member yet | `$A audit-tail` then `add-member` (1h) |

## Run log

| Date | Procedure | Who | Notes |
|---|---|---|---|
| | Deploy (1) | | |
| | Restore drill (3) | | |
| | Roll back (2) | | |
| | Revoke (4) | | |
