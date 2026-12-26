# LightBWS

[![Docker Build and Push](https://github.com/ca-x/lightbws/actions/workflows/docker.yml/badge.svg)](https://github.com/ca-x/lightbws/actions/workflows/docker.yml)  [![Release](https://github.com/ca-x/lightbws/actions/workflows/release.yml/badge.svg)](https://github.com/ca-x/lightbws/actions/workflows/release.yml)

LightBWS is a persistent, self-hosted Bitwarden Secrets Manager server. It combines an Axum and SeaORM backend, an embedded React/Astryx administration interface, SDK-compatible endpoints, encrypted import and export, and scheduled remote backups in one release binary.

[简体中文](README.zh-CN.md)

## How this fork differs from upstream

This is a fork of [ca-x/lightbws](https://github.com/ca-x/lightbws). It contains everything in upstream 0.2.7 plus the changes below. It has no releases or version tags of its own, and **upstream's images and release binaries do not contain any of these changes**. To run this fork, use the image `ghcr.io/ben-kenney/lightbws:main` or build from source.

### At a glance

| Area | Upstream 0.2.7 | This fork |
| --- | --- | --- |
| Encryption of stored Secrets and project names | One key derived from constants published in the repository, the same for every installation, so a copy of the database can be decrypted by anyone | A random key unique to each installation, kept in a keyfile outside the data directory. See [Organization key](#organization-key). |
| Web sign-in | Password only | Password, plus optional authenticator-app codes with recovery codes, or passkeys. See [Two-factor sign-in](#two-factor-sign-in) and [Passkeys](#passkeys). |
| Minimum password length | None | 12 characters for new and changed passwords |
| Failed sign-ins | Not logged with the client address | Logged with the client address in a format fail2ban reads, rate limited per address, and as slow for unknown users as for real ones. See [fail2ban](docs/fail2ban.md). |
| Secret history | Only the current value is kept | Earlier versions are kept (20 by default) and can be restored. See [Secret version history](#secret-version-history). |
| Machine account access | Users and groups could be granted access, but the grants were never enforced | Projects only. User and group grants are refused. |
| Secrets list in the Web UI | Loads every value with the list | Loads keys only. Revealing, copying or editing a value reads that one Secret and is audited. |
| SDK clients | Could change access policies and edit trashed Secrets | Can do neither. Bulk reads such as `bws secret list` are audited. |
| Backup targets | Public addresses only, with gaps in the IPv6 checks | IPv6 gaps closed. Private networks can be allowed with `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS=true`. |
| Fixed-credential test account (`LIGHTBWS_ENABLE_UPSTREAM_COMPATIBILITY_ACCOUNT`) | Available, off by default | Removed. LightBWS refuses to start while it is `true`. |
| Phones | Tables and dialogs are hard to use on small screens | Tables, dialogs and search adapt to small screens. See [Mobile](#mobile). |
| Machine access tokens | No creation date shown | A **Date created** column |
| Secret last access | Not tracked | A **Last accessed** column in the Secrets list, updated when a machine account reads a value, including bulk reads such as `bws secret list` and sync. Reads in the Web UI don't count. |
| Container image | `ghcr.io/ca-x/lightbws`, `docker.io/czyt/lightbws` | `ghcr.io/ben-kenney/lightbws` (`:main` and `:sha-<commit>`), published only after CI passes |
| Docker volumes | `/data` | `/data` and `/keys` (the keyfile). Back up both. |

Smaller fixes: expired sessions are deleted every hour, sign-out cookies use the same attributes as sign-in cookies, S3 uploads are signed with the exact path that is sent, a failed audit write no longer reports a completed change as an error, and key material is wiped from memory when it is no longer needed.

### New settings

| Variable | Purpose |
| --- | --- |
| `LIGHTBWS_ORGANIZATION_KEY_FILE` | Where the organization keyfile lives. Required outside Docker; the image uses `/keys/organization.key`. |
| `LIGHTBWS_PUBLIC_URL` | The address users open in the browser. Turns on passkeys. |
| `LIGHTBWS_RESET_2FA_FOR` | Removes one user's second factor at startup, for a locked-out administrator. |
| `LIGHTBWS_SECRET_HISTORY_LIMIT` | How many earlier versions to keep per Secret (default `20`). |
| `LIGHTBWS_IP_HEADER` | The header that carries the client address behind a reverse proxy, such as `X-Real-IP`. |
| `LIGHTBWS_LOG_FILE` | A plain-text copy of the log, for example for fail2ban. |
| `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS` | Allows backup endpoints on private networks. |

All of them are optional except the keyfile path outside Docker. Full descriptions are in [Configuration](#configuration).

### Upgrading from upstream

Moving an upstream installation to this fork is one-way. Read this before you switch:

- **Back up the data volume first.** On first start the fork moves every stored Secret under a new per-instance key and adds new database tables. Upstream cannot read the database afterwards, so going back means restoring that backup. Both upgrade paths are described in [Upgrading from 0.2.7 or earlier](#upgrading-from-027-or-earlier).
- **Back up the new keyfile.** Losing it loses every stored Secret.
- **Mint new machine access tokens.** Every token from the upstream installation is revoked during the move.
- **Remove `LIGHTBWS_ENABLE_UPSTREAM_COMPATIBILITY_ACCOUNT=true`** if you set it. LightBWS will not start with it.
- **Machine accounts no longer take user or group grants.** Upstream stored these grants but never used them: only administrators could ever manage a machine account. The **Manage access** dialog for a machine account now offers projects only, `PUT /api/v1/machines/{id}/access` refuses a request that grants users or groups, and the SDK route `PUT /api/service-accounts/{id}/access-policies/people` refuses any grant. Grants saved by older versions stay in the database and in archives, so old archives still import, but they have no effect. Scripts that send these grants must stop sending them.
- **Passwords need at least 12 characters** when they are created or changed. Existing passwords keep working.

### Pull requests

Each change was merged into this fork as its own pull request:

| Pull request | Change |
| --- | --- |
| [#3](https://github.com/ben-kenney/lightbws/pull/3) | Per-instance organization key, with upgrade paths for existing data |
| [#5](https://github.com/ben-kenney/lightbws/pull/5) | Refused sign-ins logged for fail2ban |
| [#6](https://github.com/ben-kenney/lightbws/pull/6) | Secret version history |
| [#7](https://github.com/ben-kenney/lightbws/pull/7) | Two-factor sign-in with authenticator apps and recovery codes |
| [#8](https://github.com/ben-kenney/lightbws/pull/8) | Passkeys |
| [#9](https://github.com/ben-kenney/lightbws/pull/9) | Container image published to GHCR |
| [#13](https://github.com/ben-kenney/lightbws/pull/13) | Upstream 0.2.7 merged in |
| [#14](https://github.com/ben-kenney/lightbws/pull/14) | Phone layouts |
| [#15](https://github.com/ben-kenney/lightbws/pull/15) | **Date created** column for machine access tokens |
| [#16](https://github.com/ben-kenney/lightbws/pull/16) | Security fixes: SDK access policy and trash edits, sign-in timing and rate limits, backup address filter, Secrets list values and bulk-read audit, version visibility, key wiping, 12-character passwords |
| [#17](https://github.com/ben-kenney/lightbws/pull/17) | **Breaking:** machine account user and group grants removed; session cleanup, sign-out cookies, S3 signing, audit write failures, images published only after CI |
| [#20](https://github.com/ben-kenney/lightbws/pull/20) | **Last accessed** column in the Secrets list |

## Secrets Manager is not a password manager

LightBWS implements the Bitwarden Secrets Manager workflow. A secrets manager and a password manager both protect sensitive values, but they serve different users and operating models.

| | Password manager | Secrets Manager / LightBWS |
| --- | --- | --- |
| Primary user | People, families, and office teams | Applications, machine accounts, developers, DevOps, and CI/CD pipelines |
| Typical data | Website logins, personal passwords, passkeys, and payment details | API keys, database credentials, service tokens, deployment keys, and infrastructure configuration |
| Access pattern | A person unlocks a vault or uses browser/mobile autofill | Software retrieves selected secrets through an SDK, CLI, API, or environment injection |
| Integrations | Browsers, desktop apps, and mobile apps | Build pipelines, deployment systems, containers, servers, and automation tools |
| Control model | Personal or shared vault organization | Project-scoped machine access, team policy, rotation workflows, and audit records |

A password-manager workflow looks like: browser → open a website → autofill a person's login. A Secrets Manager workflow looks like: application or CI pipeline → authenticate as a machine account → retrieve only the required secret → deploy or connect to infrastructure.

Use LightBWS for workloads such as injecting a database URL into a service, supplying an API token to GitHub Actions, or managing deployment credentials for a homelab. It is not a replacement for Bitwarden Password Manager: LightBWS does not provide a personal vault, browser autofill, passkey management, family password sharing, or breach monitoring. The two products are complementary. Password Manager protects credentials used by people, while Secrets Manager delivers credentials to software and automation.

## Creation workflow

Use **Create new** in navigation to create a secret, project, machine account, user, or group without searching through separate pages. Contextual **New** buttons open the same workflow. After creating a project, continue directly to adding a secret or configuring access; a secret form can also create and select a project without losing its draft. Open a project to filter its secrets and share the scoped URL. Administrators can still create secrets without a project.

## Screenshots

![LightBWS login](screenshoot/login-en.png)

![LightBWS dashboard](screenshoot/dashboard-en.png)

![LightBWS audit retention](screenshoot/audit-en.png)

### Mobile

<p align="center">
  <img src="screenshoot/login-mobile-en.png" width="360" alt="LightBWS mobile login">
  <img src="screenshoot/dashboard-mobile-en.png" width="360" alt="LightBWS mobile dashboard">
</p>

## Features

- Persistent SQLite database with WAL, foreign keys, and safe concurrent access.
- Administrator bootstrap from environment variables, Web user management, and groups.
- Project and direct-secret grants for users, groups, and machine accounts with read or read/write access.
- Projects, secrets, machine accounts, soft-delete trash, and one-time access-token display.
- Bounded per-secret version history, so an accidental edit from the Web UI or an SDK client can be reviewed and undone.
- Optional two-factor sign-in for the Web UI with any authenticator app (TOTP) or passkeys, one-time recovery codes, and a setting to require it. Passkeys can also sign in without a password.
- Audit collection controls with automatic retention cleanup, manual clearing, and a full off switch.
- Cookie sessions, CSRF protection, Argon2id passwords, encrypted backup credentials, and hardened response headers.
- Chinese and English UI with seven built-in Astryx themes and system, light, and dark color modes.
- Portable scoped import and export with passphrase encryption by default.
- Scoped S3-compatible and WebDAV backups, encrypted by default with explicitly gated plaintext support.
- Frontend embedded into every release binary. No separate Web server is required.
- Linux GNU/musl, macOS, and Windows release archives plus multi-architecture GHCR and Docker Hub images.

## Quick start

### Docker

```bash
docker run --name lightbws --restart unless-stopped \
  -p 127.0.0.1:8080:8080 \
  -v lightbws-data:/data \
  -v lightbws-keys:/keys \
  -e LIGHTBWS_ADMIN_USERNAME=admin \
  -e LIGHTBWS_ADMIN_PASSWORD='replace-with-a-long-password' \
  ghcr.io/ben-kenney/lightbws:main
```

Open `http://127.0.0.1:8080`. The documented Docker defaults bind only to loopback. For remote access, keep LightBWS behind an HTTPS reverse proxy and set `LIGHTBWS_COOKIE_SECURE=true`. Do not publish its HTTP port directly to an untrusted network.

The repository includes a ready-to-use `docker-compose.yml`:

```bash
cp .env.example .env
# Edit .env and set a unique LIGHTBWS_ADMIN_PASSWORD.
docker compose up -d
docker compose logs -f lightbws
```

Compose refuses to start while `LIGHTBWS_ADMIN_PASSWORD` is empty, so the public template cannot become the installed administrator password. The named volume `lightbws-data` persists the SQLite database and generated `master.key` across container upgrades. The separate volume `lightbws-keys` holds the organization keyfile; see [Organization key](#organization-key).

The Compose file defaults to upstream's image, `ghcr.io/ca-x/lightbws:latest`, which does not contain this fork's changes. To run this fork with Compose, set `LIGHTBWS_IMAGE=ghcr.io/ben-kenney/lightbws:main` in `.env`. Upstream images are published to both `ghcr.io/ca-x/lightbws` and `docker.io/czyt/lightbws`.

To upgrade to the newest published image:

```bash
docker compose pull
docker compose up -d
```

To pin this fork to one build, set `LIGHTBWS_IMAGE=ghcr.io/ben-kenney/lightbws:sha-<short commit>` in `.env` (upstream releases are pinned with tags such as `ghcr.io/ca-x/lightbws:0.2.7`). Running `docker compose down` keeps the data volume; `docker compose down -v` permanently deletes it.

### Release binary

Download the archive for the current platform from GitHub Releases, then run:

```bash
export LIGHTBWS_DATA_DIR=./data
export LIGHTBWS_ORGANIZATION_KEY_FILE=/etc/lightbws/organization.key
export LIGHTBWS_ADMIN_USERNAME=admin
export LIGHTBWS_ADMIN_PASSWORD='replace-with-a-long-password'
./lightbws
```

The administrator variables are required only when the database is empty. Existing databases are never reinitialized from environment variables.

## Configuration

The first three values in `.env.example` configure Docker Compose itself; the LightBWS process does not read them directly:

| Compose variable | Default | Purpose |
| --- | --- | --- |
| `LIGHTBWS_IMAGE` | `ghcr.io/ca-x/lightbws:latest` | Container image pulled by Compose. `docker.io/czyt/lightbws:latest` is the Docker Hub equivalent. |
| `LIGHTBWS_LISTEN_ADDRESS` | `127.0.0.1` | Host interface used for the published port. Keep loopback unless an HTTPS reverse proxy or trusted network requires another address. |
| `LIGHTBWS_PORT` | `8080` | Host port mapped to port `8080` inside the container. |

The remaining values are passed into the LightBWS container:

| Variable | Default | Purpose |
| --- | --- | --- |
| `LIGHTBWS_BIND` | `0.0.0.0:8080` | HTTP listen address. |
| `LIGHTBWS_DATA_DIR` | `data` | SQLite database and generated master-key directory. |
| `LIGHTBWS_ORGANIZATION_KEY_FILE` | required (`/keys/organization.key` in the image) | Organization keyfile that encrypts every stored project name and Secret. Must be outside `LIGHTBWS_DATA_DIR`. Generated on first start. |
| `LIGHTBWS_ADMIN_USERNAME` | none | Initial administrator username. |
| `LIGHTBWS_ADMIN_PASSWORD` | none | Initial administrator password, minimum 12 characters. Only checked when the first administrator is created. |
| `LIGHTBWS_COOKIE_SECURE` | `false` | Require HTTPS for Web session cookies. Enable behind an HTTPS reverse proxy. |
| `LIGHTBWS_MASTER_KEY` | generated | Base64url or hexadecimal 32-byte key used to encrypt stored backup credentials and automatic backup archives. |
| `LIGHTBWS_ALLOW_PLAINTEXT_BACKUPS` | `false` | Unlock plaintext as an explicit per-export or per-target option. Encrypted mode remains the default. |
| `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS` | `false` | Allow backup endpoints on private networks (for example `10.0.0.0/8`, `192.168.0.0/16` or `fd00::/8`), such as a local S3-compatible server or WebDAV share. HTTPS is still required, and loopback, link-local and unspecified addresses are always refused. |
| `LIGHTBWS_IP_HEADER` | none | Header that carries the client address behind a reverse proxy, such as `X-Real-IP`. Used for failed-login logs and the login rate limit. Only set it when every request comes through that proxy. See [fail2ban](docs/fail2ban.md). |
| `LIGHTBWS_LOG_FILE` | none | Also append plain-text logs to this file, for example for fail2ban. |
| `LIGHTBWS_SECRET_HISTORY_LIMIT` | `20` | Earlier versions kept per secret, from `0` to `1000`. `0` stops recording new versions without deleting existing history. See [Secret version history](#secret-version-history). |
| `LIGHTBWS_REQUIRE_2FA` | `off` | Who must use two-factor sign-in for the Web UI: `off` (each user chooses), `admins`, or `all`. See [Two-factor sign-in](#two-factor-sign-in). |
| `LIGHTBWS_RESET_2FA_FOR` | none | Username whose second factor is removed at startup. For an administrator who is locked out; unset it after one start. |
| `LIGHTBWS_PUBLIC_URL` | none | The address users open in their browser, such as `https://secrets.example.com`. Turns on [passkeys](#passkeys), which are bound to this host name. Must be HTTPS, or `http://localhost` for development. |
| `RUST_LOG` | `lightbws=info,tower_http=info` | Structured log filter. |

The image already sets `LIGHTBWS_BIND=0.0.0.0:8080` and `LIGHTBWS_DATA_DIR=/data`. Native binary deployments can override both runtime variables; Compose normally changes the host mapping through `LIGHTBWS_LISTEN_ADDRESS` and `LIGHTBWS_PORT` instead.

If `LIGHTBWS_MASTER_KEY` is not set, LightBWS securely generates a key and writes it to `master.key` in the data directory with owner-only permissions (`0600` on Unix). This is the recommended setup. Persist the file together with the SQLite database.

When setting `LIGHTBWS_MASTER_KEY` explicitly, provide exactly 32 random bytes (256 bits), not an arbitrary 32-character string. LightBWS accepts either 64 hexadecimal characters or an unpadded Base64url value, which is normally 43 characters for a 32-byte key. For example, generate the simpler hexadecimal form with:

```bash
openssl rand -hex 32
```

To generate an unpadded Base64url value instead:

```bash
openssl rand -base64 32 | tr '+/' '-_' | tr -d '=\n'
```

Keep the key secret and back it up separately. Do not rotate or replace it without re-encrypting the protected data. Losing or changing the key makes existing stored backup credentials and encrypted backup files unrecoverable.

### Organization key

Project names and Secrets are stored as Bitwarden ciphertext under a random 512-bit organization key (AES-256-CBC plus HMAC-SHA256) that is unique to each installation. LightBWS generates it on first start and writes it to `LIGHTBWS_ORGANIZATION_KEY_FILE` with owner-only permissions (`0600` on Unix). The keyfile must be outside `LIGHTBWS_DATA_DIR`, so a copy of the data directory, a volume snapshot or a backup of it cannot be decrypted on its own.

- Treat the keyfile as a credential. It is never logged, never written into `.lightbws` archives, and must not be stored in the same unencrypted backup as the database.
- Back it up separately. **Losing the keyfile loses every stored Secret**; there is no recovery.
- The database records a check value for its key. LightBWS refuses to start with a different keyfile, and refuses to generate a new one for a database that already has one.
- SDK clients never receive the key in the clear. Each access token's second half is 16 random bytes created when the token is minted; the server stores only the organization key wrapped under it and discards the token's half. Neither the database nor the repository can unwrap it.

To back up the keyfile from the Docker volume (Compose prefixes the volume with the project name, for example `lightbws_lightbws-keys`; `docker volume ls` shows it):

```bash
docker run --rm -v lightbws-keys:/keys:ro -v "$PWD":/out busybox \
  cp /keys/organization.key /out/organization.key.backup
chmod 600 organization.key.backup
```

Store the copy somewhere other than the database backups, such as a password manager; the key is a single line of text. To restore it into an empty volume, copy it back to `/keys/organization.key`, owned by uid `65532` with mode `0600`.

What this protects: leaked database files, volume snapshots, data-directory backups and container exports. What it does not protect: a compromised running host. The server holds the key in memory to serve plaintext to the Web UI, so anyone who controls the running process or can read the keyfile can read every Secret. Volume or disk encryption (LUKS, ZFS native encryption) is still worthwhile alongside it.

### Upgrading from 0.2.7 or earlier

Releases up to 0.2.7 encrypted every installation's data under one key derived from constants published in this repository, so the encrypted columns offered no protection against anyone holding a copy of the database. There are two ways to move that data under a per-instance key. Either way:

- Every machine access token from the old installation is revoked. Mint new tokens in the Web UI and update the clients that use them.
- `LIGHTBWS_ENABLE_UPSTREAM_COMPATIBILITY_ACCOUNT` has been removed, because its fixed public credentials could only work by exposing the organization key. LightBWS refuses to start while it is set to `true`.
- Old database copies, snapshots, backups and archives from before the move remain readable with the published key. Delete or re-protect them once the new installation is verified.

#### Option 1: upgrade in place

1. Stop LightBWS and copy the data directory or volume, so you can roll back.
2. Start the new release on the same data, with `LIGHTBWS_ORGANIZATION_KEY_FILE` pointing outside the data directory (the Docker image and Compose file already use the `lightbws-keys` volume).
3. On first start LightBWS generates the keyfile and, in one transaction, re-encrypts every value that still decrypts under the published key. It refuses to commit unless no value remains readable with the published key. Check the log line `bound database to its organization key`: `legacy_before` is the number of values re-encrypted, `legacy_after` must be `0`, and `revoked_access_tokens` counts the old tokens.
4. Back up the new keyfile (see [Organization key](#organization-key)).

The old release cannot read the database after this. Rolling back means restoring the copy from step 1.

#### Option 2: export and import into a new installation

This leaves the old installation untouched until you retire it.

1. On the 0.2.7 installation, open **Import & export**, choose **Full instance** as the scope, set a passphrase and download the encrypted export. The default scope carries only projects and Secrets; Full instance also carries users, groups, machine accounts, access policies, audit data and backup targets.
2. Install the new release with its own data directory and keyfile volume, as in [Quick start](#quick-start), and back up its keyfile.
3. On the new installation, open **Import & export**, choose the archive and enter the passphrase. To make the new installation an exact copy of the old one, select **Replace current durable data**; this replaces the users created at install time and signs everyone out, so sign in with an account from the old installation.
4. LightBWS re-encrypts the imported project names and Secrets from the published key under the new organization key. Open a few Secrets in the Web UI to confirm they read correctly.
5. Imported backup targets arrive disabled. Review and re-enable them.
6. Stop the old installation, then delete or re-protect its data and the exported archive.

## Access model

LightBWS follows the Bitwarden Secrets Manager model. It has one organization boundary and no personal secret space. Web-created Secrets may remain unassigned, and encrypted Secrets can also become unassigned when a project is permanently removed.

| Entity | Purpose | Access |
| --- | --- | --- |
| Project | Groups related secrets and provides the main permission boundary. | Users, groups, and machine accounts receive read or read/write access. |
| Machine account | Represents CI/CD, applications, and other non-human clients. | Uses a one-time access token and can receive different permissions for each project. |
| Secret | Stores one sensitive key/value pair, optionally unassigned when managed through the Web UI. | Direct user, group, or machine grants can add read or read/write access to any project permission. |

Administrators manage users, groups, machine accounts, projects, and grants. Only administrators manage machine accounts and their tokens; machine accounts take project and secret grants, not user or group grants. Members see only the projects and secrets they can read. Write controls whether they can create, edit, move, or delete secrets. Group membership is evaluated on every request, so permission changes take effect without restarting the server or client.

## Secret version history

Changing a secret's key, value, or note keeps the content that was replaced. This covers edits in the Web UI, edits by SDK clients such as `bws secret edit`, and imports that overwrite an existing secret. Moving a secret between projects, or saving it without changing anything, does not create a version.

- Open **Version history** on a secret to see when each version was replaced, by whom, and which fields changed. The list never contains values; showing one version fetches it on request and writes a `secret.version.read` audit event.
- **Restore this version** needs write access to the secret. It restores the key, value, and note only, leaves the project and access policy alone, and keeps the content it replaces as a new version, so a restore can itself be undone. SDK clients see the restored value on their next sync.
- Viewing history needs read access to the secret. Each version also remembers the project the secret was in when it was replaced, and is only shown to someone who can read the secret in that project (or has a direct grant on the secret). Moving a secret into a wider project therefore does not reveal the values it had in the old one. Restoring a version needs the same access. Administrators can clear one secret's history without deleting the secret.
- Each secret keeps its newest `LIGHTBWS_SECRET_HISTORY_LIMIT` versions (20 by default); older ones are dropped as new ones are recorded. Moving a secret to the trash keeps its history; deleting it permanently deletes the history too.
- History is stored exactly like current secrets, encrypted under the organization key, and travels with secrets in backups and exports.

History contains old secret values. Rotating a leaked secret does not remove the leaked value from history until it ages out or an administrator clears that secret's history.

## Two-factor sign-in

Web UI users can add a second step to sign-in with any authenticator app that supports time-based codes (TOTP), such as Aegis, 2FAS, Google Authenticator, or a password manager. Machine accounts and SDK access tokens are not affected.

- Each user turns it on under **Settings → Security**: confirm the password, scan the QR code (or type the setup key), and enter one code. The QR code is drawn in the browser; nothing is sent to an outside service.
- Setup shows ten recovery codes once. Each signs in once in place of an authenticator code. Generating new codes replaces the old ones.
- Turning it off, generating new recovery codes, and changing your own password all ask for the password and a current code (the password alone on an account whose only second factor is a passkey). Turning it on, or changing the password, signs out the user's other sessions.
- `LIGHTBWS_REQUIRE_2FA=admins` or `all` makes it mandatory. A user it applies to who has not set it up can sign in but is held at the setup screen until they do, and cannot turn it off afterwards.
- An administrator can reset another user's second factor on the **Users** page. The user is signed out and signs in with the password alone. If the only administrator is locked out, start LightBWS once with `LIGHTBWS_RESET_2FA_FOR=<username>`, then remove the variable.
- A code works once, a sign-in attempt allows five wrong codes and expires after five minutes, and wrong codes are rate limited per address. Failures are logged with `reason=invalid_second_factor` in the format that [fail2ban](docs/fail2ban.md) reads.
- Authenticator secrets are encrypted with the instance master key and recovery codes are stored as hashes. Both travel with the users scope of an export or backup, so a restored instance keeps everyone's second factor. Protect such archives accordingly.

### Passkeys

A passkey (WebAuthn) signs in with a fingerprint, face, device PIN, or security key. The browser only releases it to the site it was created for, so a look-alike sign-in page gets nothing it can reuse.

- **Requirements.** Set `LIGHTBWS_PUBLIC_URL` to the exact address users type, and serve that address over HTTPS (browsers do not offer passkeys on plain HTTP, except on `localhost`). Behind a reverse proxy this is the proxy's public address, not the address LightBWS listens on. Without it the passkey options are hidden and nothing else changes.
- **Adding one.** Under **Settings → Security**, choose **Add a passkey**, confirm the password, and name it. A passkey counts as a second factor: the first one issues recovery codes and signs out the user's other sessions, exactly like setting up an authenticator app. A user can have passkeys, an authenticator app, or both, and either satisfies `LIGHTBWS_REQUIRE_2FA`.
- **Signing in.** After the password, use the passkey instead of typing a code. Or choose **Sign in with a passkey** and skip the password: LightBWS always requires the authenticator to verify the user (PIN or biometric), so the passkey alone is already two factors.
- **Synced or device-bound.** The list shows whether a passkey is synced by its provider (for example a phone's or password manager's cloud) or lives on one device only. Register at least two, or keep the recovery codes, so losing a device does not lock you out.
- **Removing.** Removing a passkey needs the password. The last remaining second factor cannot be removed while policy requires one. An administrator reset and `LIGHTBWS_RESET_2FA_FOR` remove passkeys too.
- **Changing the host name** makes every registered passkey unusable, because passkeys are bound to it. Users then sign in with password plus authenticator code or a recovery code and register again. The same applies to a backup restored on an instance with a different host name; passkeys are included with the users scope and contain public keys only.
- If `LIGHTBWS_PUBLIC_URL` is removed later, a user whose only second factor is a passkey still needs a second step and can only use a recovery code, or ask an administrator for a reset.
- LightBWS does not request attestation, so it does not learn the make or model of an authenticator. ES256, EdDSA and RS256 keys are accepted. A signature counter that fails to advance, which can indicate a copied authenticator, refuses the sign-in and writes a `user.passkey.counter_regression` audit event. Failures are logged with `reason=invalid_passkey` for [fail2ban](docs/fail2ban.md).

Every change is written to the audit log (`user.passkey.add`, `user.passkey.rename`, `user.passkey.remove`, `user.2fa.enable`, `user.2fa.disable`, `user.2fa.reset`, `user.2fa.recovery_code.used`, `user.2fa.recovery_codes.regenerate`, `user.password.change`).

## Audit log

Administrators can manage audit retention from the Web UI:

- Disable collection without deleting existing history.
- Enable hourly cleanup and choose a retention period from 1 to 3650 days.
- Clear all audit events manually after confirmation.

Audit events contain actor, action, resource identifier, outcome, and timestamp metadata. Secret values are never written to the audit log.

Recorded events include single secret reads (`secret.read`), SDK bulk reads such as `bws secret list` and sync (`secret.read.bulk`, one event per request), web sign-in and sign-out (`user.login`, `user.logout`), exports and imports (`transfer.export`, `transfer.export.plaintext`, `transfer.import`, `transfer.import.replace`), backup target changes, tests and runs (`backup.target.*`, `backup.run`, with a system actor for scheduled runs), access policy changes (`policy.replace`) and audit changes (`audit.settings.update`; clearing the log leaves one `audit.clear` event naming who cleared it). The Secrets page lists keys without values; revealing, copying or editing a value reads that one secret and records `secret.read`. Events that hand data out (reads and exports) are written before the data is returned, and the request fails if they cannot be written. Every other event is written after its change is saved; if that write fails, the error is logged and the request still succeeds, so a completed change is never reported as a failure. The database blocks normal updates and deletes against audit events; cleanup opens a transaction-scoped deletion guard.

## SDK and BWS

LightBWS implements the Secrets Manager routes used by the official SDK. New Web projects and Secrets are BWS-compatible by default, with no Web/SDK type choice. Unassigned Secrets are also stored as Bitwarden ciphertext and can be used by BWS through direct machine grants; projects add inherited access and the project ID required by fnox. Create a machine account in the Web UI, copy its one-time credential, grant it one or more projects or individual Secrets, and point the client at the LightBWS base URL. Credential exchange issues a random one-hour bearer token whose digest is stored in SQLite. Expired Web and machine sessions are deleted hourly. Every SDK request checks expiry and the machine account's current revocation state.

Use machine accounts created in the Web UI. Copy the whole access token when it is shown: its part after the colon is a per-token key that LightBWS does not keep, so a lost token cannot be shown again and must be replaced.

```bash
export BWS_ACCESS_TOKEN='0.<token-id>.<client-secret>:<per-token-key>'
bws --server-url https://lightbws.example.com project list
```

Release builds of the official SDK and `bws` require HTTPS. Use an HTTPS reverse proxy for deployed instances. The repository's debug SDK demo can use local HTTP for development.

An official Rust SDK round-trip demo is provided in `demo/sdk-demo`:

```bash
LIGHTBWS_URL=http://127.0.0.1:8080 \
BWS_ACCESS_TOKEN="$BWS_ACCESS_TOKEN" \
cargo run --manifest-path demo/sdk-demo/Cargo.toml
```

The acceptance demo authenticates, creates a project and secret, reads and lists them, then removes the test records. The machine account must already have read/write access to at least one project.

Project names and Secrets created through either Web or an SDK client remain Bitwarden ciphertext in SQLite. Web decrypts them for authorized signed-in users, while BWS and SDK clients decrypt the compatible API responses locally. Existing legacy Web-only projects remain editable in Web but are intentionally omitted from SDK responses. Permanently purging any project clears the association without deleting its Secrets or changing their storage format. An unassigned encrypted Secret remains available to BWS through a direct machine grant; project-scoped fnox configuration no longer applies after the project is removed.

### Fnox

Fnox uses the installed `bws` CLI for its Bitwarden Secrets Manager provider. Create a project and Secret in Web or BWS, grant the machine account access, then configure the project ID and Secret key:

```toml
[providers]
bws = { type = "bitwarden-sm", project_id = "your-project-id" }

[secrets]
DATABASE_URL = { provider = "bws", value = "database-url" }
```

```bash
export BWS_ACCESS_TOKEN='<machine-account-access-token>'
export BWS_SERVER_URL='https://lightbws.example.com'
fnox get DATABASE_URL
fnox exec -- npm start
```

The authorization acceptance test uses the same `fnox.toml` throughout:

1. Read/write and read-only project grants both allow `fnox get DATABASE_URL`.
2. Removing the project grant takes effect on the next command and returns `secret_not_found`.
3. Restoring read access makes the same command succeed again.
4. Revoking the machine account invalidates its active SDK sessions and the next command returns HTTP 401.
5. Re-enabling the account restores access without changing the project policy or token.

## Backups and transfer

- The default backup scope contains projects and secrets (with their version history) only. Optional scopes add users/groups/memberships, machine accounts, access policies, audit settings/events, and backup target configuration/credentials. The full-instance preset includes every persistent scope and can rebuild the durable database.
- Sessions, machine sessions, backup-job history, migration metadata, SQLite WAL state, and `master.key` are never included in an archive.
- Manual encrypted exports use an independent passphrase-derived Argon2id key and are portable between LightBWS installations. Import them with the same passphrase.
- The organization keyfile is never included in an archive. Archives re-encrypt project names and Secrets under a one-off key stored inside the (encrypted) archive, and import re-encrypts them under the destination's organization key. Archives from 0.2.7 and earlier are re-encrypted from the published legacy key on import.
- Machine access tokens wrap their instance's organization key. A full-instance restore keeps them usable only when the destination uses the source's keyfile; otherwise restored tokens are revoked and must be minted again.
- Scheduled S3 and WebDAV snapshots are encrypted with the persistent instance master key. To restore one on another instance, provide the source instance's old `master.key`; it is used only to decrypt the selected archive and never replaces the destination key.
- `master.key` is never embedded in or uploaded with a `.lightbws` archive. Back it up separately. Imported backup credentials are decrypted from the archive and re-encrypted with the destination instance's master key.
- Imported backup targets are always restored disabled with scheduling off. Review and test each destination before explicitly enabling it. If plaintext capability is disabled on the destination, imported plaintext targets are converted to master-key encryption.
- Plaintext archives are disabled by default. Set `LIGHTBWS_ALLOW_PLAINTEXT_BACKUPS=true` only to unlock an explicit per-target or per-export plaintext choice; existing and new targets remain encrypted by default. Plaintext files use the `.plain.lightbws` suffix and require confirmation in the Web UI.
- A plaintext archive needs neither a passphrase nor `master.key` to import. It can also rebuild the durable database when it contains the full-instance scope, but anyone who can read the file can read its secrets and credentials.
- Remote credentials are AES-256-GCM encrypted in SQLite and are never returned by the API.
- Backup endpoints must use HTTPS and resolve only to public IP addresses, unless `LIGHTBWS_ALLOW_PRIVATE_BACKUP_TARGETS=true` also allows private networks. Redirects are disabled to reduce SSRF risk.
- S3 uploads use AWS Signature Version 4, with every object key segment percent-encoded so prefixes containing spaces or symbols sign correctly. WebDAV uploads create required collections and then use `PUT`. An upload may take up to ten minutes.
- Export snapshots are transactionally consistent and capped at 64 MiB of plaintext to bound memory use.

## Integrations

- [Official SDK](https://github.com/bitwarden/sdk-sm)
- [BWS CLI](https://github.com/bitwarden/sdk-sm/tree/main/crates/bws)
- [Fnox Bitwarden Secrets Manager provider](https://fnox.jdx.dev/providers/bitwarden-sm)
- [Bitwarden Secrets Manager help](https://bitwarden.com/help/secrets-manager-overview/)
- [fail2ban](docs/fail2ban.md): every refused Web or SDK login is logged with the client address, and `contrib/fail2ban` has a ready filter and jail.

## Development

```bash
npm --prefix web ci --ignore-scripts
npm --prefix web run dev

# In another terminal
LIGHTBWS_ADMIN_USERNAME=admin \
LIGHTBWS_ADMIN_PASSWORD=development-password \
cargo run
```

Vite proxies `/api` to `127.0.0.1:8080`. A release build requires the frontend bundle because it is embedded with `rust-embed`:

```bash
npm --prefix web run build
cargo build --release
```

The SDK acceptance demo can be checked without starting the server:

```bash
cargo check --manifest-path demo/sdk-demo/Cargo.toml
```

## Testing

The release gate runs frontend type checking, unit tests and production build; Rust formatting, Clippy, all-target tests and release build; the SDK demo compile check; workflow validation; and dependency audits:

```bash
npm --prefix web ci --ignore-scripts
npm --prefix web run typecheck
npm --prefix web run test:ci
npm --prefix web run build
cargo fmt --all --check
cargo clippy --all-targets --all-features -- -D warnings
cargo test --all-targets --all-features
cargo build --locked --release
cargo check --manifest-path demo/sdk-demo/Cargo.toml
actionlint .github/workflows/*.yml
cargo audit
npm --prefix web audit
```

Runtime acceptance additionally covers the official Rust SDK create/read/list/delete round trip, `bws` and Fnox project-scoped secret retrieval over HTTPS, administrator and member permission flows in `agent-browser`, audit cleanup controls, an empty browser console, and an Axe accessibility scan across all Astryx themes.

## Publishing

After CI succeeds on `main`, pushing a semantic `vX.Y.Z` tag starts two release workflows. The Release workflow validates every package version, reruns the complete test suite, builds all platform archives, and creates the GitHub Release. In parallel, the Docker workflow publishes the version, major-minor, `latest`, and commit-SHA tags to GHCR and Docker Hub after both architecture images succeed.

```bash
git push origin main
git tag -a v0.2.7 -m "LightBWS v0.2.7"
git push origin v0.2.7
```

If a hosted runner is retired after a tag is published, update the release workflow and rerun it against that existing tag without moving the tag:

```bash
gh workflow run release.yml --ref main -f tag=v0.2.7
```

The recovery run validates the tag's package versions and pins every build to its resolved source commit; archive names and the release still use the selected tag.

Publication rechecks the existing tag instead of sending a historical `target_commitish`, avoiding unnecessary workflow-write permissions.

The Docker workflow builds `linux/amd64` and `linux/arm64` on native GitHub runners, then publishes the same multi-platform tags to `ghcr.io/ca-x/lightbws` and `docker.io/czyt/lightbws`. Repository or organization secrets named `DOCKERHUB_USERNAME` and `DOCKERHUB_TOKEN` are required; without them the Docker workflow fails at its first step and publishes nothing.

The GHCR workflow (`.github/workflows/ghcr.yml`) needs no extra secrets. On every push to `main` and every `vX.Y.Z` tag it first runs the full CI checks, and only if they pass builds both architectures and publishes `ghcr.io/<owner>/<repo>`: `:main` and `:sha-<short sha>` for `main`, and `:X.Y.Z`, `:X.Y`, `:latest` and `:sha-<short sha>` for a tag.

Each release archive contains the binary, both language READMEs, and the license, with a companion SHA-256 checksum asset. Frontend files are already embedded in the binary.
