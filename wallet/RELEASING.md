# Releasing the wallet

`.github/workflows/release.yml` builds the installers: a universal `.dmg` for
macOS, an `.exe` installer for Windows, and an `.AppImage` and `.deb` for
Linux.

- **Test build:** Actions > release > Run workflow. The installers are attached
  to the run. Try them before releasing.
- **Release:** set the same version in `package.json`, `src-tauri/Cargo.toml`,
  `src-tauri/core/Cargo.toml` and `src-tauri/tauri.conf.json`, then push a tag
  such as `wallet-v0.1.0`. Once every system has built, the workflow publishes
  a release with the installers and a `SHA256SUMS` file. Nothing else is
  needed: the website's download page shows the newest release. The tag is
  the decision to publish, so push it only for a commit whose test build has
  been tried.

The node and miner are released the same way by `node-release.yml`, with a tag
such as `v0.1.0`.

## Signing

Operating systems warn about, or block, programs that are not signed with a
certificate their vendor recognises. Both vendors verify who you are before
issuing one, and **the verified name is shown to everyone who installs the
app**. That is a decision for the project, not a technical detail: a
certificate in a person's name ends that person's anonymity.

| Platform | Without a certificate | With one |
|---|---|---|
| macOS | Ad-hoc signed. Opens only after the user approves it in System Settings > Privacy & Security. | Apple Developer Program membership (paid yearly). Set the secrets below and the workflow signs and notarises. |
| Windows | Unsigned. SmartScreen shows "Windows protected your PC"; the user clicks More info > Run anyway. | A code-signing certificate or Azure Trusted Signing. Not wired up yet; it depends on which is bought. |
| Linux | No vendor signing exists. | Checksums are the norm. |

Secrets for macOS signing (repository Settings > Secrets and variables >
Actions):

| Secret | What it is |
|---|---|
| `APPLE_CERTIFICATE` | The "Developer ID Application" certificate exported as `.p12`, base64-encoded |
| `APPLE_CERTIFICATE_PASSWORD` | The password chosen when exporting it |
| `APPLE_SIGNING_IDENTITY` | Its name, e.g. `Developer ID Application: Name (TEAMID)` |
| `APPLE_ID`, `APPLE_PASSWORD`, `APPLE_TEAM_ID` | Apple account, an app-specific password, and team id, for notarisation |

## What users can check without any certificate

Every release carries `SHA256SUMS`. A user who compares their download against
it knows the file is the one in the release. It does not prove who made the
release; signing `SHA256SUMS` with a project key that is published alongside
the source would, and needs no identity check. That is not set up yet.
