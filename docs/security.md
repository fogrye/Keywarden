# Security notes

- The disk cache (`~/Library/Application Support/Keywarden/Vault/`) holds only SDK-encrypted records, wrapped keys and non-secret metadata, under strict permission checks. Tokens live in the data-protection Keychain. The Touch ID enrolment uses a biometry-current-set access control. Security settings (timeout, timeout action, lock on sleep or window close, clipboard clearing) and the browser Touch ID opt-in live there too, not in preferences, so another app running as you can't loosen them.
- Edits start from the decrypted SDK item and patch only the fields the editor shows. Passkeys, attachments, password history, URI match rules and per-item keys survive saves.
- Attachments are encrypted and decrypted by the SDK (a per-attachment key, wrapped by the item key). Uploads read only the file you pick. Downloads are decrypted in memory and written only to the file you choose in the save panel; nothing is cached or put in a temporary file. File contents never pass through the app's JSON API, and attachment names, keys and contents are never logged.
- Exports ask for the master password (checked against the account's wrapped key on a scratch client) before anything is written. The export is built in memory, never through a temporary file, and its contents never pass through the app's JSON API or the log. Unencrypted exports are your responsibility once written.
- Generator history (up to 100 values) lives in memory only. Values generated while the vault is locked are kept too, but the list is shown only while it is unlocked; it is wiped when you log out or quit. Email forwarder API keys and tokens are kept in the Keychain, not in preferences.
- Locking discards decrypted state, drafts, revealed fields and owned clipboard contents.
- Server errors are logged to stderr (`[keywarden] …`) without request bodies.

## Command line (`kw`)

How to use it: [Command line](cli.md).

- Off by default. The switch is stored in the Keychain with the other security settings, so another app running as you can't turn it on.
- Keywarden answers only a `kw` signed by the same team, checked from the kernel's audit token for the connecting process; `kw` checks the app the same way before sending anything. `kw` has no Keychain access and never sees the master password or the vault key.
- Approval is per caller. The terminal session and process chain shown in the popup are read from the kernel, not from anything the client sends. The popup never takes keyboard focus, and unanswered requests time out after 90 seconds.
- `list` and `get` never return concealed values. Items with master password re-prompt always ask again.
- Approvals are kept in memory only, and dropped when the vault locks, you sign out or the command line is turned off. An approval covers the same command, references, masking choice and working directory, and the same contents of the executable and of any files named on the command line (including `--env-file`). Other changes to the environment are not covered.
- `kw get` prints values only for name, username and websites. `kw list` searches names, usernames and websites only. Errors such as an unknown item or a missing field are reported only after approval.
- Every approval is a system authentication naming the requesting app and your account: Touch ID, or the Mac password on a Mac without Touch ID. The popup only shows the details and a Deny button, so nothing can approve a request by clicking or typing Return. Only `kw unlock` is approved by unlocking the vault itself.

Limits:

- An agent or script that can run arbitrary commands in an approved terminal session can repeat an approved request.
- Masking covers only the command's stdout and stderr. Values shorter than 4 bytes are not masked. Output written to `/dev/tty`, to files or over the network is not masked, and neither are encoded forms of a value (JSON-escaped, base64 and so on).

For coding agents, use `kw run` with references in the environment or a `.env` file: the values reach the command but not the agent's transcript.

