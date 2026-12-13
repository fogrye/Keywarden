# Keyboard & search

[← Keywarden](../README.md)

## Shortcuts

Item actions apply to the current selection; copy and reveal actions respect re-prompt and organization restrictions. Two shortcuts work from any app; change or clear them in Settings › Preferences › Global Shortcuts.

| Global action | Default |
| --- | --- |
| Quick Access | ⌥⇧K |
| Show Keywarden | none |

### Quick Access

A search bar that floats over the app you are using. Type to filter the vault, then:

| Key | Action |
| --- | --- |
| ↑ ↓ | Select a result or field |
| Return | Copy the password (or the item's main value) and close |
| ⌘U / ⌘P / ⌘T | Copy username / password / one-time code |
| → / ← | List the item's fields / back to results |
| ⌘O / ⇧⌘O | Open the item in Keywarden / open its website |
| Esc | Close |

When the vault is locked, the bar asks for Touch ID, or opens Keywarden's lock screen when Touch ID isn't set up. Items with master password re-prompt ask first.

### In the app

| Action | Shortcut |
| --- | --- |
| Search | ⌘F |
| Copy username / password / one-time code | ⌘U / ⌘P / ⌘T |
| Copy field 1–9 in Item › Copy | ⌥⌘1–⌥⌘9 |
| Open website | ⇧⌘O |
| Edit / clone | ⌘E / ⌘D |
| Save in editor | ⌘S |
| New login / folder | ⌘N / ⇧⌘N |
| All Items / Favorites / Archive / Trash | ⌘1 / ⌘2 / ⌘3 / ⌘4 |
| Toggle sidebar | ⌃⌘S |
| Sync | ⌘R |
| Lock | ⌘L |
| Generator | ⌘G |
| Regenerate / copy in generator | ⌘R / ⇧⌘C |
| Import / export | ⇧⌘I / ⇧⌘E |
| Open Vault from menu-bar menu | ⌘O |
| Settings / quit | ⌘, / ⌘Q |

### Moving through the vault

| Focus | Keys |
| --- | --- |
| Search | ↑ ↓ select results; Return focuses the list |
| List | ↑ ↓ select items; → enters fields; Esc returns to search |
| Fields | ↑ ↓ move; Return copies; Space toggles a secret; ← or Esc returns to the list |
| Editor | Esc cancels |
| List deletion | ⌫ moves to Trash; in Trash, requests permanent deletion |

Return in search keeps the selected result, or selects the first one if needed. Tab navigation follows the macOS Keyboard navigation setting.

## Search expressions

Plain search matches names, usernames, websites and text custom fields from two characters onward. Start with `>` to search specific fields.

| Query | Matches |
| --- | --- |
| `>login.username:alice` | Username containing “alice” |
| `>name:git*` | Name with a word beginning “git” |
| `>+folder:Work -type:card` | Work folder, excluding cards |
| `>fields.Region:EU` | Region custom field containing “EU” |
| `>name:"my git"` | Name containing “my git” |

`+` requires a term, `-` excludes it, `*` is a wildcard. Without `+`, any positive term can match. Field scopes also cover notes, websites, card brand, identity details and attachment filenames. Invalid syntax falls back to plain search.

Secret values are never searchable. Re-prompt-protected items also exclude notes and custom fields.

## Command line

`kw` lets a terminal, script or coding agent use vault items through the running Keywarden. It is off by default: turn it on in Settings › Command Line (only while the vault is unlocked), then click **Install in Terminal** there to put it on your `PATH`. That opens Terminal running this command, which asks for your Mac password:

```sh
sudo mkdir -p /usr/local/bin && sudo ln -sf '/Applications/Keywarden.app/Contents/Helpers/kw' /usr/local/bin/kw
```

| Command | Does |
| --- | --- |
| `kw status [--json]` | Show whether the vault is unlocked |
| `kw unlock` / `kw lock` | Unlock through Keywarden / lock the vault |
| `kw list [QUERY] [--json]` | List items: name, subtitle, id |
| `kw get ITEM [--json]` | Show an item's fields and their references |
| `kw read REFERENCE [-n]` | Print one value (`-n`: no trailing newline) |
| `kw run [--env-file FILE]... [--no-masking] -- COMMAND…` | Run a command with references in its environment resolved |
| `kw inject [-i FILE] [-o FILE] [-f]` | Fill `{{ kw://… }}` in a template |

`list` and `get` never print passwords or other concealed values; they show a reference for each field. `read` is the way to print one.

### References

A reference is `kw://ITEM/FIELD`. ITEM is an item name or id; FIELD is `username`, `password`, `totp`, `uri`, `notes`, `fields.<name>` for a custom field, or a section path such as `card.number` or `sshKey.privateKey`. Example: `kw://GitHub/password`.

### Run a command with secrets

Put references where the secret would go, in the environment or a `.env` file:

```sh
# .env
GITHUB_TOKEN=kw://GitHub/fields.token
DB_PASSWORD=kw://Database/password
```

```sh
kw run --env-file .env -- ./deploy.sh
```

The command gets the real values, and any of them appearing in its stdout or stderr is replaced with `<concealed by Keywarden>`. Masking is limited: values shorter than 4 bytes are not masked; output written to `/dev/tty`, to files or to the network is not masked; encoded forms (JSON-escaped, base64) are not masked. `--no-masking` turns it off and is approved separately. `kw inject -i config.tpl -o config.yml` does the same for a template; the output file is created with mode 0600, a symbolic link is refused, and an existing file is not overwritten without `-f`.

### Approvals

Each new request shows a popup naming the app that asked (the terminal or editor), the process chain, the command for `run`, and the references, with a Deny button. You confirm with Touch ID (or your Mac password on a Mac without Touch ID); if the vault is locked and Touch ID unlock is on, the same touch unlocks it. Otherwise a locked vault opens Keywarden so you can unlock it first, then asks for the confirmation. The popup never takes keyboard focus and has no Approve button, so a Return typed in the terminal can't approve it. Requests nobody answers time out after 90 seconds.

The same command with the same references and masking choice, from the same terminal session and working directory, isn't asked again until the vault locks, you sign out, or the command line is turned off. It is asked again if the executable or a file named on the command line (including `--env-file`) changes. Items with master password re-prompt always ask. `kw get` prints values only for name, username and websites; `kw list` searches names, usernames and websites only. An unknown item or missing field is reported only after approval.

### Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Other error |
| 2 | Usage error |
| 3 | Denied or timed out |
| 4 | Command line off, or Keywarden not reachable |

`kw run` exits with the command's own status once it has started.

## Worth knowing

- **Edits need a connection.** Offline access uses the encrypted cache. Sync runs after unlock and on window open if the last sync is over five minutes old.
- **SSH key material is read-only.** Name, folder, notes and custom fields remain editable. Other item types can be created and fully edited.
- **Attachments need a saved item.** Add or remove them in the editor; download from details. Maximum 500 MB each.
- **Clipboard clears after 60 seconds by default.** Session locking and clipboard policy are in Settings › Security and Preferences.
- **Import adds; it does not merge.** Bitwarden files only, up to 64 MB and 7,000 items. Importing twice creates duplicates. Account-restricted encrypted files require the same account.
- **Export requires the master password.** JSON and CSV are plaintext unless encrypted JSON is selected. Trash and organization-owned items are excluded; CSV supports logins and notes only, and JSON excludes bank accounts, driver's licenses and passports.

[Browser connection](browser-touch-id.md) · [Security details](security.md)
