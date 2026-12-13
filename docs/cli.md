# Command line (`kw`)

[← Keywarden](../README.md)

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

## References

A reference is `kw://ITEM/FIELD`. ITEM is an item name or id; FIELD is `username`, `password`, `totp`, `uri`, `notes`, `fields.<name>` for a custom field, or a section path such as `card.number` or `sshKey.privateKey`. Example: `kw://GitHub/password`.

## Run a command with secrets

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

## Approvals

Each new request shows a popup naming the app that asked (the terminal or editor), the process chain, the command for `run`, and the references, with a Deny button. You confirm with Touch ID (or your Mac password on a Mac without Touch ID); if the vault is locked and Touch ID unlock is on, the same touch unlocks it. Otherwise a locked vault opens Keywarden so you can unlock it first, then asks for the confirmation. The popup never takes keyboard focus and has no Approve button, so a Return typed in the terminal can't approve it. Requests nobody answers time out after 90 seconds.

The same command with the same references and masking choice, from the same terminal session and working directory, isn't asked again until the vault locks, you sign out, or the command line is turned off. It is asked again if the executable or a file named on the command line (including `--env-file`) changes. Items with master password re-prompt always ask. `kw get` prints values only for name, username and websites; `kw list` searches names, usernames and websites only. An unknown item or missing field is reported only after approval.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Other error |
| 2 | Usage error |
| 3 | Denied or timed out |
| 4 | Command line off, or Keywarden not reachable |

`kw run` exits with the command's own status once it has started.

[Keyboard & search](usage.md) · [Security details](security.md)
