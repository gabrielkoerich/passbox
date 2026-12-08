# Alfred 6

Type `pbx` and a window opens, asks for Touch ID and lists your secret names. Type to filter. `passbox copy` writes the value as a concealed, transient clipboard item and clears it after 20 seconds, so it never reaches Alfred or clipboard history. It needs Alfred 6 and the Powerpack. For Alfred 5, use the [older workflow](../alfred).

| Key | On | Does |
|---|---|---|
| `⌘⏎` | a name | Copies its password, the first line of an entry with fields |
| `⏎` | a name | Lists its fields, masked. A note has none, so it shows one `note` row |
| `⏎` | a field | Copies that field alone, or the whole note |
| `⌘⏎` | a `url`, `website` or `link` field | Opens it in the browser, if it is an http link |
| `⌘N` | the window | Opens a sheet that adds a secret. `⏎` stores a generated password and copies it, `⌘⏎` stores the clipboard |
| `⌘⌫` | a name | Asks, then deletes it. `passbox restore` brings it back |
| `⌘R` | the window | Lists the names again |
| `⎋` | the fields | Goes back to the names. On the names it closes the window |

A right-click on a row offers the same actions.

## Install

Every release attaches the workflow, and this link always serves the newest one:

```bash
curl -fsSLO https://github.com/gabrielkoerich/passbox/releases/latest/download/passbox-alfred6.alfredworkflow
open passbox-alfred6.alfredworkflow
```

It has the bundle id of the Alfred 5 workflow, so importing it replaces that one. From a checkout, `./build.sh dev passbox-alfred6.alfredworkflow` builds the same file. The import asks for the keyword, the length of a generated password and the path of `passbox`, since Alfred runs scripts with a minimal `PATH`. The workflow has a Hotkey trigger with no key set: set one to open the window without the keyword.

## Why a window

The window is an Alfred UI that Alfred 6 launches as its own app. The Touch ID prompt takes focus, and Alfred's own box hides when it loses focus. The Alfred 5 workflow works around that: it lists the names while Alfred is closed and reopens Alfred through an External Trigger, once for the names and once for the fields. A separate window stays open through the prompt, so this workflow has no External Trigger and no second box.

Rejected: an Alfred UI opened inside Alfred, which hides on the prompt as the Script Filter did.

It costs Alfred's box and its ranking. The window is a separate macOS window, and it filters by word match, so it does not learn which secret you pick most.

## Prompts

| Action | Prompt |
|---|---|
| `pbx`, or `⌘R` in the window | "list your secret names for alfred" |
| `⌘⏎` on a name, or `⏎` on a field | "release the password for NAME to alfred" |
| `⏎` on a name, which lists its fields | "list the fields of NAME for alfred" |
| `⌘N` and `⌘⌫` | what `passbox add` and `passbox rm` ask |
| `⌘⏎` on a link field | what `passbox exec` asks |

So one use is two fingerprints, and picking a field is three. `⎋` back to the names needs none: the window keeps the names in a UI variable for as long as it is open. That variable is not marked to persist.

`passbox fields` returns the names of an entry's `key: value` lines and none of their values, so the window and its scripts hold names only. The value goes from the broker to the clipboard.

Three actions move a value through a script, and none of them puts it in the window's JSON. A generated password goes from `/dev/urandom` down a pipe into `passbox add`, and the clipboard does the same from `pbpaste`. To open a link, `passbox exec --stdin` gives the entry to an `awk` child that prints the one line asked for, and the script opens it only if it starts with `http://` or `https://`.

Rejected: showing field values in the list, as the Pass workflow does. The values would sit in Alfred's memory and in its debugger log.

Not here yet, since the CLI has no command for them: replacing a password and keeping the entry's other fields, and editing an entry.

## Files

| File | Does |
|---|---|
| `info.plist` | The workflow: the keyword and a Hotkey trigger, both connected to one Alfred UI object that launches the window externally |
| `passbox.alfredui/ui.json` | The window: a search field, the list and a status line, with the keys bound to the scripts |
| `passbox.alfredui/scripts/names.sh` | Runs `passbox ls` and fills the list. With `back` it redraws the names from the UI variable, or closes the window |
| `passbox.alfredui/scripts/act.sh` | Runs `passbox fields NAME` and fills the list with the field names, runs `passbox copy` and closes the window, or opens a link field |
| `passbox.alfredui/scripts/edit.sh` | Adds a secret from the new-secret sheet, or deletes one from the delete sheet, then redraws the names |
| `passbox.alfredui/components/` | The two sheets: a name field with its buttons, and the delete question |
| `passbox.alfredui/scripts/common.sh` | JSON quoting and the rows both scripts print |
| `build.sh` | Packs these and the icon from `../alfred` into `passbox-alfred6.alfredworkflow`, stamped with a version. CI and the release use it |

A script prints Alfred UI JSON actions on stdout: `update` replaces the list's rows, `variables` keeps the names, `sheet` closes a sheet, `notification` shows the result and `finish` closes the window.
