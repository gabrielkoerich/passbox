#!/bin/bash
# Acts on the selected row. `open` lists a name's fields or copies a field, `password` copies a name's password
set -u
# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"
action=${1:-} kind=${2:-} name=${3:-} field=${4:-}

# The value goes from the broker to the clipboard, so this window and its scripts never hold it
copy() {
  local out
  if out=$("$passbox" copy "$@" 2>&1); then
    printf '{%s,"finish":{}}\n' "$(notify "$out")"
  else
    status "$(tr '\n' ' ' <<<"$out")"
  fi
}

# The child reads the entry on stdin and prints the one line asked for, so only the link leaves it
open_link() {
  local url
  # shellcheck disable=SC2016
  url=$("$passbox" exec --stdin "$name" -- /usr/bin/awk -v f="$field" \
    'index(tolower($0), tolower(f) ":") == 1 { sub(/^[^:]*:[ \t]*/, ""); print; exit }' 2>"$err")
  case "$url" in
    http://* | https://*)
      /usr/bin/open "$url"
      printf '{"finish":{}}\n'
      ;;
    *) status "$field of $name is not an http link" ;;
  esac
}

lower=$(tr '[:upper:]' '[:lower:]' <<<"$field")
case "$kind:$action" in
  name:password) copy "$name" --field password ;;
  field:password)
    case "$lower" in
      url | website | link) open_link ;;
      *) copy "$name" --field "$field" ;;
    esac
    ;;
  field:*) copy "$name" --field "$field" ;;
  note:*) copy "$name" ;;
  name:open)
    if ! labels=$("$passbox" fields "$name" 2>"$err"); then
      status "$(tr '\n' ' ' <"$err")"
      exit 0
    fi
    rows="" hint="$name   ↩ copy   ⎋ back"
    while IFS= read -r label; do
      [ -n "$label" ] || continue
      mask="••••••••••"
      case "$(tr '[:upper:]' '[:lower:]' <<<"$label")" in
        url | website | link)
          mask="⌘↩ opens it"
          hint="$name   ↩ copy   ⌘↩ open the link   ⎋ back"
          ;;
      esac
      rows+="${rows:+,}$(row field "$name" "$label" "$label" "$mask")"
    done <<<"$labels"
    # No field names means a note, one text with nothing to pick from, so one row copies it whole
    [ -n "$rows" ] || rows=$(row note "$name" "" note "••••••••••")
    show fields "${names:-}" "$rows" "$hint"
    ;;
  *) printf '{}\n' ;;
esac
