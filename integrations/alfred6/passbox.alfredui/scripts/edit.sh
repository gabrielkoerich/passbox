#!/bin/bash
# Changes the store from a sheet: `generate` and `clipboard` add a secret, `rm` deletes one
set -u
# shellcheck source-path=SCRIPTDIR source=common.sh
. "$(dirname "$0")/common.sh"
action=${1:-} name=${2:-}
names=${names:-}

if [ -z "$name" ]; then
  status "Type a name, such as github/token" newStatus
  exit 0
fi

case "$action" in
  generate | clipboard)
    # The value goes down a pipe into `passbox add`, so no variable and no JSON holds it
    if [ "$action" = generate ]; then
      out=$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${length:-24}" | "$passbox" add "$name" 2>&1)
    else
      out=$(/usr/bin/pbpaste | "$passbox" add "$name" 2>&1)
    fi
    # shellcheck disable=SC2181
    if [ $? -ne 0 ]; then
      status "$(tr '\n' ' ' <<<"$out")" newStatus
      exit 0
    fi
    names=$(printf '%s\n%s\n' "$names" "$name" | sort -u)
    if [ "$action" = generate ] && out=$("$passbox" copy "$name" 2>&1); then
      printf '{"variables":{"names":%s},"sheet":{"close":"newSheet"},%s,"finish":{}}\n' "$(quote "$names")" "$(notify "added $name, $out")"
    else
      show_names "$names" ",\"sheet\":{\"close\":\"newSheet\"},$(notify "added $name")"
    fi
    ;;
  rm)
    if ! out=$("$passbox" rm "$name" 2>&1); then
      status "$(tr '\n' ' ' <<<"$out")" deleteStatus
      exit 0
    fi
    names=$(grep -vxF -- "$name" <<<"$names")
    show_names "$names" ",\"sheet\":{\"close\":\"deleteSheet\"},$(notify "deleted $name, passbox restore brings it back")"
    ;;
  *) printf '{}\n' ;;
esac
