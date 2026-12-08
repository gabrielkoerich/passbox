#!/bin/bash
# Sourced by the Alfred UI scripts. Alfred runs them from the .alfredui folder with a minimal PATH
# shellcheck disable=SC2034
passbox=${PASSBOX:-/opt/homebrew/bin/passbox}
export PASSBOX_AGENT=${PASSBOX_AGENT:-alfred}
err="${TMPDIR:-/tmp}/passbox-alfred.err"

quote() {
  local s=${1//\\/\\\\}
  s=${s//\"/\\\"}
  s=${s//$'\n'/\\n}
  s=${s//$'\r'/\\r}
  s=${s//$'\t'/\\t}
  printf '"%s"' "$s"
}

# One dataview row: kind, the secret's name, the field, the title shown and the hint at its right
row() {
  printf '{"uid":%s,"kind":%s,"name":%s,"field":%s,"title.text":%s,"hint.text":%s,"match":%s}' \
    "$(quote "$1:$2:$3")" "$(quote "$1")" "$(quote "$2")" "$(quote "$3")" \
    "$(quote "$4")" "$(quote "$5")" "$(quote "$4")"
}

# One row per name in one awk process, since a fork per row takes minutes on a large store. The filter matches from
# the start of a word, so match holds the name with punctuation as spaces, with camelCase split, and with it removed
name_rows() {
  awk '
    # Built a character at a time, since a backslash in a gsub replacement means something else in each awk
    function q(s,   out, i, c) {
      out = ""
      for (i = 1; i <= length(s); i++) {
        c = substr(s, i, 1)
        if (c == bs || c == "\"") { out = out bs c }
        else if (c == "\t") { out = out bs "t" }
        else if (c == "\r") { out = out bs "r" }
        else { out = out c }
      }
      return "\"" out "\""
    }
    BEGIN { bs = sprintf("%c", 92) }
    length($0) {
      name = $0; title = name; group = ""
      at = match(name, /\/[^\/]*$/)
      if (at) { title = substr(name, at + 1); group = substr(name, 1, at - 1) }
      spaced = name; gsub(/[[:punct:]]/, " ", spaced)
      camel = spaced
      while (match(camel, /[a-z0-9][A-Z]/)) { camel = substr(camel, 1, RSTART) " " substr(camel, RSTART + 1) }
      joined = name; gsub(/[[:punct:]]/, "", joined)
      printf "%s{\"uid\":%s,\"kind\":\"name\",\"name\":%s,\"field\":\"\",\"title.text\":%s,\"hint.text\":%s,\"match\":%s}", \
        sep, q("name:" name), q(name), q(title), q(group), q(spaced " " camel " " joined)
      sep = ","
    }' <<<"$1"
}

# Replaces the list with ROWS, clears the search and sets the line under the list
show() {
  printf '{"variables":{"mode":%s,"names":%s},"update":{"ids":{' "$(quote "$1")" "$(quote "$2")"
  printf '"searchField":{"text":"","focus":true},"list":{"data":{"src":[%s]}},"status":{"text":%s}}},' "$3" "$(quote "$4")"
  printf '"functions":{"ids":{"list":"filterdata"}}%s}\n' "${5:-}"
}

show_names() {
  show names "$1" "$(name_rows "$1")" "↩ fields   ⌘↩ copy the password   ⌘N new   ⌘⌫ delete   ⌘R reload" "${2:-}"
}

# Sets the text of one label, the line under the list unless another id is given
status() {
  printf '{"update":{"ids":{%s:{"text":%s}}}}\n' "$(quote "${2:-status}")" "$(quote "$1")"
}

notify() {
  printf '"notification":{"post":[{"uid":"passbox","title":"passbox","text":%s}]}' "$(quote "$1")"
}
