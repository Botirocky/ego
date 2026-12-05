#!/bin/sh
cmd=$EGO_COMMAND
case $cmd in
  */*) echo "A command name, not a path: $cmd" >&2; exit 1 ;;
esac

seen=""
old_ifs=$IFS
IFS=:
if [ -n "$cmd" ]; then
  n=0
  for dir in $PATH; do
    [ -n "$dir" ] || dir=.
    real=$(cd "$dir" 2>/dev/null && pwd -P) || continue
    case ":$seen:" in *":$real:"*) continue ;; esac
    seen="$seen:$real"
    f="$dir/$cmd"
    if [ -f "$f" ] && [ -x "$f" ]; then
      n=$((n + 1))
      if [ "$n" -eq 1 ]; then mark="runs   "; else mark="hidden "; fi
      target=$(readlink -f "$f" 2>/dev/null)
      if [ -n "$target" ] && [ "$target" != "$f" ]; then
        echo "$mark $f -> $target"
      else
        echo "$mark $f"
      fi
    fi
  done
  IFS=$old_ifs
  [ "$n" -gt 0 ] || { echo "$cmd is not on PATH" >&2; exit 1; }
  exit 0
fi

for dir in $PATH; do
  real=$(cd "$dir" 2>/dev/null && pwd -P) || continue
  case ":$seen:" in *":$real:"*) continue ;; esac
  seen="$seen:$real"
  for f in "$dir"/*; do
    [ -f "$f" ] && [ -x "$f" ] && echo "${f##*/}	$f"
  done
done | awk -F'\t' '
  { if ($1 in first) { real[$1] = real[$1] "\n  hidden " $2; count++ } else first[$1] = $2 }
  END {
    for (c in real) print c "\n  runs   " first[c] real[c] "\n"
    if (!count) print "No command is hidden behind another copy on PATH"
  }'
