# cablecopy: downloads what the share page showed.
# In a function, so that nothing runs if this text arrives cut short.
main() {
  dir=.
  if [ {{ASK}} = 1 ]; then
    if [ "$(uname)" = Darwin ]; then
      title='Choose where to save'
      case "$(defaults read -g AppleLocale 2>/dev/null)" in zh*) title='選擇儲存位置' ;; esac
      dir=$(osascript -e activate -e "POSIX path of (choose folder with prompt \"$title\")" 2>/dev/null)
    else
      title='Choose where to save'
      case "${LC_ALL:-${LC_MESSAGES:-$LANG}}" in zh*) title='選擇儲存位置' ;; esac
      if command -v zenity >/dev/null; then
        dir=$(zenity --file-selection --directory --title="$title" 2>/dev/null)
      elif command -v kdialog >/dev/null; then
        dir=$(kdialog --title "$title" --getexistingdirectory . 2>/dev/null)
      fi
    fi
    if [ -z "$dir" ]; then
      echo 'No folder chosen, nothing downloaded.' >&2
      return 1
    fi
  fi
  dir=$(cd "$dir" && pwd) || return 1
  id=$$-$(date +%s)
  bad=$(mktemp) || return 1
  # The other computer knows how much it has sent of how much.
  if [ -t 2 ]; then
    while sleep 1 && kill -0 $$ 2>/dev/null; do
      line=$(curl -fs -m 5 --noproxy '*' "{{PROGRESS}}$id") && [ -n "$line" ] && printf '\r%s\033[K' "$line" >&2
    done &
    bar=$!
  fi
  { curl -fsS --noproxy '*' "{{TAR}}$id" || echo x >"$bad"; } | tar -xf - -C "$dir" || echo x >"$bad"
  if [ -n "$bar" ]; then
    kill "$bar" 2>/dev/null
    wait "$bar" 2>/dev/null
    printf '\r\033[K' >&2
  fi
  if [ -s "$bad" ]; then
    rm -f "$bad"
    echo 'Stopped before the end. Run it again: it starts from the beginning.' >&2
    return 1
  fi
  rm -f "$bad"
  echo "Downloaded to $dir"
}
main
