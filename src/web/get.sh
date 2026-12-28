# cablecopy: downloads what the share page showed.
# In a function, so that nothing runs if this text arrives cut short.
main() {
  nl='
'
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
    # Two lines, the whole download and the file it is at; then back up to the
    # first, so that the next ones replace them.
    while sleep 0.5 2>/dev/null || sleep 1; kill -0 $$ 2>/dev/null; do
      cols=$(stty size 2>/dev/null </dev/tty | cut -d' ' -f2)
      lines=$(curl -fs -m 5 --noproxy '*' "{{PROGRESS}}$id&w=$cols") && [ -n "$lines" ] &&
        printf '\r\033[J%s\n%s\033[1A\r' "${lines%%$nl*}" "${lines#*$nl}" >&2
    done &
    bar=$!
    trap 'kill "$bar" 2>/dev/null; printf "\r\033[J" >&2; exit 130' INT
  fi
  { curl -fsS --noproxy '*' "{{TAR}}$id" || echo x >"$bad"; } | tar -xf - -C "$dir" || echo x >"$bad"
  if [ -n "$bar" ]; then
    kill "$bar" 2>/dev/null
    wait "$bar" 2>/dev/null
    printf '\r\033[J' >&2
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
