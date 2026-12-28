#!/usr/bin/env bash
# Asks the mailbox whether there is new mail, and wakes the agent only if there is.
# The answer is one fixed word; nothing of a mail gets here.
set -euo pipefail
source "$HATCH_HOOK_RUNTIME"

url='__WAIT_URL__'
key_file="$HOME/hooks/state/mail-wait/key"
wait=25
if [[ "${HATCH_HOOK_DRY_RUN:-0}" == 1 ]]; then wait=0; fi

key=$(cat "$key_file" 2>/dev/null) || key=
if [[ ! $key =~ ^mw_[A-Za-z0-9_-]{43}$ ]]; then
    silent "No waiting key in $key_file"
    exit 0
fi

# The key goes through standard input: the list of processes doesn't show it.
answer=$(printf 'X-Mail-Wait-Key: %s\n' "$key" | curl --disable --silent --proto '=https' --max-time 40 \
    --max-filesize 1024 --user-agent mail-wait-hook/1.0 --header @- --write-out '\n%{http_code}' -- "$url?wait=$wait") || {
    silent "The mailbox can't be reached"
    exit 0
}

case "$answer" in
    $'new-mail\n200') wake "New mail" '{}' ;;
    $'\n204') silent "No new mail" ;;
    *) silent "The mailbox answered ${answer##*$'\n'}" ;;
esac
