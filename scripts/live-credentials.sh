#!/usr/bin/env bash
# Fill in or update the live-test credentials in ONE file,
# ~/.config/credprox-live/live.env (mode 600), without typing secrets on a command
# line or seeing them on screen.
#
#   ./scripts/live-credentials.sh           walk every variable; Enter keeps the current value
#   ./scripts/live-credentials.sh status    names, set or unset, and the file mode; never values
#
# Secret prompts are hidden (read -s). The GitHub App private key is asked for as a
# PEM file path and stored as base64. The Google service-account key is asked for as
# the downloaded JSON key file path; only its private_key field is extracted and
# stored (base64) — the file's other fields are read by nothing and shown by nothing.
# TENANT_ID can be filled from your az sign-in.
# Values are written with bash builtins only, so they never appear in a process list.
# A typed value containing control characters (pasted escape sequences included) is
# refused whole — one pasted key once landed garbled, three copies deep, in the file.
# The script never echoes a value, only its name and verdict.
set -euo pipefail

dir="$HOME/.config/credprox-live"
file="$dir/live.env"
display="~/.config/credprox-live/live.env"

# name|vendor|kind   kind: plain (echoed input), secret (hidden), pem (file path),
#                    jsonkey (service-account JSON file path, private_key extracted), tenant
vars=(
    "TENANT_ID|graph, agenttokens, aca|tenant"
    "APP_ID|githubapp|plain"
    "INSTALLATION_ID|githubapp|plain"
    "PRIVATE_KEY_BASE64|githubapp|pem"
    "ANTHROPIC_API_KEY|aigateway|secret"
    "GOOGLE_SA_EMAIL|google|plain"
    "GOOGLE_SA_PRIVATE_KEY_BASE64|google|jsonkey"
    "GOOGLE_PROJECT_ID|google|plain"
    "OPENAI_API_KEY|openai|secret"
    "OPENAI_CHAT_MODEL|openai|plain"
)

declare -A val=()
order=()
load() {
    [ -f "$file" ] || return 0
    local line k
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in ''|'#'*) continue;; esac
        k="${line%%=*}"
        [ "$k" = "$line" ] && continue
        [ -n "${val[$k]+x}" ] || order+=("$k")
        val[$k]="${line#*=}"
    done < "$file"
}

save() {
    umask 077
    mkdir -p "$dir"
    local tmp k
    tmp="$(mktemp "$dir/.live.env.XXXXXX")"
    {
        printf '# CredProx live-test credentials. Mode 600. Edit with scripts/live-credentials.sh.\n'
        for k in "${order[@]}"; do
            printf '%s=%s\n' "$k" "${val[$k]}"
        done
    } > "$tmp"
    chmod 600 "$tmp"
    mv -f "$tmp" "$file"
}

set_val() { # name value
    [ -n "${val[$1]+x}" ] || order+=("$1")
    val[$1]="$2"
}
rejects_control() { # value -> true when it must be refused (any C0 control incl. ESC, plus DEL)
    [[ $1 == *[[:cntrl:]]* ]]
}

status() {
    if [ ! -f "$file" ]; then
        echo "$display does not exist yet; run ./scripts/live-credentials.sh"
        return 0
    fi
    echo "$display  mode $(stat -c '%a' "$file") (must be 600)"
    local spec name vendor
    for spec in "${vars[@]}"; do
        IFS='|' read -r name vendor _ <<< "$spec"
        if [ -n "${val[$name]:-}" ]; then
            if rejects_control "${val[$name]}"; then
                printf '  %-20s set*    (%s) the stored value contains' "$name" "$vendor"
                printf ' control characters; re-enter it\n'
            else
                printf '  %-20s set     (%s)\n' "$name" "$vendor"
            fi
        else
            printf '  %-20s unset   (%s)\n' "$name" "$vendor"
        fi
    done
}

load
if [ "${1:-}" = "status" ]; then
    status
    exit 0
fi
[ $# -eq 0 ] || { echo "usage: $0 [status]" >&2; exit 2; }

echo "Updating $display. Press Enter to keep a value as it is."
for spec in "${vars[@]}"; do
    IFS='|' read -r name vendor kind <<< "$spec"
    cur="unset"; [ -n "${val[$name]:-}" ] && cur="set"
    case "$kind" in
        plain)
            read -rp "$name ($vendor) [$cur]: " input
            if [ -n "$input" ] && rejects_control "$input"; then
                echo "  $name refused: the typed value contains control characters" \
                    "(pasted escape sequences?); $name left $cur"
            else
                [ -z "$input" ] || set_val "$name" "$input"
            fi
            ;;
        secret)
            read -rsp "$name ($vendor, hidden) [$cur]: " input; echo
            if [ -n "$input" ] && rejects_control "$input"; then
                echo "  $name refused: the typed value contains control characters" \
                    "(pasted escape sequences?); $name left $cur"
            else
                [ -z "$input" ] || set_val "$name" "$input"
            fi
            ;;
        pem)
            read -rp "$name ($vendor): path to the private-key .pem [$cur]: " input
            if [ -n "$input" ]; then
                input="${input/#\~/$HOME}"
                if [ -r "$input" ] && grep -q -- '-----BEGIN' "$input"; then
                    set_val "$name" "$(base64 -w0 "$input")"
                else
                    echo "  not a readable PEM file; $name left $cur"
                fi
            fi
            ;;
        jsonkey)
            read -rp "$name ($vendor): path to the service-account JSON key file [$cur]: " input
            if [ -n "$input" ]; then
                input="${input/#\~/$HOME}"
                # Only the private_key field leaves the file, and it never reaches
                # a process list or the screen: python prints it to this capture
                # alone, and it is stored base64 like the pem rows.
                extracted="$(python3 -I -c 'import json,sys
try:
    print(json.load(open(sys.argv[1], encoding="utf-8"))["private_key"])
except Exception:
    pass' "$input" 2>/dev/null || true)"
                if [ -n "$extracted" ] && printf '%s' "$extracted" | grep -q -- '-----BEGIN'; then
                    set_val "$name" "$(printf '%s\n' "$extracted" | base64 -w0)"
                else
                    echo "  not a readable service-account JSON key with a private_key;" \
                        "$name left $cur"
                fi
                unset extracted
            fi
            ;;
        tenant)
            read -rp "$name ($vendor): Enter keeps, 'az' reads it from your az sign-in, or paste it [$cur]: " input
            if [ "$input" = "az" ]; then
                t="$(az account show --query homeTenantId -o tsv 2>/dev/null || true)"
                if [ -n "$t" ]; then set_val "$name" "$t"; else echo "  az is not signed in; $name left $cur"; fi
            elif [ -n "$input" ]; then
                if rejects_control "$input"; then
                    echo "  $name refused: the typed value contains control characters" \
                        "(pasted escape sequences?); $name left $cur"
                else
                    set_val "$name" "$input"
                fi
            fi
            ;;
    esac
done
unset input t
save
echo
status
