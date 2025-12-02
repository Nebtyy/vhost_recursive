#!/bin/bash
set -euo pipefail
IFS=$'
	'

# ./vhost_recursive.sh -ctf 94.237.48.51 domain.ctf:55719
# ./vhost_recursive.sh domain.com


WORDLIST_DEFAULT="/home/kali/Desktop/Document/ffuz_txt/subdomains-top1million-110000.txt"
SAMPLE_SIZE=10
THREADS=40

# --- Parse optional -ctf flag ---
CTF_MODE=0
CTF_IP=""
if [ "${1:-}" == "-ctf" ]; then
    if [ -z "${2:-}" ]; then
        echo "[!] -ctf requires an IP argument"
        exit 1
    fi
    CTF_MODE=1
    CTF_IP="$2"
    shift 2
fi

if [ -z "${1:-}" ]; then
    echo "Usage: $0 [-ctf <IP>] <target[:port] or domain> [wordlist] [max_depth]"
    exit 1
fi

TARGET="$1"
WORDLIST="${2:-$WORDLIST_DEFAULT}"
MAX_DEPTH="${3:-2}"

# split host and port
HOST_ONLY="$TARGET"
PORT="80"
if [[ "$TARGET" =~ :[0-9]+$ ]]; then
    HOST_ONLY="${TARGET%:*}"
    PORT="${TARGET##*:}"
fi

# Validate CTF IP if required
if [ "$CTF_MODE" -eq 1 ]; then
    if ! [[ "$CTF_IP" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
        echo "[!] Provided CTF IP looks invalid: $CTF_IP"
        exit 1
    fi
fi

# prerequisites
command -v ffuf >/dev/null 2>&1 || { echo "[!] ffuf not found in PATH"; exit 1; }
command -v jq >/dev/null 2>&1 || { echo "[!] jq not found in PATH"; exit 1; }

TMP_DISCOVERED=$(mktemp)
trap 'rm -f "$TMP_DISCOVERED"' EXIT

add_discovered() {
    local h="$1"
    if [ -z "$h" ]; then return; fi
    grep -Fxq "$h" "$TMP_DISCOVERED" 2>/dev/null || echo "$h" >> "$TMP_DISCOVERED"
}

append_to_etc_hosts() {
    local host_entry="$1"
    if [[ "$host_entry" =~ :[0-9]+$ ]]; then
        host_entry="${host_entry%:*}"
    fi

    # check if exists
    if sudo awk -v h="$host_entry" 'BEGIN{found=0} {for(i=2;i<=NF;i++) if($i==h) found=1} END{exit !found}' /etc/hosts >/dev/null 2>&1; then
        echo "[~] /etc/hosts already contains entry for $host_entry — skipping"
        return 0
    fi

    sudo sh -c "printf '%s	%s
' '$CTF_IP' '$host_entry' >> /etc/hosts"
    if [ $? -eq 0 ]; then
        echo "[+] /etc/hosts: added $CTF_IP $host_entry"
    else
        echo "[!] Failed to add $host_entry to /etc/hosts"
    fi
}

fuzz_vhost() {
    local host="$1"
    local depth="$2"

    if [ "$depth" -gt "$MAX_DEPTH" ]; then
        return
    fi

    echo "[*] Fuzzing VHOST on $host (depth $depth)..."

    local TEMP_OUTPUT
    TEMP_OUTPUT=$(mktemp)
    trap 'rm -f "$TEMP_OUTPUT"' RETURN

    # Stage 1 — sample to detect baseline
    local SAMPLE_FILE
    SAMPLE_FILE=$(mktemp)
    shuf -n "$SAMPLE_SIZE" "$WORDLIST" > "$SAMPLE_FILE" || { echo "[!] Failed to create sample (check wordlist)"; rm -f "$SAMPLE_FILE"; return; }

    ffuf -w "$SAMPLE_FILE" \
         -u "http://$host:$PORT/" \
         -H "Host: FUZZ.$host" \
         -mc 200,302 \
         -fs 0 \
         -t 5 -s \
         -o "$TEMP_OUTPUT" -of json >/dev/null 2>&1 || true

    BASELINE_SIZE=$(jq -r 'if (.results|length)==0 then "0" else ([.results[].length] | group_by(.) | map({len: .[0], count: length}) | max_by(.count).len) end' "$TEMP_OUTPUT" 2>/dev/null || echo 0)
    echo "[+] Detected baseline size (from $SAMPLE_SIZE samples): $BASELINE_SIZE"

    rm -f "$SAMPLE_FILE"

    # Stage 2 — full run filtered by baseline
    echo "[~] Running full ffuf against host (this may be noisy)"
    FULL_OUTPUT=$(mktemp)
    ffuf -w "$WORDLIST" \
         -u "http://$host:$PORT/" \
         -H "Host: FUZZ.$host" \
         -mc 200,302 \
         -fs "$BASELINE_SIZE" \
         -t "$THREADS" -s \
         -o "$FULL_OUTPUT" -of json >/dev/null 2>&1 || true

    FOUND_TOKENS=$(jq -r --arg bs "$BASELINE_SIZE" '.results[] | select(.length != ($bs|tonumber)) | .input.FUZZ' "$FULL_OUTPUT" 2>/dev/null | sort -u || true)

    # add current host to discovered
    add_discovered "$host"

    if [ -z "$FOUND_TOKENS" ]; then
        echo "[~] No interesting tokens found on $host — not recursing further from here."
        rm -f "$TEMP_OUTPUT" "$FULL_OUTPUT"
        trap - RETURN
        return
    fi

    while IFS= read -r token; do
        [ -z "$token" ] && continue
        if ! [[ "$token" =~ ^[A-Za-z0-9-]+$ ]]; then
            echo "[!] Skipping suspicious token: $token"
            continue
        fi
        NEW_HOST="$token.$host"
        if [ ${#NEW_HOST} -gt 250 ]; then
            echo "[!] Skipping too long hostname: $NEW_HOST"
            continue
        fi

        echo "[+] Candidate: $NEW_HOST"
        add_discovered "$NEW_HOST"

        if [ "$CTF_MODE" -eq 1 ]; then
            append_to_etc_hosts "$NEW_HOST"
        fi

        # Immediately recurse — fuzz_vhost will print its own baseline
        fuzz_vhost "$NEW_HOST" $((depth+1))
    done <<< "$FOUND_TOKENS"

    rm -f "$TEMP_OUTPUT" "$FULL_OUTPUT"
    trap - RETURN
}

# Run
if [ "$CTF_MODE" -eq 1 ]; then
    echo "[~] CTF mode enabled — ensuring initial host is present in /etc/hosts"
    add_discovered "$HOST_ONLY"
    append_to_etc_hosts "$HOST_ONLY"
fi

fuzz_vhost "$HOST_ONLY" 0

# Final
echo
echo "======================================"
echo " Discovered VHOSTs (unique)"
echo "======================================"
sort -u "$TMP_DISCOVERED" || true
echo "======================================"

exit 0
