#!/bin/busybox sh
# Second stage of the full driver root (local CLIs, firmware no network module
# declares). Runs only after PAOS_ND_READY, in the background, never on hvc0.
# Every part is checked against the pinned sums before any part is unpacked,
# so a wrong or damaged part installs nothing. /run/paos-stage2 holds one
# line: 'running', then 'ok <sums sha256>' or 'failed <reason>'. The local CLI
# launcher refuses on anything but ok. /run/paos-stage2.time holds this
# script's own uptime at start and at its result (start is ND_READY plus the
# fork), written before the result line.
set -u
set -o pipefail
B=/bin/busybox
SUMS=etc/paos/stage2.sha256
STATUS=/run/paos-stage2
T0=unknown
read -r T0 _ < /proc/uptime || :
# Beside the T5-2 cells timed after D1: lowest CPU priority, inherited by
# every child below. A refused renice does not stop the stage.
$B renice -n 19 -p $$ > /dev/null 2>&1 || :
state() { printf '%s\n' "$1" > "$STATUS.tmp" && $B mv -f "$STATUS.tmp" "$STATUS"; }
result() {
    T1=unknown; read -r T1 _ < /proc/uptime || :
    printf '%s %s\n' "$T0" "$T1" > "$STATUS.time"
    state "$1"; exit 0
}
state running
cd / || result 'failed root'
[ -f "$SUMS" ] || result 'failed sums_absent'
$B sha256sum -c -s "$SUMS" || result 'failed sha256'
while read -r sum part; do
    $B unxz -c "$part" | $B cpio -idmu 2>/dev/null || result 'failed unpack'
    $B rm -f "$part" || result 'failed remove'
done < "$SUMS"
$B rmdir etc/paos/stage2 2>/dev/null || :
SUM=$($B sha256sum "$SUMS") || result 'failed sums_read'
result "ok ${SUM%% *}"
