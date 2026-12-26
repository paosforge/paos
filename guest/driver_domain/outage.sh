#!/bin/busybox sh
# Fixed owner-domain Ethernet outage. No network response is a timer input.
set -eu
B=/bin/busybox
[ "$#" -eq 3 ] || exit 1
ACTION=$1 WANT_START=$2 WANT_NONCE=$3
. /sbin/paos-driver-identity
nd_admission "$($B cat /proc/cmdline)" || exit 1
nd_wifi_mode "$($B cat /proc/cmdline)" || exit 1
[ "$WIFI" -eq 0 ] && [ "$START" = "$WANT_START" ] && [ "$NONCE" = "$WANT_NONCE" ] || exit 1
nd_interfaces '' "$BDF" || exit 1
PATH_PHY=$($B readlink -f "/sys/class/net/$PHY/device")
INDEX=$($B cat "/sys/class/net/$PHY/ifindex")
case "$INDEX" in ''|*[!0-9]*|0) exit 1 ;; esac
STATE=/run/paos-netmon-outage
now() {
    read -r up unused < /proc/uptime
    sec=${up%.*}; frac=${up#*.}00; frac=${frac%${frac#??}}
    NOW=$((sec * 1000 + (1$frac - 100) * 10))
}
bound() {
    [ "$($B cat "/sys/class/net/$PHY/ifindex")" = "$INDEX" ] &&
    [ "$($B readlink -f "/sys/class/net/$PHY/device")" = "$PATH_PHY" ] &&
    [ "$PATH_PHY" = "$($B readlink -f "/sys/bus/pci/devices/$BDF")" ]
}
observe() {
    bound || return 1
    now
    flags=$($B cat "/sys/class/net/$PHY/flags" 2>/dev/null) || flags=0
    admin=$((flags & 1))
    carrier=$($B cat "/sys/class/net/$PHY/carrier" 2>/dev/null) || carrier=2
    case "$carrier" in 0|1) ;; *) carrier=2 ;; esac
    op=$($B cat "/sys/class/net/$PHY/operstate" 2>/dev/null) || op=unknown
    # Numeric closed wire vocabulary, preserving actual unknown values.
    case "$op" in down) oper=0 ;; up) oper=1 ;; *) oper=2 ;; esac
    [ ! -f "$STATE/restored" ] || RESTORED=1
    armed=0; [ ! -f "$STATE/watchdog_ready" ] || armed=1
    line="PAOS_NMO1 $NONCE $START $INDEX $NOW $admin $carrier $oper $RESTORED $armed"
    printf '%s\n' "$line" >> "$STATE/observations"
    printf '%s\n' "$line" > /dev/hvc0
}
restore() {
    bound || return 1
    # Original PHY was up. Never alter RELAY, bridge, addresses or ownership.
    $B ip link set dev "$PHY" up || return 1
    flags=$($B cat "/sys/class/net/$PHY/flags")
    [ "$((flags & 1))" -eq 1 ] || return 1
    printf 'verified_admin_up\n' > "$STATE/restored"
    RESTORED=1
    observe
}
# Only the timer writes the NIC. A request cannot acknowledge restoration
# while that same timer still owns a pending down system call.
request_restore() {
    printf 'requested\n' > "$STATE/restore_requested"
    now; wait_due=$((NOW + 3000))
    while [ ! -f "$STATE/restored" ]; do
        now
        [ "$NOW" -lt "$wait_due" ] || return 1
        $B sleep 0.1
    done
    RESTORED=1
    observe
}
# A fallback invocation must bind to the original immutable episode identity.
if [ "$ACTION" = restore ]; then
    [ -d "$STATE" ] && [ "$($B cat "$STATE/binding")" = "$START $NONCE $INDEX $PATH_PHY" ] || exit 1
    RESTORED=0; request_restore; exit
fi
[ "$ACTION" = run ] || exit 1
# mkdir is a one-shot interprocess claim. Duplicate deliveries cannot rearm.
$B mkdir "$STATE" 2>/dev/null || exit 1
printf '%s\n' "$START $NONCE $INDEX $PATH_PHY" > "$STATE/binding"
bound || exit 1
flags=$($B cat "/sys/class/net/$PHY/flags")
[ "$((flags & 1))" -eq 1 ] || exit 1
RESTORED=0
observe
now; DUE=$((NOW + 25000))
printf '%s\n' "$DUE" > "$STATE/due_ms"
# The independent timer owns BOTH down and restore. A delayed observer can
# never perform a late down after restoration. The fixed deadline and writes
# survive the initiating observer dying, even with SIGKILL.
(
    trap '' HUP
    printf 'armed\n' > "$STATE/watchdog_ready"
    now
    if [ "$NOW" -lt "$DUE" ] && [ ! -f "$STATE/restore_requested" ]; then
        bound && $B ip link set dev "$PHY" down || { restore || :; exit 1; }
    fi
    while :; do
        now
        [ "$NOW" -lt "$DUE" ] && [ ! -f "$STATE/restore_requested" ] || break
        $B sleep 0.1
    done
    # Bounded retries preserve debt in the log on failure.
    attempt=0
    while [ "$attempt" -lt 3 ]; do
        if restore; then
            # Keep actual post-restoration observations even if the observer
            # has died. Observation failure cannot undo the completed up write.
            n=0
            while [ "$n" -lt 6 ]; do
                $B sleep 0.5; observe || :; n=$((n + 1))
            done
            exit 0
        fi
        attempt=$((attempt + 1)); $B sleep 1
    done
    printf 'restore_failed\n' >> "$STATE/observations"
) < /dev/null > /dev/null 2>&1 &
watchdog=$!
# The observer never writes down, regardless of acknowledgement delay.
ready=0
while [ ! -f "$STATE/watchdog_ready" ] && [ "$ready" -lt 100 ]; do
    $B kill -0 "$watchdog" || exit 1
    ready=$((ready + 1)); $B sleep 0.01
done
[ -f "$STATE/watchdog_ready" ] || exit 1
trap 'request_restore || :; exit 1' HUP INT TERM
# The timer never waits for this observer or any host output.
while :; do
    observe
    now
    [ "$NOW" -lt "$((DUE + 4000))" ] || break
    $B sleep 0.5
    # Observe restoration; do not infer it from the command or watchdog PID.
    [ ! -f "$STATE/restored" ] || RESTORED=1
done
