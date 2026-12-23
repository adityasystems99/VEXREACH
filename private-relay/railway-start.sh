#!/bin/sh
# Single-container Railway demonstration of the three-hop relay.
#
# DEMO ONLY. Every component listens on loopback inside this one container and the exit relay
# may only connect to the loopback demo destination (127.0.0.1:9000). Do not publish the relay
# ports (no public domain, no TCP proxy) and do not reuse this configuration for real traffic.
#
# Fresh keys are generated at every start into a private temporary directory, are never written
# into the image or the repository, and are deleted again on shutdown.
#
# Startup order: relay-keygen -> demo-dest -> relay-exit -> relay-middle -> relay-entry
#                -> one relay-client request through the whole path -> supervise until stopped.
set -eu
umask 077

BIN=/usr/local/bin
CFG_DIR="${RELAY_CFG_DIR:-/cfg}"
LOG_LEVEL="${RELAY_LOG_LEVEL:-info}"

DEST_ADDR=127.0.0.1:9000
ENTRY_ADDR=127.0.0.1:9101
MIDDLE_ADDR=127.0.0.1:9102
EXIT_ADDR=127.0.0.1:9103

PIDS=""
RUN_DIR=""
STOPPING=0

log() {
    printf '[railway-start] %s\n' "$*"
}

# Stop children in reverse start order (entry first, destination last), escalate to SIGKILL after
# ~8s, then remove the generated key material. Safe to call more than once.
stop_all() {
    if [ "$STOPPING" -eq 1 ]; then
        return 0
    fi
    STOPPING=1
    trap '' INT TERM
    log "stopping child processes"

    rev=""
    for pid in $PIDS; do
        rev="$pid $rev"
    done
    for pid in $rev; do
        kill -TERM "$pid" 2>/dev/null || true
    done

    i=0
    while [ "$i" -lt 80 ]; do
        alive=0
        for pid in $rev; do
            if kill -0 "$pid" 2>/dev/null; then
                alive=1
            fi
        done
        if [ "$alive" -eq 0 ]; then
            break
        fi
        i=$((i + 1))
        sleep 0.1
    done
    for pid in $rev; do
        kill -KILL "$pid" 2>/dev/null || true
    done

    if [ -n "$RUN_DIR" ]; then
        rm -rf "$RUN_DIR"
    fi
    log "stopped"
}

fail() {
    log "ERROR: $*"
    stop_all
    exit 1
}

on_signal() {
    log "termination signal received"
    stop_all
    exit 0
}
trap on_signal INT TERM

# start_bg <name> <command...>: run in the background and remember the PID.
start_bg() {
    name="$1"
    shift
    "$@" &
    PIDS="$PIDS $!"
    LAST_PID=$!
    log "started $name (pid $LAST_PID)"
}

# wait_for_port <name> <addr> <pid>: poll with the same TCP probe the compose health checks use.
wait_for_port() {
    n=0
    while ! "$BIN/relay-client" --probe "$2" >/dev/null 2>&1; do
        if ! kill -0 "$3" 2>/dev/null; then
            fail "$1 exited before listening on $2"
        fi
        n=$((n + 1))
        if [ "$n" -ge 100 ]; then
            fail "timed out waiting for $1 on $2"
        fi
        sleep 0.1
    done
    log "$1 listening on $2"
}

mkdir -p "$CFG_DIR"
RUN_DIR="$(mktemp -d "$CFG_DIR/run.XXXXXX")"

log "generating fresh relay identities and configs"
"$BIN/relay-keygen" \
    --out-dir "$RUN_DIR" \
    --split-dirs \
    --entry-addr "$ENTRY_ADDR" \
    --middle-addr "$MIDDLE_ADDR" \
    --exit-addr "$EXIT_ADDR" \
    --allow-target "$DEST_ADDR" \
    --dest-timeout-ms 3000 \
    || fail "relay-keygen failed"

start_bg demo-dest "$BIN/demo-dest" --listen "$DEST_ADDR"
wait_for_port demo-dest "$DEST_ADDR" "$LAST_PID"

start_bg relay-exit "$BIN/relay-exit" --config "$RUN_DIR/exit/exit.toml" --log-level "$LOG_LEVEL"
wait_for_port relay-exit "$EXIT_ADDR" "$LAST_PID"

start_bg relay-middle "$BIN/relay-middle" --config "$RUN_DIR/middle/middle.toml" --log-level "$LOG_LEVEL"
wait_for_port relay-middle "$MIDDLE_ADDR" "$LAST_PID"

start_bg relay-entry "$BIN/relay-entry" --config "$RUN_DIR/entry/entry.toml" --log-level "$LOG_LEVEL"
wait_for_port relay-entry "$ENTRY_ADDR" "$LAST_PID"

log "sending one request through client -> entry -> middle -> exit -> destination"
"$BIN/relay-client" \
    --config "$RUN_DIR/client/client.toml" \
    --url "http://$DEST_ADDR/health" \
    --log-level "$LOG_LEVEL" \
    || fail "relay-client request through the relay path failed"
log "relay path verified; supervising (loopback only, no public ports)"

# Supervise. `sleep & wait $!` lets a SIGTERM from Railway interrupt the wait immediately.
# If any relay process dies, exit non-zero so Railway restarts the whole demonstration.
while :; do
    for pid in $PIDS; do
        if ! kill -0 "$pid" 2>/dev/null; then
            fail "a relay process (pid $pid) exited unexpectedly"
        fi
    done
    sleep 1 &
    wait $!
done
