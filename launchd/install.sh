#!/bin/sh
set -eu
umask 077
project=$(cd "$(dirname "$0")/.." && pwd -P)
data="$HOME/Library/Application Support/ddcd"
agents="$HOME/Library/LaunchAgents"
agent="$agents/local.ddcd.plist"
binary="$data/ddcd"
ready="$data/.launchd-ready"
log="$HOME/Library/Logs/ddcd.log"
domain="gui/$(id -u)"
service="$domain/local.ddcd"
release="$project/target/release/ddcd"

test -x "$release" || {
    printf '%s\n' 'Build ddcd with cargo build --release first.' >&2
    exit 1
}
test -f "$data/ddcd.toml" || {
    printf 'Create and configure %s first.\n' "$data/ddcd.toml" >&2
    exit 1
}
# Keep the descriptor open through startup verification and any rollback.
exec 9>>"$HOME/Library/.ddcd-launchd.lock"
/usr/bin/lockf -s -t 0 9 || {
    printf '%s\n' 'Could not lock ddcd installation. Wait for any other install or uninstall to finish.' >&2
    exit 1
}

"$release" "$data/ddcd.toml" --check-config

mkdir -p "$agents" "$HOME/Library/Logs"
binary_stage=$(mktemp -d "$data/.ddcd-install.XXXXXX")
agent_stage=
old_loaded=false
replacing=false
bootstrap_attempted=false

wait_for_start() {
    for attempt in 1 2 3 4 5 6 7 8 9 10; do
        if [ -f "$ready" ] && IFS= read -r pid < "$ready"; then
            case "$pid" in
                ''|0*|*[!0-9]*) ;;
                *) if kill -0 "$pid" 2>/dev/null; then return 0; fi ;;
            esac
        fi
        sleep 1
    done
    return 1
}

restart_previous() {
    previous_ready=$(plutil -extract EnvironmentVariables.DDCD_READY_FILE raw \
        -o - "$agent" 2>/dev/null) || previous_ready=
    launchctl bootstrap "$domain" "$agent" || return 1
    if [ "$previous_ready" = "$ready" ]; then
        wait_for_start
    else
        printf '%s\n' 'Previous agent registered. This version has no startup signal.' >&2
    fi
}

restore_file() {
    if [ -f "$1" ]; then
        mv -f "$1" "$2"
    else
        rm -f "$2"
    fi
}

rollback() {
    if "$bootstrap_attempted" && launchctl print "$service" >/dev/null 2>&1; then
        launchctl bootout "$service" || return 1
    fi
    if "$replacing"; then
        restore_file "$binary_stage/previous" "$binary" || return 1
        restore_file "$agent_stage/previous" "$agent" || return 1
        rm -f "$ready" || return 1
    fi
    # bootout can unload the old job before failing or delivering a signal.
    if "$old_loaded" && ! launchctl print "$service" >/dev/null 2>&1; then
        rm -f "$ready" && restart_previous
    fi
}

cleanup() {
    status=$?
    trap - EXIT
    trap '' HUP INT TERM
    if [ "$status" -ne 0 ] && { "$old_loaded" || "$replacing"; }; then
        printf '%s\n' 'Install failed. Restoring the previous installation.' >&2
        if rollback; then
            printf '%s\n' 'Previous installation restored.' >&2
        else
            printf 'Rollback failed. Check %s and %s for recovery files.\n' "$binary_stage" "$agent_stage" >&2
            exit "$status"
        fi
    fi
    rm -rf "$binary_stage"
    if [ -n "$agent_stage" ]; then
        rm -rf "$agent_stage"
    fi
    exit "$status"
}
trap cleanup EXIT
trap 'exit 129' HUP
trap 'exit 130' INT
trap 'exit 143' TERM

agent_stage=$(mktemp -d "$agents/.ddcd-install.XXXXXX")
install -m 700 "$release" "$binary_stage/ddcd"
cp "$project/launchd/local.ddcd.plist" "$agent_stage/local.ddcd.plist"
# Some macOS versions insert at numeric array indices even with -replace.
plutil -replace ProgramArguments -array "$agent_stage/local.ddcd.plist"
plutil -insert ProgramArguments.0 -string "$binary" "$agent_stage/local.ddcd.plist"
plutil -insert ProgramArguments.1 -string "$data/ddcd.toml" "$agent_stage/local.ddcd.plist"
plutil -replace StandardErrorPath -string "$log" "$agent_stage/local.ddcd.plist"
plutil -replace EnvironmentVariables.DDCD_READY_FILE -string "$ready" "$agent_stage/local.ddcd.plist"
plutil -lint "$agent_stage/local.ddcd.plist"

if [ -e "$binary" ] || [ -L "$binary" ]; then
    cp -p "$binary" "$binary_stage/previous"
fi
if [ -e "$agent" ] || [ -L "$agent" ]; then
    cp -p "$agent" "$agent_stage/previous"
fi
if launchctl print "$service" >/dev/null 2>&1; then
    if [ ! -f "$binary_stage/previous" ] || [ ! -f "$agent_stage/previous" ]; then
        printf '%s\n' 'Cannot back up the currently loaded installation.' >&2
        exit 1
    fi
    old_loaded=true
    launchctl bootout "$service"
fi

replacing=true
rm -f "$ready"
mv -f "$binary_stage/ddcd" "$binary"
mv -f "$agent_stage/local.ddcd.plist" "$agent"
bootstrap_attempted=true
launchctl bootstrap "$domain" "$agent"
if ! wait_for_start; then
    printf 'ddcd did not signal startup. See %s.\n' "$log" >&2
    exit 1
fi
printf '%s\n' 'ddcd is running.'
