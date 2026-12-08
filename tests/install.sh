#!/bin/sh
# Exercise the installer without loading an agent or writing to the real HOME.
set -eu
umask 077
source_dir=$(cd "$(dirname "$0")/.." && pwd -P)
work=$(mktemp -d "${TMPDIR:-/tmp}/ddcd-install-test.XXXXXX")
paused_install=
cleanup() {
    if [ -n "$paused_install" ]; then
        touch "$work/resume"
        wait "$paused_install" || :
    fi
    rm -rf "$work"
}
trap cleanup EXIT
project="$work/project"
export HOME="$work/home"
export DDCD_TEST_STATE="$work/loaded" DDCD_TEST_EVENTS="$work/events" DDCD_TEST_PID=$$
data="$HOME/Library/Application Support/ddcd"
binary="$data/ddcd"
ready="$data/.launchd-ready"
agent="$HOME/Library/LaunchAgents/local.ddcd.plist"
release="$project/target/release/ddcd"
mkdir -p "$data" "$project/target/release" "$work/bin"
cp -R "$source_dir/launchd" "$project/launchd"
printf '%s\n' 'user-managed configuration' > "$data/ddcd.toml"

cat > "$work/bin/sleep" <<'MOCK'
#!/bin/sh
exit 0
MOCK

cat > "$work/bin/launchctl" <<'MOCK'
#!/bin/sh
set -eu
case "$1" in
    print)
        if [ "${DDCD_TEST_PAUSE:-0}" = 1 ] && [ ! -e "$DDCD_TEST_PAUSED" ]; then
            touch "$DDCD_TEST_PAUSED"
            while [ ! -e "$DDCD_TEST_RESUME" ]; do /bin/sleep 0.05; done
        fi
        test -f "$DDCD_TEST_STATE"
        printf '%s\n' 'deliberately different launchctl output'
        ;;
    bootout)
        if [ "${DDCD_TEST_INTERRUPT:-}" = before ]; then
            kill -TERM "$PPID"
            exit 0
        fi
        rm "$DDCD_TEST_STATE"
        printf '%s\n' bootout >> "$DDCD_TEST_EVENTS"
        if [ "${DDCD_TEST_INTERRUPT:-}" = after ]; then
            kill -TERM "$PPID"
        fi
        ;;
    bootstrap)
        test "$(plutil -extract ProgramArguments raw -expect array -o - "$3")" = 2
        config=$(plutil -extract ProgramArguments.1 raw -o - "$3")
        test "$config" = "$HOME/Library/Application Support/ddcd/ddcd.toml"
        target=$(plutil -extract ProgramArguments.0 raw -o - "$3")
        ready=$(plutil -extract EnvironmentVariables.DDCD_READY_FILE raw -o - "$3" 2>/dev/null) || ready=
        touch "$DDCD_TEST_STATE"
        printf '%s\n' bootstrap >> "$DDCD_TEST_EVENTS"
        if [ -n "$ready" ] && grep -q '^# signals startup$' "$target"; then
            printf '%s\n' "$DDCD_TEST_PID" > "$ready"
        fi
        ;;
    *) exit 1 ;;
esac
MOCK
chmod 700 "$work/bin/"*
export PATH="$work/bin:/usr/bin:/bin"

write_release() {
    printf '#!/bin/sh\n# %s\nexit %s\n' "$1" "$2" > "$release"
    chmod 700 "$release"
}

install_fails() {
    if "$project/launchd/install.sh" > "$work/output" 2>&1; then
        printf '%s\n' 'Expected installation to fail' >&2
        exit 1
    fi
}

write_release 'no startup signal' 0
install_fails
test ! -e "$binary"
test ! -e "$agent"
test ! -e "$DDCD_TEST_STATE"

write_release 'signals startup' 0
"$project/launchd/install.sh" > "$work/output" 2>&1
test -f "$DDCD_TEST_STATE"
cp "$binary" "$work/old-binary"
cp "$agent" "$work/old-plist"

: > "$DDCD_TEST_EVENTS"
write_release 'invalid config' 1
install_fails
test ! -s "$DDCD_TEST_EVENTS"
cmp "$binary" "$work/old-binary"

write_release 'no startup signal' 0
install_fails
grep -q 'did not signal startup' "$work/output"
grep -q 'Previous installation restored' "$work/output"
test -f "$DDCD_TEST_STATE"
test "$(cat "$ready")" = "$DDCD_TEST_PID"
cmp "$binary" "$work/old-binary"
cmp "$agent" "$work/old-plist"
printf '%s\n' bootout bootstrap bootout bootstrap > "$work/expected-events"
cmp "$DDCD_TEST_EVENTS" "$work/expected-events"

# Interrupt bootout before and after the old service is unloaded.
write_release 'interrupted upgrade' 0
for phase in before after; do
    : > "$DDCD_TEST_EVENTS"
    status=0
    DDCD_TEST_INTERRUPT="$phase" "$project/launchd/install.sh" > "$work/output" 2>&1 ||
        status=$?
    test "$status" = 143
    grep -q 'Previous installation restored' "$work/output"
    test -f "$DDCD_TEST_STATE"
    test "$(cat "$ready")" = "$DDCD_TEST_PID"
    cmp "$binary" "$work/old-binary"
    cmp "$agent" "$work/old-plist"
    if [ "$phase" = after ]; then
        printf '%s\n' bootout bootstrap > "$work/expected-events"
        cmp "$DDCD_TEST_EVENTS" "$work/expected-events"
    else
        test ! -s "$DDCD_TEST_EVENTS"
    fi
done

write_release 'no startup signal' 0
plutil -remove EnvironmentVariables "$agent"
cmp "$binary" "$work/old-binary"
install_fails
grep -q 'Previous agent registered. This version has no startup signal.' "$work/output"
test -f "$DDCD_TEST_STATE"
test ! -e "$ready"
test "$(cat "$data/ddcd.toml")" = 'user-managed configuration'
# Pause an install after it takes backups and verify that no competing
# operation can reach launchctl until it completes.
export DDCD_TEST_PAUSED="$work/paused" DDCD_TEST_RESUME="$work/resume"
: > "$DDCD_TEST_EVENTS"
write_release 'signals startup' 0
DDCD_TEST_PAUSE=1 "$project/launchd/install.sh" > "$work/paused-output" 2>&1 &
paused_install=$!
for attempt in 1 2 3 4 5 6 7 8 9 10; do
    [ ! -e "$DDCD_TEST_PAUSED" ] || break
    /bin/sleep 0.2
done
if [ ! -e "$DDCD_TEST_PAUSED" ]; then
    printf '%s\n' 'The first installer did not reach the pause point.' >&2
    cat "$work/paused-output" >&2
    exit 1
fi

install_fails
grep -q 'Could not lock ddcd installation' "$work/output"
if "$project/launchd/uninstall.sh" > "$work/output" 2>&1; then
    printf '%s\n' 'Expected uninstall to fail while another install is active.' >&2
    exit 1
fi
grep -q 'Could not lock ddcd installation' "$work/output"
test ! -s "$DDCD_TEST_EVENTS"
cmp "$binary" "$work/old-binary"
touch "$DDCD_TEST_RESUME"
wait "$paused_install"
paused_install=
test -f "$DDCD_TEST_STATE"
test -f "$ready"

printf '%s\n' 'Installer smoke tests passed.'
