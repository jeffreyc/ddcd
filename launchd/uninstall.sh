#!/bin/sh
set -eu
umask 077
# Use the same lock as install.sh before changing the LaunchAgent.
exec 9>>"$HOME/Library/.ddcd-launchd.lock"
/usr/bin/lockf -s -t 0 9 || {
    printf '%s\n' 'Could not lock ddcd installation. Wait for any other install or uninstall to finish.' >&2
    exit 1
}
domain="gui/$(id -u)"
if launchctl print "$domain/local.ddcd" >/dev/null 2>&1; then
    launchctl bootout "$domain/local.ddcd"
fi
rm -f "$HOME/Library/LaunchAgents/local.ddcd.plist"
