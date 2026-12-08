# ddcd

ddcd is a daemon that accepts HTTP requests and invoke DDC ([Display Data
Channel](https://en.wikipedia.org/wiki/Display_Data_Channel)) commands.

DDC allows you to control your monitor from your computer. Unfortunately, some
multiport adapters don't transmit DDC commands. For multi-computer setups,
where one is able to transmit commands while the other is not, this lets you
use HTTP to tell the computer that can to send commands on behalf of the
computer that cannot.

## Prerequisites

This daemon has been tested on Apple Silicon running macOS 27.

For DDC commands, [install m1ddc](https://github.com/waydabber/m1ddc#installation).

- To use another command, set the route’s `executable` to its absolute path
  and `args` to its list of fixed arguments. ddcd runs the program directly
  and treats exit code zero as success. Keep wrapper commands in the
  foreground. On timeout or cancellation, ddcd stops processes in the
  command's process group.

## Build

1. Install the Xcode Command Line Tools and a Rust toolchain with Cargo.
2. Run `cargo build --release --locked`.

This will create a binary in `target/release/ddcd`.

## Test

1. Run `cargo test --locked` for the daemon tests.
2. Run `./tests/install.sh` for the installer smoke test. The installer test
   uses a temporary home directory and simulated `launchctl`.
3. Run `cargo audit` with [cargo-audit](https://rustsec.org/#tooling)
   installed to check the locked dependencies against RustSec advisories.

## Configure

1. `mkdir -p -m 700 $HOME/Library/Application\ Support/ddcd`.
2. `(umask 077; set -C; cat ddcd.toml.example > $HOME/Library/Application\ Support/ddcd/ddcd.toml)`.
3. Look up your current IP with `ipconfig getifaddr en0`.
4. Generate certificates by running `./scripts/generate-cert.sh 192.168.1.20`
   (substitute your current IP). Note the "Public certificate" and
   "Private key" output for later. **This certificate is valid for 365 days**.
5. Edit `$HOME/Library/Application Support/ddcd/ddcd.toml` as follows
    1. Set `display_uuid` to the display id returned by `m1ddc display list`.
    2. Set `bind_ip` to your current IP.
    3. Set `token` to the output from `openssl rand -hex 32`.
    4. Set `tls_cert` and `tls_key` to the "Public certificate" and
       "Private key" values from earlier. These must be absolute paths.
    5. Update `args` with the same display UUID.
6. Copy "Public certificate" to the client machine. It can be used with
   `curl --cacert` without needing to modify the client's Keychain.

### Multiple commands

ddcd supports invoking multiple commands via multiple routes; e.g.,

```toml
[[routes]]
path = "/switch-to-usb-c"
executable = "/opt/homebrew/bin/m1ddc"
args = ["display", "YOUR_DISPLAY_ID", "set", "input", "27"]

[[routes]]
path = "/switch-to-display-port"
executable = "/opt/homebrew/bin/m1ddc"
args = ["display", "YOUR_DISPLAY_ID", "set", "input", "15"]
```

Each `path` entry must be unique. Append additional routes to the end of the file.

## Check and install

```sh
target/release/ddcd "$HOME/Library/Application Support/ddcd/ddcd.toml" --check-config
target/release/ddcd "$HOME/Library/Application Support/ddcd/ddcd.toml" --check-display
./launchd/install.sh
```

Restart after editing configuration or replacing certificate files with
`launchctl kickstart -k "gui/$(id -u)/local.ddcd"`. Use
`./launchd/uninstall.sh` to stop and remove the LaunchAgent. It preserves the
binary, configuration, and logs.

## Keyboard shortcut

On the client Mac, save the token in Login Keychain as a generic password with
service `local.ddcd` and your username as the account. Use this shell script
from your shortcut runner.

```sh
#!/bin/sh
set -eu
token=$(/usr/bin/security find-generic-password -s local.ddcd -a "$USER" -w)
printf 'Authorization: Bearer %s\n' "$token" |
    /usr/bin/curl -q --noproxy "*" --fail --silent --show-error --max-time 10 \
        --header @- --request POST \
        --cacert "$HOME/Library/Application Support/ddcd/ddcd-cert.pem" \
        'https://192.168.1.20:8443/switch-to-usb-c'
```

Use the IP in the certificate and the port and route from your configuration.
Success returns HTTP 204.

## Network behavior

ddcd asks `display_probe_executable` to run `display list detailed`. It opens
the listener when the configured display’s System UUID appears and the
configured interface has `bind_ip`. It rechecks roughly every two seconds and
before each authenticated command. A missing display, failed probe, or IP
mismatch closes the listener and cancels open connections.

## Pause for travel

Disable the agent so it stays off across logouts and reboots, then unload it
if it is running.

```sh
service="gui/$(id -u)/local.ddcd"
launchctl disable "$service" &&
    if launchctl print "$service" >/dev/null 2>&1; then
        launchctl bootout "$service"
    fi
```

When you return, enable the agent and load the existing plist.

```sh
domain="gui/$(id -u)"
launchctl enable "$domain/local.ddcd" &&
    if ! launchctl print "$domain/local.ddcd" >/dev/null 2>&1; then
        launchctl bootstrap "$domain" "$HOME/Library/LaunchAgents/local.ddcd.plist"
    fi
```

## License

ddcd is dual-licensed under the [Apache License, v2.0](LICENSE-APACHE.md)
or the [MIT License](LICENSE-MIT.md).
