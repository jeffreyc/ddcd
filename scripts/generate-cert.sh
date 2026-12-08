#!/bin/sh
set -eu
umask 077

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
    printf 'Usage: %s RESERVED_IPV4 [NEW_TLS_DIRECTORY]\n' "$0" >&2
    exit 1
fi

ip=$1
destination=${2:-"$HOME/Library/Application Support/ddcd/tls"}
if ! printf '%s\n' "$ip" | /usr/bin/awk -F. '
    NR != 1 || NF != 4 { exit 1 }
    {
        for (i = 1; i <= 4; i++)
            if ($i !~ /^(0|[1-9][0-9]?[0-9]?)$/ || $i > 255)
                exit 1
    }
'; then
    printf 'Expected an IPv4 address.\n' >&2
    exit 1
fi

parent=$(dirname "$destination")
mkdir -p "$parent"
work=$(mktemp -d "$parent/.ddcd-tls.XXXXXX")
trap 'rm -rf "$work"' EXIT
cat > "$work/openssl.cnf" <<CONFIG
[req]
distinguished_name = subject
prompt = no
x509_extensions = server

[subject]
CN = $ip

[server]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,digitalSignature,keyEncipherment,keyCertSign
extendedKeyUsage = serverAuth
subjectAltName = IP:$ip
CONFIG

/usr/bin/openssl req -x509 -newkey rsa:2048 -nodes -sha256 -days 365 \
    -config "$work/openssl.cnf" \
    -keyout "$work/ddcd-key.pem" -out "$work/ddcd-cert.pem"

# mkdir fails if the destination already exists, preserving any existing key.
mkdir "$destination"
mv "$work/ddcd-key.pem" "$work/ddcd-cert.pem" "$destination/"
destination=$(cd "$destination" && pwd -P)
printf 'Public certificate: %s/ddcd-cert.pem\n' "$destination"
printf 'Private key: %s/ddcd-key.pem\n' "$destination"
