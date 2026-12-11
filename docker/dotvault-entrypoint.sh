#!/bin/sh
set -eu

if [ -n "${DOTVAULT_SERVER_EXTRA_CA_CERT:-}" ]; then
    if [ ! -r "${DOTVAULT_SERVER_EXTRA_CA_CERT}" ]; then
        echo "ERROR: DOTVAULT_SERVER_EXTRA_CA_CERT is set to '${DOTVAULT_SERVER_EXTRA_CA_CERT}' but the file is missing or unreadable." >&2
        exit 1
    fi
    cat /etc/ssl/certs/ca-certificates.crt "${DOTVAULT_SERVER_EXTRA_CA_CERT}" > /tmp/dotvault-ca-bundle.crt
    export SSL_CERT_FILE=/tmp/dotvault-ca-bundle.crt
fi

exec dotnet /app/DotVault.Server.dll "$@"
