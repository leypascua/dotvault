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

if [ -z "${DOTVAULT_SERVER_KMS_MASTER_KEY:-}" ] \
    && [ -z "${DOTVAULT_SERVER_KMS_MASTER_KEY_FILE:-}" ] \
    && [ -n "${DOTVAULT_SERVER_KMS_PATH:-}" ] \
    && [ -r "${DOTVAULT_SERVER_KMS_PATH}/master.key" ]; then
    export DOTVAULT_SERVER_KMS_MASTER_KEY_FILE="${DOTVAULT_SERVER_KMS_PATH}/master.key"
fi

exec dotnet /app/DotVault.Server.dll "$@"
