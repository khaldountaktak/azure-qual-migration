#!/usr/bin/env bash
# Azure CLI launcher. Use a protected, dedicated CI job with its own CLI profile.
set -euo pipefail
umask 077
here="$(cd "$(dirname "$0")" && pwd)"
command -v python3 >/dev/null
if [[ "${1:-}" != "--help" && "${1:-}" != "-h" ]]; then
  : "${AZURE_TENANT_ID:?Set AZURE_TENANT_ID to the verified QUAL directory GUID}"
  : "${AZURE_CLIENT_ID:?Set AZURE_CLIENT_ID to the migration application GUID}"
  : "${AZURE_SP_OBJECT_ID:?Set AZURE_SP_OBJECT_ID to the enterprise application object GUID}"
  if [[ -n "${AZURE_CLIENT_CERTIFICATE_PATH:-}" ]]; then
    az login --service-principal -u "$AZURE_CLIENT_ID" --tenant "$AZURE_TENANT_ID" \
      --certificate "$AZURE_CLIENT_CERTIFICATE_PATH" --allow-no-subscriptions --output none
  fi
fi
exec python3 "$here/migrate.py" "$@"
