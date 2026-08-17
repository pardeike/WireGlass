#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_dir/.." && pwd)"

"$script_dir/check-secrets.sh"
swift test --package-path "$repository_root"
(
    cd "$repository_root/TransportCore"
    go test ./...
)
