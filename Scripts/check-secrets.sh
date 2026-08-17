#!/usr/bin/env bash
set -euo pipefail

script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
repository_root="$(cd "$script_dir/.." && pwd)"

cd "$repository_root"

candidate_files=()
while IFS= read -r -d '' path; do
    if [[ -f "$path" ]]; then
        candidate_files+=("$path")
    fi
done < <(git ls-files -z --cached --others --exclude-standard)

if [[ ${#candidate_files[@]} -eq 0 ]]; then
    exit 0
fi

patterns='(PrivateKey|PresharedKey)[[:space:]]*=[[:space:]]*[A-Za-z0-9+/]{42}=|BEGIN (EC |OPENSSH |RSA )?PRIVATE KEY'
if rg -n --pcre2 "$patterns" "${candidate_files[@]}"; then
    echo "error: Possible private key material found in repository files" >&2
    exit 1
fi
