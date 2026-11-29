#!/usr/bin/env bash
# Activate dnschecker's virtual environment, creating it on first use.
#
# Usage:  source start-venv.sh        (or:  . start-venv.sh)

# Run as ./start-venv.sh, the venv would activate in a child shell that exits
# straight away, so the script insists on being sourced.
if [[ "${BASH_SOURCE[0]}" == "${0}" ]]; then
    echo "Run this with 'source' so the venv stays active in your shell:" >&2
    echo "    source ${0}" >&2
    exit 1
fi

_dc_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

if [[ ! -f "$_dc_dir/.venv/bin/activate" ]]; then
    echo "No .venv yet: creating it and installing dnschecker..."
    if ! python3 -m venv "$_dc_dir/.venv"; then
        echo "Could not create the venv (on Ubuntu: sudo apt install python3-venv)." >&2
        unset _dc_dir
        return 1
    fi
    PIP_DISABLE_PIP_VERSION_CHECK=1 "$_dc_dir/.venv/bin/pip" install -q -e "$_dc_dir[dev]" || { unset _dc_dir; return 1; }
fi

source "$_dc_dir/.venv/bin/activate"
echo "dnschecker venv active ($(python --version 2>&1)). Type 'deactivate' to leave it."
unset _dc_dir
