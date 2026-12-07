#!/bin/sh
cd "$(dirname "$0")" || exit 1

for candidate in ./.venv/bin/python python3.12 python3 python; do
    if command -v "$candidate" >/dev/null 2>&1 &&
        "$candidate" -c 'import sys; sys.exit(sys.version_info[:2] != (3, 12))' >/dev/null 2>&1; then
        exec "$candidate" launch.py "$@"
    fi
done

printf '%s\n' 'CyberEase needs Python 3.12 on your PATH. See TROUBLESHOOTING.md.' >&2
exit 1
