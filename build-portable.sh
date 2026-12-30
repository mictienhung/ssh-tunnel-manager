#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

python_bin=${PYTHON_BIN:-.venv/bin/python}
cursor_lib=${XCB_CURSOR_LIB:-$(dpkg-query -L libxcb-cursor0 2>/dev/null | awk '/\/libxcb-cursor\.so\.0$/ {print}' || true)}
if [[ ! -f "$cursor_lib" ]]; then
    printf 'Install libxcb-cursor0 on the build machine, or set XCB_CURSOR_LIB to libxcb-cursor.so.0.\n' >&2
    exit 1
fi

name="SSH-Tunnel-Manager-linux-$(uname -m)"
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/ssh-tunnel-portable.XXXXXX")
trap 'rm -rf -- "$build_dir"' EXIT

"$python_bin" -m PyInstaller --onefile --name "$name" \
    --add-binary "$cursor_lib:." \
    --distpath "$build_dir/output" --workpath "$build_dir/work" \
    --specpath "$build_dir" "$PWD/main.py"

mkdir -p dist
install -m 755 "$build_dir/output/$name" "dist/$name"
printf '%s\n' "$PWD/dist/$name"
