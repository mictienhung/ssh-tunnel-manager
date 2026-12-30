#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"

package=ssh-tunnel-manager
version=0.1.0
architecture=$(dpkg --print-architecture)
python_bin=${PYTHON_BIN:-.venv/bin/python}
build_dir=$(mktemp -d "${TMPDIR:-/tmp}/$package-build.XXXXXX")
trap 'rm -rf -- "$build_dir"' EXIT

"$python_bin" -m PyInstaller --onedir --name "$package" \
    --distpath "$build_dir/bundle" --workpath "$build_dir/work" \
    --specpath "$build_dir" "$PWD/main.py"

package_dir="$build_dir/package"
install -d "$package_dir/DEBIAN" "$package_dir/usr/lib" \
    "$package_dir/usr/bin" "$package_dir/usr/share/applications"
cp -a "$build_dir/bundle/$package" "$package_dir/usr/lib/"
ln -s "../lib/$package/$package" "$package_dir/usr/bin/$package"
installed_size=$(du -sk "$package_dir" | cut -f1)

cat > "$package_dir/DEBIAN/control" <<EOF
Package: $package
Version: $version
Architecture: $architecture
Section: net
Priority: optional
Maintainer: SSH Tunnel Manager
Installed-Size: $installed_size
Depends: libc6 (>= 2.39), openssh-client, python3-minimal, libxcb-cursor0, libgl1, libegl1
Description: Desktop manager for OpenSSH local port forwards
 Manage connection profiles and keep SSH tunnels running on multiple servers.
EOF

cat > "$package_dir/usr/share/applications/$package.desktop" <<EOF
[Desktop Entry]
Type=Application
Name=SSH Tunnel Manager
Comment=Manage SSH connections and local port forwarding
Exec=$package
Icon=utilities-terminal
Terminal=false
Categories=Network;
EOF

filename="${package}_${version}_${architecture}.deb"
dpkg-deb --root-owner-group --build "$package_dir" "$build_dir/$filename"
mkdir -p dist
mv -- "$build_dir/$filename" "dist/$filename"
printf '%s\n' "$PWD/dist/$filename"
