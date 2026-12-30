# SSH Tunnel Manager (Linux MVP)

A small PySide6 desktop app that manages OpenSSH local port forwards (`-L`). It stores connection profiles and tunnel definitions in `~/.config/ssh-tunnel-manager/connections.json`. If you choose to save a password, it is stored there in encrypted form. Private keys are never stored.

## Requirements

- Ubuntu 24.04/26.04 (or another Linux desktop)
- Python 3.10+
- OpenSSH client (`sudo apt install openssh-client`)
- A working graphical session (`DISPLAY` available)

## Run directly on Ubuntu 24.04 (amd64)

Double-click `dist/SSH-Tunnel-Manager-linux-x86_64` in Files. The executable bundles Python and Qt. Connections use Ubuntu's `ssh` command.

## Install with APT on Ubuntu 24.04 (amd64)

```bash
sudo apt install ./dist/ssh-tunnel-manager_0.1.0_amd64.deb
```

Open **SSH Tunnel Manager** from the application menu or run `ssh-tunnel-manager` in a terminal.

## Run from source

```bash
sudo apt install openssh-client python3-venv
chmod +x run.sh
./run.sh
```

## Build for Ubuntu

On Ubuntu 24.04, install the build tools and run the following from the project directory.

```bash
sudo apt install python3-venv binutils libgl1 libegl1 libxcb-cursor0
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt pyinstaller==6.22.3
bash build-portable.sh
```

Run `bash build-deb.sh` to build the optional APT package.

## Use

1. Add a connection (name, host, SSH port, username).
2. Add one or more local forwards. For example, use local port `8180`, remote host `127.0.0.1`, and remote port `8080`. You can add an optional description such as “Admin dashboard” and change it later by double-clicking its cell in the tunnel table.
3. Use the **Enabled** checkbox to include or skip a port forward, or use **Enable all** and **Disable all** for the selected profile. These settings are saved and take effect the next time you connect. At least one port forward must be enabled to connect.
4. Click Connect and enter the SSH password. Tick **Save password (encrypted)** to skip this step next time. If the server refuses the saved password, the app asks for a new one the next time you click Connect. Click **Forget saved password** to remove it.
5. To connect to another server, select its profile and click Connect. Each profile runs its own OpenSSH process for its enabled forwards. Use a different local port for each forward you want to run at the same time.
6. Select a profile to see its status and SSH output. Click Disconnect to close that profile's session, or close the app to end all sessions.

Select a profile and click **Clone** to copy its connection settings, tunnels, and descriptions. You can change the name or host before saving the copy. To run both profiles at the same time, use different local ports in the copy.

The local side of every forward is explicitly bound to `127.0.0.1` so the forwarded port is not exposed to the LAN by default.

## Security notes

- Uses OpenSSH for SSH protocol, encryption and host-key verification.
- `StrictHostKeyChecking=yes`: first connect requires the host key to already exist in `~/.ssh/known_hosts`. Verify the fingerprint out-of-band, then add it with `ssh-keyscan` only after verification (do not blindly trust a scan result).
- Password delivery uses a one-shot local Unix-domain socket to an `SSH_ASKPASS` helper. The password is not placed in command-line arguments, environment variables, or a temporary file.
- Saving a password is optional and off by default. Saved passwords are encrypted with a random key that the app creates on first launch in `~/.config/ssh-tunnel-manager/secret.key`, readable only by your user.
- Anyone who has both `secret.key` and `connections.json` can decrypt the saved passwords. Do not share or back up the two files together. If `secret.key` is lost, the app asks for the passwords again.
- Changing a profile's host, port or username removes its saved password, so it is never sent to a different server. Cloning a profile does not copy the password.
- Passwords are held briefly in process memory; Python strings/bytes cannot be guaranteed to be securely zeroized.
- No automatic reconnect is enabled. Click Connect to reconnect; you need to enter the password again only if it is not saved.
- This MVP currently supports local forwarding (`-L`) only. Remote (`-R`) and dynamic (`-D`) forwarding can be added later.

## Important

This is an initial MVP, not a security-audited product. Test against a non-production SSH account first. Do not disable host-key checking to make first-time connections easier.
