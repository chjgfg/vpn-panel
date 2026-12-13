#!/usr/bin/env bash
set -eu

python3 -u - <<'PYREMOVE'
import json, os, subprocess, sys
from pathlib import Path

BASE = Path('/root/my-vpn')
UNIT = 'my-vpn.service'
FILES = {'INSTALL.json', 'xray', 'config.json', 'clash.yaml', UNIT}
LINKS = [Path('/etc/systemd/system') / UNIT,
    Path('/etc/systemd/system/multi-user.target.wants') / UNIT]

def remove():
    if sys.platform != 'linux' or os.geteuid() != 0:
        raise RuntimeError('Requires root on Linux')
    if BASE.is_symlink() or BASE.resolve() != BASE or not BASE.is_dir():
        raise RuntimeError('Expected a real directory at /root/my-vpn')
    entries = list(BASE.iterdir())
    if any(p.name not in FILES or p.is_symlink() or not p.is_file() for p in entries):
        raise RuntimeError('Unexpected files found; nothing changed')
    meta = json.loads((BASE / 'INSTALL.json').read_text())
    if (meta.get('format') != 'root-my-vpn/v1' or meta.get('directory') != str(BASE)
            or meta.get('unit') != UNIT or set(meta.get('files', [])) != FILES):
        raise RuntimeError('Installation manifest does not match')
    for link in LINKS:
        if link.is_symlink() and link.resolve() == BASE / UNIT:
            continue
        if link.exists() or link.is_symlink():
            raise RuntimeError('Service path belongs to another installation: ' + str(link))
    p = subprocess.run(['systemctl', 'show', UNIT, '-p', 'LoadState', '-p', 'FragmentPath'],
        text=True, capture_output=True)
    state = dict(line.split('=', 1) for line in p.stdout.splitlines() if '=' in line)
    if state.get('LoadState') not in ('loaded', 'not-found'):
        raise RuntimeError('Cannot determine service state; nothing changed')
    if state['LoadState'] == 'loaded':
        fragment = state.get('FragmentPath', '')
        if not fragment or Path(fragment).resolve() != BASE / UNIT:
            raise RuntimeError('Loaded service belongs to another installation')
    print('REMOVE: service registration and these files:', flush=True)
    for path in [*entries, *LINKS, BASE]:
        print(str(path), flush=True)
    print('Firewall rules and system journal are not removed.', flush=True)
    print('Installer scripts, test configs and backups outside /root/my-vpn are kept.', flush=True)
    print('Type DELETE /root/my-vpn to confirm; anything else cancels:', flush=True)
    with open('/dev/tty', 'r') as terminal:
        answer = terminal.readline().strip()
    if answer != 'DELETE /root/my-vpn':
        print('CANCELLED: nothing changed.')
        return
    if state['LoadState'] == 'loaded':
        subprocess.run(['systemctl', 'stop', UNIT], check=True)
        subprocess.run(['systemctl', 'disable', UNIT], check=True)
    for link in LINKS:
        if link.is_symlink() and link.resolve() == BASE / UNIT:
            link.unlink()
    subprocess.run(['systemctl', 'daemon-reload'], check=True)
    for path in entries:
        path.unlink()
    BASE.rmdir()
    print('UNINSTALLED: /root/my-vpn and its service registration removed.')

if __name__ == '__main__':
    try:
        remove()
    except Exception as error:
        print('STOPPED: ' + str(error), file=sys.stderr, flush=True)
        raise SystemExit(1)
PYREMOVE
