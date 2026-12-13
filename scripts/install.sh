#!/usr/bin/env bash
set -eu

python3 -u - <<'PYINSTALL'
import base64, hashlib, io, ipaddress, json, os, platform, secrets, socket, ssl, subprocess, sys, time, uuid, zipfile
from pathlib import Path
from urllib.request import Request, urlopen

BASE = Path('/root/my-vpn')
SERVER_IP = os.environ['SERVER_IP']
VERSION = 'v26.11.9'
SHA256 = '64ed6858982a7f5eb85d88b811089063bd4f17561f4c8f44e0f1dc8e6f6430be'
UNIT = 'my-vpn.service'
FILES = ['INSTALL.json', 'xray', 'config.json', 'clash.yaml', UNIT]
LINK = Path('/etc/systemd/system') / UNIT
BOOT = Path('/etc/systemd/system/multi-user.target.wants') / UNIT

def run(*args):
    p = subprocess.run(args, text=True, capture_output=True)
    if p.returncode:
        raise RuntimeError(' '.join(args) + '\n' + p.stdout + p.stderr)
    return p.stdout.strip()

def download(url):
    for attempt in range(3):
        try:
            with urlopen(Request(url, headers={'User-Agent': 'private-vpn-installer'}), timeout=45) as response:
                return response.read()
        except Exception:
            if attempt == 2:
                raise
            print('Download retry...', flush=True)
            time.sleep(1)

def build(identity, private, public, short):
    server = {'log': {'access': 'none', 'loglevel': 'warning'}, 'inbounds': [{
        'listen': '0.0.0.0', 'port': 443, 'protocol': 'vless',
        'settings': {'clients': [{'id': identity, 'flow': 'xtls-rprx-vision'}], 'decryption': 'none'},
        'streamSettings': {'network': 'raw', 'security': 'reality', 'realitySettings': {
        'show': False, 'target': 'www.microsoft.com:443', 'xver': 0,
        'serverNames': ['www.microsoft.com'], 'privateKey': private, 'shortIds': [short]}}}],
        'outbounds': [{'protocol': 'freedom'}]}
    node = {'name': 'SG-selfhost', 'type': 'vless', 'server': SERVER_IP, 'port': 443,
        'uuid': identity, 'network': 'tcp', 'flow': 'xtls-rprx-vision', 'tls': True,
        'udp': True, 'servername': 'www.microsoft.com', 'client-fingerprint': 'chrome',
        'reality-opts': {'public-key': public, 'short-id': short, 'support-x25519mlkem768': True}}
    client = {'mixed-port': 7897, 'allow-lan': False, 'bind-address': '127.0.0.1',
        'mode': 'rule', 'log-level': 'warning', 'proxies': [node],
        'proxy-groups': [{'name': 'PROXY', 'type': 'select', 'proxies': ['SG-selfhost']}],
        'tun': {'route-exclude-address': [SERVER_IP + '/32']},
        'rules': [f'IP-CIDR,{SERVER_IP}/32,DIRECT,no-resolve',
                  'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'MATCH,PROXY']}
    assert node['reality-opts']['support-x25519mlkem768'] is True
    assert json.loads(json.dumps(client)) == client
    assert private not in json.dumps(client)
    return server, client

def install():
    if sys.platform != 'linux' or os.geteuid() != 0 or platform.machine() not in ('aarch64', 'arm64'):
        raise RuntimeError('Requires root on ARM64 Linux')
    ipaddress.IPv4Address(SERVER_IP)
    if BASE.parent.resolve() != BASE.parent or not BASE.parent.is_dir():
        raise RuntimeError('Unexpected /root directory')
    print('PARENT:', BASE.parent.stat(), flush=True)
    if BASE.exists() or BASE.is_symlink():
        raise RuntimeError('Directory already exists; nothing overwritten')
    for name in (UNIT, 'xray.service'):
        p = subprocess.run(['systemctl', 'show', name, '-p', 'LoadState', '--value'],
            text=True, capture_output=True)
        if p.stdout.strip() != 'not-found':
            raise RuntimeError('Existing or uninspectable service: ' + name)
    for link in (LINK, BOOT):
        if link.exists() or link.is_symlink():
            raise RuntimeError('Existing service path: ' + str(link))
    with socket.socket() as check:
        check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        check.bind(('0.0.0.0', 443))
        check.listen(1)
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_3
    context.set_alpn_protocols(['h2'])
    with socket.create_connection(('www.microsoft.com', 443), timeout=15) as tcp:
        with context.wrap_socket(tcp, server_hostname='www.microsoft.com') as tls:
            if tls.selected_alpn_protocol() != 'h2':
                raise RuntimeError('REALITY target does not support h2')
    url = f'https://github.com/XTLS/Xray-core/releases/download/{VERSION}/Xray-linux-arm64-v8a.zip'
    print('Downloading ' + VERSION, flush=True)
    blob = download(url)
    if not secrets.compare_digest(hashlib.sha256(blob).hexdigest(), SHA256):
        raise RuntimeError('SHA256 mismatch; nothing installed')
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        binary = archive.read('xray')
    if binary[:6] != b'\x7fELF\x02\x01' or int.from_bytes(binary[18:20], 'little') != 183:
        raise RuntimeError('Not an ARM64 ELF binary')
    del blob
    os.umask(0o077)
    BASE.mkdir(mode=0o700)
    def write(name, data, mode=0o600):
        path = BASE / name
        path.write_bytes(data if isinstance(data, bytes) else data.encode('utf-8'))
        path.chmod(mode)
    manifest = {'format': 'root-my-vpn/v1', 'directory': str(BASE), 'unit': UNIT,
        'files': FILES, 'version': VERSION, 'archive_sha256': SHA256,
        'source': url, 'outside_paths': [str(LINK), str(BOOT)], 'firewall_changed': False}
    write('INSTALL.json', json.dumps(manifest, indent=2))
    write('xray', binary, 0o700)
    del binary
    pairs = dict(line.split(': ', 1) for line in run(str(BASE / 'xray'), 'x25519').splitlines() if ': ' in line)
    private, public = pairs['PrivateKey'], pairs['Password (PublicKey)']
    for key in (private, public):
        if len(base64.urlsafe_b64decode(key + '=')) != 32:
            raise RuntimeError('Invalid X25519 key')
    server, client = build(str(uuid.uuid4()), private, public, secrets.token_hex(8))
    write('config.json', json.dumps(server, indent=2))
    write('clash.yaml', json.dumps(client, indent=2))
    write(UNIT, f'''[Unit]
Description=Private VLESS REALITY proxy
ConditionPathExists=!/var/lib/vpn-panel/paused
ConditionPathExists=!/var/lib/vpn-panel/stopped
After=network-online.target
Wants=network-online.target
[Service]
Type=exec
User=root
ExecStart={BASE}/xray run -config {BASE}/config.json
WorkingDirectory={BASE}
UMask=0077
NoNewPrivileges=yes
CapabilityBoundingSet=CAP_NET_BIND_SERVICE
ProtectSystem=strict
ProtectHome=read-only
PrivateTmp=yes
PrivateDevices=yes
Restart=on-failure
RestartSec=3
LogRateLimitIntervalSec=60s
LogRateLimitBurst=20
[Install]
WantedBy=multi-user.target
''')
    print(run(str(BASE / 'xray'), 'run', '-test', '-config', str(BASE / 'config.json')), flush=True)
    run('systemctl', 'link', str(BASE / UNIT))
    run('systemctl', 'daemon-reload')
    run('systemctl', 'enable', '--now', UNIT)
    for attempt in range(40):
        try:
            with socket.create_connection(('127.0.0.1', 443), timeout=1):
                break
        except OSError:
            time.sleep(0.25)
    else:
        raise RuntimeError('Service not listening; inspect journalctl -u my-vpn.service -n 30 --no-pager')
    run('systemctl', 'is-active', '--quiet', UNIT)
    print(run('systemctl', 'show', UNIT, '-p', 'ActiveState', '-p', 'SubState', '-p', 'MemoryCurrent'), flush=True)
    print('DISK_BYTES=' + str(sum(p.stat().st_size for p in BASE.iterdir() if p.is_file())))
    print('LOCAL_OK: service started; Internet reachability still needs testing.')
    print('CLIENT_FILE=' + str(BASE / 'clash.yaml'))
    print('CLIENT_COMPAT: support-x25519mlkem768=true')
    print('Firewall rules unchanged. Keep config.json private.')

if __name__ == '__main__':
    try:
        install()
    except Exception as error:
        print('FAILED: ' + str(error), file=sys.stderr, flush=True)
        print('No automatic deletion. Preserve this output for diagnosis.', file=sys.stderr, flush=True)
        raise SystemExit(1)
PYINSTALL
