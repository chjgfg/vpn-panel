"""面板和部署工具共用的路径、配置和受管服务约束。"""
from pathlib import Path
import hashlib, ipaddress, json, os, re, subprocess, time
from src import PanelInputError, PanelOperationError

ROOT = Path(__file__).resolve().parents[1]
BASE = Path('/root/my-vpn')
STATE = Path('/var/lib/vpn-panel')
UNIT = 'my-vpn.service'
UNIT_OVERRIDES = Path('/etc/systemd/system') / (UNIT + '.d')
PAUSE = STATE / 'paused'
STOP = STATE / 'stopped'
FILES = {'config.json', 'INSTALL.json', 'clash.yaml', 'xray', UNIT}
HASHES = {
    'install':'fd7b1b9b9655e5d1bca36751bc7b733f8ec65b595395bd101ee415e7231df981',
    'uninstall':'9f9994c3650209f4dddf7a364da5b29f732fd2a983e843772b888b317913d94b',
}


def clean_prefix(value):
    prefix = value.strip().strip('/')
    if not re.fullmatch(r'[A-Za-z0-9-]{1,128}',prefix):
        raise ValueError('请在 .env 设置 PANEL_PREFIX，只允许 1 到 128 个英文字母、数字或连字符')
    return prefix


def settings(*,connection_only=False):
    path = ROOT / '.env'
    if os.name == 'posix' and (path.is_symlink() or path.stat().st_uid or path.stat().st_mode & 0o077):
        raise ValueError('请把 .env 设为 root 所有，权限 600')
    data = {}
    for line in path.read_text(encoding='utf-8-sig').splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key, value = line.split('=', 1)
        if key in data or key not in ('SERVER_IP', 'PANEL_HOST', 'PANEL_PORT', 'PANEL_PASSWORD', 'PANEL_PREFIX'):
            raise ValueError('未知或重复的配置项')
        data[key] = value.strip()
    data['PANEL_PREFIX'] = clean_prefix(data.get('PANEL_PREFIX',''))
    if not data.get('SERVER_IP') or not data.get('PANEL_PORT'):
        raise ValueError('请补全 .env 的 SERVER_IP 和 PANEL_PORT')
    if ipaddress.IPv4Address(data['SERVER_IP']).is_unspecified:
        raise ValueError('SERVER_IP 请填写服务器实际 IPv4 地址，0.0.0.0 只用于 PANEL_HOST')
    try:
        data['PANEL_HOST'] = str(ipaddress.IPv4Address(data.get('PANEL_HOST','127.0.0.1')))
    except ipaddress.AddressValueError:
        raise ValueError('PANEL_HOST 必须是 IPv4 监听地址') from None
    if not 1024 <= int(data['PANEL_PORT']) <= 65535:
        raise ValueError('PANEL_PORT 必须在 1024 到 65535 之间')
    if connection_only:
        return {key:data[key] for key in ('SERVER_IP','PANEL_PORT','PANEL_PREFIX')}
    password = data.get('PANEL_PASSWORD', '')
    if not password or password == 'CHANGE_ME':
        raise ValueError('请设置非空的 PANEL_PASSWORD，并替换示例值 CHANGE_ME')
    if len(password) > 256:
        raise ValueError('PANEL_PASSWORD 最多支持 256 个字符')
    return data


def run(*args, timeout=15):
    return subprocess.run(args, capture_output=True, check=True, timeout=timeout,
                          text=True, errors='replace').stdout.strip()


def ctl(*args, **kwargs):
    return run('systemctl', *args, **kwargs)


def atomic(path, data, mode=0o600):
    import secrets
    temp = path.with_name('.' + path.name + '.' + secrets.token_hex(8))
    with temp.open('xb') as f:
        os.fchmod(f.fileno(), mode)
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    temp.replace(path)


def verify_script(action):
    path = ROOT / 'scripts' / (action + '.sh')
    if path.is_symlink() or hashlib.sha256(path.read_bytes()).hexdigest() != HASHES[action]:
        raise PanelInputError('脚本与已审核版本不同，操作已阻止')
    return path


def installed():
    # 安装器使用固定的运行目录，项目移动不会触碰客户端密钥。
    if BASE.is_symlink():
        raise PanelInputError('VPN 运行目录是符号链接，请核对安装位置')
    if not BASE.exists():
        return False
    if {p.name for p in BASE.iterdir()} != FILES or any((BASE / n).is_symlink() or not (BASE / n).is_file() for n in FILES):
        raise PanelInputError('运行目录不完整或含未知文件')
    m = json.loads((BASE / 'INSTALL.json').read_bytes())
    if (m['format'], m['directory'], m['unit'], set(m['files'])) != ('root-my-vpn/v1', str(BASE), UNIT, FILES):
        raise PanelInputError('VPN 安装清单与当前项目不匹配，请核对安装来源')
    if (Path('/etc/systemd/system') / UNIT).resolve() != BASE / UNIT:
        raise PanelInputError('VPN 服务链接未指向预期的安装目录，请核对安装位置')
    return True


def status():
    lines = ctl('show', UNIT, '-p', 'ActiveState,MainPID,MemoryCurrent,ActiveEnterTimestamp,FragmentPath')
    s = dict(line.split('=', 1) for line in lines.splitlines() if '=' in line)
    if s.get('FragmentPath') and Path(s['FragmentPath']).resolve() != BASE / UNIT:
        raise PanelInputError('同名服务属于其他安装')
    return s


def control(action):
    if not installed() or action not in ('start','stop','restart','pause','resume'):
        raise PanelInputError('无法控制 VPN，请确认已安装并刷新服务状态')
    if action == 'pause':
        if status()['ActiveState'] != 'active':
            raise PanelInputError('仅可暂停运行中的 VPN')
        return set_paused(True)
    if action == 'resume':
        if not PAUSE.exists():
            raise PanelInputError('仅可继续已暂停的 VPN')
        return set_paused(False)
    if action == 'stop':
        atomic(STOP,b'stopped\n')
        ctl('stop',UNIT,timeout=100)
        if status()['ActiveState'] == 'active':
            raise PanelOperationError('VPN 仍在运行，请检查服务状态和系统日志')
        PAUSE.unlink(missing_ok=True)
        return
    if PAUSE.exists():
        raise PanelInputError('VPN 已暂停，请点击「继续 VPN」，或先停止再启动')
    if action=='restart' and status()['ActiveState']!='active':
        raise PanelInputError('仅可重启运行中的 VPN')
    STOP.unlink(missing_ok=True)
    try:
        ctl(action,UNIT,timeout=100)
        time.sleep(.6)
        ctl('is-active','--quiet',UNIT)
    except Exception:
        atomic(STOP,b'stopped\n')
        raise


def set_paused(pause):
    if not installed():
        raise PanelInputError('尚未安装 VPN，请先安装')
    if pause:
        atomic(PAUSE, b'paused\n')
        ctl('stop', UNIT, timeout=100)
    else:
        PAUSE.unlink(missing_ok=True)
        try:
            ctl('start', UNIT, timeout=100)
        except Exception:
            atomic(PAUSE, b'paused\n')
            raise
    if (status()['ActiveState'] == 'active') == pause:
        if not pause:
            atomic(PAUSE,b'paused\n')
        raise PanelOperationError('VPN 未切换到预期状态，请刷新面板并检查服务日志')


def logging_on():
    cfg = json.loads((BASE / 'config.json').read_bytes())
    return cfg.get('log', {}).get('access', '') == ''


def set_logging(enable):
    if not installed():
        raise PanelInputError('尚未安装 VPN，请先安装')
    path = BASE / 'config.json'
    old = path.read_bytes()
    config = json.loads(old)
    if config['log'].get('access') not in ('none', ''):
        raise PanelInputError('已存在自定义日志配置，拒绝覆盖')
    if logging_on() == enable:
        return
    active = status()['ActiveState'] == 'active'
    config['log']['access'] = '' if enable else 'none'
    # 备份含私钥，始终限制为 root 可读。与运行目录隔离以兼容原卸载白名单。
    backup = STATE / ('config-' + str(time.time_ns()) + '.bak')
    atomic(backup, old)
    try:
        atomic(path, json.dumps(config, indent=2).encode())
        run(str(BASE / 'xray'), 'run', '-test', '-config', str(path))
        if active:
            ctl('restart', UNIT, timeout=100)
            time.sleep(1)
            ctl('is-active', '--quiet', UNIT)
    except Exception:
        atomic(path, old)
        if active:
            ctl('restart', UNIT, timeout=100)
        raise


def execute_script(action, ip, answer, *, before_uninstall=None):
    script = verify_script(action)
    if action == 'install':
        if installed():
            raise PanelInputError('已安装，禁止覆盖')
        PAUSE.unlink(missing_ok=True)
        STOP.unlink(missing_ok=True)
        result = subprocess.run(['/bin/bash', str(script)], env={'SERVER_IP': ip, 'PATH':'/usr/sbin:/usr/bin:/sbin:/bin'},
                                capture_output=True, timeout=480, cwd=ROOT)
        if result.returncode or b'LOCAL_OK:' not in result.stdout or not installed():
            raise PanelOperationError('安装未完成，未自动删除，请检查已有文件、443 端口和下载网络')
    elif action == 'uninstall':
        if answer != 'DELETE /root/my-vpn' or not installed() or not (PAUSE.exists() or STOP.exists()) or status()['ActiveState'] != 'inactive':
            raise PanelInputError('请先暂停并核对卸载确认文字')
        from src import accounts
        had_limits=accounts.QOS_CAP.exists()
        if before_uninstall:
            before_uninstall()
        # 原卸载器读取 /dev/tty，保留它自己的清单和二次检查。
        result = subprocess.run(['/usr/bin/script', '-qec', '/bin/bash ./scripts/uninstall.sh', '/dev/null'],
                                cwd=ROOT, input=(answer+'\n').encode(), capture_output=True, timeout=150)
        if result.returncode or b'UNINSTALLED:' not in result.stdout or BASE.exists():
            raise PanelOperationError('卸载没有完成，请检查脚本清单和服务状态')
        if had_limits:
            accounts.apply_rules([])
    else:
        raise PanelInputError('未知操作')


def client_file(server_ip):
    """只导出本次安装生成的完整客户端配置，拒绝过期配置和非预期字段。"""
    if not installed():
        raise PanelInputError('未安装 VPN')
    path = BASE / 'clash.yaml'
    if path.stat().st_size > 65536:
        raise PanelInputError('客户端配置异常')
    raw = path.read_bytes()
    cfg = json.loads(raw)
    server = json.loads((BASE / 'config.json').read_bytes())
    inbound = server['inbounds'][0]
    reality = inbound['streamSettings']['realitySettings']
    expected = {'mixed-port','allow-lan','bind-address','mode','log-level','proxies','proxy-groups','rules'}
    routes = [f'IP-CIDR,{server_ip}/32,DIRECT,no-resolve',
              'IP-CIDR,127.0.0.0/8,DIRECT,no-resolve', 'MATCH,PROXY']
    tun = {'route-exclude-address': [server_ip + '/32']}
    legacy = set(cfg) == expected and cfg['rules'] == ['MATCH,PROXY']
    current = set(cfg) == expected | {'tun'} and cfg['rules'] == routes and cfg['tun'] == tun
    if (not (legacy or current) or len(cfg['proxies']) != 1 or cfg['mode'] != 'rule'
            or cfg['bind-address'] != '127.0.0.1'):
        raise PanelInputError('客户端配置不属于本安装器')
    node = cfg['proxies'][0]
    options = node['reality-opts']
    if (node['server'] != server_ip or node['port'] != inbound['port'] or
            node['uuid'] != inbound['settings']['clients'][0]['id'] or
            options['short-id'] not in reality['shortIds'] or node['servername'] not in reality['serverNames'] or
            options.get('support-x25519mlkem768') is not True or not options.get('public-key') or
            reality['privateKey'] in json.dumps(cfg,ensure_ascii=False) or cfg['allow-lan'] is not False):
        raise PanelInputError('客户端与当前服务器不匹配')
    if legacy:
        # 只升级下载副本，不改磁盘上的旧配置、账号或密钥。
        return json.dumps(dict(cfg, rules=routes, tun=tun), indent=2).encode()
    return raw
