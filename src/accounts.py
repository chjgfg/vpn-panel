"""按账号分流，限速应用于该账号所有目标连接的合计。"""
import json
import re
import subprocess
import time
import uuid
from src import service as svc
from src import PanelInputError, PanelOperationError

TABLE = 'vp_account_qos'
DEFAULT = 'default'
PREFIX = 'vp-'
SUFFIX = '@account.invalid'
BASE_MARK = 0x56500000
QOS_CAP = svc.UNIT_OVERRIDES / '91-vpn-panel-qos.conf'
CAP_TEXT = '# vpn-panel qos v1\n[Service]\nCapabilityBoundingSet=CAP_NET_RAW\n'


def validate(name):
    if not isinstance(name, str) or not re.fullmatch('[a-z][a-z0-9_-]{0,31}', name):
        raise PanelInputError('账号以小写字母开头，可用数字、下划线和短横线，最多 32 位')
    return name


def email(name):
    return PREFIX + validate(name) + SUFFIX


def name_of(client, index):
    value = client.get('email')
    if not value and not index:
        return DEFAULT
    if not value or not value.startswith(PREFIX) or not value.endswith(SUFFIX):
        raise PanelInputError('检测到外部账号配置，禁止覆盖')
    return validate(value[len(PREFIX):-len(SUFFIX)])


def read_config():
    return json.loads((svc.BASE / 'config.json').read_bytes())


def users(cfg):
    clients = cfg['inbounds'][0]['settings']['clients']
    result = {name_of(c, i): c for i, c in enumerate(clients)}
    if len(result) != len(clients) or next(iter(result)) != DEFAULT:
        raise PanelInputError('账号配置不匹配')
    return result


def describe(cfg):
    rates = {}
    for entry in cfg['outbounds'][1:]:
        tag = entry.get('tag', '')
        match = re.fullmatch(r'vpq-([a-z][a-z0-9_-]{0,31})-([0-9]+)-([0-9]+)', tag)
        if not match:
            raise PanelInputError('检测到外部出口，禁止覆盖')
        rates[match[1]] = [int(match[2]), int(match[3])]
    return [dict(name=name, up=rates.get(name,[0,0])[0], down=rates.get(name,[0,0])[1]) for name in users(cfg)]


def change(cfg, action, name, up=0, down=0):
    validate(name)
    if len(cfg['inbounds']) != 1 or cfg['outbounds'][0].get('protocol') != 'freedom':
        raise PanelInputError('检测到自定义路由，拒绝覆盖')
    records = describe(cfg)
    items = users(cfg)
    if action == 'add-user':
        if name in items or len(items) >= 128:
            raise PanelInputError('账号已存在或数量已达 128 个，请核对账号列表')
        items[name] = {'id': str(uuid.uuid4()), 'flow': items[DEFAULT]['flow']}
        records.append(dict(name=name,up=0,down=0))
    elif action == 'limit':
        if name not in items or any(type(n) is not int or not 0 <= n <= 10000 for n in (up,down)):
            raise PanelInputError('请确认账号已存在，且上下行速率均为 0 到 10000 的整数')
        next(x for x in records if x['name']==name).update(up=up,down=down)
    else:
        raise PanelInputError('未知用户操作')
    known={o.get('tag') for o in cfg['outbounds'][1:]}
    if 'routing' in cfg and (set(cfg['routing'])!={'rules'} or any(r.get('outboundTag') not in known for r in cfg['routing']['rules'])):
        raise PanelInputError('存在外部路由，拒绝覆盖')
    cfg['inbounds'][0]['settings']['clients'] = list(items.values())
    cfg['outbounds'] = cfg['outbounds'][:1]
    rules = []
    for i, rec in enumerate(records,1):
        key = rec['name']
        items[key]['email'] = email(key)
        if rec['up'] or rec['down']:
            tag = f"vpq-{key}-{rec['up']}-{rec['down']}"
            rules.append({'type':'field','user':[email(key)],'outboundTag':tag})
            cfg['outbounds'].append({'protocol':'freedom','tag':tag,
                'streamSettings':{'sockopt':{'mark':BASE_MARK+i}}})
    if rules:
        cfg['routing'] = {'rules':rules}
    else:
        cfg.pop('routing',None)
    return cfg


def ruleset(records, existing=False):
    # 只有本项目标记的出站 socket 和同一连接的返回包才命中规则。
    commands = [f'delete table inet {TABLE}'] if existing else []
    up,down=[],[]
    for i, r in enumerate(records,1):
        if not (r['up'] or r['down']):
            continue
        mark = hex(BASE_MARK+i)
        up.append(f'meta mark {mark} ct direction original ct mark set meta mark')
        for direction,chain,prefix in [('up',up,f'meta mark {mark} ct direction original'),
                                       ('down',down,f'ct mark {mark} ct direction reply')]:
            n=r[direction]
            if type(n) is not int or not 0<=n<=10000:
                raise PanelInputError('无效带宽')
            if n:
                rate=n*125000
                chain.append(f'{prefix} limit rate over {rate} bytes/second burst {max(65536,rate//5)} bytes counter drop')
    if up:
        commands += [f'table inet {TABLE} {{','comment "vpn-panel managed v1"',
                     'chain upload {','type filter hook output priority -100; policy accept;',*up,'}',
                     'chain download {','type filter hook input priority -100; policy accept;',*down,'}','}']
    return '\n'.join(commands)+'\n' if commands else ''


def apply_rules(records):
    tables = json.loads(svc.run('nft','-j','list','tables'))['nftables']
    found = any(t.get('table', {}).get('name')==TABLE and t['table']['family']=='inet' for t in tables)
    if found and 'comment "vpn-panel managed v1"' not in svc.run('nft','list','table','inet',TABLE):
        raise PanelOperationError('同名网络规则归属不明，操作已阻止')
    text=ruleset(records,found)
    if text:
        for args in (['-c'],[]):
            subprocess.run(['nft',*args,'-f','-'],input=text,text=True,check=True,capture_output=True,timeout=10)
    enabled=any(r['up'] or r['down'] for r in records)
    if QOS_CAP.is_symlink() or (QOS_CAP.exists() and QOS_CAP.read_text()!=CAP_TEXT):
        raise PanelOperationError('同名服务配置归属不明')
    if enabled != QOS_CAP.exists():
        if enabled:
            svc.atomic(QOS_CAP,CAP_TEXT.encode(),0o644)
        else:
            QOS_CAP.unlink()
        svc.ctl('daemon-reload')


def manage(action,name,up,down):
    if not svc.installed():
        raise PanelInputError('尚未安装 VPN')
    path=svc.BASE/'config.json'
    old=path.read_bytes()
    before=describe(json.loads(old))
    cfg=change(json.loads(old),action,name,up,down)
    after=describe(cfg)
    active=svc.status()['ActiveState']=='active'
    svc.atomic(svc.STATE/f'config-{time.time_ns()}.bak',old)
    use_qos=any(r['up'] or r['down'] for r in before+after)
    try:
        svc.atomic(path,json.dumps(cfg,indent=2).encode())
        svc.run(str(svc.BASE/'xray'),'run','-test','-config',str(path))
        if use_qos:
            apply_rules(after)
        if active:
            svc.ctl('restart',svc.UNIT,timeout=100)
            time.sleep(.8)
            svc.ctl('is-active','--quiet',svc.UNIT)
    except Exception:
        svc.atomic(path,old)
        if use_qos:
            apply_rules(before)
        if active:
            svc.ctl('restart',svc.UNIT,timeout=100)
        raise


def client(server_ip,name):
    raw=svc.client_file(server_ip)
    if name==DEFAULT:
        return raw
    account = users(read_config())[validate(name)]
    data=json.loads(raw)
    data['proxies'][0]['uuid']=account['id']
    return (json.dumps(data,indent=2)+'\n').encode()
