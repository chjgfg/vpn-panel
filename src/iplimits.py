"""来源 IP 规则。SQLite 保存配置，nftables 只处理入站 VPN 的 TCP 443 双向流量。"""
import ipaddress
import json
import subprocess
import threading
import time

from src import service as svc, PanelInputError, PanelOperationError, explain_error

TABLE = 'vp_source_qos'
OWNER = 'vpn_panel_source_v1'
GIB = 1024**3


def address(value):
    if not isinstance(value, str) or '%' in value:
        raise PanelInputError('请选择单个来源 IP')
    try:
        ip = ipaddress.ip_address(value)
    except ValueError:
        raise PanelInputError('来源 IP 格式无效') from None
    if ip.is_loopback or ip.is_unspecified or ip.is_multicast or ip.is_link_local:
        raise PanelInputError('不能限制本机或特殊地址')
    return str(ip)


def rate_rule(ip, upload, rate, blocked):
    family = 'ip6' if ':' in ip else 'ip'
    match = (f'{family} saddr {ip} tcp dport 443 ct direction original' if upload else
             f'{family} daddr {ip} tcp sport 443 ct direction reply')
    if blocked:
        return match + ' counter drop'
    return f'{match} limit rate over {rate * 125000} bytes/second counter drop'


def ruleset(plan, existing):
    commands = [f'delete table inet {TABLE}'] if existing else []
    if plan:
        commands += [f'table inet {TABLE} {{', f'chain {OWNER} {{ }}']
        for upload,hook in ((True,'input'),(False,'output')):
            commands += [f'chain vp_{hook} {{', f'type filter hook {hook} priority -90; policy accept;']
            for ip,up,down,blocked in plan:
                rate = up if upload else down
                if blocked or rate:
                    commands.append(rate_rule(address(ip),upload,rate,blocked))
            commands.append('}')
        commands.append('}')
    return '\n'.join(commands)+'\n' if commands else ''


def apply(plan):
    try:
        tables = json.loads(svc.run('nft','-j','list','tables',timeout=2))['nftables']
        exists = any(t.get('table',{}).get('name')==TABLE and t['table']['family']=='inet' for t in tables)
        if exists:
            items = json.loads(svc.run('nft','-j','list','table','inet',TABLE,timeout=2))['nftables']
            if not any(t.get('chain',{}).get('name')==OWNER for t in items):
                raise PanelOperationError('同名规则表归属不明，未覆盖')
        text = ruleset(plan,exists)
        if text:
            for flags in (['-c'],[]):
                subprocess.run(['nft',*flags,'-f','-'],input=text,text=True,check=True,capture_output=True,timeout=3)
    except FileNotFoundError:
        raise PanelOperationError('服务器缺少 nft，请先安装 nftables') from None
    except (OSError,subprocess.SubprocessError,KeyError,json.JSONDecodeError):
        raise PanelOperationError('无法更新 IP 限制，请检查 nftables 和运行权限') from None


class Policies:
    def __init__(self,store):
        self.store = store
        self.lock = threading.Lock()
        self.problem = ''
        self.applied = None
        self.retry = 0
        with store.lock,store.db:
            store.db.execute('''CREATE TABLE IF NOT EXISTS ip_limits(
                ip TEXT PRIMARY KEY,up INTEGER,down INTEGER,quota INTEGER,blocked INTEGER)''')

    def read(self,month):
        with self.store.lock:
            rows = self.store.db.execute('''SELECT p.ip,p.up,p.down,p.quota,p.blocked,coalesce(sum(d.up+d.down),0)
                FROM ip_limits p LEFT JOIN daily d ON d.ip=p.ip AND d.day BETWEEN ? AND ?
                GROUP BY p.ip ORDER BY p.ip''',(month+'-01',month+'-31'))
            return {ip:dict(up=u,down=d,quota=q,blocked=bool(b),used=n) for ip,u,d,q,b,n in rows}

    @staticmethod
    def plan(items):
        return tuple((ip,r['up'],r['down'],r['blocked'] or bool(r['quota'] and r['used']>=r['quota']*GIB))
                     for ip,r in sorted(items.items()) if r['up'] or r['down'] or r['blocked'] or
                     (r['quota'] and r['used']>=r['quota']*GIB))

    def sync(self,month,present):
        # 采样线程只在首次恢复、达额或跨月时重建规则。失败时保留旧配置并退避。
        with self.lock:
            if time.monotonic()<self.retry:
                return
            items = self.read(month)
            plan = self.plan(items) if present else ()
            if plan==self.applied or (not items and self.applied is None):
                return
            try:
                apply(plan)
            except RuntimeError as exc:
                self.problem = explain_error(exc)
                self.retry = time.monotonic()+30
                return
            self.applied,self.problem = plan,''

    def uninstall(self,ip,answer):
        # 与采样互斥，只有卸载脚本确认成功后才删除配置。
        with self.lock:
            with self.store.lock:
                configured = self.store.db.execute('SELECT 1 FROM ip_limits LIMIT 1').fetchone()
            def clear_rules():
                if configured:
                    apply(())
                    self.applied = None
            svc.execute_script('uninstall',ip,answer,before_uninstall=clear_rules)
            with self.store.lock,self.store.db:
                self.store.db.execute('DELETE FROM ip_limits')
            self.applied,self.problem,self.retry = (),'',0

    def update(self,data,month):
        ip = address(data.get('ip'))
        up,down,quota,blocked = (data.get(k) for k in ('up','down','quota','blocked'))
        if type(blocked) is not bool or any(type(n) is not int or not 0<=n<=10000 for n in (up,down,quota)):
            raise PanelInputError('速率和月额度必须为 0 至 10000 的整数')
        with self.lock:
            if not svc.installed():
                raise PanelInputError('未安装 VPN')
            old = self.read(month)
            with self.store.lock:
                total,used = self.store.db.execute('''SELECT count(*),coalesce(sum(CASE WHEN day BETWEEN ? AND ?
                    THEN up+down ELSE 0 END),0) FROM daily WHERE ip=?''',(month+'-01',month+'-31',ip)).fetchone()
            if not total and ip not in old:
                raise PanelInputError('请选择已记录的来源 IP')
            items = old.copy()
            if up or down or quota or blocked:
                items[ip] = dict(up=up,down=down,quota=quota,blocked=blocked,used=used)
            else:
                items.pop(ip,None)
            plan = self.plan(items)
            apply(plan)
            try:
                with self.store.lock,self.store.db:
                    if ip in items:
                        self.store.db.execute('INSERT OR REPLACE INTO ip_limits VALUES(?,?,?,?,?)',(ip,up,down,quota,blocked))
                    else:
                        self.store.db.execute('DELETE FROM ip_limits WHERE ip=?',(ip,))
                    self.store.append_audit('IP 限制 · '+ip, '已解除' if ip not in items else
                        f'上传 {up} / 下载 {down} Mbps · 每月 {quota} GiB'+(' · 已禁用' if blocked else ''))
            except Exception:
                self.applied = None
                apply(self.plan(old))
                raise
            self.applied,self.problem,self.retry = plan,'',0
            return items.get(ip)
