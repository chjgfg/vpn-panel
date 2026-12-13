"""按 Xray 入站 socket 增量统计，按北京时间分日。只持久化汇总及已接受的目标地址。"""
from collections import defaultdict, deque
from datetime import datetime, timedelta, timezone
import ipaddress, json, re, sqlite3, subprocess, threading, time
from src import service as svc, accounts, history, iplimits

ZONE = timezone(timedelta(hours=8))

def day(ts):
    return (datetime(1970,1,1,8,tzinfo=ZONE)+timedelta(seconds=ts)).date().isoformat()


def endpoint(value):
    addr, port = value.rsplit(':', 1)
    addr = ipaddress.ip_address(addr.strip('[]').split('%')[0])
    if not 0 < int(port) <= 65535:
        raise ValueError('端口不合法')
    return str(getattr(addr, 'ipv4_mapped', None) or addr), int(port)


def sockets(text, pid):
    result = {}
    for line in text.splitlines():
        if f'pid={pid},' not in line:
            continue
        fields = line.split()
        if len(fields) < 5:
            continue
        try:
            ip, port = endpoint(fields[3])
            if endpoint(fields[2])[1] != 443:
                continue
            info = dict(x.split(':', 1) for x in fields[4:] if ':' in x)
            ident = (ip, port, info['sk'])
            result[ident] = (int(info.get('bytes_received',0)), int(info.get('bytes_acked',0)),
                             float(info.get('rtt','0').split('/')[0]))
        except (ValueError, KeyError):
            continue
    return result


def access(line):
    # 只接受带来源的 Xray accepted 事件，拒绝任意日志文本和 URL 路径。
    found = re.search(r'(?:^|\s)from (?:tcp:|udp:)?(\S+) accepted (tcp|udp):([^\s/]+):(\d{1,5})(?:\s|$)', line)
    if not found:
        return None
    try:
        ip, port = endpoint(found[1])
        dest = found[3].strip('[]').lower()
        if not re.fullmatch(r'[a-z0-9._:-]{1,253}',dest) or not 0 < int(found[4]) <= 65535:
            return None
        return ip, port, found[2], dest, int(found[4])
    except ValueError:
        return None


class Store:
    def __init__(self, path):
        self.db = sqlite3.connect(str(path), check_same_thread=False)
        self.lock = threading.RLock()
        self.db.executescript('''
        PRAGMA journal_mode=WAL;
        CREATE TABLE IF NOT EXISTS daily(day TEXT, ip TEXT, up INTEGER, down INTEGER, n INTEGER,
          first INTEGER,last INTEGER,PRIMARY KEY(day,ip));
        CREATE TABLE IF NOT EXISTS visits(ts INTEGER,ip TEXT,port INTEGER,proto TEXT,host TEXT,target INTEGER);
        CREATE INDEX IF NOT EXISTS visits_ip ON visits(ip,ts);
        CREATE INDEX IF NOT EXISTS visits_time ON visits(ts);
        CREATE TABLE IF NOT EXISTS audit(ts INTEGER, action TEXT, result TEXT);
        ''')
        history.migrate(self.db)
        self.policies = iplimits.Policies(self)
        self.prev = None
        self.live = []
        self.rates = deque(maxlen=90)
        self.last = 0
        self.info = {}
        self.last_day = ''
        self.error = '等待首次采样'
        self.journal_error = ''
        self.busy = ''

    def sample(self, now, current, info):
        with self.lock, self.db:
            today = day(now)
            if self.last_day != today:
                self.db.execute('DELETE FROM visits WHERE ts < ?', (now-7*86400,))
                self.db.execute('DELETE FROM daily WHERE day < ?', (day(now-89*86400),))
                self.last_day = today
            dt = max(1, now-self.last)
            totals = defaultdict(lambda:[0,0,0])
            self.live = []
            for key, (up,down,rtt) in current.items():
                ip, port, sk = key
                old = (self.prev or {}).get(key)
                # 第一次只记基线，重启面板时不重复计算已有连接。
                before = old or ((0,0) if self.prev is not None else (up,down))
                du, dd = max(0,up-before[0]), max(0,down-before[1])
                row = totals[ip]
                row[0] += du
                row[1] += dd
                row[2] += int(old is None)
                self.live.append(dict(ip=ip,port=port,rtt=rtt,up=up,down=down,tx=round(du/dt),rx=round(dd/dt)))
            self.db.executemany('''INSERT INTO daily VALUES(?,?,?,?,?,?,?) ON CONFLICT(day,ip)
              DO UPDATE SET up=up+excluded.up,down=down+excluded.down,n=n+excluded.n,last=excluded.last''',
              [(today,ip,*vals,now,now) for ip,vals in totals.items()])
            self.rates.append([now,round(sum(x[0] for x in totals.values())/dt),round(sum(x[1] for x in totals.values())/dt)])
            self.prev,self.last,self.info,self.error = current,now,info,''

    def add_visit(self, now, event, account=''):
        with self.lock, self.db:
            self.db.execute('INSERT INTO visits(ts,ip,port,proto,host,target,account) VALUES(?,?,?,?,?,?,?)',(now,*event,account))
            self.db.execute('INSERT OR IGNORE INTO daily VALUES(?,?,0,0,0,?,?)',(day(now),event[0],now,now))
            self.db.execute('UPDATE daily SET last=max(last,?) WHERE ip=? AND day=?',(now,event[0],day(now)))

    def audit(self, action, result):
        with self.lock,self.db:
            self.append_audit(action,result)

    def append_audit(self, action, result):
        # 调用者已持有 lock 和事务，避免嵌套 SQLite 上下文提前提交策略。
        self.db.execute('INSERT INTO audit VALUES(?,?,?)',(int(time.time()),action,result))

    def snapshot(self, ip='', now=None):
        now = int(now or time.time())
        today = day(now)
        with self.lock:
            def rows(sql,*args):
                return self.db.execute(sql,args).fetchall()
            if ip:
                return dict(ip=ip,live=[r for r in self.live if r['ip']==ip],
                    days=rows('SELECT day,up,down,n,first,last FROM daily WHERE ip=? ORDER BY day DESC',ip),
                    hosts=rows('SELECT host,count(*),max(ts) FROM visits WHERE ip=? GROUP BY host ORDER BY count(*) DESC LIMIT 50',ip),
                    visits=rows('SELECT ts,port,proto,host,target FROM visits WHERE ip=? ORDER BY rowid DESC LIMIT 200',ip))
            return dict(info=self.info,last=self.last,error=self.error,journal=self.journal_error,busy=self.busy,
                limits=self.policies.read(today[:7]),limitsError=self.policies.problem,
                live=self.live,rates=list(self.rates),today=today,
                days=rows('SELECT day,sum(up),sum(down) FROM daily GROUP BY day ORDER BY day DESC'),
                ips=rows('''SELECT ip,sum(up),sum(down),sum(n),min(first),max(last),
                      sum(CASE WHEN day=? THEN up+down ELSE 0 END),
                      sum(CASE WHEN day>=? THEN up+down ELSE 0 END) FROM daily GROUP BY ip ORDER BY max(last) DESC''',today,today[:7]+'-01'),
                audit=rows('SELECT * FROM audit ORDER BY rowid DESC LIMIT 12'),
)


def collect(store,stop):
    while not stop.is_set():
        try:
            present = svc.installed()
            s = svc.status() if present else {}
            active = s.get('ActiveState') == 'active'
            current = {}
            if active:
                raw = svc.run('ss','-HntipeO','state','established','( sport = :443 )',timeout=5)
                current = sockets(raw, s['MainPID'])
            people=accounts.describe(accounts.read_config()) if present else []
            info = dict(users=people,stopped=svc.STOP.exists(),present=present,active=active,state=s.get('ActiveState','absent'),paused=svc.PAUSE.exists(),
                        logging=present and svc.logging_on(),memory=s.get('MemoryCurrent','0'),since=s.get('ActiveEnterTimestamp',''))
            store.sample(int(time.time()),current,info)
            store.policies.sync(store.last_day[:7],present)
        except Exception as exc:
            store.error='采样失败，显示上次数据 · '+type(exc).__name__
            store.prev=None
        stop.wait(2)


def read_journal(store,proc):
    for line in proc.stdout:
        try:
            entry=json.loads(line)
            event=access(str(entry['MESSAGE']))
            if event:
                who=re.search(r' email: vp-([a-z][a-z0-9_-]{0,31})@account\.invalid\s*$',str(entry['MESSAGE']))
                store.add_visit(int(entry['__REALTIME_TIMESTAMP'])//1000000,event,who[1] if who else 'default')
        except (ValueError,KeyError,TypeError):
            continue


def follow(store,stop):
    # journalctl 空闲时会一直阻塞读行。收到退出信号后主动结束本次创建的子进程。
    while not stop.is_set():
        try:
            with subprocess.Popen(['journalctl','--no-pager','-n','0','-f','-u',svc.UNIT,'-o','json','--output-fields=MESSAGE,_PID'],
                                  stdout=subprocess.PIPE,text=True,errors='replace') as proc:
                store.journal_error=''
                reader=threading.Thread(target=read_journal,args=(store,proc))
                reader.start()
                try:
                    while reader.is_alive() and not stop.wait(.25):
                        pass
                finally:
                    if proc.poll() is None:
                        proc.terminate()
                        try:
                            proc.wait(timeout=3)
                        except subprocess.TimeoutExpired:
                            proc.kill()
                    reader.join()
        except OSError:
            pass
        store.journal_error='访问日志读取中断，正在重连'
        stop.wait(5)
