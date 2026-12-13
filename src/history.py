"""SQLite 日志检索和自愿导入。只读已选的 HTTP(S) URL，不接触浏览器配置目录。"""
from datetime import date, datetime, time as midnight, timedelta, timezone
from urllib.parse import urlsplit, parse_qsl
import ipaddress
import re
import time

ZONE = timezone(timedelta(hours=8))
PAGE = 50
DAYS = 7


def migrate(db):
    existing = {c[1] for c in db.execute('PRAGMA table_info(visits)')}
    with db:
        for col in ('account','url'):
            if col not in existing:
                db.execute(f"ALTER TABLE visits ADD COLUMN {col} TEXT NOT NULL DEFAULT ''")
        db.execute('CREATE INDEX IF NOT EXISTS account_time ON visits(account,ts)')
        db.execute("CREATE UNIQUE INDEX IF NOT EXISTS unique_url ON visits(account,ts,url) WHERE url<>''")


def boundary(day, end=False):
    value = date.fromisoformat(day) + timedelta(days=int(end))
    if not 1970 <= value.year <= 2200:
        raise ValueError('日期无效')
    return int(datetime.combine(value,midnight(),tzinfo=ZONE).timestamp())


def search(store, filters, now=None):
    now = int(time.time() if now is None else now)
    term = filters.get('q','').lower().strip()
    user = filters.get('user','')
    start, end = filters.get('start',''), filters.get('end','')
    kind = filters.get('kind','')
    page = int(filters.get('page',1))
    if len(term)>512 or len(user)>64 or page<1 or page>10000000 or kind not in ('','browser','proxy'):
        raise ValueError('筛选条件无效')
    if start and end and start > end:
        raise ValueError('开始日期晚于结束日期')
    where = ['ts>=?']
    args = [now-DAYS*86400]
    for field, value in [('ts>=?',boundary(start) if start else None),('ts<?',boundary(end,True) if end else None),('account=?',('' if user=='~' else user) if user else None)]:
        if value is not None:
            where.append(field)
            args.append(value)
    if term:
        where.append('(instr(ip,?) OR instr(lower(host),?) OR instr(lower(url),?))')
        args.extend([term]*3)
    if kind:
        where.append("url!=''" if kind=='browser' else "url=''")
    clause=' FROM visits WHERE '+' AND '.join(where)
    with store.lock:
        total=store.db.execute('SELECT count(*)'+clause,args).fetchone()[0]
        page=min(page, max(1,(total+PAGE-1)//PAGE))
        rows=store.db.execute('SELECT ts,account,ip,proto,host,target,url'+clause+
                              ' ORDER BY ts DESC,rowid DESC LIMIT ? OFFSET ?',args+[PAGE,(page-1)*PAGE]).fetchall()
    return dict(total=total,page=page,size=PAGE,rows=rows,days=DAYS)


def import_rows(store,account,records,now=None):
    now=int(time.time() if now is None else now)
    if not isinstance(records,list) or not 1<=len(records)<=500:
        raise ValueError('每批需 1 到 500 条')
    rows=[]
    for entry in records:
        if not isinstance(entry,dict):
            raise ValueError('记录格式错误')
        ts=entry['ts']
        url=entry['url']
        if type(ts)!=int or not now-DAYS*86400<=ts<=now+60 or not isinstance(url,str) or not 1<=len(url)<=4096:
            raise ValueError('时间或网址无效')
        parts=urlsplit(url)
        if (parts.scheme not in ('https','http') or not parts.hostname or parts.username is not None
                or any(ord(c)<33 for c in url) or '\\' in url or parts.port==0):
            raise ValueError('仅支持不含登录信息的 HTTP(S) 网址')
        for text in (parts.query,parts.fragment):
            if any(re.search('token|secret|password|auth|session|signature|^code$|^key$|api_key', k,re.I) for k,_ in parse_qsl(text,keep_blank_values=True)):
                raise ValueError('请先移除敏感参数')
        ip=str(ipaddress.ip_address(entry['ip'])) if entry.get('ip') else ''
        rows.append((ts,ip,0,parts.scheme,parts.hostname,parts.port or (443 if parts.scheme=='https' else 80),account,url))
    with store.lock,store.db:
        added=store.db.executemany('INSERT OR IGNORE INTO visits(ts,ip,port,proto,host,target,account,url) VALUES(?,?,?,?,?,?,?,?)',rows).rowcount
    return dict(added=added,duplicates=len(rows)-added)
