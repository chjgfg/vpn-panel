"""SQLite 日志检索和自愿导入。只读已选的 HTTP(S) URL，不接触浏览器配置目录。"""
from datetime import datetime, timedelta, timezone
from urllib.parse import urlsplit, parse_qsl
import ipaddress
import re
import time
from src import PanelInputError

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


def boundary(value, end=False):
    # 结束值包含所选的整天、整分钟或整秒，SQL 使用半开区间。
    if not isinstance(value,str) or not re.fullmatch(r'\d{4}-\d\d-\d\d(?:T\d\d:\d\d(?::\d\d)?)?',value):
        raise PanelInputError('请输入有效的北京时间')
    try:
        dt = datetime.fromisoformat(value).replace(tzinfo=ZONE)
    except ValueError:
        raise PanelInputError('日期或时间不存在，请检查所选的年月日和时分') from None
    if not 1970 <= dt.year <= 2200:
        raise PanelInputError('年份需在 1970 到 2200 之间')
    return int(dt.timestamp()) + ({10:86400,16:60,19:1}[len(value)] if end else 0)


def paginate(store, filters, *, audit=False, conditions=(), params=()):
    page = filters.get('page',1)
    size = filters.get('size',5 if audit else PAGE)
    anchor = filters.get('anchor')
    if type(page) is not int or not 1<=page<=10000000:
        raise PanelInputError('页码必须是从 1 开始的正整数，请重新输入')
    if type(size) is not int or size not in ((5,10,20) if audit else (20,50,100,200)):
        raise PanelInputError('每页条数不支持，请从分页栏的下拉框重新选择')
    if anchor is not None and (type(anchor) is not int or not 0<=anchor<2**63):
        raise PanelInputError('分页位置已失效，请回到第 1 页重新查询')
    if audit:
        table,columns,order = 'audit','ts,action,result','rowid DESC'
    else:
        table,columns,order = 'visits','ts,account,ip,proto,host,target,url','ts DESC,rowid DESC'
    with store.lock:
        # 翻页时沿用首次查询的最大行号，后续新增记录不会把原有行挤到下一页。
        if anchor is None:
            anchor=store.db.execute(f'SELECT coalesce(max(rowid),0) FROM {table}').fetchone()[0]
        clause=f' FROM {table} WHERE '+' AND '.join([*conditions,'rowid<=?'])
        args=[*params,anchor]
        total=store.db.execute('SELECT count(*)'+clause,args).fetchone()[0]
        page=min(page,max(1,(total+size-1)//size))
        rows=store.db.execute('SELECT '+columns+clause+f' ORDER BY {order} LIMIT ? OFFSET ?',
                              args+[size,(page-1)*size]).fetchall()
    return dict(total=total,page=page,size=size,rows=rows,anchor=anchor)


def search(store, filters, now=None):
    now = int(time.time() if now is None else now)
    def text(key,limit):
        value=filters.get(key,'')
        if not isinstance(value,str) or len(value)>limit:
            label={'q':'关键词','user':'账号','kind':'记录类型','ip':'来源 IP','host':'目标域名',
                   'proto':'协议','start':'开始时间','end':'结束时间'}[key]
            raise PanelInputError(f'请检查「{label}」，该项应为不超过 {limit} 个字符的文本')
        return value.strip()
    term,user,kind = text('q',512).lower(),text('user',64),text('kind',10)
    source,host,proto = text('ip',45),text('host',253).lower(),text('proto',5).lower()
    start,end = text('start',19),text('end',19)
    port=filters.get('port','')
    if kind not in ('','browser','proxy'):
        raise PanelInputError('记录类型无法识别，请重置筛选条件后重新选择')
    if proto not in ('','tcp','udp','http','https'):
        raise PanelInputError('协议无法识别，请选择 TCP、UDP、HTTP 或 HTTPS')
    if source:
        try:
            source=str(ipaddress.ip_address(source))
        except ValueError:
            raise PanelInputError('请填写完整的来源 IP，部分匹配请用关键词') from None
    if port!='':
        if not re.fullmatch('[0-9]{1,5}',str(port)) or not 1<=int(port)<=65535:
            raise PanelInputError('端口范围为 1 至 65535')
        port=int(port)
    lower=boundary(start) if start else None
    upper=boundary(end,True) if end else None
    if lower is not None and upper is not None and lower>=upper:
        raise PanelInputError('开始时间不能晚于结束时间')
    where=['ts>=?']
    args=[max(now-DAYS*86400,lower if lower is not None else 0)]
    for field,value in [('ts<?',upper),('account=?',('' if user=='~' else user) if user else None),
                        ('ip=?',source or None),('instr(lower(host),?)',host or None),
                        ('proto=?',proto or None),('target=?',port or None)]:
        if value is not None:
            where.append(field)
            args.append(value)
    if term:
        where.append('(instr(lower(ip),?) OR instr(lower(host),?) OR instr(lower(url),?))')
        args.extend([term]*3)
    if kind:
        where.append("url!=''" if kind=='browser' else "url=''")
    return dict(paginate(store,filters,conditions=where,params=args),days=DAYS)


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
