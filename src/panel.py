"""按 PANEL_HOST 监听。浏览器可直连或经 SSH 转发访问，操作只接受预定义命令。"""
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from http.cookies import SimpleCookie
from urllib.parse import parse_qs
import hmac, ipaddress, json, secrets, threading, time, signal
from pathlib import Path
import sys

if __name__ == '__main__' and not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import service as svc, monitor, accounts, history, PanelInputError, PanelOperationError, explain_error

ASSETS = {'/': ('index.html','text/html'), '/app.js': ('app.js','text/javascript'), '/style.css':('style.css','text/css'),
          '/favicon.svg':('favicon.svg','image/svg+xml')}
ACTIONS = {'start':'启动 VPN', 'stop':'停止 VPN', 'restart':'重启 VPN', 'add-user':'新增账号', 'limit':'调整限速', 'pause':'暂停 VPN', 'resume':'继续 VPN', 'install':'安装 VPN', 'uninstall':'卸载 VPN',
           'log-on':'开启访问记录', 'log-off':'关闭访问记录'}


def report_error(context,exc):
    # 不记录请求内容、管理入口、命令参数或异常原文。
    frame=exc.__traceback__
    while frame.tb_next:
        frame=frame.tb_next
    print(f'{context} {type(exc).__name__} · {frame.tb_frame.f_code.co_name}:{frame.tb_lineno}',file=sys.stderr,flush=True)


class App:
    def __init__(self, config, store, preview=False):
        self.config,self.store,self.preview = config,store,preview
        self.base = '/' + svc.clean_prefix(config['PANEL_PREFIX']) + '/'
        self.sessions = {}
        self.failed = []
        self.guard = threading.Lock()
        self.action_lock = threading.Lock()

    def password(self, password):
        return isinstance(password,str) and hmac.compare_digest(password.encode(),self.config['PANEL_PASSWORD'].encode())

    def login(self, password):
        with self.guard:
            now=time.monotonic()
            self.failed=[t for t in self.failed if t > now-60]
            if len(self.failed)>=8:
                raise PanelInputError('登录尝试过于频繁，请等 1 分钟再试')
            if not self.password(password):
                self.failed.append(now)
                return None
            self.sessions={k:v for k,v in self.sessions.items() if v[0]>now}
            sid,csrf=secrets.token_urlsafe(32),secrets.token_urlsafe(32)
            self.sessions[sid]=(now+8*3600,csrf)
            return sid,csrf

    def operate(self, key, data):
        if self.preview:
            return 403,'演示模式只能查看，无法更改 VPN'
        if not isinstance(key,str) or key not in ACTIONS:
            return 403,'面板不支持这项操作，请刷新页面后再试'
        if key in ('install','uninstall','log-on','log-off','add-user','limit') and not self.password(data.get('password')):
            return 403,'请重新输入面板密码'
        if key == 'uninstall' and data.get('confirm')!='DELETE /root/my-vpn':
            return 400,'卸载确认文字不匹配，请按提示逐字输入，注意空格和大小写'
        if not self.action_lock.acquire(False):
            return 409,'另一项操作正在执行，请等操作记录显示结果后再试'
        label=ACTIONS[key]
        if key in ('add-user','limit'):
            try:
                label+=' · '+accounts.validate(data.get('user'))
            except PanelInputError as err:
                self.action_lock.release()
                return 400,str(err)
        self.store.busy=label
        def worker():
            try:
                self.store.audit(label,'开始')
                if key in ('start','stop','restart','pause','resume'):
                    svc.control(key)
                elif key in ('add-user','limit'):
                    accounts.manage(key,data['user'],data.get('up',0),data.get('down',0))
                elif key in ('log-on','log-off'):
                    svc.set_logging(key=='log-on')
                elif key=='uninstall':
                    self.store.policies.uninstall(self.config['SERVER_IP'],data.get('confirm',''))
                else:
                    svc.execute_script(key,self.config['SERVER_IP'],data.get('confirm',''))
                self.store.audit(label,'已完成')
            except Exception as e:
                report_error(label,e)
                self.store.audit(label,'失败 · '+explain_error(e))
            finally:
                self.store.busy=''
                self.action_lock.release()
        threading.Thread(target=worker,daemon=False).start()
        return 202,f'已提交「{label}」，请在操作记录中查看执行结果。'


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):
        pass

    def setup(self):
        super().setup()
        self.connection.settimeout(8)

    def reply(self,code,obj,mime='application/json',cookie=None,location=None):
        data = obj if isinstance(obj,bytes) else json.dumps(obj,ensure_ascii=False).encode()
        self.responding=True
        self.send_response(code)
        self.send_header('Content-Type',mime+'; charset=utf-8')
        if code>=400 and isinstance(obj,dict) and 'error' in obj:
            self.send_header('X-Panel-Error','1')
        self.send_header('Content-Length',str(len(data)))
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Security-Policy',"default-src 'self'; frame-ancestors 'none'; object-src 'none'; base-uri 'none'; form-action 'none'")
        if mime=='application/yaml':
            self.send_header('Content-Disposition','attachment; filename="clash.yaml"')
        if location is not None:
            self.send_header('Location',location)
        if cookie:
            self.send_header('Set-Cookie','vp_sid='+cookie+'; Path='+self.server.app.base+'; HttpOnly; SameSite=Strict')
        self.end_headers()
        if self.command!='HEAD':
            self.wfile.write(data)

    def reject_request(self,code,body):
        self.reply(code,body)
        # 提前拒绝 POST 后，读掉有界的剩余请求体，避免 Windows 在关闭连接时丢弃响应。
        if self.command=='POST':
            try:
                size=int(self.headers.get('Content-Length','0'))
                if 0 < size <= 1048576:
                    self.connection.settimeout(0.5)
                    self.rfile.read(size)
            except (ValueError,OSError):
                pass

    def handle_request(self):
        app = self.server.app
        path,_,query=self.path.partition('?')
        if self.command in ('GET','HEAD') and path==app.base[:-1]:
            return self.reply(301,b'',location=app.base)
        if not path.startswith(app.base):
            return self.reject_request(404,b'')
        route=path[len(app.base)-1:]
        host=self.headers.get('Host')
        post=self.command=='POST'
        if len(self.headers.get_all('Host',[]))!=1 or host not in self.server.allowed_hosts:
            return self.reject_request(403,{'error':'访问地址与面板配置不符，请核对服务器地址和端口'})
        if post and (self.headers.get_all('Origin')!=['http://'+host] or self.headers.get('Content-Type')!='application/json'):
            return self.reject_request(403,{'error':'请求来源或格式不符合要求，请从面板原页面提交'})
        if not post and route in ASSETS:
            name,mime=ASSETS[route]
            return self.reply(200,(svc.ROOT / 'static' / name).read_bytes(),mime)
        if post:
            try:
                size=int(self.headers.get('Content-Length','0'))
            except ValueError:
                size=0
            if size<=0:
                return self.reply(400,{'error':'请求数据为空或长度无效，请刷新页面后重新提交'})
            if size > (1048576 if route=='/api/import' else 2048):
                return self.reject_request(413,{'error':'请求数据过大，请减少提交的内容'})
            try:
                body=json.loads(self.rfile.read(size))
            except (ValueError,RecursionError):
                return self.reply(400,{'error':'请求数据不完整或无法解析，请刷新页面后重新提交'})
            if not isinstance(body,dict):
                return self.reply(400,{'error':'请求数据格式不正确，需要一个 JSON 对象，请核对面板版本'})
            if route=='/api/login':
                try:
                    login=app.login(body.get('password'))
                except PanelInputError as exc:
                    return self.reply(429,{'error':str(exc)})
                if not login:
                    return self.reply(401,{'error':'面板密码不正确，请检查大小写后重新输入'})
                return self.reply(200,{'csrf':login[1]},cookie=login[0])
        cookie=SimpleCookie(self.headers.get('Cookie',''))
        sid=cookie['vp_sid'].value if 'vp_sid' in cookie else ''
        expire,csrf=app.sessions.get(sid,(0,''))
        if expire<=time.monotonic():
            return self.reply(401,{'error':'请登录'})
        if post:
            if not hmac.compare_digest(self.headers.get('X-CSRF',''),csrf):
                return self.reply(403,{'error':'页面验证已失效，请刷新面板后再试'})
            if app.preview and route in ('/api/ip-limit','/api/client','/api/import'):
                return self.reply(403,{'error':'演示模式只能查看，无法执行这项操作'})
            if route=='/api/ip-limit':
                if not app.password(body.get('password')):
                    return self.reply(403,{'error':'面板密码不正确，请重新输入后再保存限制'})
                if not app.action_lock.acquire(False):
                    return self.reply(409,{'error':'正在执行服务操作，请稍后再试'})
                try:
                    policy=app.store.policies.update(body,monitor.day(time.time())[:7])
                finally:
                    app.action_lock.release()
                return self.reply(200,{'policy':policy})
            if route=='/api/ips':
                return self.reply(200,app.store.ip_page(body))
            if route=='/api/search':
                return self.reply(200,history.search(app.store,body))
            if route=='/api/audit':
                return self.reply(200,history.paginate(app.store,body,audit=True))
            if route=='/api/import':
                if not app.password(body.get('password')) or body.get('consent') is not True:
                    return self.reply(403,{'error':'请确认用户授权和面板密码'})
                name=accounts.validate(body.get('user'))
                if name not in accounts.users(accounts.read_config()):
                    return self.reply(400,{'error':'请选择已有账号'})
                try:
                    result=history.import_rows(app.store,name,body['records'])
                except (ValueError,TypeError,KeyError):
                    return self.reply(400,{'error':'请检查日期、网址或敏感参数，整批未写入'})
                app.store.audit('导入浏览记录 · '+name,'新增 '+str(result['added'])+' 条')
                return self.reply(200,result)
            if route=='/api/client':
                if not app.password(body.get('password')):
                    return self.reply(403,{'error':'面板密码不正确，请重新输入后再下载'})
                if not app.action_lock.acquire(False):
                    return self.reply(409,{'error':'正在执行服务操作，请稍后再试'})
                try:
                    data=accounts.client(app.config['SERVER_IP'],body.get('user','default'))
                    app.store.audit('下载客户端配置','校验通过')
                except PanelInputError as exc:
                    return self.reply(409,{'error':str(exc)+'，已取消下载'})
                except (KeyError,ValueError,OSError,IndexError,TypeError):
                    return self.reply(409,{'error':'当前客户端配置缺失或和服务端不一致，已阻止下载'})
                finally:
                    app.action_lock.release()
                return self.reply(200,data,'application/yaml')
            if route=='/api/logout':
                app.sessions.pop(sid,None)
                return self.reply(200,{},cookie='expired; Max-Age=0')
            if route=='/api/action':
                code,message=app.operate(body.get('action',''),body)
                return self.reply(code,{'error' if code>=400 else 'message':message})
        elif route=='/api/status':
            return self.reply(200,dict(app.store.snapshot(),csrf=csrf,preview=app.preview,server=app.config['SERVER_IP']))
        elif route=='/api/ip':
            addresses=parse_qs(query,keep_blank_values=True).get('ip',[])
            if len(addresses)!=1 or not addresses[0]:
                return self.reply(400,{'error':'查看详情需要一个来源 IP，请重新从列表选择'})
            try:
                ip=str(ipaddress.ip_address(addresses[0]))
            except ValueError:
                return self.reply(400,{'error':'来源 IP 格式无效，请选择完整的 IPv4 或 IPv6 地址'})
            return self.reply(200,app.store.snapshot(ip))
        self.reply(404,{'error':'找不到接口，请刷新页面并确认面板前后端版本一致'})

    def do_GET(self):
        self.responding=False
        try:
            self.handle_request()
        except (ConnectionError,TimeoutError):
            return
        except Exception as exc:
            if isinstance(exc,PanelInputError):
                code=400
            elif isinstance(exc,PanelOperationError):
                code=409
            else:
                code=500
                report_error('面板请求异常',exc)
            if not self.responding:
                try:
                    self.reply(code,{'error':explain_error(exc)})
                except (ConnectionError,TimeoutError):
                    pass
    do_POST=do_GET
    do_HEAD=do_GET


def server(app, port):
    host=app.config.get('PANEL_HOST','127.0.0.1') if app is not None else '127.0.0.1'
    http=ThreadingHTTPServer((host,port),Handler)
    # 云主机公网地址可能经 NAT 映射，监听所有网卡时仅接受配置的公网地址和 SSH 回环入口。
    addresses={'127.0.0.1',app.config['SERVER_IP']} if host=='0.0.0.0' else {host}
    http.allowed_hosts={f'{address}:{http.server_port}' for address in addresses}
    http.app=app
    return http


def foreground(config):
    stop=threading.Event()
    def request_stop(*_):
        stop.set()

    signals=[signal.SIGINT,signal.SIGTERM]
    if hasattr(signal,'SIGHUP'):
        signals.append(signal.SIGHUP)
    previous={sig:signal.signal(sig,request_stop) for sig in signals}
    try:
        serve(config,stop)
    finally:
        for sig,handler in previous.items():
            signal.signal(sig,handler)


def serve(config,stop):
    store=monitor.Store(svc.STATE/'traffic.sqlite')
    app=App(config,store)
    workers=[]
    try:
        with server(app,int(config['PANEL_PORT'])) as http:
            # 退出时先等待已接收的请求，再等待它们启动的操作，最后关闭数据库。
            http.daemon_threads=False
            http.timeout=0.3
            if svc.installed():
                people=accounts.describe(accounts.read_config())
                if any(r['up'] or r['down'] for r in people) or accounts.QOS_CAP.exists():
                    accounts.apply_rules(people)
            for task in (monitor.collect,monitor.follow):
                worker=threading.Thread(target=task,args=(store,stop))
                worker.start()
                workers.append(worker)
            address=http.server_address[0]
            if not ipaddress.IPv4Address(address).is_loopback:
                print('注意：管理面板使用明文 HTTP，请限制管理端口的访问来源。',flush=True)
            print(f'面板已启动，监听 {address}:{http.server_port}。按 Ctrl+C 退出面板。',flush=True)
            while not stop.is_set():
                http.handle_request()
    finally:
        stop.set()
        for worker in workers:
            worker.join()
        with app.action_lock:
            store.db.close()
        print('面板已退出。',flush=True)


if __name__=='__main__':
    import deploy
    deploy.main(['run'])
