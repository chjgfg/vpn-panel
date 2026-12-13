"""Windows 入口。只上传允许清单中的文件，不覆盖服务器既有项目。"""
import base64, ipaddress, subprocess, sys, time, webbrowser
from urllib.error import HTTPError
from urllib.request import build_opener, ProxyHandler
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from src import service as svc

FILES=['src/__init__.py','src/accounts.py','src/history.py','src/iplimits.py','src/service.py','main.py','deploy.py','src/panel.py','src/monitor.py','scripts/install.sh','scripts/uninstall.sh',
       'static/style.css','static/favicon.svg','static/app.js','static/index.html','.env','.env.example','README.md','.gitignore','.gitattributes',
       'windows/launcher.py','windows/Open-Panel.cmd','windows/Open-SSH.cmd','tests/test_panel.py','tests/browser.py']
SSH=['ssh','-o','BatchMode=yes','-o','StrictHostKeyChecking=yes','-o','UpdateHostKeys=no',
     '-o','ProxyCommand=none','-o','ProxyJump=none','-o','ControlMaster=no','-o','ControlPath=none',
     '-o','ConnectTimeout=25','-o','ConnectionAttempts=2','-o','ServerAliveInterval=25','-o','ServerAliveCountMax=3']


def direct_shell():
    # 管理入口无需面板或 VPN 在线，也不需要面板密码。
    lines=(svc.ROOT/'.env').read_text(encoding='utf-8-sig').splitlines()
    addresses=[]
    for line in lines:
        key,sep,value=line.partition('=')
        if sep and key.strip()=='SERVER_IP':
            addresses.append(value.strip())
    if len(addresses)!=1:
        raise SystemExit('请在 .env 配置唯一的 SERVER_IP')
    host=str(ipaddress.IPv4Address(addresses[0]))
    return subprocess.call(SSH+['-o','ClearAllForwardings=yes',host])


def command(code, timeout=90):
    cfg=svc.settings()
    r=subprocess.run(SSH+[cfg['SERVER_IP'],'python3 -B -u -'],input=code.encode(),stdout=subprocess.PIPE,
                     stderr=subprocess.PIPE,timeout=timeout)
    if r.stdout:
        print(r.stdout.decode('utf-8','replace').strip())
    if r.returncode:
        # 不把远程解释器源代码或 .env 打印到终端。
        lines=r.stderr.decode('utf-8','replace').strip().splitlines()
        print('SSH/部署未完成',lines[-1][:180] if lines and len(lines[-1])<180 else r.returncode)
        raise SystemExit(r.returncode)


def upload():
    data={file:base64.b64encode((svc.ROOT/file).read_bytes()).decode() for file in FILES}
    return '''import os,base64,subprocess,sys
from pathlib import Path
os.umask(0o077)
base=Path('/root/vpn-panel')
if os.geteuid()!=0 or base.is_symlink() or base.exists():
    raise SystemExit('目标目录已存在或权限不足，未覆盖')
base.mkdir(mode=0o700)
files='''+repr(data)+'''
for name,encoded in files.items():
    path=base/name
    path.parent.mkdir(exist_ok=True,mode=0o700)
    raw=base64.b64decode(encoded)
    with path.open('xb') as f:
        f.write(raw)
    if path.read_bytes()!=raw:
        raise ValueError('传输校验失败')
print('UPLOAD OK',len(files))
sys.exit(subprocess.call(['python3','-B','-u',str(base/'deploy.py'),'check']))
'''


def panel_url(cfg):
    return f"http://127.0.0.1:{int(cfg['PANEL_PORT'])}/{svc.clean_prefix(cfg['PANEL_PREFIX'])}/"


def connect(open_page=True):
    cfg=svc.settings(connection_only=True)
    port=int(cfg['PANEL_PORT'])
    url=panel_url(cfg)
    proc=subprocess.Popen(SSH+['-o','ExitOnForwardFailure=yes','-N','-L',f'127.0.0.1:{port}:127.0.0.1:{port}',cfg['SERVER_IP']])
    try:
        deadline=time.monotonic()+66
        while time.monotonic()<deadline:
            if proc.poll() is not None:
                raise SystemExit('SSH 未连接。请检查网络或本地端口是否已被使用。')
            time.sleep(.3)
            try:
                with build_opener(ProxyHandler({})).open(url,timeout=1) as response:
                    if b'./app.js' in response.read() and proc.poll() is None:
                        break
            except HTTPError as error:
                if error.code==404:
                    raise SystemExit('面板入口不存在，请核对两端 .env 的 PANEL_PREFIX') from None
            except OSError:
                pass
        else:
            raise SystemExit('请在服务器项目目录前台启动面板，并核对两端 .env 的 PANEL_PREFIX 和 PANEL_PORT。')
        print('面板已连接','\n密码在项目 .env 的 PANEL_PASSWORD。关闭这个窗口只会断开管理隧道。')
        if open_page:
            webbrowser.open(url)
        proc.wait()
    finally:
        if proc.poll() is None:
            proc.terminate()


if __name__=='__main__':
    mode=sys.argv[1:] or ['open']
    if mode==['deploy']:
        command(upload(),timeout=220)
        print('已上传并检查。请在服务器项目目录运行 python3 main.py')
    elif mode==['open']:
        connect()
    elif mode==['ssh']:
        raise SystemExit(direct_shell())
    elif mode==['check']:
        command("import subprocess;subprocess.run(['python3','-B','/root/vpn-panel/deploy.py','check'],check=True)")
    else:
        raise SystemExit('python -B windows/launcher.py deploy | open | ssh | check')
