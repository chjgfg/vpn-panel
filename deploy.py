"""在 Linux 上注册面板，变更前核对项目、运行目录和现有服务。"""
import json, os, platform, shutil, sys, time, re, subprocess
from pathlib import Path
from src import service as svc

UNIT_FILE=Path('/etc/systemd/system') / svc.PANEL
MARK='# vpn-panel managed v1\n'


def unit(root):
    # 对空格、引号和 systemd 的说明符做转义，禁止无法安全传入的控制字符。
    if any(ord(c)<32 for c in str(root)):
        raise ValueError('目录名不能包含控制字符')
    path=str(root / 'src' / 'panel.py').replace('\\','\\\\').replace('"','\\"').replace('%','%%').replace('$','$$')
    return MARK+f'''[Unit]
Description=Private VPN panel
After=network.target
[Service]
Type=notify
ExecStart=/usr/bin/python3 -B -u "{path}"
User=root
UMask=0077
PrivateTmp=yes
NoNewPrivileges=yes
TimeoutStartSec=40s
TimeoutStopSec=30s
Restart=no
[Install]
WantedBy=multi-user.target
'''


def check():
    if sys.platform!='linux' or os.geteuid()!=0 or platform.machine() not in ('arm64','aarch64'):
        raise SystemExit('需要 ARM64 Linux 和 root')
    for dep in ('systemctl','ss','journalctl','script','bash','python3'):
        if not shutil.which(dep):
            raise SystemExit('缺少 '+dep)
    for directory in (svc.ROOT,*svc.ROOT.parents):
        if directory.stat().st_uid or directory.stat().st_mode & 0o022:
            raise SystemExit('项目及其父目录必须归 root 控制且不可被他人写入')
    if svc.ROOT==svc.BASE or svc.BASE in svc.ROOT.parents:
        raise SystemExit('项目不能放在 VPN 运行目录内')
    folders = [svc.ROOT / name for name in ('src', 'scripts', 'static')]
    for file in [*folders, svc.ROOT / 'deploy.py', *(p for d in folders for p in d.iterdir())]:
        if file.is_symlink() or file.stat().st_uid or file.stat().st_mode & 0o022:
            raise ValueError('项目文件权限不安全 '+file.name)
    cfg=svc.settings()
    for name in svc.HASHES:
        svc.run('/bin/bash','-n',str(svc.verify_script(name)))
    for path in (UNIT_FILE,svc.DROP):
        if path.is_symlink() or path.parent.is_symlink() or (path.exists() and not path.read_text().startswith(MARK)):
            raise SystemExit('发现外部管理的同名服务或链接，终止')
    if svc.STATE.is_symlink() or (svc.STATE.exists() and (svc.STATE.stat().st_uid or svc.STATE.stat().st_mode & 0o077)):
        raise SystemExit('状态目录权限不安全')
    if not UNIT_FILE.exists() and svc.ctl('show',svc.PANEL,'-p','LoadState','--value')!='not-found':
        raise SystemExit('同名面板服务已存在')
    present=svc.installed()
    if present:
        s=svc.status()
        if s.get('ActiveState') not in ('active','inactive','failed'):
            raise ValueError('请等待服务状态稳定')
        actual=json.loads((svc.BASE/'clash.yaml').read_bytes())['proxies'][0]['server']
        if actual!=cfg['SERVER_IP']:
            raise ValueError('现有客户端地址与 .env 不一致')
    elif svc.ctl('show',svc.UNIT,'-p','LoadState','--value')!='not-found':
        raise SystemExit('发现不属于本项目的代理服务')
    print('CHECK OK · 服务已安装' if present else 'CHECK OK · 未安装 VPN')
    return present


def apply():
    present=check()
    active=present and svc.status()['ActiveState']=='active'
    prior=UNIT_FILE.exists()
    if prior and UNIT_FILE.read_text()==unit(svc.ROOT) and svc.DROP.exists() and svc.DROP.read_text()==svc.DROP_TEXT:
        print('重新加载当前面板，运行中的 VPN 会联动重启')
        svc.ctl('restart',svc.PANEL,timeout=150)
        return
    svc.STATE.mkdir(mode=0o700,exist_ok=True)
    backup=svc.STATE/('before-'+str(time.time_ns()))
    backup.mkdir(mode=0o700)
    for path in (UNIT_FILE,svc.DROP):
        if path.exists():
            svc.atomic(backup/path.name,path.read_bytes())
    if present:
        svc.atomic(backup/'my-vpn.service.original',(svc.BASE/svc.UNIT).read_bytes())
        svc.atomic(backup/'original-status.txt',svc.ctl('show',svc.UNIT,'-p','ActiveState,MainPID,UnitFileState,DropInPaths,BindsTo,After').encode())
    svc.atomic(backup/'state.json',json.dumps({'active':active,'paused':svc.PAUSE.exists(),'prior':prior}).encode())
    print('BACKUP',backup,flush=True)
    if present and not active and not prior:
        svc.atomic(svc.PAUSE,b'paused\n')
    try:
        svc.DROP.parent.mkdir(mode=0o755,exist_ok=True)
        svc.atomic(UNIT_FILE,unit(svc.ROOT).encode(),0o644)
        # 首次接管先让面板就绪，再让 systemd 加载绑定，避免运行中的 VPN 失去依赖。
        svc.ctl('enable',svc.PANEL)
        svc.atomic(svc.DROP,svc.DROP_TEXT.encode(),0o644)
        svc.ctl('restart' if prior else 'start',svc.PANEL,timeout=150)
        svc.ctl('daemon-reload')
        svc.ctl('is-active','--quiet',svc.PANEL)
        if present and svc.PANEL not in svc.ctl('show',svc.UNIT,'-p','BindsTo','--value').split():
            raise RuntimeError('服务联动未生效')
        if active:
            for _ in range(30):
                if svc.status()['ActiveState']=='active':
                    break
                time.sleep(.5)
            else:
                raise RuntimeError('代理未恢复')
    except BaseException:
        restore(backup)
        raise
    print('PANEL OK · 仅回环地址，未开放公网端口')


def restore(backup):
    if backup.parent!=svc.STATE or not re.fullmatch(r'before-\d+',backup.name) or backup.is_symlink():
        raise SystemExit('备份路径无效')
    meta=json.loads((backup/'state.json').read_bytes())
    for path in (UNIT_FILE,svc.DROP):
        if path.is_symlink() or (path.exists() and not path.read_text().startswith(MARK)):
            raise ValueError('拒绝覆盖无关服务')
    if not meta['prior'] and UNIT_FILE.exists():
        svc.ctl('disable',svc.PANEL)
    for path in (svc.DROP,UNIT_FILE):
        copy=backup/path.name
        if copy.exists():
            svc.atomic(path,copy.read_bytes(),0o644)
        else:
            path.unlink(missing_ok=True)
    if meta['paused']:
        svc.atomic(svc.PAUSE,b'paused\n')
    else:
        svc.PAUSE.unlink(missing_ok=True)
    svc.ctl('daemon-reload')
    if meta['prior']:
        svc.ctl('restart',svc.PANEL,timeout=150)
    else:
        os_result=subprocess.run(['systemctl','stop',svc.PANEL],capture_output=True,timeout=100)
        if os_result.returncode and svc.ctl('show',svc.PANEL,'-p','ActiveState','--value')=='active':
            raise RuntimeError('面板未停止')
    if svc.installed():
        svc.ctl('start' if meta['active'] else 'stop',svc.UNIT,timeout=100)
    print('已恢复部署前的服务联动设置，未卸载 VPN')


if __name__=='__main__':
    os.umask(0o077)
    args=sys.argv[1:]
    if args==['check']:
        check()
    elif args==['apply']:
        apply()
    elif len(args)==2 and args[0]=='rollback':
        restore(Path(args[1]))
    else:
        raise SystemExit('python3 -B deploy.py check | apply | rollback 备份路径')
