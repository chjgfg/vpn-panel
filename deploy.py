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
ConditionPathExists=!{svc.PROJECT_STOP}
[Service]
Type=notify
ExecStart=/usr/bin/python3 -B -u "{path}"
User=root
UMask=0077
PrivateTmp=yes
NoNewPrivileges=yes
TimeoutStartSec=40s
TimeoutStopSec=30s
Restart=on-failure
RestartSec=5s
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


def require_independent():
    deps=svc.ctl('show',svc.UNIT,'-p','BindsTo,Requires,PartOf','--value').split()
    if svc.PANEL in deps:
        raise RuntimeError('仍有面板依赖，已阻止面板重启。请检查额外的 systemd 配置')


def project(action):
    if action not in ('stop','start') or sys.platform != 'linux' or os.geteuid()!=0:
        raise SystemExit('请在 Ubuntu 上以 root 执行 start 或 stop')
    for path,text in ((UNIT_FILE,unit(svc.ROOT)),(svc.DROP,svc.DROP_TEXT)):
        if path.is_symlink() or not path.is_file() or path.read_text()!=text:
            raise SystemExit('请先在当前项目目录执行 deploy.py apply')
    if svc.STATE.is_symlink() or svc.STATE.stat().st_uid or svc.STATE.stat().st_mode & 0o077:
        raise SystemExit('状态目录权限不安全')
    if action=='stop':
        # 先关管理入口，阻止新的控制请求。独立标志保留原有暂停/停止选择。
        svc.atomic(svc.PROJECT_STOP,b'stopped\n')
        svc.ctl('stop',svc.PANEL,timeout=100)
        if svc.installed():
            svc.ctl('stop',svc.UNIT,timeout=100)
        print('整个项目已停止，原有 VPN 暂停和停止标志保留')
    else:
        svc.PROJECT_STOP.unlink(missing_ok=True)
        svc.ctl('start',svc.PANEL,timeout=100)
        svc.ctl('is-active','--quiet',svc.PANEL)
        svc.start_if_enabled()
        print('面板已启动，VPN 按原有状态处理')


def reload_panel(present,prior,pid):
    # 先让 PID 1 丢弃旧版 BindsTo 边，再操作面板，否则首次升级就会断线。
    svc.ctl('daemon-reload')
    if present:
        require_independent()
    svc.ctl('enable',svc.PANEL)
    if not svc.PROJECT_STOP.exists():
        svc.ctl('restart' if prior else 'start',svc.PANEL,timeout=150)
        svc.ctl('is-active','--quiet',svc.PANEL)
    if pid:
        current=svc.status()
        if current['ActiveState']!='active' or current['MainPID']!=pid:
            raise RuntimeError('部署期间 VPN 进程发生变化，请检查服务日志')


def apply():
    present=check()
    current=svc.status() if present else {}
    active=current.get('ActiveState')=='active'
    pid=current['MainPID'] if active else None
    prior=UNIT_FILE.exists()
    if prior and UNIT_FILE.read_text()==unit(svc.ROOT) and svc.DROP.exists() and svc.DROP.read_text()==svc.DROP_TEXT:
        reload_panel(present,prior,pid)
        print('面板配置已生效，未请求重启 VPN')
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
    svc.atomic(backup/'state.json',json.dumps({'active':active,'paused':svc.PAUSE.exists(),'stopped':svc.STOP.exists(),
        'project_stopped':svc.PROJECT_STOP.exists(),'prior':prior}).encode())
    print('BACKUP',backup,flush=True)
    if present and not active and not prior and not svc.STOP.exists() and not svc.PAUSE.exists():
        svc.atomic(svc.PAUSE,b'paused\n')
    try:
        svc.DROP.parent.mkdir(mode=0o755,exist_ok=True)
        svc.atomic(UNIT_FILE,unit(svc.ROOT).encode(),0o644)
        svc.atomic(svc.DROP,svc.DROP_TEXT.encode(),0o644)
        reload_panel(present,prior,pid)
    except BaseException:
        restore(backup,failed_apply=True)
        raise
    print('PANEL OK · 仅回环地址，未开放公网端口')


def restore(backup,failed_apply=False):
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
    for key,marker in (('paused',svc.PAUSE),('stopped',svc.STOP),('project_stopped',svc.PROJECT_STOP)):
        if key not in meta:
            continue
        if meta[key]:
            svc.atomic(marker,b'1\n')
        else:
            marker.unlink(missing_ok=True)
    svc.ctl('daemon-reload')
    if meta['prior']:
        # 升级失败时禁止重启刚恢复旧强依赖的面板。保留运行中的 Xray。
        if not failed_apply and not svc.PROJECT_STOP.exists():
            svc.ctl('restart',svc.PANEL,timeout=150)
    else:
        os_result=subprocess.run(['systemctl','stop',svc.PANEL],capture_output=True,timeout=100)
        if os_result.returncode and svc.ctl('show',svc.PANEL,'-p','ActiveState','--value')=='active':
            raise RuntimeError('面板未停止')
    if not failed_apply and svc.installed():
        svc.ctl('start' if meta['active'] else 'stop',svc.UNIT,timeout=100)
    print('已恢复部署前的服务联动设置，未卸载 VPN')


if __name__=='__main__':
    os.umask(0o077)
    args=sys.argv[1:]
    if args==['check']:
        check()
    elif args==['apply']:
        apply()
    elif args in (['start'],['stop']):
        project(args[0])
    elif len(args)==2 and args[0]=='rollback':
        restore(Path(args[1]))
    else:
        raise SystemExit('python3 -B deploy.py check | apply | start | stop | rollback 备份路径')
