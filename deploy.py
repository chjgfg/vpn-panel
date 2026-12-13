"""Ubuntu 前台运行入口。检查环境，不注册面板服务。"""
import json, os, platform, shutil, sys
from src import service as svc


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
    for file in [*folders, svc.ROOT / 'main.py', svc.ROOT / 'deploy.py', *(p for d in folders for p in d.iterdir())]:
        if file.is_symlink() or file.stat().st_uid or file.stat().st_mode & 0o022:
            raise ValueError('项目文件权限不安全 '+file.name)
    cfg=svc.settings()
    for name in svc.HASHES:
        svc.run('/bin/bash','-n',str(svc.verify_script(name)))
    if svc.STATE.is_symlink() or (svc.STATE.exists() and (svc.STATE.stat().st_uid or svc.STATE.stat().st_mode & 0o077)):
        raise SystemExit('状态目录权限不安全')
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
    return cfg


def main(args):
    if args not in (['check'],['run']):
        raise SystemExit('用法：python3 -B -u deploy.py run 或 python3 -B deploy.py check')
    os.umask(0o077)
    config=check()
    if args==['run']:
        from src import panel
        svc.STATE.mkdir(mode=0o700,exist_ok=True)
        panel.foreground(config)


if __name__=='__main__':
    main(sys.argv[1:])
