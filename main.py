"""手动启动和 Rust 面板共用的前台入口。"""
import sys


if __name__ == '__main__':
    if len(sys.argv) != 1:
        raise SystemExit('用法：python3 main.py')
    sys.dont_write_bytecode = True
    import deploy

    deploy.main(['run'])
