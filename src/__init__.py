"""Ubuntu 面板服务。"""
import json
import sqlite3
import subprocess


class PanelInputError(ValueError):
    """可直接展示的参数或服务状态提示，只使用预设文案。"""


class PanelOperationError(RuntimeError):
    """可直接展示的执行错误，禁止拼接命令输出或配置内容。"""


def explain_error(exc):
    if isinstance(exc,(PanelInputError,PanelOperationError)):
        return str(exc)
    if isinstance(exc,sqlite3.Error):
        return '面板数据库读写失败，请检查磁盘空间、数据库权限和占用情况'
    if isinstance(exc,(subprocess.TimeoutExpired,TimeoutError)):
        return '等待系统命令超时，请先核对 VPN 当前状态'
    if isinstance(exc,subprocess.CalledProcessError):
        return f'系统命令执行失败（退出码 {exc.returncode}），请检查 VPN 服务状态和系统日志'
    if isinstance(exc,PermissionError):
        return '面板权限不足，请检查运行账号和文件权限'
    if isinstance(exc,FileNotFoundError):
        return '找不到所需的文件或系统命令，请检查安装是否完整'
    if isinstance(exc,json.JSONDecodeError):
        return '无法解析配置或系统命令的返回数据，请检查配置格式和依赖版本'
    return '面板内部错误，请查看面板运行日志'
