# 服务管理命令

各平台安装脚本均会自动注册为系统原生守护服务（开机自启、崩溃自动拉起）：

| 平台 | 查看状态 | 重启服务 | 查看日志 |
| :--- | :--- | :--- | :--- |
| **Linux (systemd)** | `systemctl status mnagent` | `systemctl restart mnagent` | `journalctl -u mnagent -f` |
| **OpenWrt (procd)** | `/etc/init.d/mnagent status` | `/etc/init.d/mnagent restart` | `logread -e mnagent` |
| **Windows (SCM)** | `Get-Service mnagent` | `Restart-Service mnagent` | 查看服务事件日志 |

---
