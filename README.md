# VPS-Monitor

> fork 自 [imlilian/vps-probe](https://github.com/imlilian/vps-probe)（原作者 imlilian），
> 保留原功能、源码署名与原作者信息，在此基础上二次开发：新增 Windows agent 支持，
> 发布地址指向本仓库。

** 此仓库侧重个人使用，不建议在生产环境部署。**

轻量 VPS 监控：一个 hub 管一队节点，附带管理后台与公开状态页。Rust + SQLite，
单个静态链接二进制，无运行时依赖，常驻内存数 MB。

- 秒级采集与实时看板；延迟 / 重传 / 丢包分开记，不混成一个数
- 公开状态页可选；掉线、流量、到期、登录可推送到 Telegram / Webhook / 邮件
- 自托管，数据在自己手里；节点只需要能访问 hub

## 许可

MIT
