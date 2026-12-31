#!/bin/sh
# probe-hub 管理脚本（启动/停止/重启/看日志，nohup 后台运行）
#
# 用法:
#   ./probe.sh start                 启动（后台运行）
#   ./probe.sh start --site https://hub.example.com   带参数启动
#   ./probe.sh stop                  停止（先 SIGTERM，超时强杀）
#   ./probe.sh restart               重启
#   ./probe.sh restart --site ...    重启并带新参数
#   ./probe.sh status                 看是否在跑
#   ./probe.sh log                    实时跟踪日志（Ctrl+C 退出，不影响服务）
#   ./probe.sh reset-password        重置面板密码
#
# 布局（跟脚本同级）:
#   <脚本目录>/probe-hub      二进制
#   <脚本目录>/data/probe.db  数据库
#   <脚本目录>/logs/hub.log   日志（>10MB 自动轮转，留最近 7 个）

set -e

# 脚本所在目录 = 部署根目录（二进制、数据库、日志都跟脚本同级）
# 这样脚本放哪都能跑，不用硬编码 /opt/probe
ROOT=$(cd "$(dirname "$0")" && pwd)
BIN=$ROOT/probe-hub
DATA=$ROOT/data
LOG=$ROOT/logs
PID=$ROOT/hub.pid
LISTEN="127.0.0.1:28080"
LOG_FILE="$LOG/hub.log"

# 取子命令，其余参数原样传给 hub
if [ $# -eq 0 ]; then
    CMD=""
else
    CMD="$1"
    shift 2>/dev/null || shift
fi

is_running() {
    [ -f "$PID" ] && kill -0 "$(cat "$PID")" 2>/dev/null
}

do_start() {
    if is_running; then
        echo "probe-hub 已在运行 (PID $(cat "$PID"))"
        return 0
    fi

    mkdir -p "$DATA" "$LOG"

    # 日志轮转: 超 10MB 切一个，留最近 7 个
    if [ -f "$LOG_FILE" ] && [ "$(stat -c%s "$LOG_FILE" 2>/dev/null || echo 0)" -gt 10485760 ]; then
        mv "$LOG_FILE" "$LOG_FILE.$(date +%Y%m%d%H%M%S)"
        ls -t "$LOG"/hub.log.* 2>/dev/null | tail -n +8 | xargs -r rm -f
    fi

    # nohup 后台启动
    nohup "$BIN" \
        --listen "$LISTEN" \
        --db "$DATA/probe.db" \
        "$@" \
        >> "$LOG_FILE" 2>&1 &

    echo $! > "$PID"
    echo "probe-hub 已启动 (PID $(cat "$PID"))"
    echo "监听: $LISTEN"
    echo "日志: $LOG_FILE"

    # 1 秒后检查是否立刻退出（配置错/端口占用会立刻退）
    sleep 1
    if ! is_running; then
        echo "!! 进程启动后立刻退出了，最近日志:"
        tail -20 "$LOG_FILE"
        rm -f "$PID"
        return 1
    fi
}

do_stop() {
    if ! is_running; then
        echo "probe-hub 未运行"
        rm -f "$PID"
        return 0
    fi

    PID_NO=$(cat "$PID")
    echo "停止 probe-hub (PID $PID_NO)..."
    kill "$PID_NO" 2>/dev/null || true

    # 等最多 10 秒优雅退出
    i=0
    while kill -0 "$PID_NO" 2>/dev/null && [ $i -lt 10 ]; do
        sleep 1
        i=$((i+1))
    done

    # 还没死就强杀
    if kill -0 "$PID_NO" 2>/dev/null; then
        echo "优雅退出超时，强制终止"
        kill -9 "$PID_NO" 2>/dev/null || true
    fi

    rm -f "$PID"
    echo "probe-hub 已停止"
}

do_status() {
    if is_running; then
        echo "运行中 (PID $(cat "$PID"))"
        echo "监听: $LISTEN"
        echo "日志: $LOG_FILE"
    else
        echo "未运行"
    fi
}

do_log() {
    if [ ! -f "$LOG_FILE" ]; then
        echo "日志文件不存在: $LOG_FILE"
        return 1
    fi
    tail -f "$LOG_FILE"
}

do_reset_password() {
    if [ ! -f "$DATA/probe.db" ]; then
        echo "数据库不存在: $DATA/probe.db（先启动一次生成数据库）"
        return 1
    fi
    "$BIN" --db "$DATA/probe.db" --reset-password
}

case "$CMD" in
    start)
        do_start "$@"
        ;;
    stop)
        do_stop
        ;;
    restart)
        do_stop
        sleep 1
        do_start "$@"
        ;;
    status)
        do_status
        ;;
    log)
        do_log
        ;;
    reset-password)
        do_reset_password
        ;;
    *)
        echo "用法: $0 {start|stop|restart|status|log|reset-password}"
        echo ""
        echo "示例:"
        echo "  $0 start"
        echo "  $0 start --site https://hub.example.com"
        echo "  $0 restart --site https://hub.example.com"
        exit 1
        ;;
esac
