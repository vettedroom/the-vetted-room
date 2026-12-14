"""进程级日志初始化 + 异常告警外推。

为什么需要基础配置（一次真实踩坑）：

uvicorn 默认的 ``LOGGING_CONFIG`` 只配置 ``uvicorn`` / ``uvicorn.error`` /
``uvicorn.access`` 三个 logger，而且都带 ``propagate: False``；它**不配置 root**。
于是 root 保持默认的 WARNING 级别，而我们自己的 ``vettedroom.*`` logger 只挂
propagate，日志向上冒泡到 root 后：

- WARNING/ERROR 有 ``logging.lastResort`` 兜底，能进 journald；
- INFO 会被直接丢弃，连一条记录都不留。

结果就是 ``logger.info("status list hydrated | ...")`` 明明执行了，
``journalctl | grep hydrated`` 却一行都抓不到——不是逻辑没跑，是被级别过滤了。

告警通道：
- 只推 ERROR/CRITICAL，后台守护线程 + 有界队列，请求线程零阻塞；
- 相同异常在窗口内只推一次，避免故障期间告警风暴；
- 推送前做脱敏（邮箱 / Bearer token / Stripe 密钥 / 长十六进制串 / URL 参数）；
- Webhook 与 SMTP 都是标准库实现，不引入任何新依赖；
- 通道自身故障只用 stderr 兜底，**绝不再调用 logging**（否则会递归）。
"""

from __future__ import annotations

import json
import logging
import os
import queue
import re
import smtplib
import socket
import sys
import threading
import time
import urllib.error
import urllib.request
from email.message import EmailMessage

from app.core.config import settings

_DEFAULT_FORMAT = "%(asctime)s %(levelname)-7s %(name)s | %(message)s"
_DEFAULT_DATEFMT = "%Y-%m-%dT%H:%M:%S%z"

# 顺序有讲究：先剥掉高熵凭据，再泛化邮箱与十六进制串。
_REDACTIONS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"\b(?:sk_live_|sk_test_|whsec_|rk_live_)[A-Za-z0-9]+"), "<stripe_key>"),
    (re.compile(r"(?i)(bearer\s+)[A-Za-z0-9._~+/-]+=*"), r"\1<token>"),
    (re.compile(r"(?i)\b(token|secret|password|api[_-]?key|signature)=([^&\s]+)"), r"\1=<redacted>"),
    (re.compile(r"[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}"), "<email>"),
    (re.compile(r"\b[0-9a-fA-F]{32,}\b"), "<hex>"),
)


def redact(text: str) -> str:
    """把日志文本里可能携带的个人信息/凭据替换成占位符。"""
    out = str(text)
    for pattern, replacement in _REDACTIONS:
        out = pattern.sub(replacement, out)
    return out


def _webhook_body(level: str, logger_name: str, message: str) -> dict:
    fmt = (settings.ALERT_WEBHOOK_FORMAT or "generic").strip().lower()
    line = f"[Vetted Room] {level} · {logger_name} · {message}"
    if fmt == "slack":
        return {"text": line}
    if fmt == "wecom":
        return {"msgtype": "text", "text": {"content": line[:1800]}}
    return {
        "service": "vetted-room",
        "level": level,
        "logger": logger_name,
        "message": message,
        "host": socket.gethostname(),
        "timestamp": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
    }


def send_alert(level: str, logger_name: str, message: str) -> None:
    """同步发送告警；由后台线程调用，测试可直接 monkeypatch 本函数。"""
    clean = redact(message)
    url = (settings.ALERT_WEBHOOK_URL or "").strip()
    if url:
        body = json.dumps(_webhook_body(level, logger_name, clean)).encode("utf-8")
        request = urllib.request.Request(
            url,
            data=body,
            headers={"Content-Type": "application/json", "User-Agent": "VettedRoom-Alert/1.0"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=5) as response:
                response.read(1)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            print(f"[alert] webhook failed: {type(exc).__name__}", file=sys.stderr)

    host = (settings.ALERT_SMTP_HOST or "").strip()
    to = (settings.ALERT_EMAIL_TO or "").strip()
    if host and to:
        try:
            msg = EmailMessage()
            msg["Subject"] = f"[Vetted Room] {level} alert"
            msg["From"] = (settings.ALERT_EMAIL_FROM or settings.ALERT_SMTP_USER or "support@thevettedroom.com")
            msg["To"] = to
            msg.set_content(f"{logger_name}\n\n{clean}")
            smtp = smtplib.SMTP(host, settings.ALERT_SMTP_PORT, timeout=10)
            try:
                if settings.ALERT_SMTP_USE_TLS:
                    smtp.starttls()
                if settings.ALERT_SMTP_USER:
                    smtp.login(settings.ALERT_SMTP_USER, settings.ALERT_SMTP_PASSWORD)
                smtp.send_message(msg)
            finally:
                smtp.quit()
        except (smtplib.SMTPException, OSError) as exc:
            print(f"[alert] smtp failed: {type(exc).__name__}", file=sys.stderr)


class AlertHandler(logging.Handler):
    """ERROR+ 日志外推；有界队列 + 后台线程 + 同源去重。"""

    def __init__(self) -> None:
        super().__init__(level=logging.ERROR)
        self._queue: queue.Queue[tuple[str, str, str] | None] = queue.Queue(maxsize=200)
        self._seen: dict[str, float] = {}
        self._dropped = 0
        self._thread = threading.Thread(
            target=self._worker, name="vettedroom-alert", daemon=True
        )
        self._thread.start()

    def emit(self, record: logging.LogRecord) -> None:
        # 正常路径由 Logger.callHandlers 做级别过滤；这里再兜一层，
        # 防止有人直接调用 handler.handle() 把 INFO 也推成告警。
        if record.levelno < self.level:
            return
        try:
            message = redact(record.getMessage())
            key = f"{record.levelname}:{record.name}:{message[:200]}"
            now = time.monotonic()
            window = max(1, settings.ALERT_DEDUP_WINDOW_S)
            # 清理过期项，避免长期运行内存缓慢增长。
            if len(self._seen) > 512:
                self._seen = {
                    k: v for k, v in self._seen.items() if now - v < window
                }
            last = self._seen.get(key)
            if last is not None and now - last < window:
                return
            self._seen[key] = now
            self._queue.put_nowait((record.levelname, record.name, message))
        except queue.Full:
            self._dropped += 1
        except Exception:  # noqa: BLE001 - 告警绝不能影响业务
            pass

    def _worker(self) -> None:
        while True:
            item = self._queue.get()
            if item is None:
                return
            try:
                send_alert(*item)
            except Exception as exc:  # noqa: BLE001
                print(f"[alert] dispatch failed: {type(exc).__name__}", file=sys.stderr)
            finally:
                self._queue.task_done()

    @property
    def dropped(self) -> int:
        return self._dropped


_alert_handler: AlertHandler | None = None


def configure_logging() -> None:
    """按 ``LOG_LEVEL``（默认 INFO）初始化 root logger，幂等可重复调用。"""
    global _alert_handler
    level_name = (os.getenv("LOG_LEVEL") or "INFO").strip().upper()
    level = getattr(logging, level_name, logging.INFO)

    root = logging.getLogger()
    if not root.handlers:
        handler = logging.StreamHandler(sys.stderr)
        handler.setFormatter(logging.Formatter(_DEFAULT_FORMAT, _DEFAULT_DATEFMT))
        root.addHandler(handler)
    root.setLevel(level)
    # 业务 logger 显式继承同一级别，避免上层某处 setLevel 把它压回 WARNING。
    logging.getLogger("vettedroom").setLevel(level)

    # 只有配置了任一通道才挂 handler，避免无谓的后台线程。
    has_channel = bool(
        (settings.ALERT_WEBHOOK_URL or "").strip()
        or (
            (settings.ALERT_SMTP_HOST or "").strip()
            and (settings.ALERT_EMAIL_TO or "").strip()
        )
    )
    if has_channel and _alert_handler is None:
        configured_level = getattr(
            logging, (settings.ALERT_MIN_LEVEL or "ERROR").strip().upper(), logging.ERROR
        )
        _alert_handler = AlertHandler()
        _alert_handler.setLevel(configured_level)
        root.addHandler(_alert_handler)


def get_alert_handler() -> AlertHandler | None:
    """供测试检查/重置告警状态。"""
    return _alert_handler


__all__ = [
    "AlertHandler",
    "configure_logging",
    "get_alert_handler",
    "redact",
    "send_alert",
]
