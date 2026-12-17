"""Hold mail gateway: an SMTP front door that checks each message before delivery.

Mail servers and mail transport rules send messages here first. Hold reads the
full message with headers, runs the same checks as the web checker, and either
rejects risky mail with SMTP 550 or forwards clean mail to the real mail server.
"""
from __future__ import annotations

import asyncio
import json
import smtplib
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path

from .service import Hold, DailyLimitError


class GatewayStats:
    def __init__(self) -> None:
        self.seen = 0
        self.blocked = 0
        self.passed = 0
        self.failed = 0
        self.started = time.time()

    def snapshot(self) -> dict:
        return {
            "uptime_seconds": int(time.time() - self.started),
            "seen": self.seen,
            "blocked": self.blocked,
            "passed": self.passed,
            "delivery_failed": self.failed,
        }


class HoldGateway:
    """SMTP server that filters mail with Hold before forwarding it."""

    def __init__(
        self,
        hold: Hold,
        upstream_host: str = "",
        upstream_port: int = 25,
        hostname: str = "hold-gateway",
        block_check: bool = False,
        tls_cert: str = "",
        tls_key: str = "",
        require_tls: bool = False,
    ) -> None:
        self.hold = hold
        self.upstream_host = upstream_host
        self.upstream_port = upstream_port
        self.hostname = hostname
        self.block_check = block_check
        self.require_tls = require_tls
        self.tls_context = None
        if tls_cert or tls_key:
            if not (tls_cert and tls_key):
                raise ValueError("Both tls_cert and tls_key are needed for STARTTLS.")
            ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
            ctx.minimum_version = ssl.TLSVersion.TLSv1_2
            ctx.load_cert_chain(certfile=tls_cert, keyfile=tls_key)
            self.tls_context = ctx
        self.stats = GatewayStats()

    def _deliver(self, mail_from: str, rcpts: list[str], raw: bytes) -> None:
        if not self.upstream_host:
            return
        with smtplib.SMTP(self.upstream_host, self.upstream_port, timeout=25) as smtp:
            smtp.sendmail(mail_from or "unknown@localhost", rcpts, raw)

    def decide(self, raw: bytes, filename: str = "") -> dict:
        report = self.hold.check(raw, filename=filename)
        verdict = report.get("verdict", "OK")
        if verdict == "HOLD" or (verdict == "CHECK" and self.block_check):
            return {"action": "block", "report": report}
        return {"action": "pass", "report": report}

    async def handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        peer = writer.get_extra_info("peername")
        peer_text = "%s:%s" % (peer[0], peer[1]) if peer else "unknown"
        del peer_text

        def send(line: str) -> None:
            writer.write((line + "\r\n").encode())

        mail_from = ""
        rcpts: list[str] = []
        tls_active = False
        try:
            send("220 %s ESMTP Hold" % self.hostname)
            await writer.drain()
            while True:
                line = await asyncio.wait_for(reader.readline(), timeout=120)
                if not line:
                    break
                text = line.decode("utf-8", errors="replace").rstrip("\r\n")
                upper = text.upper()
                if upper.startswith("EHLO"):
                    caps = ["SIZE 26214400", "8BITMIME"]
                    if self.tls_context and not tls_active:
                        caps.append("STARTTLS")
                    lines = ["250-%s" % self.hostname] + ["250-%s" % c for c in caps[:-1]] + ["250 %s" % caps[-1]]
                    writer.write(("\r\n".join(lines) + "\r\n").encode())
                    await writer.drain()
                elif upper.startswith("HELO"):
                    send("250 %s" % self.hostname)
                    await writer.drain()
                elif upper == "STARTTLS":
                    if not self.tls_context:
                        send("454 4.7.0 TLS not available")
                        await writer.drain()
                    elif tls_active:
                        send("454 4.7.0 TLS already active")
                        await writer.drain()
                    else:
                        send("220 2.0.0 Ready to start TLS")
                        await writer.drain()
                        await writer.start_tls(self.tls_context)
                        tls_active = True
                        mail_from = ""
                        rcpts = []
                elif upper.startswith("MAIL FROM:"):
                    if self.require_tls and not tls_active:
                        send("530 5.7.0 Must issue STARTTLS first")
                        await writer.drain()
                        continue
                    mail_from = text.split(":", 1)[1].strip().strip("<>")
                    rcpts = []
                    send("250 2.1.0 OK")
                    await writer.drain()
                elif upper.startswith("RCPT TO:"):
                    rcpts.append(text.split(":", 1)[1].strip().strip("<>"))
                    send("250 2.1.5 OK")
                    await writer.drain()
                elif upper == "DATA":
                    if not rcpts:
                        send("503 5.5.1 Need RCPT first")
                        await writer.drain()
                        continue
                    send("354 End data with <CR><LF>.<CR><LF>")
                    await writer.drain()
                    chunks: list[bytes] = []
                    too_big = False
                    total = 0
                    while True:
                        dline = await asyncio.wait_for(reader.readline(), timeout=120)
                        if not dline:
                            break
                        if dline in (b".\r\n", b".\n"):
                            break
                        if dline.startswith(b".."):
                            dline = dline[1:]
                        total += len(dline)
                        if total > 25 * 1024 * 1024:
                            too_big = True
                            continue
                        chunks.append(dline)
                    raw = b"".join(chunks)
                    if too_big:
                        send("552 5.3.4 Message too big")
                        await writer.drain()
                        continue
                    self.stats.seen += 1
                    try:
                        out = await asyncio.to_thread(self.decide, raw, "smtp-message.eml")
                    except DailyLimitError:
                        self.stats.blocked += 1
                        send("451 4.7.1 Hold daily free test limit reached. Wait until tomorrow or ask the owner for a higher limit.")
                        await writer.drain()
                        continue
                    except Exception as exc:
                        self.stats.blocked += 1
                        send("451 4.3.0 Hold check failed: %s" % type(exc).__name__)
                        await writer.drain()
                        continue
                    report = out["report"]
                    if out["action"] == "block":
                        self.stats.blocked += 1
                        headline = (report.get("headline") or "Risky message").replace("\r", " ").replace("\n", " ")
                        send("550 5.7.1 Blocked by Hold (%s): %s" % (report.get("verdict"), headline[:120]))
                        await writer.drain()
                        continue
                    try:
                        await asyncio.to_thread(self._deliver, mail_from, rcpts, raw)
                    except Exception as exc:
                        self.stats.failed += 1
                        send("451 4.4.1 Could not deliver: %s" % type(exc).__name__)
                        await writer.drain()
                        continue
                    self.stats.passed += 1
                    send("250 2.0.0 OK delivered")
                    await writer.drain()
                elif upper == "RSET":
                    mail_from = ""
                    rcpts = []
                    send("250 2.0.0 OK")
                    await writer.drain()
                elif upper == "NOOP":
                    send("250 2.0.0 OK")
                    await writer.drain()
                elif upper == "QUIT":
                    send("221 2.0.0 Bye")
                    await writer.drain()
                    break
                else:
                    send("502 5.5.1 Command not implemented")
                    await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

    async def start(self, host: str = "0.0.0.0", port: int = 2525) -> asyncio.AbstractServer:
        return await asyncio.start_server(self.handle, host, port)

    def run(self, host: str = "0.0.0.0", port: int = 2525) -> None:
        async def main() -> None:
            server = await self.start(host, port)
            print("Hold gateway listening on %s:%s, upstream=%s:%s" % (
                host, port, self.upstream_host or "(no upstream, accept only)", self.upstream_port))
            print("Blocked and checked messages are saved as Hold cases.")
            async with server:
                await server.serve_forever()

        try:
            asyncio.run(main())
        except KeyboardInterrupt:
            pass


def write_quarantine(out_dir: str | Path, raw: bytes, report: dict) -> Path:
    d = Path(out_dir)
    d.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    base = "%s-%s" % (stamp, report.get("case_id", "case"))
    (d / (base + ".eml")).write_bytes(raw)
    (d / (base + ".json")).write_text(json.dumps(report, indent=2), encoding="utf-8")
    return d / (base + ".eml")
