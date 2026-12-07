#!/usr/bin/env python3
# -*- coding: utf-8 -*-
from __future__ import annotations

import os
import time
import socket
import struct
import base64
import asyncio
from collections import OrderedDict, deque
from aiohttp import web

# 优先启用 uvloop，将事件循环与 I/O 调度下沉到 C 层以最大限度节省 CPU Time
try:
    import uvloop
    uvloop.install()
except ImportError:
    pass

# 基础配置
UUID = os.environ.get('UUID', '7bd180e8-1142-4387-93f5-03e8d750a896')
DOMAIN = os.environ.get('DOMAIN', 'cf.877774.xyz')
PORT = int(os.environ.get('SERVER_PORT') or os.environ.get('PORT') or 3000)
SUB_PATH = os.environ.get('SUB_PATH', UUID[-12:]).lstrip('/')
WSPATH = os.environ.get('WSPATH', UUID[:8]).lstrip('/')

# 防异常护栏参数（支持通过环境变量覆盖）
MAX_CONN = int(os.environ.get('MAX_CONN') or 128)
MAX_MSG_SIZE = int(os.environ.get('MAX_MSG_SIZE') or 262144)  # 单帧上限 256 KiB

# 128 KiB 缓冲水位：减少系统调用与背压暂停/恢复频次，降低同等流量下的 CPU Time
READ_HIGH = 131072
READ_LOW = 32768
WRITE_HIGH = 131072
WRITE_LOW = 32768

DNS_CACHE_TTL = 120.0
DNS_CACHE_MAX = 1000

UUID_BYTES = bytes.fromhex(UUID.replace('-', ''))
VLESS_OK_HEADER = b'\x00\x00'

# 启动时预生成订阅响应，零运行时开销
_TLS = 'tls' if DOMAIN != '127.0.0.1' else 'none'
_SUB_PORT = 443 if _TLS == 'tls' else PORT
_VLESS_URI = (
    f"vless://{UUID}@{DOMAIN}:{_SUB_PORT}"
    f"?encryption=none&security={_TLS}&sni={DOMAIN}&fp=chrome&type=ws&host={DOMAIN}&path=%2F{WSPATH}#Node"
)
SUB_RESPONSE_TEXT = base64.b64encode(_VLESS_URI.encode()).decode() + '\n'

# LRU IPv4 DNS 缓存与活跃连接计数
_dns_cache: OrderedDict[str, tuple[str, float]] = OrderedDict()
_active_conns = 0


def tune_socket(transport: asyncio.BaseTransport | None) -> None:
    """禁用 Nagle 算法、开启内核 TCP Keepalive 并设置写缓冲水位"""
    if transport is None:
        return
    if hasattr(transport, 'set_write_buffer_limits'):
        transport.set_write_buffer_limits(high=WRITE_HIGH, low=WRITE_LOW)
    sock = transport.get_extra_info('socket')
    if sock is None:
        return
    try:
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    except OSError:
        pass


async def resolve_ipv4(host: str) -> str:
    """带 TTL 的 IPv4 LRU DNS 缓存，减少重复查询与线程池 CPU 开销"""
    try:
        socket.inet_pton(socket.AF_INET, host)
        return host
    except OSError:
        pass

    now = time.monotonic()
    cached = _dns_cache.get(host)
    if cached is not None:
        ip, expires_at = cached
        if expires_at > now:
            _dns_cache.move_to_end(host)
            return ip
        _dns_cache.pop(host, None)

    loop = asyncio.get_running_loop()
    infos = await asyncio.wait_for(
        loop.getaddrinfo(host, None, family=socket.AF_INET, type=socket.SOCK_STREAM),
        timeout=5.0,
    )
    ip = infos[0][4][0]
    _dns_cache[host] = (ip, now + DNS_CACHE_TTL)
    if len(_dns_cache) > DNS_CACHE_MAX:
        _dns_cache.popitem(last=False)
    return ip


def extract_early_data(request: web.Request) -> bytes | None:
    """兼容客户端 ?ed=2048 通过 Sec-WebSocket-Protocol 携带的 0-RTT 首包"""
    header = request.headers.get('Sec-WebSocket-Protocol')
    if not header or len(header) > 4096:
        return None
    try:
        b64_str = header.split(',', 1)[0].strip()
        padding = '=' * (-len(b64_str) % 4)
        raw = base64.urlsafe_b64decode(b64_str + padding)
        if len(raw) >= 18 and raw[0] == 0 and raw[1:17] == UUID_BYTES:
            return raw
    except Exception:
        pass
    return None


class RemoteProtocol(asyncio.Protocol):
    """基于原生 Transport 的低 CPU 零拷贝出站 TCP 协议实现"""

    __slots__ = (
        'loop', 'transport', 'rx_queue', 'rx_bytes',
        'rx_waiter', 'rx_paused', 'tx_can_write', 'eof', 'closed',
    )

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self.loop = loop
        self.transport: asyncio.Transport | None = None
        self.rx_queue: deque[bytes] = deque()
        self.rx_bytes = 0
        self.rx_waiter: asyncio.Future[None] | None = None
        self.rx_paused = False
        self.tx_can_write = asyncio.Event()
        self.tx_can_write.set()
        self.eof = False
        self.closed = False

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self.transport = transport  # type: ignore[assignment]
        tune_socket(self.transport)

    def data_received(self, data: bytes) -> None:
        self.rx_queue.append(data)
        self.rx_bytes += len(data)
        if not self.rx_paused and self.rx_bytes >= READ_HIGH and self.transport is not None:
            self.rx_paused = True
            self.transport.pause_reading()
        self._wake_reader()

    def _wake_reader(self) -> None:
        waiter = self.rx_waiter
        if waiter is not None:
            self.rx_waiter = None
            if not waiter.done():
                waiter.set_result(None)

    async def wait_readable(self) -> None:
        if self.rx_queue or self.eof or self.closed:
            return
        waiter = self.loop.create_future()
        self.rx_waiter = waiter
        try:
            await waiter
        finally:
            if self.rx_waiter is waiter:
                self.rx_waiter = None

    def on_consumed(self, size: int) -> None:
        self.rx_bytes -= size
        if self.rx_paused and self.rx_bytes <= READ_LOW:
            self.rx_paused = False
            if self.transport is not None and not self.transport.is_closing():
                self.transport.resume_reading()

    def pause_writing(self) -> None:
        self.tx_can_write.clear()

    def resume_writing(self) -> None:
        self.tx_can_write.set()

    def eof_received(self) -> bool:
        self.eof = True
        self._wake_reader()
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        self.eof = True
        self.closed = True
        self.tx_can_write.set()
        self._wake_reader()

    def close(self) -> None:
        self.eof = True
        self.closed = True
        self.rx_queue.clear()
        self.rx_bytes = 0
        self.tx_can_write.set()
        self._wake_reader()
        if self.transport is not None and not self.transport.is_closing():
            self.transport.close()


async def ws_to_tcp(ws: web.WebSocketResponse, proto: RemoteProtocol) -> None:
    transport = proto.transport
    if transport is None:
        return

    write = transport.write
    can_write = proto.tx_can_write
    is_set = can_write.is_set
    wait_write = can_write.wait
    binary_type = web.WSMsgType.BINARY
    close_types = (web.WSMsgType.CLOSE, web.WSMsgType.CLOSING, web.WSMsgType.ERROR)

    try:
        async for msg in ws:
            msg_type = msg.type
            if msg_type is binary_type:
                if proto.closed:
                    break
                write(msg.data)
                if not is_set():
                    await wait_write()
            elif msg_type in close_types:
                break
    except Exception:
        pass


async def tcp_to_ws(proto: RemoteProtocol, ws: web.WebSocketResponse) -> None:
    queue = proto.rx_queue
    wait_readable = proto.wait_readable
    on_consumed = proto.on_consumed
    send_bytes = ws.send_bytes
    first_chunk = True

    try:
        while True:
            while not queue:
                if proto.eof or proto.closed:
                    return
                await wait_readable()

            # 单包零拷贝直发；积压多包合并为单帧减少 WS 帧封装与系统调用
            if len(queue) == 1:
                chunk = queue.popleft()
            else:
                chunk = b''.join(queue)
                queue.clear()

            on_consumed(len(chunk))

            if first_chunk:
                await send_bytes(VLESS_OK_HEADER + chunk)
                first_chunk = False
            else:
                await send_bytes(chunk)
    except Exception:
        pass


async def vless_handler(request: web.Request) -> web.StreamResponse:
    global _active_conns

    if _active_conns >= MAX_CONN:
        return web.Response(status=503, text='503 Service Unavailable', content_type='text/plain')

    # 关闭服务端主动心跳，避免无流量时唤醒进程阻碍平台休眠；仍自动响应客户端 Ping
    ws = web.WebSocketResponse(
        heartbeat=None,
        compress=False,
        max_msg_size=MAX_MSG_SIZE,
    )
    if not ws.can_prepare(request).ok:
        return web.Response(status=403, text='403 Forbidden', content_type='text/plain')

    _active_conns += 1
    proto: RemoteProtocol | None = None
    try:
        early_data = extract_early_data(request)
        await ws.prepare(request)
        tune_socket(request.transport)

        if early_data is not None:
            data = early_data
        else:
            first_msg = await asyncio.wait_for(ws.receive(), timeout=10.0)
            if first_msg.type is not web.WSMsgType.BINARY:
                return ws
            data = first_msg.data

        if len(data) < 18 or data[0] != 0 or data[1:17] != UUID_BYTES:
            return ws

        # 解析 VLESS 头结构
        idx = 18 + data[17]
        if idx + 4 > len(data) or data[idx] != 1:  # 仅处理 TCP (cmd = 1)
            return ws

        port = struct.unpack_from('!H', data, idx + 1)[0]
        atyp = data[idx + 3]
        idx += 4

        if atyp == 1:  # IPv4
            if idx + 4 > len(data):
                return ws
            host = socket.inet_ntoa(data[idx:idx + 4])
            idx += 4
        elif atyp == 2:  # 域名
            if idx + 1 > len(data):
                return ws
            host_len = data[idx]
            idx += 1
            if idx + host_len > len(data):
                return ws
            host = data[idx:idx + host_len].decode('utf-8')
            idx += host_len
        else:  # 纯 IPv4，直接拒绝 IPv6 (atyp == 3) 及未知类型
            return ws

        target_ip = await resolve_ipv4(host)
        loop = asyncio.get_running_loop()
        transport, proto = await asyncio.wait_for(
            loop.create_connection(
                lambda: RemoteProtocol(loop),
                target_ip,
                port,
                family=socket.AF_INET,
            ),
            timeout=10.0,
        )

        # 零拷贝补发首包附带的 payload 数据
        if idx < len(data):
            transport.write(memoryview(data)[idx:])
            if not proto.tx_can_write.is_set():
                await proto.tx_can_write.wait()

        # 双向并发流传输
        t1 = asyncio.create_task(ws_to_tcp(ws, proto))
        t2 = asyncio.create_task(tcp_to_ws(proto, ws))

        _, pending = await asyncio.wait((t1, t2), return_when=asyncio.FIRST_COMPLETED)
        for t in pending:
            t.cancel()
        await asyncio.gather(*pending, return_exceptions=True)

    except Exception:
        pass
    finally:
        _active_conns -= 1
        if proto is not None:
            proto.close()
        if not ws.closed:
            try:
                await asyncio.wait_for(ws.close(), timeout=2.0)
            except Exception:
                pass

    return ws


async def sub_handler(request: web.Request) -> web.Response:
    return web.Response(text=SUB_RESPONSE_TEXT, content_type='text/plain')


async def forbidden_handler(request: web.Request) -> web.Response:
    return web.Response(status=403, text='403 Forbidden', content_type='text/plain')


def main() -> None:
    app = web.Application(client_max_size=16384)
    app.router.add_get(f'/{SUB_PATH}', sub_handler)
    app.router.add_get(f'/{WSPATH}', vless_handler)
    app.router.add_route('*', '/', forbidden_handler)
    app.router.add_route('*', '/{tail:.*}', forbidden_handler)
    web.run_app(
        app,
        host='0.0.0.0',
        port=PORT,
        access_log=None,
        backlog=1024,
        shutdown_timeout=5.0,
    )


if __name__ == '__main__':
    main()
