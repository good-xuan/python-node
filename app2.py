#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import os
import gc
import time
import socket
import struct
import base64
import hashlib
import asyncio
from collections import OrderedDict

# 基础配置
UUID = os.environ.get('UUID', '7bd180e8-1142-4387-93f5-03e8d750a896')
DOMAIN = os.environ.get('DOMAIN', 'cf.877774.xyz')
PORT = int(os.environ.get('SERVER_PORT') or os.environ.get('PORT') or 3000)
SUB_PATH = os.environ.get('SUB_PATH', UUID[-12:]).lstrip('/')
WSPATH = os.environ.get('WSPATH', UUID[:8]).lstrip('/')
MAX_CONN = int(os.environ.get('MAX_CONN') or 128)  # 限制最大并发，防止 OOM

UUID_BYTES = bytes.fromhex(UUID.replace('-', ''))
VLESS_OK_HEADER = b'\x00\x00'
WS_GUID = b'258EAFA5-E914-47DA-95CA-C5AB0DC85B11'

# 紧凑型缓冲区与上限参数
WRITE_HIGH = 32768        # 32 KiB 触发背压暂停对端读取
WRITE_LOW = 8192          # 8 KiB 恢复读取
MAX_HTTP_HEADER = 8192    # 限制 HTTP 请求头大小
MAX_WS_FRAME = 262144     # 单帧上限 256 KiB，防止大包打爆内存
DNS_CACHE_TTL = 120.0
DNS_CACHE_MAX = 200

# 状态常量
STATE_HTTP = 0
STATE_VLESS_INIT = 1
STATE_CONNECTING = 2
STATE_RELAY = 3

# 预拼装固定 HTTP 响应，零运行时内存分配
_TLS = 'tls' if DOMAIN != '127.0.0.1' else 'none'
_SUB_PORT = 443 if _TLS == 'tls' else PORT
_VLESS_URI = (
    f"vless://{UUID}@{DOMAIN}:{_SUB_PORT}"
    f"?encryption=none&security={_TLS}&sni={DOMAIN}&fp=chrome&type=ws&host={DOMAIN}&path=%2F{WSPATH}#Node"
)
_SUB_BODY = (base64.b64encode(_VLESS_URI.encode()).decode() + '\n').encode('ascii')
SUB_HTTP_RESP = (
    f"HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\n"
    f"Content-Length: {len(_SUB_BODY)}\r\nConnection: close\r\n\r\n"
).encode('ascii') + _SUB_BODY
FORBIDDEN_HTTP_RESP = (
    b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\n"
    b"Content-Length: 13\r\nConnection: close\r\n\r\n403 Forbidden"
)

_dns_cache: OrderedDict[str, tuple[str, float]] = OrderedDict()
_active_conns = 0


def tune_socket(transport: asyncio.Transport | None) -> None:
    if transport is None:
        return
    transport.set_write_buffer_limits(high=WRITE_HIGH, low=WRITE_LOW)
    sock = transport.get_extra_info('socket')
    if sock is not None:
        try:
            sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
        except OSError:
            pass


def unmask_ws(data: bytearray, mask: bytes) -> bytes:
    """利用 CPython 大整数底层 C 实现做高速 XOR 去掩码"""
    n = len(data)
    if n == 0:
        return b''
    full_mask = (mask * ((n + 3) >> 2))[:n]
    return (int.from_bytes(data, 'little') ^ int.from_bytes(full_mask, 'little')).to_bytes(n, 'little')


async def resolve_ipv4(host: str) -> str:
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


class RemoteProtocol(asyncio.Protocol):
    __slots__ = ('_client', '_transport')

    def __init__(self, client: 'ClientProtocol') -> None:
        self._client: ClientProtocol | None = client
        self._transport: asyncio.Transport | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        self._transport = transport  # type: ignore[assignment]
        tune_socket(self._transport)

    def data_received(self, data: bytes) -> None:
        if self._client is not None:
            self._client.send_from_remote(data)

    def pause_writing(self) -> None:
        if self._client is not None:
            self._client.pause_client_reading()

    def resume_writing(self) -> None:
        if self._client is not None:
            self._client.resume_client_reading()

    def eof_received(self) -> bool:
        return False

    def connection_lost(self, exc: Exception | None) -> None:
        client = self._client
        self._client = None
        self._transport = None
        if client is not None:
            client.on_remote_closed()


class ClientProtocol(asyncio.Protocol):
    __slots__ = (
        '_loop', '_transport', '_remote', '_remote_transport',
        '_buf', '_state', '_first_downlink', '_remote_paused',
        '_counted', '_handshake_timer', '_connect_task',
    )

    def __init__(self, loop: asyncio.AbstractEventLoop) -> None:
        self._loop = loop
        self._transport: asyncio.Transport | None = None
        self._remote: RemoteProtocol | None = None
        self._remote_transport: asyncio.Transport | None = None
        self._buf = bytearray()
        self._state = STATE_HTTP
        self._first_downlink = True
        self._remote_paused = False
        self._counted = False
        self._handshake_timer: asyncio.TimerHandle | None = None
        self._connect_task: asyncio.Task | None = None

    def connection_made(self, transport: asyncio.BaseTransport) -> None:
        global _active_conns
        self._transport = transport  # type: ignore[assignment]
        if _active_conns >= MAX_CONN:
            self._transport.close()
            return
        _active_conns += 1
        self._counted = True
        tune_socket(self._transport)
        self._handshake_timer = self._loop.call_later(10.0, self.close)

    def data_received(self, data: bytes) -> None:
        if self._transport is None or self._transport.is_closing():
            return

        self._buf.extend(data)

        if self._state == STATE_HTTP:
            end = self._buf.find(b'\r\n\r\n')
            if end == -1:
                if len(self._buf) > MAX_HTTP_HEADER:
                    self.close()
                return
            raw_req = bytes(self._buf[:end])
            del self._buf[:end + 4]
            self._handle_http(raw_req)
            if self._state in (STATE_VLESS_INIT, STATE_RELAY) and self._buf:
                self._drain_ws_frames()
            return

        if self._state in (STATE_VLESS_INIT, STATE_RELAY):
            self._drain_ws_frames()

    def _handle_http(self, raw_req: bytes) -> None:
        lines = raw_req.split(b'\r\n')
        parts = lines[0].split(b' ')
        if len(parts) < 2:
            self.close()
            return

        path = parts[1].decode('latin1').split('?', 1)[0]
        if path == f'/{SUB_PATH}':
            self._transport.write(SUB_HTTP_RESP)
            self._transport.close()
            return

        if path != f'/{WSPATH}':
            self._transport.write(FORBIDDEN_HTTP_RESP)
            self._transport.close()
            return

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if b':' in line:
                k, v = line.split(b':', 1)
                headers[k.strip().lower().decode('latin1')] = v.strip().decode('latin1')

        ws_key = headers.get('sec-websocket-key')
        if headers.get('upgrade', '').lower() != 'websocket' or not ws_key:
            self._transport.write(FORBIDDEN_HTTP_RESP)
            self._transport.close()
            return

        accept = base64.b64encode(
            hashlib.sha1(ws_key.encode('ascii') + WS_GUID).digest()
        ).decode('ascii')
        self._transport.write(
            f"HTTP/1.1 101 Switching Protocols\r\n"
            f"Upgrade: websocket\r\nConnection: Upgrade\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n".encode('ascii')
        )

        # 兼容 ?ed=2048 0-RTT Early Data
        early_data = self._extract_early_data(headers.get('sec-websocket-protocol'))
        if early_data is not None:
            self._state = STATE_CONNECTING
            self._transport.pause_reading()
            self._connect_task = self._loop.create_task(self._start_vless(early_data))
        else:
            self._state = STATE_VLESS_INIT

    @staticmethod
    def _extract_early_data(header: str | None) -> bytes | None:
        if not header:
            return None
        try:
            b64_str = header.split(',', 1)[0].strip()
            raw = base64.urlsafe_b64decode(b64_str + '=' * (-len(b64_str) % 4))
            if len(raw) >= 18 and raw[0] == 0 and raw[1:17] == UUID_BYTES:
                return raw
        except Exception:
            pass
        return None

    def _drain_ws_frames(self) -> None:
        buf = self._buf
        while len(buf) >= 2:
            b0 = buf[0]
            b1 = buf[1]
            opcode = b0 & 0x0F
            masked = b1 & 0x80
            length = b1 & 0x7F
            pos = 2

            if length == 126:
                if len(buf) < 4:
                    return
                length = struct.unpack_from('!H', buf, 2)[0]
                pos = 4
            elif length == 127:
                if len(buf) < 10:
                    return
                length = struct.unpack_from('!Q', buf, 2)[0]
                pos = 10

            if length > MAX_WS_FRAME:
                self.close()
                return

            mask_len = 4 if masked else 0
            total = pos + mask_len + length
            if len(buf) < total:
                return

            if masked:
                mask = bytes(buf[pos:pos + 4])
                pos += 4
                payload = unmask_ws(buf[pos:total], mask)
            else:
                payload = bytes(buf[pos:total])
            del buf[:total]

            if opcode == 0x8:  # Close
                if self._transport is not None and not self._transport.is_closing():
                    self._transport.write(b'\x88\x00')
                self.close()
                return
            elif opcode == 0x9:  # Ping -> Pong
                if len(payload) <= 125 and self._transport is not None and not self._transport.is_closing():
                    self._transport.writelines((bytes((0x8A, len(payload))), payload))
            elif opcode in (0x2, 0x0):  # Binary / Continuation
                if self._state == STATE_VLESS_INIT:
                    self._state = STATE_CONNECTING
                    if self._transport is not None:
                        self._transport.pause_reading()
                    self._connect_task = self._loop.create_task(self._start_vless(payload))
                    return
                elif self._state == STATE_RELAY and self._remote_transport is not None:
                    self._remote_transport.write(payload)

    async def _start_vless(self, data: bytes) -> None:
        try:
            if len(data) < 18 or data[0] != 0 or data[1:17] != UUID_BYTES:
                self.close()
                return

            idx = 18 + data[17]
            if idx + 4 > len(data) or data[idx] != 1:  # 仅支持 TCP
                self.close()
                return

            port = struct.unpack_from('!H', data, idx + 1)[0]
            atyp = data[idx + 3]
            idx += 4

            if atyp == 1:  # IPv4
                if idx + 4 > len(data):
                    self.close()
                    return
                host = socket.inet_ntoa(data[idx:idx + 4])
                idx += 4
            elif atyp == 2:  # 域名
                if idx + 1 > len(data):
                    self.close()
                    return
                host_len = data[idx]
                idx += 1
                if idx + host_len > len(data):
                    self.close()
                    return
                host = data[idx:idx + host_len].decode('utf-8')
                idx += host_len
            else:  # 拒绝 IPv6 及其他类型
                self.close()
                return

            target_ip = await resolve_ipv4(host)
            remote_transport, remote_proto = await asyncio.wait_for(
                self._loop.create_connection(
                    lambda: RemoteProtocol(self),
                    target_ip,
                    port,
                    family=socket.AF_INET,
                ),
                timeout=10.0,
            )

            if self._transport is None or self._transport.is_closing():
                remote_transport.close()
                return

            if self._handshake_timer is not None:
                self._handshake_timer.cancel()
                self._handshake_timer = None

            self._remote = remote_proto
            self._remote_transport = remote_transport
            self._state = STATE_RELAY

            if idx < len(data):
                remote_transport.write(memoryview(data)[idx:])

            if self._buf:
                self._drain_ws_frames()

            if not self._remote_paused and not self._transport.is_closing():
                self._transport.resume_reading()
        except Exception:
            self.close()

    def send_from_remote(self, data: bytes) -> None:
        if self._transport is None or self._transport.is_closing():
            return
        if self._first_downlink:
            self._first_downlink = False
            n = len(data) + 2
            hdr = self._ws_header(n)
            self._transport.writelines((hdr, VLESS_OK_HEADER, data))
        else:
            hdr = self._ws_header(len(data))
            self._transport.writelines((hdr, data))

    @staticmethod
    def _ws_header(n: int) -> bytes:
        if n < 126:
            return bytes((0x82, n))
        if n < 65536:
            return struct.pack('!BBH', 0x82, 126, n)
        return struct.pack('!BBQ', 0x82, 127, n)

    def pause_writing(self) -> None:
        if self._remote_transport is not None and not self._remote_transport.is_closing():
            self._remote_transport.pause_reading()

    def resume_writing(self) -> None:
        if self._remote_transport is not None and not self._remote_transport.is_closing():
            self._remote_transport.resume_reading()

    def pause_client_reading(self) -> None:
        self._remote_paused = True
        if self._transport is not None and not self._transport.is_closing():
            self._transport.pause_reading()

    def resume_client_reading(self) -> None:
        self._remote_paused = False
        if self._state == STATE_RELAY and self._transport is not None and not self._transport.is_closing():
            self._transport.resume_reading()

    def on_remote_closed(self) -> None:
        self._remote = None
        self._remote_transport = None
        self.close()

    def close(self) -> None:
        if self._remote_transport is not None and not self._remote_transport.is_closing():
            self._remote_transport.close()
        if self._transport is not None and not self._transport.is_closing():
            self._transport.close()

    def connection_lost(self, exc: Exception | None) -> None:
        global _active_conns
        if self._counted:
            self._counted = False
            _active_conns -= 1
        if self._handshake_timer is not None:
            self._handshake_timer.cancel()
            self._handshake_timer = None
        if self._connect_task is not None and not self._connect_task.done():
            self._connect_task.cancel()
        self._connect_task = None

        remote = self._remote
        remote_transport = self._remote_transport
        self._remote = None
        self._remote_transport = None
        self._transport = None
        self._buf.clear()

        if remote is not None:
            remote._client = None
        if remote_transport is not None and not remote_transport.is_closing():
            remote_transport.close()


async def main() -> None:
    gc.set_threshold(300, 10, 5)
    loop = asyncio.get_running_loop()
    server = await loop.create_server(
        lambda: ClientProtocol(loop),
        host='0.0.0.0',
        port=PORT,
        family=socket.AF_INET,
        backlog=512,
        reuse_address=True,
    )
    async with server:
        await server.serve_forever()


if __name__ == '__main__':
    try:
        asyncio.run(main())
    except KeyboardInterrupt:
        pass
