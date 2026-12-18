"""Exercise a disposable local Velocity + Minecraft pair with a real browser approval.

Requires a test account, a matching cracked hostname and a backend with modern forwarding.
Only connects to loopback. The test ends by disconnecting its own game through Sessions.
"""
import argparse
import http.client
import io
import json
import os
import re
import socket
import struct
import time
import uuid
import zlib
from contextlib import closing
from typing import NamedTuple


class Protocol(NamedTuple):
    version: int
    packs: int
    chunks: int
    commands: int
    disconnect: int
    keepalive: int
    ping: int
    position: int
    chat: int


# Packet IDs from ConfigurationProtocols and GameProtocols in each vanilla server.
PROTOCOLS = {
    "26.1": Protocol(775, 14, 11, 16, 32, 44, 61, 72, 121),
    "26.2": Protocol(776, 14, 11, 16, 32, 44, 61, 72, 121),
    "26.3": Protocol(777, 15, 11, 16, 32, 45, 62, 73, 124),
    "26.4": Protocol(778, 15, 12, 17, 33, 46, 63, 74, 125),
    "26.4.1": Protocol(779, 15, 12, 17, 33, 46, 63, 74, 125),
}


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append(128 | (value & 127))
        value >>= 7
    return bytes(result) + bytes([value])


def number(stream):
    value = 0
    for shift in range(0, 35, 7):
        data = stream.read(1)
        if not data:
            raise EOFError("Connection closed")
        value |= (data[0] & 127) << shift
        if data[0] < 128:
            return value
    raise ValueError("Invalid VarInt")


def text(value):
    data = value.encode()
    return varint(len(data)) + data


class Browser:
    def __init__(self, port):
        self.port = port
        self.headers = {"Content-Type": "application/json", "Origin": f"http://127.0.0.1:{port}"}

    def api(self, path, expected=200, **body):
        with closing(http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)) as client:
            read = path in ("sessions", "config", "pending")
            client.request("GET" if read else "POST", "/api/" + path,
                           None if read else json.dumps(body), self.headers)
            response = client.getresponse()
            if response.status != expected:
                raise AssertionError(f"{path} returned {response.status}, expected {expected}")
            if cookie := response.getheader("Set-Cookie"):
                self.headers["Cookie"] = cookie.split(";")[0]
            return json.load(response).get("data", {})


class Client:
    def __init__(self, sock, stream, protocol):
        self.sock = sock
        self.stream = stream
        self.protocol = protocol
        self.threshold = None
        self.loaded = False
        self.deadline = time.monotonic() + 45

    def send(self, packet, data=b""):
        payload = varint(packet) + data
        if self.threshold is not None:
            payload = (varint(len(payload)) + zlib.compress(payload)
                       if len(payload) >= self.threshold else b"\0" + payload)
        self.sock.sendall(varint(len(payload)) + payload)

    def receive(self):
        if time.monotonic() > self.deadline:
            raise TimeoutError("Login test deadline exceeded")
        length = number(self.stream)
        if length > 2**21:
            raise ValueError("Unexpected packet size")
        data = io.BytesIO(self.stream.read(length))
        if self.threshold is not None and number(data):
            data = io.BytesIO(zlib.decompress(data.read()))
        return number(data), data.read()

    def login(self, host, port, name):
        self.send(0, varint(self.protocol.version) + text(host) + struct.pack(">H", port) + b"\x02")
        self.send(0, text(name) + uuid.uuid4().bytes)
        threshold = None
        while True:
            kind, data = self.receive()
            if kind == 3:
                threshold = number(io.BytesIO(data))
                if self.protocol.version < 778:
                    self.threshold = threshold
            elif kind == 2:
                # 26.4 and later defer compression until after the uncompressed login acknowledgement.
                self.send(3)
                if self.protocol.version >= 778 and data[-1] & 2:
                    if threshold is None:
                        raise AssertionError("Compression enabled without a threshold")
                    self.threshold = threshold
                break
            elif kind == 0:
                raise AssertionError("Proxy rejected the login. Check protocol support and proxy logs.")
            else:
                raise AssertionError(f"Unexpected login packet {kind}. Check proxy logs.")
        while True:
            kind, data = self.receive()
            if kind == self.protocol.packs:
                self.send(7, varint(0))
            elif kind in (4, 5):
                self.send(kind, data)
            elif kind == 3:
                self.send(3)
                return
            elif kind == 2:
                raise AssertionError("Disconnected during server configuration")

    def play(self):
        p = self.protocol
        while True:
            kind, data = self.receive()
            if kind == p.keepalive:
                self.send(28, data)
            elif kind == p.ping:
                self.send(45, data)
            elif kind == p.chunks:
                self.send(11, struct.pack(">f", 4))
            elif kind == p.position:
                position = io.BytesIO(data)
                ack = varint(number(position))
                if p.version >= 777:
                    xyz = position.read(24)
                    position.read(24)  # velocity
                    ack += xyz + position.read(8)  # yaw and pitch
                self.send(0, ack)
                if not self.loaded:
                    self.send(44)  # Player loaded, once after joining.
                    self.loaded = True
            elif kind == p.disconnect:
                return
            yield kind, data


def check(args):
    p = PROTOCOLS[args.version]
    browser = Browser(args.web_port)
    config = browser.api("config")
    browser.api("signin", username=args.name, password=os.environ["CRACKAUTH_TEST_PASSWORD"])
    try:
        if config["requireWebGrant"]:
            browser.api("play")
        with socket.create_connection(("127.0.0.1", args.proxy_port), timeout=15) as sock, sock.makefile("rb") as stream:
            game = Client(sock, stream, p)
            game.login(args.host, args.proxy_port, args.name)
            packets = game.play()
            code = None
            hidden = False
            for kind, data in packets:
                if kind == p.commands:
                    if b"help" in data:
                        raise AssertionError("Backend commands visible before approval")
                    hidden = True
                if kind == p.chat and (match := re.search(rb"/approve#([A-Z0-9]{4}-[A-Z0-9]{4})", data)):
                    code = match[1].decode()
                if code and hidden and game.loaded:
                    break
            else:
                raise AssertionError("Missing initial teleport, locked command tree or browser approval prompt")
            waiting = browser.api("sessions")["game"]
            if not waiting or waiting["authenticated"]:
                raise AssertionError("Expected a locked connection")
            pending = browser.api("pending")
            if pending.get("code") != code or not pending.get("server") or pending.get("username") != args.name:
                raise AssertionError("Live approval did not match the waiting connection")
            browser.api("approval", code=code)
            browser.api("approve", code=code, approve=True)
            browser.api("approve", expected=404, code=code, approve=True)
            for kind, data in packets:
                if kind == p.commands and b"help" in data:
                    break
            else:
                raise AssertionError("Backend did not restore commands")
            if browser.api("pending"):
                raise AssertionError("Unlocked connection still awaiting approval")
            active = browser.api("sessions")["game"]
            if not active["authenticated"] or active["id"] != waiting["id"]:
                raise AssertionError("Wrong game session after approval")
            browser.api("revoke", kind="game", id=active["id"])
            # Drain queued packets without replying after the proxy has closed the socket.
            game.deadline = time.monotonic() + 5
            sock.settimeout(5)
            while game.receive()[0] != p.disconnect:
                pass
            print(f"{args.version} login, approval, backend commands and game disconnect passed")
    finally:
        browser.api("signout")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("version", choices=PROTOCOLS)
    parser.add_argument("name")
    parser.add_argument("--host", default="cracked.example.net")
    parser.add_argument("--proxy-port", type=int, default=25565)
    parser.add_argument("--web-port", type=int, default=8765)
    check(parser.parse_args())
