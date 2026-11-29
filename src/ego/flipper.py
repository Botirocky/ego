import hashlib
import re
import time

from .tool import ToolError

PROMPT = b">: "
EOL = b"\r\n"


def find_port() -> str:
    from serial.tools import list_ports

    ports = [p for p in list_ports.comports()
             if (p.vid, p.pid) == (0x0483, 0x5740) or "flipper" in f"{p.description} {p.manufacturer} {p.product}".lower()]
    if not ports:
        raise ToolError("No Flipper found on USB. Plug it in, unlock it, and close qFlipper if it is open")
    return ports[0].device


class Flipper:
    def __init__(self, port: str = "", stream=None, timeout: float = 8.0):
        self.timeout = timeout
        self.buf = b""
        if stream is not None:
            self.io, self.port = stream, "test"
            return
        import serial

        self.port = port.strip() or find_port()
        try:
            self.io = serial.Serial(self.port, 230400, timeout=0.2, write_timeout=3)
        except serial.SerialException as e:
            busy = "busy" in str(e).lower() or "access" in str(e).lower() or "permission" in str(e).lower()
            hint = " (is qFlipper or another program using it? On Linux you may need to be in the dialout/uucp group)" if busy else ""
            raise ToolError(f"Cannot open {self.port}: {e}{hint}") from None

    def __enter__(self):
        try:
            time.sleep(0.05)
            self.send(b"\x03\r")
            self.until(PROMPT)
            time.sleep(0.15)
            while self.io.read(4096):
                pass
        except BaseException:
            self.io.close()
            raise
        self.buf = b""
        return self

    def send(self, data: bytes):
        try:
            self.io.write(data)
        except Exception as e:
            if type(e).__name__ != "SerialTimeoutException":
                raise
            raise ToolError("The Flipper does not take commands: unlock it, leave any running app, or restart it (Left + Back)") from None

    def __exit__(self, *exc):
        self.io.close()

    def until(self, marker: bytes) -> bytes:
        deadline = time.monotonic() + self.timeout
        while marker not in self.buf:
            if time.monotonic() > deadline:
                raise ToolError("The Flipper stopped answering: unlock it, leave any running app, or restart it (Left + Back)")
            self.buf += self.io.read(max(1, getattr(self.io, "in_waiting", 4096))) or b""
        out, _, self.buf = self.buf.partition(marker)
        return out

    def exact(self, n: int) -> bytes:
        deadline = time.monotonic() + self.timeout
        while len(self.buf) < n:
            if time.monotonic() > deadline:
                raise ToolError("The Flipper stopped sending data")
            self.buf += self.io.read(max(1, min(n - len(self.buf), getattr(self.io, "in_waiting", n)))) or b""
        out, self.buf = self.buf[:n], self.buf[n:]
        return out

    def command(self, line: str) -> str:
        if any(c in line for c in "\r\n"):
            raise ToolError("Invalid characters in the command")
        self.send(line.encode() + b"\r")
        self.until(EOL)
        return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", self.until(PROMPT).decode(errors="replace")).strip()

    def pairs(self, line: str) -> dict[str, str]:
        return {m.group(1): m.group(2).strip() for m in re.finditer(r"^\s*([\w.]+)\s*:\s*(.*?)\s*$", self.command(line), re.M)}

    @staticmethod
    def check(answer: str, what: str) -> str:
        if answer.lower().startswith("storage error") or "error:" in answer.lower()[:40]:
            raise ToolError(f"{what}: {answer.splitlines()[0]}")
        return answer

    def listdir(self, path: str) -> list[tuple[str, str, int]]:
        out = []
        for raw in self.check(self.command(f'storage list "{path}"'), path).splitlines():
            line = raw.strip()
            if line.startswith("[D] "):
                out.append(("dir", line[4:], 0))
            elif line.startswith("[F] "):
                name, _, size = line[4:].rpartition(" ")
                out.append(("file", name, int(size.rstrip("b")) if size.rstrip("b").isdigit() else 0))
        return out

    def read(self, path: str, chunk: int = 8192) -> bytes:
        self.send(f'storage read_chunks "{path}" {chunk}\r'.encode())
        self.until(EOL)
        head = self.until(EOL).decode(errors="replace")
        if not head.startswith("Size:"):
            self.until(PROMPT)
            raise ToolError(f"{path}: {head.strip()}")
        size, data = int(head.split(":")[1]), bytearray()
        while len(data) < size:
            self.until(b"Ready?" + EOL)
            self.send(b"y")
            data += self.exact(min(chunk, size - len(data)))
        self.until(PROMPT)
        return bytes(data)

    def write(self, path: str, data: bytes, chunk: int = 8192):
        for i in range(0, len(data), chunk):
            part = data[i:i + chunk]
            self.send(f'storage write_chunk "{path}" {len(part)}\r'.encode())
            self.until(EOL)
            answer = self.until(EOL).decode(errors="replace")
            if not answer.startswith("Ready"):
                self.until(PROMPT)
                raise ToolError(f"{path}: {answer.strip()}")
            self.send(part)
            self.until(PROMPT)

    def log(self, seconds: float, level: str = "info") -> str:
        self.send(f"log {level}\r".encode())
        end, data = time.monotonic() + seconds, b""
        while time.monotonic() < end:
            data += self.io.read(max(1, getattr(self.io, "in_waiting", 4096))) or b""
        self.send(b"\x03")
        data += self.buf + self.until(PROMPT)
        self.buf = b""
        return re.sub(r"\x1b\[[0-9;]*[A-Za-z]", "", data.decode(errors="replace"))

    def md5(self, path: str) -> str:
        return self.check(self.command(f'storage md5 "{path}"'), path).split()[0].lower()

    def exists(self, path: str) -> bool:
        return not self.command(f'storage stat "{path}"').lower().startswith("storage error")


def local_md5(data: bytes) -> str:
    return hashlib.md5(data).hexdigest()
