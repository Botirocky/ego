import hashlib
import re


class FakeFlipper:
    def __init__(self, files=None):
        self.files = dict(files or {})
        self.dirs = {"/ext", "/int"}
        for f in self.files:
            parts = f.split("/")
            self.dirs |= {"/".join(parts[:i]) for i in range(2, len(parts))}
        self.out = bytearray(b"\r\n>: ")
        self.line = b""
        self.pending_write = None
        self.pending_read = None

    def close(self):
        pass

    def read(self, n):
        chunk, self.out[:] = bytes(self.out[:n]), self.out[n:]
        return chunk

    def write(self, data):
        for i, b in enumerate(data):
            if self.pending_write:
                path, left = self.pending_write
                self.files[path] = self.files.get(path, b"") + bytes([b])
                self.pending_write = (path, left - 1) if left > 1 else None
                if not self.pending_write:
                    self.out += b"\r\n>: "
                continue
            if self.pending_read is not None and bytes([b]) == b"y":
                data_, pos, size = self.pending_read
                self.out += data_[pos:pos + size]
                pos += size
                if pos >= len(data_):
                    self.pending_read = None
                    self.out += b"\r\n>: "
                else:
                    self.pending_read = (data_, pos, size)
                    self.out += b"Ready?\r\n"
                continue
            if b == 3:
                if getattr(self, "logging", False):
                    self.logging = False
                    self.out += b"\r\n>: "
                continue
            if b == 13:
                self.run(self.line.decode())
                self.line = b""
            else:
                self.line += bytes([b])

    def say(self, text):
        self.out += text.encode() + b"\r\n>: "

    def run(self, cmd):
        self.out += cmd.encode() + b"\r\n"
        args = re.findall(r'"([^"]*)"|(\S+)', cmd)
        a = [x or y for x, y in args]
        if not a:
            self.out += b">: "
        elif a[0] == "uptime":
            self.say("Uptime: 1h2m3s")
        elif a[0] == "date":
            import time
            self.say(time.strftime("%Y-%m-%d %H:%M:%S 7"))
        elif a[0] == "log":
            self.logging = True
            self.out += b"Current log level: info\r\nPress CTRL+C to stop...\r\n1234 \x1b[32m[I][Loader]\x1b[0m Starting app\r\n"
        elif a[0] == "device_info":
            self.say("hardware_model      : Flipper Zero\r\nhardware_name       : Botirocky\r\nhardware_ver        : 12\r\n"
                     "firmware_version    : mntm-dev\r\nfirmware_origin_fork: Momentum\r\nfirmware_branch     : dev")
        elif a[:2] in (["power", "info"], ["info", "power"]):
            self.say("charge.level        : 87\r\ngauge.voltage       : 4012\r\nbattery.temp        : 27\r\nbattery.health      : 98")
        elif a[:2] == ["storage", "info"]:
            self.say("Label: SD\r\nType: FAT32\r\n15558144KiB total\r\n15000000KiB free")
        elif a[:2] == ["storage", "list"]:
            p = a[2].rstrip("/")
            if p not in self.dirs:
                return self.say("Storage error: file/dir not exist")
            kids = sorted({d for d in self.dirs if d.rsplit("/", 1)[0] == p and d != p})
            lines = [f"[D] {d.rsplit('/', 1)[1]}" for d in kids]
            lines += [f"[F] {f.rsplit('/', 1)[1]} {len(v)}b" for f, v in sorted(self.files.items()) if f.rsplit("/", 1)[0] == p]
            self.say("\r\n".join(lines) or "Empty")
        elif a[:2] == ["storage", "read_chunks"]:
            if a[2] not in self.files:
                return self.say("Storage error: file/dir not exist")
            self.out += f"Size: {len(self.files[a[2]])}\r\n".encode()
            if not self.files[a[2]]:
                self.out += b">: "
                return
            self.out += b"Ready?\r\n"
            self.pending_read = (self.files[a[2]], 0, int(a[3]))
        elif a[:2] == ["storage", "write_chunk"]:
            self.out += b"Ready\r\n"
            self.pending_write = (a[2], int(a[3]))
        elif a[:2] == ["storage", "md5"]:
            self.say(hashlib.md5(self.files[a[2]]).hexdigest())
        elif a[:2] == ["storage", "stat"]:
            self.say(f"File, size: {len(self.files[a[2]])}b" if a[2] in self.files else
                     "Directory" if a[2] in self.dirs else "Storage error: file/dir not exist")
        elif a[:2] == ["storage", "remove"]:
            self.files.pop(a[2], None)
            self.say("")
        elif a[:2] == ["storage", "mkdir"]:
            self.dirs.add(a[2])
            self.say("")
        else:
            self.say(f"`{a[0]}` command not found")
