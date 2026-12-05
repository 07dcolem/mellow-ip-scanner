#!/usr/bin/python3 -I
"""Bounded local scanner for Mellow IP Scan.

The shell starts this as `/usr/bin/python3 -I -S bin/scan.py <verb>`.
Request bodies arrive as one JSON line on stdin. Results leave as short
JSON lines on stdout. Addresses, MACs, and ports are checked again here
before any program runs.
"""

import ctypes
import datetime
import errno
import ipaddress
import json
import os
import re
import select
import signal
import socket
import stat
import subprocess
import sys
import threading
import time

MAX_HOSTS = 1024
MAX_LINE = 1024
MAX_STATE = 512 * 1024
MAX_REQUEST = 8192
MAX_EXPORT = 512 * 1024
MAX_OUI = 16 * 1024 * 1024
MAX_ARP = 256 * 1024
MAX_PORTS = 8
VENDOR_CAP = 64
HOST_CAP = 253
COPY_CAP = 512
POOL_DEFAULT = 32
POOL_MAX = 64
SCAN_DEADLINE = 180
STATE_NAME = "last-scan.json"
PLUGIN_PARTS = (".local", "state", "mellow-ip-scan")
PING_BIN = "/usr/bin/ping"
GETENT_BIN = "/usr/bin/getent"
IP_BIN = "/usr/bin/ip"
WL_COPY_BIN = "/usr/bin/wl-copy"
OUI_PATH = "/usr/share/hwdata/oui.txt"
ARP_PATH = "/proc/net/arp"
NC_CANDIDATES = ("/usr/bin/nc", "/usr/bin/openbsd-nc")
AVAHI_CANDIDATES = ("/usr/bin/avahi-resolve-address", "/usr/bin/avahi-resolve")

_COMPONENT = re.compile(r"[A-Za-z0-9._-]+")
_MAC = re.compile(r"^([0-9a-f]{2}:){5}[0-9a-f]{2}$")
_STAMP = re.compile(r"^\d{8}-\d{6}$")
_WHEN = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_HOST = re.compile(
    r"^[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
    r"(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*$"
)
_TIME = re.compile(r"time[=<]([0-9]+(?:\.[0-9]+)?)\s*ms")
_OUI_LINE = re.compile(r"^([0-9A-F]{6})\s+\(base 16\)\s+(.+?)\s*$")
_CONTROLS = set(range(32)) | set(range(0x7F, 0xA0))


class ScanError(Exception):
    pass


SESSION = {"WAYLAND_DISPLAY": "", "XDG_RUNTIME_DIR": "", "HYPRLAND_INSTANCE_SIGNATURE": ""}


def capture_session():
    display = os.environ.get("WAYLAND_DISPLAY", "")
    runtime = os.environ.get("XDG_RUNTIME_DIR", "")
    signature = os.environ.get("HYPRLAND_INSTANCE_SIGNATURE", "")
    if re.fullmatch(r"wayland-[0-9]+", display):
        SESSION["WAYLAND_DISPLAY"] = display
    if re.fullmatch(r"/run/user/[0-9]+", runtime):
        SESSION["XDG_RUNTIME_DIR"] = runtime
    # Hyprland's instance id is one directory name: commit, time, and a number.
    if re.fullmatch(r"[0-9a-f]{7,64}_[0-9]{1,16}_[0-9]{1,16}", signature):
        SESSION["HYPRLAND_INSTANCE_SIGNATURE"] = signature


def scrub_environ():
    os.environ.clear()
    os.environ["PATH"] = "/usr/bin"
    os.environ["LC_ALL"] = "C"


def emit(obj):
    line = json.dumps(obj, separators=(",", ":"), ensure_ascii=True)
    if len(line.encode("ascii")) > MAX_LINE:
        raise ScanError("result line exceeds 1024 bytes")
    sys.stdout.write(line + "\n")
    sys.stdout.flush()


def fail(message):
    text = sanitize_text(message, 160)
    emit({"t": "error", "error": text or "scan failed"})
    return 1


def sanitize_text(value, limit):
    if not isinstance(value, str):
        value = "" if value is None else str(value)
    out = []
    for char in value:
        code = ord(char)
        if code in _CONTROLS or code in (0x200E, 0x200F, 0x202A, 0x202B, 0x202C, 0x202D, 0x202E, 0x2066, 0x2067, 0x2068, 0x2069):
            continue
        if char in "<>&":
            continue
        out.append(char)
        if len(out) >= limit:
            break
    return "".join(out).strip()


def accept_hostname(value):
    text = sanitize_text(value, HOST_CAP)
    if not text or len(text) > HOST_CAP or not _HOST.fullmatch(text):
        return ""
    return text


def accept_vendor(value):
    return sanitize_text(value, VENDOR_CAP)


def accept_mac(value):
    text = sanitize_text(value, 17).lower().replace("-", ":")
    if not _MAC.fullmatch(text) or text == "00:00:00:00:00:00":
        return ""
    return text


def allowed_host(ip):
    if not isinstance(ip, ipaddress.IPv4Address):
        return False
    if ip.is_multicast or ip.is_unspecified or ip.is_loopback or ip.is_link_local:
        return False
    if int(ip) >= int(ipaddress.IPv4Address("240.0.0.0")):
        return False
    return True


def parse_ip(text):
    try:
        ip = ipaddress.IPv4Address(text)
    except (ipaddress.AddressValueError, ValueError):
        raise ScanError("invalid address")
    if not allowed_host(ip):
        raise ScanError("address is not scannable")
    return ip


def expand_range(text):
    if not isinstance(text, str):
        raise ScanError("range must be text")
    raw = text.strip()
    if not raw or len(raw) > 64 or raw[:1] == "-" or any(ord(char) < 33 for char in raw):
        raise ScanError("invalid range")
    if "/" in raw:
        try:
            network = ipaddress.IPv4Network(raw, strict=False)
        except (ipaddress.AddressValueError, ipaddress.NetmaskValueError, ValueError):
            raise ScanError("invalid range")
        if network.num_addresses > MAX_HOSTS:
            raise ScanError("range exceeds 1024 addresses")
        if network.prefixlen >= 31:
            hosts = [ip for ip in network if allowed_host(ip)]
        else:
            hosts = [ip for ip in network.hosts() if allowed_host(ip)]
    elif "-" in raw:
        start_text, end_text = raw.split("-", 1)
        start, end = parse_ip(start_text), parse_ip(end_text)
        count = int(end) - int(start) + 1
        if count < 1 or count > MAX_HOSTS:
            raise ScanError("range exceeds 1024 addresses")
        hosts = []
        for offset in range(count):
            ip = ipaddress.IPv4Address(int(start) + offset)
            if allowed_host(ip):
                hosts.append(ip)
    else:
        hosts = [parse_ip(raw)]
    if not hosts or len(hosts) > MAX_HOSTS:
        raise ScanError("range exceeds 1024 addresses")
    return raw, [str(ip) for ip in hosts]


def parse_ports(value):
    if value is None or value == "":
        return []
    if isinstance(value, str):
        items = [part.strip() for part in value.split(",") if part.strip()]
    elif isinstance(value, list):
        items = value
    else:
        raise ScanError("invalid port list")
    if len(items) > MAX_PORTS:
        raise ScanError("at most 8 ports")
    ports = []
    for item in items:
        if isinstance(item, bool) or isinstance(item, float):
            raise ScanError("invalid port")
        if isinstance(item, int):
            number = item
        elif isinstance(item, str) and re.fullmatch(r"[0-9]{1,5}", item):
            number = int(item)
        else:
            raise ScanError("invalid port")
        if number < 1 or number > 65535:
            raise ScanError("invalid port")
        if number not in ports:
            ports.append(number)
    return ports


def broadcast_of(range_text):
    raw, _hosts = expand_range(range_text)
    if "/" in raw:
        return str(ipaddress.IPv4Network(raw, strict=False).broadcast_address)
    first = _hosts[0]
    parts = first.split(".")
    return ".".join(parts[:3] + ["255"])


def magic_packet(mac):
    accepted = accept_mac(mac)
    if not accepted:
        raise ScanError("invalid MAC address")
    raw = bytes(int(part, 16) for part in accepted.split(":"))
    return b"\xff" * 6 + raw * 16


# Children run in their own sessions, so killing this process does not reach
# them. The signal handler only records the cancel and wakes a thread. That
# thread is what stops the sessions. The handler must not take _LIVE_LOCK:
# the thread that received the signal may already hold it.
_CANCEL = threading.Event()
_CANCELLED = False
_STOP_EVENT = None
_LIVE = []
_LIVE_LOCK = threading.Lock()
_CANCEL_SIGNALS = {signal.SIGTERM, signal.SIGINT}
_WAKE_R, _WAKE_W = os.pipe()
os.set_inheritable(_WAKE_R, False)
os.set_inheritable(_WAKE_W, False)
os.set_blocking(_WAKE_R, False)
os.set_blocking(_WAKE_W, False)


def _stopping():
    if _CANCELLED or _CANCEL.is_set():
        return True
    event = _STOP_EVENT
    return event is not None and event.is_set()


def _kill_group(pid, sig=signal.SIGTERM):
    if not pid:
        return
    try:
        os.killpg(pid, sig)
    except (ProcessLookupError, PermissionError, OSError):
        try:
            os.kill(pid, sig)
        except (ProcessLookupError, PermissionError, OSError):
            return


def _spawn(argv, env, stdin, stdout=subprocess.PIPE):
    """Start one session and remember it. A cancel that won the lock spawns nothing."""
    old = signal.pthread_sigmask(signal.SIG_BLOCK, _CANCEL_SIGNALS)
    try:
        with _LIVE_LOCK:
            if _stopping():
                raise ScanError("cancelled")
            proc = subprocess.Popen(
                argv,
                stdin=stdin,
                stdout=stdout,
                stderr=subprocess.PIPE,
                start_new_session=True,
                env=env,
            )
            _LIVE.append(proc)
            return proc
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old)


def _untrack(proc):
    with _LIVE_LOCK:
        try:
            _LIVE.remove(proc)
        except ValueError:
            pass


def _reap_procs(procs, grace=0.25):
    """TERM the sessions, then KILL any that ignore it. getent and avahi have no deadline of their own."""
    live = []
    for proc in procs:
        if proc.poll() is None:
            _kill_group(proc.pid, signal.SIGTERM)
            live.append(proc)
    deadline = time.monotonic() + grace
    for proc in live:
        if proc.poll() is not None:
            continue
        remain = deadline - time.monotonic()
        try:
            proc.wait(timeout=max(0.0, remain))
        except subprocess.TimeoutExpired:
            pass
    for proc in live:
        if proc.poll() is None:
            _kill_group(proc.pid, signal.SIGKILL)
    for proc in live:
        try:
            proc.wait(timeout=1)
        except subprocess.TimeoutExpired:
            pass


def _reap_tracked():
    with _LIVE_LOCK:
        procs = [proc for proc in list(_LIVE) if proc.poll() is None]
    _reap_procs(procs)


def _drain_wake():
    while True:
        try:
            chunk = os.read(_WAKE_R, 256)
        except BlockingIOError:
            return
        except OSError:
            return
        if not chunk:
            return


def _reaper_main():
    """Stop tracked sessions after a cancel. This is not the signal handler."""
    while True:
        try:
            select.select([_WAKE_R], [], [], None)
        except (OSError, ValueError):
            return
        _drain_wake()
        if not _CANCELLED:
            continue
        event = _STOP_EVENT
        if event is not None:
            event.set()
        _CANCEL.set()
        _reap_tracked()
        # A spawn that had the signal blocked can append after the snapshot.
        time.sleep(0.05)
        if _CANCELLED:
            _reap_tracked()


def _on_stop(_signum, _frame):
    """Record cancel without taking a lock or waiting on a child."""
    global _CANCELLED
    _CANCELLED = True
    try:
        os.write(_WAKE_W, b"\x00")
    except OSError:
        pass


threading.Thread(target=_reaper_main, name="mellow-reaper", daemon=True).start()


def _close_streams(proc):
    for stream in (proc.stdout, proc.stderr, proc.stdin):
        if stream is None:
            continue
        try:
            stream.close()
        except OSError:
            pass


def _finish_child(proc, kill_grace=2):
    try:
        if proc.poll() is None:
            _kill_group(proc.pid, signal.SIGTERM)
            try:
                proc.wait(timeout=kill_grace)
            except subprocess.TimeoutExpired:
                _kill_group(proc.pid, signal.SIGKILL)
                try:
                    proc.wait(timeout=1)
                except subprocess.TimeoutExpired:
                    pass
        else:
            try:
                proc.wait(timeout=1)
            except subprocess.TimeoutExpired:
                pass
    finally:
        _untrack(proc)
        _close_streams(proc)


def run_capped(argv, timeout, max_bytes, err_max=4096, env=None):
    if not argv or not isinstance(argv[0], str) or not argv[0].startswith("/") or argv[0] == "/":
        raise ScanError("absolute command required")
    for arg in argv:
        if not isinstance(arg, str) or "\x00" in arg:
            raise ScanError("bad argument")
    if _stopping():
        raise ScanError("cancelled")
    child_env = {"PATH": "/usr/bin", "LC_ALL": "C"}
    if env:
        for key in ("XDG_RUNTIME_DIR", "WAYLAND_DISPLAY", "HYPRLAND_INSTANCE_SIGNATURE"):
            value = env.get(key)
            if isinstance(value, str) and value:
                child_env[key] = value
    proc = _spawn(argv, child_env, subprocess.DEVNULL)
    deadline = time.monotonic() + timeout
    out = bytearray()
    err = bytearray()
    streams = [proc.stdout, proc.stderr]
    overflow = False
    timed_out = False
    try:
        while streams:
            if _stopping():
                timed_out = True
                break
            remain = deadline - time.monotonic()
            if remain <= 0:
                timed_out = True
                break
            ready, _, _ = select.select(streams, [], [], min(remain, 0.2))
            if not ready:
                if proc.poll() is not None:
                    break
                continue
            for stream in list(ready):
                if stream not in streams:
                    continue
                chunk = os.read(stream.fileno(), 65536)
                target = out if stream is proc.stdout else err
                limit = max_bytes if stream is proc.stdout else err_max
                if not chunk:
                    streams.remove(stream)
                    continue
                target.extend(chunk)
                if len(target) > limit:
                    overflow = True
                    streams = []
                    break
    finally:
        _finish_child(proc, 0.25 if _stopping() else 2)
    if overflow:
        raise ScanError("output exceeded limit")
    if timed_out or _stopping():
        return 124, bytes(out), bytes(err)
    return proc.returncode if proc.returncode is not None else 1, bytes(out), bytes(err)


def _decode(blob, limit):
    return blob[:limit].decode("utf-8", "replace")


def ping_host(ip, ping_bin):
    code, out, _err = run_capped([ping_bin, "-n", "-c", "1", "-W", "1", "-w", "2", "--", ip], 3, 4096)
    if code != 0:
        return None
    match = _TIME.search(_decode(out, 4096))
    if not match:
        return 0
    try:
        millis = int(round(float(match.group(1))))
    except ValueError:
        return 0
    if millis < 0 or millis > 10000:
        return None
    return millis


def read_arp_table(path):
    found = {}
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        return found
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return found
        os.set_blocking(fd, True)
        blob = b""
        while len(blob) <= MAX_ARP:
            chunk = os.read(fd, min(65536, MAX_ARP + 1 - len(blob)))
            if not chunk:
                break
            blob += chunk
        if len(blob) > MAX_ARP:
            return {}
    finally:
        os.close(fd)
    for line in blob.decode("utf-8", "replace").splitlines():
        parts = line.split()
        if len(parts) < 4:
            continue
        mac = accept_mac(parts[3])
        if not mac:
            continue
        try:
            ip = str(parse_ip(parts[0]))
        except ScanError:
            continue
        found[ip] = mac
    return found


def read_neigh(ip_bin):
    found = {}
    if not os.path.isfile(ip_bin) or os.path.islink(ip_bin):
        return found
    try:
        code, out, _err = run_capped([ip_bin, "-4", "neigh", "show"], 2, 65536)
    except ScanError:
        return found
    if code not in (0, 124):
        return found
    for line in _decode(out, 65536).splitlines():
        parts = line.split()
        if "lladdr" not in parts:
            continue
        index = parts.index("lladdr")
        if index + 1 >= len(parts):
            continue
        mac = accept_mac(parts[index + 1])
        if not mac:
            continue
        try:
            ip = str(parse_ip(parts[0]))
        except ScanError:
            continue
        found[ip] = mac
    return found


def lookup_vendor(mac, oui_path, cache):
    accepted = accept_mac(mac)
    if not accepted:
        return ""
    prefix = accepted.replace(":", "")[:6].upper()
    if prefix in cache:
        return cache[prefix]
    vendor = ""
    try:
        fd = os.open(oui_path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except OSError:
        cache[prefix] = ""
        return ""
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_size > MAX_OUI:
            cache[prefix] = ""
            return ""
        os.set_blocking(fd, True)
        carry = b""
        seen = 0
        while seen <= MAX_OUI:
            chunk = os.read(fd, 65536)
            if not chunk:
                break
            seen += len(chunk)
            if seen > MAX_OUI:
                break
            blob = carry + chunk
            lines = blob.split(b"\n")
            carry = lines[-1]
            for raw in lines[:-1]:
                match = _OUI_LINE.match(raw.decode("ascii", "ignore"))
                if match and match.group(1) == prefix:
                    vendor = accept_vendor(match.group(2))
                    cache[prefix] = vendor
                    return vendor
        if carry:
            match = _OUI_LINE.match(carry.decode("ascii", "ignore"))
            if match and match.group(1) == prefix:
                vendor = accept_vendor(match.group(2))
    finally:
        os.close(fd)
    if len(cache) > 512:
        cache.clear()
    cache[prefix] = vendor
    return vendor


def lookup_hostname(ip, getent_bin, avahi_bin):
    if os.path.isfile(getent_bin) and not os.path.islink(getent_bin):
        try:
            code, out, _err = run_capped([getent_bin, "hosts", ip], 2, 1024)
        except ScanError:
            code, out = 1, b""
        if code == 0:
            for line in _decode(out, 1024).splitlines():
                parts = line.split()
                if len(parts) >= 2 and parts[0] == ip:
                    name = accept_hostname(parts[1])
                    if name and name != ip:
                        return name, "dns"
    if avahi_bin and os.path.isfile(avahi_bin) and not os.path.islink(avahi_bin):
        argv = [avahi_bin, ip] if avahi_bin.endswith("avahi-resolve-address") else [avahi_bin, "-a", ip]
        try:
            code, out, _err = run_capped(argv, 2, 1024)
        except ScanError:
            code, out = 1, b""
        if code == 0:
            for line in _decode(out, 1024).splitlines():
                parts = line.split()
                if len(parts) >= 2:
                    name = accept_hostname(parts[-1])
                    if name and name != ip:
                        return name, "mdns"
    return "", ""


def open_ports(ip, ports, nc_bin):
    if not nc_bin:
        return []
    found = []
    for port in ports:
        code, _out, _err = run_capped([nc_bin, "-z", "-w", "1", "--", ip, str(port)], 2, 1024)
        if code == 0:
            found.append(port)
    return found


def which_first(candidates):
    for path in candidates:
        if os.path.isfile(path) and not os.path.islink(path):
            return path
    return ""


def _usable_file(path):
    return bool(path) and os.path.isfile(path) and not os.path.islink(path)


def tool_gaps(ping=PING_BIN, ip_bin=IP_BIN, arp=ARP_PATH, oui=OUI_PATH,
              nc_bins=NC_CANDIDATES, getent=GETENT_BIN, avahi_bins=AVAHI_CANDIDATES,
              copy=WL_COPY_BIN):
    """Names of installable pieces the scan cannot fill. Order is stable."""
    missing = []
    if not _usable_file(ping):
        missing.append("ping")
    if not _usable_file(ip_bin) and not _usable_file(arp):
        missing.append("ip")
    if not _usable_file(oui):
        missing.append("hwdata")
    if not which_first(nc_bins):
        missing.append("nc")
    has_getent = _usable_file(getent)
    has_avahi = bool(which_first(avahi_bins))
    if not has_getent and not has_avahi:
        missing.append("names")
    elif not has_avahi:
        missing.append("mdns")
    if not _usable_file(copy):
        missing.append("copy")
    return missing


def probe_host(ip, ports, port_checks, nc_bin, ping_bin, getent_bin, avahi_bin, arp, oui_path, oui_cache, lookup_slots):
    if _stopping():
        return None
    millis = ping_host(ip, ping_bin)
    if _stopping() or millis is None:
        if _stopping():
            return None
        return {
            "ip": ip, "alive": False, "ms": None, "mac": "", "vendor": "",
            "hostname": "", "hostnameSource": "", "ports": [],
        }
    with lookup_slots:
        if _stopping():
            return None
        mac = arp.get(ip, "")
        hostname, source = lookup_hostname(ip, getent_bin, avahi_bin)
        if _stopping():
            return None
        opened = open_ports(ip, ports, nc_bin) if port_checks else []
    vendor = lookup_vendor(mac, oui_path, oui_cache) if mac else ""
    return {
        "ip": ip,
        "alive": True,
        "ms": millis,
        "mac": mac,
        "vendor": vendor,
        "hostname": hostname,
        "hostnameSource": source if hostname else "",
        "ports": opened,
    }


def scan_hosts(range_text, ports, port_checks, ping_bin=PING_BIN, nc_bin=None, getent_bin=GETENT_BIN,
               avahi_bin=None, ip_bin=IP_BIN, oui_path=OUI_PATH, arp_path=ARP_PATH,
               concurrency=POOL_DEFAULT, deadline_s=SCAN_DEADLINE, emit_fn=None, stop=None):
    global _STOP_EVENT
    raw, hosts = expand_range(range_text)
    ports = parse_ports(ports)
    if not isinstance(port_checks, bool):
        raise ScanError("port checks must be on or off")
    workers = concurrency if isinstance(concurrency, int) and not isinstance(concurrency, bool) else POOL_DEFAULT
    if workers < 1:
        workers = 1
    if workers > POOL_MAX:
        workers = POOL_MAX
    if nc_bin is None and port_checks:
        nc_bin = which_first(NC_CANDIDATES)
    nc_note = ""
    if port_checks and not nc_bin:
        nc_note = "port checks need nc"
        port_checks = False
    if avahi_bin is None:
        avahi_bin = which_first(AVAHI_CANDIDATES)
    sender = emit_fn or emit
    stopper = stop or threading.Event()
    previous_stop = _STOP_EVENT
    _STOP_EVENT = stopper
    executor = None
    try:
        arp = {}
        arp.update(read_arp_table(arp_path))
        arp.update(read_neigh(ip_bin))
        oui_cache = {}
        lookup_slots = threading.BoundedSemaphore(8)
        results = []
        done = 0
        lock = threading.Lock()
        deadline = time.monotonic() + deadline_s

        def one(ip):
            if _stopping() or time.monotonic() > deadline:
                return None
            try:
                return probe_host(ip, ports, port_checks, nc_bin, ping_bin, getent_bin, avahi_bin, arp, oui_path, oui_cache, lookup_slots)
            except ScanError:
                return {
                    "ip": ip, "alive": False, "ms": None, "mac": "", "vendor": "",
                    "hostname": "", "hostnameSource": "", "ports": [],
                }

        from concurrent.futures import ThreadPoolExecutor, as_completed
        executor = ThreadPoolExecutor(max_workers=workers)
        futures = []
        for ip in hosts:
            if _stopping():
                break
            futures.append(executor.submit(one, ip))
        for future in as_completed(futures):
            if _stopping() or time.monotonic() > deadline:
                stopper.set()
                break
            row = future.result()
            if row is None:
                continue
            with lock:
                done += 1
                results.append(row)
                current = done
            sender({"t": "progress", "done": current, "total": len(hosts)})
            sender({"t": "host", **row})
    finally:
        stopper.set()
        _reap_tracked()
        if executor is not None:
            executor.shutdown(wait=True, cancel_futures=True)
        _STOP_EVENT = previous_stop
    partial = done < len(hosts)
    results.sort(key=lambda row: tuple(int(part) for part in row["ip"].split(".")))
    alive = sum(1 for row in results if row["alive"])
    when = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    document = {
        "scannedAt": when,
        "range": raw,
        "total": len(hosts),
        "done": done,
        "alive": alive,
        "partial": partial,
        "hosts": results,
    }
    sender({
        "t": "done",
        "scannedAt": when,
        "done": done,
        "total": len(hosts),
        "alive": alive,
        "partial": partial,
        "note": nc_note,
    })
    return document


def _ok_component(name):
    return bool(_COMPONENT.fullmatch(name)) and name not in (".", "..")


def passwd_home():
    import pwd
    return pwd.getpwuid(os.geteuid()).pw_dir


def open_dir_chain(home, parts, lock_leaf=True, create=True):
    if not parts or not all(_ok_component(part) for part in parts):
        raise ScanError("refusing directory chain")
    fd = os.open(home, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for index, name in enumerate(parts):
            last = index == len(parts) - 1
            try:
                opened = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            except FileNotFoundError:
                if not create:
                    raise ScanError("absent")
                os.mkdir(name, 0o700, dir_fd=fd)
                opened = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = opened
            info = os.fstat(fd)
            if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
                raise ScanError("untrusted directory")
            if last and lock_leaf and info.st_mode & 0o077:
                os.fchmod(fd, 0o700)
        return fd
    except BaseException:
        os.close(fd)
        raise


def repair_state_dir(dirfd):
    info = os.fstat(dirfd)
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.geteuid():
        raise ScanError("untrusted state directory")
    if info.st_mode & 0o077:
        os.fchmod(dirfd, 0o700)
    for name in os.listdir("/proc/self/fd/%d" % dirfd):
        if name in (".", "..") or not _ok_component(name):
            continue
        opened = -1
        try:
            opened = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
            st = os.fstat(opened)
            if not stat.S_ISREG(st.st_mode):
                os.close(opened)
                opened = -1
                os.unlink(name, dir_fd=dirfd)
                continue
            if st.st_uid == os.geteuid() and st.st_nlink == 1 and st.st_mode & 0o077:
                os.fchmod(opened, 0o600)
        except FileNotFoundError:
            continue
        except OSError as error:
            if error.errno == errno.ELOOP:
                try:
                    os.unlink(name, dir_fd=dirfd)
                except OSError:
                    pass
            continue
        finally:
            if opened >= 0:
                os.close(opened)


def read_bounded(dirfd, name, limit):
    if not _ok_component(name):
        raise ScanError("refusing state name")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
    except FileNotFoundError:
        return None
    except OSError:
        raise ScanError("refusing state file")
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > limit):
            raise ScanError("refusing state file")
        os.set_blocking(fd, True)
        blob = b""
        while len(blob) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(blob)))
            if not chunk:
                break
            blob += chunk
        if len(blob) > limit:
            raise ScanError("state file exceeds limit")
        return blob
    finally:
        os.close(fd)


def write_atomic(dirfd, name, data):
    if not _ok_component(name) or len(data) > MAX_STATE:
        raise ScanError("refusing state write")
    import secrets
    tmp = ".%s.%s.tmp" % (name, secrets.token_hex(8))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dirfd)
    try:
        os.fchmod(fd, 0o600)
        view = memoryview(data)
        while view:
            written = os.write(fd, view)
            if written <= 0:
                raise ScanError("short write")
            view = view[written:]
        os.fsync(fd)
        os.rename(tmp, name, src_dir_fd=dirfd, dst_dir_fd=dirfd)
        os.fsync(dirfd)
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dirfd)
        except OSError:
            pass
        raise
    finally:
        os.close(fd)


def _finite_int(value, low, high):
    if isinstance(value, bool) or not isinstance(value, int):
        return False
    return low <= value <= high


def validate_host(row):
    if not isinstance(row, dict) or set(row) != {"ip", "alive", "ms", "mac", "vendor", "hostname", "hostnameSource", "ports"}:
        raise ScanError("saved scan was rejected")
    if not isinstance(row["ip"], str):
        raise ScanError("saved scan was rejected")
    parse_ip(row["ip"])
    if not isinstance(row["alive"], bool):
        raise ScanError("saved scan was rejected")
    if row["ms"] is None:
        if row["alive"]:
            raise ScanError("saved scan was rejected")
    elif not _finite_int(row["ms"], 0, 10000):
        raise ScanError("saved scan was rejected")
    if row["mac"] != "" and accept_mac(row["mac"]) != row["mac"]:
        raise ScanError("saved scan was rejected")
    if not isinstance(row["vendor"], str) or row["vendor"] != accept_vendor(row["vendor"]):
        raise ScanError("saved scan was rejected")
    if not isinstance(row["hostname"], str) or (row["hostname"] and accept_hostname(row["hostname"]) != row["hostname"]):
        raise ScanError("saved scan was rejected")
    if row["hostnameSource"] not in ("", "dns", "mdns"):
        raise ScanError("saved scan was rejected")
    if row["hostnameSource"] and not row["hostname"]:
        raise ScanError("saved scan was rejected")
    if not isinstance(row["ports"], list) or len(row["ports"]) > MAX_PORTS:
        raise ScanError("saved scan was rejected")
    for port in row["ports"]:
        if not _finite_int(port, 1, 65535):
            raise ScanError("saved scan was rejected")
    return row


def validate_document(doc):
    if not isinstance(doc, dict):
        raise ScanError("saved scan was rejected")
    expected = {"scannedAt", "range", "total", "done", "alive", "partial", "hosts"}
    if set(doc) != expected:
        raise ScanError("saved scan was rejected")
    if not isinstance(doc["scannedAt"], str) or not _WHEN.fullmatch(doc["scannedAt"]):
        raise ScanError("saved scan was rejected")
    if not isinstance(doc["range"], str):
        raise ScanError("saved scan was rejected")
    expand_range(doc["range"])
    if not _finite_int(doc["total"], 0, MAX_HOSTS) or not _finite_int(doc["done"], 0, MAX_HOSTS):
        raise ScanError("saved scan was rejected")
    if not _finite_int(doc["alive"], 0, MAX_HOSTS) or not isinstance(doc["partial"], bool):
        raise ScanError("saved scan was rejected")
    if not isinstance(doc["hosts"], list) or len(doc["hosts"]) > MAX_HOSTS:
        raise ScanError("saved scan was rejected")
    for row in doc["hosts"]:
        validate_host(row)
    if doc["alive"] != sum(1 for row in doc["hosts"] if row["alive"]):
        raise ScanError("saved scan was rejected")
    return doc


def load_state(home):
    try:
        dirfd = open_dir_chain(home, PLUGIN_PARTS, lock_leaf=True, create=False)
    except ScanError as error:
        if str(error) == "absent":
            return None
        raise
    try:
        repair_state_dir(dirfd)
        raw = read_bounded(dirfd, STATE_NAME, MAX_STATE)
    finally:
        os.close(dirfd)
    if raw is None:
        return None
    try:
        doc = json.loads(raw.decode("utf-8", "strict"))
    except (UnicodeError, json.JSONDecodeError):
        raise ScanError("saved scan was rejected")
    return validate_document(doc)


def store_state(home, doc):
    payload = json.dumps(validate_document(doc), separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(payload) > MAX_STATE:
        raise ScanError("saved scan was rejected")
    dirfd = open_dir_chain(home, PLUGIN_PARTS, lock_leaf=True)
    try:
        repair_state_dir(dirfd)
        write_atomic(dirfd, STATE_NAME, payload)
    finally:
        os.close(dirfd)


def csv_cell(value):
    text = "" if value is None else str(value)
    if text[:1] in ("=", "+", "-", "@", "\t", "\r"):
        text = "'" + text
    return '"' + text.replace('"', '""') + '"'


def render_export(hosts, stamp):
    if not isinstance(stamp, str) or not _STAMP.fullmatch(stamp):
        raise ScanError("invalid export name")
    if not isinstance(hosts, list) or len(hosts) > MAX_HOSTS:
        raise ScanError("export is too large")
    header = ["ip", "alive", "latency_ms", "mac", "vendor", "hostname", "hostname_source", "open_ports"]
    csv_lines = [",".join(header)]
    text_lines = ["Mellow IP Scan", " ".join(header)]
    for row in hosts:
        validate_host(row)
        ports = " ".join(str(port) for port in row["ports"])
        values = [
            row["ip"],
            "yes" if row["alive"] else "no",
            "" if row["ms"] is None else str(row["ms"]),
            row["mac"],
            row["vendor"],
            row["hostname"],
            row["hostnameSource"],
            ports,
        ]
        csv_lines.append(",".join(csv_cell(value) for value in values))
        text_lines.append("\t".join(values))
    csv_blob = ("\n".join(csv_lines) + "\n").encode("utf-8")
    text_blob = ("\n".join(text_lines) + "\n").encode("utf-8")
    if len(csv_blob) + len(text_blob) > MAX_EXPORT:
        raise ScanError("export is too large")
    return "mellow-ip-scan-%s.csv" % stamp, csv_blob, "mellow-ip-scan-%s.txt" % stamp, text_blob


def export_files(home, hosts, stamp):
    csv_name, csv_blob, text_name, text_blob = render_export(hosts, stamp)
    dirfd = open_dir_chain(home, ("Downloads",), lock_leaf=False)
    try:
        write_atomic(dirfd, csv_name, csv_blob)
        write_atomic(dirfd, text_name, text_blob)
    finally:
        os.close(dirfd)
    return csv_name, text_name


def copy_text(text):
    if not isinstance(text, str):
        raise ScanError("nothing to copy")
    blob = text.encode("utf-8")
    if not blob or len(blob) > COPY_CAP:
        raise ScanError("nothing to copy")
    if not os.path.isfile(WL_COPY_BIN) or os.path.islink(WL_COPY_BIN):
        raise ScanError("copy needs wl-copy")
    proc = _spawn(
        [WL_COPY_BIN, "--"],
        {
            "PATH": "/usr/bin",
            "LC_ALL": "C",
            "WAYLAND_DISPLAY": SESSION["WAYLAND_DISPLAY"],
            "XDG_RUNTIME_DIR": SESSION["XDG_RUNTIME_DIR"],
        },
        subprocess.PIPE,
        stdout=subprocess.DEVNULL,
    )
    err = bytearray()
    try:
        proc.stdin.write(blob)
        proc.stdin.close()
        deadline = time.monotonic() + 2
        while proc.poll() is None and time.monotonic() < deadline and not _stopping():
            ready, _, _ = select.select([proc.stderr], [], [], 0.2)
            if ready:
                chunk = os.read(proc.stderr.fileno(), 1024)
                if chunk:
                    err.extend(chunk)
                    if len(err) > 1024:
                        break
        if proc.poll() is None:
            raise ScanError("copy failed")
        proc.wait(timeout=1)
    finally:
        _finish_child(proc, 0.25)
    if proc.returncode != 0:
        raise ScanError(sanitize_text(err.decode("utf-8", "replace"), 80) or "copy failed")


def send_wol(mac, range_text):
    packet = magic_packet(mac)
    target = broadcast_of(range_text)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        sock.settimeout(1)
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        sock.sendto(packet, (target, 9))
    finally:
        sock.close()
    return target


def read_request(limit=MAX_REQUEST):
    blob = b""
    fd = sys.stdin.fileno()
    deadline = time.monotonic() + 5
    while b"\n" not in blob and len(blob) <= limit:
        remain = deadline - time.monotonic()
        if remain <= 0:
            raise ScanError("request was not received")
        ready, _, _ = select.select([fd], [], [], min(remain, 0.2))
        if not ready:
            continue
        chunk = os.read(fd, min(4096, limit + 1 - len(blob)))
        if not chunk:
            break
        blob += chunk
    if len(blob) > limit or b"\n" not in blob:
        raise ScanError("request is too large")
    line, _rest = blob.split(b"\n", 1)
    try:
        doc = json.loads(line.decode("utf-8", "strict"))
    except (UnicodeError, json.JSONDecodeError):
        raise ScanError("request is not JSON")
    if not isinstance(doc, dict):
        raise ScanError("request is not JSON")
    return doc


_VIRTUAL_IFACE = re.compile(
    r"^(lo|docker|br-|veth|virbr|tailscale|tun|tap|wg|zt|podman|cni|flannel|dummy|nm-shared|sit|ip6tnl|vnet)"
)


def _virtual_iface(name):
    return not isinstance(name, str) or bool(_VIRTUAL_IFACE.match(name))


def _range_score(ifname, local, prefix, device, source):
    score = 40 - abs(prefix - 24)
    if device and ifname == device:
        score += 1000
    if source and local == source:
        score += 100
    addr = ipaddress.IPv4Address(local)
    if addr.is_private:
        score += 200
    return score


def detect_range(ip_bin=IP_BIN):
    code, out, _err = run_capped([ip_bin, "-4", "-j", "route"], 2, 65536)
    if code != 0:
        raise ScanError("could not read routes")
    try:
        routes = json.loads(_decode(out, 65536))
    except json.JSONDecodeError:
        raise ScanError("could not read routes")
    device = ""
    source = ""
    if isinstance(routes, list):
        for route in routes:
            if isinstance(route, dict) and route.get("dst") == "default":
                device = route.get("dev") if isinstance(route.get("dev"), str) else ""
                source = route.get("prefsrc") if isinstance(route.get("prefsrc"), str) else ""
                break
    code, out, _err = run_capped([ip_bin, "-4", "-j", "addr"], 2, 65536)
    if code != 0:
        raise ScanError("could not read addresses")
    try:
        addresses = json.loads(_decode(out, 65536))
    except json.JSONDecodeError:
        raise ScanError("could not read addresses")
    best = None
    best_score = None
    if isinstance(addresses, list):
        for link in addresses:
            if not isinstance(link, dict):
                continue
            ifname = link.get("ifname")
            if _virtual_iface(ifname):
                continue
            for info in link.get("addr_info") or []:
                if not isinstance(info, dict) or info.get("family") != "inet":
                    continue
                local = info.get("local")
                prefix = info.get("prefixlen")
                # /31 and /32 are point-to-point. /21 and wider do not fit.
                if not isinstance(local, str) or not _finite_int(prefix, 22, 30):
                    continue
                try:
                    parse_ip(local)
                    network = ipaddress.IPv4Network("%s/%s" % (local, prefix), strict=False)
                except (ScanError, ValueError):
                    continue
                if network.num_addresses > MAX_HOSTS:
                    continue
                score = _range_score(ifname, local, prefix, device, source)
                if best is None or score > best_score:
                    best = str(network)
                    best_score = score
    if not best:
        raise ScanError("no scannable subnet")
    expand_range(best)
    return best


# The panel hotkey is one fixed block. The chord and the command are
# constants, so a click cannot splice a different key or program in.
HOTKEY_BEGIN = "-- mellow-ip-scan: begin"
HOTKEY_BODY = 'o.bind("SUPER + ALT + N", "Mellow IP Scan", { panel = "io.github.07dcolem.mellow-ip-scan" })'
HOTKEY_END = "-- mellow-ip-scan: end"
HOTKEY_BLOCK = HOTKEY_BEGIN + "\n" + HOTKEY_BODY + "\n" + HOTKEY_END + "\n"
BINDINGS_DIR = (".config", "hypr")
BINDINGS_NAME = "bindings.lua"
# Omarchy loads ~/.local/state/?.lua before its own modules. This name is
# default.hypr.helpers. It is created only when absent, then left in place.
BIND_STATE_DIR = (".local", "state", "default", "hypr")
BIND_STATE_NAME = "helpers.lua"
MAX_BINDINGS = 256 * 1024
HYPRCTL = "/usr/bin/hyprctl"
# linux/fs.h. renameat2 fails with EEXIST when the destination name exists.
RENAME_NOREPLACE = 1
# Hyprland: SUPER is bit 6, ALT is bit 3. Aliases share those bits.
PANEL_CHORD_MASK = (1 << 6) | (1 << 3)
_MOD_BITS = {
    "SHIFT": 1 << 0,
    "CAPS": 1 << 1,
    "CTRL": 1 << 2,
    "CONTROL": 1 << 2,
    "ALT": 1 << 3,
    "MOD1": 1 << 3,
    "MOD2": 1 << 4,
    "MOD3": 1 << 5,
    "SUPER": 1 << 6,
    "WIN": 1 << 6,
    "LOGO": 1 << 6,
    "MOD4": 1 << 6,
    "META": 1 << 6,
    "MOD5": 1 << 7,
}
# code:N is a physical keycode. The word alternative must not swallow the
# "code" prefix and leave the colon behind.
_KEY_TOKEN = r"(?:[Cc][Oo][Dd][Ee]:\d+|[A-Za-z_][A-Za-z0-9_]*)"
_CHORD_CHAIN = re.compile(_KEY_TOKEN + r"(?:\s*\+\s*" + _KEY_TOKEN + r")+")
# None asks panel_keycodes() to resolve the layout. Tests inject a set.
_PANEL_KEYCODES = None
_DETECTED_KEYCODES = None
# Helpers load before any bind. The chord is registered only after Hyprland
# finishes the config, and only when no parsed bind already uses it.
# A code: bind counts only for a layout in the loader's table. An unlisted
# layout counts every code bind, so a personal shortcut is not missed.
# The loader does not call Hyprland and does not open a keymap.
PANEL_BIND_LUA = b"""-- mellow-ip-scan: begin
-- Created only when this path is absent. It is never replaced.
-- Omarchy's helpers run first. The chord is added after every other file
-- has registered its binds, and only when that parsed chord is absent.
-- A code: bind counts when its keycode is the N key on a listed layout.
-- An unlisted layout counts every code bind. This plugin's panel id on
-- the exact SUPER + ALT + N spelling is held back until that check.
-- A personal bind is registered even when the description matches.
local path = (os.getenv("OMARCHY_PATH") or "/usr/share/omarchy") .. "/default/hypr/helpers.lua"
dofile(path)
local seen = {}
local pass_panel = false
local added = false
local original = hl.bind
hl.bind = function(keys, dispatcher, opts)
  local bind = original(keys, dispatcher, opts)
  if bind ~= nil then
    seen[#seen + 1] = bind
  end
  return bind
end
local original_bind = o.bind
o.bind = function(keys, description, dispatcher, options)
  if pass_panel ~= true and type(dispatcher) == "table"
      and dispatcher.panel == "io.github.07dcolem.mellow-ip-scan"
      and type(keys) == "string"
      and string.upper((string.gsub(keys, "%s+", ""))) == "SUPER+ALT+N" then
    return nil
  end
  return original_bind(keys, description, dispatcher, options)
end
local MOD = 72
local NON_LATIN = {
  af = true, am = true, ara = true, bd = true, bg = true, by = true, et = true,
  ge = true, gr = true, il = true, ["in"] = true, iq = true, ir = true,
  kg = true, kh = true, kz = true, la = true, lk = true, mk = true, mm = true,
  mn = true, mv = true, np = true, rs = true, ru = true, sy = true, th = true,
  tj = true, ua = true,
}
local NON_LATIN_US = { chr = true, rus = true }
local KNOWN_N = {
  ["us|"] = 57, ["fr|"] = 57, ["de|"] = 57, ["gb|"] = 57,
  ["us|dvorak"] = 46, ["us|dvorak-intl"] = 46,
  ["us|dvorak-classic"] = 46, ["us|dvorak-alt-intl"] = 46,
  ["us|colemak"] = 44, ["us|colemak_dh"] = 44, ["us|workman"] = 44,
}
local function csv(text)
  local items = {}
  for item in string.gmatch(tostring(text) .. ",", "([^,]*),") do
    items[#items + 1] = item
  end
  return items
end
local function resolved_n_keycode()
  local ok, keyboard = pcall(require, "default.hypr.keyboard")
  if not ok or type(keyboard) ~= "table" or type(keyboard.selected) ~= "function" then
    return nil
  end
  local selected_ok, selected = pcall(keyboard.selected)
  if not selected_ok or type(selected) ~= "table" or type(selected.XKBLAYOUT) ~= "string" then
    return nil
  end
  local layout = selected.XKBLAYOUT
  local variant = selected.XKBVARIANT
  if type(variant) ~= "string" then
    variant = ""
  end
  local layouts = csv(layout)
  local variants = csv(variant)
  local first = layouts[1] or ""
  local first_variant = variants[1] or ""
  if NON_LATIN[first] then
    local us_variant = ""
    local us_index = nil
    local index = 1
    while index <= #layouts do
      if layouts[index] == "us" and NON_LATIN_US[variants[index] or ""] ~= true then
        us_variant = variants[index] or ""
        us_index = index
        break
      end
      index = index + 1
    end
    if us_index ~= nil then
      table.remove(layouts, us_index)
      if variants[us_index] ~= nil then
        table.remove(variants, us_index)
      end
    end
    table.insert(layouts, 1, "us")
    table.insert(variants, 1, us_variant)
    first = "us"
    first_variant = us_variant
  end
  if first == "" then
    return nil
  end
  return KNOWN_N[first .. "|" .. first_variant]
end
local n_key = resolved_n_keycode()
local function same_code(number)
  if type(number) ~= "number" or number == 0 then
    return false
  end
  if n_key == nil then
    return true
  end
  return number == n_key
end
local function last_token(text)
  local last = nil
  for part in string.gmatch(text, "[^+]+") do
    last = string.match(part, "^%s*(.-)%s*$")
  end
  return last
end
local function chord_taken()
  local index = 1
  while index <= #seen do
    local bind = seen[index]
    local submap = bind.submap
    if bind.modmask == MOD and (submap == nil or submap == "") and bind.mouse ~= true then
      local key = bind.key
      if type(key) == "string" and string.upper(key) == "N" then
        return true
      end
      if same_code(bind.keycode) then
        return true
      end
      local shown = bind.display_key
      if type(shown) ~= "string" or shown == "" then
        shown = ""
      end
      local token = last_token(shown)
      if type(token) == "string" then
        local upper = string.upper(token)
        if upper == "N" then
          return true
        end
        local digits = string.match(upper, "^CODE:(%d+)$")
        if same_code(tonumber(digits or "")) then
          return true
        end
      end
    end
    index = index + 1
  end
  return false
end
local function consider()
  if added or chord_taken() then
    return
  end
  added = true
  pass_panel = true
  o.bind("SUPER + ALT + N", "Mellow IP Scan", { panel = "io.github.07dcolem.mellow-ip-scan" })
  pass_panel = false
end
hl.on("config.reloaded", function()
  hl.timer(consider, { timeout = 1, type = "oneshot" })
end)
-- mellow-ip-scan: end
"""


def _token_is_n(token, codes):
    """True for the N keysym or a code: bind of that physical key. Keycode 0 is not."""
    if token == "N":
        return True
    match = re.fullmatch(r"CODE:(\d+)", token)
    if not match:
        return False
    number = int(match.group(1))
    return number != 0 and number in codes


def _chain_is_panel_chord(chain):
    """True when a + chain is the panel chord in any Hyprland modifier spelling."""
    mask = 0
    key = None
    codes = panel_keycodes()
    for part in chain.split("+"):
        token = part.strip().upper()
        if not token:
            return False
        bit = _MOD_BITS.get(token)
        if key is not None:
            return False
        if bit is None:
            key = "N" if _token_is_n(token, codes) else token
            continue
        mask |= bit
    return key == "N" and mask == PANEL_CHORD_MASK


def _line_names_panel_chord(line):
    return any(_chain_is_panel_chord(chain) for chain in _CHORD_CHAIN.findall(line))


def _marker_span(lines):
    """Return exact and the body index, none, or broken."""
    begins = [index for index, line in enumerate(lines) if line == HOTKEY_BEGIN]
    ends = [index for index, line in enumerate(lines) if line == HOTKEY_END]
    if len(begins) != len(ends) or len(begins) > 1:
        return "broken", None
    if not begins:
        return "none", None
    begin = begins[0]
    if ends[0] != begin + 2 or lines[begin + 1] != HOTKEY_BODY:
        return "broken", None
    return "exact", begin + 1


def _outside_chords(lines, body_index):
    count = 0
    for index, line in enumerate(lines):
        if index == body_index:
            continue
        if _line_names_panel_chord(line):
            count += 1
    return count


def classify_bindings(text):
    """Return free, ours, taken, or broken. broken refuses to publish.

    One exact marked block and no other chord is ours. A personal chord
    beside that exact block is taken, so the loader can still swallow the
    direct bind. A block that is not the exact three lines stays broken.
    """
    if not isinstance(text, str) or "\x00" in text:
        return "broken"
    try:
        size = len(text.encode("utf-8"))
    except UnicodeError:
        return "broken"
    if size > MAX_BINDINGS:
        return "broken"
    lines = text.splitlines()
    kind, body = _marker_span(lines)
    if kind == "broken":
        return "broken"
    outside = _outside_chords(lines, body)
    if kind == "exact":
        if outside:
            return "taken"
        return "ours"
    if outside:
        return "taken"
    return "free"


def _identity_or_none(dirfd, name):
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=dirfd)
    except OSError:
        return None
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode):
            return None
        return info.st_dev, info.st_ino
    finally:
        os.close(fd)


def _fill_temp(fd, data):
    view = memoryview(data)
    while view:
        written = os.write(fd, view)
        if written <= 0:
            raise ScanError("short write")
        view = view[written:]
    os.fsync(fd)


def _write_temp(dirfd, name, data, mode):
    """Create a finished sibling. The live name is not opened for write."""
    tmp = ".%s.%s.tmp" % (name, os.urandom(8).hex())
    if not _ok_component(tmp):
        raise ScanError("refusing bindings")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600, dir_fd=dirfd)
    try:
        os.fchmod(fd, mode)
        _fill_temp(fd, data)
        return tmp
    except BaseException:
        try:
            os.unlink(tmp, dir_fd=dirfd)
        except OSError:
            pass
        raise
    finally:
        os.close(fd)


def _rename_noreplace(dirfd, src, dst):
    """Publish src onto dst only when dst does not exist.

    The kernel rejects the rename when the destination name is already there.
    A file created after the temporary was written stays the directory entry.
    """
    if not _ok_component(src) or not _ok_component(dst):
        raise ScanError("refusing bindings")
    libc = ctypes.CDLL(None, use_errno=True)
    renameat2 = libc.renameat2
    renameat2.argtypes = [
        ctypes.c_int, ctypes.c_char_p, ctypes.c_int, ctypes.c_char_p, ctypes.c_uint,
    ]
    renameat2.restype = ctypes.c_int
    ctypes.set_errno(0)
    result = renameat2(dirfd, os.fsencode(src), dirfd, os.fsencode(dst), RENAME_NOREPLACE)
    if result == 0:
        return
    error = ctypes.get_errno()
    raise OSError(error, os.strerror(error), dst)


def publish_absent(dirfd, name, data):
    """Create name with data. An existing name is left unchanged.

    The temporary is synced before renameat2(RENAME_NOREPLACE). That call is
    the publication. It does not replace a file, a symlink, or a directory.
    """
    if not isinstance(data, bytes) or b"\x00" in data or len(data) > MAX_BINDINGS:
        raise ScanError("refusing bindings")
    if not _ok_component(name):
        raise ScanError("refusing bindings")
    tmp = _write_temp(dirfd, name, data, 0o600)
    published = False
    try:
        _rename_noreplace(dirfd, tmp, name)
        published = True
        try:
            os.fsync(dirfd)
        except OSError:
            pass
        return True
    except FileExistsError:
        return False
    finally:
        if not published:
            try:
                os.unlink(tmp, dir_fd=dirfd)
            except OSError:
                pass


class _XkbRuleNames(ctypes.Structure):
    _fields_ = [
        ("rules", ctypes.c_char_p),
        ("model", ctypes.c_char_p),
        ("layout", ctypes.c_char_p),
        ("variant", ctypes.c_char_p),
        ("options", ctypes.c_char_p),
    ]


def _option_string(blob):
    try:
        text = blob.decode("utf-8", "strict")
    except UnicodeError:
        raise ScanError("could not read keybindings")
    for line in text.splitlines():
        if line.startswith("str:"):
            return line[4:].strip()
    raise ScanError("could not read keybindings")


def _xkb_n_keycodes(layout, variant):
    """Level-1 keycodes whose keysym is n. Keycode 0 and NoSymbol are omitted."""
    lib = ctypes.CDLL("libxkbcommon.so.0")
    lib.xkb_context_new.argtypes = [ctypes.c_int]
    lib.xkb_context_new.restype = ctypes.c_void_p
    lib.xkb_context_unref.argtypes = [ctypes.c_void_p]
    lib.xkb_keymap_new_from_names.argtypes = [
        ctypes.c_void_p, ctypes.POINTER(_XkbRuleNames), ctypes.c_int,
    ]
    lib.xkb_keymap_new_from_names.restype = ctypes.c_void_p
    lib.xkb_keymap_unref.argtypes = [ctypes.c_void_p]
    lib.xkb_keymap_min_keycode.argtypes = [ctypes.c_void_p]
    lib.xkb_keymap_min_keycode.restype = ctypes.c_uint
    lib.xkb_keymap_max_keycode.argtypes = [ctypes.c_void_p]
    lib.xkb_keymap_max_keycode.restype = ctypes.c_uint
    lib.xkb_state_new.argtypes = [ctypes.c_void_p]
    lib.xkb_state_new.restype = ctypes.c_void_p
    lib.xkb_state_unref.argtypes = [ctypes.c_void_p]
    lib.xkb_state_key_get_one_sym.argtypes = [ctypes.c_void_p, ctypes.c_uint]
    lib.xkb_state_key_get_one_sym.restype = ctypes.c_uint32
    lib.xkb_keysym_from_name.argtypes = [ctypes.c_char_p, ctypes.c_int]
    lib.xkb_keysym_from_name.restype = ctypes.c_uint32
    context = lib.xkb_context_new(0)
    if not context:
        raise ScanError("could not read keybindings")
    try:
        names = _XkbRuleNames(
            b"evdev", b"pc105",
            (layout or "us").encode("ascii", "strict"),
            variant.encode("ascii", "strict"),
            b"",
        )
        keymap = lib.xkb_keymap_new_from_names(context, ctypes.byref(names), 0)
        if not keymap:
            raise ScanError("could not read keybindings")
        try:
            state = lib.xkb_state_new(keymap)
            if not state:
                raise ScanError("could not read keybindings")
            try:
                # XKB_KEYSYM_CASE_INSENSITIVE is bit 0. NoSymbol is 0.
                symbol = lib.xkb_keysym_from_name(b"n", 1)
                if symbol == 0:
                    raise ScanError("could not read keybindings")
                found = set()
                code = lib.xkb_keymap_min_keycode(keymap)
                limit = min(lib.xkb_keymap_max_keycode(keymap), 255)
                while code <= limit:
                    if code != 0 and lib.xkb_state_key_get_one_sym(state, code) == symbol:
                        found.add(int(code))
                    code += 1
                return found
            finally:
                lib.xkb_state_unref(state)
        finally:
            lib.xkb_keymap_unref(keymap)
    finally:
        lib.xkb_context_unref(context)


def _detect_n_keycodes():
    """Keycodes Hyprland will treat as N. getoption is already the first layout.

    A failed lookup falls back to 57 only for an empty or US layout with no
    variant. Any other failure matches no code, so a webcam bind is not the chord.
    """
    layout = "us"
    variant = ""
    try:
        layout = _option_string(_hyprctl(["getoption", "input:kb_layout"], 5, 65536)).split(",")[0].strip()
        variant = _option_string(_hyprctl(["getoption", "input:kb_variant"], 5, 65536)).split(",")[0].strip()
    except ScanError:
        return {57}
    try:
        found = _xkb_n_keycodes(layout or "us", variant)
    except (OSError, ScanError, UnicodeError, AttributeError):
        if layout in ("", "us") and variant == "":
            return {57}
        return set()
    found.discard(0)
    if not found and layout in ("", "us") and variant == "":
        return {57}
    return found


def panel_keycodes():
    global _DETECTED_KEYCODES
    if _PANEL_KEYCODES is not None:
        return _PANEL_KEYCODES
    if _DETECTED_KEYCODES is None:
        _DETECTED_KEYCODES = _detect_n_keycodes()
    return _DETECTED_KEYCODES


def _row_is_personal_panel_chord(row):
    if not isinstance(row, dict) or row.get("mouse") is True:
        return False
    mask = row.get("modmask")
    if isinstance(mask, bool) or not isinstance(mask, int) or mask != PANEL_CHORD_MASK:
        return False
    submap = row.get("submap")
    if submap not in ("", None):
        return False
    description = row.get("description")
    key = row.get("key")
    codes = panel_keycodes()
    if isinstance(key, str):
        token = key.strip().split("+")[-1].strip().upper()
        if token == "N":
            return description != "Mellow IP Scan"
        if _token_is_n(token, codes) and token != "N":
            return True
    code = row.get("keycode")
    if isinstance(code, bool) or not isinstance(code, int):
        return False
    return code != 0 and code in codes


def binds_include_panel_chord(blob):
    try:
        rows = json.loads(blob)
    except (json.JSONDecodeError, UnicodeError):
        raise ScanError("could not read keybindings")
    if not isinstance(rows, list):
        raise ScanError("could not read keybindings")
    return any(_row_is_personal_panel_chord(row) for row in rows)


def _bind_text_blocks(text):
    blocks = []
    header = None
    fields = {}

    def flush():
        nonlocal header, fields
        if header is not None:
            blocks.append((header, fields))
        header = None
        fields = {}

    for line in text.splitlines():
        if line.startswith("bind"):
            flush()
            header = line.strip()
            fields = {}
        elif header is not None and ":" in line:
            name, value = line.strip().split(":", 1)
            fields[name.strip()] = value.strip()
        elif line.strip() == "":
            flush()
    flush()
    return blocks


def binds_text_include_panel_chord(blob):
    """True when `hyprctl binds` text shows a personal Super+Alt+N chord.

    JSON omits the display key, and a Lua code: bind reports keycode 0 there.
    The text form prints that display key. Mouse binds carry an m flag.
    The scanner's own keysym bind is not a personal chord. A code: bind is.
    """
    if not isinstance(blob, (bytes, bytearray)):
        raise ScanError("could not read keybindings")
    try:
        text = blob.decode("utf-8", "strict")
    except UnicodeError:
        raise ScanError("could not read keybindings")
    codes = panel_keycodes()
    for header, fields in _bind_text_blocks(text):
        if not header.startswith("bind"):
            continue
        if "m" in header[4:]:
            continue
        if fields.get("modmask") != str(PANEL_CHORD_MASK):
            continue
        if fields.get("submap", "") != "":
            continue
        key_line = fields.get("key", "")
        token = key_line.split("+")[-1].strip().upper() if key_line else ""
        description = fields.get("description", "")
        if token == "N":
            if description != "Mellow IP Scan":
                return True
        elif _token_is_n(token, codes):
            return True
        code_text = fields.get("keycode", "")
        if code_text.isdigit():
            number = int(code_text)
            if number != 0 and number in codes:
                return True
    return False


def combine_hotkey(file_state, live_taken):
    if file_state == "broken":
        return "broken"
    if live_taken:
        return "taken"
    return file_state


def read_shared(dirfd, name, limit):
    """Read one regular file the user owns. Group or other write is refused."""
    if not _ok_component(name):
        raise ScanError("refusing bindings")
    try:
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=dirfd)
    except FileNotFoundError:
        return None
    except OSError:
        raise ScanError("refusing bindings")
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.geteuid()
                or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size > limit):
            raise ScanError("refusing bindings")
        os.set_blocking(fd, True)
        blob = b""
        while len(blob) <= limit:
            chunk = os.read(fd, min(65536, limit + 1 - len(blob)))
            if not chunk:
                break
            blob += chunk
        if len(blob) > limit:
            raise ScanError("refusing bindings")
        return blob, info.st_mode & 0o777
    finally:
        os.close(fd)


def _hypr_env():
    runtime = SESSION["XDG_RUNTIME_DIR"]
    signature = SESSION["HYPRLAND_INSTANCE_SIGNATURE"]
    if not runtime or not signature:
        raise ScanError("could not read keybindings")
    env = {"XDG_RUNTIME_DIR": runtime, "HYPRLAND_INSTANCE_SIGNATURE": signature}
    if SESSION["WAYLAND_DISPLAY"]:
        env["WAYLAND_DISPLAY"] = SESSION["WAYLAND_DISPLAY"]
    return env


def _hyprctl(args, timeout, limit):
    code, out, _err = run_capped([HYPRCTL, *args], timeout, limit, 8192, _hypr_env())
    if code != 0:
        raise ScanError("could not read keybindings")
    return out


def live_panel_chord():
    return binds_text_include_panel_chord(_hyprctl(["binds"], 5, 1024 * 1024))


def _bindings_text(config_dirfd):
    loaded = read_shared(config_dirfd, BINDINGS_NAME, MAX_BINDINGS)
    if loaded is None:
        return None
    blob, _mode = loaded
    try:
        return blob.decode("utf-8", "strict")
    except UnicodeError:
        return None


def _bindings_file_state(config_dirfd):
    text = _bindings_text(config_dirfd)
    if text is None:
        return "broken"
    return classify_bindings(text)


def _exact_legacy(config_dirfd):
    text = _bindings_text(config_dirfd)
    if text is None or "\x00" in text:
        return False
    kind, _body = _marker_span(text.splitlines())
    return kind == "exact"


def _state_bind_kind(state_dirfd):
    """Return ours, absent, or other. A dirfd of None is absent."""
    if state_dirfd is None:
        return "absent"
    try:
        loaded = read_shared(state_dirfd, BIND_STATE_NAME, MAX_BINDINGS)
    except ScanError:
        return "other"
    if loaded is None:
        return "absent"
    blob, _mode = loaded
    if blob == PANEL_BIND_LUA:
        return "ours"
    return "other"


def install_panel_bind(config_dirfd, state_dirfd, write):
    """Publish the helpers loader only when its name is absent.

    ~/.config/hypr/bindings.lua is read and never written. An exact legacy
    block is not a reason to skip the loader when the helpers path is absent:
    the direct bind then passes through the same precedence check. A personal
    chord with no legacy block does not publish. An existing helpers file is
    left in place, including one that is not this loader, so a direct bind
    beside that file is not moved into this check.
    """
    file_state = _bindings_file_state(config_dirfd)
    if file_state == "broken":
        return "broken", False
    legacy = _exact_legacy(config_dirfd)
    kind = _state_bind_kind(state_dirfd)
    if kind == "other":
        return "broken", False
    if kind == "ours":
        if file_state == "free":
            return "ours", False
        return file_state, False
    if not write:
        return file_state, False
    if not legacy and file_state != "free":
        return file_state, False
    if state_dirfd is None:
        return "broken", False
    if publish_absent(state_dirfd, BIND_STATE_NAME, PANEL_BIND_LUA):
        if file_state == "free":
            return "ours", True
        return file_state, True
    if _state_bind_kind(state_dirfd) == "ours":
        if file_state == "free":
            return "ours", False
        return file_state, False
    return "broken", False


def _open_state_dir(home, create):
    try:
        return open_dir_chain(home, BIND_STATE_DIR, lock_leaf=create, create=create)
    except ScanError as error:
        if not create and str(error) == "absent":
            return None
        raise


def panel_hotkey(home, write):
    """Read the user bindings. write=True creates the loader and reloads.

    write=False, the status check, never creates the loader and never reloads.
    The user's bindings.lua is not opened for write. A new config error does
    not delete the loader or rewrite bindings.lua: unlinking that name can
    remove a file the user replaced after the publish.
    """
    config = open_dir_chain(home, BINDINGS_DIR, lock_leaf=False, create=False)
    try:
        state_fd = _open_state_dir(home, False)
        try:
            file_state, _wrote = install_panel_bind(config, state_fd, False)
        finally:
            if state_fd is not None:
                os.close(state_fd)
        if file_state == "broken":
            return "broken", False
        legacy = _exact_legacy(config)
        try:
            live = live_panel_chord()
        except ScanError:
            if write:
                return "broken", False
            raise
        observed = combine_hotkey(file_state, live)
        # Status never publishes. Set publishes only when the helpers path
        # is absent: a personal chord with no legacy block does not need the
        # loader, and an exact legacy block does, so its direct bind passes
        # the precedence check. A helpers file that already exists is not
        # replaced on either path.
        if not write or (observed != "free" and not legacy) or (live and not legacy):
            return observed, False
        # Hyprland was queried above. Read the files again before creating
        # anything, so a save during that wait is the file that is kept.
        before = _hyprctl(["configerrors"], 5, 65536)
        state_fd = _open_state_dir(home, True)
        try:
            new_state, wrote = install_panel_bind(config, state_fd, True)
        finally:
            if state_fd is not None:
                os.close(state_fd)
        if not wrote:
            return combine_hotkey(new_state, live), False
        _hyprctl(["reload"], 8, 65536)
        after = _hyprctl(["configerrors"], 5, 65536)
        if before.strip() != after.strip():
            raise ScanError("hyprland reported new config errors")
        return combine_hotkey(new_state, live), True
    finally:
        os.close(config)


def main(argv):
    capture_session()
    scrub_environ()
    signal.signal(signal.SIGTERM, _on_stop)
    signal.signal(signal.SIGINT, _on_stop)
    if len(argv) != 2 or argv[1] not in ("detect", "scan", "wol", "read-state", "write-state", "export", "copy", "tools", "hotkey-status", "hotkey-set"):
        return 2
    verb = argv[1]
    home = passwd_home()
    try:
        if verb == "detect":
            emit({"t": "detect", "range": detect_range()})
        elif verb == "read-state":
            doc = load_state(home)
            if doc is None:
                emit({"t": "state", "scan": None})
            else:
                emit({
                    "t": "meta", "scannedAt": doc["scannedAt"], "range": doc["range"],
                    "total": doc["total"], "done": doc["done"], "alive": doc["alive"],
                    "partial": doc["partial"],
                })
                for row in doc["hosts"]:
                    emit({"t": "host", **row})
                emit({"t": "end"})
        elif verb == "write-state":
            store_state(home, validate_document(read_request()))
            emit({"t": "wrote"})
        elif verb == "scan":
            req = read_request()
            if set(req) - {"range", "ports", "portChecks"}:
                raise ScanError("request is not JSON")
            doc = scan_hosts(
                req.get("range", ""),
                req.get("ports", ""),
                req.get("portChecks", False) is True,
            )
            try:
                store_state(home, doc)
            except ScanError as error:
                emit({"t": "error", "error": sanitize_text(str(error), 160)})
        elif verb == "wol":
            req = read_request()
            target = send_wol(req.get("mac", ""), req.get("range", ""))
            emit({"t": "wol", "broadcast": target})
        elif verb == "export":
            req = read_request(MAX_EXPORT)
            csv_name, text_name = export_files(home, req.get("hosts", []), req.get("stamp", ""))
            emit({"t": "export", "csv": csv_name, "txt": text_name})
        elif verb == "copy":
            req = read_request()
            copy_text(req.get("text", ""))
            emit({"t": "copied"})
        elif verb == "tools":
            emit({"t": "tools", "missing": ",".join(tool_gaps())})
        elif verb == "hotkey-status":
            state, _wrote = panel_hotkey(home, False)
            emit({"t": "hotkey", "state": state})
        elif verb == "hotkey-set":
            state, wrote = panel_hotkey(home, True)
            emit({"t": "hotkey", "state": state, "wrote": wrote is True})
    except ScanError as error:
        return fail(str(error))
    except OSError:
        return fail("scan failed")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
