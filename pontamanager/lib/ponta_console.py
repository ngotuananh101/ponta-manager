#!/usr/bin/python3 -I
# Ponta Console • Python 3.10+ • Linux / systemd
# Managed application: ponta-console
"""Quản lý VPS, Docker, FORWARD và NetBird. Không tự đổi cấu hình khi mở menu.

Chạy trực tiếp với sudo python3 -I ponta_console.py. Bản này đứng cạnh
/usr/local/sbin/ponta-maintenance, không ghi đè lệnh Bash cũ. Mục 8 → 1
cài lệnh sudo ponta-console. Mục 8 → 2 chuyển từng timer v1.1.1 đã chọn
sang Python. Sau đó chỉ quản lý các timer này bằng ponta-console.

Timer Docker dùng Safe 7 ngày mặc định. Các lệnh run docker thủ công giữ hành vi cũ.
Mục 3 lọc VPS và Docker qua IPv4/IPv6. Với cấu hình Docker từ 3.4, chọn
3 → 11 → 1 để bổ sung docker-proxy. Khi tạo mới, lọc proxy bật mặc định.
Cần docker.service đang chạy, cgroup v2 và nft socket cgroupv2. Khi lưu,
Console thêm hook trước và sau khi khởi động Docker để cập nhật cgroup.
Nếu hook không thể nạp bộ lọc, systemd có thể từ chối khởi động Docker.
Lọc từ WAN tới bridge qua DNAT và tới các socket trong cgroup Docker qua INPUT.
VPS INPUT vẫn áp dụng cho proxy. Mở ở cả hai nếu VPS mặc định DROP.
Không bao gồm host network, Docker rootless, Swarm hay direct routing.
Mục 3 → 1 xem các cổng Docker đã ánh xạ. Khi thêm quy tắc, nhập cổng
phía VPS nằm bên trái dấu →. Chọn 3 → 10 để đổi WAN và bridge.
Nâng cấp Console giữ nguyên quy tắc đã lưu. Mục 3 → 5 xóa ngoại lệ
để cổng trở về chính sách mặc định của phạm vi đã chọn.
Xem sudo ponta-console firewall, hoàn tác trong 180 giây bằng sudo ponta-console
firewall rollback. Tắt lọc proxy ở 3 → 11 trước khi hạ về 3.4.
Mục 8 → 5 đổi múi giờ VPS sang Asia/Ho_Chi_Minh (UTC+07:00).
Trang chính hiển thị lần chạy gần nhất và lịch kế tiếp theo giờ hệ thống.
Nhấn R rồi Enter để làm mới, T để chọn container. CLI dashboard chỉ hiển thị.
Mục 4 quản lý NetBird trên máy này. Chọn 4 → 8 để cài NetBird CLI qua APT,
sau đó chọn 4 → 3 để kết nối. Có thể dùng sudo ponta-console netbird install. Các lệnh
đều có tiền tố sudo ponta-console, ví dụ sudo ponta-console netbird exit.
Dùng netbird để xem peer, netbird networks để xem mạng, netbird exit để
chọn Exit Node, netbird off để bỏ Exit Node, netbird up hoặc down để kết nối/ngắt.
Khi đổi Exit Node hoặc ngắt, systemd thử hoàn tác sau 120 giây nếu chưa nhập
LUU. Giữ một phiên SSH dự phòng. Lệnh netbird rollback hoàn tác ngay.
Bộ hẹn giờ tạm mất khi khởi động lại. Không reboot trong lúc thử.
Dấu — nghĩa là không có mốc thời gian.
Cần Python 3.10+, Debian/Ubuntu, systemd. Netcheck dùng Docker rootful,
iproute2 và nsenter, thử TCP đến 1.1.1.1 và 8.8.8.8 trên cổng 443, hỏi
DNS bản ghi A của example.com. Khi không có container đang chạy và không
chỉ định đích, mục 1 và netcheck chạy alpine:3.22 tạm trên bridge để ping
1.1.1.1, phân giải google.com và lấy IP qua HTTPS từ api.ipify.org.
Docker chỉ tải image khi thiếu. Container tự xóa, image được giữ để dùng lại.
FORWARD cần nft và systemd-run. Chọn đúng
chain tường lửa của host. Không áp dụng trên các chain do Docker quản lý.
Mục 2 → 3 đặt policy accept trên base chain đã chọn và gỡ DROP cuối chain
cùng hai rule Docker cũ nếu khớp mẫu. Vẫn giữ các rule chặn có điều kiện.
Chỉ lưu khi nhập LUU. Không sửa nftables.conf. Mục 2 → 4 phục hồi policy
và các rule gốc đã gỡ. Số handle và bộ đếm có thể thay đổi.
Khi chọn lại chế độ Docker, rule mới đặt trước DROP/REJECT vô điều kiện
(đơn lẻ hoặc kèm counter). Giữ nguyên các rule lọc có điều kiện. Nếu máy
dùng nft flush ruleset, hãy kiểm tra riêng NAT của Docker sau mỗi lần reload.
Thử tối đa 5 phút. Nếu qua SSH, giữ thêm một phiên để kiểm tra mạng.
Lệnh sudo ponta-console rollback hủy lần thử đang chờ. Khi đã lưu, chọn
mục 2 → 4 để gỡ rule Ponta Console. Dữ liệu sao lưu ở /var/backups/ponta-console.
"""

import hashlib
import argparse
import io
import contextlib
import datetime as dt
import fcntl
import ipaddress
import json
import os
from pathlib import Path
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess as sp
import sys
import tempfile
import textwrap
import time

VERSION = "3.5.1-pm1.5.0"
TIMER_SUFFIX = '.timer'
SERVICE_SUFFIX = '.service'
PYTHON_BIN = '/usr/bin/python3'
HTTPS_ONLY = '=https'
INVALID_TASK = 'Tác vụ không hợp lệ.'
SYSTEMD_UNIT_OPTION = '--unit='
SYSTEMD_TIMER_ACCURACY = '--timer-property=AccuracySec=1s'
SYSTEMD_RESTART_ON_FAILURE = '--property=Restart=on-failure'
OVERVIEW_TITLE = 'Tổng quan'
UNMANAGED_LABEL = 'Chưa quản lý'
NFT_ADD_CHAIN = 'add chain '
DANGLING_FILTER = 'dangling=true'
HISTORY = Path("/var/lib/ponta-console/history")
SCHEDULE_LABELS = {"docker": "Lịch dọn Docker", "ipsum": "Lịch IPsum", "cloudflare": "Lịch Cloudflare"}
APP = Path("/usr/local/sbin/ponta-console")
UNIT = Path("/etc/systemd/system")
BACKUP = Path("/var/backups/ponta-console")
CACHE = Path("/etc/ipsum-nft/blacklist.txt")
NGINX = "/www/server/nginx/sbin/nginx"
REAL = Path("/www/server/panel/vhost/nginx/0.cloudflare_realip.conf")
MARK = "# Managed by ponta-maintenance"
OWN = "# Managed by ponta-console"
JOBS = {"docker": "ponta-docker-clean", "ipsum": "ipsum-nft", "cloudflare": "ponta-cloudflare-realip"}
CAL = {"docker": "*-*-* 03:00:00", "ipsum": "*-*-* 00,06,12,18:00:00", "cloudflare": "*-*-* 04:00:00"}
LOG = {'docker': Path("/var/log/ponta-maintenance/docker.log"), 'ipsum': Path("/var/log/ipsum-nft/ipsum.log"), 'cloudflare': Path("/var/log/cf_realip.log")}
REST = "ipsum-nft-restore"
HOOK = UNIT / "nftables.service.d/90-ipsum-restore.conf"
FW = Path("/etc/ponta-console/forward.json")
TRIAL = Path("/run/ponta-console/trial.json")
FWUNIT = UNIT / "ponta-console-forward.service"
FWHOOK = UNIT / "nftables.service.d/95-ponta-console-forward.conf"
TAG = "ponta-console:v2:"
DOCKER = ("docker", "--host", "unix:///var/run/docker.sock")
SYS = ("systemctl", "--no-pager")
EXEC = f"/usr/bin/python3 -I {APP}"
ENV = dict(
    os.environ,
    PATH="/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin",
    LC_ALL="C.UTF-8",
    SYSTEMD_COLORS="0",
    SYSTEMD_PAGER="cat",
)
for key in ENV.copy():
    if key.startswith(("DOCKER_", "PYTHON", "NB_", "WT_")) or key in ("SYSTEMD_HOST", "SYSTEMD_MACHINE"):
        ENV.pop(key)
JOBLOG = None
LOCK_DIR = Path("/run/ponta-console-locks")
INTERACTIVE = False
MENU_ACTIVE = False


class Error(Exception):
    pass


class Back(Exception):
    pass


def require(cond, why):
    if not cond:
        raise Error(why)


def root():
    require(os.geteuid() == 0, "Chức năng này cần sudo.")


def safe(s):
    return "".join(c for c in str(s) if c in "\n\t" or c.isprintable())


def say(*args):
    msg = safe(" ".join(map(str, args)))
    print(msg, flush=True)
    if JOBLOG:
        try:
            fd = os.open(
                JOBLOG, os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_NONBLOCK, 0o640
            )
            with os.fdopen(fd, "a", encoding="utf8") as log:
                require(stat.S_ISREG(os.fstat(fd).st_mode), "Log không phải file thường.")
                log.write(dt.datetime.now().astimezone().isoformat(timespec="seconds") + " " + msg + "\n")
        except OSError as e:
            print("Không ghi được log:", e, file=sys.stderr)


def run(*args, data=None, timeout=45, check=True):
    try:
        p = sp.run(
            list(map(str, args)),
            input=data,
            capture_output=True,
            text=True,
            encoding="utf8",
            errors="replace",
            timeout=timeout,
            env=ENV,
        )
    except (OSError, sp.TimeoutExpired) as e:
        if not check:
            return ""
        raise Error(str(e)) from e
    if p.returncode:
        if not check:
            return ""
        raise Error(
            f"{args[0]} [{p.returncode}] " + (p.stderr or p.stdout or str(args[1:]))[-1600:].strip()
        )
    return p.stdout.strip()


def read(path):
    return path.read_text(encoding="utf8") if path.exists() else ""


def regular(p):
    require(not p.is_symlink() and (not p.exists() or p.is_file()), f"Đường dẫn không an toàn: {p}")


def put(path, value, mode=0o644):
    regular(path)
    if value is None:
        path.unlink(missing_ok=True)
        return
    path.parent.mkdir(parents=True, exist_ok=True, mode=0o755)
    fd, name = tempfile.mkstemp(dir=path.parent, prefix="." + path.name)
    try:
        with os.fdopen(fd, "wb") as h:
            h.write(value.encode() if isinstance(value, str) else value)
            os.fchmod(h.fileno(), mode)
            h.flush()
            os.fsync(h.fileno())
        os.replace(name, path)
    finally:
        Path(name).unlink(missing_ok=True)


@contextlib.contextmanager
def lock(name, wait=False):
    # A private runtime directory prevents other users from pre-creating lock entries.
    require(re.fullmatch(r"[A-Za-z0-9_-]+", name) is not None, "Tên khóa không hợp lệ.")
    LOCK_DIR.mkdir(mode=0o700, exist_ok=True)
    directory = os.open(LOCK_DIR, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        owner = os.geteuid()
        info = os.fstat(directory)
        require(info.st_uid == owner and not info.st_mode & 0o077,
                "Thư mục khóa không an toàn.")
        fd = os.open(name + ".lock", os.O_CREAT | os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK,
                     0o600, dir_fd=directory)
    finally:
        os.close(directory)
    try:
        info = os.fstat(fd)
        require(stat.S_ISREG(info.st_mode) and info.st_uid == owner and info.st_nlink == 1
                and not info.st_mode & 0o022, "File khóa không an toàn.")
        try:
            fcntl.flock(fd, fcntl.LOCK_EX | (0 if wait else fcntl.LOCK_NB))
        except BlockingIOError:
            raise Error("Tác vụ đang chạy: " + name) from None
        yield
    finally:
        os.close(fd)


def managed(p):
    regular(p)
    return MARK in read(p).splitlines() or OWN in read(p).splitlines()


def active(unit):
    return run(*SYS, "is-active", unit, check=False) == "active"


def enabled(unit):
    return run(*SYS, "is-enabled", unit, check=False) in ("enabled", "enabled-runtime")


def native():
    return active("nftables.service") or enabled("nftables.service")


def set_state(unit, state):
    en, ac = state
    if en != enabled(unit):
        run(*SYS, "enable" if en else "disable", unit)
    if ac != active(unit):
        run(*SYS, "start" if ac else "stop", unit)


def restore_unit_states(states):
    for u, s in states.items():
        if (UNIT / u).exists():
            set_state(u, s)
            if s[1] and u.endswith(TIMER_SUFFIX):
                run(*SYS, "restart", u)


def restore_transaction(original, states):
    for u in states:
        if not states[u][0]:
            run(*SYS, "disable", u, check=False)
        if u.endswith(TIMER_SUFFIX) and not states[u][1]:
            run(*SYS, "stop", u, check=False)
    for p, c in original.items():
        if c:
            put(p, c.read_bytes(), stat.S_IMODE(c.stat().st_mode))
            os.chown(p, c.stat().st_uid, c.stat().st_gid)
        else:
            put(p, None)
    if states:
        run(*SYS, "daemon-reload")
    restore_unit_states(states)


@contextlib.contextmanager
def transaction(paths, units=()):
    # Back up only the paths this transaction is allowed to touch.
    BACKUP.mkdir(mode=0o700, parents=True, exist_ok=True)
    dest = Path(tempfile.mkdtemp(prefix=time.strftime("%Y%m%d-%H%M%S-"), dir=BACKUP))
    original = {}
    for p in paths:
        regular(p)
        original[p] = None
        if p.exists():
            copy = dest / p.relative_to("/")
            copy.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(p, copy)
            original[p] = copy
    states = {u: (enabled(u), active(u)) for u in units}
    put(
        dest / "metadata.json",
        json.dumps({"units": states, "absent": [str(k) for k, v in original.items() if not v]}, indent=2),
        0o600,
    )
    say("Sao lưu", dest)
    try:
        yield states
    except BaseException:
        say("Đang hoàn tác cấu hình…")
        restore_transaction(original, states)
        raise


def install_app():
    src = Path(__file__).resolve().read_bytes()
    compile(src, str(APP), "exec")
    regular(APP)
    if APP.exists():
        require(b"# Managed application: ponta-console" in APP.read_bytes()[:512], f"File lạ: {APP}")
        if APP.read_bytes() == src and APP.stat().st_uid == 0 and not APP.stat().st_mode & 0o022:
            return
    require(not HOST_PENDING.exists(), "Hãy kết thúc lần thử firewall trước khi nâng cấp.")
    require(not TRIAL.exists(), "Hãy kết thúc lần thử FORWARD trước khi nâng cấp.")
    with transaction([APP]):
        put(APP, src, 0o755)
        require(run(PYTHON_BIN, "-I", APP, "--version") == VERSION, "Bản cài không hợp lệ.")
    say("Đã cài", APP)


def confirm(message, word="y", yes=False):
    say(message)
    if yes:
        return
    if not sys.stdin.isatty() or input(f"Nhập {word} để tiếp tục, Enter để hủy › ").strip() != word:
        raise Back()


def fetch(url, size):
    with tempfile.TemporaryDirectory() as d:
        p = Path(d) / "feed"
        run(
            "curl",
            "-fsSL",
            "--proto",
            HTTPS_ONLY,
            "--proto-redir",
            HTTPS_ONLY,
            "--retry",
            "3",
            "--retry-max-time",
            "90",
            "--connect-timeout",
            "10",
            "--max-time",
            "45",
            "--max-filesize",
            size,
            "-o",
            p,
            url,
            timeout=145,
        )
        require(0 < p.stat().st_size <= size, "Kích thước dữ liệu không hợp lệ.")
        return p.read_text(encoding="ascii")


def nft(batch, only_check=False):
    run("nft", "-c", "-f", "-", data=batch, timeout=80)
    if not only_check:
        run("nft", "-f", "-", data=batch, timeout=80)


def normalize(raw):
    ips = set()
    warnings = 0
    for number, line in enumerate(raw.splitlines(), 1):
        value = line.strip()
        if not value or value.startswith("#"):
            continue
        # IPsum sometimes emits upstream feed diagnostics among IPv4 rows.
        if value.startswith("[!] feed "):
            warnings += 1
            continue
        try:
            ips.add(str(ipaddress.IPv4Address(value)))
        except ipaddress.AddressValueError as exc:
            raise ValueError(f"IPsum • dòng {number} không phải IPv4 hợp lệ.") from exc
    if warnings:
        say("IPsum • đã bỏ qua", warnings, "dòng cảnh báo từ nguồn dữ liệu.")
    require(100 <= len(ips) <= 2000000, "IPsum cần 100–2.000.000 địa chỉ IPv4 duy nhất.")
    return sorted(ips)


def ipsum_batch(ips):
    rules = [
        "add table inet ipsum",
        "delete table inet ipsum",
        "add table inet ipsum",
        "add set inet ipsum blacklist { type ipv4_addr; }",
        "add chain inet ipsum input { type filter hook input priority -10; policy accept; }",
        'add rule inet ipsum input ct state new ip saddr @blacklist limit rate 5/second burst 10 packets log prefix "IPSUM DROP: " level info',
        "add rule inet ipsum input ct state new ip saddr @blacklist counter drop",
    ]
    for i in range(0, len(ips), 1000):
        rules.append("add element inet ipsum blacklist { " + ", ".join(ips[i : i + 1000]) + " }")
    return "\n".join(rules) + "\n"


def live():
    chain = run("nft", "list", "chain", "inet", "ipsum", "input", check=False)
    return bool(
        "hook input" in chain
        and re.search(r"ct state new ip saddr @blacklist.*\bdrop\b", chain)
        and "elements =" in run("nft", "list", "set", "inet", "ipsum", "blacklist", check=False)
    )


def cache_level(raw):
    try:
        info=json.loads(read(CACHE.with_suffix('.level.json')))
        level=info['level']
        if type(level) is int and 1<=level<=8 and hashlib.sha256(raw.encode()).hexdigest()==info['sha256']:
            return level
    except (ValueError,KeyError,TypeError,OSError):
        pass
    return None


def ipsum(action, level=None):
    if action == "update":
        with lock("ipsum-nft-update"):
            if level is None:
                level=pm_settings()['ipsum_level']
            require(type(level) is int and 1<=level<=8,'Invalid IPsum level')
            say("IPsum • Level",level)
            try:
                ips = normalize(
                    fetch(f"https://raw.githubusercontent.com/stamparm/ipsum/master/levels/{level}.txt", 32000000)
                )
            except (ValueError, OSError, Error):
                if CACHE.exists():
                    ipsum("ensure")
                raise
            with lock("ipsum-nft-apply", True):
                CACHE.parent.mkdir(mode=0o750, parents=True, exist_ok=True)
                regular(CACHE)
                with tempfile.TemporaryDirectory(dir=CACHE.parent) as d:
                    staged = Path(d) / "validated"
                    put(staged, "\n".join(ips) + "\n", 0o640)
                    nft(ipsum_batch(ips))
                    meta={'level': level, 'sha256': hashlib.sha256(staged.read_bytes()).hexdigest()}
                    os.replace(staged, CACHE)
                    put(CACHE.with_suffix('.level.json'),json.dumps(meta),0o640)
    else:
        with lock("ipsum-nft-apply", True):
            if action == "ensure" and (not CACHE.exists() or live()):
                return
            ips = normalize(read(CACHE))
            nft(ipsum_batch(ips))
    say("IPsum •", len(ips), "IPv4 • chỉ INPUT")


def cf_config():
    nets = []
    for v, minimum in [(4, 5), (6, 3)]:
        lines = fetch(f"https://www.cloudflare.com/ips-v{v}", 65536).splitlines()
        values = set()
        for s in map(str.strip, lines):
            if not s:
                continue
            n = ipaddress.ip_network(s)
            require(
                "/" in s
                and "%" not in s
                and n.version == v
                and n.is_global
                and not n.is_multicast
                and n.prefixlen >= (8 if v == 4 else 16),
                "CIDR Cloudflare không hợp lệ.",
            )
            values.add(n)
        require(minimum <= len(values) <= 10000, "Số lượng mạng Cloudflare bất thường.")
        nets.extend(sorted(values))
    return "".join(f"set_real_ip_from {n};\n" for n in nets) + "real_ip_header CF-Connecting-IP;\n"


def cloudflare():
    regular(REAL)
    require(REAL.parent.is_dir() and os.access(NGINX, os.X_OK), "Thiếu aaPanel Nginx.")
    content = cf_config()
    previous = read(REAL)
    if sorted(x.strip() for x in previous.splitlines() if x.strip() and not x.startswith("#")) == sorted(
        content.splitlines()
    ):
        say("Danh sách không đổi.")
        return
    run(NGINX, "-t")
    old = REAL.stat() if REAL.exists() else None
    try:
        put(REAL, "# Cloudflare real IP • Ponta Console\n" + content)
        run(NGINX, "-t")
        run(NGINX, "-s", "reload")
    except BaseException:
        put(REAL, previous if old else None, stat.S_IMODE(old.st_mode) if old else 0o644)
        if old:
            os.chown(REAL, old.st_uid, old.st_gid)
        say("Khôi phục cấu hình Nginx cũ.")
        run(NGINX, "-t")
        run(NGINX, "-s", "reload")
        raise
    say("Đã cập nhật Cloudflare Real IP.")


def docker_steps(mode):
    if mode == "nuke":
        return ["system prune -a -f --volumes", "builder prune -a -f"]
    flag = " -a" if mode == "all" else ""
    return [
        f"builder prune{flag} -f",
        "container prune -f",
        f"image prune{flag} -f",
        "network prune -f",
    ] + (["volume prune -f"] if mode == "all" else [])


def job(t, mode="default", dry=False, *, level=None):
    global JOBLOG
    if dry:
        for step in docker_steps(mode):
            say("[dry-run] docker", step)
        return
    root()
    LOG[t].parent.mkdir(parents=True, exist_ok=True, mode=0o750)
    regular(LOG[t])
    JOBLOG = LOG[t]
    try:
        if t == "ipsum" and mode == "ensure" and (not CACHE.exists() or live()):
            return
        record_start(t, mode)
        say("Bắt đầu", t, mode)
        if t == "ipsum":
            ipsum("update" if mode == "default" else mode, level)
        elif t == "cloudflare":
            with lock("cf_realip"):
                cloudflare()
        else:
            with lock("ponta-maintenance-docker"):
                run(*DOCKER, "info", "--format", "{{.ServerVersion}}", timeout=15)
                say(run(*DOCKER, "system", "df", check=False))
                for step in docker_steps(mode):
                    say("docker", step)
                    say(run(*DOCKER, *step.split(), timeout=1600))
                say(run(*DOCKER, "system", "df", check=False))
        say("Hoàn tất", t)
    except BaseException as e:
        say("Lỗi", t, str(e))
        raise
    finally:
        JOBLOG = None


def selected(t):
    if t == "all":
        return list(JOBS)
    if t == "docker":
        return ["docker"]
    if t == "ipsum":
        return ["ipsum"]
    if t == "cloudflare":
        return ["cloudflare"]
    raise Error(INVALID_TASK)


def job_base(t):
    # Return trusted names, not text read from an HTTP request or a calendar file.
    if t == "docker":
        return "ponta-docker-clean"
    if t == "ipsum":
        return "ipsum-nft"
    if t == "cloudflare":
        return "ponta-cloudflare-realip"
    raise Error(INVALID_TASK)


def unit_paths(t):
    base = job_base(t)
    paths = [UNIT / (base + SERVICE_SUFFIX), UNIT / (base + TIMER_SUFFIX)]
    if t == "ipsum":
        paths.extend((UNIT / (REST + SERVICE_SUFFIX), UNIT / (REST + TIMER_SUFFIX), HOOK))
    return paths


def calendar(t):
    p = UNIT / (job_base(t) + TIMER_SUFFIX)
    if not p.exists():
        return CAL[t]
    lines = re.findall(r"^OnCalendar=(.+)$", read(p), re.M)
    require(len(lines) == 1, f"Cần kiểm tra OnCalendar trong {p}")
    return lines[0]


def validate_calendar(s):
    require(0 < len(s) <= 200 and not re.search(r"[\x00-\x1f%#;\\]", s), "Biểu thức lịch không hợp lệ.")
    return run("systemd-analyze", "calendar", "--", s)


def unit_files(t, cal, hook):
    base = job_base(t)
    dep = (
        "After=docker.service"
        if t == "docker"
        else "Wants=network-online.target\nAfter=network-online.target"
    )
    boot = ""
    if t == "ipsum":
        dep += "\nAfter=nftables.service ufw.service firewalld.service"
        boot = "OnBootSec=1min\n"
    f = {
        UNIT / (base + SERVICE_SUFFIX): f"""{MARK}
[Unit]
Description=Ponta Console - {t}
{dep}
[Service]
Type=oneshot
UMask=0027
ExecStart={EXEC} _scheduled {t}
TimeoutStartSec={"30min" if t == "docker" else "8min"}
""",
        UNIT / (base + TIMER_SUFFIX): f"""{MARK}
[Unit]
Description=Ponta Console timer - {t}
[Timer]
OnCalendar={cal}
{boot}Persistent=true
AccuracySec=1min
Unit={base}.service
[Install]
WantedBy=timers.target
""",
    }
    if t == "ipsum":
        f[UNIT / (REST + SERVICE_SUFFIX)] = f"""{MARK}
[Unit]
Description=Ponta IPsum recovery
After=nftables.service ufw.service firewalld.service
[Service]
Type=oneshot
ExecStart={EXEC} _ensure-ipsum
TimeoutStartSec=4min
"""
        f[UNIT / (REST + TIMER_SUFFIX)] = f"""{MARK}
[Unit]
Description=Ponta IPsum check
[Timer]
OnBootSec=15s
OnUnitInactiveSec=5min
AccuracySec=15s
Unit={REST}.service
[Install]
WantedBy=timers.target
"""
        f[HOOK] = (
            f"{MARK}\n[Service]\nExecStartPost=-{EXEC} restore\nExecReload=-{EXEC} restore\n"
            if hook
            else None
        )
    return f


def check_units(files):
    for p in files:
        regular(p)
        if p.exists():
            require(managed(p), f"Không ghi đè cấu hình chưa nhận diện: {p}")
        if p.suffix in (SERVICE_SUFFIX, TIMER_SUFFIX):
            for base in (UNIT, Path("/run/systemd/system"), Path("/usr/lib/systemd/system")):
                require(not list((base / (p.name + ".d")).glob("*.conf")), f"Có override cho {p.name}.")
                if base != UNIT:
                    require(not (base / p.name).exists(), f"Trùng unit {base / p.name}")
            if p.suffix == SERVICE_SUFFIX:
                require(
                    run(*SYS, "show", p.name, "-p", "ActiveState", "--value", check=False)
                    in ("", "inactive", "failed"),
                    "Service đang chạy: " + p.name,
                )


def prerequisite(t):
    if t == "docker":
        return run(*DOCKER, "info", "--format", "Docker {{.ServerVersion}}", timeout=15)
    run("curl", "--version")
    if t == "ipsum":
        nft(ipsum_batch(["192.0.2.1"]), True)
        return "nftables • kiểm tra cú pháp OK"
    require(REAL.parent.is_dir() and os.access(NGINX, os.X_OK), "Không tìm thấy aaPanel Nginx")
    run(NGINX, "-t")
    return "Nginx OK"


def rotation_path(t):
    if t == "docker":
        return Path("/etc/logrotate.d/ponta-maintenance-docker")
    if t == "ipsum":
        return Path("/etc/logrotate.d/ipsum-nft")
    if t == "cloudflare":
        return Path("/etc/logrotate.d/ponta-maintenance-cloudflare")
    raise Error(INVALID_TASK)


def rotation(t):
    p = rotation_path(t)
    for q in p.parent.glob("*"):
        if q != p and q.is_file() and str(LOG[t]) in read(q):
            require(not p.exists(), f"Trùng logrotate: {p}, {q}")
            return {}
    return {
        p: f"""{MARK}
{LOG[t]} {{
    daily
    rotate 14
    maxsize 10M
    missingok
    notifempty
    compress
    delaycompress
    create 0640 root root
}}
"""
    }


def configure_install(k, paths, targets, changes, desired):
    say(k, prerequisite(k))
    current_calendar = calendar(k)
    validate_calendar(current_calendar)
    files = unit_files(k, current_calendar, native())
    files.update(rotation(k))
    rot = rotation_path(k)
    if rot in files:
        paths.append(rot)
    check_units(paths)
    for p in paths:
        if p.suffix == TIMER_SUFFIX:
            desired[p.name] = (enabled(p.name), active(p.name)) if p.exists() else (True, True)
    for p in paths:
        targets.append(p)
        changes[p] = files[p]


def configure_uninstall(paths, targets, changes, desired):
    for p in paths:
        if p.exists():
            targets.append(p)
            changes[p] = None
            if p.suffix == TIMER_SUFFIX:
                desired[p.name] = (False, False)


def configure_existing(action, k, timer, cal, targets, changes, desired):
    require((UNIT / (job_base(k) + SERVICE_SUFFIX)).exists(), "Thiếu service " + k)
    if action == "schedule":
        validate_calendar(cal)
        p = UNIT / timer
        targets.append(p)
        changes[p] = re.sub(
            r"^OnCalendar=.*$", lambda m: "OnCalendar=" + cal, read(p), flags=re.M
        )
        desired[timer] = (enabled(timer), active(timer))
    else:
        desired[timer] = (action == "enable", action == "enable")


def apply_configuration(action, targets, changes, desired):
    with transaction(targets, desired):
        if action == "uninstall":
            for u in desired:
                run(*SYS, "disable", "--now", u)
            check_units(targets)
        for p in targets:
            put(p, changes[p])
        if action in ("schedule", "install"):
            run(
                "systemd-analyze", "verify", *[p for p in targets if p.suffix in (TIMER_SUFFIX, SERVICE_SUFFIX)]
            )
        if action == "install":
            run("logrotate", "-d", "/etc/logrotate.conf")
        run(*SYS, "daemon-reload")
        if action != "uninstall":
            for u, state in desired.items():
                set_state(u, state)
                if state[1] and action == "schedule":
                    run(*SYS, "restart", u)
                require((enabled(u), active(u)) == state, "Trạng thái timer không đúng: " + u)
        say("Đã cập nhật:", ", ".join(desired))


def configuration_notices(action, t, desired):
    if action == "install" and not active("logrotate.timer"):
        say("Lưu ý: logrotate.timer chưa chạy, kiểm tra cron hoặc timer xoay log.")
    if action == "install" and "ipsum" in selected(t) and desired["ipsum-nft.timer"][1]:
        if not live():
            if CACHE.exists():
                job("ipsum", "restore")
            else:
                run(*SYS, "start", "--no-block", "ipsum-nft.service")
                say("Đã yêu cầu cập nhật IPsum. Xem log để kiểm tra.")


def configure(action, t, cal=None):
    root()
    with lock("ponta-maintenance-manager"):
        run(*SYS, "show", "-p", "Version", "--value")
        changes = {}
        targets = []
        desired = {}
        for k in selected(t):
            timer = job_base(k) + TIMER_SUFFIX
            exists = (UNIT / timer).exists()
            if action == "uninstall" and not exists:
                say("Bỏ qua", k)
                continue
            require(exists or action == "install", SCHEDULE_LABELS[k] + " chưa được cấu hình.")
            paths = unit_paths(k)
            check_units(paths)
            if action == "install":
                configure_install(k, paths, targets, changes, desired)
            elif action == "uninstall":
                configure_uninstall(paths, targets, changes, desired)
            else:
                configure_existing(action, k, timer, cal, targets, changes, desired)
        if not desired:
            return
        if action == "install":
            install_app()
        apply_configuration(action, targets, changes, desired)
        configuration_notices(action, t, desired)


def docker_state():
    # A missing maintenance timer says nothing about the Docker installation.
    if not shutil.which("docker", path=ENV["PATH"]):
        return "33", "Không tìm thấy Docker CLI"
    # Avoid starting a socket-activated daemon just by opening the menu.
    if active("docker.socket") and not active("docker.service"):
        return "33", "Docker CLI có sẵn · dịch vụ chưa chạy"
    try:
        version = run(*DOCKER, "version", "--format", "{{.Server.Version}}", timeout=4)
    except Error as e:
        if "permission denied" in str(e).lower():
            return "33", "Không đủ quyền truy cập docker.sock"
        return "33", "Có Docker CLI · không kết nối được Engine"
    if not version or version == "<no value>":
        return "33", "Chưa xác minh được Engine"
    return "32", "Đang chạy · " + safe(version).splitlines()[0][:40]


def status_health(k, unit, out, errors):
    if enabled(unit) and (not active(unit) or out not in ("success", "")):
        errors.append(k)
    try:
        say(prerequisite(k))
        if k == "ipsum":
            require(live() and active(REST + TIMER_SUFFIX), "Thiếu blacklist hoặc timer khôi phục.")
    except Error as e:
        say(e)
        errors.append(k)


def status_legacy_cron():
    for p in [Path("/etc/crontab"), Path("/var/spool/cron/crontabs/root"), *Path("/etc/cron.d").glob("*")]:
        if (
            os.access(p, os.R_OK)
            and p.is_file()
            and re.search(
                r"(?m)^(?!\s*#).*(clean-docker\.sh|auto_ipsum_nft\.sh|cloudflare\.sh|ponta-maintenance run)",
                read(p),
            )
        ):
            say("Kiểm tra lịch cũ trong", p)


def status_forward():
    if os.geteuid() == 0 and FW.exists():
        say("FORWARD đã lưu", read(FW))
    if os.geteuid() == 0 and TRIAL.exists():
        say("Đang thử FORWARD • chờ xác nhận")


def status(t, health=False):
    errors = []
    if t in ("all", "docker"):
        say("Docker Engine •", docker_state()[1])
    for k in selected(t):
        base = JOBS[k]
        unit = base + TIMER_SUFFIX
        if not (UNIT / unit).exists():
            say(SCHEDULE_LABELS[k], "· chưa cấu hình")
            continue
        say(
            SCHEDULE_LABELS[k],
            calendar(k),
            "·",
            "bật" if enabled(unit) else "tắt",
            "·",
            "đang chạy" if active(unit) else "nghỉ",
        )
        say(run(*SYS, "show", unit, "-p", "NextElapseUSecRealtime", "-p", "LastTriggerUSec", check=False))
        out = run(*SYS, "show", base + SERVICE_SUFFIX, "-p", "Result", "--value", check=False)
        say("Lần chạy gần nhất", out or "—", "·", LOG[k])
        if health:
            status_health(k, unit, out, errors)
    status_forward()
    status_legacy_cron()
    require(not errors, "Cần kiểm tra: " + ", ".join(errors))


# Use rule order returned by nft, not the numeric order of handles.
def inventory():
    obj = json.loads(run("nft", "-j", "-a", "-t", "list", "ruleset"))
    chains = {}
    rules = {}
    for item in obj["nftables"]:
        c = item.get("chain", {})
        if c.get("hook") == "forward" and c.get("family") in ("inet", "ip") and c.get("type") == "filter":
            key = " ".join((c["family"], c["table"], c["name"]))
            chains[key] = c.get("policy", "accept")
        r = item.get("rule")
        if r:
            key = " ".join((r["family"], r["table"], r["chain"]))
            rules.setdefault(key, []).append(r)
    return chains, rules


def allowed(key):
    return bool(
        re.fullmatch(r"(inet|ip) [A-Za-z_][A-Za-z0-9_-]* [A-Za-z_][A-Za-z0-9_-]*", key)
        and not re.search(r"docker|netbird|ponta_input|firewalld|ufw|ipsum|kube|libvirt|fail2ban|f2b", key, re.I)
        and not key.startswith("ip filter ")
        and not key.endswith(" FORWARD")
    )


def validate_fw(cfg):
    require(
        cfg.get("mode") in ("docker", "open", "off") and allowed(cfg.get("chain", "")),
        "Chain/chế độ không được hỗ trợ.",
    )
    if cfg["mode"] == "docker":
        require(re.fullmatch(r"[a-zA-Z0-9_.:-]{1,15}", cfg.get("wan", "")), "Tên WAN không hợp lệ.")


def fw_rules(cfg):
    validate_fw(cfg)
    key = cfg["chain"]
    if cfg["mode"] == "off":
        return []
    if cfg["mode"] == "open":
        return [] if cfg.get("policy_open") else [("open", "counter accept")]
    wan = cfg["wan"]
    prefix = "meta nfproto ipv4 " if key.startswith("inet ") else ""
    result = []
    for name, bridge in (("default", "docker0"), ("bridge", "br-*")):
        result.append(
            (
                name + "-out",
                prefix
                + f'iifname "{bridge}" oifname "{wan}" ct state {{ new, established, related }} counter accept',
            )
        )
        result.append(
            (
                name + "-in",
                prefix
                + f'iifname "{wan}" oifname "{bridge}" ct state {{ established, related }} counter accept',
            )
        )
    return result


def barrier(rows):
    """Only a stateless drop/reject, optionally preceded by counters. Never match a conditional deny."""
    for i, row in enumerate(rows):
        expr = row.get("expr", [])
        if not expr or not isinstance(expr[-1], dict):
            continue
        if set(expr[-1]) not in ({"drop"}, {"reject"}):
            continue
        if not all(isinstance(e, dict) and set(e) == {"counter"} for e in expr[:-1]):
            continue
        return i, int(row["handle"]), next(iter(expr[-1])).upper()
    return None


def explain_order(rows):
    hit = barrier(rows)
    if hit:
        i, handle, action = hit
        say(f"⚠ {action} vô điều kiện tại handle {handle}. Các rule phía sau không được xét.")
        unreachable = [
            str(row["handle"])
            for row in rows[i + 1 :]
            if any("accept" in stmt for stmt in row.get("expr", []))
        ]
        if unreachable:
            say("ACCEPT không thể tới • handle", ", ".join(unreachable[:20]))


# A non-verdict counter records the pre-change policy and exact tail variants.
# This survives process exit and makes timer rollback independent of old handles.
# On boot a fresh chain is inspected again before any change.
POLICY_TAG = TAG + "policy:"
TAIL = {
    "c": "counter drop",
    "x": "drop",
    "d": 'iifname "docker0" oifname "eth0" accept',
    "b": 'iifname "br-*" oifname "eth0" accept',
}


def anon_counter(e):
    return (
        isinstance(e, dict)
        and set(e) == {"counter"}
        and (
            e["counter"] is None
            or (isinstance(e["counter"], dict) and set(e["counter"]) <= {"packets", "bytes"})
        )
    )


def tail_code(rule):
    """Match the unlabelled rules only, never a conditional DROP, set, named counter or WAN wildcard."""
    if rule.get("comment"):
        return None
    expr = rule.get("expr", [])
    if expr == [{"drop": None}]:
        return "x"
    if len(expr) == 2 and anon_counter(expr[0]) and expr[1] == {"drop": None}:
        return "c"
    for bridge, code in (("docker0", "d"), ("br-*", "b")):
        if expr == [
            {"match": {"op": "==", "left": {"meta": {"key": "iifname"}}, "right": bridge}},
            {"match": {"op": "==", "left": {"meta": {"key": "oifname"}}, "right": "eth0"}},
            {"accept": None},
        ]:
            return code
    return None


def split_rules(rows):
    ordinary, owned, marker = [], [], None
    for row in rows:
        comment = str(row.get("comment", ""))
        if comment.startswith(POLICY_TAG):
            token = comment[len(POLICY_TAG) :]
            expr = row.get("expr", [])
            require(
                marker is None
                and re.fullmatch(r"(accept|drop):[cx]?(db?|bd?)?", token)
                and len(expr) == 1
                and anon_counter(expr[0]),
                "Dấu hoàn tác không hợp lệ. Kiểm tra chain.",
            )
            original, code = token.split(":")
            marker = (int(row["handle"]), original, code)
        elif comment in {TAG + n for n in ("open", "default-out", "default-in", "bridge-out", "bridge-in")}:
            owned.append(row)
        else:
            ordinary.append(row)
    return ordinary, owned, marker


def open_tail(rows):
    hit = barrier(rows)
    if hit:
        start = hit[0]
    else:
        start = len(rows)
        while start and tail_code(rows[start - 1]) in ("d", "b"):
            start -= 1
    tail = rows[start:]
    codes = [tail_code(rule) for rule in tail]
    require(
        None not in codes and re.fullmatch(r"[cx]?(db?|bd?)?", "".join(codes)),
        "Phần cuối chain chứa rule khác mẫu DROP và Docker cũ. Dừng để tránh xóa hoặc kích hoạt rule lạ.",
    )
    return tail, "".join(codes)


def plan_open(marker, ordinary, change_policy, result, key, policy):
    if marker:
        require(not barrier(ordinary), "Phát hiện rule chặn mới trong chế độ mở. Kiểm tra FORWARD.")
        change_policy("accept")
    else:
        tail, code = open_tail(ordinary)
        change_policy("accept")
        for r in tail:
            result.append(f"delete rule {key} handle {int(r['handle'])}")
        result.append(f'add rule {key} counter comment "{POLICY_TAG}{policy}:{code}"')


def plan_recreate(marker, cfg, change_policy, key, add_entries, result):
    # Recreate the original suffix at its prior position, even if other rules were appended.
    handle, previous, code = marker
    change_policy(previous)
    where = f"insert rule {key} handle {handle}"
    early = cfg["mode"] == "docker" and cfg.get("placement") == "before-deny"
    if early:
        add_entries(where)
    for c in code:
        result.append(f"{where} {TAIL[c]}")
    if not early:
        add_entries(where)
    result.append(f"delete rule {key} handle {handle}")


def plan_append(cfg, ordinary, key, add_entries):
    where = f"add rule {key}"
    if cfg["mode"] == "docker" and cfg.get("placement") == "before-deny":
        hit = barrier(ordinary)
        if hit:
            where = f"insert rule {key} handle {hit[1]}"
    add_entries(where)


def plan(cfg, snapshot=None):
    entries = fw_rules(cfg)
    key = cfg["chain"]
    chains, rules = inventory() if snapshot is None else snapshot
    require(key in chains and chains[key] in ("accept", "drop"), "Không tìm thấy chain FORWARD đã chọn.")
    rows = rules.get(key, [])
    ordinary, owned, marker = split_rules(rows)
    result = [f"delete rule {key} handle {int(r['handle'])}" for r in owned]
    policy = chains[key]

    def change_policy(value):
        if policy != value:
            result.append(f"add chain {key} {{ policy {value}; }}")

    def add_entries(where):
        for name, body in entries:
            result.append(f'{where} {body} comment "{TAG}{name}"')

    if cfg["mode"] == "open" and cfg.get("policy_open"):
        plan_open(marker, ordinary, change_policy, result, key, policy)
    elif marker:
        plan_recreate(marker, cfg, change_policy, key, add_entries, result)
    else:
        plan_append(cfg, ordinary, key, add_entries)
    return "".join(line + "\n" for line in result)


def verify_open(cfg):
    if not cfg.get("policy_open") or cfg["mode"] != "open":
        return
    key = cfg["chain"]
    chains, rules = inventory()
    plain, owned, marker = split_rules(rules.get(key, []))
    require(
        chains.get(key) == "accept" and marker and not owned and not barrier(plain),
        "Không xác minh được policy accept hoặc rule hoàn tác. Kiểm tra chain FORWARD.",
    )


def apply_fw(cfg):
    batch = plan(cfg)
    if batch:
        nft(batch)
    verify_open(cfg)


def saved():
    return json.loads(read(FW)) if FW.exists() else None


def restore_fw():
    with lock("ponta-console-fw", True):
        if TRIAL.exists():
            return
        cfg = saved()
        if cfg:
            apply_fw(cfg)


def rollback(token=None):
    with lock("ponta-console-fw", True):
        if not TRIAL.exists():
            return
        pending = json.loads(read(TRIAL))
        if token is not None and pending["token"] != token:
            return
        old = saved() or {'mode': "off", 'chain': pending["cfg"]["chain"]}
        apply_fw(old)
        TRIAL.unlink()
        say("Đã trả FORWARD về cấu hình trước khi thử.")


def fw_service():
    return f"""{OWN}
[Unit]
Description=Ponta Console - restore owned FORWARD rules
After=nftables.service docker.service
[Service]
Type=oneshot
ExecStart={EXEC} _restore-fw
[Install]
WantedBy=multi-user.target
"""


def commit(token):
    with lock("ponta-console-fw", True):
        require(TRIAL.exists(), "Đã hết thời gian thử.")
        pending = json.loads(read(TRIAL))
        require(pending["token"] == token and time.monotonic() < pending["deadline"], "Lần thử đã hết hạn.")
        cfg = pending["cfg"]
        on = cfg["mode"] != "off"
        for p in (FWUNIT, FWHOOK):
            require(not p.exists() or managed(p), f"Có file lạ: {p}")
        with transaction([FW, FWUNIT, FWHOOK], [FWUNIT.name]):
            if not on and FWUNIT.exists():
                run(*SYS, "disable", FWUNIT.name)
            put(FWUNIT, fw_service() if on else None)
            hook = f"{OWN}\n[Service]\nExecStartPost=-{EXEC} _restore-fw\nExecReload=-{EXEC} _restore-fw\n"
            put(FWHOOK, hook if on and native() else None)
            if on:
                run("systemd-analyze", "verify", FWUNIT)
            run(*SYS, "daemon-reload")
            if on:
                run(*SYS, "enable", FWUNIT.name)
            apply_fw(cfg)
            require(time.monotonic() < pending["deadline"], "Hết thời gian trước khi lưu.")
            put(FW, json.dumps(cfg) + "\n" if on else None, 0o600)
            TRIAL.unlink()
    say("Đã lưu." if on else "Đã gỡ cấu hình FORWARD của Ponta Console.")


def preview_forward_open(cfg, rows):
    if cfg["mode"] == "open":
        plain, _, marker = split_rules(rows)
        if not marker:
            tail, code = open_tail(plain)
            for rule, c in zip(tail, code, strict=True):
                say(f"Gỡ handle {rule['handle']} • {TAIL[c]}")
        say("Lưu policy và mẫu rule gốc trong comment của một counter để có thể hoàn tác.")


def preview_forward_trial(cfg, snapshot):
    rows = snapshot[1].get(cfg["chain"], [])
    hit = barrier(rows)
    preview_forward_open(cfg, rows)
    batch = plan(cfg, snapshot)
    say("Giao dịch nftables dự kiến\n", batch or "(trống)")
    if batch:
        nft(batch, True)
    if cfg["mode"] == "open" and not batch:
        say("Chế độ mở đã được áp dụng trên chain.")
    if hit and cfg["mode"] == "docker":
        say(
            f"Chèn trước {hit[2]} vô điều kiện tại handle {hit[1]}. Giữ rule chặn và các ngoại lệ có trước."
        )
    elif snapshot[0].get(cfg["chain"]) == "accept" and cfg["mode"] == "docker" and not split_rules(rows)[2]:
        say("Chain đang có policy accept. Rule thêm cuối chain không thể sửa lỗi do rule DROP trước đó.")
    if cfg["mode"] == "open":
        say("CẢNH BÁO • policy accept cho traffic chuyển tiếp, gồm VPN và cả IPv6 nếu dùng inet.")
    elif cfg["mode"] == "docker":
        say("IPv4 • docker0 và mọi bridge có tên br-* →", cfg["wan"], "• chỉ cho phản hồi chiều về.")
    say("Không sửa INPUT hoặc NAT. Rule chặn có điều kiện phía trước vẫn có hiệu lực.")
    confirm(
        "Cài/cập nhật lệnh ponta-console và thử 5 phút. Tự hoàn tác nếu chưa lưu.",
        "MO HET" if cfg["mode"] == "open" else "THU",
    )
    return batch


def arm_forward_trial(cfg, old, batch, unit, token):
    with lock("ponta-maintenance-manager"), lock("ponta-console-fw"):
        require(
            not TRIAL.exists() and saved() == old and plan(cfg) == batch,
            "Cấu hình vừa thay đổi, hãy xem lại.",
        )
        install_app()
        TRIAL.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        pending = {'token': token, 'cfg': cfg, 'deadline': time.monotonic() + 300}
        put(TRIAL, json.dumps(pending), 0o600)
        try:
            run(
                "systemd-run",
                SYSTEMD_UNIT_OPTION + unit,
                "--on-active=300s",
                SYSTEMD_TIMER_ACCURACY,
                SYSTEMD_RESTART_ON_FAILURE,
                "--property=RestartSec=10s",
                PYTHON_BIN,
                "-I",
                APP,
                "_rollback",
                token,
            )
            require(active(unit + TIMER_SUFFIX), "Timer hoàn tác chưa hoạt động.")
            if batch:
                nft(batch)
            verify_open(cfg)
        except BaseException:
            # If nft was interrupted after submission, its transaction may have committed.
            apply_fw(old or {'mode': "off", 'chain': cfg["chain"]})
            TRIAL.unlink(missing_ok=True)
            raise


def finish_forward_trial(unit, token):
    try:
        say("Đang thử • kiểm tra kết nối ở cửa sổ SSH khác bằng sudo ponta-console netcheck")
        say("Nếu bỏ qua, systemd tự hoàn tác sau 5 phút. Sau khi lưu sẽ tự áp dụng lúc khởi động.")
        if input("Nhập LUU để giữ sau reboot, Enter để hoàn tác ngay › ").strip() == "LUU":
            commit(token)
        else:
            rollback(token)
    except BaseException:
        rollback(token)
        raise
    finally:
        if not TRIAL.exists():
            run(*SYS, "stop", unit + TIMER_SUFFIX, check=False)


def trial(cfg):
    root()
    require(not HOST_PENDING.exists() and not NB_PENDING.exists(), "Hãy hoàn tất lần thử firewall hoặc NetBird trước.")
    old = saved()
    require(not old or old["chain"] == cfg["chain"], "Hãy gỡ rule cũ trước khi đổi chain.")
    require(not TRIAL.exists(), "Đã có lần thử đang chờ.")
    snapshot = inventory()
    if cfg["mode"] == "docker":
        cfg = dict(cfg, placement="before-deny")
    if cfg["mode"] == "open":
        cfg = dict(cfg, policy_open=True)
    batch = preview_forward_trial(cfg, snapshot)
    token = secrets.token_hex(8)
    unit = "ponta-fw-revert-" + token
    arm_forward_trial(cfg, old, batch, unit, token)
    finish_forward_trial(unit, token)


# For an existing container, run host Python in its network namespace only.
PROBE = r"""
import socket,os,sys,struct
for addr in ("1.1.1.1","8.8.8.8"):
    try:
        with socket.create_connection((addr,443),timeout=3):
            print("TCP",addr,443,"OK")
    except OSError as e: print("TCP",addr,443,"FAIL",e)
if not sys.argv[1:]: print("DNS: no IPv4 resolver")
for addr in sys.argv[1:]:
    try:
        tx=os.urandom(2)
        packet=tx+struct.pack("!5H",256,1,0,0,0)+b"\x07example\x03com\x00\x00\x01\x00\x01"
        with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as s:
            s.settimeout(2)
            s.connect((addr,53))
            s.send(packet)
            data=s.recv(4096)
        ok=len(data)>=12 and data[:2]==tx and data[2]&128 and not data[3]&15 and int.from_bytes(data[6:8],"big")
        print("DNS",addr,"example.com","OK" if ok else "CHECK")
    except OSError as e: print("DNS",addr,"FAIL",e)
"""


def probe(path, *prefix):
    servers = re.findall(r"(?m)^\s*nameserver\s+([0-9.]+)\s*$", read(path))[:3]
    say(run(*prefix, "ip", "-4", "route", "show", "default", check=False) or "Không đọc được route.")
    report = run(*prefix, PYTHON_BIN, "-I", "-c", PROBE, *servers, timeout=18)
    say(report)
    lines = report.splitlines()
    return (
        any(x.startswith("TCP ") and x.endswith(" OK") for x in lines),
        any(x.startswith("DNS ") and " OK " in x for x in lines),
        any(x.startswith("DNS ") for x in lines),
    )


ALPINE_IMAGE = "alpine:3.22"
CHECK_LABEL = "dev.ponta.console.netcheck"
# Each test has its own time limit. Failure of one does not skip the others.
ALPINE_SH = r"""
echo '--- Ping 1.1.1.1 ---'
timeout 10 ping -c 3 -W 3 1.1.1.1 2>&1
p=$?
echo '--- DNS google.com ---'
timeout 9 nslookup google.com 2>&1
d=$?
echo '--- HTTPS api.ipify.org ---'
addr=$(timeout 12 wget -T 8 -qO- https://api.ipify.org)
w=$?
printf 'PONTA_RESULT %s %s %s %s\n' "$p" "$d" "$w" "$addr"
"""


def remove_probe(name, label):
    # --rm normally handles this. Verify ownership before fallback cleanup.
    def owned_id():
        result = run(
            *DOCKER,
            "ps",
            "--all",
            "--no-trunc",
            "--filter",
            "label=" + label,
            "--format",
            "{{.ID}} {{.Names}}",
            timeout=8,
        )
        if not result:
            return None
        fields = result.split()
        require(
            len(fields) == 2 and re.fullmatch("[0-9a-f]{64}", fields[0]) and fields[1] == name,
            "Không xác minh được tên và ID của container tạm.",
        )
        return fields[0]

    cid = owned_id()
    if cid:
        # Docker might already be finishing automatic removal after the lookup.
        run(*DOCKER, "container", "rm", "--force", cid, timeout=10, check=False)
        require(not owned_id(), "Container thử vẫn tồn tại.")
    say("✓ Không còn container thử của lần kiểm tra này.")


def alpine_report(report):
    lines = report.splitlines()
    require(lines and lines[-1].startswith("PONTA_RESULT "), "Alpine không trả đủ kết quả.")
    fields = lines[-1].split(maxsplit=4)
    require(len(fields) >= 4 and all(x.isdigit() for x in fields[1:4]), "Kết quả Alpine không hợp lệ.")
    ping, dns, https = (x == "0" for x in fields[1:4])
    ip = None
    if https and len(fields) == 5:
        with contextlib.suppress(ValueError):
            ip = ipaddress.ip_address(fields[4].strip())
    say("Ping 1.1.1.1", "OK" if ping else "LỖI", "• DNS google.com", "OK" if dns else "LỖI")
    if ip:
        say("✓ HTTPS OK • IP ra Internet:", ip)
    else:
        say("⚠ Chưa lấy được IP qua HTTPS từ api.ipify.org.")
    if not ping and ip:
        say("HTTPS hoạt động dù ping lỗi. ICMP có thể bị chặn.")
    say("\n".join(lines[:-1])[:1800])


def alpine_netcheck():
    token = secrets.token_hex(12)
    name = "ponta-netcheck-" + token
    label = CHECK_LABEL + "=" + token
    msg = f"Không có container đang chạy. Thử {ALPINE_IMAGE} trên bridge, tự tải image nếu thiếu."
    say(msg)
    if INTERACTIVE and sys.stderr.isatty() and not sys.stdout.isatty():
        print(msg, file=sys.stderr, flush=True)
    try:
        output = run(
            *DOCKER,
            "run",
            "--rm",
            "--pull=missing",
            "--name",
            name,
            "--label",
            label,
            "--network",
            "bridge",
            "--read-only",
            "--cap-drop=ALL",
            "--cap-add=NET_RAW",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit=32",
            "--entrypoint",
            "/bin/sh",
            ALPINE_IMAGE,
            "-c",
            ALPINE_SH,
            timeout=150,
        )
        alpine_report(output)
    except Error as exc:
        say("⚠ Không hoàn thành phép thử Alpine:", exc)
        say("Kiểm tra Docker và khả năng tải image. Chưa thể kết luận mạng bridge bị lỗi.")
    finally:
        try:
            remove_probe(name, label)
        except Error as exc:
            say("⚠ Chưa xác nhận dọn xong", name, "•", exc)


def check_container_network(target, host_tcp):
    require(re.fullmatch(r"[\w][\w.-]*", target), "Tên container không hợp lệ.")
    info = run(*DOCKER, "container", "inspect", "-f", "{{.State.Pid}} {{.ResolvConfPath}}", target)
    pid, path = info.split(" ", 1)
    require(pid.isdigit() and int(pid) > 0, "Container chưa chạy.")
    say("Container •", target)
    tcp, dns, attempted = probe(Path(path), "nsenter", "-t", pid, "-n", "--")
    if tcp and dns:
        say("✓ Container kết nối TCP và phân giải DNS IPv4 thành công.")
    elif tcp and attempted:
        say("TCP container OK, kiểm tra DNS chưa thành công. Xem resolver và UDP/53.")
    elif tcp:
        say("TCP container OK. Chưa thử DNS do thiếu resolver IPv4.")
    elif host_tcp:
        say("TCP host OK, cả hai kết nối TCP từ container đều lỗi. Kiểm tra route, FORWARD và NAT.")
    else:
        say("Cả host và container đều không kết nối được tới hai IP thử nghiệm.")


def netcheck_firewall_report():
    if re.search(r"(?m)^\s*flush\s+ruleset\b", read(Path("/etc/nftables.conf"))):
        say("⚠ /etc/nftables.conf có flush ruleset. Reload có thể xóa NAT của Docker.")
    say("iptables FORWARD", run("iptables", "-S", "FORWARD", check=False) or "—")
    say("iptables NAT", run("iptables", "-t", "nat", "-S", "POSTROUTING", check=False)[:1800] or "—")
    if shutil.which("nft"):
        chains, rules = inventory()
        for key, policy in chains.items():
            say(key, "·", policy)
            if allowed(key):
                explain_order(rules.get(key, []))
                say(run("nft", "-a", "list", "chain", *key.split(), check=False)[:2400])
        for line in run("nft", "-t", "list", "ruleset", check=False).splitlines():
            if "masquerade" in line:
                say(line[:200])


def netcheck(target=None):
    root()
    say("Host • IPv4 forwarding =", read(Path("/proc/sys/net/ipv4/ip_forward")).strip())
    say(run("ip", "-br", "-4", "addr", "show", "type", "bridge", check=False))
    host_tcp, _, _ = probe(Path("/etc/resolv.conf"))
    names = run(*DOCKER, "ps", "--format", "{{.Names}} {{.Networks}}")
    say("Các container", names or "—")
    if not target:
        target = next(
            (
                s.split()[0]
                for s in names.splitlines()
                if len(s.split()) > 1 and s.split()[1] not in ("host", "none")
            ),
            None,
        )
    if target:
        check_container_network(target, host_tcp)
    elif not names:
        alpine_netcheck()
    else:
        say("Có container đang chạy nhưng không tìm thấy đích phù hợp để thử mạng bridge.")
    netcheck_firewall_report()


def fw_choose(mode):
    root()
    if mode == "off":
        cfg = saved()
        require(cfg, "Chưa có rule đã lưu.")
        trial({"mode": "off", "chain": cfg["chain"]})
        return
    chains, _ = inventory()
    keys = [k for k in chains if allowed(k)]
    require(keys, "Không thấy base chain FORWARD phù hợp. Không sửa chain Docker, iptables hoặc firewalld.")
    i = choose("Chọn chain của firewall VPS", [f"{k}   ·   {chains[k]}" for k in keys])
    key = keys[i]
    cfg = {'mode': mode, 'chain': key}
    if mode == "docker":
        routes = json.loads(run("ip", "-j", "-4", "route", "show", "default") or "[]")
        wan = next((r["dev"] for r in routes if r.get("dev")), "")
        screen("Chọn cổng ra Internet")
        say("Kiểm tra tên cổng WAN, ví dụ eth0. Không dùng bridge, VPN hay loopback.")
        dev = input(f"WAN [{wan}] › ").strip() or wan
        require(
            dev in {n for _, n in socket.if_nameindex()}
            and not dev.startswith(("lo", "wg", "br-", "docker")),
            "WAN không hợp lệ.",
        )
        cfg["wan"] = dev
    screen("Xem trước  /  FORWARD")
    show_pages("Rule hiện có", say, run("nft", "-a", "list", "chain", *key.split()), preview=True)
    trial(cfg)


def inspect_fw():
    root()
    say("Đã lưu", read(FW) or "—")
    if TRIAL.exists():
        say("Đang thử", json.loads(read(TRIAL))["cfg"])
    chains, rules = inventory()
    for k, v in chains.items():
        say(k, "· policy", v, "·", "có thể chọn" if allowed(k) else "chỉ xem")
        if allowed(k):
            explain_order(rules.get(k, []))
            say(run("nft", "-a", "list", "chain", *k.split()))
    if not chains:
        say("Không có base chain FORWARD của ip/inet.")


def execute_check(t):
    failed = []
    for k in selected(t):
        try:
            say("✓", k, prerequisite(k))
        except (Error, OSError) as e:
            say("×", k, e)
            failed.append(k)
    require(not failed, "Thiếu điều kiện: " + ", ".join(failed))


def execute_run(t, mode, dry, yes):
    require(t == "docker" or (mode == "default" and not dry), "Chế độ này chỉ dành cho Docker.")
    if t in ("all", "docker") and not dry:
        root()
        msg = "Xóa container đã dừng và dữ liệu trong lớp ghi, cache, image và network không dùng."
        if mode != "default":
            msg += " Có thể xóa cả volume không dùng."
        confirm(msg, "XOA" if mode == "default" else mode.upper(), yes)
    errors = []
    for k in selected(t):
        try:
            job(k, mode, dry)
        except (Error, OSError, ValueError) as e:
            say("×", k, e)
            errors.append(k)
    require(not errors, "Lỗi: " + ", ".join(errors))


def execute_configure(action, t, cal, yes):
    root()
    if action == "schedule":
        say(validate_calendar(cal))
    info = {
        "install": "Cài hoặc chuyển timer sang Python, giữ lịch và trạng thái cũ. Timer mới được bật.",
        "uninstall": "Gỡ timer, service và hook bảo trì. Giữ log, cache, rule đang chạy và FORWARD.",
        "enable": "Bật lịch tự động.",
        "disable": "Tắt lịch tự động. Timer khôi phục IPsum vẫn chạy.",
        "schedule": "Đổi lịch chạy.",
    }
    msg = info[action] + "  [" + t + "]"
    if action in ("install", "enable", "schedule") and t in ("docker", "all"):
        msg += "\nTimer Docker có thể chạy bù ngay và xóa container đã dừng."
    if action == "install" and t in ("ipsum", "all"):
        msg += "\nIPsum có thể chặn SSH mới từ IP trong blacklist."
    confirm(msg, "GO" if action == "uninstall" else "y", yes)
    configure(action, t, cal)


def log_command(action, k, follow):
    if action == "logs":
        say(k, LOG[k])
        if not LOG[k].exists():
            say("Chưa có log.")
            return None
        args = ["tail", "-n", "40"] + (["-F"] if follow else []) + [str(LOG[k])]
    else:
        args = ["journalctl", "-k", "-g", "IPSUM DROP:", "-n", "80", "--no-pager"] + (
            ["-f"] if follow else []
        )
    return args


def execute_logs(action, t, follow):
    require(not (action == "logs" and follow and t == "all"), "Chọn một tác vụ để theo dõi.")
    for k in selected(t) if action == "logs" else ["ipsum"]:
        args = log_command(action, k, follow)
        if args is None:
            continue
        if follow:
            sp.run(args, env=ENV, check=True)
        else:
            say(run(*args))


def execute(action, t="all", mode="default", dry=False, yes=False, cal=None, follow=False):
    if action == "check":
        execute_check(t)
    elif action in ("status", "health"):
        status(t, action == "health")
    elif action == "run":
        execute_run(t, mode, dry, yes)
    elif action in ("install", "schedule", "enable", "disable", "uninstall"):
        execute_configure(action, t, cal, yes)
    elif action == "upgrade":
        root()
        confirm("Cài / cập nhật lệnh ponta-console. Giữ nguyên timer.", yes=yes)
        with lock("ponta-maintenance-manager"):
            install_app()
        say("Sẵn sàng • sudo ponta-console")
    elif action == "deps":
        root()
        confirm("Cài curl, CA, logrotate, util-linux và iproute2 bằng APT.", yes=yes)
        sp.run(["apt-get", "update"], env=ENV, check=True)
        sp.run(
            ["apt-get", "install", "-y", "curl", "ca-certificates", "logrotate", "util-linux", "iproute2"],
            env=ENV,
            check=True,
        )
    elif action == "restore":
        job("ipsum", "restore")
    elif action in ("logs", "blocked"):
        execute_logs(action, t, follow)


# UI uses the alternate screen. Redraw only inside a real terminal.
def tty():
    return sys.stdout.isatty() and os.environ.get("TERM", "") not in ("", "dumb")


def paint(s, code="1;36"):
    return f"\033[{code}m{s}\033[0m" if tty() and "NO_COLOR" not in os.environ else s


def width():
    return max(20, min(shutil.get_terminal_size().columns - 1, 104))


def trim(s, size):
    s = " ".join(safe(s).split())
    return s if len(s) <= size else s[:max(0, size - 1)] + "…"


def rule(label=""):
    line = ("  " + label + "  ") if label else ""
    print(paint(line + "─" * max(0, width() - len(line)), "36"))


def screen(title):
    w = width()
    if tty():
        print("\033[2J\033[H", end="")
    head = " PONTA "
    version = ("  CONSOLE  " if w >= 40 else "  ") + "v" + VERSION
    gap = w - len(head + version) - 1
    name = trim(socket.gethostname(), gap) if gap >= 5 else ""
    print(paint(head, "30;106;1") + paint(version, "1;97") + paint(name.rjust(max(0, gap)), "36"))
    if title == OVERVIEW_TITLE:
        now = dt.datetime.now().astimezone()
        offset = now.strftime("%z")
        clock = now.strftime("%d/%m  %H:%M") + "  UTC" + offset[:3] + ":" + offset[3:]
        if w < 38:
            clock = now.strftime("%d/%m %H:%M")
        print(paint("  " + title, "1;97") + paint(clock.rjust(w - len(title) - 3), "36"))
    else:
        for line in textwrap.wrap(safe(title), w - 3):
            print(paint("  " + line, "1;97"))
    rule()


def record_start(t, mode):
    """Keep manual runs across log rotation. Auxiliary IPsum checks use their own timer."""
    if t == "ipsum" and mode != "default":
        return
    try:
        put(HISTORY / (t + ".start"), str(int(time.time())) + "\n", 0o640)
    except (OSError, Error) as e:
        say("Không ghi được thời gian bắt đầu:", e)


def epoch(value):
    # systemctl list-timers JSON uses microseconds. --timestamp=unix uses @seconds.
    try:
        if isinstance(value, str) and value.startswith("@"):
            value = value[1:]
        n = int(float(value))
        if n >= 10**14:
            n //= 1000000
        if 0 < n < 253402300800:
            return n
    except (ValueError, TypeError, OverflowError):
        pass
    return 0


def recent_start(t):
    try:
        when = epoch(read(HISTORY / (t + ".start")).strip())
        if when:
            return when
    except OSError:
        pass
    # Previous Ponta Console versions already logged timezone-aware start lines.
    for path in (LOG[t], Path(str(LOG[t]) + ".1")):
        try:
            if not path.is_file() or path.is_symlink():
                continue
            with path.open("rb") as f:
                f.seek(max(0, os.fstat(f.fileno()).st_size - 131072))
                for line in reversed(f.read().decode("utf8", "replace").splitlines()):
                    ts, _, msg = line.partition(" ")
                    if msg in ("Bắt đầu " + t + " " + m for m in ("default", "all", "nuke")):
                        return int(dt.datetime.fromisoformat(ts).timestamp())
        except (OSError, ValueError, OverflowError):
            continue
    return 0


def parse_timer_properties(block):
    props = {}
    for line in block.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            props[key] = value
    return props


def read_missing_timer_times(missing, result):
    raw = run(
        *SYS,
        "show",
        "--timestamp=unix",
        "--all",
        "-p",
        "Id",
        "-p",
        "LastTriggerUSec",
        "-p",
        "NextElapseUSecRealtime",
        "-p",
        "NextElapseUSecMonotonic",
        *missing,
        check=False,
        timeout=5,
    )
    for block in re.split(r"\n\s*\n", raw):
        props = parse_timer_properties(block)
        unit = props.get("Id")
        if unit not in missing:
            continue
        nxt = epoch(props.get("NextElapseUSecRealtime"))
        mono = props.get("NextElapseUSecMonotonic", "")
        if mono.isdigit() and 0 < int(mono) < 2**63:
            wall = int(time.time() + int(mono) / 1e6 - time.monotonic())
            if wall > 0:
                nxt = min(wall, nxt) if nxt else wall
        result[unit] = (epoch(props.get("LastTriggerUSec")), nxt)


def timer_times(units):
    if not units:
        return {}
    result = {}
    raw = run(*SYS, "list-timers", "--all", "--output=json", *units, check=False, timeout=5)
    try:
        data = json.loads(raw)
        if isinstance(data, list):
            for row in data:
                if isinstance(row, dict) and row.get("unit") in units:
                    result[row["unit"]] = (epoch(row.get("last")), epoch(row.get("next")))
    except ValueError:
        pass
    # Older systemd may lack JSON output. Ask for Unix timestamps to avoid localized dates.
    missing = [u for u in units if u not in result]
    if missing:
        read_missing_timer_times(missing, result)
    return result


def schedule_rows():
    jobs = [(k, base, SCHEDULE_LABELS[k]) for k, base in JOBS.items()]
    if (UNIT / (REST + TIMER_SUFFIX)).exists():
        jobs.append(("restore", REST, "Khôi phục IPsum"))
    units = [base + TIMER_SUFFIX for _, base, _ in jobs if (UNIT / (base + TIMER_SUFFIX)).exists()]
    times = timer_times(units)
    for k, base, label in jobs:
        unit = base + TIMER_SUFFIX
        last, nxt = times.get(unit, (0, 0))
        if k != "restore":
            last = max(last, recent_start(k))
        if unit not in units:
            color, state, nxt = "90", "Chưa cấu hình", 0
        else:
            state_now = run(*SYS, "show", unit, "-p", "ActiveState", "--value", check=False, timeout=4)
            if state_now == "active":
                color, state = "32", "Đang bật"
            elif state_now == "inactive":
                color, state, nxt = "33", "Đang tắt", 0
            elif state_now == "failed":
                color, state, nxt = "31", "Lỗi", 0
            else:
                color, state, nxt = "33", "Chưa rõ", 0
        yield label, color, state, last, nxt


def schedule_table():
    w = width()
    if w >= 78:
        fmt = "%d/%m/%Y %H:%M:%S"
    else:
        fmt = "%d/%m %H:%M:%S" if w >= 67 else "%d/%m %H:%M"
    span = len(dt.datetime.now().strftime(fmt)) + 2

    def stamp(ts):
        return dt.datetime.fromtimestamp(ts).strftime(fmt) if ts else "—"

    if w >= 59:
        print(paint("  " + f"{'Tác vụ':<18}{'Trạng thái':<15}{'Gần nhất':<{span}}Kế tiếp", "1;36"))
    else:
        rule("LỊCH BẢO TRÌ")
    for label, color, state, last, nxt in schedule_rows():
        if w >= 59:
            print("  " + paint(label.ljust(18), "1;97") + paint(state.ljust(15), color)
                  + stamp(last).ljust(span) + stamp(nxt))
        elif w >= 34:
            print("  " + paint(label.ljust(18), "1;97") + paint(state, color))
            print("  " + stamp(last) + "  →  " + stamp(nxt))
        else:
            print(paint("  " + label, "1;97"))
            print(paint("  " + state, color))
            print("  ← " + stamp(last))
            print("  → " + stamp(nxt))


def resources():
    parts = []
    try:
        minutes = int(float(read(Path("/proc/uptime")).split()[0]) / 60)
        days, mins = divmod(minutes, 1440)
        parts.append(("Uptime", (f"{days}d " if days else "") + f"{mins//60:02}h{mins%60:02}", "37"))
    except (OSError, IndexError, ValueError, OverflowError):
        pass

    def meter(label, used, total):
        if total > 0:
            percent = round(100 * used / total)
            color = "33" if percent >= 80 else "32"
            if percent >= 90:
                color = "31"
            parts.append((label, str(percent) + "%", color))

    try:
        mem = dict(re.findall(r"^(MemTotal|MemAvailable):\s+(\d+)", read(Path("/proc/meminfo")), re.M))
        total = int(mem["MemTotal"])
        meter("RAM", total - int(mem["MemAvailable"]), total)
    except (OSError, KeyError, ValueError):
        pass
    try:
        disk = shutil.disk_usage("/")
        meter("Đĩa /", disk.used, disk.total)
    except OSError:
        pass
    return parts


def fw_line():
    if os.geteuid():
        return "33", "Chế độ xem · dùng sudo để quản trị"
    if TRIAL.exists():
        return "1;33", "Đang thử, chưa lưu"
    try:
        current = saved() or {}
        return "36", {
            "open": "Mở FORWARD" if current.get("policy_open") else "ACCEPT cuối chain (bản cũ)",
            "docker": "Docker → WAN", "off": UNMANAGED_LABEL, None: UNMANAGED_LABEL,
        }[current.get("mode")]
    except (ValueError, KeyError, OSError, AttributeError):
        return "33", "Kiểm tra lại cấu hình"


def dashboard_firewall(row):
    if os.geteuid() == 0:
        if HOST_PENDING.exists():
            row("Firewall", "1;33", "Đang thử firewall · 3 → 7 để hoàn tác")
        else:
            try:
                cfg = host_saved()
                row("Firewall", "36", scope_summary(cfg))
            except (ValueError, OSError, Error):
                row("Firewall", "33", "Kiểm tra cấu hình firewall")


def dashboard_netbird(row):
    if os.geteuid() == 0 and NB_PENDING.exists():
        row("NetBird", "1;33", "Chờ xác nhận · mục 4 → 7 để hoàn tác")
    elif shutil.which("netbird", path=ENV["PATH"]):
        try:
            info, peers = nb_status()
            row("NetBird", "32" if info.get("Management", "").startswith("Connected") else "33",
                nb_summary(info, peers))
        except Error:
            row("NetBird", "33", "Chưa đọc được trạng thái · mục 4")


def dashboard():
    w = width()
    parts = resources()
    while parts and sum(len(k + v) + 4 for k, v, _ in parts) > w:
        parts.pop(0)
    if parts:
        print("  " + "   ".join(paint(k + " ", "37") + paint(v, c) for k, v, c in parts))
    def row(label, color, value):
        left = "  " + label.ljust(12)
        print(paint(left, "1;97") + paint(trim(value, w - len(left)), color))
    row("Docker", *docker_state())
    color, value = fw_line()
    if value in ("Mở FORWARD", "Docker → WAN", "ACCEPT cuối chain (bản cũ)"):
        value += " · cấu hình đã lưu"
    row("FORWARD", color, value)
    dashboard_firewall(row)
    dashboard_netbird(row)
    if w >= 59:
        rule()
    schedule_table()


def home_items(items):
    w = width()
    if w >= 59 or shutil.get_terminal_size().lines >= 27:
        rule("ĐIỀU KHIỂN")
    if len(items) == 8 and w < 60:
        items = ["Mạng Docker", "FORWARD", "Firewall", "NetBird",
                 "Bảo trì", "Lịch chạy", "Nhật ký", "Cài đặt"]

    def entry(i):
        return paint(f"  {i + 1}  ", "1;96") + items[i]
    half = (len(items) + 1) // 2
    if w >= 2 * (6 + max(map(len, items))):
        for i in range(half):
            other = entry(i + half) if i + half < len(items) else ""
            print(entry(i) + " " * (w // 2 - 5 - len(items[i])) + other)
    else:
        for i in range(len(items)):
            print(entry(i))
    home_controls(w)


def home_controls(w):
    if w >= 44:
        print(paint("  R  Làm mới     T  Chọn container     0  Thoát", "33") if w >= 48 else
              paint("  R  Làm mới    T  Container    0  Thoát", "33"))
    else:
        print(paint("  R Mới   T Docker   0 Thoát" if w >= 29 else "  R Mới   0 Thoát", "33"))

def menu_pages(items, hints, page, home):
    pages = [[]]
    if home:
        home_items(items)
        return pages, page
    limit = max(3, shutil.get_terminal_size().lines - 9 - len(hints))
    for n, label in enumerate(items, 1):
        lines = textwrap.wrap(safe(label), width=width() - 6) or [""]
        if pages[-1] and len(pages[-1]) + len(lines) > limit:
            pages.append([])
        pages[-1].append(paint(f"  {n:>2}  ", "1;96") + lines[0])
        pages[-1].extend("      " + line for line in lines[1:])
    page = min(page, len(pages) - 1)
    print("\n".join(pages[page]))
    if len(pages) > 1:
        print(paint(f"  {page+1}/{len(pages)}   N tiếp   P trước", "36"))
    print(paint("   0  Quay lại", "1;33"))
    return pages, page


def render_menu(title, items, info, home, page, err):
    screen(title)
    if home:
        dashboard()
    hints = [part for line in info.splitlines() for part in textwrap.wrap(safe(line), width() - 3)]
    for part in hints:
        print("  " + paint(part, "37"))
    if hints:
        rule()
    pages, page = menu_pages(items, hints, page, home)
    if err:
        print(paint("  " + err, "1;31"))
    return pages, page


def menu_selection(ans, items, home):
    if home and ans == "t":
        screen("Chọn container")
        return -1
    if ans in ("0", "q", "b", "exit"):
        raise Back()
    if ans in [str(i) for i in range(1, len(items) + 1)]:
        idx = int(ans) - 1
        screen(items[idx])
        return idx
    return None


def choose(title, items, info="", home=False):
    err = ""
    page = 0
    while True:
        pages, page = render_menu(title, items, info, home, page, err)
        ans = input(paint("  Chọn › ", "1;32")).strip().lower()
        if len(pages) > 1 and ans in ("n", "p"):
            page = min(len(pages) - 1, max(0, page + (1 if ans == "n" else -1)))
            err = ""
            continue
        if home and ans == "r":
            err = ""
            continue
        idx = menu_selection(ans, items, home)
        if idx is not None:
            return idx
        err = "Chọn số từ 0 đến " + str(len(items)) + "."


def display_pages(title, output, preview, pause):
    lines = []
    w, h = shutil.get_terminal_size()
    for line in output.getvalue().splitlines():
        lines.extend(
            textwrap.wrap(line, width=max(20, w - 3), replace_whitespace=True, expand_tabs=True) or [""]
        )
    size = max(4, h - 8)
    pages = max(1, (len(lines) + size - 1) // size)
    index = 0
    while True:
        screen(f"{title}    {index + 1}/{pages}")
        print("\n".join(lines[index * size : (index + 1) * size]))
        if pages == 1:
            if pause:
                input(paint("\n  Enter để xem quy tắc dự kiến › "))
            break
        a = input(paint("\n  n tiếp   p trước   Enter đóng › ")).strip().lower()
        if a == "n":
            index = min(index + 1, pages - 1)
        elif a == "p":
            index = max(0, index - 1)
        else:
            if preview:
                screen(title)
            break
    return pages


def show_pages(title, func, *args, preview=False, pause=False):
    # The terminal's alternate screen often has no scrollback.
    if not INTERACTIVE or not tty():
        return func(*args)
    output = io.StringIO()
    try:
        with contextlib.redirect_stdout(output):
            func(*args)
    finally:
        pages = display_pages(title, output, preview, pause)
    if pages > 1 and not preview and MENU_ACTIVE:
        raise Back()


def pick_task(all_ok=True):
    keys = (["all"] if all_ok else []) + list(JOBS)
    return keys[choose("Chọn tác vụ", [(k if k != "all" else "Tất cả") for k in keys])]


def pick_container():
    root()
    raw = run(*DOCKER, "ps", "--format", "{{.Names}} {{.Networks}}")
    options = [line for line in raw.splitlines() if len(line.split()) > 1
               and line.split()[1] not in ("host", "none")]
    require(options, "Không có container dùng mạng riêng. Mục 1 sẽ tự thử Alpine nếu Docker đang trống.")
    target = options[choose("Docker  /  Chọn container", options)].split()[0]
    say("Đang kiểm tra", target, "…")
    show_pages("Mạng Docker  /  " + target, netcheck, target)


# NetBird. Only the local CLI is used, never the Cloud API or setup keys.
NB_DIR = Path("/run/ponta-console")
NB_PENDING = NB_DIR / "netbird.json"
NB_LOCK = "ponta-console-netbird"
NB_DEFAULT = {"0.0.0.0/0", "::/0"}


def nb_bin():
    binary = shutil.which("netbird", path=ENV["PATH"])
    require(binary, "Không tìm thấy NetBird CLI. Chọn mục 8 trong menu NetBird để cài.")
    return binary


def nb(*args, timeout=9):
    return run(nb_bin(), *args, timeout=timeout)


def nb_text(raw):
    return re.sub(r"\x1b\[[0-9;]*m", "", raw).replace("\r", "")


def nb_peer_field(peer, clean):
    transfer = "Transfer status (received/sent)"
    if clean.startswith(transfer):
        peer[transfer] = clean[len(transfer):].lstrip(": ")
    else:
        key, sep, value = clean.partition(":")
        if sep:
            peer[key.strip()] = value.strip()


def nb_section_field(info, clean):
    key, sep, value = clean.partition(":")
    section = key.strip()
    if sep and value.strip():
        info[section] = value.strip()
    return section


def nb_parse_peer(peers, peer, line, clean):
    if re.fullmatch(r"[ \t]+[^\s:]+:\s*", line):
        peer = {"Name": clean[:-1]}
        peers.append(peer)
    elif peer is not None:
        nb_peer_field(peer, clean)
    return peer


def nb_fields(raw):
    """Parse netbird status -d without confusing local fields, peer fields and events."""
    info, peers, section, peer = {}, [], "", None
    for line in nb_text(raw).splitlines():
        if not line.strip():
            continue
        clean = safe(line.strip())
        if not line[0].isspace():
            section = nb_section_field(info, clean)
        elif section == "Peers detail":
            peer = nb_parse_peer(peers, peer, line, clean)
        elif section == "Relays" and clean.startswith("[stun:"):
            info.setdefault("STUN", []).append(clean)
    return info, peers


def nb_status():
    return nb_fields(nb("status", "-d", timeout=6))


def nb_summary(info, peers):
    mgmt = info.get("Management", "").split(" ", 1)[0]
    state = {"Connected": "Đã kết nối", "Disconnected": "Đã ngắt"}.get(mgmt, mgmt or "Chưa rõ")
    ip = info.get("NetBird IP", "").split("/")[0]
    result = [state, ip]
    exits = [p for p in peers if nb_is_exit(p)]
    for peer in exits:
        result.append("Exit " + peer["Name"].split(".")[0] + " · " + nb_link(peer))
    return "  ·  ".join(x for x in result if x)


def nb_is_exit(peer):
    return bool(set(re.split(r"[,\s]+", peer.get("Networks", ""))) & NB_DEFAULT)


def nb_link(peer):
    link = peer.get("Connection type", "-")
    if link == "Relayed":
        return "Relay"
    return link if link not in ("", "-") else peer.get("Status", "—")


def nb_report():
    info, peers = nb_status()
    say(nb_summary(info, peers))
    for key in ("FQDN", "Profile", "Daemon version", "Management", "Signal", "Peers count"):
        if key in info:
            say(key, "·", info[key])
    for row in info.get("STUN", []):
        say(row)
    if not peers:
        say("Chưa có thông tin peer.")
    for peer in sorted(peers, key=lambda p: not nb_is_exit(p)):
        nb_peer_report(peer)


def nb_peer_report(peer):
    link = nb_link(peer)
    latency = peer.get("Latency", "")
    say("\n" + ("● EXIT  " if nb_is_exit(peer) else "• ") + peer["Name"])
    say("  ", peer.get("NetBird IP", "—"), " · ", link,
        "" if latency in ("", "0s", "-") else " · " + latency)
    if nb_is_exit(peer):
        say("   Route", peer["Networks"])
    if link == "Relay":
        say("   Relay", peer.get("Relay server address") or "—")
    if link in ("P2P", "Relay"):
        say("   Nhận / gửi", peer.get("Transfer status (received/sent)", "—"))


def nb_id(value):
    require(isinstance(value, str) and value and value == value.strip()
            and value.isprintable() and not value.startswith("-") and value.lower() != "all",
            "ID mạng không an toàn hoặc trùng từ khóa all. Hãy xem danh sách mạng.")
    return value


def nb_parse(raw):
    """Keep route IDs with spaces intact. Refuse to mutate on ambiguous CLI output."""
    rows = {}
    raw = nb_text(raw)
    blocks = re.split(r"(?m)^[ \t]*-[ \t]+ID:[ \t]*", raw)
    require(len(blocks) > 1, "Không có mạng khả dụng hoặc định dạng CLI chưa hỗ trợ. Xem danh sách mạng.")
    require(not re.search(r"(?m)^[ \t]*-[ \t]+", blocks[0]), "Danh sách mạng không rõ định dạng.")
    for block in blocks[1:]:
        lines = block.splitlines()
        name = nb_id(lines[0].strip() if lines else "")
        require(name not in rows, "ID mạng trùng nhau. Không đổi route.")
        fields = {}
        for line in lines[1:]:
            key, sep, val = line.strip().partition(":")
            if sep and key in ("Network", "Networks", "Status", "Domains"):
                require(key not in fields, "Thông tin mạng trùng lặp.")
                fields[key] = val.strip()
        status = fields.get("Status", "").lower()
        require(status in ("selected", "not selected"), "Không đọc được trạng thái mạng " + name)
        value = fields.get("Network") or fields.get("Networks") or fields.get("Domains")
        require(value, "Không đọc được địa chỉ mạng " + name)
        parts = set(re.split(r"[,\s]+", value.strip("[]")))
        default = parts & NB_DEFAULT
        if default:
            require(parts == default, "Route mặc định có thông tin bổ sung. Không tự thay đổi.")
        elif any(item in value for item in NB_DEFAULT):
            raise Error("Không nhận diện được route mặc định. Kiểm tra bằng netbird networks list.")
        rows[name] = (frozenset(default), status == "selected")
    return rows


def nb_networks():
    return nb_parse(nb("networks", "list"))


def nb_exits(rows):
    """Pair explicitly advertised X and X-v6. Some clients expose only X."""
    choices = {}
    for name, (cidrs, _) in rows.items():
        if "0.0.0.0/0" not in cidrs:
            continue
        ids = [name]
        if rows.get(name + "-v6", (None,))[0] == {"::/0"}:
            ids.append(name + "-v6")
        choices[name] = ids
    return choices


def nb_selected(rows, default=True):
    return {name for name, (routes, on) in rows.items() if on and bool(routes) == default}


def nb_set(wanted, scope):
    """Change default routes only. Never replace the entire network selection."""
    wanted, scope = set(wanted), set(scope)
    require(wanted <= scope, "Đích nằm ngoài danh sách đã xác nhận.")
    rows = nb_networks()
    require(all(rows.get(k, (None,))[0] for k in wanted), "Exit Node đã biến mất.")
    missing = wanted - nb_selected(rows)
    if missing:
        nb("networks", "select", "-a", *sorted(map(nb_id, missing)))
        rows = nb_networks()
        require(wanted <= nb_selected(rows), "NetBird chưa xác nhận Exit Node mới.")
    unused = (nb_selected(rows) & scope) - wanted
    if unused:
        nb("networks", "deselect", *sorted(map(nb_id, unused)))
    final = nb_networks()
    require((nb_selected(final) & scope) == wanted, "NetBird chưa xác nhận thay đổi route.")
    return final


def nb_unit(token):
    require(re.fullmatch("[a-f0-9]{16}", token), "Mã thử không hợp lệ.")
    return "ponta-nb-revert-" + token


def nb_clear(token):
    unit = nb_unit(token)
    NB_PENDING.unlink(missing_ok=True)
    run(*SYS, "stop", unit + TIMER_SUFFIX, timeout=6, check=False)
    (NB_DIR / (unit + ".py")).unlink(missing_ok=True)


def nb_revert(token=None):
    root()
    with lock(NB_LOCK, True):
        if not NB_PENDING.exists():
            if token is None:
                say("Không có lần thử NetBird đang chờ.")
            return
        state = json.loads(read(NB_PENDING))
        if token and state["token"] != token:
            return
        if state["action"] == "down":
            nb("up", timeout=30)
            require(nb_status()[0].get("Management", "").startswith("Connected"),
                    "NetBird chưa kết nối lại. Hãy kiểm tra profile hoặc đăng nhập.")
        else:
            nb_set(state["old"], state["scope"])
        nb_clear(state["token"])
        say("Đã hoàn tác lần thử NetBird.")


def nb_arm(state):
    """Place a private copy in /run, so rollback survives a dropped SSH session."""
    token = state["token"]
    unit = nb_unit(token)
    NB_DIR.mkdir(mode=0o700, parents=True, exist_ok=True)
    st = NB_DIR.lstat()
    require(stat.S_ISDIR(st.st_mode) and st.st_uid == 0 and not st.st_mode & 0o022,
            "Thư mục chạy NetBird không an toàn.")
    script = NB_DIR / (unit + ".py")
    try:
        put(script, Path(__file__).resolve().read_bytes(), 0o600)
        put(NB_PENDING, json.dumps(state), 0o600)
        run("systemd-run", SYSTEMD_UNIT_OPTION + unit, "--on-active=120s", SYSTEMD_TIMER_ACCURACY,
            SYSTEMD_RESTART_ON_FAILURE, "--property=RestartSec=15s",
            "--property=StartLimitIntervalSec=180s", "--property=StartLimitBurst=3",
            PYTHON_BIN, "-I", script, "_nb-revert", token, timeout=12)
        require(active(unit + TIMER_SUFFIX), "Chưa bật được tự hoàn tác NetBird.")
    except BaseException:
        nb_clear(token)
        raise


def nb_trial_check(rows, down):
    require(not NB_PENDING.exists(), "Có lần thử NetBird chưa xong. Hãy hoàn tác trước.")
    if down:
        require(nb_status()[0].get("Management", "").startswith("Connected"),
                "NetBird chưa kết nối tới Management.")
    else:
        require(nb_networks() == rows, "Danh sách mạng đã thay đổi. Vui lòng chọn lại.")


def nb_trial_apply(rows, target, state, down):
    if down:
        nb("down", timeout=20)
        say("Đã gửi lệnh ngắt NetBird.")
    else:
        after = nb_set(target, state["scope"])
        require(nb_selected(after) == set(target) and nb_selected(after, False) == nb_selected(rows, False),
                "Danh sách mạng khác dự kiến.")
        say("Đã xác nhận lựa chọn route. Hãy kiểm tra đường truyền ở phiên khác trước khi lưu.")
        with contextlib.suppress(Error):
            say(nb_summary(*nb_status()))


def nb_trial_revert(token):
    try:
        nb_revert(token)
    except (Error, OSError, ValueError) as exc:
        say("Chưa hoàn tác được. Kiểm tra netbird status và mục 4 → 7 ngay.", exc)
        raise


def nb_trial(rows=None, target=()):
    root()
    if os.geteuid() == 0 and (TRIAL.exists() or HOST_PENDING.exists()):
        raise Error("Hãy hoàn tất lần thử firewall trước khi thay đổi đường truyền.")
    down = rows is None
    token = secrets.token_hex(8)
    state = {'token': token, 'action': "down" if down else "exit"}
    if down:
        say("Ngắt NetBird trên máy này. Phiên SSH qua NetBird có thể mất kết nối.")
    else:
        old = nb_selected(rows)
        if old == set(target):
            say("Lựa chọn này đang được áp dụng.")
            return
        state.update(old=sorted(old), scope=sorted(old | set(target)))
        say("Exit Node hiện tại  ·", ", ".join(sorted(old)) or "Không dùng")
        say("Lựa chọn mới        ·", ", ".join(target) or "Tắt Exit Node, giữ kết nối riêng")
        say("Thay đổi đường ra Internet của máy này. Có thể mất SSH hoặc thay đổi IP công cộng.")
    confirm("Thử trong 120 giây. Nếu chưa lưu, systemd sẽ thử khôi phục kết nối cũ.", "NGAT" if down else "THU")
    armed = False
    try:
        with lock(NB_LOCK):
            nb_trial_check(rows, down)
            deadline = time.monotonic() + 120
            nb_arm(state)
            armed = True
            nb_trial_apply(rows, target, state, down)
        seconds = max(0, int(deadline - time.monotonic()))
        if input(f"Còn {seconds}s · nhập LUU để giữ, Enter để hoàn tác ngay › ").strip() == "LUU":
            with lock(NB_LOCK):
                require(NB_PENDING.exists() and json.loads(read(NB_PENDING))["token"] == token
                        and time.monotonic() < deadline, "Lần thử đã kết thúc.")
                nb_clear(token)
                armed = False
                say("Đã giữ lựa chọn NetBird.")
    finally:
        if armed:
            nb_trial_revert(token)


def nb_choose():
    root()
    rows = nb_networks()
    options = nb_exits(rows)
    require(options, "Không thấy Exit Node IPv4 được cấp cho máy này. Kiểm tra nhóm trên NetBird.")
    names = list(options)
    labels = []
    for name in names:
        ids = options[name]
        suffix = "  ·  đang chọn" if set(ids) <= nb_selected(rows) else ""
        labels.append(name + suffix)
    index = choose("NetBird  /  Chọn Exit Node", labels, "Áp dụng cho máy đang chạy Ponta Console.")
    nb_trial(rows, options[names[index]])


NB_KEY = Path("/usr/share/keyrings/netbird-archive-keyring.gpg")
NB_LIST = Path("/etc/apt/sources.list.d/netbird.list")
NB_URL = "https://pkgs.netbird.io/debian"


def nb_apt(*args):
    sp.run(["apt-get", *args], env=ENV, check=True)


def nb_add_repo():
    with tempfile.TemporaryDirectory() as tmp:
        key = Path(tmp) / "public.key"
        ring = Path(tmp) / "netbird.gpg"
        run("curl", "-q", "-fsSL", "--proto", HTTPS_ONLY, "--proto-redir", HTTPS_ONLY,
            "--retry", "2", "--connect-timeout", "10", "--max-time", "40",
            "--max-filesize", "1048576", "-o", key, NB_URL + "/public.key", timeout=140)
        require(0 < key.stat().st_size <= 1048576, "Khóa ký NetBird sai kích thước.")
        gpg = ("gpg", "--batch", "--no-options", "--homedir", tmp)
        run(*gpg, "--dearmor", "--output", ring, key)
        details = run(*gpg, "--with-colons", "--show-keys", ring)
        require(any(line.startswith("pub:") for line in details.splitlines()),
                "Không đọc được khóa ký NetBird.")
        value = ring.read_bytes()
    source = f"deb [signed-by={NB_KEY}] {NB_URL} stable main\n"
    with transaction([NB_KEY, NB_LIST]):
        put(NB_KEY, value)
        put(NB_LIST, source)
        nb_apt("update", "--error-on=any")


def nb_install():
    root()
    with lock(NB_LOCK):
        if shutil.which("netbird", path=ENV["PATH"]):
            say("Đã có NetBird CLI. Giữ nguyên bản cài và cấu hình hiện tại.")
            say("Chọn 4 → 3 để kết nối.")
            return
        require(not NB_PENDING.exists(), "Hãy hoàn tác lần thử NetBird trước.")
        require(shutil.which("apt-get", path=ENV["PATH"]) and Path("/run/systemd/system").is_dir(),
                "Cần VPS Debian/Ubuntu dùng APT và systemd.")
        regular(NB_LIST)
        regular(NB_KEY)
        for path in [Path("/etc/apt/sources.list"), *NB_LIST.parent.glob("*.list"),
                     *NB_LIST.parent.glob("*.sources")]:
            if path != NB_LIST and any(NB_URL in line.split("#", 1)[0] for line in read(path).splitlines()):
                raise Error(f"Đã có kho NetBird trong {path}. Kiểm tra để tránh trùng nguồn APT.")
        source = f"deb [signed-by={NB_KEY}] {NB_URL} stable main"
        require(not NB_LIST.exists() or read(NB_LIST).strip() == source,
                f"Đã có cấu hình khác ở {NB_LIST}. Không ghi đè.")
        require(NB_LIST.exists() or not NB_KEY.exists(), f"Đã có khóa riêng ở {NB_KEY}. Không ghi đè.")
        confirm("Cài NetBird CLI từ pkgs.netbird.io qua APT và bật dịch vụ khi khởi động. "
                "Cài thêm curl, ca-certificates và gnupg nếu cần. Đăng nhập ở bước riêng.", "CAI")
        nb_apt("update", "--error-on=any")
        if not NB_LIST.exists():
            nb_apt("install", "-y", "--no-remove", "ca-certificates", "curl", "gnupg")
            nb_add_repo()
        nb_apt("install", "-y", "--no-remove", "netbird")
        run(*SYS, "daemon-reload")
        run(*SYS, "enable", "--now", "netbird.service", timeout=90)
        require(active("netbird.service"), "Đã cài gói nhưng dịch vụ NetBird chưa chạy.")
        say("NetBird đã sẵn sàng ·", nb("version"))
        say("Chọn 4 → 3 để kết nối và đăng nhập theo liên kết NetBird.")


def nb_action(action):
    if action == "install":
        nb_install()
    elif action == "status":
        show_pages("NetBird  /  Peer", nb_report)
    elif action == "networks":
        show_pages("NetBird  /  Mạng được cấp", say, nb_text(nb("networks", "list")))
    elif action == "up":
        root()
        confirm("Kết nối NetBird theo profile hiện tại. Có thể cần đăng nhập bằng trình duyệt.", "KETNOI")
        with lock(NB_LOCK):
            require(not NB_PENDING.exists(), "Có lần thử NetBird chưa xong.")
            sp.run([nb_bin(), "up"], env=ENV, check=True)
    elif action == "down":
        nb_trial()
    elif action == "exit":
        nb_choose()
    elif action == "off":
        root()
        nb_trial(nb_networks())
    elif action == "rollback":
        nb_revert()


def nb_menu():
    try:
        line = nb_summary(*nb_status())
    except Error as e:
        line = str(e)[:160]
    if os.geteuid() == 0 and NB_PENDING.exists():
        line += "\nCó lần thử đang chờ xác nhận hoặc hoàn tác."
    index = choose("VPN  /  NetBird", [
        "Trạng thái, peer và đường truyền", "Danh sách mạng được cấp",
        "Kết nối NetBird", "Ngắt kết nối NetBird", "Chọn hoặc đổi Exit Node",
        "Tắt Exit Node, giữ mạng riêng", "Hoàn tác lần thử NetBird",
        "Cài đặt NetBird · Debian / Ubuntu",
    ], line)
    nb_action(("status", "networks", "up", "down", "exit", "off", "rollback", "install")[index])


VN_ZONE = "Asia/Ho_Chi_Minh"


def system_zone():
    zone = run("timedatectl", "show", "--property=Timezone", "--value", timeout=10)
    require(zone, "Không đọc được múi giờ hệ thống.")
    return zone


def set_vietnam_zone():
    current = system_zone()
    say("Múi giờ hiện tại ·", current)
    if current != VN_ZONE:
        root()
        require((Path("/usr/share/zoneinfo") / VN_ZONE).is_file(),
                "Thiếu dữ liệu múi giờ. Cài gói tzdata rồi thử lại.")
        say("Múi giờ mới ·", VN_ZONE, "(UTC+07:00)")
        confirm("Đổi múi giờ toàn VPS. Các lịch dùng giờ địa phương sẽ chạy theo giờ Việt Nam.")
        run("timedatectl", "set-timezone", VN_ZONE, timeout=30)
        actual = system_zone()
        require(actual == VN_ZONE, "Chưa xác nhận được thay đổi. Múi giờ hiện tại · " + actual)
        say("Đã đổi múi giờ VPS sang", actual)
    else:
        say("VPS đã dùng giờ Việt Nam. Không cần thay đổi.")
    os.environ.pop("TZ", None)
    ENV.pop("TZ", None)
    time.tzset()
    say("Giờ VPS ·", dt.datetime.now().astimezone().strftime("%d/%m/%Y %H:%M:%S UTC%z"))


# Host and Docker port filters. Each port has exactly one rule, so exceptions do not depend on edit order.
HOST_CFG = Path("/etc/ponta-console/input.json")
HOST_PENDING = Path("/run/ponta-console/input.json")
HOST_UNIT = UNIT / "ponta-console-input.service"
HOST_HOOK = UNIT / "nftables.service.d/96-ponta-console-input.conf"
HOST_LOCK = "ponta-console-input"
HOST_TABLE = "ponta_input"
HOST_CHAIN = "ponta_input_v1"


def host_ports(raw):
    values = [part.strip() for part in raw.split(",")]
    require(1 <= len(values) <= 128 and all(re.fullmatch(r"\d{1,5}", v, flags=re.ASCII)
            and 1 <= int(v) <= 65535 for v in values), "Nhập 1–128 cổng từ 1 đến 65535, cách nhau bằng dấu phẩy.")
    return sorted(set(map(int, values)))


def host_sources(raw):
    parts = [part.strip() for part in raw.split(",")]
    require(1 <= len(parts) <= 128, "Nhập 1–128 IP hoặc CIDR.")
    nets = set()
    for part in parts:
        require(re.fullmatch(r"[0-9a-fA-F:./]+", part), "IP/CIDR không hợp lệ.")
        net = ipaddress.ip_network(part, strict=True)
        require(net.prefixlen > 0, "Không dùng /0 khi giới hạn nguồn. Chọn mở cổng nếu cần.")
        nets.add(str(net))
    return sorted(nets)


def validate_ports(cfg):
    require(isinstance(cfg, dict) and set(cfg) == {"policy", "ports"}
            and cfg["policy"] in ("accept", "drop") and isinstance(cfg["ports"], dict),
            "Cấu hình cổng không hợp lệ.")
    for key, value in cfg["ports"].items():
        require(isinstance(key, str) and re.fullmatch(r"(tcp|udp)/[1-9]\d{0,4}", key, flags=re.ASCII)
                and int(key.split("/")[1]) <= 65535, "Cổng không hợp lệ.")
        if value not in ("accept", "drop"):
            require(isinstance(value, list) and all(isinstance(x, str) for x in value)
                    and host_sources(",".join(value)) == value, "Danh sách nguồn không hợp lệ.")
    return cfg


DOCKER_GATE = "ponta_docker_forward_v1"
DOCKER_PORTS = "ponta_docker_ports_v1"


PROXY_CHAIN = "ponta_docker_proxy_v1"
PROXY_HOOK = UNIT / "docker.service.d/98-ponta-console-proxy.conf"
CG_ROOT = Path("/sys/fs/cgroup")


def proxy_group(cfg):
    return (sections(cfg)[1] or {}).get("proxy_group")


def valid_group(group):
    require(isinstance(group, str) and len(group) < 256
            and re.fullmatch(r"(?:[a-zA-Z0-9_-]+\.slice/){1,8}docker\.service", group),
            "Cần Docker rootful do systemd quản lý trong một slice riêng.")
    return group


def proxy_probe():
    require((CG_ROOT / "cgroup.controllers").is_file(), "Lọc docker-proxy cần cgroup v2.")
    raw = run(*SYS, "show", "docker.service", "--property=ControlGroup", "--value", timeout=5)
    group = valid_group(raw.removeprefix("/"))
    require((CG_ROOT / group).is_dir(), "Cần khởi động docker.service trước khi bật lọc proxy.")
    # Check the socket's cgroup, not just the PID. dockerd can pass a bound fd to the proxy.
    raw = run("ss", "-H", "-O", "-lntupe", "--cgroup", timeout=8)
    proxies = 0
    for row in raw.splitlines():
        match = re.search(r"(?:^|\s)cgroup:/(\S+)", row)
        inside = match and (match[1] == group or match[1].startswith(group + "/"))
        if '"docker-proxy"' in row:
            require(inside, "Có socket docker-proxy ngoài cgroup hoặc thiếu thông tin. "
                    "Kiểm tra sudo ss -H -O -lntupe --cgroup trước khi thử lại.")
            proxies += 1
        elif inside:
            say("Lưu ý · socket khác trong docker.service cũng chịu bộ lọc:", row[:220])
    say("Cgroup Docker ·", group, "· số socket docker-proxy tìm thấy", proxies)
    return group


def proxy_lines(table, docker):
    group = valid_group(docker["proxy_group"])
    level = len(group.split("/"))
    chain = table + " " + PROXY_CHAIN
    # Shared original tuple works both before and after translation. A return here
    # never bypasses the independent VPS input policy or IPsum.
    lines = [f"add chain {chain} {{ type filter hook input priority -5; policy accept; }}"]
    for wan in docker["wan"]:
        lines.append(f'add rule {chain} iifname "{wan}" ct direction original ct state new '
                     f'meta l4proto {{ tcp, udp }} socket cgroupv2 level {level} "{group}" '
                     f'counter jump {DOCKER_PORTS}')
    return lines


def proxy_start():
    # A service restart can allocate a different cgroup inode. Bind nft again before
    # dockerd opens sockets, and once more after it has started.
    root()
    with lock(HOST_LOCK, True):
        cfg = (json.loads(read(HOST_PENDING))["new"] if HOST_PENDING.exists() else host_saved())
        group = proxy_group(cfg)
        if not group:
            return
        own = read(Path("/proc/self/cgroup")).splitlines()
        require(any(line == "0::/" + group or line.startswith("0::/" + group + "/") for line in own),
                "Cgroup Docker đã đổi. Cần cập nhật lại mục 3 → 11.")
        host_apply(cfg)


def proxy_status(cfg):
    group = proxy_group(cfg)
    if not group:
        if sections(cfg)[1]:
            say("Docker chỉ lọc DNAT. Bật lọc docker-proxy ở mục 3 → 11.")
        return
    say("Proxy INPUT · IPv4 + IPv6 ·", group)
    if not PROXY_HOOK.exists():
        say("Thiếu hook khởi động Docker. Kiểm tra mục 3 → 11.")
    try:
        require(proxy_probe() == group, "Cgroup đã thay đổi.")
        live_rules = run("nft", "list", "chain", "inet", HOST_TABLE, PROXY_CHAIN)
        require("socket cgroupv2" in live_rules and group in live_rules and DOCKER_PORTS in live_rules,
                "Chưa xác nhận được quy tắc proxy.")
        say("Đã tìm thấy chain và cgroup. Hãy thử từ bên ngoài qua cả IPv4 và IPv6.")
    except (OSError, Error) as e:
        say("CẢNH BÁO · chưa xác nhận được bộ lọc proxy:", e)


def sections(cfg):
    # A VPS-only installation retains the original 3.3 format on disk.
    if isinstance(cfg, dict) and "docker" in cfg:
        return cfg["vps"], cfg["docker"]
    return cfg, None


def scope_summary(cfg):
    def label(part):
        return part["policy"].upper() + f' ({len(part["ports"])})' if part else UNMANAGED_LABEL
    vps, docker = sections(cfg)
    return "VPS " + label(vps) + " · Docker " + label(docker) + (" + proxy" if proxy_group(cfg) else "")


def iface_names(raw, bridge=False):
    names = [name.strip() for name in raw.split(",")]
    require(1 <= len(names) <= 32, "Chọn từ 1 đến 32 giao diện.")
    for name in names:
        if bridge and name == "br-*":
            continue
        require(re.fullmatch(r"\w[\w.-]{0,14}", name, flags=re.ASCII)
                and name != "lo", "Tên giao diện không hợp lệ.")
        if not bridge:
            require(not name.startswith(("docker", "br-", "wt", "wg", "tun", "tailscale")),
                    "Chọn cổng WAN, không chọn bridge hoặc VPN.")
    return sorted(set(names))


def docker_interfaces(previous):
    devices = {name for _, name in socket.if_nameindex()}
    if previous:
        wan, bridges = previous["wan"], previous["bridges"]
    else:
        wan = set()
        for family in ("-4", "-6"):
            for row in json.loads(run("ip", "-j", family, "route", "show", "default", check=False) or "[]"):
                dev = row.get("dev", "")
                if dev in devices and not dev.startswith(("lo", "docker", "br-", "wt", "wg", "tun", "tailscale")):
                    wan.add(dev)
        wan, bridges = sorted(wan), ["docker0", "br-*"]
    say("Giao diện hiện có ·", ", ".join(sorted(devices)))
    say("Chọn tất cả WAN cần lọc, cách nhau bằng dấu phẩy. Không chọn giao diện NetBird.")
    default = ",".join(wan)
    wan = iface_names(input(f"WAN [{default}] › ").strip() or default)
    require(set(wan) <= devices, "Có giao diện WAN không tồn tại.")
    say("Giữ docker0,br-* cho bridge mặc định và Compose. Thêm tên bridge tùy chỉnh nếu có.")
    default = ",".join(bridges)
    bridges = iface_names(input(f"Bridge [{default}] › ").strip() or default, True)
    return {"wan": wan, "bridges": bridges}


def host_validate(cfg):
    if isinstance(cfg, dict) and "docker" in cfg:
        require(set(cfg) == {"vps", "docker"}, "Cấu hình phạm vi không hợp lệ.")
        vps, docker = sections(cfg)
        if vps is not None:
            validate_ports(vps)
        require(isinstance(docker, dict) and set(docker) - {"proxy_group"} == {"ports", "policy", "wan", "bridges"},
                "Cấu hình Docker không hợp lệ.")
        if "proxy_group" in docker:
            valid_group(docker["proxy_group"])
        validate_ports({k: docker[k] for k in ("ports", "policy")})
        for key in ("wan", "bridges"):
            names = docker[key]
            require(isinstance(names, list) and all(isinstance(n, str) for n in names)
                    and set(iface_names(",".join(names), key == "bridges")) == set(names),
                    "Danh sách giao diện không hợp lệ.")
        require(not set(docker["wan"]).intersection(docker["bridges"]), "WAN và bridge bị trùng.")
    else:
        validate_ports(cfg)
    return cfg


def docker_gate_lines(table, docker):
    gate, ports = table + " " + DOCKER_GATE, table + " " + DOCKER_PORTS
    lines = [NFT_ADD_CHAIN + gate + " { type filter hook forward priority -5; policy accept; }",
             NFT_ADD_CHAIN + ports]
    # FORWARD sees the translated destination, so match the original tuple.
    for wan in docker["wan"]:
        for bridge in docker["bridges"]:
            lines.append(f'add rule {gate} iifname "{wan}" oifname "{bridge}" '
                         'ct direction original ct status dnat ct state new '
                         'meta l4proto { tcp, udp } jump ' + DOCKER_PORTS)
    for rule in port_rules(docker, True):
        lines.append(f"add rule {ports} " + rule)
    # Return only passes our filter. Docker and other base chains still decide.
    lines.append(f"add rule {ports} counter " + ("drop" if docker["policy"] == "drop" else "return"))
    return lines


def port_source_rules(sources, match, allow):
    for src in sources:
        family = "ip6" if ":" in src else "ip"
        yield f"{family} saddr {src} " + match + allow


def port_rules(cfg, published=False):
    for key, value in sorted(cfg["ports"].items()):
        proto, port = key.split("/")
        match = (f"meta l4proto {proto} ct original proto-dst {port}" if published
                 else f"{proto} dport {port}") + " counter "
        allow = "return" if published else "accept"
        if isinstance(value, list):
            yield from port_source_rules(value, match, allow)
            value = "drop"
        yield match + (allow if value == "accept" else "drop")


def published_report():
    """Show host mappings separately from ports exposed only inside the image."""
    say("Docker · Cổng phía VPS → cổng container")
    try:
        raw = run(*DOCKER, "ps", "--format", "{{.Names}}\t{{.Ports}}", timeout=6)
    except Error as exc:
        say("Không đọc được danh sách cổng Docker.", exc)
        return
    found = False
    for line in raw.splitlines():
        name, _, ports = line.partition("\t")
        mappings = [item.strip().replace("->", " → ") for item in ports.split(",") if "->" in item]
        if mappings:
            found = True
            say(name)
            for item in mappings:
                say("  ", item)
    if not found:
        say("Không có ánh xạ cổng nào trong docker ps.")
    say("Các dịch vụ dùng mạng host được liệt kê cùng socket VPS ở mục 3 → 1.")


def docker_scope_preview(after):
    say("WAN", ",".join(after["wan"]), "→ bridge", ",".join(after["bridges"]))
    if after["policy"] == "drop":
        say("Chặn kết nối mới tới mọi cổng Docker trong phạm vi trên, trừ các ngoại lệ.")
    else:
        say("ACCEPT · cổng publish không có quy tắc chặn có thể truy cập từ Internet.")
    if after.get("proxy_group"):
        say("IPv4 + IPv6 · DNAT và socket thuộc docker.service trên WAN, kể cả proxy.")
        say("INPUT VPS vẫn áp dụng. Nếu VPS DROP, mở cổng ở cả hai phạm vi.")
        say("Hook systemd có thể ngăn Docker khởi động nếu nạp quy tắc thất bại.")
    else:
        say("Chỉ DNAT. Cổng qua docker-proxy có thể vẫn công khai. Bật ở 3 → 11.")
    say("Không bao gồm host, rootless, Swarm hoặc định tuyến trực tiếp.")


def scope_port_changes(before, after):
    prev = before["ports"] if before else {}
    for key in sorted(set(prev) | set(after["ports"])):
        value = after["ports"].get(key)
        if value != prev.get(key):
            say(key, "·", "Chỉ " + ", ".join(value) if isinstance(value, list)
                else value or "Theo mặc định")


def scope_preview(old, cfg):
    for title, before, after in zip(("VPS", "Docker"), sections(old), sections(cfg)):
        if before == after:
            continue
        if not after:
            say(title, "· Gỡ bộ lọc, cổng đang chặn có thể bị lộ.")
            continue
        say(title, "· Mặc định", after["policy"].upper())
        if title == "Docker":
            docker_scope_preview(after)
        if title == "VPS" and after["policy"] == "drop":
            say("Kiểm tra cổng SSH, HTTP(S) và UDP của NetBird trước khi lưu.")
        scope_port_changes(before, after)
    say("Các firewall khác vẫn có thể chặn. Mở cổng ở đây không tạo ánh xạ Docker.")


def host_saved():
    regular(HOST_CFG)
    return host_validate(json.loads(read(HOST_CFG))) if HOST_CFG.exists() else None


def host_rules(cfg):
    if cfg is None:
        return []
    host_validate(cfg)
    rules = ['iifname "lo" accept', "ct state established,related accept",
             "ct state invalid drop", "meta l4proto { icmp, ipv6-icmp } accept",
             "meta nfproto ipv4 udp sport 67 udp dport 68 accept",
             "meta nfproto ipv6 udp sport 547 udp dport 546 accept"]
    rules.extend(port_rules(cfg))
    return rules


def host_live():
    tables = json.loads(run("nft", "-j", "list", "tables"))
    require(isinstance(tables, dict) and isinstance(tables.get("nftables"), list), "Không đọc được nftables.")
    for item in tables["nftables"]:
        table = item.get("table", {})
        if table.get("family") == "inet" and table.get("name") == HOST_TABLE:
            data = json.loads(run("nft", "-j", "list", "table", "inet", HOST_TABLE))
            rows = data.get("nftables", [])
            chains = [x["chain"].get("name") for x in rows if "chain" in x]
            allowed_chains = [[HOST_CHAIN]]
            for base in ([], [HOST_CHAIN]):
                for proxy in ([], [PROXY_CHAIN]):
                    allowed_chains.append(sorted(base + [DOCKER_GATE, DOCKER_PORTS] + proxy))
            require(sorted(chains) in allowed_chains and all(set(x) <= {"metainfo", "table", "chain", "rule"}
                    for x in rows), "Bảng ponta_input không thuộc Console hoặc có đối tượng lạ. Đã dừng.")
            return True
    return False


def host_batch(cfg, present, *, defer_proxy=False):
    table = "inet " + HOST_TABLE
    lines = ["delete table " + table] if present else []
    if cfg is not None:
        host_validate(cfg)
        vps, docker = sections(cfg)
        lines.append("add table " + table)
        if vps:
            chain = table + " " + HOST_CHAIN
            lines.append(NFT_ADD_CHAIN + chain + " { type filter hook input priority 5; policy "
                         + vps["policy"] + "; }")
            lines.extend("add rule " + chain + " " + rule for rule in host_rules(vps))
        if docker:
            lines.extend(docker_gate_lines(table, docker))
            if proxy_group(cfg) and not defer_proxy:
                lines.extend(proxy_lines(table, docker))
    return "\n".join(lines) + "\n" if lines else ""


def host_apply(cfg, *, boot=False):
    # Before docker.service starts, there is no cgroup to resolve. The mandatory
    # ExecStartPre hook installs the INPUT gate before any listener is opened.
    defer = bool(boot and proxy_group(cfg) and not (CG_ROOT / proxy_group(cfg)).is_dir())
    if defer:
        require(PROXY_HOOK.exists(), "Thiếu hook lọc proxy khi Docker khởi động.")
    batch = host_batch(cfg, host_live(), defer_proxy=defer)
    if batch:
        nft(batch)


def ssh_listener_ports():
    ports = set()
    for line in run("ss", "-H", "-lntp").splitlines():
        fields = line.split()
        if len(fields) >= 5 and ('"sshd"' in line or '"sshd-session"' in line):
            ports.add(int(fields[3].rsplit(":", 1)[1]))
    if not ports:
        raw = run("sshd", "-T", check=False, timeout=8)
        ports.update(int(v) for v in re.findall(r"(?m)^port (\d+)$", raw, flags=re.ASCII))
    require(ports, "Không xác định được cổng SSH. Chạy từ SSH với biến SSH_CONNECTION được giữ lại.")
    return ports


def host_ssh_guard(cfg):
    if cfg is None:
        return
    ports = set()
    remote = os.environ.get("SSH_CONNECTION", "").split()
    client = None
    if remote:
        require(len(remote) == 4 and remote[3].isdigit(), "Không xác minh được phiên SSH.")
        client = ipaddress.ip_address(remote[0].split("%")[0])
        ports.add(int(remote[3]))
    else:
        ports = ssh_listener_ports()
    for port in ports:
        access = cfg["ports"].get(f"tcp/{port}", cfg["policy"])
        require(access == "accept" or (isinstance(access, list) and client is not None
                and any(client in ipaddress.ip_network(net) for net in access)),
                f"Cấu hình có thể chặn SSH TCP/{port}. Mở cổng này hoặc cho phép IP của phiên SSH trước.")
        say("Đã kiểm tra quyền truy cập SSH · TCP", port)


def host_restore():
    with lock(HOST_LOCK, True):
        if not HOST_PENDING.exists() and HOST_CFG.exists():
            host_apply(host_saved(), boot=True)


def host_rollback(token=None):
    root()
    with lock(HOST_LOCK, True):
        if not HOST_PENDING.exists():
            if token is None:
                say("Không có lần thử firewall đang chờ.")
            return
        state = json.loads(read(HOST_PENDING))
        if token is not None and token != state["token"]:
            return
        host_apply(state["old"], boot=True)
        HOST_PENDING.unlink()
        say("Đã hoàn tác firewall VPS/Docker.")


def _host_commit_files(cfg, old):
    paths = [HOST_CFG, HOST_UNIT, HOST_HOOK]
    proxy = proxy_group(cfg)
    if proxy:
        require(proxy_probe() == proxy, "Cgroup Docker đã đổi trong khi thử. Không lưu.")
    if proxy or proxy_group(old):
        paths.append(PROXY_HOOK)
    for path in paths[1:]:
        require(not path.exists() or managed(path), "Không ghi đè " + str(path))
    unit = f"""{OWN}
[Unit]
Description=Ponta Console VPS and Docker firewall
DefaultDependencies=no
After=local-fs.target nftables.service
Before=network-pre.target shutdown.target
Wants=network-pre.target
Conflicts=shutdown.target
[Service]
Type=oneshot
ExecStart={EXEC} _restore-input
[Install]
WantedBy=multi-user.target
"""
    hook = f"{OWN}\n[Service]\nExecStartPost={EXEC} _restore-input\nExecReload={EXEC} _restore-input\n"
    return paths, proxy, unit, hook


def host_commit(token):
    with lock(HOST_LOCK, True):
        require(HOST_PENDING.exists(), "Lần thử đã kết thúc.")
        state = json.loads(read(HOST_PENDING))
        require(state["token"] == token and time.monotonic() < state["deadline"]
                and host_saved() == state["old"], "Lần thử hết hạn hoặc cấu hình đã đổi.")
        cfg = state["new"]
        paths, proxy, unit, hook = _host_commit_files(cfg, state["old"])
        with transaction(paths, [HOST_UNIT.name]):
            if PROXY_HOOK in paths:
                start = (f"{OWN}\n[Service]\nExecStartPre={EXEC} _proxy-start\n"
                         f"ExecStartPost={EXEC} _proxy-start\n")
                put(PROXY_HOOK, start if proxy else None)
            if cfg is None and HOST_UNIT.exists():
                run(*SYS, "disable", HOST_UNIT.name)
            put(HOST_UNIT, unit if cfg is not None else None)
            put(HOST_HOOK, hook if cfg is not None else None)
            if cfg is not None:
                run("systemd-analyze", "verify", HOST_UNIT)
            run(*SYS, "daemon-reload")
            if cfg is not None:
                run(*SYS, "enable", HOST_UNIT.name)
            host_apply(cfg)
            require(time.monotonic() < state["deadline"], "Đã hết thời gian thử.")
            put(HOST_CFG, json.dumps(cfg) + "\n" if cfg is not None else None, 0o600)
            HOST_PENDING.unlink()
    say("Đã lưu · " + scope_summary(cfg) if cfg else "Đã gỡ firewall VPS/Docker của Console.")


def _host_trial_preview(old, cfg):
    if cfg is not None:
        host_validate(cfg)
    require(shutil.which("nft", path=ENV["PATH"]), "Thiếu nftables. Chọn 3 → 9 để cài.")
    require(not HOST_PENDING.exists() and not TRIAL.exists() and not NB_PENDING.exists(),
            "Hãy hoàn tất lần thử mạng trước.")
    present = host_live()
    require(not present or old is not None, "Bảng ponta_input đã tồn tại nhưng thiếu cấu hình đã lưu.")
    if proxy_group(cfg):
        require(proxy_probe() == proxy_group(cfg), "Cgroup Docker đã đổi. Chọn 3 → 11 → 1.")
    if sections(old)[0] != sections(cfg)[0]:
        host_ssh_guard(sections(cfg)[0])
    if sections(old)[1] != sections(cfg)[1]:
        show_pages("Cổng Docker trước khi thay đổi", published_report, preview=True, pause=True)
    batch = host_batch(cfg, present)
    if batch:
        nft(batch, True)
        show_pages("Xem trước firewall", say, batch, preview=True)
    scope_preview(old, cfg)
    say("Giữ phiên hiện tại và thử đăng nhập SSH mới trước khi lưu.")
    confirm("Cài/cập nhật lệnh ponta-console và thử firewall trong 180 giây. Tự hoàn tác nếu chưa lưu.", "THU")
    return present, batch


def _host_trial_instructions(old, cfg):
    say("Đang thử firewall. Kiểm tra phiên SSH mới và các dịch vụ cần thiết.")
    if sections(old)[1] != sections(cfg)[1]:
        say("Dùng máy ngoài WAN thử kết nối mới qua IPv4 và IPv6. Không dùng localhost để kiểm tra.")
        if proxy_group(cfg):
            say("Xem bộ đếm ở phiên khác · sudo nft list chain inet", HOST_TABLE, PROXY_CHAIN)


def host_trial(old, cfg):
    root()
    if cfg == old:
        say("Không có thay đổi.")
        return
    present, batch = _host_trial_preview(old, cfg)
    token = secrets.token_hex(8)
    unit = "ponta-input-revert-" + token
    armed = False
    try:
        with lock("ponta-maintenance-manager"), lock(HOST_LOCK):
            require(not HOST_PENDING.exists() and not NB_PENDING.exists() and not TRIAL.exists()
                    and host_saved() == old and host_live() == present, "Trạng thái đã đổi, hãy chọn lại.")
            install_app()
            deadline = time.monotonic() + 180
            HOST_PENDING.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            state = {'token': token, 'old': old, 'new': cfg, 'deadline': deadline}
            put(HOST_PENDING, json.dumps(state), 0o600)
            try:
                run("systemd-run", SYSTEMD_UNIT_OPTION + unit, "--on-active=180s", SYSTEMD_TIMER_ACCURACY,
                    SYSTEMD_RESTART_ON_FAILURE, "--property=RestartSec=10s",
                    PYTHON_BIN, "-I", APP, "_rollback-input", token)
                require(active(unit + TIMER_SUFFIX), "Không bật được hẹn giờ. Chưa áp dụng firewall.")
                armed = True
            finally:
                if not armed:
                    HOST_PENDING.unlink(missing_ok=True)
            if batch:
                nft(batch)
        _host_trial_instructions(old, cfg)
        if input("Nhập LUU để giữ sau reboot, Enter để hoàn tác ngay › ").strip() == "LUU":
            host_commit(token)
    finally:
        if armed:
            host_rollback(token)
            run(*SYS, "stop", unit + TIMER_SUFFIX, check=False)


def _host_report_saved_ports(cfg):
    for title, part in zip(("VPS", "Docker"), sections(cfg)):
        if not part:
            continue
        if title == "Docker":
            say("WAN", ",".join(part["wan"]), "→ bridge", ",".join(part["bridges"]))
        for name, value in sorted(part["ports"].items()):
            say(title, name, "·", "chỉ cho " + ", ".join(value) if isinstance(value, list) else value.upper())


def host_report():
    root()
    require(shutil.which("nft", path=ENV["PATH"]), "Thiếu nftables. Chọn 3 → 9 để cài.")
    cfg = host_saved()
    if HOST_PENDING.exists():
        say("Đang thử firewall · mục 3 → 7 để hoàn tác.")
    say("Đã lưu ·", scope_summary(cfg))
    _host_report_saved_ports(cfg)
    published_report()
    if HOST_PENDING.exists():
        say("Cấu hình đang thử ·", scope_summary(json.loads(read(HOST_PENDING))["new"]))
    else:
        proxy_status(cfg)
    if host_live():
        say(run("nft", "-a", "list", "table", "inet", HOST_TABLE))
    else:
        say("Bảng ponta_input chưa hoạt động.")
    say("Các chain INPUT và FORWARD đang có trên máy")
    data = json.loads(run("nft", "-j", "list", "chains"))
    for row in data["nftables"]:
        c = row.get("chain", {})
        if c.get("hook") in ("input", "forward"):
            say(c["family"], c["table"], c["name"], "·", c.get("policy", "—"))
    say("Cổng đang lắng nghe")
    say(run("ss", "-lntup"))


def _host_menu_special(n, old, vps, docker):
    if n == 0:
        return show_pages("Firewall  /  VPS và Docker", host_report)
    if n == 6:
        return host_rollback()
    if n == 8:
        confirm("Cài nftables và iproute2 qua APT. Console không tự reload nftables.", "CAI")
        sp.run(["apt-get", "update"], env=ENV, check=True)
        sp.run(["apt-get", "install", "-y", "--no-remove", "nftables", "iproute2"], env=ENV, check=True)
        return
    if n == 10:
        require(docker, "Chưa quản lý Docker. Chọn 3 → 2 để mở các cổng cần thiết trước.")
        mode = choose("Docker  /  Proxy", ["Bật lọc proxy IPv4 và IPv6", "Chỉ lọc DNAT · tắt lọc proxy"],
                      "Giữ các cổng và chính sách Docker hiện tại. INPUT của VPS vẫn áp dụng.")
        updated = dict(docker)
        if mode == 0:
            updated["proxy_group"] = proxy_probe()
        else:
            updated.pop("proxy_group", None)
        return host_trial(old, {"vps": vps, "docker": updated})
    if n == 9:
        require(docker, "Chưa quản lý Docker. Chọn 3 → 6 để khởi tạo.")
        return host_trial(old, {"vps": vps, "docker": dict(docker, **docker_interfaces(docker))})


def _host_menu_choices(n):
    policy = None
    protocols = ports = ()
    value = None
    scope = choose("Phạm vi áp dụng", ["VPS · INPUT", "Docker · WAN → cổng publish",
                                      "Cả hai · cùng số cổng trên VPS và Docker"],
                   "Khi bật lần đầu, VPS mặc định ACCEPT, Docker mặc định DROP.\n"
                   "Nhập cổng phía VPS. Cả hai phạm vi dùng chung một lần xác nhận.")
    if n == 5:
        policy = ("accept", "drop")[choose("Chính sách mặc định",
                  ["ACCEPT · cho qua nếu không khớp", "DROP · chặn nếu không khớp"],
                  "Cho phép SSH và dịch vụ cần giữ trước khi đặt VPS thành DROP.\n"
                  "Docker DROP chặn kết nối mới từ WAN theo phạm vi đang bật.")]
    elif n != 7:
        proto = choose("Chọn giao thức", ["TCP", "UDP", "TCP và UDP"])
        protocols = (("tcp",), ("udp",), ("tcp", "udp"))[proto]
        ports = host_ports(input("Cổng phía VPS, cách nhau bằng dấu phẩy › "))
        if n == 3:
            say("Thay danh sách nguồn cũ. Các nguồn khác bị chặn trên cả IPv4 và IPv6.")
            value = host_sources(input("IP/CIDR cách nhau bằng dấu phẩy › "))
        else:
            value = {1:"accept", 2:"drop", 4:None}[n]
    return scope, policy, protocols, ports, value


def _host_menu_part(prev, i):
    if prev is None:
        part = {"policy": "drop" if i else "accept", "ports": {}}
        if i:
            part.update(docker_interfaces(None))
            part["proxy_group"] = proxy_probe()
    else:
        part = dict(prev, ports=dict(prev["ports"]))
    return part


def _host_menu_apply_values(part, n, policy, protocols, ports, value):
    if n == 5:
        part["policy"] = policy
    else:
        for protocol in protocols:
            for port in ports:
                key = f"{protocol}/{port}"
                if value is None:
                    part["ports"].pop(key, None)
                else:
                    part["ports"][key] = value


def _host_menu_parts(n, scope, vps, docker, policy, protocols, ports, value):
    parts = [vps, docker]
    for i in ([0, 1] if scope == 2 else [scope]):
        prev = parts[i]
        if n == 7:
            parts[i] = None
            continue
        if n == 4 and prev is None:
            continue
        part = _host_menu_part(prev, i)
        _host_menu_apply_values(part, n, policy, protocols, ports, value)
        parts[i] = part
    return parts


def host_menu():
    root()
    old = host_saved()
    vps, docker = sections(old)
    n = choose("Firewall  /  VPS và Docker", [
        "Trạng thái, quy tắc và cổng đang mở",
        "Mở cổng TCP/UDP cho mọi nguồn",
        "Chặn cổng TCP/UDP",
        "Chỉ cho phép IP hoặc CIDR trên cổng",
        "Xóa quy tắc cổng, về chính sách mặc định",
        "Đổi chính sách mặc định ACCEPT / DROP",
        "Hoàn tác lần thử đang chờ",
        "Gỡ bộ lọc theo phạm vi",
        "Cài nftables và iproute2 qua APT",
        "Đổi giao diện WAN và bridge Docker",
        "Bật / tắt lọc docker-proxy · IPv4 + IPv6",
    ], "Đã lưu · " + scope_summary(old) + "\nQuy tắc mới cho Docker dùng cổng publish phía VPS.")
    if n in (0, 6, 8, 9, 10):
        return _host_menu_special(n, old, vps, docker)
    scope, policy, protocols, ports, value = _host_menu_choices(n)
    parts = _host_menu_parts(n, scope, vps, docker, policy, protocols, ports, value)
    host_trial(old, {"vps": parts[0], "docker": parts[1]} if parts[1] else parts[0])


def _call_ui_forward():
    n = choose(
        "Mạng  /  FORWARD",
        [
            "Xem chain và các rule hiện tại",
            "Cho Docker ra Internet · IPv4",
            "Mở FORWARD · policy ACCEPT và dọn rule Docker cũ",
            "Gỡ cấu hình FORWARD và khôi phục rule gốc",
            "Hoàn tác lần thử đang chờ",
        ],
        "Thử 5 phút trước khi lưu. Không thay đổi cấu hình VPN hay NAT.",
    )
    if n == 0:
        show_pages("FORWARD", inspect_fw)
    elif n == 4:
        root()
        rollback()
    else:
        fw_choose(["", "docker", "open", "off"][n])


def _call_ui_maintenance():
    n = choose(
        "Bảo trì  /  Chạy thủ công",
        [
            "Docker · xem trước, không xóa",
            "Docker · dọn mặc định",
            "Docker · all, có thể xóa volume",
            "Docker · nuke, có thể xóa volume",
            "IPsum · cập nhật theo mức đã chọn",
            "IPsum · khôi phục từ cache",
            "Cloudflare · cập nhật Real IP",
            "Chạy cả ba tác vụ",
        ],
    )
    if n < 4:
        execute("run", "docker", ["default", "default", "all", "nuke"][n], dry=n == 0)
    elif n == 5:
        execute("restore")
    else:
        execute("run", {4: "ipsum", 6: "cloudflare", 7: "all"}[n])


def _call_ui_schedule():
    n = choose(
        "Lịch tự động  /  systemd",
        ["Trạng thái và lịch chạy", "Đổi giờ chạy", "Bật timer", "Tắt timer"],
    )
    t = pick_task(n != 1)
    if n == 1:
        say("Hiện tại", calendar(t))
        say("Ví dụ 03:00 hoặc *-*-* 00,06,12,18:00:00")
        s = input("Lịch mới › ").strip()
        if re.fullmatch(r"\d{2}:\d{2}", s):
            s = "*-*-* " + s + ":00"
        screen("Xác nhận lịch mới")
        execute("schedule", t, cal=s)
    elif n == 0:
        show_pages("Trạng thái", execute, "status", t)
    else:
        execute("enable" if n == 2 else "disable", t)


def _call_ui_monitor():
    n = choose(
        "Theo dõi", ["Kiểm tra điều kiện", "Kiểm tra sức khỏe", "Nhật ký hoạt động", "IP bị chặn"]
    )
    show_pages(
        ["Điều kiện", "Sức khỏe", "Nhật ký", "IP bị chặn"][n],
        execute,
        ["check", "health", "logs", "blocked"][n],
        pick_task() if n in (0, 2) else "all",
    )


def _call_ui_settings():
    n = choose(
        "Cài đặt  /  Quản lý",
        [
            "Cài hoặc cập nhật riêng lệnh ponta-console",
            "Cài / chuyển timer bảo trì sang Python",
            "Gỡ timer bảo trì, giữ dữ liệu",
            "Cài gói phụ trợ qua APT",
            "Đổi múi giờ VPS · Asia/Ho_Chi_Minh (UTC+07:00)",
        ],
    )
    if n == 4:
        return set_vietnam_zone()
    execute(["upgrade", "install", "uninstall", "deps"][n], pick_task() if n in (1, 2) else "all")


def call_ui(group):
    if group == -1:
        pick_container()
    elif group == 0:
        say("Đang kiểm tra mạng host và Docker, vui lòng chờ…")
        show_pages("Mạng Docker", netcheck)
    elif group == 1:
        _call_ui_forward()
    elif group == 2:
        host_menu()
    elif group == 3:
        nb_menu()
    elif group == 4:
        _call_ui_maintenance()
    elif group == 5:
        _call_ui_schedule()
    elif group == 6:
        _call_ui_monitor()
    elif group == 7:
        _call_ui_settings()


def _menu_iteration():
    global INTERACTIVE, MENU_ACTIVE
    try:
        group = choose(
            OVERVIEW_TITLE,
            [
                "Kiểm tra mạng Docker",
                "Quản lý FORWARD",
                "Firewall · Cổng và IP",
                "NetBird · Exit Node",
                "Chạy tác vụ bảo trì",
                "Lịch chạy và trạng thái",
                "Kiểm tra và nhật ký",
                "Cài đặt và nâng cấp",
            ],
            home=True,
        )
    except (Back, KeyboardInterrupt, EOFError):
        return False
    try:
        INTERACTIVE = MENU_ACTIVE = True
        call_ui(group)
    except Back:
        return True
    except EOFError:
        return False
    except KeyboardInterrupt:
        say("Đã ngắt.")
    except (Error, ValueError, OSError, sp.SubprocessError) as e:
        print(paint("  ×  " + safe(e), "1;31"))
    finally:
        INTERACTIVE = MENU_ACTIVE = False
    try:
        input(paint("\n  Enter ↵  Về trang chính  ", "1;36"))
    except (KeyboardInterrupt, EOFError):
        return False
    return True


def menu():
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Menu cần terminal. Dùng --help để xem CLI.")
    if tty():
        print("\033[?1049h", end="", flush=True)
    try:
        while True:
            if not _menu_iteration():
                break
    finally:
        if tty():
            print("\033[0m\033[?1049l", end="", flush=True)


# Shared scheduled jobs, retention policy, audit trail and local notifications.
PM_HOME = Path('/var/lib/pontamanager')
PM_PREF = PM_HOME / 'preferences.json'
PM_DEFAULT = {'ipsum_level': 3, 'days': 7, 'protect': '', 'email': '', 'notify': 'error', 'mode': 'safe', 'disk': 90}
PM_TYPES = {'builder','image','unused','container','network','volume'}
PM_MODES = {'safe': ['builder','image'], 'standard': ['builder','image','container','network'], 'deep': ['builder','unused','container','network']}


def pm_settings(data=None):
    if data is None:
        data = json.loads(read(PM_PREF)) if PM_PREF.exists() else {}
    require(isinstance(data,dict) and not set(data)-set(PM_DEFAULT), 'Invalid preferences')
    s = {**PM_DEFAULT, **data}
    require(type(s['ipsum_level']) is int and 1<=s['ipsum_level']<=8,'Invalid IPsum level')
    require(type(s['days']) is int and 1 <= s['days'] <= 3650, 'Days: 1–3650')
    require(type(s['disk']) is int and 50 <= s['disk'] <= 100, 'Disk threshold: 50–100')
    require(s['mode'] in ('safe','standard') and s['notify'] in ('error','all','off'), 'Invalid mode')
    require(isinstance(s['protect'],str) and len(s['protect'])<=2048 and
            all(re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9_.-]*', v.strip()) for v in s['protect'].split(',') if v.strip()), 'Invalid protected name')
    require(isinstance(s['email'],str) and (not s['email'] or
        re.fullmatch(r'[a-zA-Z0-9][a-zA-Z0-9._+-]{0,63}@[a-zA-Z0-9.-]{1,190}',s['email'])), 'Invalid email')
    return s


def pm_audit(event, ok, message='', **fields):
    item=dict(ts=int(time.time()), event=event, ok=ok, message=safe(message)[:320], **fields)
    try:
        with lock('pontamanager-audit',True):
            file=PM_HOME/'events.json'
            events=json.loads(read(file) or '[]')
            put(file,json.dumps(([item]+events)[:400]),0o600)
    except Exception as exc:
        print('Audit:',exc,file=sys.stderr)
    try:
        s=pm_settings()
        if s['email'] and (ok if event=='test' else s['notify']!='off' and (not ok or s['notify']=='all')):
            # No job output, IP address list, authentication URL or secrets in email.
            body='To: '+s['email']+'\nSubject: Ponta Manager '+('OK' if ok else 'ERROR')+'\n\n'+socket.gethostname()+' / '+event+'\nSee Ponta Manager > Logs.'
            run('/usr/sbin/sendmail','-t','-oi',data=body,timeout=12)
    except Exception as exc:
        print('Mail:',exc,file=sys.stderr)
        if event=='test' and ok:
            raise


def pm_docker(*args,timeout=40):
    return run(*DOCKER,*args,timeout=timeout)


def pm_df():
    return [json.loads(x) for x in pm_docker('system','df','--format','{{json .}}',timeout=60).splitlines() if x]


def pm_time(ts):
    try:
        if not isinstance(ts,str):return 0
        ts=re.sub(r' ([-+]\d{2})(\d{2})(?: [A-Za-z0-9+-]+)?$',r'\1:\2',ts)
        return dt.datetime.fromisoformat(re.sub(r'\.\d+(?=[Z+-])','',ts).replace('Z','+00:00')).timestamp()
    except (ValueError,OverflowError,OSError,TypeError):
        return 0


def pm_objects(kind, ids):
    for start in range(0,len(ids),30):
        # Restrict inspected fields so environment variables and volume options never go to the UI.
        formats={
            'container':'{{json .Id}} {{json .Name}} {{json .State}} {{json .Config.Labels}}',
            'network':'{{json .Id}} {{json .Name}} {{json .Created}} {{json .Labels}} {{json .Containers}} {{json .Scope}}',
            'image':'{{json .Id}} {{json .RepoTags}} {{json .Created}} {{json .Config.Labels}}',
            'volume':'{{json .Name}} {{json .CreatedAt}} {{json .Labels}} {{json .Driver}} {{json .Scope}}'}
        fmt='\t'.join(formats[kind].split())
        result=pm_docker(kind,'inspect','--format',fmt,'--',*ids[start:start+30])
        for line in result.splitlines():
            yield [json.loads(x) for x in line.split('\t')]


def _pm_policy_containers(add, protected):
    ids=pm_docker('ps','-aq','--no-trunc','--filter','status=exited').split()
    for ident,name,state,labels in pm_objects('container',ids):
        name=name.lstrip('/')
        if state['Status']=='exited' and name not in protected:
            add('container',ident,name,state['FinishedAt'],labels)


def _pm_policy_networks(add):
    ids=pm_docker('network','ls','-q','--no-trunc','--filter',DANGLING_FILTER).split()
    for ident,name,ts,labels,containers,scope in pm_objects('network',ids):
        if not containers and scope=='local' and name not in ('host','none','bridge'):
            add('network',ident,name,ts,labels)


def _pm_policy_images(add, types):
    used=set()
    ids=pm_docker('ps','-aq','--no-trunc').split()
    for start in range(0,len(ids),40):
        used.update(pm_docker('container','inspect','--format','{{.Image}}','--',*ids[start:start+40]).split())
    flags=['--filter',DANGLING_FILTER] if 'image' in types else []
    ids=sorted(set(pm_docker('image','ls','--no-trunc','-q',*flags).split())-used)
    for ident,tags,ts,labels in pm_objects('image',ids):
        if 'image' in types and tags and any(t!='<none>:<none>' for t in tags):
            continue
        if not tags or len(tags)<=1:
            add('image',ident,', '.join(tags or []) or ident[:21],ts,labels)


def _pm_policy_volumes(add):
    ids=pm_docker('volume','ls','-q','--filter',DANGLING_FILTER).split()
    for name,ts,labels,driver,scope in pm_objects('volume',ids):
        if scope=='local' and driver=='local':
            add('volume',name,name,ts,labels)


def pm_policy(types,days,protect):
    require(isinstance(types,list) and types and set(types)<=PM_TYPES and
            not {'image','unused'}<=set(types),'Select cleanup types')
    require(type(days)is int and 0<=days<=3650,'Invalid days')
    cutoff=time.time()-86400*days
    protected={v.strip() for v in protect.split(',')}
    result=[]
    def add(kind,ident,label,ts,labels):
        when=pm_time(ts)
        if not when or when>=cutoff or (labels or {}).get('ponta.protect','').lower() in ('1','true','yes'):
            return
        result.append({'kind': kind, 'id': ident, 'label': label, 'ts': int(when)})
    if 'container' in types:
        _pm_policy_containers(add, protected)
    if 'network' in types:
        _pm_policy_networks(add)
    if 'image' in types or 'unused' in types:
        _pm_policy_images(add, types)
    if 'volume' in types:
        _pm_policy_volumes(add)
    return result


def pm_space():
    rootdir=pm_docker('info','--format','{{.DockerRootDir}}')
    usage=shutil.disk_usage(rootdir)
    return usage.used


def pm_clean(types,days,chosen=None,deep=False):
    with lock('ponta-maintenance-docker'):
        before=pm_space()
        current=pm_policy(types,days,pm_settings()['protect'])
        candidates={(x['kind'],x['id'],x['ts'],x['label']):x for x in current}
        if chosen is not None:
            selected=[(x['kind'],x['id'],x['ts'],x['label']) for x in chosen]
            require(all(k in candidates for k in selected),'Docker inventory changed. Preview again.')
            current=[candidates[k] for k in selected]
        elif 'volume' in types:
            raise Error('Volumes require manual selection')
        total=len(current)+int('builder' in types)
        say('Docker ·',total,'operations')
        errors=[]
        for i,row in enumerate(current,1):
            say(f'[{i}/{total}]',row['kind'],row['label'])
            try:
                opts=['--no-prune'] if row['kind']=='image' else []
                say(pm_docker(row['kind'],'rm',*opts,'--',row['id'],timeout=160))
            except Error as exc:
                errors.append(str(exc))
                say('Skipped:',exc)
        if 'builder' in types:
            say(f'[{total}/{total}] builder prune')
            args=['builder','prune','-f']+(['-a'] if deep else [])
            if days:
                args.extend(['--filter',f'until={days*24}h'])
            say(pm_docker(*args,timeout=1200))
        after=pm_space()
        say('Disk bytes:',before,'→',after,'Δ',before-after)
        pm_audit('docker.space',not errors,'Filesystem delta',before=before,after=after)
        require(not errors,'Some objects were skipped. See log.')


def pm_scheduled(task):
    global JOBLOG
    try:
        if task!='docker':
            job(task)
        else:
            cfg=pm_settings()
            LOG[task].parent.mkdir(parents=True,exist_ok=True,mode=0o750)
            regular(LOG[task])
            JOBLOG=LOG[task]
            record_start(task,'default')
            say('Bắt đầu docker default',cfg['mode'],cfg['days'])
            pm_clean(PM_MODES[cfg['mode']],cfg['days'])
            say('Hoàn tất docker')
        pm_audit('timer.'+task,True)
    except BaseException as e:
        pm_audit('timer.'+task,False,str(e))
        raise
    finally:
        JOBLOG=None
    usage=shutil.disk_usage('/')
    if 100*usage.used/usage.total>=pm_settings()['disk']:
        pm_audit('disk.threshold',False,f'{100*usage.used/usage.total:.1f}%')


def _main_internal(argv):
    root()
    if argv == ["_proxy-start"]:
        return proxy_start()
    if len(argv) == 2 and argv[0] == "_nb-revert":
        return nb_revert(argv[1])
    if argv == ["_restore-input"]:
        return host_restore()
    if len(argv) == 2 and argv[0] == "_rollback-input":
        return host_rollback(argv[1])
    if argv == ["_restore-fw"]:
        return restore_fw()
    if argv == ["_ensure-ipsum"]:
        return job("ipsum", "ensure")
    if len(argv) == 2 and argv[0] == "_rollback":
        return rollback(argv[1])
    if len(argv) == 2 and argv[0] == "_scheduled" and argv[1] in JOBS:
        return pm_scheduled(argv[1])
    raise Error("Lệnh nội bộ không hợp lệ.")


def _main_subparser_arguments(sub, name):
    if name in ("check", "install", "run", "enable", "disable", "status", "logs", "uninstall"):
        sub.add_argument("t", choices=["all", *JOBS], nargs="?", default="all")
    if name in ("install", "upgrade", "deps", "run", "schedule", "enable", "disable", "uninstall"):
        sub.add_argument("--yes", "-y", dest="yes", action="store_true")
    if name == "schedule":
        sub.add_argument("t", choices=list(JOBS))
        sub.add_argument("cal")
    if name == "firewall":
        sub.add_argument("operation", choices=["status", "rollback"], nargs="?", default="status")
    if name == "netbird":
        sub.add_argument("operation", choices=["status", "networks", "up", "down", "exit", "off", "rollback", "install"],
                         nargs="?", default="status")
    if name == "netcheck":
        sub.add_argument("target", nargs="?")
    if name in ("logs", "blocked"):
        sub.add_argument("--follow", action="store_true")
    if name == "run":
        sub.add_argument("--dry-run", dest="dry", action="store_true")
        flags = sub.add_mutually_exclusive_group()
        for m in ("all", "nuke"):
            flags.add_argument("--" + m, dest="mode", action="store_const", const=m)
        sub.set_defaults(mode="default")


def _main_parser():
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument("--version", action="version", version=VERSION)
    commands = p.add_subparsers(dest="action")
    for name in (
        "menu",
        "dashboard",
        "firewall",
        "netbird",
        "check",
        "install",
        "upgrade",
        "deps",
        "run",
        "restore",
        "schedule",
        "enable",
        "disable",
        "status",
        "health",
        "logs",
        "blocked",
        "uninstall",
        "netcheck",
        "forward",
        "rollback",
    ):
        _main_subparser_arguments(commands.add_parser(name), name)
    return p


def main(argv):
    os.umask(0o027)
    if argv and argv[0].startswith("_"):
        return _main_internal(argv)
    p = _main_parser()
    args = vars(p.parse_args(argv))
    a = args.pop("action")
    if a in (None, "menu"):
        return menu()
    if a == "dashboard":
        screen(OVERVIEW_TITLE)
        return dashboard()
    if a == "netbird":
        return nb_action(args["operation"])
    if a == "netcheck":
        return netcheck(**args)
    if a == "firewall":
        return host_rollback() if args["operation"] == "rollback" else host_report()
    if a == "forward":
        return inspect_fw()
    if a == "rollback":
        root()
        return rollback()
    return execute(a, **args)


def interrupted(signum, frame):
    raise SystemExit(128 + signum)


if __name__ == "__main__":
    for sig in (signal.SIGHUP, signal.SIGTERM):
        signal.signal(sig, interrupted)
    try:
        main(sys.argv[1:])
    except (Back, EOFError, KeyboardInterrupt):
        sys.exit("Đã hủy.")
    except (Error, OSError, ValueError, sp.SubprocessError) as exc:
        sys.exit("Lỗi • " + safe(exc))
