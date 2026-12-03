#!/usr/bin/env python3
"""
BASTION - local security agent harness (Python + GTK3, rule-based, offline)

Six security agents scan THIS computer, triage findings by exploitability,
resolve an owner for each finding (using the onboarding employee registry),
and propose a fix. A fix runs only after you approve the exact command, and
the agent then re-runs to verify it. Every agent step and action is written
to an audit trail.

Run:   python3 bastion.py
"""
import csv, datetime, getpass, glob, grp, hashlib, json, os, pwd, re, shlex, shutil, socket
import stat, subprocess, sys, threading

DIR = os.path.dirname(os.path.abspath(__file__))
STATE = os.path.join(DIR, "state.json")
AUDIT = os.path.join(DIR, "audit.log")
REPORTS = os.path.join(DIR, "reports")
HISTORY = os.path.join(DIR, "history.json")    # one entry per full scan (GUI or background)
FIXLOG = os.path.join(DIR, "fixes.json")       # every applied fix + its undo command
REGISTRY = os.path.expanduser("~/onboarding/employees.csv")     # owner / team source of truth
ME = getpass.getuser()
HOST = socket.gethostname()

SEVERITY = {  # name: (rank, color, posture weight)
    "critical": (4, "#FF3B3B", 25), "high": (3, "#FF8A00", 10),
    "medium": (2, "#FFC400", 4), "low": (1, "#4FC3F7", 1), "info": (0, "#8A8A8A", 0)}


# ═══════════════════════════════ helpers ═══════════════════════════════
def sh(cmd, timeout=15):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           shell=isinstance(cmd, str))
        return r.stdout
    except Exception:
        return ""


def read(path, tail=None):
    try:
        with open(path, errors="replace") as f:
            if tail:
                f.seek(max(0, os.path.getsize(path) - tail))
            return f.read()
    except OSError:
        return None


def q(s):
    return shlex.quote(str(s))


def human_users():
    return {p.pw_name: p for p in pwd.getpwall()
            if 1000 <= p.pw_uid < 60000 and not p.pw_shell.endswith(("nologin", "false"))}


def load_registry():
    reg = {}
    try:
        with open(REGISTRY) as f:
            for r in csv.DictReader(f):
                reg[r.get("username", "")] = r
    except OSError:
        pass
    return reg


def resolve_owner(user):
    """Ownership resolution: user -> (owner, team, manager)"""
    if not user or user in ("root", "system"):
        return "root", "IT / Platform", "-"
    try:
        if pwd.getpwnam(user).pw_uid < 1000:
            return user, "IT / Platform", "-"
    except KeyError:
        pass
    rec = load_registry().get(user)
    if rec:
        return user, rec.get("dept") or "Unassigned", rec.get("manager") or "-"
    return user, "Unassigned (no onboarding record)", "-"


def file_owner(path):
    try:
        return pwd.getpwuid(os.stat(path).st_uid).pw_name
    except (OSError, KeyError):
        return "root"


class Finding:
    def __init__(self, agent, title, severity, asset, evidence="", exploitable=None, exploit_note="",
                 owner="root", fix="", cmd=None, root=False, key=None, ports=None):
        self.agent, self.title, self.severity, self.asset = agent, title, severity, asset
        self.evidence, self.exploitable, self.exploit_note = evidence, exploitable, exploit_note
        self.fix, self.cmd, self.root = fix, cmd, root
        self.ports = ports      # firewall finding only: exposed services the user can choose to keep open
        self.owner, self.team, self.manager = resolve_owner(owner)
        self.id = hashlib.sha1(f"{agent}|{key or title}|{asset}".encode()).hexdigest()[:10]
        self.status = "open"

    @property
    def risk(self):
        base = {4: 90, 3: 70, 2: 45, 1: 20, 0: 5}[SEVERITY[self.severity][0]]
        return min(100, base + (10 if self.exploitable else -10 if self.exploitable is False else 0))


# ═══════════════════════════════ agents ════════════════════════════════
class Agent:
    key = name = desc = ""

    def __init__(self):
        self.status, self.count, self.last = "idle", 0, None

    def run(self, ctx, log):
        raise NotImplementedError


RISKY_PORTS = {21: ("FTP", "critical"), 23: ("Telnet", "critical"), 2375: ("Docker API", "critical"),
               6379: ("Redis", "critical"), 139: ("NetBIOS/SMB", "high"), 445: ("SMB", "high"),
               3306: ("MySQL", "high"), 5432: ("PostgreSQL", "high"), 27017: ("MongoDB", "high"),
               9200: ("Elasticsearch", "high"), 5900: ("VNC", "high"), 3389: ("RDP", "high"),
               53: ("DNS", "medium"), 111: ("rpcbind", "medium"), 8080: ("HTTP-alt", "medium"),
               8443: ("HTTPS-alt", "medium"), 80: ("HTTP", "low"), 22: ("SSH", "low"),
               5353: ("mDNS", "low"), 631: ("CUPS printing", "medium")}
KEEP_OPEN = {22, 53, 80, 443}    # kept reachable by default when the firewall is enabled (SSH, DNS/Pi-hole, web)


def firewall_cmd(ports):
    allow = "".join(f"ufw allow {p['port']}/{p['proto']} && " for p in ports if p["keep"])
    return f"ufw default deny incoming && ufw default allow outgoing && {allow}ufw --force enable"


KNOWN_SUID = {"chrome-sandbox", "VirtualBoxVM", "VBoxHeadless", "VBoxNetAdpCtl", "VBoxNetDHCP", "VBoxNetNAT",
              "VBoxSDL", "VBoxVolInfo", "Xorg.wrap", "snap-confine", "dbus-daemon-launch-helper",
              "polkit-agent-helper-1", "ssh-keysign", "fusermount3", "pppd"}


def firewall_active():
    conf = read("/etc/ufw/ufw.conf") or ""
    return bool(re.search(r"^ENABLED=yes", conf, re.M))


class NetworkAgent(Agent):
    key, name = "network", "Network Exposure"
    desc = "Listening ports, bind addresses and host firewall"

    def run(self, ctx, log):
        out = []
        log("Checking host firewall (ufw)")
        fw = firewall_active()
        ctx["firewall"] = fw
        log(f"Firewall is {'ENABLED' if fw else 'DISABLED'}")
        log("Listing listening sockets (ss -tuln)")
        exposed = {}
        for line in sh(["ss", "-tulnpH"]).splitlines():
            p = line.split()
            if len(p) < 5:
                continue
            proto, local = p[0], p[4]
            host, _, port = local.rpartition(":")
            host = host.strip("[]").split("%")[0]
            if not port.isdigit():
                continue
            port = int(port)
            proc = re.search(r'\(\("([^"]+)",pid=(\d+)', line)
            pname = proc.group(1) if proc else "?"
            powner = "root"
            if proc:
                st = read(f"/proc/{proc.group(2)}/status") or ""
                m = re.search(r"^Uid:\s+(\d+)", st, re.M)
                if m:
                    try:
                        powner = pwd.getpwuid(int(m.group(1))).pw_name
                    except KeyError:
                        pass
            public = host in ("0.0.0.0", "*", "::", "")
            if public:
                exposed.setdefault((port, proto), {"addrs": set(), "proc": pname, "owner": powner})
                exposed[(port, proto)]["addrs"].add(host or "*")
        ctx["exposed_ports"] = {pt for pt, _ in exposed}
        log(f"{len(exposed)} port(s) reachable from the network")
        if not fw:
            ports = []
            for (port, proto), info in sorted(exposed.items()):
                if port >= 32768 and port not in RISKY_PORTS:
                    continue                    # ephemeral client sockets, not services
                ports.append({"port": port, "proto": proto, "svc": RISKY_PORTS.get(port, ("unknown service",))[0],
                              "proc": info["proc"], "keep": port in KEEP_OPEN})
            out.append(Finding(
                self.name, "Host firewall is disabled", "high", "ufw",
                evidence=f"/etc/ufw/ufw.conf: ENABLED=no\n{len(exposed)} service(s) listen on all interfaces.",
                exploitable=bool(exposed), exploit_note="Every listening service is reachable from the network.",
                fix="Enable ufw with default-deny incoming. Services you rely on (SSH, DNS / Pi-hole, web) stay "
                    "reachable – you choose which ones in the next step.",
                cmd=firewall_cmd(ports), root=True, ports=ports))
        for (port, proto), info in sorted(exposed.items()):
            svc, sev = RISKY_PORTS.get(port, ("unknown service", "medium" if port < 1024 else "low"))
            if fw and sev in ("medium", "low"):
                sev = "low"
            ex = None if fw else True
            note = ("Firewall is active – check whether a rule allows this port." if fw else
                    "Listening on all interfaces and no host firewall: reachable from the LAN.")
            out.append(Finding(
                self.name, f"{svc} exposed on {proto.upper()} {port}", sev, f"{proto}/{port}",
                evidence=f"Bind: {', '.join(sorted(info['addrs']))}:{port}\nProcess: {info['proc']}",
                exploitable=ex, exploit_note=note, owner=info["owner"],
                fix=f"If {svc} does not need to be reachable from other machines, block it at the firewall "
                    f"or bind the service to 127.0.0.1.",
                cmd=f"ufw deny {port}/{proto}", root=True, key=f"port{port}{proto}"))
        return out


class PatchAgent(Agent):
    key, name = "patch", "Patch & Posture"
    desc = "Pending security updates, reboot, disk headroom"

    def run(self, ctx, log):
        out = []
        log("Reading pending updates (apt list --upgradable)")
        sec, other = [], []
        for line in sh(["apt", "list", "--upgradable"], timeout=40).splitlines():
            if "/" not in line or "upgradable" not in line:
                continue
            pkg, rest = line.split("/", 1)
            (sec if "-security" in rest.split()[0] else other).append(pkg)
        log(f"{len(sec)} security update(s), {len(other)} other update(s)")
        stamp = "/var/lib/apt/periodic/update-success-stamp"
        mtime = os.path.getmtime(stamp) if os.path.exists(stamp) else os.path.getmtime("/var/lib/apt/lists")
        age = (datetime.datetime.now() - datetime.datetime.fromtimestamp(mtime)).days
        if sec:
            out.append(Finding(
                self.name, f"{len(sec)} security update(s) not installed",
                "high" if len(sec) < 20 else "critical", "apt",
                evidence="\n".join(sec[:40]) + ("\n…" if len(sec) > 40 else ""), exploitable=None,
                exploit_note="Published CVEs are fixed in these versions; exploits are often public.",
                fix="Install the pending security updates.",
                cmd="apt-get update && apt-get install -y --only-upgrade " + " ".join(q(p) for p in sec),
                root=True))
        if other:
            out.append(Finding(self.name, f"{len(other)} non-security update(s) pending", "low", "apt",
                               evidence="\n".join(other[:40]) + ("\n…" if len(other) > 40 else ""),
                               fix="Apply regular updates during a maintenance window.",
                               cmd="apt-get update && apt-get upgrade -y", root=True))
        if age > 7:
            out.append(Finding(self.name, f"Package index is {age} days old", "medium", "apt",
                               evidence=f"Last successful 'apt update': {age} days ago",
                               exploit_note="New security fixes are invisible until the index refreshes.",
                               fix="Refresh the package index (enable unattended-upgrades for automation).",
                               cmd="apt-get update", root=True))
        if os.path.exists("/var/run/reboot-required"):
            pk = read("/var/run/reboot-required.pkgs") or ""
            out.append(Finding(self.name, "Reboot required to activate updates", "medium", "kernel",
                               evidence=pk.strip() or "/var/run/reboot-required exists",
                               fix="Reboot during a maintenance window so patched kernel/libraries load."))
        log("Checking disk headroom on /")
        du = shutil.disk_usage("/")
        free_gb = du.free / 1e9
        if free_gb < 2:
            out.append(Finding(
                self.name, f"Root filesystem almost full ({free_gb:.1f} GB free)",
                "critical" if free_gb < 0.5 else "high", "/",
                evidence=f"{du.used / 1e9:.1f} GB used of {du.total / 1e9:.1f} GB",
                exploit_note="Updates and security logging fail when the disk is full – attacks go unrecorded.",
                fix="Clean the apt cache and old journal logs, then review large files (du -xh / | sort -h).",
                cmd="apt-get clean && journalctl --vacuum-size=100M", root=True))
        return out


class SSHAgent(Agent):
    key, name = "ssh", "SSH Hardening"
    desc = "sshd configuration against hardening baseline"
    CHECKS = [  # option, default, bad(value)->bool, severity, title, safe value
        ("permitrootlogin", "prohibit-password", lambda v: v == "yes", "high", "Root can log in with a password", "no"),
        ("permitemptypasswords", "no", lambda v: v == "yes", "critical", "Empty passwords are accepted", "no"),
        ("passwordauthentication", "yes", lambda v: v == "yes", "medium",
         "Password authentication enabled (brute-force target)", "no"),
        ("x11forwarding", "no", lambda v: v == "yes", "low", "X11 forwarding enabled", "no"),
        ("maxauthtries", "6", lambda v: v.isdigit() and int(v) > 4, "low", "Too many auth attempts per connection", "3"),
    ]

    def run(self, ctx, log):
        log("Checking whether sshd is running")
        active = "active" in (sh(["systemctl", "is-active", "ssh"]) + sh(["systemctl", "is-active", "ssh.socket"]))
        if not active:
            log("sshd is not running – nothing to harden")
            return []
        files = sorted(glob.glob("/etc/ssh/sshd_config.d/*.conf")) + ["/etc/ssh/sshd_config"]
        cfg, unreadable = {}, []
        for f in files:
            txt = read(f)
            if txt is None:
                unreadable.append(f); continue
            log(f"Parsing {f}")
            for line in txt.splitlines():
                m = re.match(r"\s*(\w+)\s+(.+?)\s*$", line)
                if m and not line.strip().startswith("#"):
                    cfg.setdefault(m.group(1).lower(), (m.group(2).strip().lower(), f))   # first value wins
        exposed = 22 in ctx.get("exposed_ports", {22})
        out = []
        for opt, default, bad, sev, title, safe in self.CHECKS:
            val, src = cfg.get(opt, (default, "built-in default"))
            if not bad(val):
                continue
            extra = ("\n⚠ Make sure your SSH key works before disabling passwords, or you can be locked out."
                     if opt == "passwordauthentication" else "")
            canon = {"permitrootlogin": "PermitRootLogin", "permitemptypasswords": "PermitEmptyPasswords",
                     "passwordauthentication": "PasswordAuthentication", "x11forwarding": "X11Forwarding",
                     "maxauthtries": "MaxAuthTries"}[opt]
            out.append(Finding(
                self.name, title, sev, "sshd",
                evidence=f"{canon} {val}   (from {src})" + (f"\nUnreadable: {', '.join(unreadable)}" if unreadable else ""),
                exploitable=exposed, exploit_note="sshd is reachable from the network." if exposed else "sshd is local only.",
                fix=f"Set '{canon} {safe}' in a hardening drop-in and reload sshd.{extra}",
                cmd=(f"printf '%s\\n' {q(canon + ' ' + safe)} >> /etc/ssh/sshd_config.d/00-bastion.conf"
                     f" && sshd -t && systemctl reload ssh"), root=True, key=opt))
        log(f"{len(out)} hardening gap(s)")
        return out


class IdentityAgent(Agent):
    key, name = "identity", "Identity & Access"
    desc = "Admins, privilege drift, orphaned and unowned accounts"

    def run(self, ctx, log):
        out, reg, humans = [], load_registry(), human_users()
        log(f"{len(humans)} human account(s); {len(reg)} onboarding record(s) in registry")
        for p in pwd.getpwall():
            if p.pw_uid == 0 and p.pw_name != "root":
                out.append(Finding(self.name, f"Second UID-0 account: {p.pw_name}", "critical", p.pw_name,
                                   evidence=f"/etc/passwd: {p.pw_name} uid=0", exploitable=True,
                                   exploit_note="Classic backdoor: full root under another name.",
                                   fix="Investigate immediately; remove or change the UID.", owner="root"))
        log("Checking sudo / admin group membership against onboarding records")
        admins = set()
        for g in ("sudo", "admin", "wheel"):
            try:
                admins |= set(grp.getgrnam(g).gr_mem)
            except KeyError:
                pass
        for u in sorted(admins):
            rec = reg.get(u)
            if rec and "admins" not in (rec.get("groups") or "").split(","):
                out.append(Finding(self.name, f"Privilege drift: {u} has sudo", "high", u,
                                   evidence=f"{u} is in the sudo group, but the onboarding record grants: {rec.get('groups')}",
                                   exploitable=True, exploit_note="Any compromise of this account is full root.",
                                   fix="Remove sudo unless it was approved.", cmd=f"gpasswd -d {q(u)} sudo",
                                   root=True, owner=u))
            elif not rec and u != ME:
                out.append(Finding(self.name, f"Administrator with no owner on record: {u}", "medium", u,
                                   evidence=f"{u} is in the sudo group and has no onboarding record.",
                                   exploitable=True, exploit_note="Unowned admin accounts are rarely monitored.",
                                   fix="Confirm who owns this account; remove sudo if not needed.",
                                   cmd=f"gpasswd -d {q(u)} sudo", root=True, owner=u))
        try:
            for u in grp.getgrnam("docker").gr_mem:
                out.append(Finding(self.name, f"{u} is in the docker group (root-equivalent)", "medium", u,
                                   evidence="Members of 'docker' can mount / into a container as root.",
                                   exploitable=True, fix="Remove from docker unless required (or use rootless Docker).",
                                   cmd=f"gpasswd -d {q(u)} docker", root=True, owner=u))
        except KeyError:
            pass
        log("Looking for expired contractor / intern accounts")
        today = datetime.date.today()
        for u, rec in reg.items():
            try:
                end = datetime.date.fromisoformat(rec.get("end") or "")
            except ValueError:
                continue
            if end < today and u in humans:
                out.append(Finding(self.name, f"Contract ended but account still exists: {u}", "high", u,
                                   evidence=f"Contract end {end} ({(today - end).days} days ago)",
                                   exploitable=True, exploit_note="Orphaned accounts are a common initial-access path.",
                                   fix="Lock and expire the account.", cmd=f"usermod -L -e 1 {q(u)}", root=True, owner=u))
        unowned = sorted(u for u in humans if u not in reg and u != ME)
        if unowned:
            out.append(Finding(self.name, f"{len(unowned)} account(s) with no owner on record", "medium", "accounts",
                               evidence="\n".join(f"{u}  ({humans[u].pw_gecos.split(',')[0] or '-'})" for u in unowned),
                               exploit_note="Nobody is accountable for reviewing or removing these accounts.",
                               fix="Register each account through the onboarding form, or lock unused ones "
                                   "(usermod -L <user>).", owner="system", key="unowned"))
        log("Checking home directory permissions")
        for u, p in humans.items():
            try:
                mode = os.stat(p.pw_dir).st_mode
            except OSError:
                continue
            if mode & 0o007:
                out.append(Finding(self.name, f"Home directory of {u} is accessible to all users", "medium", p.pw_dir,
                                   evidence=f"{p.pw_dir} mode {stat.filemode(mode)}",
                                   exploitable=len(humans) > 1, exploit_note="Other local users can browse these files.",
                                   fix="Restrict to owner and group.", cmd=f"chmod 750 {q(p.pw_dir)}",
                                   root=u != ME, owner=u))
        return out


SECRET_NAME = re.compile(r"(pass(wd|word)?|secret|token|cred|cookie|hash|apikey|api_key|\.env$|id_rsa|"
                         r"id_ed25519$|id_ecdsa$|\.pem$|\.key$|\.kdbx$|\.p12$|\.pfx$|shadow)", re.I)
SKIP_DIRS = {".cache", "snap", "node_modules", ".git", ".local", ".mozilla", ".config", "__pycache__", ".npm",
             ".cargo", ".rustup", ".vscode"}


class SecretsAgent(Agent):
    key, name = "secrets", "Secrets & Permissions"
    desc = "Credential files, SSH keys, sensitive system files"

    def run(self, ctx, log):
        out = []
        for path, want in (("/etc/shadow", 0o640), ("/etc/gshadow", 0o640), ("/etc/passwd", 0o644)):
            try:
                mode = os.stat(path).st_mode & 0o777
            except OSError:
                continue
            if mode & ~want & 0o777:
                out.append(Finding(self.name, f"{path} has unsafe permissions", "critical", path,
                                   evidence=f"mode {oct(mode)} (expected {oct(want)})", exploitable=True,
                                   fix="Restore the standard permissions.", cmd=f"chmod {oct(want)[2:]} {path}", root=True))
        for u, p in human_users().items():
            home = p.pw_dir
            if not os.access(home, os.R_OK | os.X_OK):
                continue
            log(f"Scanning {home} for credential files (names and permissions only, contents are not read)")
            ssh_dir = os.path.join(home, ".ssh")
            if os.path.isdir(ssh_dir) and os.stat(ssh_dir).st_mode & 0o077:
                out.append(Finding(self.name, f"~/.ssh of {u} is not private", "high", ssh_dir,
                                   evidence=f"mode {stat.filemode(os.stat(ssh_dir).st_mode)}", exploitable=True,
                                   fix="Restrict to owner.", cmd=f"chmod 700 {q(ssh_dir)}", root=u != ME, owner=u))
            base_depth = home.rstrip("/").count("/")
            for root, dirs, files in os.walk(home):
                dirs[:] = [d for d in dirs if d not in SKIP_DIRS and not d.startswith(".") or d == ".ssh"]
                if root.count("/") - base_depth >= 3:
                    dirs[:] = []
                for fn in files:
                    if not SECRET_NAME.search(fn) or fn.endswith(".pub") or fn in ("known_hosts", "known_hosts.old"):
                        continue
                    fp = os.path.join(root, fn)
                    try:
                        st = os.lstat(fp)
                    except OSError:
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    mode = st.st_mode & 0o777
                    owner = file_owner(fp)
                    if mode & 0o004:
                        sev, ex, note = "high", True, "Any local user can read this file."
                    elif mode & 0o040:
                        sev, ex, note = "medium", None, "Members of the file's group can read it."
                    else:
                        sev, ex, note = "low", False, "Owner-only, but the secret is stored in plaintext on disk."
                    out.append(Finding(self.name, f"Possible credential file: {fn}", sev, fp,
                                       evidence=f"{stat.filemode(st.st_mode)}  owner={owner}  size={st.st_size} B",
                                       exploitable=ex, exploit_note=note,
                                       fix="Restrict to owner-only; move real secrets to a password manager or vault.",
                                       cmd=None if sev == "low" else f"chmod 600 {q(fp)}",
                                       root=owner != ME, owner=owner))
        log(f"{len(out)} secret/permission issue(s)")
        return out


class ThreatHuntAgent(Agent):
    key, name = "hunt", "Threat Hunter"
    desc = "Brute-force, rogue accounts, suspicious processes, persistence"

    def run(self, ctx, log):
        out, reg = [], load_registry()
        log("Reading /var/log/auth.log (last 5 MB)")
        auth = read("/var/log/auth.log", tail=5_000_000)
        if auth is None:
            log("auth.log not readable (needs the 'adm' group) – skipping log hunting")
        else:
            fails = {}
            for m in re.finditer(r"Failed password for (?:invalid user )?(\S+) from (\S+)", auth):
                fails.setdefault(m.group(2), []).append(m.group(1))
            for ip, users in sorted(fails.items(), key=lambda kv: -len(kv[1])):
                if len(users) >= 10:
                    out.append(Finding(self.name, f"SSH brute-force from {ip}", "high", ip,
                                       evidence=f"{len(users)} failed logins; users tried: {', '.join(sorted(set(users))[:10])}",
                                       exploitable=True, exploit_note="Active password guessing against this host.",
                                       fix="Block the source and disable SSH password authentication.",
                                       cmd=f"ufw insert 1 deny from {q(ip)}", root=True, key=f"bf{ip}"))
            for m in re.finditer(r"Accepted password for root from (\S+)", auth):
                out.append(Finding(self.name, f"Root logged in with a password from {m.group(1)}", "high", "root",
                                   evidence=m.group(0), exploitable=True, fix="Disable root SSH login (see SSH Hardening).",
                                   key=f"rootpw{m.group(1)}"))
            created = {}
            for m in re.finditer(r"^.*new user: name=([\w.-]+).*$", auth, re.M):
                created[m.group(1)] = m.group(0)
            existing = {p.pw_name for p in pwd.getpwall()}
            for u, line in created.items():
                if u in reg:
                    continue
                alive = u in existing
                out.append(Finding(self.name, f"Account created outside onboarding: {u}" +
                                   ("" if alive else " (since deleted)"), "medium" if alive else "info", u,
                                   evidence=line[:220], exploit_note="Accounts created by hand bypass approval."
                                   if alive else "The account no longer exists.",
                                   fix="Verify the account with its owner and register it in the onboarding form."
                                   if alive else "No action needed – kept for the audit trail.",
                                   owner=u if alive else "system", key=f"newuser{u}"))
        log("Inspecting running processes for binaries in temp locations")
        for pid in filter(str.isdigit, os.listdir("/proc")):
            try:
                exe = os.readlink(f"/proc/{pid}/exe")
            except OSError:
                continue
            if exe.startswith(("/tmp/", "/var/tmp/", "/dev/shm/")) or exe.endswith(" (deleted)"):
                cmdline = (read(f"/proc/{pid}/cmdline") or "").replace("\0", " ").strip()
                st = read(f"/proc/{pid}/status") or ""
                uid = re.search(r"^Uid:\s+(\d+)", st, re.M)
                owner = pwd.getpwuid(int(uid.group(1))).pw_name if uid else "root"
                tmp = not exe.endswith(" (deleted)")
                out.append(Finding(self.name, f"Process running from {'a temp directory' if tmp else 'a deleted binary'}",
                                   "critical" if tmp else "medium", f"pid {pid}",
                                   evidence=f"exe: {exe}\ncmd: {cmdline[:200]}", exploitable=tmp,
                                   exploit_note="Malware commonly runs from /tmp or deletes itself after start."
                                   if tmp else "Often benign after a package upgrade – restart the program.",
                                   fix="Investigate the process before killing it (ls -l /proc/PID/; lsof -p PID).",
                                   owner=owner, key=f"proc{exe}"))
        log("Reviewing cron jobs for download-and-execute patterns")
        sources = {"/etc/crontab": read("/etc/crontab") or ""}
        for f in glob.glob("/etc/cron.d/*"):
            sources[f] = read(f) or ""
        sources[f"crontab -l ({ME})"] = sh(["crontab", "-l"])
        bad = re.compile(r"((curl|wget)[^|#]*\|\s*(ba)?sh|/tmp/|/dev/shm/|base64\s+-d)")
        for src, txt in sources.items():
            for line in txt.splitlines():
                if line.strip().startswith("#") or not bad.search(line):
                    continue
                out.append(Finding(self.name, "Suspicious scheduled task", "high", src, evidence=line.strip()[:250],
                                   exploitable=True, exploit_note="Download-and-execute / temp-path cron is a persistence technique.",
                                   fix="Review the job; remove it if it is not yours.",
                                   owner=file_owner(src) if src.startswith("/") else ME, key=f"cron{line}"))
        log("Searching for SUID binaries in unusual locations")
        res = sh("find /usr/local /opt /home /tmp /var/tmp -xdev -perm -4000 -type f 2>/dev/null", timeout=25)
        for f in res.split():
            if os.path.basename(f) in KNOWN_SUID:
                continue
            out.append(Finding(self.name, f"SUID binary in unusual location: {os.path.basename(f)}", "high", f,
                               evidence=f"{f} runs with its owner's privileges ({file_owner(f)})", exploitable=True,
                               fix="Remove the SUID bit unless it is required.", cmd=f"chmod u-s {q(f)}", root=True,
                               owner=file_owner(f)))
        log(f"{len(out)} hunting lead(s)")
        return out


AGENTS = [NetworkAgent(), PatchAgent(), SSHAgent(), IdentityAgent(), SecretsAgent(), ThreatHuntAgent()]


# ═══════════════════════════ state & audit ═════════════════════════════
def load_state():
    try:
        with open(STATE) as f:
            return json.load(f)
    except (OSError, ValueError):
        return {}


def save_state(st):
    with open(STATE, "w") as f:
        json.dump(st, f, indent=1)


def audit(event, **kw):
    rec = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "user": ME, "event": event, **kw}
    with open(AUDIT, "a") as f:
        f.write(json.dumps(rec) + "\n")


def posture(open_findings):
    """100 = clean; each finding pulls the score down with diminishing effect."""
    return round(100 / (1 + sum(SEVERITY[f.severity][2] for f in open_findings) / 50))


def load_json(path, default):
    try:
        with open(path) as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def save_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w") as f:
        json.dump(data, f, indent=1)
    os.replace(tmp, path)


def derive_undo(cmd):
    """Inverse of a fix command, captured right before the fix runs. None = cannot be undone."""
    rules = [
        (r"ufw default deny incoming && .*ufw --force enable", lambda m: "ufw --force disable"),
        (r"ufw deny (\S+)", lambda m: f"ufw delete deny {m[1]}"),
        (r"ufw insert 1 deny from (\S+)", lambda m: f"ufw delete deny from {m[1]}"),
        (r"gpasswd -d (\S+) (\S+)", lambda m: f"gpasswd -a {m[1]} {m[2]}"),
        (r"usermod -L -e 1 (\S+)", lambda m: f"usermod -U -e '' {m[1]}"),
        (r"chmod u-s (.+)", lambda m: f"chmod u+s {m[1]}"),
    ]
    for pat, fn in rules:
        m = re.fullmatch(pat, cmd)
        if m:
            return fn(m)
    m = re.fullmatch(r"chmod [0-7]+ (.+)", cmd)
    if m:                                     # remember the exact previous mode
        path = shlex.split(m[1])[0]
        try:
            return f"chmod {stat.S_IMODE(os.stat(path).st_mode):o} {q(path)}"
        except OSError:
            return None
    m = re.fullmatch(r"printf '%s\\n' (.+?) >> (\S+) && sshd -t && systemctl reload ssh", cmd)
    if m:
        line = shlex.split(m[1])[0]
        if re.fullmatch(r"[\w ]+", line):
            return f"sed -i '/^{line}$/d' {m[2]} && sshd -t && systemctl reload ssh"
    return None


def run_cmd(cmd, root):
    argv = ["pkexec", "bash", "-c", cmd] if root and os.geteuid() != 0 else ["bash", "-c", cmd]
    return subprocess.run(argv, capture_output=True, text=True)


def record_scan(open_findings, source):
    """Append a scan to the history. Returns (entry, new high/critical findings since the last scan)."""
    hist = load_json(HISTORY, [])
    prev = set(hist[-1]["ids"]) if hist else None
    new = [] if prev is None else [f for f in open_findings
                                   if f.id not in prev and f.severity in ("critical", "high")]
    entry = {"ts": datetime.datetime.now().isoformat(timespec="seconds"), "source": source,
             "score": posture(open_findings),
             "counts": {s: sum(1 for f in open_findings if f.severity == s) for s in SEVERITY},
             "ids": sorted(f.id for f in open_findings), "new": [f"[{f.severity}] {f.title}" for f in new]}
    save_json(HISTORY, (hist + [entry])[-1000:])
    return entry, new


def headless_scan():
    """--scan: run every agent without a GUI (systemd timer) and notify about new serious findings."""
    ctx, results = {}, []
    for a in AGENTS:
        try:
            results += a.run(ctx, lambda m: None)
        except Exception as e:  # one broken agent must not stop the others
            audit("agent_error", agent=a.key, error=str(e))
    accepted = {k for k, v in load_state().items() if v == "accepted"}
    open_f = [f for f in results if f.id not in accepted]
    entry, new = record_scan(open_f, "background")
    audit("background_scan", score=entry["score"], open=len(open_f), new=len(new))
    print(f"posture {entry['score']}/100, {len(open_f)} open finding(s), {len(new)} new high/critical")
    if new:
        body = "\n".join(f"• [{f.severity.upper()}] {f.title}" for f in new[:5])
        body += f"\n…and {len(new) - 5} more" if len(new) > 5 else ""
        subprocess.run(["notify-send", "-a", "Bastion", "-i", "security-low",
                        "-u", "critical" if any(f.severity == "critical" for f in new) else "normal",
                        f"Bastion: {len(new)} new security finding(s)", body + "\nOpen Bastion to review."])


UNIT_DIR = os.path.expanduser("~/.config/systemd/user")
TIMER = "bastion-scan.timer"


def timer_enabled():
    return sh(["systemctl", "--user", "is-enabled", TIMER]).strip() == "enabled"


def set_timer(on):
    """Hourly background scan as a systemd *user* timer (no root needed)."""
    if on:
        os.makedirs(UNIT_DIR, exist_ok=True)
        with open(os.path.join(UNIT_DIR, "bastion-scan.service"), "w") as f:
            f.write(f"[Unit]\nDescription=Bastion background security scan\n\n[Service]\nType=oneshot\n"
                    f"Nice=10\nExecStart={sys.executable} {os.path.abspath(__file__)} --scan\n")
        with open(os.path.join(UNIT_DIR, TIMER), "w") as f:
            f.write("[Unit]\nDescription=Run Bastion every hour\n\n[Timer]\nOnBootSec=5min\n"
                    "OnUnitActiveSec=1h\nRandomizedDelaySec=2min\nPersistent=true\n\n"
                    "[Install]\nWantedBy=timers.target\n")
        subprocess.run(["systemctl", "--user", "daemon-reload"])
        subprocess.run(["systemctl", "--user", "enable", "--now", TIMER], capture_output=True)
    else:
        subprocess.run(["systemctl", "--user", "disable", "--now", TIMER], capture_output=True)
    audit("background_scans", enabled=on)
    return timer_enabled()


if __name__ == "__main__" and len(sys.argv) > 1:      # CLI mode – no GUI imports needed
    if sys.argv[1] == "--scan":
        headless_scan()
    elif sys.argv[1] in ("--enable-timer", "--disable-timer"):
        print("background scans:", "on" if set_timer(sys.argv[1] == "--enable-timer") else "off")
    else:
        print("usage: bastion.py [--scan | --enable-timer | --disable-timer]")
    sys.exit(0)


# ═════════════════════════════════ GUI ═════════════════════════════════
import gi  # noqa: E402
gi.require_version("Gtk", "3.0")
gi.require_version("GdkPixbuf", "2.0")
from gi.repository import Gtk, Gdk, GdkPixbuf, GLib, Pango  # noqa: E402

G = "#76B900"
CSS = f"""
window, .background, dialog {{ background-color: #0B0B0B; color: #EDEDED; }}
headerbar {{ background: #000; border: none; border-bottom: 3px solid {G}; box-shadow: none; min-height: 46px; }}
headerbar .title {{ color: #fff; font-weight: 900; letter-spacing: 3px; }}
headerbar .subtitle {{ color: {G}; }}
.sidebar {{ background: #0F0F0F; border-right: 1px solid #222; }}
.side-head {{ color: {G}; font-weight: 800; letter-spacing: 2px; font-size: 11px; }}
.agent-card {{ background: #141414; border: 1px solid #242424; border-left: 3px solid #333; padding: 10px; }}
.agent-card.running {{ border-left-color: #FFC400; }}
.agent-card.done {{ border-left-color: {G}; }}
.agent-name {{ font-weight: 800; color: #fff; }}
.muted {{ color: #8A8A8A; font-size: 11px; }}
.stat {{ background: #121212; border: 1px solid #222; border-top: 3px solid {G}; padding: 10px 16px; }}
.stat-num {{ font-size: 26px; font-weight: 900; color: #fff; }}
.stat-lbl {{ color: #8A8A8A; font-size: 10px; letter-spacing: 2px; font-weight: bold; }}
.detail {{ background: #101010; border-top: 1px solid #222; }}
.d-title {{ font-size: 17px; font-weight: 800; color: #fff; }}
.d-key {{ color: {G}; font-weight: bold; font-size: 11px; letter-spacing: 1px; }}
.mono {{ font-family: monospace; font-size: 11px; background: #161616; padding: 8px; color: #D6D6D6; }}
entry, combobox button {{ background: #161616; color: #fff; border: 1px solid #333; box-shadow: none; }}
entry:focus {{ border-color: {G}; }}
button {{ background: #1C1C1C; color: #EDEDED; border: 1px solid #333; box-shadow: none; }}
button:hover {{ border-color: {G}; background: #262626; }}
button.suggested-action {{ background: {G}; color: #000; font-weight: 800; border: none; }}
button.suggested-action:hover {{ background: #8BD400; }}
button.destructive-action {{ background: #2A1010; color: #FF8080; border-color: #552020; }}
treeview.view {{ background: #0F0F0F; color: #E6E6E6; }}
treeview.view:selected {{ background: #1F2D00; color: #fff; }}
treeview.view header button {{ background: #000; color: {G}; font-weight: bold; border-color: #222; }}
notebook > header {{ background: #000; border-bottom: 1px solid #222; }}
notebook > header tab {{ color: #9A9A9A; font-weight: bold; padding: 6px 16px; }}
notebook > header tab:checked {{ color: {G}; box-shadow: inset 0 -3px {G}; }}
textview, textview text {{ background: #0D0D0D; color: #BDBDBD; font-family: monospace; font-size: 11px; }}
checkbutton check:checked {{ background: {G}; border-color: {G}; }}
progressbar progress {{ background: {G}; }}
progressbar trough {{ background: #222; min-height: 4px; }}
menu, menuitem {{ background: #141414; color: #EDEDED; }}
menuitem:hover {{ background: {G}; color: #000; }}
""".encode()


def display_cmd(f):
    """Command as the user would type it (sudo must cover every chained step)."""
    if not f.root:
        return f.cmd
    return f"sudo bash -c {q(f.cmd)}" if any(t in f.cmd for t in ("&&", "|", ">", ";")) else f"sudo {f.cmd}"


def history_svg(hist, w=900, h=220):
    """Posture line chart as SVG (rendered via GdkPixbuf, so no cairo bindings are needed)."""
    l, r, t, b = 40, 16, 14, 28
    n = len(hist)
    xs = [l + (w - l - r) * (i / (n - 1) if n > 1 else 0.5) for i in range(n)]
    ys = [t + (h - t - b) * (1 - e["score"] / 100) for e in hist]
    grid = "".join(f'<line x1="{l}" x2="{w - r}" y1="{t + (h - t - b) * (1 - v / 100)}" y2="{t + (h - t - b) * (1 - v / 100)}" '
                   f'stroke="#222"/><text x="{l - 8}" y="{t + (h - t - b) * (1 - v / 100) + 4}" fill="#5A5A5A" '
                   f'font-size="11" text-anchor="end" font-family="monospace">{v}</text>' for v in (0, 25, 50, 75, 100))
    pts = " ".join(f"{x:.1f},{y:.1f}" for x, y in zip(xs, ys))
    area = f'<polygon points="{xs[0]:.1f},{h - b} {pts} {xs[-1]:.1f},{h - b}" fill="{G}" fill-opacity="0.12"/>'
    dots = "".join(f'<circle cx="{x:.1f}" cy="{y:.1f}" r="3.5" fill="{"#FF8A00" if e.get("new") else G}"/>'
                   for x, y, e in zip(xs, ys, hist))
    anchor = lambda i: "start" if i == 0 and n > 1 else "end" if i == n - 1 and n > 1 else "middle"
    labels = "".join(f'<text x="{xs[i]:.1f}" y="{h - 8}" fill="#5A5A5A" font-size="10" text-anchor="{anchor(i)}" '
                     f'font-family="monospace">{hist[i]["ts"][5:16].replace("T", " ")}</text>'
                     for i in sorted({0, n - 1, n // 2}))
    return (f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" height="{h}">'
            f'<rect width="{w}" height="{h}" fill="#0E0E0E"/>{grid}{area}'
            f'<polyline points="{pts}" fill="none" stroke="{G}" stroke-width="2.5"/>{dots}{labels}</svg>')


def pill(sev):
    c = SEVERITY[sev][1]
    return f"<span background='{c}' foreground='#000'><b> {sev.upper()} </b></span>"


class Bastion(Gtk.Window):
    COLS = ["id", "sev", "rank", "risk", "title", "agent", "asset", "owner", "status"]

    def __init__(self):
        super().__init__(title="Bastion")
        self.set_default_size(1360, 860)
        self.set_position(Gtk.WindowPosition.CENTER)
        self.findings, self.state, self.busy, self.cur_id = {}, load_state(), False, None
        os.makedirs(REPORTS, exist_ok=True)

        hb = Gtk.HeaderBar(show_close_button=True, title="BASTION",
                           subtitle=f"Security agent harness  ·  {HOST}  ·  rule-based / offline")
        self.run_all_btn = Gtk.Button(label="▶  RUN ALL AGENTS")
        self.run_all_btn.get_style_context().add_class("suggested-action")
        self.run_all_btn.connect("clicked", lambda *_: self.run_agents(AGENTS))
        hb.pack_start(self.run_all_btn)
        rep = Gtk.Button(label="Export report")
        rep.connect("clicked", self.export_report)
        hb.pack_end(rep)
        hist = Gtk.Button(label="Fix history")
        hist.connect("clicked", self.show_fix_history)
        hb.pack_end(hist)
        self.set_titlebar(hb)

        root = Gtk.Box()
        self.add(root)
        root.pack_start(self.build_sidebar(), False, False, 0)
        main = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        root.pack_start(main, True, True, 0)
        main.pack_start(self.build_stats(), False, False, 0)
        self.nb = Gtk.Notebook()
        main.pack_start(self.nb, True, True, 0)
        self.nb.append_page(self.build_findings(), Gtk.Label(label="FINDINGS"))
        self.nb.append_page(self.build_activity(), Gtk.Label(label="ACTIVITY TRACE"))
        self.nb.append_page(self.build_history(), Gtk.Label(label="HISTORY"))
        self.nb.connect("switch-page", lambda _n, _p, i: i == 2 and self.refresh_history())
        self.connect("destroy", Gtk.main_quit)
        self.update_stats()
        self.trace("system", f"Bastion ready on {HOST} as {ME}. Owner registry: {REGISTRY}")

    # ─────────── layout ───────────
    def build_sidebar(self):
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=14)
        wrap = Gtk.Box(); wrap.get_style_context().add_class("sidebar"); wrap.set_size_request(300, -1)
        wrap.pack_start(box, True, True, 0)
        h = Gtk.Label(label="AGENTS", xalign=0); h.get_style_context().add_class("side-head")
        box.pack_start(h, False, False, 2)
        self.cards = {}
        for a in AGENTS:
            card = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=3)
            card.get_style_context().add_class("agent-card")
            top = Gtk.Box(spacing=6)
            n = Gtk.Label(label=a.name, xalign=0); n.get_style_context().add_class("agent-name")
            top.pack_start(n, True, True, 0)
            btn = Gtk.Button(label="Run"); btn.connect("clicked", lambda _b, a=a: self.run_agents([a]))
            top.pack_end(btn, False, False, 0)
            card.pack_start(top, False, False, 0)
            d = Gtk.Label(label=a.desc, xalign=0, wrap=True, max_width_chars=30)
            d.get_style_context().add_class("muted")
            card.pack_start(d, False, False, 0)
            st = Gtk.Label(label="idle", xalign=0); st.get_style_context().add_class("muted")
            card.pack_start(st, False, False, 0)
            box.pack_start(card, False, False, 0)
            self.cards[a.key] = (card, st, btn)
        self.progress = Gtk.ProgressBar()
        box.pack_end(self.progress, False, False, 0)
        bg = Gtk.Box(spacing=8)
        bl = Gtk.Label(xalign=0, wrap=True)
        bl.set_markup("<b>Background scan</b>\n<small>Every hour, even when closed.\nAlerts on new HIGH/CRITICAL.</small>")
        bg.pack_start(bl, True, True, 0)
        self.bg_switch = Gtk.Switch(valign=Gtk.Align.CENTER, active=timer_enabled())
        self.bg_switch.connect("state-set", self.on_bg_toggle)
        bg.pack_end(self.bg_switch, False, False, 0)
        box.pack_end(bg, False, False, 8)
        tip = Gtk.Label(xalign=0, wrap=True, max_width_chars=34)
        tip.set_markup("<small>Agents only <b>read</b> the system. Fixes run only after you approve the exact "
                       "command, then the agent re-runs to verify.</small>")
        tip.get_style_context().add_class("muted")
        box.pack_end(tip, False, False, 6)
        return wrap

    def build_stats(self):
        row = Gtk.Box(spacing=10, margin=14, homogeneous=True)
        self.stat = {}
        for key, lbl in (("score", "POSTURE SCORE"), ("critical", "CRITICAL"), ("high", "HIGH"),
                         ("medium", "MEDIUM"), ("exploitable", "EXPLOITABLE"), ("fixed", "FIXED")):
            b = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            b.get_style_context().add_class("stat")
            num = Gtk.Label(label="–", xalign=0); num.get_style_context().add_class("stat-num")
            l = Gtk.Label(label=lbl, xalign=0); l.get_style_context().add_class("stat-lbl")
            b.pack_start(num, False, False, 0); b.pack_start(l, False, False, 0)
            row.pack_start(b, True, True, 0)
            self.stat[key] = num
        return row

    def build_findings(self):
        paned = Gtk.Paned(orientation=Gtk.Orientation.VERTICAL)
        top = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin=10)
        bar = Gtk.Box(spacing=8)
        self.search = Gtk.SearchEntry(placeholder_text="Search findings, assets, owners…")
        self.search.connect("search-changed", lambda *_: self.filter.refilter())
        bar.pack_start(self.search, True, True, 0)
        self.sev_filter = Gtk.ComboBoxText()
        for s in ("All severities", "critical", "high", "medium", "low", "info"):
            self.sev_filter.append_text(s)
        self.sev_filter.set_active(0)
        self.sev_filter.connect("changed", lambda *_: self.filter.refilter())
        bar.pack_start(self.sev_filter, False, False, 0)
        self.show_closed = Gtk.CheckButton(label="Show fixed / accepted")
        self.show_closed.connect("toggled", lambda *_: self.filter.refilter())
        bar.pack_start(self.show_closed, False, False, 0)
        top.pack_start(bar, False, False, 0)

        self.store = Gtk.ListStore(str, str, int, int, str, str, str, str, str)
        self.filter = self.store.filter_new()
        self.filter.set_visible_func(self.visible)
        self.sorted = Gtk.TreeModelSort(model=self.filter)
        self.sorted.set_sort_column_id(3, Gtk.SortType.DESCENDING)
        tv = Gtk.TreeView(model=self.sorted)
        self.tv = tv
        cols = [("Severity", 1, 2, True), ("Risk", 3, 3, False), ("Finding", 4, 4, False), ("Agent", 5, 5, False),
                ("Asset", 6, 6, False), ("Owner / Team", 7, 7, False), ("Status", 8, 8, False)]
        for title, idx, sort, markup in cols:
            r = Gtk.CellRendererText()
            if title in ("Finding", "Asset"):
                r.set_property("ellipsize", Pango.EllipsizeMode.END)
            c = Gtk.TreeViewColumn(title, r, **({"markup": idx} if markup else {"text": idx}))
            c.set_sort_column_id(sort); c.set_resizable(True)
            if title == "Finding":
                c.set_expand(True)
            tv.append_column(c)
        tv.get_selection().connect("changed", self.on_select)
        sw = Gtk.ScrolledWindow(); sw.add(tv)
        top.pack_start(sw, True, True, 0)
        self.empty_lbl = Gtk.Label()
        self.empty_lbl.set_markup("<span size='large' foreground='#8A8A8A'>Press <b>RUN ALL AGENTS</b> "
                                  "to scan this computer.</span>")
        top.pack_start(self.empty_lbl, False, False, 8)
        paned.pack1(top, True, False)
        paned.pack2(self.build_detail(), False, False)
        paned.set_position(380)
        return paned

    def build_detail(self):
        sw = Gtk.ScrolledWindow()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin=14)
        outer = Gtk.Box(); outer.get_style_context().add_class("detail"); outer.pack_start(box, True, True, 0)
        sw.add(outer)
        head = Gtk.Box(spacing=10)
        self.d_sev = Gtk.Label()
        self.d_title = Gtk.Label(xalign=0, wrap=True); self.d_title.get_style_context().add_class("d-title")
        head.pack_start(self.d_sev, False, False, 0); head.pack_start(self.d_title, True, True, 0)
        box.pack_start(head, False, False, 0)
        btns = Gtk.Box(spacing=8)
        box.pack_start(btns, False, False, 2)
        grid = Gtk.Grid(column_spacing=14, row_spacing=6, column_homogeneous=False)
        self.d = {}
        fields = [("AGENT", "agent"), ("ASSET", "asset"), ("OWNER", "owner"), ("TEAM", "team"),
                  ("MANAGER", "manager"), ("EXPLOITABILITY", "exploit"), ("REMEDIATION", "fix"), ("STATUS", "status")]
        for i, (k, key) in enumerate(fields):
            kl = Gtk.Label(label=k, xalign=1, yalign=0); kl.get_style_context().add_class("d-key")
            vl = Gtk.Label(xalign=0, wrap=True, selectable=True, max_width_chars=90)
            grid.attach(kl, (i % 2 if i < 6 else 0) * 2, i // 2 if i < 6 else i - 3, 1, 1)
            grid.attach(vl, (i % 2 if i < 6 else 0) * 2 + 1, i // 2 if i < 6 else i - 3, 1 if i < 6 else 3, 1)
            self.d[key] = vl
        box.pack_start(grid, False, False, 4)
        el = Gtk.Label(label="EVIDENCE", xalign=0); el.get_style_context().add_class("d-key")
        box.pack_start(el, False, False, 0)
        self.d_evidence = Gtk.Label(xalign=0, yalign=0, selectable=True, wrap=True)
        self.d_evidence.get_style_context().add_class("mono")
        box.pack_start(self.d_evidence, False, False, 0)
        cl = Gtk.Label(label="FIX COMMAND", xalign=0); cl.get_style_context().add_class("d-key")
        box.pack_start(cl, False, False, 0)
        self.d_cmd = Gtk.Label(xalign=0, selectable=True, wrap=True)
        self.d_cmd.get_style_context().add_class("mono")
        box.pack_start(self.d_cmd, False, False, 0)
        self.b_fix = Gtk.Button(label="Apply fix…"); self.b_fix.get_style_context().add_class("suggested-action")
        self.b_fix.connect("clicked", self.on_fix)
        self.b_copy = Gtk.Button(label="Copy command")
        self.b_copy.connect("clicked", lambda *_: self.copy_cmd())
        self.b_accept = Gtk.Button(label="Accept risk")
        self.b_accept.connect("clicked", lambda *_: self.set_status("accepted"))
        self.b_reopen = Gtk.Button(label="Reopen")
        self.b_reopen.connect("clicked", lambda *_: self.set_status("open"))
        self.b_undo = Gtk.Button(label="↶ Undo fix")
        self.b_undo.connect("clicked", lambda *_: self.undo_fix(self.last_fix(self.cur_id)))
        for b in (self.b_fix, self.b_copy, self.b_accept, self.b_reopen, self.b_undo):
            btns.pack_start(b, False, False, 0)
        self.show_detail(None)
        return sw

    def build_activity(self):
        sw = Gtk.ScrolledWindow()
        self.trace_view = Gtk.TextView(editable=False, cursor_visible=False, left_margin=12, top_margin=8)
        self.trace_buf = self.trace_view.get_buffer()
        self.trace_buf.create_tag("ts", foreground="#5A5A5A")
        self.trace_buf.create_tag("agent", foreground=G, weight=Pango.Weight.BOLD)
        self.trace_buf.create_tag("warn", foreground="#FF8A00")
        sw.add(self.trace_view)
        return sw

    # ─────────── trace ───────────
    def trace(self, agent, msg, warn=False):
        def do():
            end = self.trace_buf.get_end_iter()
            self.trace_buf.insert_with_tags_by_name(end, datetime.datetime.now().strftime("%H:%M:%S  "), "ts")
            self.trace_buf.insert_with_tags_by_name(self.trace_buf.get_end_iter(), f"[{agent}] ", "agent")
            if warn:
                self.trace_buf.insert_with_tags_by_name(self.trace_buf.get_end_iter(), msg + "\n", "warn")
            else:
                self.trace_buf.insert(self.trace_buf.get_end_iter(), msg + "\n")
            self.trace_view.scroll_to_iter(self.trace_buf.get_end_iter(), 0, False, 0, 0)
            return False
        GLib.idle_add(do)

    # ─────────── running agents ───────────
    def run_agents(self, agents, then=None):
        if self.busy:
            return
        self.busy = True
        self.run_all_btn.set_sensitive(False)
        for a in agents:
            self.set_card(a, "queued", "")
        ctx = {}

        def worker():
            if any(a.key == "ssh" for a in agents) and not any(a.key == "network" for a in agents):
                ctx["exposed_ports"] = {22}
            for i, a in enumerate(agents):
                GLib.idle_add(self.set_card, a, "running", "running…")
                GLib.idle_add(self.progress.set_fraction, i / len(agents))
                self.trace(a.name, "started")
                audit("agent_start", agent=a.key)
                try:
                    res = a.run(ctx, lambda m, a=a: self.trace(a.name, m))
                except Exception as e:  # keep the harness alive
                    res = []
                    self.trace(a.name, f"error: {e}", warn=True)
                audit("agent_done", agent=a.key, findings=len(res))
                self.trace(a.name, f"finished – {len(res)} finding(s)")
                GLib.idle_add(self.merge, a, res)
            GLib.idle_add(self.progress.set_fraction, 1.0)
            GLib.idle_add(self.done_running, then, len(agents) == len(AGENTS))
        threading.Thread(target=worker, daemon=True).start()

    def done_running(self, then, full=False):
        if full:
            entry, new = record_scan([f for f in self.findings.values() if f.status == "open"], "manual")
            self.trace("history", f"Scan saved – posture {entry['score']}/100, {len(new)} new high/critical")
            self.refresh_history()
        self.busy = False
        self.run_all_btn.set_sensitive(True)
        self.show_detail(self.selected())   # re-enable "Apply fix" now that agents are idle
        if then:
            then()
        return False

    def set_card(self, a, state, text):
        card, st, btn = self.cards[a.key]
        ctx = card.get_style_context()
        for c in ("running", "done"):
            ctx.remove_class(c)
        if state in ("running", "done"):
            ctx.add_class(state)
        st.set_text(text or state)
        btn.set_sensitive(state not in ("running", "queued"))
        return False

    def merge(self, agent, results):
        new_ids = {f.id for f in results}
        for fid, f in list(self.findings.items()):        # issues no longer present -> fixed
            if f.agent == agent.name and fid not in new_ids and f.status == "open":
                f.status = "fixed"
                self.state[fid] = "fixed"
        for f in results:
            prev = self.state.get(f.id)
            f.status = "accepted" if prev == "accepted" else "open"
            if prev == "fixed":
                self.state.pop(f.id, None)               # regressed
            self.findings[f.id] = f
        save_state(self.state)
        open_n = sum(1 for f in results if f.status == "open")
        self.set_card(agent, "done", f"{open_n} open · {datetime.datetime.now():%H:%M:%S}")
        self.reload_store()
        return False

    # ─────────── table ───────────
    def reload_store(self):
        sel = self.selected()
        self._reloading = True              # ignore selection noise while the store is rebuilt
        self.store.clear()
        for f in self.findings.values():
            self.store.append([f.id, pill(f.severity), SEVERITY[f.severity][0], f.risk, f.title, f.agent,
                               f.asset, f"{f.owner} · {f.team}", f.status])
        self.empty_lbl.set_visible(not self.findings)
        self.update_stats()
        if sel is None and self.findings and self.cur_id is None:
            self.cur_id = max(self.findings.values(), key=lambda f: f.risk).id   # auto-pick the top risk
        self.tv.get_selection().unselect_all()
        self.reselect()
        self._reloading = False
        self.show_detail(self.selected())

    def visible(self, model, it, _):
        fid = model[it][0]
        f = self.findings.get(fid)
        if not f:
            return False
        if f.status != "open" and not self.show_closed.get_active():
            return False
        s = self.sev_filter.get_active_text()
        if s and s != "All severities" and f.severity != s:
            return False
        qtxt = self.search.get_text().lower()
        return not qtxt or qtxt in " ".join([f.title, f.asset, f.owner, f.team, f.agent, f.evidence]).lower()

    def update_stats(self):
        open_f = [f for f in self.findings.values() if f.status == "open"]
        if not self.findings:
            return
        score = posture(open_f)
        color = G if score >= 80 else "#FFC400" if score >= 50 else "#FF3B3B"
        self.stat["score"].set_markup(f"<span foreground='{color}'>{score}</span>")
        for s in ("critical", "high", "medium"):
            n = sum(1 for f in open_f if f.severity == s)
            self.stat[s].set_markup(f"<span foreground='{SEVERITY[s][1] if n else '#fff'}'>{n}</span>")
        self.stat["exploitable"].set_text(str(sum(1 for f in open_f if f.exploitable)))
        self.stat["fixed"].set_markup(f"<span foreground='{G}'>"
                                      f"{sum(1 for f in self.findings.values() if f.status == 'fixed')}</span>")

    def selected(self):
        # remembered by id: the store is rebuilt on every refresh, which drops the GTK selection
        return self.findings.get(self.cur_id) if self.cur_id else None

    def on_select(self, *_):
        model, it = self.tv.get_selection().get_selected()
        if it is None or getattr(self, "_reloading", False):
            return                      # selection cleared by a store refresh – keep the current finding
        self.cur_id = model[it][0]
        self.show_detail(self.selected())

    def reselect(self):
        model = self.tv.get_model()
        it = model.get_iter_first()
        while it:
            if model[it][0] == self.cur_id:
                self.tv.get_selection().select_iter(it)
                return
            it = model.iter_next(it)

    def show_detail(self, f):
        for b in (self.b_fix, self.b_copy, self.b_accept, self.b_reopen, self.b_undo):
            b.set_sensitive(False)
        if not f:
            self.d_sev.set_text(""); self.d_title.set_text("Select a finding to see evidence and remediation")
            for v in self.d.values():
                v.set_text("")
            self.d_evidence.set_text("–"); self.d_cmd.set_text("–")
            return
        self.d_sev.set_markup(pill(f.severity))
        self.d_title.set_text(f.title)
        ex = {True: "<span foreground='#FF3B3B'><b>Exploitable</b></span>",
              False: f"<span foreground='{G}'><b>Not exploitable</b></span>",
              None: "<span foreground='#FFC400'><b>Needs review</b></span>"}[f.exploitable]
        self.d["agent"].set_text(f.agent); self.d["asset"].set_text(f.asset)
        self.d["owner"].set_text(f.owner); self.d["team"].set_text(f.team); self.d["manager"].set_text(f.manager)
        self.d["exploit"].set_markup(f"{ex}  {GLib.markup_escape_text(f.exploit_note)}")
        self.d["fix"].set_text(f.fix or "-")
        self.d["status"].set_text(f"{f.status}   ·   risk {f.risk}/100   ·   id {f.id}")
        self.d_evidence.set_text(f.evidence or "-")
        self.d_cmd.set_text(display_cmd(f) if f.cmd else "No automatic fix – manual remediation.")
        self.b_fix.set_sensitive(bool(f.cmd) and f.status == "open" and not self.busy)
        self.b_copy.set_sensitive(bool(f.cmd))
        self.b_accept.set_sensitive(f.status == "open")
        self.b_reopen.set_sensitive(f.status != "open")
        self.b_undo.set_sensitive(self.last_fix(f.id) is not None and not self.busy)

    # ─────────── actions ───────────
    def copy_cmd(self):
        f = self.selected()
        if f and f.cmd:
            Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD).set_text(display_cmd(f), -1)
            self.trace("ui", "Fix command copied to clipboard")

    def set_status(self, status):
        f = self.selected()
        if not f:
            return
        f.status = status
        if status == "open":
            self.state.pop(f.id, None)
        else:
            self.state[f.id] = status
        save_state(self.state)
        audit("status", finding=f.id, title=f.title, status=status)
        self.trace("ui", f"'{f.title}' marked {status}")
        self.reload_store()

    def firewall_dialog(self, f):
        """Let the user pick which exposed services stay reachable. Returns the command or None."""
        dlg = Gtk.Dialog(title="Enable firewall", transient_for=self, modal=True)
        dlg.add_buttons("Cancel", Gtk.ResponseType.CANCEL, "Enable firewall", Gtk.ResponseType.OK)
        dlg.set_default_size(620, -1)
        box = dlg.get_content_area(); box.set_spacing(8); box.set_border_width(16)
        intro = Gtk.Label(xalign=0, wrap=True, max_width_chars=70)
        intro.set_markup("<b>Every incoming connection will be blocked</b> except the services you tick below. "
                         "Outgoing traffic (browsing, updates) is not affected.\n"
                         "<small>Ticked by default: SSH, DNS / Pi-hole and web. Untick what nobody else needs.</small>")
        box.pack_start(intro, False, False, 0)
        ports = [dict(p) for p in f.ports]
        cmd_lbl = Gtk.Label(xalign=0, wrap=True, selectable=True, max_width_chars=80)
        cmd_lbl.get_style_context().add_class("mono")

        def update(*_):
            cmd_lbl.set_markup(f"<tt>{GLib.markup_escape_text(firewall_cmd(ports))}</tt>")
        for p in ports:
            cb = Gtk.CheckButton(label=f"Keep {p['port']}/{p['proto']} open  –  {p['svc']}"
                                       + (f"  ({p['proc']})" if p["proc"] != "?" else ""), active=p["keep"])
            cb.connect("toggled", lambda b, p=p: (p.__setitem__("keep", b.get_active()), update()))
            box.pack_start(cb, False, False, 0)
        box.pack_start(Gtk.Label(label="COMMAND THAT WILL RUN (as root)", xalign=0), False, False, 6)
        box.pack_start(cmd_lbl, False, False, 0)
        note = Gtk.Label(xalign=0, wrap=True)
        note.set_markup("<small>↶ Reversible: <b>Undo fix</b> turns the firewall off again.</small>")
        box.pack_start(note, False, False, 6)
        update(); dlg.show_all()
        ok = dlg.run() == Gtk.ResponseType.OK
        dlg.destroy()
        if ok:
            f.ports = ports
        return firewall_cmd(ports) if ok else None

    def confirm(self, title, what, cmd, root, undo, undo_line=True):
        dlg = Gtk.MessageDialog(transient_for=self, modal=True, message_type=Gtk.MessageType.WARNING,
                                buttons=Gtk.ButtonsType.OK_CANCEL, text=title)
        rev = ("" if not undo_line else
               f"\n\n↶ <b>Reversible</b> – Undo will run:\n<tt>{GLib.markup_escape_text(undo)}</tt>" if undo else
               "\n\n⚠ <b>Cannot be undone automatically.</b>")
        dlg.format_secondary_markup(
            f"{GLib.markup_escape_text(what)}\n\nThis exact command will run"
            f"{' as <b>root</b> (you will be asked for your password)' if root else ''}:\n\n"
            f"<tt>{GLib.markup_escape_text(cmd)}</tt>{rev}")
        ok = dlg.run() == Gtk.ResponseType.OK
        dlg.destroy()
        return ok

    def on_fix(self, *_):
        f = self.selected()
        if not f or not f.cmd:
            return
        if f.ports is not None:
            cmd = self.firewall_dialog(f)
            if not cmd:
                return
        else:
            cmd = f.cmd
            if not self.confirm(f"Apply fix: {f.title}?", f.fix, cmd, f.root, derive_undo(cmd)):
                return
        undo = derive_undo(cmd)            # captured now, before anything changes
        agent = next(a for a in AGENTS if a.name == f.agent)
        self.b_fix.set_sensitive(False)
        self.trace("remediation", f"Applying fix for '{f.title}': {cmd}")
        audit("fix_start", finding=f.id, title=f.title, cmd=cmd, root=f.root, undo=undo)

        def worker():
            r = run_cmd(cmd, f.root)
            ok = r.returncode == 0
            audit("fix_done", finding=f.id, rc=r.returncode, stderr=r.stderr[-400:])
            self.trace("remediation", f"exit code {r.returncode}" + (f" – {r.stderr.strip()[-300:]}" if r.stderr.strip() else ""),
                       warn=not ok)
            if ok:
                log = load_json(FIXLOG, [])
                log.append({"ts": datetime.datetime.now().isoformat(timespec="seconds"), "id": f.id, "title": f.title,
                            "agent": f.agent, "cmd": cmd, "undo": undo, "root": f.root, "undone": False})
                save_json(FIXLOG, log)
                self.trace("remediation", f"Verifying: re-running {agent.name}")
                GLib.idle_add(self.run_agents, [agent], lambda: self.verify(f.id))
            else:
                GLib.idle_add(self.message, "Fix failed", r.stderr.strip()[-500:] or "Cancelled or failed.")
        threading.Thread(target=worker, daemon=True).start()

    def last_fix(self, fid):
        """Most recent fix of this finding that can still be undone (index, entry) or None."""
        for i, e in reversed(list(enumerate(load_json(FIXLOG, [])))):
            if e["id"] == fid:
                return (i, e) if e.get("undo") and not e.get("undone") else None
        return None

    def undo_fix(self, item, parent=None):
        if not item or self.busy:
            return
        i, e = item
        if not self.confirm(f"Undo fix: {e['title']}?", f"Reverts the fix applied on {e['ts'].replace('T', ' ')}.",
                            e["undo"], e["root"], None, undo_line=False):
            return
        self.trace("remediation", f"Undoing '{e['title']}': {e['undo']}")
        audit("undo_start", finding=e["id"], cmd=e["undo"])
        agent = next((a for a in AGENTS if a.name == e["agent"]), None)

        def worker():
            r = run_cmd(e["undo"], e["root"])
            audit("undo_done", finding=e["id"], rc=r.returncode, stderr=r.stderr[-400:])
            if r.returncode == 0:
                log = load_json(FIXLOG, [])
                log[i]["undone"] = datetime.datetime.now().isoformat(timespec="seconds")
                save_json(FIXLOG, log)
                self.trace("remediation", f"↶ Undone: {e['title']}")
                if agent:
                    GLib.idle_add(self.run_agents, [agent])
                GLib.idle_add(self.message, "Fix undone", f"{e['title']}\n\nThe previous state was restored.")
            else:
                self.trace("remediation", f"Undo failed: {r.stderr.strip()[-300:]}", warn=True)
                GLib.idle_add(self.message, "Undo failed", r.stderr.strip()[-500:] or "Cancelled or failed.")
        threading.Thread(target=worker, daemon=True).start()

    def show_fix_history(self, *_):
        dlg = Gtk.Dialog(title="Fix history", transient_for=self, modal=True)
        dlg.add_buttons("Close", Gtk.ResponseType.CLOSE)
        dlg.set_default_size(820, 420)
        sw = Gtk.ScrolledWindow(vexpand=True)
        lst = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6, margin=12)
        sw.add(lst); dlg.get_content_area().pack_start(sw, True, True, 0)
        log = load_json(FIXLOG, [])
        if not log:
            lst.pack_start(Gtk.Label(label="No fixes applied yet."), False, False, 20)
        for i, e in reversed(list(enumerate(log))):
            row = Gtk.Box(spacing=10)
            lbl = Gtk.Label(xalign=0, wrap=True, max_width_chars=80, selectable=True)
            state = (f"<span foreground='#8A8A8A'>undone {e['undone'][:16].replace('T', ' ')}</span>" if e.get("undone")
                     else f"<span foreground='{G}'>applied</span>" if e.get("undo")
                     else "<span foreground='#FFC400'>applied · not reversible</span>")
            lbl.set_markup(f"<b>{GLib.markup_escape_text(e['title'])}</b>   {state}\n"
                           f"<small>{e['ts'].replace('T', ' ')} · <tt>{GLib.markup_escape_text(e['cmd'][:140])}</tt></small>")
            row.pack_start(lbl, True, True, 0)
            if e.get("undo") and not e.get("undone"):
                b = Gtk.Button(label="↶ Undo", valign=Gtk.Align.CENTER)
                b.connect("clicked", lambda _b, i=i, e=e: (dlg.destroy(), self.undo_fix((i, e))))
                row.pack_end(b, False, False, 0)
            lst.pack_start(row, False, False, 0)
            lst.pack_start(Gtk.Separator(), False, False, 0)
        dlg.show_all(); dlg.run()
        try:
            dlg.destroy()
        except Exception:
            pass

    def on_bg_toggle(self, sw, on):
        def worker():
            res = set_timer(on)
            self.trace("system", f"Background scans {'enabled – hourly, alerts on new HIGH/CRITICAL' if res else 'disabled'}")
            GLib.idle_add(sw.set_state, res)
        threading.Thread(target=worker, daemon=True).start()
        return True          # state is set when systemd answers

    # ─────────── history ───────────
    def build_history(self):
        sw = Gtk.ScrolledWindow()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=8, margin=14)
        sw.add(box)
        self.h_summary = Gtk.Label(xalign=0, wrap=True)
        box.pack_start(self.h_summary, False, False, 0)
        self.h_chart = Gtk.Image(halign=Gtk.Align.START)
        box.pack_start(self.h_chart, False, False, 0)
        self.h_store = Gtk.ListStore(str, str, int, int, int, int, str)
        tv = Gtk.TreeView(model=self.h_store)
        for i, t in enumerate(("Time", "Source", "Score", "Critical", "High", "Medium", "New high/critical")):
            c = Gtk.TreeViewColumn(t, Gtk.CellRendererText(), text=i); c.set_resizable(True)
            tv.append_column(c)
        box.pack_start(tv, True, True, 0)
        self.refresh_history()
        return sw

    def refresh_history(self):
        hist = load_json(HISTORY, [])
        self.h_store.clear()
        for e in reversed(hist[-200:]):
            c = e["counts"]
            self.h_store.append([e["ts"].replace("T", " "), e["source"], e["score"], c.get("critical", 0),
                                 c.get("high", 0), c.get("medium", 0), "; ".join(e.get("new", []))[:200] or "-"])
        if not hist:
            self.h_summary.set_markup("<span foreground='#8A8A8A'>No scans yet. Every <b>RUN ALL AGENTS</b> and "
                                      "every background scan is saved here.</span>")
            self.h_chart.clear()
            return False
        first, last = hist[0]["score"], hist[-1]["score"]
        d = last - first
        trend = (f"<span foreground='{G}'>▲ {d}</span>" if d > 0 else
                 f"<span foreground='#FF3B3B'>▼ {-d}</span>" if d < 0 else "no change")
        self.h_summary.set_markup(f"<b>POSTURE OVER TIME</b>   {len(hist)} scan(s) · now <b>{last}/100</b> · "
                                  f"{trend} since {hist[0]['ts'][:10]}")
        loader = GdkPixbuf.PixbufLoader.new_with_type("svg")
        loader.write(history_svg(hist[-60:]).encode()); loader.close()
        self.h_chart.set_from_pixbuf(loader.get_pixbuf())
        return False

    def verify(self, fid):
        f = self.findings.get(fid)
        if f and f.status == "fixed":
            self.trace("remediation", f"✓ Verified fixed: {f.title}")
            audit("fix_verified", finding=fid)
            self.message("Fixed and verified", f"{f.title}\n\nThe agent re-ran and the issue is gone.")
        elif f:
            self.trace("remediation", f"Issue still present after fix: {f.title}", warn=True)
            self.message("Not resolved yet", f"The command ran, but the agent still detects:\n{f.title}")

    def message(self, title, text):
        d = Gtk.MessageDialog(transient_for=self, modal=True, buttons=Gtk.ButtonsType.OK, text=title)
        d.format_secondary_text(text)
        d.run(); d.destroy()
        return False

    def export_report(self, *_):
        if not self.findings:
            self.message("Nothing to export", "Run the agents first.")
            return
        fs = sorted(self.findings.values(), key=lambda f: -f.risk)
        open_f = [f for f in fs if f.status == "open"]
        score = posture(open_f)
        lines = [f"# Bastion security report – {HOST}", "",
                 f"Generated {datetime.datetime.now():%Y-%m-%d %H:%M} by {ME}  ·  Posture score **{score}/100**", "",
                 "| Severity | Count |", "|---|---|"]
        for s in SEVERITY:
            lines.append(f"| {s} | {sum(1 for f in open_f if f.severity == s)} |")
        lines += ["", "## Open findings by owner", ""]
        by_team = {}
        for f in open_f:
            by_team.setdefault(f.team, []).append(f)
        for team, items in sorted(by_team.items()):
            lines.append(f"### {team}")
            for f in items:
                lines += [f"- **[{f.severity.upper()}] {f.title}** (risk {f.risk}) – asset `{f.asset}`, owner {f.owner}",
                          f"  - Exploitability: {f.exploit_note or 'n/a'}", f"  - Fix: {f.fix}"]
                if f.cmd:
                    lines.append(f"  - Command: `{display_cmd(f)[:300]}`")
            lines.append("")
        closed = [f for f in fs if f.status != "open"]
        if closed:
            lines += ["## Fixed / accepted", ""] + [f"- {f.status}: {f.title}" for f in closed]
        path = os.path.join(REPORTS, f"bastion-{HOST}-{datetime.datetime.now():%Y%m%d-%H%M}.md")
        with open(path, "w") as fh:
            fh.write("\n".join(lines) + "\n")
        audit("report", path=path)
        self.trace("report", f"Report written to {path}")
        subprocess.Popen(["xdg-open", path], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)


def main():
    Gtk.Settings.get_default().set_property("gtk-application-prefer-dark-theme", True)
    prov = Gtk.CssProvider()
    prov.load_from_data(CSS)
    Gtk.StyleContext.add_provider_for_screen(Gdk.Screen.get_default(), prov, Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION)
    win = Bastion()
    win.show_all()
    win.empty_lbl.set_visible(True)
    Gtk.main()


if __name__ == "__main__":
    main()
