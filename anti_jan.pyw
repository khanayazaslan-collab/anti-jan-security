# -*- coding: utf-8 -*-
"""
AntiTrojan - yerel virus / trojan / zararli yazilim tarayicisi (Windows)

Calistirma: Kur.bat ile masaustu kisayolu olustur, sonra kisayola cift tikla.
Opsiyonel paketler: psutil (calisan programlar icin), pefile (derin .exe analizi)
Opsiyonel dosya: bad_hashes.txt (bu dosyanin yaninda, her satirda bir SHA-256)
"""
import os
import sys
import re
import json
import math
import time
import shutil
import hashlib
import ipaddress
import platform
import subprocess
import threading
import queue
import glob
import tempfile
import traceback
import logging
from collections import Counter
from datetime import datetime

try:
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog
except ImportError:  # sadece motoru test ederken
    tk = None

try:
    import pefile
except ImportError:
    pefile = None

OSNAME = platform.system()
NOWIN = getattr(subprocess, "CREATE_NO_WINDOW", 0)  # konsol penceresi acilmasin


# ----------------------------------------------------------------- yollar

def _data_dir():
    base = os.environ.get("LOCALAPPDATA") or os.path.join(os.path.expanduser("~"), ".local", "share")
    d = os.path.join(base, "AntiTrojan")
    os.makedirs(d, exist_ok=True)
    return d


APP_DIR = os.path.dirname(os.path.abspath(__file__))
DATA_DIR = _data_dir()
QDIR = os.path.join(DATA_DIR, "quarantine")
IGNORE_FILE = os.path.join(DATA_DIR, "ignore.json")
LOG_FILE = os.path.join(DATA_DIR, "antitrojan.log")
BAD_FILE = os.path.join(APP_DIR, "bad_hashes.txt")

try:
    logging.basicConfig(filename=LOG_FILE, level=logging.INFO,
                        format="%(asctime)s [%(levelname)s] %(message)s")
except Exception:
    pass


def _excepthook(t, v, tb):
    logging.error("".join(traceback.format_exception(t, v, tb)))


sys.excepthook = _excepthook


# ----------------------------------------------------------------- sabitler

MAX_SIZE = 200 * 1024 * 1024
HEAD = 2 * 1024 * 1024

RISKY = {".exe", ".scr", ".bat", ".cmd", ".ps1", ".vbs", ".vbe", ".js", ".jse", ".wsf",
         ".jar", ".com", ".pif", ".msi", ".hta", ".dll", ".lnk"}
DOCS = {".pdf", ".doc", ".docx", ".xls", ".xlsx", ".ppt", ".pptx", ".jpg", ".jpeg",
        ".png", ".gif", ".txt", ".zip", ".rar", ".rtf", ".mp3", ".mp4"}
EXE_EXT = {".exe", ".scr", ".com", ".pif", ".msi"}

SKIP_DIRS = {"winsxs", "$windows.~bt", "$windows.~ws", "system volume information"}

# ad -> (puan, [kucuk harf desenler], gereken eslesme, aciklama)
RULES = {
    "eicar": (100, [b"eicar-standard-antivirus-test-file"], 1,
              "EICAR antivirüs test dosyası imzası"),
    "ps_enc": (30, [b"powershell", b"-enc", b"frombase64string"], 2,
               "Kodlanmış PowerShell komutu içeriyor"),
    "downloader": (20, [b"urldownloadtofile", b"downloadfile(", b"wscript.shell", b"cmd.exe /c"], 2,
                   "Dosya indirip çalıştırma (downloader) belirtileri"),
    "ransom": (40, [b"your files have been encrypted", b"bitcoin", b"decrypt"], 2,
               "Fidye yazılımı (ransomware) notu belirtileri"),
    "keylogger": (20, [b"getasynckeystate", b"setwindowshookex", b"getforegroundwindow"], 2,
                  "Tuş kaydedici (keylogger) API'leri"),
    "persist": (10, [b"currentversion\\run", b"schtasks /create"], 1,
                "Kendini başlangıca ekleme belirtileri"),
    "avkill": (30, [b"disableantispyware", b"disablerealtimemonitoring", b"taskkill /f /im msmpeng"], 1,
               "Antivirüsü devre dışı bırakma belirtileri"),
}

INJECT_APIS = {"VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"}

SYSPROCS = {"svchost.exe": "system32", "lsass.exe": "system32", "csrss.exe": "system32",
            "winlogon.exe": "system32", "services.exe": "system32", "explorer.exe": "windows"}

# bu klasorlerden calisan program supheli
BADDIRS = [tempfile.gettempdir().lower(), "\\appdata\\local\\temp", "\\downloads\\",
           "\\users\\public\\", "\\$recycle.bin\\", "/tmp/", "/dev/shm/", "/var/tmp/"]

KIND_TR = {"file": "Dosya", "process": "Program", "startup": "Başlangıç", "defender": "Defender"}


def verdict_tr(score):
    if score >= 70:
        return "ZARARLI"
    if score >= 30:
        return "ŞÜPHELİ"
    return "Temiz"


# ----------------------------------------------------------------- yardimcilar

def entropy(data):
    if not data:
        return 0.0
    c = Counter(data)
    n = len(data)
    return -sum((v / float(n)) * math.log2(v / float(n)) for v in c.values())


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for blk in iter(lambda: f.read(1 << 20), b""):
            h.update(blk)
    return h.hexdigest()


def load_bad(path):
    out = set()
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            for line in f:
                line = line.strip().lower()
                if line and not line.startswith("#"):
                    out.add(line.split()[0])
    except OSError:
        pass
    return out


def load_ignore():
    try:
        with open(IGNORE_FILE, encoding="utf-8") as f:
            return set(json.load(f))
    except (OSError, ValueError):
        return set()


def save_ignore(s):
    try:
        with open(IGNORE_FILE, "w", encoding="utf-8") as f:
            json.dump(sorted(s), f)
    except OSError:
        pass


def is_admin():
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def quick_targets():
    home = os.path.expanduser("~")
    t = [os.path.join(home, "Downloads"), os.path.join(home, "Desktop"),
         os.path.join(home, "Documents"), tempfile.gettempdir()]
    if OSNAME == "Windows":
        for v in (r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup",
                  r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp",
                  r"%LOCALAPPDATA%\Temp", r"%PUBLIC%"):
            t.append(os.path.expandvars(v))
    seen, out = set(), []
    for p in t:
        if os.path.isdir(p) and p.lower() not in seen:
            seen.add(p.lower())
            out.append(p)
    return out


def full_targets():
    if OSNAME == "Windows":
        try:
            import ctypes
            mask = ctypes.windll.kernel32.GetLogicalDrives()
            out = []
            for i in range(26):
                if mask & (1 << i):
                    root = chr(65 + i) + ":\\"
                    if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # sabit disk
                        out.append(root)
            if out:
                return out
        except Exception:
            pass
        return [os.environ.get("SystemDrive", "C:") + "\\"]
    return ["/"]


def walk(paths, stop):
    own = (DATA_DIR.lower(),)
    for top in paths:
        if stop.is_set():
            return
        if os.path.isfile(top):
            yield top
            continue
        for root, dirs, files in os.walk(top):
            if stop.is_set():
                return
            if os.path.abspath(root).lower().startswith(own):
                dirs[:] = []
                continue
            dirs[:] = [d for d in dirs if d.lower() not in SKIP_DIRS]
            for n in files:
                p = os.path.join(root, n)
                if not os.path.islink(p):
                    yield p


# ----------------------------------------------------------------- analiz

def pe_checks(path):
    score, why = 0, []
    if not pefile:
        return score, why
    pe = None
    try:
        pe = pefile.PE(path, fast_load=True)
        pe.parse_data_directories(
            directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]])
        imports = set()
        for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
            for imp in entry.imports:
                if imp.name:
                    imports.add(imp.name.decode(errors="ignore"))
        hit = INJECT_APIS & imports
        if len(hit) == 3:
            score += 40
            why.append("Başka programlara kod enjekte eden API setinin tamamını kullanıyor")
        elif len(hit) == 2:
            score += 15
            why.append("Kod enjeksiyonu API'lerinin bir kısmını kullanıyor")
        if 0 < len(imports) < 5:
            score += 10
            why.append("Neredeyse hiç import yok (paketlenmiş/şifrelenmiş olabilir)")
        for s in pe.sections:
            if s.SizeOfRawData > 4096 and s.get_entropy() > 7.3:
                score += 20
                why.append("Yüksek entropili bölüm (paketlenmiş/şifrelenmiş olabilir)")
                break
    except Exception:
        score += 10
        why.append("PE başlığı okunamadı veya bozuk")
    finally:
        if pe is not None:
            try:
                pe.close()
            except Exception:
                pass
    return score, why


def analyze(path, bad, ignore):
    res = {"path": path, "score": 0, "reasons": [], "sha256": None, "kind": "file"}

    def add(p, r):
        res["score"] += p
        res["reasons"].append(r)

    try:
        size = os.path.getsize(path)
    except OSError:
        return res
    if size == 0 or size > MAX_SIZE:
        return res

    name = os.path.basename(path)
    low = name.lower()
    root, ext = os.path.splitext(low)
    inner = os.path.splitext(root)[1]

    try:
        with open(path, "rb") as f:
            first = f.read(4)
    except (OSError, PermissionError):
        return res

    is_pe = first[:2] == b"MZ"
    is_elf = first == b"\x7fELF"
    name_flag = False

    if ext in RISKY and inner in DOCS:
        add(35, "Çift uzantı (%s%s): belge gibi görünen çalıştırılabilir dosya" % (inner, ext))
        name_flag = True
    if "\u202e" in name:
        add(40, "Dosya adında sağdan-sola geçersiz kılma karakteri (uzantıyı gizler)")
        name_flag = True
    if ext in DOCS and (is_pe or is_elf):
        add(50, "Uzantısı belge/medya ama içeriği çalıştırılabilir program")

    if not (ext in RISKY or is_pe or is_elf or name_flag):
        return res  # sıradan dosya, derin analize gerek yok

    try:
        with open(path, "rb") as f:
            head = f.read(HEAD)
        res["sha256"] = sha256_file(path)
    except (OSError, PermissionError):
        return res

    if bad and res["sha256"] in bad:
        add(100, "SHA-256 değeri bilinen zararlı listesiyle eşleşiyor")
    if ext in EXE_EXT and entropy(head) > 7.3:
        add(20, "Yüksek entropi (paketlenmiş/şifrelenmiş olabilir)")

    lowdata = head.lower()
    for _name, (weight, pats, need, desc) in RULES.items():
        if sum(1 for p in pats if p in lowdata) >= need:
            add(weight, desc)

    if is_pe:
        s, w = pe_checks(path)
        res["score"] += s
        res["reasons"].extend(w)

    if res["sha256"] in ignore or path in ignore:
        res["score"] = 0
        res["reasons"] = []
    return res


def is_validly_signed(path):
    if OSNAME != "Windows":
        return False
    try:
        safe = path.replace("'", "''")
        r = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command",
             "(Get-AuthenticodeSignature -LiteralPath '%s').Status" % safe],
            capture_output=True, text=True, timeout=25, creationflags=NOWIN)
        return r.stdout.strip() == "Valid"
    except Exception:
        return False


def finalize(res):
    """Gecerli dijital imzali dosyalarin yanlis alarm ihtimalini azalt."""
    if 30 <= res["score"] < 100 and is_validly_signed(res["path"]):
        res["score"] -= 40
        res["reasons"].append("Geçerli dijital imzaya sahip (skor -40)")
    return res


def scan_files(paths, bad, ignore, stop, q):
    count = flagged = 0
    for p in walk(paths, stop):
        if stop.is_set():
            break
        count += 1
        if count % 25 == 0:
            q.put(("progress", count, p))
        try:
            res = analyze(p, bad, ignore)
            if res["score"] >= 30:
                res = finalize(res)
                if res["score"] >= 30:
                    flagged += 1
                    q.put(("row", res))
        except Exception:
            logging.error("analiz hatasi %s\n%s", p, traceback.format_exc())
    return count, flagged


# ----------------------------------------------------------------- karantina

def quarantine_file(path, reasons):
    os.makedirs(QDIR, exist_ok=True)
    qid = hashlib.sha1((path + str(time.time())).encode("utf-8", "ignore")).hexdigest()[:16]
    dest = os.path.join(QDIR, qid + ".quar")
    meta = {"id": qid, "orig": os.path.abspath(path), "reasons": reasons, "time": time.time()}
    shutil.move(path, dest)
    try:
        os.chmod(dest, 0o400)
    except OSError:
        pass
    with open(dest + ".json", "w", encoding="utf-8") as f:
        json.dump(meta, f, ensure_ascii=False)
    logging.warning("karantina: %s -> %s", path, dest)
    return qid


def list_quarantine():
    out = []
    if os.path.isdir(QDIR):
        for fn in sorted(os.listdir(QDIR)):
            if fn.endswith(".quar.json"):
                try:
                    with open(os.path.join(QDIR, fn), encoding="utf-8") as f:
                        out.append(json.load(f))
                except (OSError, ValueError):
                    pass
    return out


def restore_file(qid):
    q = os.path.join(QDIR, qid + ".quar")
    with open(q + ".json", encoding="utf-8") as f:
        meta = json.load(f)
    os.chmod(q, 0o600)
    os.makedirs(os.path.dirname(meta["orig"]), exist_ok=True)
    shutil.move(q, meta["orig"])
    os.remove(q + ".json")
    return meta["orig"]


def delete_quarantined(qid):
    q = os.path.join(QDIR, qid + ".quar")
    try:
        os.chmod(q, 0o600)
    except OSError:
        pass
    for p in (q, q + ".json"):
        if os.path.exists(p):
            os.remove(p)


# ----------------------------------------------------------------- Defender

def find_defender():
    if OSNAME != "Windows":
        return None
    c = glob.glob(os.path.expandvars(r"%ProgramData%\Microsoft\Windows Defender\Platform\*\MpCmdRun.exe"))
    if c:
        return sorted(c)[-1]
    p = os.path.expandvars(r"%ProgramFiles%\Windows Defender\MpCmdRun.exe")
    return p if os.path.exists(p) else None


def parse_defender(output):
    """MpCmdRun ciktisindan (tehdit, dosya yolu) listesi."""
    found, threat = [], "Bilinmeyen tehdit"
    for line in output.splitlines():
        m = re.match(r"\s*Threat\s*:\s*(.+)", line, re.I)
        if m:
            threat = m.group(1).strip()
            continue
        m = re.match(r"\s*file\s*:\s*(.+)", line, re.I)
        if m:
            p = m.group(1).strip()
            p = re.sub(r"^_(?=[A-Za-z]:\\)", "", p)
            found.append((threat, p))
    return found


def run_defender(paths, mode, stop, q):
    exe = find_defender()
    if not exe:
        q.put(("status", "Windows Defender bulunamadı, atlandı"))
        return 0
    if mode == "full":
        jobs = [["-Scan", "-ScanType", "2", "-DisableRemediation"]]
    else:
        jobs = [["-Scan", "-ScanType", "3", "-File", p, "-DisableRemediation"] for p in paths]
    total = 0
    for i, args in enumerate(jobs, 1):
        if stop.is_set():
            break
        q.put(("status", "Windows Defender taraması (%d/%d)..." % (i, len(jobs))))
        try:
            proc = subprocess.Popen([exe] + args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                                    text=True, errors="replace", creationflags=NOWIN)
        except Exception as e:
            q.put(("status", "Defender başlatılamadı: %s" % e))
            return total
        out = ""
        while True:
            try:
                out, _ = proc.communicate(timeout=1)
                break
            except subprocess.TimeoutExpired:
                if stop.is_set():
                    proc.kill()
                    proc.communicate()
                    return total
        items = parse_defender(out)
        for threat, p in items:
            total += 1
            q.put(("row", {"path": p, "score": 100, "kind": "defender", "sha256": None,
                           "reasons": ["Windows Defender tespiti: " + threat]}))
        if proc.returncode == 2 and not items:
            total += 1
            q.put(("row", {"path": "(Defender ayrıntı vermedi)", "score": 100, "kind": "defender",
                           "sha256": None,
                           "reasons": ["Defender tehdit buldu. Ayrıntı için Windows Güvenliği > "
                                       "Koruma geçmişi bölümüne bakın"]}))
    return total


# ----------------------------------------------------------------- programlar

def check_processes(bad, ignore, stop, q):
    try:
        import psutil
    except ImportError:
        q.put(("error", "psutil kurulu değil.\n\nKomut satırında şunu çalıştırın:\n"
                        "python -m pip install psutil"))
        return 0, 0
    n = flagged = 0
    seen = set()
    for pr in psutil.process_iter(["pid", "name", "exe"]):
        if stop.is_set():
            break
        info = pr.info
        exe = info.get("exe") or ""
        nm = (info.get("name") or "").lower()
        n += 1
        q.put(("progress", n, nm))
        low = exe.lower()
        score, why = 0, []

        if exe and any(m in low for m in BADDIRS):
            score += 40
            why.append("Geçici/İndirilenler klasöründen çalışıyor")
        if nm in SYSPROCS and exe and SYSPROCS[nm] not in low:
            score += 60
            why.append("%s beklenen sistem klasöründe değil (sahte sistem programı olabilir)" % nm)
        if exe and OSNAME != "Windows" and not os.path.exists(exe):
            score += 40
            why.append("Çalışan programın dosyası diskten silinmiş")

        if exe and exe not in seen and os.path.isfile(exe):
            seen.add(exe)
            try:
                r = analyze(exe, bad, ignore)
                score += r["score"]
                why.extend(r["reasons"])
            except Exception:
                pass

        if score > 0:
            getc = getattr(pr, "net_connections", None) or getattr(pr, "connections", None)
            try:
                conns = [c for c in getc(kind="inet")
                         if c.status == "ESTABLISHED" and c.raddr and _public_ip(c.raddr.ip)]
            except Exception:
                conns = []
            if conns:
                score += 10
                why.append("İnternete bağlı: " + ", ".join(
                    "%s:%s" % (c.raddr.ip, c.raddr.port) for c in conns[:3]))

        if score >= 30:
            res = {"path": exe or ("%s (PID %s)" % (nm, info["pid"])), "score": score,
                   "reasons": ["PID %s" % info["pid"]] + why, "sha256": None, "kind": "process"}
            if exe and os.path.isfile(exe):
                res = finalize(res)
            if res["score"] >= 30:
                flagged += 1
                q.put(("row", res))
    return n, flagged


def _public_ip(ip):
    try:
        return ipaddress.ip_address(ip).is_global
    except ValueError:
        return False


# ----------------------------------------------------------------- baslangic ogeleri

def parse_command_path(cmd):
    cmd = os.path.expandvars(cmd.strip())
    m = re.match(r'\s*"([^"]+)"', cmd)
    if m:
        return m.group(1)
    m = re.match(r'\s*([^"]+?\.(?:exe|bat|cmd|ps1|vbs|js|lnk|scr|com|hta))', cmd, re.I)
    return m.group(1) if m else ""


def score_command(cmd):
    low = cmd.lower()
    score, why = 0, []
    if any(m in low for m in BADDIRS):
        score += 40
        why.append("Geçici/İndirilenler klasöründen başlıyor")
    if re.search(r"powershell(\.exe)?\b.*\s-(e|ec|enc|encodedcommand)\b", low):
        score += 40
        why.append("Kodlanmış PowerShell komutu çalıştırıyor")
    if re.search(r"-w(indowstyle)?\s+hidden", low):
        score += 20
        why.append("Gizli pencerede çalışıyor")
    if re.search(r"\b(mshta|wscript|cscript|regsvr32|rundll32)\b", low) and \
            re.search(r"(http|javascript:|\.vbs|\.js|scrobj)", low):
        score += 20
        why.append("Script/sistem aracı ile uzaktan veya script kodu çalıştırıyor")
    return score, why


def startup_entries():
    items = []
    if OSNAME != "Windows":
        return items
    import winreg
    keys = [(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run", "Kayıt defteri (kullanıcı)"),
            (winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "Kayıt defteri (kullanıcı, tek sefer)"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\Run", "Kayıt defteri (sistem)"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\Microsoft\Windows\CurrentVersion\RunOnce", "Kayıt defteri (sistem, tek sefer)"),
            (winreg.HKEY_LOCAL_MACHINE, r"Software\WOW6432Node\Microsoft\Windows\CurrentVersion\Run", "Kayıt defteri (32 bit)")]
    for hive, sub, label in keys:
        try:
            with winreg.OpenKey(hive, sub) as k:
                i = 0
                while True:
                    try:
                        name, val, _t = winreg.EnumValue(k, i)
                    except OSError:
                        break
                    items.append(("%s: %s" % (label, name), str(val)))
                    i += 1
        except OSError:
            continue
    for d in (os.path.expandvars(r"%APPDATA%\Microsoft\Windows\Start Menu\Programs\Startup"),
              os.path.expandvars(r"%PROGRAMDATA%\Microsoft\Windows\Start Menu\Programs\StartUp")):
        if os.path.isdir(d):
            for fn in sorted(os.listdir(d)):
                if fn.lower() != "desktop.ini":
                    items.append(("Başlangıç klasörü: " + fn, os.path.join(d, fn)))
    try:
        ps = ("Get-ScheduledTask | ForEach-Object { $n=$_.TaskName; $_.Actions | ForEach-Object { "
              "if($_.Execute){ $n + '|' + $_.Execute + ' ' + $_.Arguments } } }")
        r = subprocess.run(["powershell", "-NoProfile", "-NonInteractive", "-Command", ps],
                           capture_output=True, text=True, errors="replace", timeout=90,
                           creationflags=NOWIN)
        for line in r.stdout.splitlines():
            if "|" in line:
                n, c = line.split("|", 1)
                items.append(("Zamanlanmış görev: " + n.strip(), c.strip()))
    except Exception:
        pass
    return items


def check_startup(bad, ignore, stop, q):
    if OSNAME != "Windows":
        q.put(("error", "Başlangıç kontrolü sadece Windows'ta çalışır."))
        return 0, 0
    entries = startup_entries()
    flagged = 0
    for i, (label, cmd) in enumerate(entries, 1):
        if stop.is_set():
            break
        q.put(("progress", i, label))
        score, why = score_command(cmd)
        target = parse_command_path(cmd)
        if target and os.path.isfile(target):
            try:
                r = analyze(target, bad, ignore)
                score += r["score"]
                why.extend(r["reasons"])
            except Exception:
                pass
        if score >= 30:
            res = {"path": target or cmd, "score": score, "reasons": [label] + why,
                   "sha256": None, "kind": "startup"}
            if target and os.path.isfile(target):
                res = finalize(res)
            if res["score"] >= 30:
                flagged += 1
                q.put(("row", res))
    return len(entries), flagged


# ----------------------------------------------------------------- arayuz

def open_location(path):
    path = path.split("->")[0].strip()
    if OSNAME == "Windows":
        if os.path.exists(path):
            subprocess.Popen('explorer /select,"%s"' % path)
        elif os.path.isdir(os.path.dirname(path)):
            os.startfile(os.path.dirname(path))
        else:
            raise FileNotFoundError(path)
    else:
        d = os.path.dirname(path)
        if not os.path.isdir(d):
            raise FileNotFoundError(path)
        subprocess.Popen(["xdg-open", d])


if tk is not None:

    class App(tk.Tk):
        def __init__(self):
            super().__init__()
            self.title("AntiTrojan - Yerel Zararlı Yazılım Tarayıcı")
            self.geometry("1150x680")
            self.minsize(950, 560)
            try:
                import ctypes
                ctypes.windll.shcore.SetProcessDpiAwareness(1)
            except Exception:
                pass

            self.q = queue.Queue()
            self.stop_ev = threading.Event()
            self.worker = None
            self.rows = {}
            self.ignore = load_ignore()
            self.use_defender = tk.BooleanVar(value=bool(find_defender()))
            self.status = tk.StringVar(value="Hazır. Bir tarama seçin.")
            self._build()
            self.after(100, self._poll)

        def report_callback_exception(self, exc, val, tb):
            logging.error("".join(traceback.format_exception(exc, val, tb)))
            messagebox.showerror("Hata", "Beklenmeyen bir hata oluştu:\n%s\n\nAyrıntı: %s" % (val, LOG_FILE))

        # ---- arayuz
        def _build(self):
            style = ttk.Style(self)
            for th in ("vista", "clam"):
                if th in style.theme_names():
                    style.theme_use(th)
                    break

            def fixed_map(option):
                return [e for e in style.map("Treeview", query_opt=option)
                        if e[:2] != ("!disabled", "!selected")]
            style.map("Treeview", foreground=fixed_map("foreground"),
                      background=fixed_map("background"))

            top = ttk.Frame(self, padding=(10, 10, 10, 4))
            top.pack(fill="x")
            self.scan_btns = []
            for text, cmd in (("Hızlı Tarama", lambda: self.start("quick")),
                              ("Tam Tarama (tüm diskler)", self.confirm_full),
                              ("Klasör Seç ve Tara", self.pick_folder),
                              ("Çalışan Programlar", lambda: self.start("procs")),
                              ("Başlangıç Öğeleri", lambda: self.start("startup"))):
                b = ttk.Button(top, text=text, command=cmd)
                b.pack(side="left", padx=(0, 6))
                self.scan_btns.append(b)
            self.stop_btn = ttk.Button(top, text="Durdur", command=self.stop, state="disabled")
            self.stop_btn.pack(side="left", padx=(12, 0))
            ttk.Button(top, text="Karantina", command=self.open_quarantine).pack(side="right")

            opt = ttk.Frame(self, padding=(10, 0, 10, 4))
            opt.pack(fill="x")
            ttk.Checkbutton(opt, text="Windows Defender'ı da çalıştır (daha güvenilir, daha yavaş)",
                            variable=self.use_defender).pack(side="left")
            admin = is_admin()
            ttk.Label(opt, text="Yönetici modu: %s" % ("Evet" if admin else "Hayır")).pack(side="right")
            if OSNAME == "Windows" and not admin:
                ttk.Button(opt, text="Yönetici olarak yeniden başlat",
                           command=self.relaunch_admin).pack(side="right", padx=8)

            pf = ttk.Frame(self, padding=(10, 2, 10, 2))
            pf.pack(fill="x")
            self.pb = ttk.Progressbar(pf, mode="indeterminate")
            self.pb.pack(fill="x")
            ttk.Label(pf, textvariable=self.status).pack(anchor="w", pady=(2, 0))

            mid = ttk.Frame(self, padding=(10, 4, 10, 4))
            mid.pack(fill="both", expand=True)
            cols = ("durum", "skor", "tur", "yol", "neden")
            self.tree = ttk.Treeview(mid, columns=cols, show="headings", selectmode="extended")
            for c, t, w in (("durum", "Durum", 90), ("skor", "Skor", 50), ("tur", "Tür", 80),
                            ("yol", "Konum (dosya yolu)", 440), ("neden", "Neden", 420)):
                self.tree.heading(c, text=t)
                self.tree.column(c, width=w, anchor="w", stretch=(c in ("yol", "neden")))
            sb = ttk.Scrollbar(mid, orient="vertical", command=self.tree.yview)
            self.tree.configure(yscrollcommand=sb.set)
            self.tree.pack(side="left", fill="both", expand=True)
            sb.pack(side="right", fill="y")
            self.tree.tag_configure("mal", background="#ffd6d6")
            self.tree.tag_configure("sus", background="#fff0cc")
            self.tree.bind("<<TreeviewSelect>>", self.show_details)

            self.detail = tk.Text(self, height=6, wrap="word", state="disabled", relief="flat",
                                  background="#f4f4f4")
            self.detail.pack(fill="x", padx=10, pady=(0, 4))

            bot = ttk.Frame(self, padding=(10, 0, 10, 10))
            bot.pack(fill="x")
            for text, cmd in (("Konumu Aç", self.act_open), ("Yolu Kopyala", self.act_copy),
                              ("Karantinaya Al", self.act_quarantine),
                              ("Güvenli, Yoksay", self.act_ignore),
                              ("Raporu Kaydet", self.act_report)):
                ttk.Button(bot, text=text, command=cmd).pack(side="left", padx=(0, 6))

        # ---- tarama kontrol
        def set_busy(self, busy):
            for b in self.scan_btns:
                b.configure(state="disabled" if busy else "normal")
            self.stop_btn.configure(state="normal" if busy else "disabled")
            if busy:
                self.pb.start(12)
            else:
                self.pb.stop()

        def confirm_full(self):
            if messagebox.askyesno("Tam Tarama",
                                   "Tüm sabit diskler taranacak. Bu işlem disk boyutuna göre "
                                   "uzun sürebilir (30 dakika - birkaç saat).\n\nDevam edilsin mi?"):
                self.start("full")

        def pick_folder(self):
            d = filedialog.askdirectory(title="Taranacak klasörü seçin")
            if d:
                self.start("folder", [d])

        def start(self, mode, paths=None):
            if self.worker is not None and self.worker.is_alive():
                return
            self.clear()
            self.stop_ev.clear()
            self.set_busy(True)
            self.status.set("Başlatılıyor...")
            self.worker = threading.Thread(
                target=self._run, args=(mode, paths, self.use_defender.get()), daemon=True)
            self.worker.start()

        def stop(self):
            self.stop_ev.set()
            self.status.set("Durduruluyor...")

        def _run(self, mode, paths, use_def):
            t0 = time.time()
            text = ""
            try:
                bad = load_bad(BAD_FILE) if os.path.exists(BAD_FILE) else set()
                if mode in ("quick", "full", "folder"):
                    if mode == "quick":
                        paths = quick_targets()
                    elif mode == "full":
                        paths = full_targets()
                    n, flagged = scan_files(paths, bad, self.ignore, self.stop_ev, self.q)
                    extra = 0
                    if use_def and not self.stop_ev.is_set():
                        extra = run_defender(paths, "full" if mode == "full" else "custom",
                                             self.stop_ev, self.q)
                    text = "%d dosya tarandı, %d bulgu" % (n, flagged + extra)
                    total = flagged + extra
                elif mode == "procs":
                    n, flagged = check_processes(bad, self.ignore, self.stop_ev, self.q)
                    text = "%d program incelendi, %d şüpheli" % (n, flagged)
                    total = flagged
                else:
                    n, flagged = check_startup(bad, self.ignore, self.stop_ev, self.q)
                    text = "%d başlangıç öğesi incelendi, %d şüpheli" % (n, flagged)
                    total = flagged
                if self.stop_ev.is_set():
                    text = "Durduruldu. " + text
                elif total == 0:
                    text += " | Bilinen bir tehdit bulunamadı (bu kesin güvenlik garantisi değildir)"
                text += " | Süre: %.0f sn" % (time.time() - t0)
            except Exception as e:
                logging.error(traceback.format_exc())
                self.q.put(("error", "Tarama sırasında hata: %s" % e))
                text = "Hata ile durdu"
            finally:
                self.q.put(("done", text))

        def _poll(self):
            try:
                for _ in range(300):
                    self._handle(self.q.get_nowait())
            except queue.Empty:
                pass
            self.after(100, self._poll)

        def _handle(self, msg):
            kind = msg[0]
            if kind == "progress":
                p = msg[2]
                if len(p) > 90:
                    p = "..." + p[-87:]
                self.status.set("Taranıyor: %s öğe | %s" % (msg[1], p))
            elif kind == "row":
                self.add_row(msg[1])
            elif kind == "status":
                self.status.set(msg[1])
            elif kind == "error":
                messagebox.showwarning("Uyarı", msg[1])
            elif kind == "done":
                self.set_busy(False)
                self.status.set(msg[1])
                self.sort_rows()

        # ---- tablo
        def clear(self):
            self.tree.delete(*self.tree.get_children())
            self.rows.clear()
            self.set_detail("")

        def add_row(self, res):
            tag = "mal" if res["score"] >= 70 else "sus"
            iid = self.tree.insert("", "end", tags=(tag,), values=(
                verdict_tr(res["score"]), res["score"], KIND_TR.get(res["kind"], ""),
                res["path"], "; ".join(res["reasons"])))
            self.rows[iid] = res

        def sort_rows(self):
            items = sorted(self.tree.get_children(), key=lambda i: -self.rows[i]["score"])
            for idx, i in enumerate(items):
                self.tree.move(i, "", idx)

        def set_detail(self, text):
            self.detail.configure(state="normal")
            self.detail.delete("1.0", "end")
            self.detail.insert("1.0", text)
            self.detail.configure(state="disabled")

        def show_details(self, _e=None):
            sel = self.tree.selection()
            if not sel:
                return
            r = self.rows.get(sel[0])
            if not r:
                return
            lines = ["Durum: %s (skor %s)" % (verdict_tr(r["score"]), r["score"]),
                     "Konum: %s" % r["path"]]
            if r.get("sha256"):
                lines.append("SHA-256: %s" % r["sha256"])
            lines.append("Nedenler:")
            lines.extend("  - " + x for x in r["reasons"])
            self.set_detail("\n".join(lines))

        def _selected(self):
            sel = self.tree.selection()
            if not sel:
                messagebox.showinfo("Seçim yok", "Önce listeden bir satır seçin.")
            return sel

        # ---- eylemler
        def act_open(self):
            sel = self._selected()
            if sel:
                try:
                    open_location(self.rows[sel[0]]["path"])
                except Exception as e:
                    messagebox.showerror("Açılamadı", "Konum açılamadı: %s" % e)

        def act_copy(self):
            sel = self._selected()
            if sel:
                self.clipboard_clear()
                self.clipboard_append("\n".join(self.rows[i]["path"] for i in sel))
                self.status.set("Yol panoya kopyalandı")

        def act_quarantine(self):
            sel = self._selected()
            if not sel:
                return
            if not messagebox.askyesno("Karantina", "%d öğe karantinaya alınacak (dosya taşınır, "
                                       "silinmez; Karantina penceresinden geri yüklenebilir).\n\n"
                                       "Devam edilsin mi?" % len(sel)):
                return
            done = 0
            for iid in sel:
                r = self.rows[iid]
                p = r["path"].split("->")[0].strip()
                if not os.path.isfile(p):
                    messagebox.showwarning("Dosya yok", "Bu öğe bir dosya değil veya bulunamadı:\n%s" % p)
                    continue
                try:
                    quarantine_file(p, r["reasons"])
                    self.tree.delete(iid)
                    del self.rows[iid]
                    done += 1
                except PermissionError:
                    messagebox.showerror("Karantina başarısız",
                                         "Dosya kullanımda veya izin yok:\n%s\n\nÇalışan bir programsa "
                                         "Görev Yöneticisi'nden kapatıp tekrar deneyin; gerekirse "
                                         "uygulamayı yönetici olarak açın." % p)
                except Exception as e:
                    messagebox.showerror("Karantina başarısız", "%s\n%s" % (p, e))
            if done:
                self.status.set("%d dosya karantinaya alındı" % done)

        def act_ignore(self):
            sel = self._selected()
            if not sel:
                return
            if not messagebox.askyesno("Güvenli olarak işaretle",
                                       "Bu öğe(ler) güvenli kabul edilip bir daha raporlanmayacak.\n"
                                       "Emin değilseniz önce Karantina'yı tercih edin.\n\nDevam?"):
                return
            for iid in sel:
                r = self.rows[iid]
                self.ignore.add(r.get("sha256") or r["path"])
                self.tree.delete(iid)
                del self.rows[iid]
            save_ignore(self.ignore)

        def act_report(self):
            if not self.rows:
                messagebox.showinfo("Rapor", "Kaydedilecek bulgu yok.")
                return
            fn = filedialog.asksaveasfilename(defaultextension=".txt",
                                              initialfile="antitrojan_rapor.txt",
                                              filetypes=[("Metin", "*.txt")])
            if not fn:
                return
            with open(fn, "w", encoding="utf-8") as f:
                f.write("AntiTrojan raporu - %s\n\n" % datetime.now().strftime("%Y-%m-%d %H:%M"))
                for iid in self.tree.get_children():
                    r = self.rows[iid]
                    f.write("[%s] skor %s | %s | %s\n" % (verdict_tr(r["score"]), r["score"],
                                                         KIND_TR.get(r["kind"], ""), r["path"]))
                    if r.get("sha256"):
                        f.write("    sha256: %s\n" % r["sha256"])
                    for x in r["reasons"]:
                        f.write("    - %s\n" % x)
                    f.write("\n")
            self.status.set("Rapor kaydedildi: %s" % fn)

        def relaunch_admin(self):
            try:
                import ctypes
                script = os.path.abspath(__file__)
                ret = ctypes.windll.shell32.ShellExecuteW(None, "runas", sys.executable,
                                                          '"%s"' % script, None, 1)
                if ret > 32:
                    self.destroy()
            except Exception as e:
                messagebox.showerror("Hata", "Yönetici olarak başlatılamadı: %s" % e)

        # ---- karantina penceresi
        def open_quarantine(self):
            win = tk.Toplevel(self)
            win.title("Karantina")
            win.geometry("860x380")
            tv = ttk.Treeview(win, columns=("yol", "neden", "tarih"), show="headings",
                              selectmode="extended")
            for c, t, w in (("yol", "Eski konum", 380), ("neden", "Neden", 300), ("tarih", "Tarih", 130)):
                tv.heading(c, text=t)
                tv.column(c, width=w, anchor="w")
            tv.pack(fill="both", expand=True, padx=10, pady=10)

            def refresh():
                tv.delete(*tv.get_children())
                for m in list_quarantine():
                    tv.insert("", "end", iid=m["id"], values=(
                        m["orig"], "; ".join(m["reasons"]),
                        datetime.fromtimestamp(m["time"]).strftime("%Y-%m-%d %H:%M")))

            def restore():
                for iid in tv.selection():
                    try:
                        restore_file(iid)
                    except Exception as e:
                        messagebox.showerror("Geri yüklenemedi", str(e), parent=win)
                refresh()

            def delete():
                sel = tv.selection()
                if sel and messagebox.askyesno("Kalıcı sil", "%d dosya kalıcı olarak silinecek. Emin misiniz?" % len(sel),
                                               parent=win):
                    for iid in sel:
                        try:
                            delete_quarantined(iid)
                        except Exception as e:
                            messagebox.showerror("Silinemedi", str(e), parent=win)
                    refresh()

            bf = ttk.Frame(win, padding=(10, 0, 10, 10))
            bf.pack(fill="x")
            ttk.Button(bf, text="Geri Yükle", command=restore).pack(side="left", padx=(0, 6))
            ttk.Button(bf, text="Kalıcı Sil", command=delete).pack(side="left")
            ttk.Button(bf, text="Kapat", command=win.destroy).pack(side="right")
            refresh()


def main():
    if tk is None:
        print("tkinter bulunamadı. Python'u python.org'dan kurarken 'tcl/tk and IDLE' seçeneğini işaretleyin.")
        sys.exit(1)
    App().mainloop()


if __name__ == "__main__":
    main()
