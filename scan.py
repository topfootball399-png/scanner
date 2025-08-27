# mini_virus_scanner.py
"""
Учебный мини-сканер.
Запуск:
    python mini_virus_scanner.py --path . --report report.json
Опции:
    --path PATH         : корневая папка для сканирования (по умолчанию .)
    --report FILE       : сохранить JSON-отчет
    --quarantine        : переместить подозрительные файлы в ./quarantine (только если вы уверены)
    --maxsize MB        : порог "большого файла" (по умолчанию 10 MB)
    --extensions LIST   : дополнительные расширения считать исполняемыми, через запятую
"""
import os, sys, argparse, json, shutil
from hashlib import sha256

SUSPICIOUS_KEYWORDS = ["eval(", "exec(", "base64", "subprocess", "os.system", "Popen(", "powershell", "Invoke-Expression", "CreateRemoteThread"]
EXECUTABLE_EXTS = {".exe",".dll",".bat",".cmd",".sh",".ps1",".com",".scr"}

def is_text_file(path, blocksize=512):
    try:
        with open(path, 'rb') as f:
            chunk = f.read(blocksize)
            if b'\0' in chunk:
                return False
            # heuristics — try decode
            try:
                chunk.decode('utf-8')
                return True
            except Exception:
                try:
                    chunk.decode('latin-1')
                    return True
                except Exception:
                    return False
    except Exception:
        return False

def sha256sum(path):
    h = sha256()
    with open(path,'rb') as f:
        for chunk in iter(lambda: f.read(8192), b''):
            h.update(chunk)
    return h.hexdigest()

def scan_file(path, maxsize_bytes):
    issues = []
    try:
        st = os.stat(path)
    except Exception as e:
        return ["cannot_stat:"+str(e)]
    size = st.st_size
    if size > maxsize_bytes:
        issues.append(f"large_file:{size}B")
    name = os.path.basename(path)
    if name.startswith("."):
        issues.append("hidden_file")
    ext = os.path.splitext(name)[1].lower()
    if ext in EXECUTABLE_EXTS:
        issues.append(f"ext_exec:{ext}")
    # check header for PE (MZ)
    try:
        with open(path,'rb') as f:
            head = f.read(2)
            if head==b"MZ":
                issues.append("pe_header")
    except Exception:
        pass
    # if text, search suspicious keywords
    if is_text_file(path):
        try:
            with open(path,'r',errors='ignore') as f:
                text = f.read()
            for kw in SUSPICIOUS_KEYWORDS:
                if kw in text:
                    issues.append("susp_keyword:"+kw)
            # detect long one-liners with base64-like long runs
            if "base64" in text and len(text)>200:
                issues.append("embedded_base64_large")
        except Exception:
            pass
    return issues

def walk_and_scan(root, maxsize_mb, quarantine=False):
    maxsize_bytes = maxsize_mb * 1024 * 1024
    report = []
    quarantine_dir = os.path.join(root, "quarantine")
    if quarantine and not os.path.exists(quarantine_dir):
        os.makedirs(quarantine_dir, exist_ok=True)
    for dirpath, dirnames, filenames in os.walk(root):
        # skip quarantine itself
        if os.path.abspath(dirpath).startswith(os.path.abspath(quarantine_dir)):
            continue
        for fn in filenames:
            full = os.path.join(dirpath, fn)
            # skip scanning the report file if inside root and named same as target
            try:
                issues = scan_file(full, maxsize_bytes)
            except Exception as e:
                issues = [f"scan_error:{e}"]
            if issues:
                rec = {
                    "path": full,
                    "size": os.path.getsize(full) if os.path.exists(full) else None,
                    "sha256": None,
                    "issues": issues
                }
                try:
                    rec["sha256"] = sha256sum(full)
                except Exception:
                    rec["sha256"] = None
                report.append(rec)
                if quarantine:
                    # move file to quarantine (rename to avoid collisions)
                    try:
                        base = os.path.basename(full)
                        dest = os.path.join(quarantine_dir, base)
                        i = 1
                        while os.path.exists(dest):
                            dest = os.path.join(quarantine_dir, f"{base}.{i}")
                            i+=1
                        shutil.move(full, dest)
                        rec["quarantined_to"] = dest
                    except Exception as e:
                        rec["quarantine_error"] = str(e)
    return report

def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--path", default=".")
    parser.add_argument("--report", default=None)
    parser.add_argument("--quarantine", action="store_true")
    parser.add_argument("--maxsize", type=float, default=10.0, help="MB threshold for large files")
    parser.add_argument("--extensions", default="", help="comma-separated additional executable extensions (e.g. .py,.jar)")
    args = parser.parse_args()

    if args.extensions:
        for ex in args.extensions.split(","):
            ex = ex.strip().lower()
            if ex and not ex.startswith("."):
                ex = "."+ex
            if ex:
                EXECUTABLE_EXTS.add(ex)

    root = args.path
    print(f"Сканирование {root} (large>{args.maxsize} MB). Quarantine={args.quarantine}")
    report = walk_and_scan(root, args.maxsize, quarantine=args.quarantine)
    print(f"Найдено подозрительных файлов: {len(report)}")
    if args.report:
        try:
            with open(args.report,'w',encoding='utf-8') as f:
                json.dump(report,f,indent=2,ensure_ascii=False)
            print("Отчет сохранен в", args.report)
        except Exception as e:
            print("Не удалось сохранить отчет:", e)
    else:
        print(json.dumps(report, indent=2, ensure_ascii=False))

if __name__=="__main__":
    main()
