"""Dump what MemProcFS shows of a memory image's processes as JSON.

usage: python -I memprocfs_dump.py <memprocfs_dir> <image>

Prints one JSON object: {"processes": [...]}, each process with the fields
MemProcFS gives through its Python API (pid, ppid, name, session, cmdline,
image_path, kernel_path), its user-mode modules (base, size, path), its
threads (tid, ethread, start, win32start, create as a FILETIME), its VADs
(start, end, type, protection, text) and its handles (value, access, type,
object, text), each as the API's maps give them. A field MemProcFS cannot
give is left out, never written as a placeholder, so the scorer counts it
as missed rather than wrong. The symbol server is disabled: symbols come
from MemProcFS's offline database and, for threads, handles and VADs, the
kernel's PDB in MemProcFS's Symbols folder (ntkrnlmp.pdb/<GUID><age>/).
"""
import json
import sys

mpfs_dir, image = sys.argv[1:3]
sys.path.insert(0, mpfs_dir)
import memprocfs  # noqa: E402

USER_TOP = 0x800000000000

vmm = memprocfs.Vmm(["-device", image, "-disable-symbolserver", "-waitinitialize"])
out = []
for p in sorted(vmm.process_list(), key=lambda p: p.pid):
    row = {"pid": p.pid, "ppid": p.ppid, "name": p.name}
    for key, attr in (("session", "session"), ("cmdline", "cmdline"), ("image_path", "pathuser"), ("kernel_path", "pathkernel")):
        try:
            value = getattr(p, attr)
        except Exception:
            continue
        if value is not None and value != "":
            row[key] = value
    try:
        row["modules"] = [{"base": m.base, "size": m.image_size, "path": m.fullname}
                          for m in sorted(p.module_list(), key=lambda m: m.base) if m.base < USER_TOP]
    except Exception:
        pass
    try:
        row["threads"] = [{"tid": t["tid"], "ethread": t["va-ethread"], "start": t["va-start"],
                           "win32start": t["va-win32start"], "create": t["time-create"]}
                          for t in p.maps.thread()]
    except Exception:
        pass
    try:
        row["vads"] = [{"start": v["start"], "end": v["end"], "type": v["type"].strip(),
                        "protection": v["protection"], "text": v["tag"]} for v in p.maps.vad()]
    except Exception:
        pass
    try:
        row["handles"] = [{"value": h["handle"], "access": h["access"], "type": h["type"],
                           "object": h["va-object"], "text": h["tag"]} for h in p.maps.handle()]
    except Exception:
        pass
    out.append(row)
vmm.close()
json.dump({"processes": out}, sys.stdout, indent=1)
sys.stdout.write("\n")
