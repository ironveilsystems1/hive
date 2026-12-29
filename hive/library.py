"""library.py -- the themes and plugins a Hive keeps for the WASP VMs (2.0).

THE TRUST DECISION IS NOT MADE HERE. A Hive that anybody can break into, and
whose files every site then runs, would be the best target on the network. So a
VM takes nothing from here on the Hive's word: it installs a package only when
the package carries a signature made on the operator's own computer, with a key
this server has never held, or when somebody at the VM types the SHA-256 they
read on that computer. wasp-library.sh on the VM says no to everything else,
and nothing is installed unless somebody on the VM asks for it.

What is checked here is for the person uploading: that it is a zip of one theme
or plugin (not the vendor's download with the real zip inside), that it does not
unpack over other files, and what in it deserves a look.
"""
import hashlib
import json
import os
import re
import subprocess
import tempfile
import zipfile

MAX_FILES = 30000
MAX_UNPACKED = 1536 * 1024 * 1024
SLUG_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$")
# Words in PHP that a theme or plugin seldom has an honest use for. A note for
# the operator, not a verdict: the VM scans the package with its full rules.
LOOK = (
    (re.compile(rb"eval\s*\(\s*(?:gzinflate|gzuncompress|str_rot13|base64_decode)\s*\(", re.I), "runs hidden code (eval of encoded text)"),
    (re.compile(rb"class\.(?:theme|plugin)-modules\.php|wp-vcd|WP_V_CD", re.I), "carries marks of WP-VCD, which comes with pirated themes"),
    (re.compile(rb"(?:assert|create_function)\s*\(\s*(?:\$_(?:GET|POST|REQUEST|COOKIE)|base64_decode)", re.I), "runs what a visitor sends"),
    (re.compile(rb"\$_(?:GET|POST|REQUEST|COOKIE)\s*\[[^\]]+\]\s*\(", re.I), "calls a function a visitor names"),
    (re.compile(rb"\b(?:nulled by|gpldl|weadown|themelock|babiato)\b", re.I), "names a site that spreads pirated copies"),
)


class Refused(ValueError):
    """Why a file is not accepted, in words for the person uploading it."""


def _header(data, field):
    m = re.search(rb"^[ \t/*#@]*" + field + rb":(.*)$", data[:8192], re.M | re.I)
    if not m:
        return ""
    v = m.group(1).strip().rstrip(b"*/").strip()
    return re.sub(r"[^ -~\u00a0-\uffff]", "", v.decode("utf-8", "replace"))[:120]


def inspect(path):
    """{kind, slug, name, version, files, unpacked, notes} or Refused."""
    try:
        z = zipfile.ZipFile(path)
        infos = z.infolist()
    except (zipfile.BadZipFile, zipfile.LargeZipFile, OSError, ValueError, NotImplementedError):
        raise Refused("this is not a zip file, or it is damaged")
    if not infos:
        raise Refused("the zip is empty")
    if len(infos) > MAX_FILES:
        raise Refused("more than %d files" % MAX_FILES)
    if sum(i.file_size for i in infos) > MAX_UNPACKED:
        raise Refused("it unpacks to more than %d MB" % (MAX_UNPACKED // 1048576))
    tops, names = set(), []
    for i in infos:
        n = i.filename
        if n.startswith("/") or "\\" in n or "\0" in n or ".." in n.split("/") or re.match(r"^[A-Za-z]:", n):
            raise Refused("a path in it leads outside its own folder: %r" % n[:80])
        if (i.external_attr >> 16) & 0o170000 == 0o120000:
            raise Refused("it holds a symbolic link: %r" % n[:80])
        if i.flag_bits & 1:
            raise Refused("it is protected with a password")
        if n.startswith("__MACOSX/") or n.endswith("/.DS_Store"):
            continue
        tops.add(n.split("/", 1)[0])
        names.append(i)
    inner = [i.filename for i in names if i.filename.lower().endswith(".zip")]
    single = len(tops) == 1 and any("/" in i.filename for i in names)
    slug = next(iter(tops)) if single else ""
    if single and not SLUG_RE.match(slug):
        raise Refused("its folder has a name WordPress would not use: %r" % slug[:80])

    def read(i, n=8192):
        try:
            with z.open(i) as fh:
                return fh.read(n)
        except Exception:  # noqa: BLE001 -- damaged, or an unknown compression
            raise Refused("a file in it cannot be read: %r" % i.filename[:80])

    kind = name = version = ""
    if single:
        by = {i.filename: i for i in names}
        css = by.get(slug + "/style.css")
        if css is not None:
            d = read(css)
            name = _header(d, b"Theme Name")
            if name:
                kind, version = "theme", _header(d, b"Version")
        if not kind:
            for fn, i in sorted(by.items()):
                if fn.count("/") == 1 and fn.lower().endswith(".php"):
                    d = read(i)
                    name = _header(d, b"Plugin Name")
                    if name:
                        kind, version = "plugin", _header(d, b"Version")
                        break
    if not kind:
        if inner:
            raise Refused("this is the vendor's whole download, not the installable file. Unpack it and upload the zip inside: "
                          + ", ".join(sorted(inner)[:4])[:200])
        raise Refused("no theme or plugin in it: a theme has NAME/style.css with a Theme Name, a plugin NAME/*.php with a Plugin Name")
    notes = []
    if not version:
        notes.append("It does not say which version it is.")
    for i in names:
        low = i.filename.lower()
        if re.search(r"\.(?:php\d?|phtml|phar)$", low):
            if i.file_size > 5 * 1048576:
                notes.append("%s: a PHP file of %d MB" % (i.filename[-120:], i.file_size // 1048576))
                continue
            data = read(i, 5 * 1048576)
            for rx, why in LOOK:
                if rx.search(data):
                    notes.append("%s: %s" % (i.filename[-120:], why))
        elif re.search(r"\.(?:exe|dll|so|sh|bat|ps1|jar|elf)$", low):
            notes.append("%s: a program, not something WordPress runs" % i.filename[-120:])
    return {"kind": kind, "slug": slug, "name": name, "version": version[:40], "files": len(names),
            "unpacked": sum(i.file_size for i in names), "notes": notes[:12], "notes_total": len(notes)}


def check_signature(path, sig, pubkey):
    """none | unchecked (this Hive has no key to check with) | good | bad"""
    if not sig:
        return "none"
    if not pubkey:
        return "unchecked"
    fd, tmp = tempfile.mkstemp(suffix=".minisig")
    try:
        with os.fdopen(fd, "w") as fh:
            fh.write(sig)
        r = subprocess.run(["minisign", "-Vqm", path, "-x", tmp, "-P", pubkey], capture_output=True, timeout=60)
        return "good" if r.returncode == 0 else "bad"
    except (OSError, subprocess.SubprocessError):
        return "unchecked"
    finally:
        os.unlink(tmp)


def clean_sig(text):
    """A minisign signature is four short lines and nothing else."""
    lines = [l.rstrip() for l in text.replace("\r\n", "\n").strip().split("\n")]
    if (len(text) > 2000 or len(lines) != 4 or not lines[0].startswith("untrusted comment:")
            or not lines[2].startswith("trusted comment:")
            or not re.fullmatch(r"[A-Za-z0-9+/=]{90,120}", lines[1]) or not re.fullmatch(r"[A-Za-z0-9+/=]{80,100}", lines[3])
            # minisign itself puts tabs in the trusted comment (2.6).
            or not all(c.isprintable() or c == "\t" for l in lines for c in l)):
        raise Refused("that is not a .minisig file")
    return "\n".join(lines) + "\n"


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for b in iter(lambda: fh.read(1 << 20), b""):
            h.update(b)
    return h.hexdigest()


def row_public(r):
    return {"sha256": r["sha"], "kind": r["kind"], "slug": r["slug"], "name": r["name"], "version": r["version"],
            "size": r["size"], "files": r["files"], "at": r["at"], "by": r["by"], "nodes": json.loads(r["nodes"]) if r["nodes"] else None,
            "signature": r["sig_state"], "notes": json.loads(r["notes"] or "[]")}


def allowed(r, node):
    return not r["nodes"] or node in json.loads(r["nodes"])
