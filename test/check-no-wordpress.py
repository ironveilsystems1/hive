#!/usr/bin/env python3
"""check-no-wordpress.py — the Hive's installer builds a Hive, and nothing else.

lib/ began as a copy of WASP's installer, which builds WordPress VMs. Its
WordPress parts were removed when the Hive moved to its own repository (WASP
10.51 / WASP-Hive 1.0). A leftover that runs -- staging payload/, writing
vars.sh for install-wordpress.sh, checking container tags -- would fail on a
tree that has none of those files, or put WordPress pieces onto a Hive.

This fails on executable references to the WordPress side in install.sh and
lib/*.sh (comments are left alone: some explain where a part came from).
"""
import os, re, sys, glob

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
PATTERNS = [
    r'payload/', r'install-wordpress', r'/etc/wp-install/vars\.sh', r'wp-hardening\.sh',
    r'WP_DOMAIN', r'WP_ADMIN_SLUG', r'PROXY_IP', r'CS_ENFORCEMENT', r'docker\.io/',
    r'WASP_ROLE:-wordpress', r'== "wordpress"',
]
bad = []
for f in ['install.sh'] + sorted(glob.glob(os.path.join(ROOT, 'lib', '*.sh'))):
    p = f if os.path.isabs(f) else os.path.join(ROOT, f)
    for n, line in enumerate(open(p, encoding='utf-8'), 1):
        code = line.split('#', 1)[0] if not line.lstrip().startswith('#') else ''
        for pat in PATTERNS:
            if re.search(pat, code):
                bad.append('%s:%d: %s' % (os.path.relpath(p, ROOT), n, line.strip()[:110]))
if bad:
    print('check-no-wordpress: FAIL — WordPress parts in the Hive installer:')
    for b in bad[:40]:
        print('  ' + b)
    sys.exit(1)
print('check-no-wordpress: CLEAN')
