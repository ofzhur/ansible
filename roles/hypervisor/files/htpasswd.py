# Copyright (c) 2026 Oleg Zhurko <oleg@zhurko.de>
# MIT License (see LICENSE)

"""htpasswd.py FILE USER GROUP, the password on stdin: writes FILE, USER with
the password's bcrypt hash, unless it holds that already."""
import os
import shutil
import sys

import bcrypt

path, user, group = sys.argv[1:]
password = sys.stdin.buffer.read()
try:
    with open(path) as f:
        name, _, digest = f.read().strip().partition(':')
    if name == user and bcrypt.checkpw(password, digest.encode()):
        sys.exit(0)
except (FileNotFoundError, ValueError):
    pass
new = path + '.new'
if os.path.exists(new):
    os.unlink(new)
with open(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), 'w') as f:
    f.write('%s:%s\n' % (user, bcrypt.hashpw(password, bcrypt.gensalt(10)).decode()))
shutil.chown(new, 'root', group)
os.chmod(new, 0o640)
os.rename(new, path)
print('changed')
