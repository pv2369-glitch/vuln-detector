"""Admin helpers, vulnerable on purpose."""
import hashlib
import subprocess

ADMIN_TOKEN = "demo-admin-token-123456"


def backup(folder):
    return subprocess.run("tar czf /tmp/backup.tgz " + folder, shell=True)


def legacy_signature(data):
    return hashlib.md5(data).hexdigest()
