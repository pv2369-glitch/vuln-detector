"""Fetch one commit of a GitHub repository into a temp folder, safely.

The repository is untrusted. We only fetch and read files: no hooks run on fetch, no submodules,
no LFS downloads, symlinks are checked out as plain files, and only https is allowed.
"""
import base64
import os
import shutil
import subprocess


class RepoError(Exception):
    """Permanent problem with the repository (not found, too big, empty). Not retried."""


_GIT_ENV = {
    "GIT_TERMINAL_PROMPT": "0",
    "GIT_LFS_SKIP_SMUDGE": "1",
    "GIT_CONFIG_NOSYSTEM": "1",
    "GIT_ASKPASS": "/bin/true",
    "HOME": "/tmp",
}
_SAFE_CONFIG = [
    "-c", "core.symlinks=false",
    "-c", "core.hooksPath=/dev/null",
    "-c", "protocol.allow=never",
    "-c", "protocol.https.allow=always",
    "-c", "submodule.recurse=false",
    "-c", "advice.detachedHead=false",
]


def _auth_config(token):
    if not token:
        return []
    basic = base64.b64encode(f"x-access-token:{token}".encode()).decode()
    return ["-c", f"http.extraHeader=Authorization: Basic {basic}"]


def _git(args, cwd=None, token=None, timeout=180):
    env = dict(os.environ)
    env.update(_GIT_ENV)
    cmd = ["git"] + _SAFE_CONFIG + _auth_config(token) + args
    proc = subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=timeout)
    if proc.returncode != 0:
        msg = (proc.stderr or proc.stdout).strip().splitlines()
        # Never echo the command (it can hold the token); only git's own last error line.
        raise subprocess.CalledProcessError(proc.returncode, "git " + args[0], stderr=msg[-1] if msg else "")
    return proc.stdout


def clone_url(owner, name):
    return f"https://github.com/{owner}/{name}.git"


def resolve_head(owner, name, ref=None, token=None, timeout=60):
    """Commit SHA of `ref` (branch) or of the default branch. Raises RepoError if the repo can't be read."""
    try:
        out = _git(["ls-remote", "--symref", clone_url(owner, name)] + ([f"refs/heads/{ref}"] if ref else ["HEAD"]),
                   token=token, timeout=timeout)
    except subprocess.CalledProcessError as e:
        raise RepoError(f"Repository not found or not accessible ({e.stderr})")
    for line in out.splitlines():
        parts = line.split("\t")
        if len(parts) == 2 and not parts[0].startswith("ref:"):
            return parts[0]
    raise RepoError("Branch not found or repository is empty")


def remove_tree(path):
    """rmtree that also removes read-only files (git marks its object files read-only)."""
    import stat

    def _fix(func, p, *_):
        try:
            os.chmod(p, stat.S_IWRITE)
            func(p)
        except OSError:
            pass
    shutil.rmtree(path, onerror=_fix) if os.path.exists(path) else None


def _dir_size_mb(path):
    total = 0
    for root, dirs, files in os.walk(path):
        if ".git" in dirs:
            dirs.remove(".git")
        for f in files:
            try:
                total += os.lstat(os.path.join(root, f)).st_size
            except OSError:
                pass
    return total / (1024 * 1024)


def changes_since(dest, old_sha, timeout=60):
    """Changed and deleted paths between old_sha and the checked-out commit, or None if old_sha can't be fetched."""
    try:
        _git(["fetch", "-q", "--depth", "1", "--no-tags", "origin", old_sha], cwd=dest, timeout=timeout)
        out = _git(["diff", "--name-status", "--no-renames", "-z", old_sha, "HEAD"], cwd=dest, timeout=timeout)
    except (subprocess.TimeoutExpired, subprocess.CalledProcessError):
        return None
    parts = out.split("\0")
    pairs = list(zip(parts[0::2], parts[1::2]))
    return [p for s, p in pairs if s != "D"], [p for s, p in pairs if s == "D"]


def copy_files(src, dest, paths):
    remove_tree(dest)
    os.makedirs(dest)
    for path in paths:
        source = os.path.join(src, path)
        if os.path.isfile(source) and not os.path.islink(source):
            os.makedirs(os.path.dirname(os.path.join(dest, path)), exist_ok=True)
            shutil.copyfile(source, os.path.join(dest, path))


def fetch_commit(owner, name, sha, dest, token=None, timeout=180, max_mb=300):
    """Shallow-fetch exactly one commit into dest. Returns dest."""
    remove_tree(dest)
    os.makedirs(dest)
    try:
        _git(["init", "-q", dest], timeout=30)
        _git(["remote", "add", "origin", clone_url(owner, name)], cwd=dest, timeout=30)
        _git(["fetch", "-q", "--depth", "1", "--no-tags", "origin", sha], cwd=dest, token=token, timeout=timeout)
        _git(["checkout", "-q", "FETCH_HEAD"], cwd=dest, timeout=timeout)
    except subprocess.TimeoutExpired:
        raise RepoError(f"Clone took longer than {timeout}s")
    except subprocess.CalledProcessError as e:
        raise RepoError(f"Could not fetch commit {sha[:12]} ({e.stderr})")
    size = _dir_size_mb(dest)
    if size > max_mb:
        raise RepoError(f"Repository is {size:.0f} MB; the limit is {max_mb} MB")
    return dest
