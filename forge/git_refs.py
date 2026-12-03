"""Read-only Git ref resolution and tree extraction helpers."""
from __future__ import annotations

import subprocess
from pathlib import Path


def _git(repo: str | Path, *args: str, stdout=subprocess.PIPE) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", "-C", str(Path(repo).resolve()), *args],
        stdout=stdout,
        stderr=subprocess.PIPE,
        check=False,
        text=False,
    )


def resolve_ref(repo: str | Path, ref: str) -> str:
    """Resolve a Git ref to an object id without changing repository state."""
    if not ref or not ref.strip():
        raise ValueError("git ref must not be empty")
    # Trailing "--" marks end-of-options so a ref value shaped like a git
    # flag (e.g. "--upload-pack=...") is never parsed as one - matching
    # merge_base()/changed_files() below, which already guard with "--".
    # ("git rev-parse --verify" only accepts it after the revision, not
    # before, unlike merge-base/diff.)
    result = _git(repo, "rev-parse", "--verify", f"{ref}^{{commit}}", "--")
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"git ref not found: {ref}" + (f" ({detail})" if detail else ""))
    return result.stdout.decode("ascii", "strict").strip()


def merge_base(repo: str | Path, base_ref: str, head_ref: str) -> str:
    result = _git(repo, "merge-base", "--", base_ref, head_ref)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"git refs have no merge-base: {base_ref}, {head_ref}" + (f" ({detail})" if detail else ""))
    return result.stdout.decode("ascii", "strict").strip()


def changed_files(repo: str | Path, base_ref: str, head_ref: str) -> tuple[str, ...]:
    base = merge_base(repo, base_ref, head_ref)
    result = _git(repo, "diff", "--name-only", "--diff-filter=ACDMRTUXB", "--", base, head_ref)
    if result.returncode != 0:
        detail = result.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"could not compute Git ref diff: {base_ref}, {head_ref}" + (f" ({detail})" if detail else ""))
    return tuple(sorted(line for line in result.stdout.decode("utf-8", "replace").splitlines() if line))


def archive_ref(repo: str | Path, ref: str, destination: str | Path) -> None:
    """Extract the exact committed tree of ``ref`` into ``destination``.

    This used ``git archive``, which applies the ``export-ignore`` and
    ``export-subst`` attributes from the tree's own ``.gitattributes`` (and
    from ``.git/info/attributes``). One line, ``backdoor.py export-ignore``,
    hid a committed file from audit_ref and compare_refs: zero findings,
    and nothing in coverage said a file was missing (reproduced). An audit
    of a ref must see the bytes the commit holds, so blobs are now read with
    ``git ls-tree`` and ``git cat-file --batch``, which apply no attributes.
    Regular files are written byte for byte; symlinks are recreated as links
    (discovery skips any that resolve outside the tree); submodule entries,
    which carry no content here, are skipped as ``git archive`` did.
    """
    # `git` takes options before the tree-ish, so a ref shaped like an
    # option must never reach it: archive_ref("--output=/some/file") once
    # truncated that file (BUG-017). audit_ref passes a resolved commit id.
    if not ref or ref.startswith("-") or ref != ref.strip():
        raise ValueError(f"refusing a git ref shaped like an option or padded with whitespace: {ref!r}")
    target = Path(destination)
    target.mkdir(parents=True, exist_ok=True)
    base = target.resolve()
    listing = _git(repo, "ls-tree", "-r", "-z", "--full-tree", f"{ref}^{{tree}}", "--")
    if listing.returncode != 0:
        detail = listing.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"could not list git ref tree: {ref}" + (f" ({detail})" if detail else ""))
    entries: list[tuple[str, str, str]] = []
    for record in listing.stdout.split(b"\0"):
        if not record:
            continue
        header, _, raw_path = record.partition(b"\t")
        mode, kind, object_id = header.decode("ascii").split(" ")
        path = raw_path.decode("utf-8", "surrogateescape")
        if kind != "blob":
            continue  # submodule (commit) entries hold no content in this repository
        member = Path(path)
        if member.is_absolute() or ".." in member.parts or not member.parts:
            raise ValueError(f"unsafe path in git tree: {path}")
        entries.append((mode, object_id, path))
    if not entries:
        return
    batch = subprocess.run(
        ["git", "-C", str(Path(repo).resolve()), "cat-file", "--batch"],
        input=b"".join(f"{object_id}\n".encode("ascii") for _mode, object_id, _path in entries),
        stdout=subprocess.PIPE, stderr=subprocess.PIPE, check=False,
    )
    if batch.returncode != 0:
        detail = batch.stderr.decode("utf-8", "replace").strip()
        raise ValueError(f"could not read git objects for ref: {ref}" + (f" ({detail})" if detail else ""))
    stream, offset = batch.stdout, 0
    for mode, object_id, path in entries:
        newline = stream.index(b"\n", offset)
        returned_id, kind, size = stream[offset:newline].decode("ascii").split(" ")
        if returned_id != object_id or kind != "blob":
            raise ValueError(f"unexpected git object for {path}: {returned_id} {kind}")
        start = newline + 1
        content = stream[start:start + int(size)]
        offset = start + int(size) + 1
        output = target / path
        output.parent.mkdir(parents=True, exist_ok=True)
        # Never write through a link created by an earlier entry.
        parent = output.parent.resolve()
        if parent != base and base not in parent.parents:
            raise ValueError(f"git tree path escapes the extraction directory: {path}")
        if mode == "120000":
            output.symlink_to(content.decode("utf-8", "surrogateescape"))
        else:
            output.write_bytes(content)
            if mode == "100755":
                output.chmod(0o755)
