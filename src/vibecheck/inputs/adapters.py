"""
Input adapters. Four ways in, one :class:`SourceBundle` out.

Each adapter declares only the capabilities it can genuinely back, because the
orchestrator decides what to run from that declaration. An adapter that
overstates itself produces a report full of checks that silently did nothing.
"""

from __future__ import annotations

import json
import subprocess
import tempfile
from collections.abc import Iterator
from pathlib import Path

from ..fetch import SafeClient, validate_url
from ..models import Capability, RepoMeta, SourceBundle
from .archive_safe import extract

# Directories that are never worth walking.
SKIP_DIRS = {
    ".git", "node_modules", ".next", ".nuxt", "dist", "build", ".venv", "venv",
    "__pycache__", ".pytest_cache", ".mypy_cache", "vendor", ".turbo", ".cache",
    "coverage", ".svelte-kit", "out", ".vercel", ".netlify",
}
TEXT_SUFFIXES = {
    ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs", ".json", ".html", ".htm",
    ".css", ".scss", ".md", ".mdx", ".py", ".rb", ".go", ".rs", ".php", ".java",
    ".yml", ".yaml", ".toml", ".env", ".sh", ".sql", ".svelte", ".vue", ".astro",
    ".txt", ".prisma", ".graphql",
}
MAX_READ_BYTES = 1_500_000


def iter_source_files(root: Path, *, limit: int = 8000) -> Iterator[Path]:
    """Walk a source tree, skipping build output and dependency trees."""
    count = 0
    for path in sorted(root.rglob("*")):
        if count >= limit:
            return
        if path.is_dir():
            continue
        if any(part in SKIP_DIRS for part in path.parts):
            continue
        if path.is_symlink():
            continue
        count += 1
        yield path


def read_text(path: Path) -> str:
    """Read a file as text, bounded, never raising on encoding."""
    try:
        if path.stat().st_size > MAX_READ_BYTES:
            with path.open("rb") as fh:
                raw = fh.read(MAX_READ_BYTES)
        else:
            raw = path.read_bytes()
    except OSError:
        return ""
    return raw.decode("utf-8", errors="replace")


def load_manifest(root: Path) -> dict:
    """Parse package.json / pyproject / requirements into a common shape."""
    manifest: dict = {}
    pkg = root / "package.json"
    if pkg.is_file():
        try:
            data = json.loads(read_text(pkg) or "{}")
        except json.JSONDecodeError:
            data = {}
        manifest["package.json"] = data
        manifest.setdefault("name", data.get("name", ""))
        manifest.setdefault("author", data.get("author", ""))
        manifest["dependencies"] = {
            **(data.get("dependencies") or {}),
            **(data.get("devDependencies") or {}),
        }
        manifest["scripts"] = data.get("scripts") or {}
    pyproject = root / "pyproject.toml"
    if pyproject.is_file():
        manifest["pyproject.toml"] = read_text(pyproject)
    reqs = root / "requirements.txt"
    if reqs.is_file():
        manifest["requirements.txt"] = read_text(reqs)
    return manifest


# ── Local path ────────────────────────────────────────────────────────────


def _git(root: Path, *args: str) -> str:
    try:
        proc = subprocess.run(
            ["git", "-C", str(root), *args],
            capture_output=True, text=True, timeout=20, check=False,
        )
        return proc.stdout.strip() if proc.returncode == 0 else ""
    except (OSError, subprocess.SubprocessError):
        return ""


def local_git_meta(root: Path) -> RepoMeta | None:
    if not (root / ".git").exists():
        return None
    meta = RepoMeta(provider="local-git")
    meta.default_branch = _git(root, "rev-parse", "--abbrev-ref", "HEAD")
    count = _git(root, "rev-list", "--count", "HEAD")
    meta.commit_count = int(count) if count.isdigit() else None
    authors = _git(root, "log", "--format=%an <%ae>", "-n", "400")
    seen: list[str] = []
    for line in authors.splitlines():
        line = line.strip()
        if line and line not in seen:
            seen.append(line)
    meta.authors = seen[:40]
    # AI co-author trailers are the clearest attribution signal there is.
    trailers = _git(root, "log", "--format=%(trailers:key=Co-Authored-By)", "-n", "400")
    ai: list[str] = []
    for line in trailers.splitlines():
        low = line.lower()
        if any(k in low for k in ("claude", "copilot", "cursor", "codex", "devin", "gpt", "aider")):
            cleaned = line.split(":", 1)[-1].strip()
            if cleaned and cleaned not in ai:
                ai.append(cleaned)
    meta.ai_coauthors = ai[:20]
    remote = _git(root, "config", "--get", "remote.origin.url")
    if remote:
        meta.name = remote.rstrip("/").split("/")[-1].removesuffix(".git")
        parts = remote.rstrip("/").removesuffix(".git").split("/")
        if len(parts) >= 2:
            meta.owner = parts[-2].split(":")[-1]
    return meta


def from_path(path: str, *, runtime: bool = False) -> SourceBundle:
    root = Path(path).expanduser().resolve()
    if not root.is_dir():
        raise ValueError(f"{root} is not a directory")
    caps = {Capability.SOURCE}
    meta = local_git_meta(root)
    if meta:
        caps.add(Capability.REPO_META)
    if runtime:
        caps.add(Capability.RUNTIME)
    return SourceBundle(
        kind="path", label=str(root), root=str(root), repo=meta,
        manifest=load_manifest(root), capabilities=caps,
    )


# ── Archive ───────────────────────────────────────────────────────────────


def from_archive(path: str) -> SourceBundle:
    archive = Path(path).expanduser().resolve()
    if not archive.is_file():
        raise ValueError(f"{archive} is not a file")
    tmp = Path(tempfile.mkdtemp(prefix="vibecheck-archive-"))
    result = extract(archive, tmp)

    # A tarball of a repo is usually one wrapper directory deep.
    root = result.root
    entries = [p for p in root.iterdir() if not p.name.startswith(".")]
    if len(entries) == 1 and entries[0].is_dir():
        root = entries[0]

    notes = [f"extracted {result.files} files"]
    if result.skipped:
        notes.append(f"skipped {len(result.skipped)} unsafe entries")
    return SourceBundle(
        kind="zip" if archive.suffix == ".zip" else "tarball",
        label=archive.name, root=str(root), manifest=load_manifest(root),
        capabilities={Capability.SOURCE}, notes=notes,
    )


# ── Live URL ──────────────────────────────────────────────────────────────


def from_url(url: str, *, ownership_verified: bool = False,
             allow_private: bool = False) -> SourceBundle:
    if "://" not in url:
        # Localhost dev servers are plain http; everything else defaults to https.
        scheme = "http" if allow_private else "https"
        url = f"{scheme}://{url}"
    normalised, host = validate_url(url, allow_private=allow_private)
    caps = {Capability.LIVE_URL}
    if ownership_verified:
        caps.add(Capability.OWNERSHIP_VERIFIED)
    return SourceBundle(
        kind="url", label=normalised, live_url=normalised,
        base_host=host, capabilities=caps,
    )


# ── Public GitHub ─────────────────────────────────────────────────────────


GITHUB_API = "https://api.github.com"


def from_github(slug: str, *, client: SafeClient | None = None) -> SourceBundle:
    """``owner/repo`` -> tarball of the default branch plus REST metadata."""
    slug = slug.strip().removeprefix("https://github.com/").strip("/")
    if slug.count("/") != 1:
        raise ValueError(f"expected owner/repo, got {slug!r}")
    owner, name = slug.split("/")

    owns_client = client is None
    client = client or SafeClient()
    try:
        meta = RepoMeta(provider="github", owner=owner, name=name)
        info = client.get(f"{GITHUB_API}/repos/{owner}/{name}",
                          headers={"Accept": "application/vnd.github+json"})
        if info.status == 404:
            raise ValueError(f"{slug} not found (private repos are out of scope)")
        if info.status == 403:
            raise ValueError("GitHub API rate limit reached; retry later")
        if info.status != 200:
            raise ValueError(f"GitHub API returned {info.status} for {slug}")
        data = json.loads(info.text)
        meta.default_branch = data.get("default_branch") or "main"
        meta.stars = data.get("stargazers_count")
        meta.pushed_at = data.get("pushed_at")
        meta.license = ((data.get("license") or {}) or {}).get("spdx_id")

        tarball = client.get(
            f"{GITHUB_API}/repos/{owner}/{name}/tarball/{meta.default_branch}"
        )
        if tarball.status != 200:
            raise ValueError(f"could not download tarball for {slug} ({tarball.status})")

        tmp = Path(tempfile.mkdtemp(prefix="vibecheck-gh-"))
        archive_path = tmp / "repo.tar.gz"
        archive_path.write_bytes(tarball.content)
        result = extract(archive_path, tmp / "src")
        archive_path.unlink(missing_ok=True)

        root = result.root
        entries = [p for p in root.iterdir() if not p.name.startswith(".")]
        if len(entries) == 1 and entries[0].is_dir():
            root = entries[0]

        return SourceBundle(
            kind="github", label=f"{owner}/{name}", root=str(root),
            repo=meta, manifest=load_manifest(root),
            capabilities={Capability.SOURCE, Capability.REPO_META},
            notes=[f"extracted {result.files} files from {meta.default_branch}"],
        )
    finally:
        if owns_client:
            client.close()
