# Copyright 2026 Elastic N.V.
# Licensed under the MIT License. See LICENSE file in the project root for details.

"""
Compare two versions of a PyPI, npm, or NuGet package without installing them.

Usage:
    python package_diff.py <package> <version1> <version2>
    python package_diff.py --npm <package> <version1> <version2>
    python package_diff.py --nuget <package> <version1> <version2>
    python package_diff.py --local <archive1> <archive2> [-n NAME]

Examples:
    python package_diff.py requests 2.31.0 2.32.0
    python package_diff.py --nuget Serilog 4.0.0 4.0.1
    python package_diff.py --local old.tar.gz new.tar.gz -n mypackage

For NuGet packages, changed .dll/.exe assemblies are decompiled to C# with
``ilspycmd`` (``dotnet tool install -g ilspycmd``) when it is installed.
"""

from __future__ import annotations

import argparse
import difflib
import hashlib
import io
import json
import logging
import os
import shutil
import subprocess
import tarfile
import tempfile
import urllib.error
import urllib.request
import zipfile
import zlib
from pathlib import Path

PYPI_VERSION_URL = "https://pypi.org/pypi/{package}/{version}/json"
NPM_REGISTRY_URL = "https://registry.npmjs.org"
NUGET_FLAT_CONTAINER = "https://api.nuget.org/v3-flatcontainer"
NUGET_DOWNLOAD_TIMEOUT = 120

ILSPY_TIMEOUT = 120
MAX_DECOMPILED_ASSEMBLIES = 20
ASSEMBLY_SUFFIXES = (".dll", ".exe")
DECOMPILED_SUFFIX = ".decompiled.cs"

# Packaging artifacts that change on every release and carry no code.
NUGET_NOISE_FILES = {".signature.p7s", "[Content_Types].xml", "_rels/.rels"}
NUGET_NOISE_PREFIXES = ("package/services/metadata/core-properties/",)

log = logging.getLogger("monitor.diff")


def _pick_best_wheel(wheels: list[dict]) -> dict:
    """Pick the most diffable wheel from a list of wheel file entries.

    Prefers pure-Python universal wheels (py3-none-any) because they contain
    only text files and are consistent across platforms.  Falls back to the
    first available wheel.
    """
    for w in wheels:
        fn = w["filename"].lower()
        if "py3-none-any" in fn or "py2.py3-none-any" in fn:
            return w
    return wheels[0]


def download_package(
    package: str, version: str, dest: Path, packagetype: str | None = None,
) -> Path:
    """Download a specific version of a package directly from the PyPI JSON API.

    When *packagetype* is given (e.g. ``"bdist_wheel"`` or ``"sdist"``), only
    that type is considered — raises RuntimeError if unavailable.  Otherwise
    prefers wheel, falls back to sdist.
    """
    dest.mkdir(parents=True, exist_ok=True)
    url = PYPI_VERSION_URL.format(package=package, version=version)
    print(f"Fetching metadata for {package}=={version}...")
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            data = json.loads(resp.read())
    except Exception as e:
        raise RuntimeError(f"Failed to fetch PyPI metadata for {package}=={version}: {e}")

    files = data.get("urls", [])
    if not files:
        raise RuntimeError(f"No files available for {package}=={version}")

    if packagetype:
        typed = [f for f in files if f["packagetype"] == packagetype]
        if not typed:
            raise RuntimeError(f"No {packagetype} for {package}=={version}")
        chosen = _pick_best_wheel(typed) if packagetype == "bdist_wheel" else typed[0]
    else:
        wheels = [f for f in files if f["packagetype"] == "bdist_wheel"]
        sdists = [f for f in files if f["packagetype"] == "sdist"]
        if wheels:
            chosen = _pick_best_wheel(wheels)
        else:
            chosen = (sdists or files)[0]

    download_url = chosen["url"]
    filename = chosen["filename"]
    out_path = dest / filename

    print(f"Downloading {filename} ({chosen['packagetype']})...")
    urllib.request.urlretrieve(download_url, out_path)
    return out_path


def download_npm_package(package: str, version: str, dest: Path) -> Path:
    """Download a specific version of an npm package tarball from the registry.

    Fetches version metadata to get the exact tarball URL, then downloads it.
    Handles scoped packages (e.g. @scope/name) transparently.
    """
    dest.mkdir(parents=True, exist_ok=True)
    encoded = package.replace("/", "%2F")
    url = f"{NPM_REGISTRY_URL}/{encoded}/{version}"
    print(f"Fetching npm metadata for {package}@{version}...")
    try:
        with urllib.request.urlopen(url, timeout=30) as resp:
            data = json.loads(resp.read())
    except Exception as e:
        raise RuntimeError(f"Failed to fetch npm metadata for {package}@{version}: {e}")

    tarball_url = data.get("dist", {}).get("tarball")
    if not tarball_url:
        raise RuntimeError(f"No tarball URL found for {package}@{version}")

    filename = tarball_url.rsplit("/", 1)[-1]
    out_path = dest / filename

    print(f"Downloading {filename}...")
    urllib.request.urlretrieve(tarball_url, out_path)
    return out_path


def normalize_nuget_version(version: str) -> str:
    """Return the normalized NuGet version used in flat-container URLs.

    Drops build metadata, strips leading zeros, pads to three numeric parts
    and drops a zero fourth part (``1.0`` -> ``1.0.0``, ``1.2.3.0`` -> ``1.2.3``).
    """
    core = version.strip().split("+", 1)[0]
    release, sep, prerelease = core.partition("-")
    parts = release.split(".")
    if all(p.isdigit() for p in parts) and 1 <= len(parts) <= 4:
        numbers = [str(int(p)) for p in parts]
        while len(numbers) < 3:
            numbers.append("0")
        if len(numbers) == 4 and numbers[3] == "0":
            numbers = numbers[:3]
        release = ".".join(numbers)
    return f"{release}{sep}{prerelease}"


def nuget_package_url(package: str, version: str) -> str:
    lower_id = package.lower()
    lower_version = normalize_nuget_version(version).lower()
    return f"{NUGET_FLAT_CONTAINER}/{lower_id}/{lower_version}/{lower_id}.{lower_version}.nupkg"


def download_nuget_package(package: str, version: str, dest: Path) -> Path:
    """Download a specific version of a NuGet package (.nupkg) from nuget.org."""
    dest.mkdir(parents=True, exist_ok=True)
    url = nuget_package_url(package, version)
    filename = url.rsplit("/", 1)[-1]
    out_path = dest / filename
    print(f"Downloading {filename}...")
    request = urllib.request.Request(url, headers={"User-Agent": "supply-chain-monitor"})
    try:
        with urllib.request.urlopen(request, timeout=NUGET_DOWNLOAD_TIMEOUT) as resp, out_path.open("wb") as fh:
            shutil.copyfileobj(resp, fh)
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Failed to download NuGet package {package} {version}: HTTP {e.code}") from e
    except OSError as e:
        raise RuntimeError(f"Failed to download NuGet package {package} {version}: {e}") from e
    return out_path


def _safe_tar_members(tf: tarfile.TarFile, dest: Path):
    """Filter tar members to prevent path-traversal attacks (CVE-2007-4559)."""
    dest_resolved = dest.resolve()
    for member in tf.getmembers():
        member_path = (dest / member.name).resolve()
        if not str(member_path).startswith(str(dest_resolved)):
            raise RuntimeError(
                f"Tar path traversal blocked: {member.name!r} escapes {dest}"
            )
        if member.issym() or member.islnk():
            member_dir = (dest / member.name).resolve().parent
            link_target = (member_dir / member.linkname).resolve()
            if not str(link_target).startswith(str(dest_resolved)):
                raise RuntimeError(
                    f"Tar symlink traversal blocked: {member.name!r} -> {member.linkname!r}"
                )
        yield member


def _safe_zip_members(zf: zipfile.ZipFile, dest: Path):
    """Filter zip members to prevent path-traversal attacks."""
    dest_resolved = dest.resolve()
    for info in zf.infolist():
        member_path = (dest / info.filename).resolve()
        if not str(member_path).startswith(str(dest_resolved)):
            raise RuntimeError(
                f"Zip path traversal blocked: {info.filename!r} escapes {dest}"
            )
        yield info


def _gzip_decompress(path: Path) -> bytes:
    """Decompress a gzip file as raw bytes.

    Uses :mod:`zlib` instead of :class:`gzip.GzipFile` so extraction is not
    affected by CPython 3.9's ``gzip._PaddedFile`` bug (``int`` + ``bytes``
    TypeError) seen on some PyPI ``.tar.gz`` sdists when using ``tarfile.open``
    with ``r:gz``.
    """
    data = path.read_bytes()
    try:
        return zlib.decompress(data, wbits=zlib.MAX_WBITS | 16)
    except zlib.error as e:
        raise RuntimeError(f"Failed to gzip-decompress {path.name}: {e}") from e


def extract_archive(archive: Path, dest: Path) -> Path:
    """Extract a .tar.gz, .zip, .whl, or .nupkg archive and return the root folder."""
    dest.mkdir(parents=True, exist_ok=True)
    name = archive.name.lower()

    if name.endswith((".tar.gz", ".tgz")):
        raw_tar = _gzip_decompress(archive)
        with tarfile.open(fileobj=io.BytesIO(raw_tar), mode="r:") as tf:
            tf.extractall(dest, members=list(_safe_tar_members(tf, dest)))
    elif name.endswith(".tar.bz2"):
        with tarfile.open(archive, "r:bz2") as tf:
            tf.extractall(dest, members=list(_safe_tar_members(tf, dest)))
    elif name.endswith((".zip", ".whl", ".nupkg")):
        with zipfile.ZipFile(archive, "r") as zf:
            zf.extractall(dest, members=[m.filename for m in _safe_zip_members(zf, dest)])
    else:
        raise RuntimeError(f"Unsupported archive format: {archive.name}")

    children = [p for p in dest.iterdir() if not p.name.startswith(".")]
    if len(children) == 1 and children[0].is_dir():
        return children[0]
    return dest


def collect_files(root: Path) -> dict[str, Path]:
    """Return a dict of relative-path -> absolute-path for every file under root."""
    files = {}
    for path in sorted(root.rglob("*")):
        if path.is_file():
            files[str(path.relative_to(root))] = path
    return files


def filter_nuget_noise(files: dict[str, Path]) -> dict[str, Path]:
    """Drop OPC packaging files (signature, content types, rels, psmdcp) from a .nupkg listing."""
    kept = {}
    for key, path in files.items():
        posix = key.replace("\\", "/")
        if posix in NUGET_NOISE_FILES or posix.startswith(NUGET_NOISE_PREFIXES):
            continue
        kept[key] = path
    return kept


def find_ilspycmd() -> str | None:
    """Locate the ilspycmd .NET global tool, or return None if it isn't installed."""
    found = shutil.which("ilspycmd")
    if found:
        return found
    for candidate in (
        Path.home() / ".dotnet" / "tools" / "ilspycmd",
        Path.home() / ".dotnet" / "tools" / "ilspycmd.exe",
    ):
        if candidate.is_file():
            return str(candidate)
    return None


def _decompile(ilspy: str, assembly: Path) -> str | None:
    try:
        result = subprocess.run(
            [ilspy, str(assembly)],
            capture_output=True, text=True, encoding="utf-8", errors="replace",
            timeout=ILSPY_TIMEOUT, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as e:
        log.warning("ilspycmd failed for %s: %s", assembly.name, e)
        return None
    if result.returncode != 0 or not result.stdout.strip():
        log.warning("ilspycmd exited with %s for %s: %s", result.returncode, assembly.name, result.stderr.strip()[:500])
        return None
    return result.stdout


def decompile_changed_assemblies(
    files_old: dict[str, Path],
    files_new: dict[str, Path],
    out_dir: Path,
    ilspy: str,
    *,
    limit: int = MAX_DECOMPILED_ASSEMBLIES,
) -> int:
    """Decompile changed assemblies present in both versions to C# and add them to the file maps.

    Each decompiled assembly is added as ``<key>.decompiled.cs`` so the normal
    text diff shows the code change. Output goes under *out_dir* (outside the
    extracted package roots). Returns the number of assemblies decompiled.
    """
    candidates = [
        key for key in sorted(set(files_old) & set(files_new))
        if key.lower().endswith(ASSEMBLY_SUFFIXES) and file_hash(files_old[key]) != file_hash(files_new[key])
    ]
    if len(candidates) > limit:
        log.warning("Decompiling only the first %d of %d changed assemblies", limit, len(candidates))
        candidates = candidates[:limit]

    cache: dict[str, str | None] = {}
    done = 0
    for key in candidates:
        outputs = []
        for files in (files_old, files_new):
            digest = file_hash(files[key])
            if digest not in cache:
                cache[digest] = _decompile(ilspy, files[key])
            outputs.append(cache[digest])
        if outputs[0] is None or outputs[1] is None:
            continue
        for side, files, text in (("old", files_old, outputs[0]), ("new", files_new, outputs[1])):
            target = out_dir / side / (key + DECOMPILED_SUFFIX)
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(text, encoding="utf-8")
            files[key + DECOMPILED_SUFFIX] = target
        done += 1
    return done


def file_hash(path: Path) -> str:
    h = hashlib.sha256()
    h.update(path.read_bytes())
    return h.hexdigest()


def is_text_file(path: Path) -> bool:
    try:
        path.read_text(encoding="utf-8", errors="strict")
        return True
    except (UnicodeDecodeError, ValueError):
        return False


def unified_diff(path_a: Path, path_b: Path, label_a: str, label_b: str, context: int = 3) -> str | None:
    """Return a unified diff string for two text files, or None for binary files."""
    if not is_text_file(path_a) or not is_text_file(path_b):
        return None
    lines_a = path_a.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    lines_b = path_b.read_text(encoding="utf-8", errors="replace").splitlines(keepends=True)
    diff = list(difflib.unified_diff(lines_a, lines_b, fromfile=label_a, tofile=label_b, n=context))
    if not diff:
        return ""
    return "".join(diff)


def _diff_body_digest(diff: str) -> str:
    """Hash a unified diff without its ---/+++ header so identical changes in different files match."""
    body = "\n".join(
        line for line in diff.splitlines() if not line.startswith(("--- ", "+++ "))
    )
    return hashlib.sha256(body.encode("utf-8", "replace")).hexdigest()


def generate_report(
    package: str,
    v1: str, v2: str,
    files_v1: dict[str, Path],
    files_v2: dict[str, Path],
    *,
    dedupe_identical_diffs: bool = False,
    notes: list[str] | None = None,
) -> str:
    """Build a Markdown diff report.

    With *dedupe_identical_diffs*, a text diff identical to one already shown
    (e.g. the same change in several target-framework folders) is replaced by a
    reference to the first file with that change.
    """
    keys_v1 = set(files_v1)
    keys_v2 = set(files_v2)

    added = sorted(keys_v2 - keys_v1)
    deleted = sorted(keys_v1 - keys_v2)
    common = sorted(keys_v1 & keys_v2)

    changed: list[str] = []
    unchanged: list[str] = []
    for key in common:
        if file_hash(files_v1[key]) != file_hash(files_v2[key]):
            changed.append(key)
        else:
            unchanged.append(key)

    lines: list[str] = []
    lines.append(f"# Diff Report: {package} {v1} → {v2}")
    lines.append("")
    lines.append("| Metric | Count |")
    lines.append("|--------|-------|")
    lines.append(f"| Files in {v1} | {len(files_v1)} |")
    lines.append(f"| Files in {v2} | {len(files_v2)} |")
    lines.append(f"| Added | {len(added)} |")
    lines.append(f"| Deleted | {len(deleted)} |")
    lines.append(f"| Changed | {len(changed)} |")
    lines.append(f"| Unchanged | {len(unchanged)} |")
    lines.append("")

    for note in notes or []:
        lines.append(f"> {note}")
        lines.append("")

    if added:
        lines.append("## Added Files")
        lines.append("")
        for f in added:
            lines.append(f"- `{f}`")
        lines.append("")

    if deleted:
        lines.append("## Deleted Files")
        lines.append("")
        for f in deleted:
            lines.append(f"- `{f}`")
        lines.append("")

    if changed:
        lines.append("## Changed Files")
        lines.append("")
        seen_diffs: dict[str, str] = {}
        for f in changed:
            lines.append(f"### `{f}`")
            lines.append("")
            diff = unified_diff(
                files_v1[f], files_v2[f],
                label_a=f"{v1}/{f}",
                label_b=f"{v2}/{f}",
            )
            digest = _diff_body_digest(diff) if dedupe_identical_diffs and diff else None
            if diff is None:
                size_a = files_v1[f].stat().st_size
                size_b = files_v2[f].stat().st_size
                lines.append(f"*Binary file changed ({size_a:,} → {size_b:,} bytes).*")
            elif diff == "":
                lines.append("*Whitespace-only or encoding difference.*")
            elif digest is not None and digest in seen_diffs:
                lines.append(f"*Identical change to `{seen_diffs[digest]}` (diff omitted).*")
            else:
                if digest is not None:
                    seen_diffs[digest] = f
                lines.append("```diff")
                lines.append(diff.rstrip())
                lines.append("```")
            lines.append("")

    return "\n".join(lines)


def _label_from_archive(path: Path) -> str:
    """Derive a human-readable version label from an archive filename."""
    name = path.name
    for ext in (".tar.gz", ".tar.bz2", ".tgz", ".zip", ".whl", ".nupkg"):
        if name.lower().endswith(ext):
            return name[: -len(ext)]
    return path.stem


def diff_nuget_versions(
    package: str, old_version: str, new_version: str, tmp: Path, *, decompile: bool = True,
) -> str:
    """Download, extract, and diff two NuGet package versions inside *tmp*. Returns the report."""
    archive_old = download_nuget_package(package, old_version, tmp / "dl_old")
    archive_new = download_nuget_package(package, new_version, tmp / "dl_new")
    root_old = extract_archive(archive_old, tmp / "ext_old")
    root_new = extract_archive(archive_new, tmp / "ext_new")

    files_old = filter_nuget_noise(collect_files(root_old))
    files_new = filter_nuget_noise(collect_files(root_new))

    notes: list[str] = []
    ilspy = find_ilspycmd() if decompile else None
    if ilspy:
        count = decompile_changed_assemblies(files_old, files_new, tmp / "decompiled", ilspy)
        if count:
            notes.append(
                f"{count} changed assemblies were decompiled to C# with ilspycmd "
                f"(see `*{DECOMPILED_SUFFIX}` entries).",
            )
    elif any(k.lower().endswith(ASSEMBLY_SUFFIXES) for k in files_new):
        notes.append(
            "Compiled assemblies were NOT decompiled (ilspycmd not installed); "
            "only their sizes are compared. Review packaging scripts and metadata carefully.",
        )

    return generate_report(
        package,
        _label_from_archive(archive_old),
        _label_from_archive(archive_new),
        files_old, files_new,
        dedupe_identical_diffs=True,
        notes=notes,
    )


def main():
    parser = argparse.ArgumentParser(
        description="Diff two versions of a PyPI, npm, or NuGet package (or local archives)",
    )
    parser.add_argument("--local", nargs=2, metavar=("ARCHIVE1", "ARCHIVE2"),
                        help="Compare two local archives instead of downloading")
    registry = parser.add_mutually_exclusive_group()
    registry.add_argument("--npm", action="store_true", help="Download from npm instead of PyPI")
    registry.add_argument("--nuget", action="store_true", help="Download from nuget.org instead of PyPI")
    parser.add_argument("--no-decompile", action="store_true",
                        help="NuGet: don't decompile changed assemblies even if ilspycmd is installed")
    parser.add_argument("-n", "--name", help="Package name for the report header (auto-detected for --local)")
    parser.add_argument("package", nargs="?", help="Package name (e.g. requests, express, Newtonsoft.Json)")
    parser.add_argument("version1", nargs="?", help="First (older) version")
    parser.add_argument("version2", nargs="?", help="Second (newer) version")
    parser.add_argument("-o", "--output", help="Output file (default: stdout)")
    parser.add_argument("--keep", action="store_true", help="Keep downloaded/extracted files in ./pkg_diff_tmp/")
    args = parser.parse_args()

    if args.local:
        archive1 = Path(args.local[0])
        archive2 = Path(args.local[1])
        for a in (archive1, archive2):
            if not a.exists():
                parser.error(f"File not found: {a}")
    elif not all([args.package, args.version1, args.version2]):
        parser.error("Provide <package> <version1> <version2>, or use --local <file1> <file2>")

    tmp = Path(tempfile.mkdtemp(prefix="pkg_diff_")) if not args.keep else Path("pkg_diff_tmp")

    try:
        if args.nuget and not args.local:
            report = diff_nuget_versions(
                args.package, args.version1, args.version2, tmp, decompile=not args.no_decompile,
            )
            if args.output:
                Path(args.output).write_text(report, encoding="utf-8")
                print(f"\nReport written to {args.output}")
            else:
                print("\n" + report)
            return

        if not args.local:
            dl1 = tmp / "dl_v1"
            dl2 = tmp / "dl_v2"
            if args.npm:
                archive1 = download_npm_package(args.package, args.version1, dl1)
                archive2 = download_npm_package(args.package, args.version2, dl2)
            else:
                archive1 = download_package(args.package, args.version1, dl1)
                archive2 = download_package(args.package, args.version2, dl2)

        label1 = _label_from_archive(archive1)
        label2 = _label_from_archive(archive2)
        pkg_name = args.name or args.package or os.path.commonprefix([label1, label2]).rstrip("-_ ")
        if not pkg_name:
            pkg_name = "package"

        print(f"Extracting {archive1.name}...")
        root1 = extract_archive(archive1, tmp / "ext_v1")
        print(f"Extracting {archive2.name}...")
        root2 = extract_archive(archive2, tmp / "ext_v2")

        files_v1 = collect_files(root1)
        files_v2 = collect_files(root2)

        report = generate_report(pkg_name, label1, label2, files_v1, files_v2)

        if args.output:
            Path(args.output).write_text(report, encoding="utf-8")
            print(f"\nReport written to {args.output}")
        else:
            print("\n" + report)
    finally:
        if not args.keep:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    main()
