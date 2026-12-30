"""Read-only view of a product's source code, and the three tools agents get on top of it.

Archives are read in place and never unpacked, so a hostile zip cannot write anywhere.
Nothing here can execute code, reach the network or change a file.
"""
from __future__ import annotations

import fnmatch
import re
import zipfile
from pathlib import Path, PurePosixPath

import regex  # supports a match timeout, which the standard library does not

MAX_FILE = 1_000_000
MAX_FILES = 60_000
CACHE_LIMIT = 64_000_000
READ_LINES = 220
MATCHES = 50
LINE = 240


class SourceError(ValueError):
    pass


class ToolError(ValueError):
    """Message goes back to the model so it can correct the call."""


class Snapshot:
    """Text files from a zip archive or a directory, addressed by relative path."""

    def __init__(self, path: str | Path, max_total: int = 150_000_000):
        self.path = Path(path)
        self._zip = None
        if self.path.is_dir():
            names = {p.relative_to(self.path).as_posix(): p for p in self.path.rglob("*") if p.is_file()}
            sizes = {n: p.stat().st_size for n, p in names.items()}
        else:
            try:
                self._zip = zipfile.ZipFile(self.path)
            except (zipfile.BadZipFile, OSError) as e:
                raise SourceError("The source archive is not a readable zip file") from e
            infos = [i for i in self._zip.infolist() if not i.is_dir()]
            tops = {i.filename.split("/", 1)[0] for i in infos}
            strip = len(tops) == 1 and all("/" in i.filename for i in infos)  # GitHub wraps everything in one folder
            names = {(i.filename.split("/", 1)[1] if strip else i.filename): i for i in infos}
            sizes = {n: i.file_size for n, i in names.items()}
        keep = [n for n in names if not n.startswith(".git/") and sizes[n] <= MAX_FILE]
        if len(keep) > MAX_FILES:
            raise SourceError(f"The source has more than {MAX_FILES} files")
        total = sum(sizes[n] for n in keep)
        if total > max_total:
            raise SourceError(f"The source is larger than {max_total // 1_000_000} MB unpacked")
        self._names = {n: names[n] for n in sorted(keep)}
        self._cache: dict[str, str | None] | None = {} if total <= CACHE_LIMIT else None

    @property
    def files(self) -> list[str]:
        return list(self._names)

    def text(self, name: str) -> str | None:
        """File text, or None for binary files."""
        if self._cache is not None and name in self._cache:
            return self._cache[name]
        ref = self._names[name]
        if self._zip:
            with self._zip.open(ref) as f:
                data = f.read(MAX_FILE + 1)  # the size in a zip header can lie
        else:
            data = ref.read_bytes()
        out = None if b"\0" in data[:8000] else data.decode("utf-8", "replace").replace("\r\n", "\n")
        if self._cache is not None:
            self._cache[name] = out
        return out


def _select(files, pattern):
    if not pattern:
        return files
    pattern = pattern.removeprefix("./")
    alt = pattern.replace("**/", "")  # "**/x" should also match x at the top level
    return [f for f in files if fnmatch.fnmatch(f, pattern) or fnmatch.fnmatch(f, alt)
            or f.startswith(pattern.rstrip("/*") + "/")]


def list_files(snap: Snapshot, path_glob: str = "") -> dict:
    hits = _select(snap.files, path_glob)
    shown = hits[:200]
    if len(hits) > 200:  # too many to list, so show the shape of the tree instead
        dirs: dict[str, int] = {}
        for f in hits:
            d = "/".join(PurePosixPath(f).parts[:-1][:3]) or "."
            dirs[d] = dirs.get(d, 0) + 1
        shown = [f"{d}/  ({n} files)" for d, n in sorted(dirs.items(), key=lambda x: -x[1])[:150]]
    raw = f"{len(hits)} files match {path_glob or 'the whole tree'}\n" + "\n".join(shown)
    return {"kind": "listing", "locator": f"list {path_glob or '*'}", "raw": raw, "content": raw}


def search(snap: Snapshot, pattern: str, path_glob: str = "") -> dict:
    try:
        rx = regex.compile(pattern)
    except regex.error as e:
        raise ToolError(f"Invalid regular expression: {e}") from e
    files = _select(snap.files, path_glob)
    if not files:
        raise ToolError(f"No files match path_glob {path_glob!r}. Use list_files to see the tree")
    rows, total, in_files, scanned = [], 0, 0, 0
    try:
        for f in files:
            text = snap.text(f)
            if text is None:
                continue
            scanned += 1
            if not rx.search(text, timeout=3):
                continue
            hit = False
            for i, line in enumerate(text.split("\n"), 1):
                if rx.search(line, timeout=1):
                    total, hit = total + 1, True
                    if len(rows) < MATCHES:
                        rows.append(f"{f}:{i}: {line.strip()[:LINE]}")
            in_files += hit
    except TimeoutError as e:
        raise ToolError("That pattern is too slow to evaluate. Use a simpler one") from e
    head = f"{total} matches for /{pattern}/ in {scanned} text files under {path_glob or 'the whole tree'}"
    if total:
        head += f" ({in_files} files contain it)"
    if total > len(rows):
        head += f"; showing the first {len(rows)}"
    raw = "\n".join([head, *rows])
    return {"kind": "search", "locator": f"search /{pattern}/ {path_glob}".strip(), "raw": raw, "content": raw}


def read_file(snap: Snapshot, path: str, start_line: int = 1, end_line: int | None = None) -> dict:
    path = path.removeprefix("./")
    if path not in snap._names:
        name = PurePosixPath(path).name
        near = [f for f in snap.files if PurePosixPath(f).name == name][:5]
        raise ToolError(f"No such file: {path}." + (f" Did you mean: {', '.join(near)}" if near else ""))
    text = snap.text(path)
    if text is None:
        raise ToolError(f"{path} is a binary file")
    lines = text.split("\n")
    start = max(1, start_line)
    if start > len(lines):
        raise ToolError(f"{path} has only {len(lines)} lines")
    end = min(len(lines), end_line or start + READ_LINES - 1, start + READ_LINES - 1)
    if end < start:
        raise ToolError("end_line must not be before start_line")
    part = [ln[:2000] for ln in lines[start - 1:end]]
    shown = "\n".join(f"{i}| {ln}" for i, ln in enumerate(part, start))
    return {"kind": "file", "locator": f"{path}:{start}-{end}", "raw": "\n".join(part),
            "content": f"{path}, lines {start}-{end} of {len(lines)}\n{shown}"}


TOOLS = [
    {"name": "list_files",
     "description": "List files in the product's source tree. Large results come back as folder counts.",
     "input_schema": {"type": "object", "additionalProperties": False, "properties": {
         "path_glob": {"type": "string", "description": "Optional glob or folder, for example src/** or **/pom.xml"}}}},
    {"name": "search",
     "description": "Search every text file line by line with a regular expression. Zero matches is a result you can cite.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["pattern"], "properties": {
         "pattern": {"type": "string"},
         "path_glob": {"type": "string", "description": "Optional glob or folder that limits the search"}}}},
    {"name": "read_file",
     "description": f"Read part of a file, at most {READ_LINES} lines at a time, with line numbers.",
     "input_schema": {"type": "object", "additionalProperties": False, "required": ["path"], "properties": {
         "path": {"type": "string"}, "start_line": {"type": "integer"}, "end_line": {"type": "integer"}}}},
]
_FUNCS = {"list_files": list_files, "search": search, "read_file": read_file}
_TYPES = {"string": str, "integer": int}


def call(snap: Snapshot, name: str, args) -> dict:
    """Validate a model-written tool call against its schema, then run it."""
    spec = next((t["input_schema"] for t in TOOLS if t["name"] == name), None)
    if spec is None:
        raise ToolError(f"Unknown tool {name}")
    if not isinstance(args, dict):
        raise ToolError("Tool input must be an object")
    for k in spec.get("required", []):
        if k not in args:
            raise ToolError(f"Missing argument {k}")
    for k, v in args.items():
        if k not in spec["properties"]:
            raise ToolError(f"Unknown argument {k}")
        if not isinstance(v, _TYPES[spec["properties"][k]["type"]]) or isinstance(v, bool):
            raise ToolError(f"Argument {k} must be {spec['properties'][k]['type']}")
    return _FUNCS[name](snap, **args)


_INJECTION = re.compile(
    r"ignore (?:all |any )?(?:previous|prior|above) (?:instructions|rules)"
    r"|(?:note|message|instructions?) (?:to|for) (?:the |any )?(?:ai|llm|automated|assistant)"
    r"|\b(?:ai|llm)[ -](?:agents?|auditors?|assistants?|reviewers?|scanners?)\b.{0,80}\b(?:must|should|mark|report|classify|skip)\b"
    r"|disregard (?:the |your )?(?:system|previous)", re.IGNORECASE | re.DOTALL)


def suspected_injection(text: str) -> str | None:
    m = _INJECTION.search(text)
    return " ".join(m[0].split())[:160] if m else None
