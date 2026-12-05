from .common import *  # noqa: F401,F403



# ═══════════════════════════════════════════════════════════════
# YAML-SUBSET PARSER (stdlib)  — multi-doc, maps, lists, flow, block scalars
# ═══════════════════════════════════════════════════════════════

class ParseError(Exception):
    def __init__(self, msg: str, line: int = 0) -> None:
        super().__init__(msg)
        self.line = line



def _strip_comment(s: str) -> str:
    """Remove a trailing # comment that is outside quotes."""
    q = ""
    depth = 0
    for i, ch in enumerate(s):
        if q:
            if ch == q:
                if q == "'" and i + 1 < len(s) and s[i + 1] == "'":
                    continue
                q = ""
            elif ch == "\\" and q == '"':
                continue
        elif ch in "'\"" and (i == 0 or s[i - 1] in " \t:[{,-" or depth):
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth = max(0, depth - 1)
        elif ch == "#" and (i == 0 or s[i - 1] in " \t"):
            return s[:i].rstrip()
    return s.rstrip()



def _unquote(v: str) -> str:
    if len(v) >= 2 and v[0] == v[-1] == "'":
        return v[1:-1].replace("''", "'")
    if len(v) >= 2 and v[0] == v[-1] == '"':
        body = v[1:-1]
        esc = {"n": "\n", "t": "\t", "r": "\r", '"': '"', "\\": "\\", "/": "/", "0": "\0"}
        out = []
        i = 0
        while i < len(body):
            ch = body[i]
            if ch == "\\" and i + 1 < len(body):
                out.append(esc.get(body[i + 1], body[i + 1]))
                i += 2
                continue
            out.append(ch)
            i += 1
        return "".join(out)
    return v



def _split_flow(s: str) -> List[str]:
    """Split the inside of a flow collection on top-level commas."""
    parts, buf, depth, q = [], [], 0, ""
    for ch in s:
        if q:
            buf.append(ch)
            if ch == q:
                q = ""
            continue
        if ch in "'\"":
            q = ch
        elif ch in "[{":
            depth += 1
        elif ch in "]}":
            depth -= 1
        elif ch == "," and depth == 0:
            parts.append("".join(buf).strip())
            buf = []
            continue
        buf.append(ch)
    if "".join(buf).strip():
        parts.append("".join(buf).strip())
    return parts



def _split_kv(s: str) -> Optional[Tuple[str, str]]:
    """Split 'key: value' respecting quotes; return None if not a mapping entry."""
    if s.startswith(("'", '"')):
        q = s[0]
        j = 1
        while j < len(s):
            if s[j] == q:
                if q == "'" and j + 1 < len(s) and s[j + 1] == "'":
                    j += 2
                    continue
                break
            if s[j] == "\\" and q == '"':
                j += 1
            j += 1
        rest = s[j + 1:]
        if rest.startswith(":") and (len(rest) == 1 or rest[1] in " \t"):
            return _unquote(s[:j + 1]), rest[1:].strip()
        return None
    if s.startswith(("[", "{", "|", ">", "*", "%", "@", "`", "#")):
        return None
    if s.startswith("? "):
        s = s[2:]
    for j, ch in enumerate(s):
        if ch == ":" and (j + 1 == len(s) or s[j + 1] in " \t"):
            key = s[:j].strip()
            if not key:
                return None
            return key, s[j + 1:].strip()
        if ch == " " and j + 1 < len(s) and s[j + 1] == "#":
            return None
    return None



def yaml_scalar(v: str) -> Any:
    v = v.strip()
    if v.startswith("!") and " " in v:                 # local tags such as !!str value
        v = v.split(" ", 1)[1].strip()
    if v.startswith("&") and " " in v:                 # anchors are ignored
        v = v.split(" ", 1)[1].strip()
    if not v:
        return None
    if v[0] in "'\"" and v[-1] == v[0] and len(v) >= 2:
        return _unquote(v)
    if v.startswith("[") and v.endswith("]"):
        return [yaml_scalar(x) for x in _split_flow(v[1:-1])]
    if v.startswith("{") and v.endswith("}"):
        out: Dict[str, Any] = {}
        for part in _split_flow(v[1:-1]):
            kv = _split_kv(part)
            if kv:
                out[kv[0]] = yaml_scalar(kv[1])
            elif part:
                out[_unquote(part)] = None
        return out
    low = v.lower()
    if low in ("true", "yes", "on"):
        return True
    if low in ("false", "no", "off"):
        return False
    if low in ("null", "~"):
        return None
    if re.fullmatch(r"[-+]?\d+", v) and not (len(v) > 1 and v.lstrip("+-").startswith("0")):
        try:
            return int(v)
        except ValueError:
            return v
    if re.fullmatch(r"[-+]?\d+\.\d+([eE][-+]?\d+)?", v):
        try:
            return float(v)
        except ValueError:
            return v
    return v



class YamlParser:
    """Indentation-based YAML subset parser with line tracking."""

    def __init__(self, text: str, line_offset: int = 0) -> None:
        self.raw: List[str] = text.replace("\t", "  ").splitlines()
        self.off = line_offset
        self.lines: Dict[str, int] = {}
        self.dups: List[Tuple[str, int]] = []

    def _content(self, i: int) -> Tuple[int, str]:
        s = _strip_comment(self.raw[i])
        return len(s) - len(s.lstrip(" ")), s.strip()

    def _next(self, i: int) -> int:
        while i < len(self.raw):
            ind, body = self._content(i)
            if body and body not in ("---", "..."):
                return i
            i += 1
        return i

    def parse(self) -> Any:
        i = self._next(0)
        if i >= len(self.raw):
            return None
        ind, body = self._content(i)
        node, j = self._node(i, ind, [])
        j = self._next(j)
        if j < len(self.raw):
            raise ParseError("unexpected content: " + self._content(j)[1][:40], j + 1 + self.off)
        return node

    def _node(self, i: int, ind: int, path: List[str]) -> Tuple[Any, int]:
        _, body = self._content(i)
        if body == "-" or body.startswith("- "):
            return self._seq(i, ind, path)
        if _split_kv(body) is not None:
            return self._map(i, ind, path)
        # multi-line plain scalar
        parts = []
        while i < len(self.raw):
            ci, cb = self._content(i)
            if not cb:
                i += 1
                continue
            if ci < ind:
                break
            parts.append(cb)
            i += 1
        return yaml_scalar(" ".join(parts)), i

    def _block_scalar(self, i: int, ind: int, header: str) -> Tuple[str, int]:
        style = header[0]
        chomp = "-" if "-" in header else ("+" if "+" in header else "")
        m = re.search(r"\d", header)
        block: List[str] = []
        j = i + 1
        bind = None
        if m:
            bind = ind + int(m.group(0))
        while j < len(self.raw):
            r = self.raw[j]
            if not r.strip():
                block.append("")
                j += 1
                continue
            ri = len(r) - len(r.lstrip(" "))
            if bind is None:
                if ri <= ind:
                    break
                bind = ri
            if ri < bind:
                break
            block.append(r[bind:])
            j += 1
        while block and block[-1] == "" and chomp != "+":
            block.pop()
        if style == "|":
            text = "\n".join(block)
        else:
            out, para = [], []
            for b in block:
                if b == "":
                    out.append(" ".join(para))
                    para = []
                else:
                    para.append(b)
            out.append(" ".join(para))
            text = "\n".join(x for x in out)
        if chomp != "-":
            text += "\n"
        return text, j

    def _value(self, i: int, ind: int, val: str, path: List[str]) -> Tuple[Any, int]:
        """Parse the value that follows 'key:' (or '- ') on line i."""
        if val.startswith("&") :
            val = val.split(" ", 1)[1].strip() if " " in val else ""
        if val.startswith("!") and not val.startswith("!="):
            val = val.split(" ", 1)[1].strip() if " " in val else ""
        if val and val[0] in "|>" and re.fullmatch(r"[|>][-+0-9]*", val):
            return self._block_scalar(i, ind, val)
        if val:
            if val[0] in "[{" and not self._balanced(val):
                # multi-line flow collection
                acc = val
                j = i + 1
                while j < len(self.raw) and not self._balanced(acc):
                    acc += " " + _strip_comment(self.raw[j]).strip()
                    j += 1
                return yaml_scalar(acc), j
            # plain multi-line continuation
            j = i + 1
            acc = val
            while j < len(self.raw):
                ci, cb = self._content(j)
                if not cb:
                    break
                if ci <= ind or cb.startswith("- ") or _split_kv(cb) is not None:
                    break
                acc += " " + cb
                j += 1
            return yaml_scalar(acc), j
        j = self._next(i + 1)
        if j >= len(self.raw):
            return None, j
        ci, cb = self._content(j)
        if ci > ind:
            return self._node(j, ci, path)
        if ci == ind and (cb == "-" or cb.startswith("- ")) and path and not path[-1].isdigit():
            return self._seq(j, ci, path)
        return None, i + 1

    @staticmethod
    def _balanced(s: str) -> bool:
        depth, q = 0, ""
        for ch in s:
            if q:
                if ch == q:
                    q = ""
            elif ch in "'\"":
                q = ch
            elif ch in "[{":
                depth += 1
            elif ch in "]}":
                depth -= 1
        return depth <= 0

    def _map(self, i: int, ind: int, path: List[str]) -> Tuple[Dict[str, Any], int]:
        out: Dict[str, Any] = {}
        while True:
            i = self._next(i)
            if i >= len(self.raw):
                break
            ci, body = self._content(i)
            if ci < ind:
                break
            if ci > ind:
                raise ParseError("bad indentation", i + 1 + self.off)
            if body == "-" or body.startswith("- "):
                break
            kv = _split_kv(body)
            if kv is None:
                raise ParseError("cannot parse line: " + body[:50], i + 1 + self.off)
            key, val = kv
            if key == "<<":                       # merge keys: ignored (aliases are not resolved)
                _, i = self._value(i, ind, val, path + [key])
                continue
            p = path + [key]
            dp = ".".join(p)
            if key in out:
                self.dups.append((dp, i + 1 + self.off))
            self.lines[dp] = i + 1 + self.off
            v, i = self._value(i, ind, val, p)
            out[key] = v
        return out, i

    def _seq(self, i: int, ind: int, path: List[str]) -> Tuple[List[Any], int]:
        out: List[Any] = []
        while True:
            i = self._next(i)
            if i >= len(self.raw):
                break
            ci, body = self._content(i)
            if ci != ind or not (body == "-" or body.startswith("- ")):
                break
            idx = str(len(out))
            p = path + [idx]
            self.lines[".".join(p)] = i + 1 + self.off
            rest = body[1:].strip()
            if not rest:
                v, i = self._value(i, ind, "", p)
                out.append(v)
                continue
            if rest[0] in "|>" and re.fullmatch(r"[|>][-+0-9]*", rest):
                v, i = self._block_scalar(i, ind, rest)
                out.append(v)
                continue
            if (_split_kv(rest) is not None and not rest.startswith(("[", "{"))) or rest.startswith("- "):
                # rewrite '- key: v' as '  key: v' and parse a nested node at the new indent
                line = self.raw[i]
                pos = line.index("-", ci)
                self.raw[i] = line[:pos] + " " + line[pos + 1:]
                nind = len(self.raw[i]) - len(self.raw[i].lstrip(" "))
                v, i = self._node(i, nind, p)
                out.append(v)
                continue
            v, i = self._value(i, ind, rest, p)
            out.append(v)
        return out, i



def split_documents(text: str) -> List[Tuple[int, str]]:
    """Split a YAML stream on '---' markers; returns (line_offset, text)."""
    docs: List[Tuple[int, str]] = []
    cur: List[str] = []
    start = 0
    for n, ln in enumerate(text.splitlines()):
        if re.match(r"^---(\s|$)", ln) or ln.rstrip() == "...":
            if any(x.strip() and not x.strip().startswith("#") for x in cur):
                docs.append((start, "\n".join(cur)))
            cur = []
            start = n + 1
            rest = ln[3:].strip() if ln.startswith("---") else ""
            if rest and not rest.startswith("#"):
                cur.append(" " * 4 + rest)
            continue
        cur.append(ln)
    if any(x.strip() and not x.strip().startswith("#") for x in cur):
        docs.append((start, "\n".join(cur)))
    return docs



def parse_yaml(text: str, line_offset: int = 0) -> Tuple[Any, Dict[str, int], List[Tuple[str, int]]]:
    p = YamlParser(text, line_offset)
    data = p.parse()
    return data, p.lines, p.dups



def parse_yaml_quiet(text: Any) -> Any:
    """Parse an embedded YAML string (ConfigMap block scalar); returns None on failure."""
    if not isinstance(text, str) or not text.strip():
        return None
    try:
        s = text.strip()
        if s[0] in "[{":
            try:
                return json.loads(s)
            except ValueError:
                pass
        return parse_yaml(text)[0]
    except (ParseError, ValueError, IndexError, RecursionError):
        return None
