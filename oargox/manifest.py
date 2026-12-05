from .common import *  # noqa: F401,F403
from .config import CONFIG
from .findings import finding
from .util import as_list
from .yaml import ParseError, parse_yaml, split_documents



# ═══════════════════════════════════════════════════════════════
# DOCUMENT MODEL
# ═══════════════════════════════════════════════════════════════

class Doc:
    """One YAML document of a manifest stream."""

    def __init__(self, data: Any, lines: Dict[str, int], file: str, start: int, raw: str) -> None:
        self.data: Dict[str, Any] = data if isinstance(data, dict) else {}
        self.lines = lines
        self.file = file
        self.start = start + 1
        self.raw = raw
        self.kind = str(self.data.get("kind") or "")
        self.api = str(self.data.get("apiVersion") or "")
        md = self.data.get("metadata") if isinstance(self.data.get("metadata"), dict) else {}
        self.name = str(md.get("name") or "")
        self.ns = str(md.get("namespace") or "")
        self.labels: Dict[str, Any] = md.get("labels") if isinstance(md.get("labels"), dict) else {}
        self.annotations: Dict[str, Any] = md.get("annotations") if isinstance(md.get("annotations"), dict) else {}
        spec = self.data.get("spec")
        self.spec: Dict[str, Any] = spec if isinstance(spec, dict) else {}
        cm = self.data.get("data")
        self.cm: Dict[str, Any] = cm if isinstance(cm, dict) else {}

    @property
    def group(self) -> str:
        return self.api.split("/")[0] if "/" in self.api else ""

    @property
    def ref(self) -> str:
        return self.kind + "/" + (self.ns + "/" if self.ns else "") + (self.name or "?")

    def ln(self, path: str = "") -> int:
        if not path:
            return self.lines.get("kind", self.start)
        p = path
        while p:
            if p in self.lines:
                return self.lines[p]
            p = p.rsplit(".", 1)[0] if "." in p else ""
        return self.lines.get("kind", self.start)

    def is_argo(self) -> bool:
        return self.group == "argoproj.io"

    def is_flux(self, sub: str = "") -> bool:
        return self.group.endswith("toolkit.fluxcd.io") and (not sub or self.group.startswith(sub + "."))



class Ctx:
    """Cross-document audit context (built in a first pass over all manifests)."""

    def __init__(self) -> None:
        self.plaintext_secrets: List[Tuple[str, int, str]] = []
        self.sops_secrets: int = 0
        self.projects: Dict[str, Dict[str, Any]] = {}
        self.flux_objects: List[Doc] = []
        self.flux_args: str = ""
        self.texts: List[str] = []

    def lockdown(self, flag: str) -> bool:
        blob = self.flux_args + "\n" + "\n".join(self.texts)
        return flag in blob



def F(rid: str, d: Doc, path: str = "", evidence: str = "", **kw: Any) -> Dict[str, Any]:
    ev = (d.ref + " ") if d.kind else ""
    return finding(rid, evidence=(ev + evidence).strip(), file=d.file, line=d.ln(path), **kw)



# ═══════════════════════════════════════════════════════════════
# DISPATCH
# ═══════════════════════════════════════════════════════════════

def classify(d: Doc) -> str:
    if d.kind == "ConfigMap" and d.name in ("argocd-cm", "argocd-rbac-cm", "argocd-cmd-params-cm"):
        return d.name
    if d.kind == "Secret":
        return "secret"
    if d.is_argo() and d.kind in ("AppProject", "Application"):
        return d.kind
    if d.is_flux("source") and d.kind in _FLUX_SOURCE_KINDS:
        return "flux-source"
    if d.is_flux("kustomize") and d.kind == "Kustomization":
        return "flux-ks"
    if d.is_flux("helm") and d.kind == "HelmRelease":
        return "flux-hr"
    if d.is_flux("notification") and d.kind == "Provider":
        return "flux-provider"
    if d.is_flux("notification") and d.kind == "Receiver":
        return "flux-receiver"
    if d.kind in ("Deployment", "StatefulSet", "DaemonSet"):
        return "workload"
    return ""



# ═══════════════════════════════════════════════════════════════
# LOADING & DISCOVERY
# ═══════════════════════════════════════════════════════════════

class Manifest:
    """A manifest file: raw text + parsed documents + parse errors."""

    def __init__(self, path: Path, display: str) -> None:
        self.path = path
        self.display = display
        self.text = ""
        self.docs: List[Doc] = []
        self.errors: List[Tuple[str, int]] = []
        self.dups: List[Tuple[str, int]] = []
        self.read_error = ""

    def load(self) -> "Manifest":
        try:
            if self.path.stat().st_size > int(CONFIG.get("max_file_kb", 4096)) * 1024:
                self.read_error = "file larger than max_file_kb"
                return self
            self.text = self.path.read_text(encoding="utf-8", errors="replace")
        except OSError as e:
            self.read_error = str(e)
            return self
        self.parse_text(self.text)
        return self

    def parse_text(self, text: str) -> "Manifest":
        self.text = text
        st = text.lstrip()
        if st.startswith(("{", "[")):
            try:
                data = json.loads(text)
                items = data.get("items") if isinstance(data, dict) and data.get("kind", "").endswith("List") \
                    else (data if isinstance(data, list) else [data])
                for it in as_list(items):
                    self.docs.append(Doc(it, {}, self.display, 0, ""))
                return self
            except ValueError:
                pass
        for off, chunk in split_documents(text):
            try:
                data, lines, dups = parse_yaml(chunk, off)
            except (ParseError, RecursionError, IndexError, ValueError) as e:
                self.errors.append((str(e), getattr(e, "line", 0) or off + 1))
                continue
            self.dups.extend(dups)
            if isinstance(data, dict) and str(data.get("kind", "")).endswith("List") \
                    and isinstance(data.get("items"), list):
                for it in data["items"]:
                    self.docs.append(Doc(it, {}, self.display, off, chunk))
            elif isinstance(data, dict):
                self.docs.append(Doc(data, lines, self.display, off, chunk))
        return self



def discover(root: Path, limit: Optional[int] = None) -> List[Path]:
    limit = limit or int(CONFIG.get("max_files", 2000))
    out: List[Path] = []
    if root.is_file():
        return [root]
    maxd = int(CONFIG.get("max_depth", 12))
    base_depth = len(root.parts)
    for dirpath, dirnames, filenames in os.walk(root, followlinks=bool(CONFIG.get("follow_symlinks"))):
        dirnames[:] = sorted(x for x in dirnames if x not in _SKIP_DIRS)
        if len(Path(dirpath).parts) - base_depth >= maxd:
            dirnames[:] = []
        for fn in sorted(filenames):
            if not fn.lower().endswith((".yaml", ".yml", ".json")):
                continue
            p = Path(dirpath) / fn
            try:
                if p.stat().st_size > int(CONFIG.get("max_file_kb", 4096)) * 1024:
                    continue
                head = p.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            if _RELEVANT_RE.search(head):
                out.append(p)
            if len(out) >= limit:
                return out
    return out



def _display(p: Path, base: Optional[Path]) -> str:
    try:
        if base and base.is_dir():
            return str(p.resolve().relative_to(base.resolve()))
    except ValueError:
        pass
    return str(p)
