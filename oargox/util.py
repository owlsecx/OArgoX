from .common import *  # noqa: F401,F403
from .config import CONFIG



# ═══════════════════════════════════════════════════════════════
# VALUE HELPERS
# ═══════════════════════════════════════════════════════════════

def tb(v: Any) -> Optional[bool]:
    if isinstance(v, bool):
        return v
    if v is None:
        return None
    s = str(v).strip().lower()
    if s in ("true", "yes", "on", "1", "y"):
        return True
    if s in ("false", "no", "off", "0", "n", ""):
        return False
    return None



def dget(d: Any, path: str, default: Any = None) -> Any:
    cur = d
    for part in path.split("."):
        if isinstance(cur, dict) and part in cur:
            cur = cur[part]
        elif isinstance(cur, list) and part.isdigit() and int(part) < len(cur):
            cur = cur[int(part)]
        else:
            return default
    return cur



def as_list(v: Any) -> List[Any]:
    if v is None:
        return []
    if isinstance(v, list):
        return v
    return [v]



def mask_secret(s: Any) -> str:
    s = "" if s is None else str(s)
    if CONFIG.get("show_secrets"):
        return s
    if not s:
        return "''"
    if "\n" in s or "BEGIN" in s:
        return "<" + str(len(s)) + " bytes, masked>"
    if len(s) <= 6:
        return "*" * len(s)
    return s[:2] + "*" * min(10, max(4, len(s) - 4)) + s[-2:]



def mask_url(u: Any) -> str:
    s = str(u or "")
    if CONFIG.get("show_secrets"):
        return s
    s = _URL_CRED_RE.sub(lambda m: m.group(0).split("://")[0] + "://" + m.group(1) + ":****@", s)
    s = re.sub(r"(hooks\.slack\.com/services/)[^\s\"']+", r"\1****", s)
    s = re.sub(r"(api/webhooks/\d+/)[^\s\"'/]+", r"\1****", s)
    s = re.sub(r"(webhook\.office\.com/webhookb2/)[^\s\"']+", r"\1****", s)
    s = re.sub(r"(api\.telegram\.org/bot)[^/\s]+", r"\1****", s)
    s = re.sub(r"([?&](token|key|apikey|api_key|access_token|code|routing_key|sig)=)[^&\s\"']+", r"\1****", s,
               flags=re.I)
    return s



def is_reference(v: Any) -> bool:
    """Values pulled from secrets / env / templates are not inline secrets."""
    s = str(v if v is not None else "").strip()
    if not s or s.lower() in ("changeme", "<redacted>", "redacted", "null", "none", "''", '""'):
        return True
    if _TEMPLATE_RE.fullmatch(s) or s.startswith(("$", "{{", "<", "vault:", "ref+", "ENC[", "env:", "file:",
                                                   "${", "secretref", "sm://", "aws:", "gcp:")):
        return True
    return False



def looks_secret_key(k: str) -> bool:
    k = str(k)
    last = re.split(r"[.\[\]/]", k)[-1] if k else k
    if re.match(r"(existing|use|create|enable|auto|generate)", last, re.I):
        return False
    return bool(_SECRET_KEY_RE.search(last)) and not _SECRET_KEY_EXCLUDE_RE.search(last)



def scan_values_for_secrets(obj: Any, prefix: str = "", depth: int = 0) -> List[Tuple[str, str]]:
    """Walk a values tree and return (path, value) for credential-like literals."""
    out: List[Tuple[str, str]] = []
    if depth > 30:
        return out
    if isinstance(obj, dict):
        for k, v in obj.items():
            p = (prefix + "." + str(k)) if prefix else str(k)
            if isinstance(v, (dict, list)):
                out.extend(scan_values_for_secrets(v, p, depth + 1))
            elif v is not None and not isinstance(v, bool) and looks_secret_key(str(k)):
                sv = str(v)
                if len(sv) >= 4 and not is_reference(sv):
                    out.append((p, sv))
            elif isinstance(v, str) and _PEM_PRIV_RE.search(v):
                out.append((p, v))
    elif isinstance(obj, list):
        for i, v in enumerate(obj):
            p = prefix + "[" + str(i) + "]"
            if isinstance(v, dict) and "name" in v and "value" in v and len(v) <= 3:
                # name/value pair lists (Helm parameters, plugin env, container env)
                if looks_secret_key(str(v.get("name"))) and v.get("value") is not None \
                        and not is_reference(v.get("value")) and len(str(v.get("value"))) >= 4:
                    out.append(((prefix + "." if prefix else "") + str(v.get("name")), str(v.get("value"))))
                continue
            out.extend(scan_values_for_secrets(v, p, depth + 1))
    return out



def url_scheme(u: Any) -> str:
    s = str(u or "").strip()
    if s.startswith("git@") or re.match(r"^[\w.-]+@[\w.-]+:", s):
        return "ssh"
    try:
        return (urlsplit(s).scheme or "").lower()
    except ValueError:
        return ""



def is_plain_http(u: Any) -> bool:
    return url_scheme(u) in ("http", "git")



def is_in_cluster(server: Any, name: Any = None) -> bool:
    s = str(server or "").strip().rstrip("/")
    return s in {x.rstrip("/") for x in _IN_CLUSTER_SERVERS} or str(name or "").strip() == "in-cluster"



def is_unpinned_revision(rev: Any) -> bool:
    s = str(rev if rev is not None else "").strip()
    if not s or s.upper() == "HEAD":
        return True
    if re.fullmatch(r"[0-9a-f]{7,40}", s):
        return False
    if re.fullmatch(r"v?\d+\.\d+\.\d+([-+][\w.]+)?", s):
        return False
    if re.search(r"[*xX^~><]|\|\|", s) and re.search(r"\d", s):
        return True     # semver range (helm) — moves with new releases
    if re.fullmatch(r"v?\d+(\.\d+)?", s):
        return True
    if s.startswith("refs/tags/"):
        return False
    return True         # branch name
