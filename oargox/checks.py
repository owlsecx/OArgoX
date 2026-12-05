from .common import *  # noqa: F401,F403
from .config import CONFIG
from .manifest import Ctx, Doc, F
from .util import as_list, dget, is_in_cluster, is_plain_http, is_reference, is_unpinned_revision, mask_secret, mask_url, scan_values_for_secrets, tb
from .yaml import parse_yaml_quiet



def _cm_bool(d: Doc, key: str) -> Optional[bool]:
    return tb(d.cm.get(key)) if key in d.cm else None



def _secret_findings(d: Doc, tree: Any, base: str, limit: int = 6) -> List[Dict[str, Any]]:
    out = []
    for p, v in scan_values_for_secrets(tree)[:limit]:
        if _PEM_PRIV_RE.search(v):
            out.append(F("OAX-142", d, base, p + " = " + mask_secret(v)))
        else:
            out.append(F("OAX-072", d, base, base + ": " + p + " = " + mask_secret(v)))
    return out



def _url_findings(d: Doc, url: Any, path: str) -> List[Dict[str, Any]]:
    out = []
    if not url:
        return out
    if is_plain_http(url):
        out.append(F("OAX-016", d, path, mask_url(url)))
    if _URL_CRED_RE.match(str(url)):
        out.append(F("OAX-143", d, path, mask_url(url)))
    return out



# ═══════════════════════════════════════════════════════════════
# ARGO CD — argocd-cm
# ═══════════════════════════════════════════════════════════════

def _check_dex(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    raw = d.cm.get("dex.config")
    if raw is None:
        return out
    cfg = parse_yaml_quiet(raw) if isinstance(raw, str) else raw
    if not isinstance(cfg, dict):
        if re.search(r"insecureSkipVerify:\s*true", str(raw)):
            out.append(F("OAX-004", d, "data.dex.config", "dex.config: insecureSkipVerify: true"))
        return out
    for i, c in enumerate(as_list(cfg.get("connectors"))):
        if not isinstance(c, dict):
            continue
        conf = c.get("config") if isinstance(c.get("config"), dict) else {}
        cid = str(c.get("id") or c.get("type") or i)
        for k in ("insecureSkipVerify", "insecureSkipEmailVerified", "insecureEnableGroups",
                  "insecureNoSSL"):
            if tb(conf.get(k)):
                if k == "insecureEnableGroups":
                    continue
                out.append(F("OAX-004", d, "data.dex.config", "connector " + cid + ": " + k + ": true"))
        cs = conf.get("clientSecret")
        if cs and not is_reference(cs):
            out.append(F("OAX-006", d, "data.dex.config", "dex connector " + cid + " clientSecret=" + mask_secret(cs)))
        if is_plain_http(conf.get("issuer")) or is_plain_http(conf.get("host")):
            out.append(F("OAX-004", d, "data.dex.config", "connector " + cid + " uses http:// issuer/host",
                         title="Dex connector talks to IdP over plain HTTP"))
    return out



def _check_oidc(d: Doc) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if tb(d.cm.get("oidc.tls.insecure.skip.verify")):
        out.append(F("OAX-005", d, "data.oidc.tls.insecure.skip.verify", "oidc.tls.insecure.skip.verify: true"))
    raw = d.cm.get("oidc.config")
    if raw is None:
        return out
    cfg = parse_yaml_quiet(raw) if isinstance(raw, str) else raw
    if not isinstance(cfg, dict):
        return out
    if tb(cfg.get("insecureSkipVerify")):
        out.append(F("OAX-005", d, "data.oidc.config", "oidc.config insecureSkipVerify: true"))
    cs = cfg.get("clientSecret")
    if cs and not is_reference(cs):
        out.append(F("OAX-006", d, "data.oidc.config", "oidc.config clientSecret=" + mask_secret(cs)))
    if is_plain_http(cfg.get("issuer")):
        out.append(F("OAX-005", d, "data.oidc.config", "issuer " + str(cfg.get("issuer")),
                     title="OIDC issuer uses plain HTTP"))
    return out



def _check_repo_entries(d: Doc, key: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    raw = d.cm.get(key)
    if raw is None:
        return out
    lst = parse_yaml_quiet(raw) if isinstance(raw, str) else raw
    for i, r in enumerate(as_list(lst)):
        if not isinstance(r, dict):
            continue
        url = r.get("url")
        path = "data." + key
        out.extend(_url_findings(d, url, path))
        for k in ("insecure", "insecureIgnoreHostKey"):
            if tb(r.get(k)):
                out.append(F("OAX-015", d, path, key + "[" + str(i) + "] " + mask_url(url) + " " + k + ": true"))
        for k in ("password", "sshPrivateKey", "tlsClientCertKey", "githubAppPrivateKey", "bearerToken"):
            v = r.get(k)
            if v is not None and not isinstance(v, dict) and not is_reference(v):
                out.append(F("OAX-017", d, path, key + "[" + str(i) + "] " + k + "=" + mask_secret(v)))
                if _PEM_PRIV_RE.search(str(v)):
                    out.append(F("OAX-142", d, path, key + "[" + str(i) + "] " + k + " = " + mask_secret(v)))
    return out



def check_argocd_cm(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cm = d.cm
    if _cm_bool(d, "users.anonymous.enabled"):
        out.append(F("OAX-001", d, "data.users.anonymous.enabled", "users.anonymous.enabled: true"))
    ae = _cm_bool(d, "admin.enabled")
    if ae is not False:
        out.append(F("OAX-002", d, "data.admin.enabled",
                     "admin.enabled: true" if ae else "admin.enabled not set (defaults to true)",
                     severity="medium" if ae else "low"))
    if _cm_bool(d, "exec.enabled"):
        out.append(F("OAX-003", d, "data.exec.enabled", "exec.enabled: true (shells: " +
                     str(cm.get("exec.shells", "bash,sh,powershell,cmd")) + ")"))
    out.extend(_check_dex(d))
    out.extend(_check_oidc(d))
    if cm.get("url") and is_plain_http(cm.get("url")):
        out.append(F("OAX-007", d, "data.url", "url: " + str(cm.get("url"))))
    for k, v in cm.items():
        m = re.fullmatch(r"accounts\.([^.]+)", str(k))
        if m and "apikey" in str(v).replace(" ", "").lower():
            en = cm.get("accounts." + m.group(1) + ".enabled")
            if tb(en) is not False:
                out.append(F("OAX-009", d, "data." + k, k + ": " + str(v)))
        if str(k).startswith("kustomize.buildOptions"):
            if re.search(r"--enable-(alpha-plugins|exec)", str(v)):
                out.append(F("OAX-011", d, "data." + k, k + ": " + str(v)))
    excl = cm.get("resource.exclusions")
    if excl is None:
        out.append(F("OAX-014", d, "data", "resource.exclusions not defined"))
    else:
        txt = str(excl)
        if not re.search(r"\b(Secret|CertificateRequest|TokenReview|SubjectAccessReview|ExternalSecret|"
                         r"SealedSecret|VaultAuth)\b", txt):
            out.append(F("OAX-014", d, "data.resource.exclusions",
                         "resource.exclusions defined but excludes no sensitive kinds"))
    for key in ("repositories", "repository.credentials", "helm.repositories"):
        out.extend(_check_repo_entries(d, key))
    return out



def check_cmd_params(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cm = d.cm
    if _cm_bool(d, "server.insecure"):
        out.append(F("OAX-020", d, "data.server.insecure", "server.insecure: true"))
    if _cm_bool(d, "server.disable.auth"):
        out.append(F("OAX-021", d, "data.server.disable.auth", "server.disable.auth: true"))
    for k in _PLAINTEXT_PARAMS:
        if _cm_bool(d, k):
            out.append(F("OAX-022", d, "data." + k, k + ": true"))
    for k in ("server.repo.server.strict.tls", "controller.repo.server.strict.tls"):
        if k in cm and tb(cm.get(k)) is False:
            out.append(F("OAX-022", d, "data." + k, k + ": false", severity="low",
                         title="Repo-server strict TLS verification disabled"))
    ns = str(cm.get("application.namespaces", ""))
    if any(x.strip() in ("*", ".*", "/.*/") for x in ns.split(",")):
        out.append(F("OAX-024", d, "data.application.namespaces", "application.namespaces: " + ns))
    return out



# ═══════════════════════════════════════════════════════════════
# ARGO CD — argocd-rbac-cm
# ═══════════════════════════════════════════════════════════════

def parse_policy_csv(text: str) -> List[Tuple[int, List[str]]]:
    rows: List[Tuple[int, List[str]]] = []
    for n, ln in enumerate(str(text or "").splitlines()):
        s = ln.strip()
        if not s or s.startswith("#"):
            continue
        try:
            parts = next(csv.reader([s], skipinitialspace=True))
        except (csv.Error, StopIteration):
            continue
        rows.append((n, [p.strip() for p in parts]))
    return rows



def _is_admin_subject(sub: str) -> bool:
    return sub in ("role:admin",)



def eval_policy_line(d: Doc, path: str, parts: List[str], where: str) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not parts:
        return out
    t = parts[0].lower()
    line = ", ".join(parts)
    if t == "p" and len(parts) >= 5:
        sub, res, act, obj = parts[1], parts[2].lower(), parts[3].lower(), parts[4]
        eff = parts[5].lower() if len(parts) > 5 else "allow"
        if eff != "allow":
            return out
        allobj = obj in ("*", "*/*", "*/*/*")
        if res == "*" and act == "*" and allobj:
            if not _is_admin_subject(sub):
                out.append(F("OAX-032", d, path, where + ": " + line))
        elif not _is_admin_subject(sub):
            if res in ("exec",) and act in ("create", "*"):
                out.append(F("OAX-033", d, path, where + ": " + line))
            elif (res in _SENSITIVE_RESOURCES or res == "*") and act in ("*", "create", "update", "delete"):
                out.append(F("OAX-036", d, path, where + ": " + line))
            elif res in ("applications", "applicationsets", "*") and act in \
                    ("*", "sync", "update", "create", "delete", "override", "action/*") and allobj:
                out.append(F("OAX-035", d, path, where + ": " + line))
        if sub == "*":
            out.append(F("OAX-038", d, path, where + ": " + line))
    elif t == "g" and len(parts) >= 3:
        grp, role = parts[1], parts[2]
        if role == "role:admin" and (grp.lower() in _BROAD_GROUPS or "*" in grp):
            out.append(F("OAX-034", d, path, where + ": " + line))
    return out



def check_rbac_cm(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    cm = d.cm
    pd = str(cm.get("policy.default", "") or "").strip()
    if pd == "role:admin":
        out.append(F("OAX-030", d, "data.policy.default", "policy.default: role:admin"))
    for k, v in cm.items():
        if str(k) == "policy.csv" or re.fullmatch(r"policy\.[\w.-]+\.csv", str(k)):
            for _n, parts in parse_policy_csv(str(v or "")):
                out.extend(eval_policy_line(d, "data." + str(k), parts, str(k)))
    return out



# ═══════════════════════════════════════════════════════════════
# SECRETS — argocd-secret, repository / cluster Secrets, plaintext Secrets
# ═══════════════════════════════════════════════════════════════

def secret_values(d: Doc) -> Dict[str, str]:
    vals: Dict[str, str] = {}
    data = d.data.get("data") if isinstance(d.data.get("data"), dict) else {}
    for k, v in data.items():
        if v is None:
            continue
        try:
            vals[str(k)] = base64.b64decode(str(v).encode(), validate=False).decode("utf-8", "replace")
        except (ValueError, binascii.Error):
            vals[str(k)] = str(v)
    sd = d.data.get("stringData") if isinstance(d.data.get("stringData"), dict) else {}
    for k, v in sd.items():
        if v is not None:
            vals[str(k)] = str(v)
    return vals



def is_sops(d: Doc) -> bool:
    if isinstance(d.data.get("sops"), dict):
        return True
    return any(str(v).startswith("ENC[") for v in (d.data.get("data") or {}).values()) \
        if isinstance(d.data.get("data"), dict) else False



def check_argocd_secret(d: Doc, ctx: Ctx, vals: Dict[str, str]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    pw = vals.get("admin.password")
    if pw is not None:
        pws = pw.strip()
        m = _BCRYPT_RE.match(pws)
        if not m:
            out.append(F("OAX-040", d, "data", "admin.password = " + mask_secret(pws)))
        else:
            cost = int(m.group(1))
            if pws in _WELL_KNOWN_BCRYPT:
                out.append(F("OAX-041", d, "data", "admin.password matches " + _WELL_KNOWN_BCRYPT[pws]))
            elif cost < 10:
                out.append(F("OAX-041", d, "data", "admin.password bcrypt cost " + str(cost) + " (< 10)"))
    keys = [k for k in vals if k != "admin.passwordMtime"]
    if keys:
        out.append(F("OAX-042", d, "data", "unencrypted keys: " + ", ".join(sorted(keys)[:8])))
    if not any(re.match(r"webhook\.[\w.-]+\.(secret|uuid|password)$", k) for k in vals):
        out.append(F("OAX-043", d, "data", "no webhook.*.secret key"))
    return out



def check_secret(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if is_sops(d):
        out.append(F("OAX-140", d, "sops", "sops-encrypted"))
        return out
    vals = secret_values(d)
    stype = str(d.labels.get("argocd.argoproj.io/secret-type", "") or "")
    if d.name == "argocd-secret":
        out.extend(check_argocd_secret(d, ctx, vals))
    elif stype in ("repository", "repo-creds", "repository-write", "repo-write-creds"):
        url = vals.get("url")
        out.extend(_url_findings(d, url, "stringData.url"))
        for k in ("insecure", "insecureIgnoreHostKey"):
            if tb(vals.get(k)):
                out.append(F("OAX-015", d, "stringData", mask_url(url) + " " + k + ": true"))
        for k in ("password", "sshPrivateKey", "githubAppPrivateKey", "tlsClientCertKey", "bearerToken",
                  "gcpServiceAccountKey"):
            if vals.get(k) and not is_reference(vals.get(k)):
                out.append(F("OAX-017", d, "stringData", k + " = " + mask_secret(vals.get(k))))
    elif stype == "cluster":
        cfg = vals.get("config")
        conf = None
        if cfg:
            try:
                conf = json.loads(cfg)
            except ValueError:
                conf = parse_yaml_quiet(cfg)
        if isinstance(conf, dict):
            tls = conf.get("tlsClientConfig") if isinstance(conf.get("tlsClientConfig"), dict) else {}
            if tb(tls.get("insecure")):
                out.append(F("OAX-018", d, "stringData", "server " + str(vals.get("server", "?")) +
                             " tlsClientConfig.insecure: true"))
            for k, v in (("bearerToken", conf.get("bearerToken")), ("password", conf.get("password")),
                         ("keyData", tls.get("keyData"))):
                if v and not is_reference(v):
                    out.append(F("OAX-019", d, "stringData", "config." + k + " = " + mask_secret(v)))
        for k in ("bearerToken", "password"):
            if vals.get(k) and not is_reference(vals.get(k)):
                out.append(F("OAX-019", d, "stringData", k + " = " + mask_secret(vals.get(k))))
    for k, v in vals.items():
        if _PEM_PRIV_RE.search(v) and not (stype and k in ("sshPrivateKey", "githubAppPrivateKey",
                                                           "tlsClientCertKey")):
            out.append(F("OAX-142", d, "data", k + " = " + mask_secret(v)))
    return out



# ═══════════════════════════════════════════════════════════════
# ARGO CD — AppProject
# ═══════════════════════════════════════════════════════════════

def _project_state(d: Doc) -> Dict[str, Any]:
    s = d.spec
    repos = [str(x) for x in as_list(s.get("sourceRepos"))]
    dests = [x for x in as_list(s.get("destinations")) if isinstance(x, dict)]
    open_repos = any(r.strip() in ("*", "**") for r in repos)
    wild_ns = any(str(x.get("namespace", "")).strip() in ("*", "") for x in dests)
    return {"name": d.name, "open_repos": open_repos, "wild_ns": wild_ns,
            "untrusted": open_repos or wild_ns, "dests": dests}



def check_appproject(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    s = d.spec
    st = _project_state(d)
    for r in as_list(s.get("sourceRepos")):
        if str(r).strip() in ("*", "**"):
            out.append(F("OAX-050", d, "spec.sourceRepos", "sourceRepos: '*'"))
        elif is_plain_http(r):
            out.append(F("OAX-016", d, "spec.sourceRepos", "sourceRepos " + mask_url(r)))
    for i, dst in enumerate(st["dests"]):
        p = "spec.destinations." + str(i)
        srv, nm, ns = str(dst.get("server", "") or ""), str(dst.get("name", "") or ""), \
            str(dst.get("namespace", "") or "")
        desc = "server=" + (srv or "-") + " name=" + (nm or "-") + " namespace=" + (ns or "-")
        if srv.strip() == "*" or nm.strip() == "*" or ns.strip() == "*":
            out.append(F("OAX-051", d, p, desc))
        incl = is_in_cluster(srv, nm) or srv.strip() == "*" or nm.strip() == "*"
        if incl and st["untrusted"] and d.name not in ("platform", "argocd", "argo-cd", "infra-admin"):
            out.append(F("OAX-053", d, p, desc + (" (sourceRepos open)" if st["open_repos"] else
                                                     " (namespace wildcard)")))
        if ns.strip() in _GITOPS_SYSTEM_NS:
            out.append(F("OAX-054", d, p, desc))
    for i, w in enumerate(as_list(s.get("clusterResourceWhitelist"))):
        if isinstance(w, dict) and str(w.get("group", "")).strip() in ("*", "") \
                and str(w.get("kind", "")).strip() == "*":
            out.append(F("OAX-052", d, "spec.clusterResourceWhitelist." + str(i),
                         "group=" + repr(w.get("group")) + " kind='*'"))
    if not as_list(s.get("signatureKeys")):
        out.append(F("OAX-055", d, "spec", "spec.signatureKeys empty"))
    if any(str(x).strip() == "*" for x in as_list(s.get("sourceNamespaces"))):
        out.append(F("OAX-056", d, "spec.sourceNamespaces", "sourceNamespaces: '*'"))
    for ri, role in enumerate(as_list(s.get("roles"))):
        if not isinstance(role, dict):
            continue
        rp = "spec.roles." + str(ri)
        for pol in as_list(role.get("policies")):
            try:
                parts = [x.strip() for x in next(csv.reader([str(pol)], skipinitialspace=True))]
            except (csv.Error, StopIteration):
                continue
            if len(parts) >= 5 and parts[0] == "p" and (parts[3] == "*" or parts[2] == "*") \
                    and (parts[5] if len(parts) > 5 else "allow").lower() == "allow":
                out.append(F("OAX-057", d, rp, "role " + str(role.get("name")) + ": " + ", ".join(parts)))
    if not [f for f in out if f["severity"] in ("critical", "high", "medium")]:
        out.append(F("OAX-160", d, "spec", str(len(as_list(s.get("sourceRepos")))) + " repos, " +
                     str(len(st["dests"])) + " destinations"))
    return out



# ═══════════════════════════════════════════════════════════════
# ARGO CD — Application
# ═══════════════════════════════════════════════════════════════

def app_sources(spec: Dict[str, Any]) -> List[Tuple[str, Dict[str, Any]]]:
    out: List[Tuple[str, Dict[str, Any]]] = []
    if isinstance(spec.get("source"), dict):
        out.append(("spec.source", spec["source"]))
    for i, s in enumerate(as_list(spec.get("sources"))):
        if isinstance(s, dict):
            out.append(("spec.sources." + str(i), s))
    return out



def _app_source_checks(d: Doc, base: str, spec: Dict[str, Any]) -> Tuple[List[Dict[str, Any]], List[str]]:
    out: List[Dict[str, Any]] = []
    unpinned: List[str] = []
    for path, src in app_sources(spec):
        rp = (base + "." + path[5:]) if base else path
        out.extend(_url_findings(d, src.get("repoURL"), rp + ".repoURL"))
        rev = src.get("targetRevision")
        is_helm_repo = bool(src.get("chart"))
        if is_helm_repo:
            if is_unpinned_revision(rev) and not re.fullmatch(r"v?\d+\.\d+\.\d+([-+][\w.]+)?", str(rev or "")):
                unpinned.append(str(src.get("chart")) + "@" + str(rev if rev is not None else "<none>"))
        elif not src.get("ref") and is_unpinned_revision(rev):
            unpinned.append(mask_url(src.get("repoURL")) + "@" + str(rev if rev is not None else "HEAD"))
        helm = src.get("helm") if isinstance(src.get("helm"), dict) else {}
        if isinstance(helm.get("values"), str):
            tree = parse_yaml_quiet(helm.get("values"))
            if tree is not None:
                out.extend(_secret_findings(d, tree, rp + ".helm.values"))
        elif isinstance(helm.get("values"), dict):
            out.extend(_secret_findings(d, helm.get("values"), rp + ".helm.values"))
        if isinstance(helm.get("valuesObject"), (dict, list)):
            out.extend(_secret_findings(d, helm.get("valuesObject"), rp + ".helm.valuesObject"))
        if helm.get("parameters"):
            out.extend(_secret_findings(d, helm.get("parameters"), rp + ".helm.parameters"))
        plugin = src.get("plugin") if isinstance(src.get("plugin"), dict) else {}
        if plugin.get("env"):
            out.extend(_secret_findings(d, plugin.get("env"), rp + ".plugin.env"))
        if plugin.get("parameters"):
            out.extend(_secret_findings(d, plugin.get("parameters"), rp + ".plugin.parameters"))
    return out, unpinned



def _sync_checks(d: Doc, base: str, spec: Dict[str, Any], unpinned: List[str]) -> Tuple[List[Dict[str, Any]], bool]:
    out: List[Dict[str, Any]] = []
    sp = spec.get("syncPolicy") if isinstance(spec.get("syncPolicy"), dict) else {}
    pp = (base + ".syncPolicy") if base else "spec.syncPolicy"
    auto_on = "automated" in sp and not (isinstance(sp.get("automated"), dict) and
                                         tb(sp["automated"].get("enabled")) is False)
    auto = sp.get("automated") if isinstance(sp.get("automated"), dict) else {}
    if auto_on:
        prune, heal = bool(tb(auto.get("prune"))), bool(tb(auto.get("selfHeal")))
        if prune and heal and unpinned:
            out.append(F("OAX-070", d, pp + ".automated", "prune+selfHeal from " + ", ".join(unpinned[:3])))
        elif unpinned:
            out.append(F("OAX-071", d, pp, "automated sync from " + ", ".join(unpinned[:3]), severity="medium"))
        if tb(auto.get("allowEmpty")):
            out.append(F("OAX-075", d, pp + ".automated", "allowEmpty: true" + (" with prune" if prune else "")))
    elif unpinned:
        out.append(F("OAX-071", d, pp, ", ".join(unpinned[:3])))
    return out, auto_on



def check_application(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    s = d.spec
    f1, unpinned = _app_source_checks(d, "", s)
    out.extend(f1)
    f2, auto_on = _sync_checks(d, "", s, unpinned)
    out.extend(f2)
    proj = str(s.get("project") or "default")
    if proj == "default" and CONFIG.get("flag_default_proj", True):
        out.append(F("OAX-073", d, "spec.project", "project: " + proj))
    dst = s.get("destination") if isinstance(s.get("destination"), dict) else {}
    ns = str(dst.get("namespace") or "")
    if is_in_cluster(dst.get("server"), dst.get("name")) and ns in _GITOPS_SYSTEM_NS:
        sev = "high" if proj not in ctx.projects or ctx.projects[proj].get("untrusted") or proj == "default" \
            else "medium"
        out.append(F("OAX-074", d, "spec.destination", "in-cluster/" + ns + " via project " + proj, severity=sev))
    pst = ctx.projects.get(proj)
    if pst and pst.get("untrusted") and is_in_cluster(dst.get("server"), dst.get("name")) and auto_on:
        out.append(F("OAX-053", d, "spec.destination", "auto-synced into in-cluster through untrusted project " +
                     proj, severity="high"))
    for i, ig in enumerate(as_list(s.get("ignoreDifferences"))):
        if isinstance(ig, dict) and str(ig.get("kind", "")) in _SENSITIVE_DIFF_KINDS:
            out.append(F("OAX-077", d, "spec.ignoreDifferences." + str(i), "kind " + str(ig.get("kind"))))
    return out



def _container_args(d: Doc) -> List[Tuple[str, str, List[str]]]:
    tpl = dget(d.data, "spec.template.spec") or {}
    out = []
    if not isinstance(tpl, dict):
        return out
    for c in as_list(tpl.get("containers")) + as_list(tpl.get("initContainers")):
        if isinstance(c, dict):
            args = [str(x) for x in as_list(c.get("command")) + as_list(c.get("args"))]
            out.append((str(c.get("name", "?")), str(c.get("image", "")), args))
    return out



def check_workload(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for cname, image, args in _container_args(d):
        joined = " ".join(args)
        if d.name.startswith("argocd") or "argoproj/argocd" in image or "argocd" in cname:
            for fl in ("--insecure", "--disable-auth", "--repo-server-plaintext", "--dex-server-plaintext",
                       "--disable-tls"):
                if re.search(r"(^|\s)" + re.escape(fl) + r"(=true)?(\s|$)", joined):
                    out.append(F("OAX-134", d, "spec.template.spec", cname + ": " + fl))
        if d.name in _FLUX_CONTROLLERS or "fluxcd/" in image:
            ctx.flux_args += "\n" + joined
            for fl in ("--insecure-kubeconfig-exec", "--insecure-kubeconfig-tls"):
                if re.search(re.escape(fl) + r"(=true)?(\s|$)", joined) and fl + "=false" not in joined:
                    out.append(F("OAX-133", d, "spec.template.spec", cname + ": " + fl))
    return out



# ═══════════════════════════════════════════════════════════════
# FLUX CD — sources
# ═══════════════════════════════════════════════════════════════

def check_flux_source(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    s = d.spec
    url = s.get("url") or s.get("endpoint")
    if tb(s.get("insecure")):
        out.append(F("OAX-090", d, "spec.insecure", "insecure: true" + (" url=" + mask_url(url) if url else "")))
    if d.kind != "Bucket":
        out.extend(_url_findings(d, url, "spec.url"))
    ref = s.get("ref") if isinstance(s.get("ref"), dict) else {}
    if d.kind == "GitRepository":
        if not isinstance(s.get("verify"), dict):
            if CONFIG.get("require_verify", True):
                out.append(F("OAX-091", d, "spec", "no spec.verify (url " + mask_url(url) + ")"))
        else:
            out.append(F("OAX-161", d, "spec.verify", "mode " + str(s["verify"].get("mode", "HEAD"))))
        if not (ref.get("tag") or ref.get("semver") or ref.get("commit") or ref.get("name")):
            out.append(F("OAX-093", d, "spec.ref", "branch " + str(ref.get("branch") or "<default>")))
        elif ref.get("semver") and str(ref.get("semver")).strip() in ("*", ">=0.0.0", "x"):
            out.append(F("OAX-093", d, "spec.ref", "semver " + str(ref.get("semver"))))
    elif d.kind == "OCIRepository":
        if not isinstance(s.get("verify"), dict):
            if CONFIG.get("require_verify", True):
                out.append(F("OAX-092", d, "spec", "no spec.verify for " + mask_url(url)))
        else:
            out.append(F("OAX-161", d, "spec.verify", "provider " + str(s["verify"].get("provider", "cosign"))))
        tag = str(ref.get("tag") or "")
        if not (ref.get("digest") or ref.get("semver") or tag) or tag == "latest" \
                or str(ref.get("semver", "")).strip() in ("*", ">=0.0.0"):
            out.append(F("OAX-093", d, "spec.ref", "tag " + (tag or "<latest>")))
    elif d.kind == "HelmRepository":
        if tb(s.get("passCredentials")):
            out.append(F("OAX-094", d, "spec.passCredentials", "passCredentials: true"))
    return out



# ═══════════════════════════════════════════════════════════════
# FLUX CD — Kustomization / HelmRelease
# ═══════════════════════════════════════════════════════════════

def _xns(d: Doc, ref: Any, path: str, what: str) -> List[Dict[str, Any]]:
    if isinstance(ref, dict) and ref.get("namespace") and str(ref.get("namespace")) != (d.ns or "default"):
        return [F("OAX-104", d, path, what + " " + str(ref.get("kind", "")) + "/" + str(ref.get("namespace")) +
                  "/" + str(ref.get("name", "?")) + " from namespace " + (d.ns or "default"))]
    return []



def _decryption(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    dec = d.spec.get("decryption") if isinstance(d.spec.get("decryption"), dict) else None
    if dec and str(dec.get("provider", "")).lower() == "sops":
        return [F("OAX-163", d, "spec.decryption", "provider sops")]
    if ctx.plaintext_secrets:
        f, ln, nm = ctx.plaintext_secrets[0]
        return [F("OAX-102", d, "spec", str(len(ctx.plaintext_secrets)) + " plaintext Secret(s) in tree, e.g. " +
                  nm + " (" + f + ":" + str(ln) + ")")]
    if ctx.sops_secrets:
        return [F("OAX-103", d, "spec", str(ctx.sops_secrets) + " SOPS Secret(s) present")]
    return []



def check_flux_kustomization(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    s = d.spec
    sa = s.get("serviceAccountName")
    if not sa:
        if CONFIG.get("require_sa", True):
            out.append(F("OAX-100", d, "spec", "path " + str(s.get("path", "./"))))
    else:
        out.append(F("OAX-162", d, "spec.serviceAccountName", "serviceAccountName " + str(sa)))
    if tb(s.get("prune")) and not s.get("targetNamespace") and not sa:
        out.append(F("OAX-101", d, "spec.prune", "prune: true, path " + str(s.get("path", "./")) +
                     ", no targetNamespace"))
    out.extend(_decryption(d, ctx))
    out.extend(_xns(d, s.get("sourceRef"), "spec.sourceRef", "sourceRef"))
    for i, dep in enumerate(as_list(s.get("dependsOn"))):
        out.extend(_xns(d, dep, "spec.dependsOn." + str(i), "dependsOn"))
    if tb(s.get("force")):
        out.append(F("OAX-105", d, "spec.force", "force: true"))
    pb = s.get("postBuild") if isinstance(s.get("postBuild"), dict) else {}
    if isinstance(pb.get("substitute"), dict):
        out.extend(_secret_findings(d, pb.get("substitute"), "spec.postBuild.substitute"))
    if tb(dget(s, "patches")) is None and isinstance(s.get("patches"), list):
        blob = json.dumps(s.get("patches"))
        if _PRIV_PATCH_RE.search(blob):
            out.append(F("OAX-106", d, "spec.patches", "Kustomization patch: " +
                         _PRIV_PATCH_RE.search(blob).group(0), title="Kustomization patch injects privileged settings"))
    return out



def check_helmrelease(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    s = d.spec
    pr = s.get("postRenderers")
    if pr:
        blob = json.dumps(pr, default=str)
        m = _PRIV_PATCH_RE.search(blob.replace("\\n", "\n"))
        if m:
            out.append(F("OAX-106", d, "spec.postRenderers", "patch contains " + m.group(0)))
    if isinstance(s.get("values"), (dict, list)):
        out.extend(_secret_findings(d, s.get("values"), "spec.values"))
    sa = s.get("serviceAccountName")
    if not sa:
        if CONFIG.get("require_sa", True):
            out.append(F("OAX-108", d, "spec", "chart " + str(dget(s, "chart.spec.chart") or
                                                             dget(s, "chartRef.name") or "?")))
    else:
        out.append(F("OAX-162", d, "spec.serviceAccountName", "serviceAccountName " + str(sa)))
    chart = dget(s, "chart.spec")
    if isinstance(chart, dict):
        v = chart.get("version")
        sv = str(v).strip() if v is not None else ""
        if not sv or sv in ("*", "x", "X", "latest") or sv.startswith((">", "*")) or "||" in sv \
                or re.fullmatch(r"[~^]?\d+(\.[xX*])?(\.[xX*])?", sv):
            out.append(F("OAX-109", d, "spec.chart.spec.version", "version " + (sv or "<latest>")))
        out.extend(_xns(d, chart.get("sourceRef"), "spec.chart.spec.sourceRef", "chart sourceRef"))
        if not isinstance(chart.get("verify"), dict) and str(dget(chart, "sourceRef.kind", "")) == "HelmRepository" \
                and CONFIG.get("require_verify", True) and ctx_oci_helm(ctx, chart.get("sourceRef")):
            out.append(F("OAX-092", d, "spec.chart.spec", "OCI Helm chart " + str(chart.get("chart")) + " without verify"))
    out.extend(_xns(d, s.get("chartRef"), "spec.chartRef", "chartRef"))
    for i, dep in enumerate(as_list(s.get("dependsOn"))):
        out.extend(_xns(d, dep, "spec.dependsOn." + str(i), "dependsOn"))
    for ph in ("install", "upgrade"):
        blk = s.get(ph) if isinstance(s.get(ph), dict) else {}
        if ph == "upgrade" and tb(blk.get("force")):
            out.append(F("OAX-105", d, "spec.upgrade.force", "upgrade.force: true"))
    return out



def ctx_oci_helm(ctx: Ctx, ref: Any) -> bool:
    return isinstance(ref, dict) and str(ref.get("name")) in _OCI_HELM_REPOS



# ═══════════════════════════════════════════════════════════════
# FLUX CD — notification controller
# ═══════════════════════════════════════════════════════════════

def check_provider(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    s = d.spec
    addr = s.get("address")
    if addr and str(addr).startswith("http://"):
        out.append(F("OAX-120", d, "spec.address", "address " + mask_url(addr)))
    if addr and _HOOK_TOKEN_RE.search(str(addr)):
        out.append(F("OAX-121", d, "spec.address", "type " + str(s.get("type", "?")) + " address " + mask_url(addr)))
    elif addr and _URL_CRED_RE.match(str(addr)):
        out.append(F("OAX-143", d, "spec.address", mask_url(addr)))
    for k in ("token", "password"):
        if s.get(k) and not is_reference(s.get(k)):
            out.append(F("OAX-121", d, "spec." + k, k + " = " + mask_secret(s.get(k))))
    return out



def check_receiver(d: Doc, ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    s = d.spec
    if not s.get("secretRef"):
        out.append(F("OAX-122", d, "spec", "type " + str(s.get("type", "?")) + " without secretRef"))
    return out



_CHECKS: Dict[str, Any] = {
    "argocd-cm": check_argocd_cm, "argocd-rbac-cm": check_rbac_cm, "argocd-cmd-params-cm": check_cmd_params,
    "secret": check_secret, "AppProject": check_appproject, "Application": check_application,
"flux-source": check_flux_source,
    "flux-ks": check_flux_kustomization, "flux-hr": check_helmrelease, "flux-provider": check_provider,
    "flux-receiver": check_receiver, "workload": check_workload,
}
