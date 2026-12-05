from .common import *  # noqa: F401,F403
from .checks import _CHECKS, _container_args, _project_state, is_sops, secret_values
from .findings import finding, sev_at_least
from .manifest import Ctx, F, Manifest, _display, classify, discover
from .ui import C, _GRADE_COLOR, stamp



# ═══════════════════════════════════════════════════════════════
# SCORING & ENGINE
# ═══════════════════════════════════════════════════════════════

def _letter(score: int) -> str:
    for th, g in ((95, "A+"), (85, "A"), (75, "B"), (60, "C"), (45, "D"), (30, "E")):
        if score >= th:
            return g
    return "F"



def grade_color(g: str) -> str:
    return _GRADE_COLOR.get(g, C.WHITE)



def compute_score(findings: List[Dict[str, Any]]) -> Dict[str, Any]:
    pen = 0
    per_rule: Dict[str, int] = {}
    counts = {s: 0 for s in SEVERITIES}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
        p = _SEV_PENALTY.get(f["severity"], 0)
        n = per_rule.get(f["rule"], 0)          # diminishing returns for repeats of one rule
        per_rule[f["rule"]] = n + 1
        pen += int(p / (1 + n))
    score = max(0, 100 - pen)
    g = _letter(score)
    if counts["critical"] and g not in ("E", "F"):
        g = "E"
    elif counts["high"] >= 3 and g in ("A+", "A", "B", "C"):
        g = "D"
    elif counts["high"] and g in ("A+", "A"):
        g = "B"
    return {"score": score, "grade": g, "counts": counts}



def dedupe(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    seen: Set[Tuple[str, str, str, int]] = set()
    out = []
    for f in findings:
        k = (f["rule"], f["evidence"], f["file"], f["line"])
        if k in seen:
            continue
        seen.add(k)
        out.append(f)
    return out



def sort_findings(findings: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    return sorted(findings, key=lambda f: (-_SEV_RANK.get(f["severity"], 0), f["rule"], f["file"], f["line"]))



def _safe_run(ff: List[Dict[str, Any]], fn: Any, display: str) -> None:
    try:
        ff.extend(fn())
    except Exception as e:  # never let one check kill the audit
        ff.append(finding("OAX-152", file=display, severity="info", evidence=type(e).__name__ + ": " + str(e)))



def build_context(mans: List[Manifest]) -> Ctx:
    ctx = Ctx()
    _OCI_HELM_REPOS.clear()
    for m in mans:
        ctx.texts.append(m.text)
        for d in m.docs:
            c = classify(d)
            if c == "secret":
                if is_sops(d):
                    ctx.sops_secrets += 1
                elif secret_values(d) and str(d.data.get("type", "")) not in (
                        "kubernetes.io/service-account-token",):
                    ctx.plaintext_secrets.append((d.file, d.ln(), d.ref))
            elif c == "AppProject":
                ctx.projects[d.name] = _project_state(d)
            elif c in ("flux-ks", "flux-hr"):
                ctx.flux_objects.append(d)
            elif c == "flux-source" and d.kind == "HelmRepository" and str(d.spec.get("type", "")) == "oci":
                _OCI_HELM_REPOS.add(d.name)
            elif c == "workload":
                for _cn, image, args in _container_args(d):
                    if d.name in _FLUX_CONTROLLERS or "fluxcd/" in image:
                        ctx.flux_args += "\n" + " ".join(args)
    return ctx



def audit_manifest(m: Manifest, ctx: Ctx) -> Dict[str, Any]:
    t0 = time.time()
    ff: List[Dict[str, Any]] = []
    if m.read_error:
        ff.append(finding("OAX-153", file=m.display, evidence=m.read_error))
    for e, ln in m.errors:
        ff.append(finding("OAX-151", file=m.display, line=ln, evidence=e[:120]))
    kinds: Dict[str, int] = {}
    prods: Set[str] = set()
    for d in m.docs:
        c = classify(d)
        if not c:
            continue
        kinds[d.kind] = kinds.get(d.kind, 0) + 1
        if c in _PRODUCT_OF:
            prods.add(_PRODUCT_OF[c])
        _safe_run(ff, lambda d=d, c=c: _CHECKS[c](d, ctx), m.display)
    ff = sort_findings(dedupe(ff))
    role = " + ".join(PRODUCTS[p] for p in sorted(prods)) if prods else "manifests"
    ff.append(finding("OAX-150", file=m.display, evidence=str(len(m.docs)) + " document(s): " +
                      (", ".join(k + "×" + str(v) for k, v in sorted(kinds.items())) or "no GitOps objects")))
    return {"target": m.display, "path": str(m.path), "kind": "/".join(sorted(prods)) or "other", "role": role,
            "summary": {"documents": len(m.docs), "objects": ", ".join(sorted(kinds)) or "-"},
            "findings": ff, "score": compute_score(ff), "elapsed": round(time.time() - t0, 3),
            "timestamp": stamp(utc=True) + "Z"}



def global_findings(ctx: Ctx) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    if not ctx.flux_objects:
        return out
    d0 = ctx.flux_objects[0]
    where = "scanned tree"
    if not ctx.lockdown("--no-cross-namespace-refs=true"):
        out.append(F("OAX-130", d0, "", "--no-cross-namespace-refs=true not found in " + where))
    if not ctx.lockdown("--default-service-account"):
        out.append(F("OAX-131", d0, "", "--default-service-account not found in " + where))
    if not ctx.lockdown("--no-remote-bases=true") and any(x.kind == "Kustomization" for x in ctx.flux_objects):
        out.append(F("OAX-132", d0, "", "--no-remote-bases=true not found in " + where))
    return out



def audit_manifests(mans: List[Manifest], root: Optional[str] = None) -> Dict[str, Any]:
    ctx = build_context(mans)
    reports = [audit_manifest(m, ctx) for m in mans]
    gl = global_findings(ctx)
    if gl:
        for r in reports:
            if r["target"] == gl[0]["file"]:
                r["findings"] = sort_findings(dedupe(r["findings"] + gl))
                r["score"] = compute_score(r["findings"])
                break
    allf = [f for r in reports for f in r["findings"]]
    return {"tool": "OArgoX", "version": __version__, "generated": stamp(utc=True) + "Z",
            "root": root, "reports": reports, "overall": compute_score(allf),
            "context": {"plaintext_secrets": len(ctx.plaintext_secrets), "sops_secrets": ctx.sops_secrets,
                        "projects": sorted(ctx.projects), "flux_reconcilers": len(ctx.flux_objects)}}



def audit_paths(paths: List[Path]) -> Dict[str, Any]:
    mans: List[Manifest] = []
    roots = []
    for p in paths:
        if p.is_dir():
            roots.append(str(p))
            for f in discover(p):
                mans.append(Manifest(f, _display(f, p)).load())
        else:
            mans.append(Manifest(p, str(p)).load())
    return audit_manifests(mans, ", ".join(roots) or None)



def filter_min(result: Dict[str, Any], min_sev: str) -> Dict[str, Any]:
    if min_sev in ("info", "pass", ""):
        return result
    out = dict(result)
    out["reports"] = []
    for r in result["reports"]:
        r2 = dict(r)
        r2["findings"] = [f for f in r["findings"] if sev_at_least(f["severity"], min_sev)]
        out["reports"].append(r2)
    return out



def worst_severity(result: Dict[str, Any]) -> str:
    best = "pass"
    for r in result["reports"]:
        for f in r["findings"]:
            if _SEV_RANK.get(f["severity"], 0) > _SEV_RANK.get(best, 0):
                best = f["severity"]
    return best
