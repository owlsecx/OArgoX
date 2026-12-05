from .common import *  # noqa: F401,F403
from .audit import audit_paths
from .config import CONFIG
from .report import EXPORTERS, render_result, render_score
from .rules import RULES
from .ui import err, ok, print_header, section
from .util import mask_secret



def _demo_build(tmp: Path) -> Dict[str, List[Path]]:
    weak = tmp / "weak"
    hard = tmp / "hardened"
    for d in (weak, hard):
        d.mkdir(parents=True, exist_ok=True)
    (weak / "argocd-install.yaml").write_text(_DEMO_ARGO_WEAK, encoding="utf-8")
    (weak / "flux-tenant.yaml").write_text(_DEMO_FLUX_WEAK, encoding="utf-8")
    (hard / "argocd.yaml").write_text(HARDENED_TEMPLATES["argocd"][1], encoding="utf-8")
    (hard / "flux.yaml").write_text(HARDENED_TEMPLATES["flux"][1], encoding="utf-8")
    (hard / "secret.sops.yaml").write_text(_DEMO_SOPS_SECRET, encoding="utf-8")
    return {"weak": [weak], "hard": [hard]}



def run_demo(verbose: bool = True) -> int:
    tmp = Path(tempfile.mkdtemp(prefix="oargox-demo-"))
    missed: List[str] = []
    try:
        os.chmod(tmp, 0o700)
        built = _demo_build(tmp)
        res_w = audit_paths(built["weak"])
        res_h = audit_paths(built["hard"])
        if verbose:
            render_result(res_w, verbose=False)
            render_result(res_h, verbose=False)
        print_header("Self-test verdict")
        for key, exp in _DEMO_EXPECT.items():
            section("weak " + PRODUCTS[key])
            rep = next((r for r in res_w["reports"] if key in r["kind"]), None)
            got = {f["rule"] for f in rep["findings"]} if rep else set()
            for rid in exp:
                if rid in got:
                    ok(rid + "  detected — " + RULES[rid]["title"])
                else:
                    err(rid + "  MISSED   — " + RULES[rid]["title"])
                    missed.append(rid)
            if rep and rep["score"]["grade"] not in ("E", "F"):
                err("weak " + key + " graded " + rep["score"]["grade"] + " (expected E/F)")
                missed.append("grade-" + key)
        section("hardened set (Argo CD + Flux)")
        hgot: Set[str] = set()
        for r in res_h["reports"]:
            hgot |= {f["rule"] for f in r["findings"]}
            bad = [f for f in r["findings"] if f["severity"] in ("critical", "high", "medium")]
            if bad:
                for f in bad:
                    err("hardened false positive: " + f["rule"] + " " + f["title"] + " [" + f["evidence"] + "]")
                missed.append("hardened-fp-" + r["target"])
            else:
                ok("hardened " + r["target"].ljust(18) + " no medium/high/critical (grade " + r["score"]["grade"] + ")")
        for rid in _DEMO_EXPECT_PASS:
            if rid in hgot:
                ok(rid + "  recognised — " + RULES[rid]["title"])
            else:
                err(rid + "  not recognised — " + RULES[rid]["title"])
                missed.append(rid + "-pass")
        section("exports & secret masking")
        for fmt, (fn, _ext) in EXPORTERS.items():
            for label, res in (("weak", res_w), ("hard", res_h)):
                try:
                    txt = fn(res)
                    if fmt in ("json", "sarif"):
                        json.loads(txt)
                    if not CONFIG.get("show_secrets"):
                        leaked = [s for s in _DEMO_SECRETS if s in txt]
                        if leaked:
                            raise ValueError("secret leaked into export: " + mask_secret(leaked[0]))
                except Exception as e:
                    err("export " + fmt + "/" + label + " failed: " + str(e))
                    missed.append("export-" + fmt + "-" + label)
                    break
            else:
                ok(fmt.upper().ljust(6) + " export valid, secrets masked")
        render_score(res_w["overall"], "Weak")
        render_score(res_h["overall"], "Hardened")
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
    print()
    if missed:
        err("Self-test FAILED — " + str(len(missed)) + " expectation(s) missed: " + ", ".join(missed[:12]))
        return 3
    ok("Self-test passed — all " + str(sum(len(v) for v in _DEMO_EXPECT.values())) +
       " expected detections fired, hardened baseline clean.")
    return 0
