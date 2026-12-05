from .common import *  # noqa: F401,F403
from .audit import audit_manifests, audit_paths, filter_min, worst_severity
from .config import CONFIG, save_config
from .demo import run_demo
from .findings import sev_at_least, sev_label
from .manifest import Manifest, _display, discover
from .report import EXPORTERS, _md_esc, _safe_name, offer_clipboard, offer_export, offer_save, render_result, top_actions
from .rules import RULES
from .ui import C, _SEV_COLOR, ask, banner, clear, color, err, hint, info, menu_choice, ok, pause, print_header, progress_bar, section, spinner_run, table, terminal_width, warn
from . import state



def template_text(which: str) -> str:
    if which in HARDENED_TEMPLATES:
        return HARDENED_TEMPLATES[which][1]
    return HARDENED_TEMPLATES["argocd"][1] + "---\n" + HARDENED_TEMPLATES["flux"][1]



def explain_rule(rid: str) -> Optional[str]:
    rid = rid.strip().upper()
    if re.fullmatch(r"\d+", rid):
        rid = "OAX-" + rid.zfill(3)
    r = RULES.get(rid)
    if not r:
        return None
    L = [r["id"] + " — " + r["title"],
         "  severity    : " + r["severity"],
         "  category    : " + CATEGORIES.get(r["category"], r["category"]),
         "  product     : " + PRODUCTS.get(r["product"], r["product"]),
         "  CWE         : " + (r["cwe"] or "-"),
         "  ATT&CK      : " + (r["mitre"] or "-"), ""]
    L += ["  " + x for x in textwrap.wrap("Why: " + r["description"], 90)]
    L.append("")
    L += ["  " + x for x in textwrap.wrap("Fix: " + r["remediation"], 90)]
    return "\n".join(L)



# ═══════════════════════════════════════════════════════════════
# INTERACTIVE MODULES
# ═══════════════════════════════════════════════════════════════

def _ask_path(prompt: str, must_dir: bool = False, allow_dir: bool = True) -> Optional[Path]:
    raw = ask(prompt).strip().strip("'\"")
    if not raw:
        err("No path entered.")
        return None
    p = Path(raw).expanduser()
    if must_dir and not p.is_dir():
        err("Not a directory: " + str(p))
        return None
    if not must_dir and not (p.is_file() or (allow_dir and p.is_dir())):
        err("Not found: " + str(p))
        return None
    return p



def _show_result(res: Dict[str, Any], label: str) -> None:
    res = filter_min(res, CONFIG.get("min_severity", "info"))
    render_result(res, verbose=True)
    acts = top_actions(res)
    if acts:
        section("Top priority fixes")
        for i, f in enumerate(acts, 1):
            print("  │ " + str(i) + ". " + sev_label(f["severity"]) + " " + f["title"])
    offer_export(res, label)



def _run_paths(paths: List[Path], label: str) -> None:
    files: List[Path] = []
    for p in paths:
        files.extend(discover(p) if p.is_dir() else [p])
    if not files:
        warn("No Argo CD / Flux manifests found.")
        return
    for i, f in enumerate(files, 1):
        print(progress_bar(i, len(files), label=str(f)[-40:]), end="\r")
    print()
    info(str(len(files)) + " manifest file(s) selected")
    res = spinner_run(lambda: audit_paths(paths), "auditing")
    _show_result(res, label)



def module_audit_path() -> None:
    print_header("Audit a manifest file or GitOps repository")
    hint("A single YAML / JSON file, or a directory (e.g. a cloned GitOps repo / clusters/ tree).")
    hint("Multi-document streams are supported; .git and vendor folders are skipped.")
    p = _ask_path("Path to file or directory")
    if p:
        _run_paths([p], _safe_name(str(p)))



def _module_audit_kind(kind: str) -> None:
    title, h1, h2 = _KIND_HINTS[kind]
    print_header(title)
    hint(h1)
    hint(h2)
    p = _ask_path("Path to " + PRODUCTS[kind] + " manifests")
    if p:
        _run_paths([p], kind + "-" + _safe_name(str(p)))



def module_rules() -> None:
    print_header("Rule catalogue (" + str(len(RULES)) + " rules)")
    rows = [[r["id"], color(r["severity"], _SEV_COLOR.get(r["severity"], C.WHITE)), r["product"],
             r["category"], r["title"], r["cwe"], r["mitre"]] for r in (RULES[k] for k in sorted(RULES))]
    table(["ID", "Severity", "Product", "Category", "Title", "CWE", "ATT&CK"], rows, max_col=58)



def module_explain() -> None:
    print_header("Explain a rule")
    rid = ask("Rule ID (e.g. OAX-032 or 32)")
    txt = explain_rule(rid) if rid else None
    if not txt:
        err("Unknown rule: " + rid)
        return
    print()
    print(color(txt, C.WHITE))



def module_demo() -> None:
    print_header("Self-test demo")
    rc = run_demo(verbose=True)
    if rc:
        warn("Exit code would be " + str(rc))



def module_hardening_template() -> None:
    print_header("Hardened templates")
    opts = {str(i): v[0] for i, v in enumerate(HARDENED_TEMPLATES.values(), 1)}
    opts[str(len(opts) + 1)] = "Both (Argo CD + Flux)"
    try:
        ch = menu_choice(opts, "Template")
    except EOFError:
        return
    if not ch:
        return
    keys = list(HARDENED_TEMPLATES)
    which = keys[int(ch) - 1] if int(ch) <= len(keys) else "all"
    txt = template_text(which)
    print()
    print(color(txt, C.GREEN))
    offer_save(txt, "oargox-hardened-" + which + ".yaml")
    offer_clipboard(txt)



def module_settings() -> None:
    while True:
        print_header("Settings")
        keys = list(_DEFAULT_CONFIG)
        for i, k in enumerate(keys, 1):
            print(f"  {color(f'[{i}]', C.GREEN)}  {k:<18} {color(str(CONFIG[k])[:60], C.CYAN)}")
        print(f"  {color('[R]', C.YELLOW)}  Reset defaults")
        print(f"  {color('[B]', C.RED)}  Back")
        ch = ask("Choose").upper()
        if ch in ("B", ""):
            return
        if ch == "R":
            CONFIG.clear(); CONFIG.update(_DEFAULT_CONFIG)
            save_config(CONFIG); ok("Defaults restored."); continue
        if not ch.isdigit() or not 1 <= int(ch) <= len(keys):
            err("Invalid choice."); continue
        k = keys[int(ch) - 1]
        cur = CONFIG[k]
        if isinstance(cur, bool):
            CONFIG[k] = not cur
            if k == "show_secrets" and CONFIG[k]:
                warn("Secrets will be printed in clear text in reports.")
        else:
            v = ask(f"New value for {k}", str(cur))
            try:
                if isinstance(cur, int):
                    nv: Any = int(v)
                    if not 1 <= nv <= 100000:
                        raise ValueError("value must be 1–100000")
                elif k == "min_severity":
                    if v not in SEVERITIES:
                        raise ValueError("one of " + ", ".join(SEVERITIES))
                    nv = v
                elif k == "fail_on":
                    if v not in SEVERITIES + ["none"]:
                        raise ValueError("one of none, " + ", ".join(SEVERITIES[:5]))
                    nv = v
                else:
                    nv = v
                CONFIG[k] = nv
            except ValueError as e:
                err(f"Invalid value: {e}"); continue
            if k == "save_dir":
                try:
                    Path(CONFIG[k]).expanduser().mkdir(parents=True, exist_ok=True)
                    ok(f"Save dir → {Path(CONFIG[k]).expanduser().resolve()}")
                except OSError as e:
                    err(f"Cannot create directory: {e}")
        if save_config(CONFIG):
            ok(f"{k} = {CONFIG[k]}")



def module_about() -> None:
    print_header("About OArgoX")
    print()
    info(f"Version : {__edition__}")
    info(f"Author  : {__author__}")
    info(f"Website : {__website__}")
    info(f"License : {__license__}")
    info(f"Config  : {_CONFIG_FILE}")
    info(f"Rules   : {len(RULES)}")
    print()
    section("Scoring model")
    for s in SEVERITIES[:4]:
        print(f"  │ {sev_label(s)} penalty {_SEV_PENALTY[s]}")
    print("  │ any critical caps the grade at E; three highs cap it at D")
    print()
    hint("Offline & read-only: manifests are parsed locally, nothing is applied, no network connections.")
    hint("Scope: Argo CD and Flux CD controllers only — Kubernetes RBAC → OK8sRbac, CI pipelines → OCiPipe.")
    hint("Secrets (tokens, passwords, keys, webhook URLs) are masked unless show_secrets is enabled.")
    hint("Audit only systems you own or are authorised to assess.")



# ═══════════════════════════════════════════════════════════════
# MENU
# ═══════════════════════════════════════════════════════════════

_MENU_ITEMS = [
    ("1",  C.GREEN,   "Audit Path / Repo",    "file or GitOps repository tree"),
    ("2",  C.GREEN,   "Audit Argo CD",        "argocd-cm / rbac / AppProject / Application"),
    ("3",  C.GREEN,   "Audit Flux CD",        "sources / Kustomization / HelmRelease"),
    ("4",  C.MAGENTA, "Hardened Templates",   "secure Argo CD / Flux baselines"),
    ("R",  C.MAGENTA, "Rule Catalogue",       "IDs, severity, CWE, ATT&CK"),
    ("E",  C.MAGENTA, "Explain Rule",         "details & remediation for one rule"),
    ("D",  C.BLUE,    "Self-Test Demo",       "weak vs hardened sets"),
    ("S",  C.YELLOW,  "Settings",             "thresholds, filters, masking ..."),
    ("A",  C.YELLOW,  "About",                "version & scoring model"),
    ("X",  C.RED,     "Exit",                 ""),
]



_DISPATCH = {
    "1": module_audit_path,
    "2": lambda: _module_audit_kind("argocd"),
    "3": lambda: _module_audit_kind("flux"),
    "4": module_hardening_template,
    "R": module_rules,
    "E": module_explain,
    "D": module_demo,
    "S": module_settings,
    "A": module_about,
}



def main_menu() -> None:
    while True:
        clear(); banner()
        for key, clr, label, desc in _MENU_ITEMS:
            desc_s = color(f"─ {desc}", C.DIM) if desc else ""
            print(f"  {color('['+key+']', clr):<{14 if state._NO_COLOR else 23}}{color(f'{label:<20}', C.WHITE)} {desc_s}")
        print()
        print(color("─" * min(terminal_width(), 70), C.CYAN))
        try:
            choice = input(color("[»] Select option: ", C.YELLOW)).strip().upper()
        except EOFError:
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            return
        if choice == "X":
            print(color(f"\n  [✔] Goodbye! — {__website__}\n", C.GREEN))
            sys.exit(0)
        fn = _DISPATCH.get(choice)
        if fn:
            clear()
            try:
                fn()
            except KeyboardInterrupt:
                warn("Operation cancelled.")
            except EOFError:
                print()
            try:
                pause()
            except EOFError:
                return
        else:
            err(f"Unknown option '{choice}'.")
            time.sleep(1)



def _emit(text: str, out: Optional[str]) -> int:
    if out:
        try:
            p = Path(out).expanduser()
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")
            print(f"[+] written {p} ({p.stat().st_size} bytes)", file=sys.stderr)
        except OSError as e:
            print(f"[ERROR] cannot write {out}: {e}", file=sys.stderr)
            return 1
    else:
        print(text)
    return 0



def _list_rules_text(fmt: str) -> str:
    rules = [RULES[k] for k in sorted(RULES)]
    if fmt in ("json", "sarif"):
        return json.dumps(rules, indent=2)
    if fmt == "csv":
        buf = io.StringIO()
        w = csv.writer(buf)
        w.writerow(["id", "severity", "category", "product", "title", "cwe", "mitre", "remediation"])
        for r in rules:
            w.writerow([r["id"], r["severity"], r["category"], r["product"], r["title"], r["cwe"], r["mitre"],
                        r["remediation"]])
        return buf.getvalue()
    if fmt == "md":
        L = ["| ID | Severity | Product | Category | Title | CWE | ATT&CK |", "|---|---|---|---|---|---|---|"]
        for r in rules:
            L.append("| " + " | ".join([r["id"], r["severity"], r["product"], r["category"], _md_esc(r["title"]),
                                        r["cwe"], r["mitre"]]) + " |")
        return "\n".join(L)
    L = []
    for r in rules:
        L.append(r["id"].ljust(9) + r["severity"].upper().ljust(10) + r["product"].ljust(8) +
                 r["category"].ljust(11) + r["title"] +
                 ("  [" + " ".join(x for x in (r["cwe"], r["mitre"]) if x) + "]" if r["cwe"] or r["mitre"] else ""))
    return "\n".join(L)



def cli_main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="OArgoX", epilog=_EPILOG, formatter_class=argparse.RawDescriptionHelpFormatter,
        description="OArgoX — offline, read-only Argo CD / Flux CD GitOps controller manifest auditor")
    parser.add_argument("paths", nargs="*", metavar="PATH",
                        help="manifest files or directories ('-' reads a YAML stream from stdin)")
    parser.add_argument("--min-severity", choices=SEVERITIES, help="hide findings below this level")
    parser.add_argument("--fail-on", choices=["none"] + SEVERITIES[:5],
                        help="exit 2 if any finding is at/above this severity")
    parser.add_argument("-f", "--format", choices=list(EXPORTERS), help="report format")
    parser.add_argument("--json", action="store_true", help="shortcut for --format json")
    parser.add_argument("--sarif", action="store_true", help="shortcut for --format sarif")
    parser.add_argument("--md", action="store_true", help="shortcut for --format md")
    parser.add_argument("--csv", action="store_true", help="shortcut for --format csv")
    parser.add_argument("-o", "--output", help="write report to file")
    parser.add_argument("--no-verify-required", action="store_true",
                        help="do not flag Flux sources without spec.verify")
    parser.add_argument("--allow-default-project", action="store_true",
                        help="do not flag Applications in the default project")
    parser.add_argument("--show-secrets", action="store_true", help="do not mask secrets in output")
    parser.add_argument("--list-rules", action="store_true", help="print the rule catalogue")
    parser.add_argument("--explain", metavar="RULE", help="explain one rule (e.g. OAX-032)")
    parser.add_argument("--template", nargs="?", const="all", choices=["all", "argocd", "flux"],
                        help="print a hardened manifest template")
    parser.add_argument("--demo", action="store_true", help="run the built-in self-test")
    parser.add_argument("-q", "--quiet", action="store_true", help="compact output (no refs / fixes)")
    parser.add_argument("--no-color", action="store_true", help="disable ANSI colours")
    parser.add_argument("--version", action="version",
                        version=f"OArgoX {__edition__} ({__website__})")
    args = parser.parse_args(argv)

    if args.no_color:
        state._NO_COLOR = True
    if args.show_secrets:
        CONFIG["show_secrets"] = True
    if args.no_verify_required:
        CONFIG["require_verify"] = False
    if args.allow_default_project:
        CONFIG["flag_default_proj"] = False
    fmt = ("json" if args.json else "sarif" if args.sarif else "md" if args.md else
           "csv" if args.csv else (args.format or "txt"))

    if args.list_rules:
        return _emit(_list_rules_text(fmt), args.output)
    if args.explain:
        txt = explain_rule(args.explain)
        if not txt:
            print(f"[ERROR] unknown rule: {args.explain}", file=sys.stderr)
            return 1
        return _emit(txt, args.output)
    if args.template:
        return _emit(template_text(args.template), args.output)
    if args.demo:
        return run_demo(verbose=not args.quiet)
    if not args.paths:
        parser.print_help()
        return 0

    mans: List[Manifest] = []
    roots: List[str] = []
    for c in args.paths:
        if c == "-":
            mans.append(Manifest(Path("<stdin>"), "<stdin>").parse_text(sys.stdin.read()))
            continue
        p = Path(c).expanduser()
        if p.is_dir():
            roots.append(str(p))
            for f in discover(p):
                mans.append(Manifest(f, _display(f, p)).load())
        elif p.is_file():
            mans.append(Manifest(p, str(p)).load())
        else:
            print(f"[ERROR] not found: {c}", file=sys.stderr)
            return 1
    if not mans:
        print("[!] no Argo CD / Flux manifests discovered", file=sys.stderr)
        return 0
    result = audit_manifests(mans, ", ".join(roots) or None)
    min_sev = args.min_severity or CONFIG.get("min_severity", "info")
    shown = filter_min(result, min_sev)

    rc = 0
    if fmt != "txt" or args.output:
        rc = _emit(EXPORTERS[fmt][0](shown), args.output)
    else:
        render_result(shown, verbose=not args.quiet)
    fail_on = args.fail_on or CONFIG.get("fail_on", "none")
    if fail_on and fail_on != "none":
        ws = worst_severity(result)
        if sev_at_least(ws, fail_on) and ws != "pass":
            print(f"[FAIL] worst severity '{ws}' ≥ --fail-on '{fail_on}'", file=sys.stderr)
            return 2
    return rc



# ═══════════════════════════════════════════════════════════════
# ENTRY POINT
# ═══════════════════════════════════════════════════════════════

def main() -> None:
    if len(sys.argv) > 1:
        try:
            sys.exit(cli_main())
        except KeyboardInterrupt:
            print("\n[!] Interrupted.", file=sys.stderr)
            sys.exit(130)
    else:
        try:
            main_menu()
        except (KeyboardInterrupt, EOFError):
            print(color("\n\n  [!] Interrupted. Goodbye!\n", C.YELLOW))
            sys.exit(0)
        except Exception as e:
            print(color(f"\n  [✘] Fatal error: {e}", C.RED))
            traceback.print_exc()
            sys.exit(1)
