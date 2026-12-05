<h1 align="center">🦉 OArgoX</h1>

<p align="center"><b>Offline, read-only security auditor for Argo CD and Flux CD GitOps manifests</b></p>

<p align="center">
  <img src="https://img.shields.io/badge/Platform-Linux-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Category-OCloud-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/License-GPL--3.0-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Python%203-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Deps-stdlib%20only-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/OwlSec-Toolkit-0a0a0a?style=flat-square&labelColor=b30000"/>
  <img src="https://img.shields.io/badge/Version-1.0-0a0a0a?style=flat-square&labelColor=b30000"/>
</p>

<p align="center">
  <a href="https://github.com/owlsecx/OArgoX/releases/tag/v1.0"><b>⬇️ Download v1.0</b></a> ·
  <a href="https://owlsec.org"><b>owlsec.org</b></a>
</p>

---

> ⚠️ **AUTHORISED USE ONLY** — Audit only Argo / Kubernetes manifests and clusters you are authorised to assess. Unauthorised use is illegal.

---

## 📌 Overview

> 🔓 **OArgoX is fully open source.** The complete source code is published in this
> repository under the GNU GPL-3.0. Nothing is hidden: read it, build it, audit it.

GitOps put the whole cluster's desired state in a Git repo — which is wonderful until someone commits a plaintext secret, an `http://` repo URL, an Application pinned to `HEAD`, a Flux source with no signature verification, or an `argocd-rbac-cm` that quietly grants `role:admin` to everyone. OArgoX reads those manifests the way an auditor would and calls them out.

It parses the YAML itself (no PyYAML, no kubectl, no cluster access), classifies each document — Argo CD `Application` / `AppProject` / `argocd-cm` / `argocd-rbac-cm` / Secret, Flux `GitRepository` / `Kustomization` / `HelmRelease` / provider / receiver — and runs the matching checks. Everything comes back with a rule ID, severity, CWE/ATT&CK reference, an A+…F score, and `txt` / `md` / `json` / `csv` / `sarif` output.

---

## ✨ Features

- Plaintext secrets and credential-bearing URLs (masked by default)
- `http://` repos, in-cluster servers used carelessly, unpinned revisions (`HEAD`, floating branches)
- Over-broad Argo CD RBAC, Dex/OIDC weaknesses, risky `cmd-params` toggles
- Applications in the `default` project, missing sync guardrails
- Flux sources without `spec.verify`, insecure decryption, cross-namespace sourceRefs
- Sensitive workloads shipped through GitOps without review

---

## ⚙️ Requirements

- **Linux**
- Python 3.8+ (standard library only)

---

## 📥 Install / Download

**Prebuilt Linux x86-64 binary** — download `OArgoX` from the
[v1.0 release](https://github.com/owlsecx/OArgoX/releases/tag/v1.0):

```bash
chmod +x OArgoX
./OArgoX
```

**From source:**

```bash
git clone https://github.com/owlsecx/OArgoX.git
cd OArgoX
python3 OArgoX --help
```

---

## 🚀 Usage

```bash
python3 OArgoX ./manifests                 # audit a directory
python3 OArgoX app.yaml -f sarif -o out.sarif
cat app.yaml | python3 OArgoX -            # read a stream from stdin
python3 OArgoX --list-rules                # the rule catalogue
python3 OArgoX --explain OAX-032           # explain one rule
python3 OArgoX --template argocd           # print a hardened starter manifest
python3 OArgoX --demo                      # built-in self-test
```

`--fail-on high` turns it into a pipeline gate. `--show-secrets` unmasks (use with care).

Run `./OArgoX` with no arguments for the interactive menu where available. `--help` lists every option.

---

## 🗂️ Project layout

```
LICENSE
README.md
pyproject.toml
.gitignore
OArgoX
oargox/
oargox/__init__.py
oargox/__main__.py
oargox/audit.py
oargox/checks.py
oargox/cli.py
oargox/common.py
oargox/config.py
oargox/demo.py
oargox/findings.py
oargox/manifest.py
oargox/report.py
oargox/rules.py
oargox/state.py
oargox/ui.py
oargox/util.py
oargox/yaml.py
```

---

## 🔍 Transparency

OArgoX is fully open source: the complete code is in this repository, so you can read
exactly what it does. **No telemetry, no analytics, no licence check-in.** Verify it
yourself — read the source.

Release signing, GPL compliance and vulnerability reporting:
[**TRUST.md**](https://github.com/owlsecx/owl-os/blob/main/TRUST.md)

---

## 🤝 Feedback

Found a bug or have an idea? Open an
[issue](https://github.com/owlsecx/OArgoX/issues). Pull requests are welcome.

---

## 📦 Part of OwlSec Toolkit

OArgoX is part of the **OwlSec Toolkit**: 275+ original security and privacy tools,
shipped in [Owl OS](https://github.com/owlsecx/owl-os).

🔗 [owlsec.org](https://owlsec.org)

---

## ©️ License

© 2026 Khaled.s.Haddad / Owlsec LLC

Released under the [GNU General Public License v3.0](LICENSE).
