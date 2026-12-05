#!/usr/bin/env python3
# ============================================================
#   OArgoX — GitOps Controller Security Auditor
#        Argo CD | Flux CD | AppProject | Application
#   RBAC | Sync Policy | Sources | Verification | Secrets
#
#   Author  : khaled.s.haddad
#   Website : owlsec.org
#   Version : 1.0.0  — Professional Edition
#   License : MIT
#   Python  : 3.8+
#
#   Changelog v1.0.0
#   ─────────────────────────────────────────────────────────
#   [NEW]  Stdlib YAML-subset parser — multi-document streams,
#          maps / lists, flow collections, block scalars, lines
#   [NEW]  Argo CD — argocd-cm, argocd-rbac-cm, argocd-cmd-params-cm,
#          argocd-secret, repo / cluster Secrets, AppProject, Application
#   [NEW]  Flux CD — Git/Helm/OCI sources, Kustomization, HelmRelease,
#          Provider, Receiver, controller multi-tenancy lockdown flags
#   [NEW]  Secrets masked; CWE + MITRE ATT&CK; score + grade A+..F
#   [NEW]  Export TXT / MD / JSON / CSV / SARIF; --demo; --fail-on
#
#   Scope  : GitOps controllers only. Kubernetes RBAC objects are
#            covered by OK8sRbac, CI pipelines by OCiPipe.
# ============================================================

from __future__ import annotations

import argparse
import base64
import binascii
import concurrent.futures as cf
import csv
import io
import json
import os
import re
import shutil
import subprocess
import sys
import tempfile
import textwrap
import time
import traceback
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit



__version__ = "1.0.0"


__author__  = "khaled.s.haddad"


__website__ = "owlsec.org"


__license__ = "MIT"


__edition__ = "1.0.0 — Professional Edition"



# ═══════════════════════════════════════════════════════════════
# CONFIGURATION
# ═══════════════════════════════════════════════════════════════

_APP_DIR      = Path.home() / "OArgoX"


_CONFIG_FILE  = _APP_DIR / "config.json"



_DEFAULT_CONFIG: Dict[str, Any] = {
    "min_severity":       "info",
    "fail_on":            "none",
    "max_depth":          12,
    "max_files":          2000,
    "max_file_kb":        4096,
    "follow_symlinks":    False,
    "require_verify":     True,
    "require_sa":         True,
    "flag_default_proj":  True,
    "show_secrets":       False,
    "save_dir":           str(_APP_DIR),
    "clipboard":          True,
}



# ═══════════════════════════════════════════════════════════════
# FINDING MODEL
# ═══════════════════════════════════════════════════════════════

SEVERITIES: List[str] = ["critical", "high", "medium", "low", "info", "pass"]



_SEV_PENALTY: Dict[str, int] = {
    "critical": 40, "high": 20, "medium": 9, "low": 3, "info": 0, "pass": 0,
}



_SEV_ICON: Dict[str, str] = {
    "critical": "[✘✘]", "high": "[✘]", "medium": "[!]",
    "low": "[~]", "info": "[i]", "pass": "[✔]",
}



_SEV_RANK: Dict[str, int] = {s: i for i, s in enumerate(reversed(SEVERITIES))}  # pass=0 … critical=5



_SARIF_LEVEL: Dict[str, str] = {
    "critical": "error", "high": "error", "medium": "warning", "low": "note", "info": "note", "pass": "none",
}



CATEGORIES: Dict[str, str] = {
    "auth":      "Argo CD Authentication & SSO",
    "rbac":      "Argo CD RBAC Policy",
    "server":    "Argo CD Server / Component Flags",
    "project":   "AppProject Boundaries",
    "app":       "Application Sync & Source Pinning",
    "repo":      "Repository & Cluster Credentials",
    "source":    "Flux Sources & Verification",
    "reconcile": "Flux Kustomization / HelmRelease",
    "notify":    "Flux Notifications & Receivers",
    "tenancy":   "Multi-Tenancy & Cross-Namespace",
    "secrets":   "Secrets in Git / Values",
    "parser":    "Manifest Hygiene",
}



PRODUCTS: Dict[str, str] = {"argocd": "Argo CD", "flux": "Flux CD", "all": "Argo CD / Flux CD"}



# ═══════════════════════════════════════════════════════════════
# KNOWLEDGE BASE
# ═══════════════════════════════════════════════════════════════

_IN_CLUSTER_SERVERS: Set[str] = {"https://kubernetes.default.svc", "https://kubernetes.default.svc/",
                                 "https://kubernetes.default.svc.cluster.local", "https://kubernetes.default"}


_SYSTEM_NAMESPACES: Set[str] = {"argocd", "kube-system", "flux-system", "kube-public", "openshift-gitops",
                                "cert-manager", "gatekeeper-system", "kyverno"}


_GITOPS_SYSTEM_NS: Set[str] = {"argocd", "kube-system", "flux-system", "openshift-gitops"}


_SENSITIVE_RESOURCES: Set[str] = {"clusters", "repositories", "repositories/credentials", "projects",
                                  "accounts", "certificates", "gpgkeys", "write-repositories",
                                  "write-repository-credentials"}


_BROAD_GROUPS: Set[str] = {"*", "authenticated", "system:authenticated", "everyone", "all", "users",
                           "domain users", "all-users", "employees", "staff"}


_SECRET_KEY_RE = re.compile(
    r"(pass(word|wd)?|secret|token|api[_-]?key|apikey|private[_-]?key|access[_-]?key|client[_-]?secret|"
    r"credentials?|auth[_-]?key|bearer|webhook[_-]?url|connection[_-]?string|dsn|sas[_-]?key|"
    r"signing[_-]?key|encryption[_-]?key|session[_-]?key|jwt[_-]?secret|ssh[_-]?key)$", re.I)


_SECRET_KEY_EXCLUDE_RE = re.compile(
    r"(existing|ref|name|file|path|key(name|ref)|secretref|enabled|length|type|policy|hash(ed)?|"
    r"lifetime|ttl|rotation|annotations?|labels?|mount|env(var)?|from|selector|provider|kind)$", re.I)


_PEM_PRIV_RE = re.compile(r"-----BEGIN (RSA |EC |OPENSSH |DSA |ENCRYPTED )?PRIVATE KEY-----")


_URL_CRED_RE = re.compile(r"^[a-z][a-z0-9+.-]*://([^/@:\s]+):([^/@\s]+)@", re.I)


_TEMPLATE_RE = re.compile(r"(\{\{.*?\}\}|\$\{[^}]*\}|\$[A-Za-z_][A-Za-z0-9_.-]*)")


_HOOK_TOKEN_RE = re.compile(
    r"(hooks\.slack\.com/services/|discord(app)?\.com/api/webhooks/|webhook\.office\.com/|"
    r"outlook\.office\.com/webhook|[?&](token|key|apikey|api_key|access_token|code)=|"
    r"api\.telegram\.org/bot|chat\.googleapis\.com/v1/spaces/.+key=|events\.pagerduty\.com.+routing_key)", re.I)


_WELL_KNOWN_BCRYPT: Dict[str, str] = {
    # well-known hashes copied from docs / tutorials / CTFs
    "$2a$10$rRyBsGSHK6.uc8fntPwVIuLVHgsAhAX7TcdrqW/RADU0uh7CaChLa": "Argo CD docs example (\"password\")",
    "$2a$10$mivhwttXM0U5eBrZGtAG8.VSRL1l9cZNAmaSaqotIzXRBRwID1NT.": "tutorial example (\"admin\")",
    "$2y$10$92IXUNpkjO0rOQ5byMi.Ye4oKoEa3Ro9llC/.og/at2.uheWG/igi": "Laravel default (\"password\")",
    "$2a$10$N9qo8uLOickgx2ZMRZoMyeIjZAgcfl7p92ldGxad68LJZdL17lhWy": "Spring docs example",
}


_BCRYPT_RE = re.compile(r"^\$2[abxy]?\$(\d{2})\$[./A-Za-z0-9]{53}$")


_FLUX_SOURCE_KINDS: Set[str] = {"GitRepository", "HelmRepository", "OCIRepository", "Bucket", "HelmChart"}


_PRIV_PATCH_RE = re.compile(
    r"(privileged:\s*true|hostNetwork:\s*true|hostPID:\s*true|hostIPC:\s*true|hostPath:|"
    r"allowPrivilegeEscalation:\s*true|kind:\s*ClusterRoleBinding|SYS_ADMIN|runAsUser:\s*0\b|"
    r"/var/run/docker\.sock|cluster-admin)", re.I)



# ═══════════════════════════════════════════════════════════════
# ARGO CD — argocd-cmd-params-cm
# ═══════════════════════════════════════════════════════════════

_PLAINTEXT_PARAMS: Tuple[str, ...] = (
    "reposerver.disable.tls", "server.repo.server.plaintext", "controller.repo.server.plaintext",
    "dexserver.disable.tls", "server.dex.server.plaintext", "applicationsetcontroller.repo.server.plaintext",
    "notificationscontroller.repo.server.plaintext", "commitserver.disable.tls",
)



_SENSITIVE_DIFF_KINDS: Set[str] = {"Secret", "ClusterRole", "ClusterRoleBinding", "Role", "RoleBinding",
                                   "MutatingWebhookConfiguration", "ValidatingWebhookConfiguration",
                                   "ServiceAccount", "NetworkPolicy", "PodSecurityPolicy"}



# ═══════════════════════════════════════════════════════════════
# CONTROLLER DEPLOYMENTS (Argo CD / Flux command-line flags)
# ═══════════════════════════════════════════════════════════════

_FLUX_CONTROLLERS: Set[str] = {"kustomize-controller", "helm-controller", "source-controller",
                               "notification-controller", "image-reflector-controller",
                               "image-automation-controller"}



_OCI_HELM_REPOS: Set[str] = set()



_PRODUCT_OF: Dict[str, str] = {
    "argocd-cm": "argocd", "argocd-rbac-cm": "argocd", "argocd-cmd-params-cm": "argocd", "AppProject": "argocd",
    "Application": "argocd", "flux-source": "flux", "flux-ks": "flux",
    "flux-hr": "flux", "flux-provider": "flux", "flux-receiver": "flux",
}



_RELEVANT_RE = re.compile(r"(argoproj\.io|toolkit\.fluxcd\.io|argocd-(cm|rbac-cm|cmd-params-cm|secret)|"
                          r"^kind:\s*Secret\b|argocd\.argoproj\.io/secret-type|fluxcd/|--no-cross-namespace-refs|"
                          r"kustomize-controller|helm-controller)", re.M)


_SKIP_DIRS: Set[str] = {".git", "node_modules", ".terraform", "vendor", "__pycache__", ".venv", "venv",
                        ".cache", "dist", "build"}



# ═══════════════════════════════════════════════════════════════

# ═══════════════════════════════════════════════════════════════
# HARDENED TEMPLATES
# ═══════════════════════════════════════════════════════════════

HARDENED_TEMPLATES: Dict[str, Tuple[str, str]] = {
    "argocd": ("Argo CD — argocd-cm / rbac / cmd-params / AppProject / Application", """\
# OArgoX hardened Argo CD baseline — adjust URLs, groups and namespaces.
apiVersion: v1
kind: ConfigMap
metadata:
  name: argocd-cm
  namespace: argocd
data:
  url: https://argocd.example.com
  admin.enabled: "false"
  users.anonymous.enabled: "false"
  exec.enabled: "false"
  statusbadge.enabled: "false"
  users.session.duration: "12h"
  oidc.tls.insecure.skip.verify: "false"
  oidc.config: |
    {name: Corporate SSO, issuer: "https://sso.example.com/realms/platform", clientID: argocd,
     clientSecret: $oidc.clientSecret, requestedScopes: ["openid", "profile", "email", "groups"]}
  resource.exclusions: |
    - {apiGroups: ["cert-manager.io"], kinds: ["CertificateRequest"], clusters: ["*"]}
    - {apiGroups: ["authentication.k8s.io", "authorization.k8s.io"], kinds: ["TokenReview", "SubjectAccessReview"], clusters: ["*"]}
---
apiVersion: v1
kind: ConfigMap
metadata: {name: argocd-rbac-cm, namespace: argocd}
data:
  policy.default: ""
  scopes: "[groups]"
  policy.csv: |
    p, role:team-a-dev, applications, get, team-a/*, allow
    p, role:team-a-dev, applications, sync, team-a/*, allow
    p, role:team-a-dev, logs, get, team-a/*, allow
    g, example-org:team-a, role:team-a-dev
    g, example-org:platform-admins, role:admin
---
apiVersion: v1
kind: ConfigMap
metadata: {name: argocd-cmd-params-cm, namespace: argocd}
data:
  server.insecure: "false"
  server.tls.minversion: "1.2"
  server.repo.server.strict.tls: "true"
  controller.repo.server.strict.tls: "true"
  application.namespaces: "team-a"
  server.log.level: info
---
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: {name: default, namespace: argocd}
spec:
  sourceRepos: []
  destinations: []
  clusterResourceWhitelist: []
  namespaceResourceBlacklist: [{group: "*", kind: "*"}]
  signatureKeys: [{keyID: 4AEE18F83AFDEB23}]
---
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: {name: team-a, namespace: argocd}
spec:
  description: Team A workloads
  sourceRepos: [https://github.com/example-org/team-a-deploy.git]
  sourceNamespaces: [team-a]
  destinations:
    - {server: "https://kubernetes.default.svc", namespace: team-a}
  clusterResourceWhitelist: []
  namespaceResourceBlacklist:
    - {group: "", kind: ResourceQuota}
    - {group: "", kind: LimitRange}
    - {group: networking.k8s.io, kind: NetworkPolicy}
  signatureKeys: [{keyID: 4AEE18F83AFDEB23}]
  roles:
    - name: ci
      description: CI may sync only
      policies: ["p, proj:team-a:ci, applications, sync, team-a/*, allow"]
      groups: [example-org:team-a-ci]
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: team-a-web, namespace: argocd}
spec:
  project: team-a
  source:
    repoURL: https://github.com/example-org/team-a-deploy.git
    targetRevision: v1.4.2
    path: apps/web
    helm:
      valuesObject: {existingSecret: web-credentials, replicas: 3}
  destination: {server: "https://kubernetes.default.svc", namespace: team-a}
  syncPolicy:
    automated: {prune: true, selfHeal: true}
    syncOptions: [ServerSideApply=true, PruneLast=true]
"""),
    "flux": ("Flux CD — sources with verify, impersonating reconcilers, SOPS, notifications", """\
# OArgoX hardened Flux baseline — multi-tenancy lockdown + verified sources.
apiVersion: source.toolkit.fluxcd.io/v1
kind: GitRepository
metadata: {name: team-a, namespace: team-a}
spec:
  interval: 5m
  url: ssh://git@github.com/example-org/team-a-deploy.git
  secretRef: {name: team-a-deploy-key}
  ref: {tag: v1.4.2}
  verify: {mode: HEAD, secretRef: {name: team-a-gpg-keys}}
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: OCIRepository
metadata: {name: podinfo, namespace: team-a}
spec:
  interval: 10m
  url: oci://ghcr.io/stefanprodan/manifests/podinfo
  ref: {semver: "6.5.x"}
  verify:
    provider: cosign
    matchOIDCIdentity:
      - issuer: ^https://token.actions.githubusercontent.com$
        subject: ^https://github.com/stefanprodan/podinfo.*$
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata: {name: bitnami, namespace: team-a}
spec:
  interval: 1h
  url: https://charts.bitnami.com/bitnami
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: {name: team-a-apps, namespace: team-a}
spec:
  interval: 10m
  serviceAccountName: team-a-reconciler
  targetNamespace: team-a
  path: ./apps
  prune: true
  wait: true
  sourceRef: {kind: GitRepository, name: team-a}
  decryption: {provider: sops, secretRef: {name: sops-age}}
---
apiVersion: helm.toolkit.fluxcd.io/v2
kind: HelmRelease
metadata: {name: redis, namespace: team-a}
spec:
  interval: 30m
  serviceAccountName: team-a-reconciler
  chart:
    spec: {chart: redis, version: "18.6.1", sourceRef: {kind: HelmRepository, name: bitnami}}
  values:
    auth: {existingSecret: redis-auth}
---
apiVersion: notification.toolkit.fluxcd.io/v1beta3
kind: Provider
metadata: {name: slack, namespace: team-a}
spec:
  type: slack
  channel: team-a-alerts
  secretRef: {name: slack-webhook-url}
---
apiVersion: notification.toolkit.fluxcd.io/v1
kind: Receiver
metadata: {name: github, namespace: team-a}
spec:
  type: github
  events: ["push"]
  secretRef: {name: receiver-token}
  resources: [{apiVersion: source.toolkit.fluxcd.io/v1, kind: GitRepository, name: team-a}]
---
# flux-system/kustomization.yaml — multi-tenancy lockdown patches
apiVersion: kustomize.config.k8s.io/v1beta1
kind: Kustomization
resources:
  - gotk-components.yaml
  - gotk-sync.yaml
patches:
  - patch: '[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--no-cross-namespace-refs=true"}]'
    target: {kind: Deployment, name: "(kustomize-controller|helm-controller|notification-controller|image-reflector-controller)"}
  - patch: '[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--no-remote-bases=true"}]'
    target: {kind: Deployment, name: kustomize-controller}
  - patch: '[{"op": "add", "path": "/spec/template/spec/containers/0/args/-", "value": "--default-service-account=default"}]'
    target: {kind: Deployment, name: "(kustomize-controller|helm-controller)"}
"""),
}



# ═══════════════════════════════════════════════════════════════
# DEMO / SELF-TEST
# ═══════════════════════════════════════════════════════════════

_DEMO_SECRETS: List[str] = [
    "SuperS3cretDbPassw0rd!", "ghp_DEMOtokenDEMOtokenDEMOtoken12345", "dex-client-secret-0123456789",
    "XOXBDEMO1234/B000DEMO/abcdefDEMOslackTOKEN", "eyJhbGciOiJIUzI1NiJ9.DEMO.bearer-cluster-token",
    "admin123-plaintext", "s3rv3r-s3cr3tk3y-demo-material", "redis-pa55-demo-value",
    "oidc-client-secret-DEMO-99887766",
]



_DEMO_ARGO_WEAK = """# OArgoX demo — deliberately insecure Argo CD installation (block + flow YAML styles)
apiVersion: v1
kind: ConfigMap
metadata: {name: argocd-cm, namespace: argocd}
data:
  url: http://argocd.example.com
  users.anonymous.enabled: "true"
  admin.enabled: "true"
  exec.enabled: "true"
  statusbadge.enabled: "true"
  users.session.duration: 720h
  accounts.ci-bot: apiKey, login
  kustomize.buildOptions: --enable-alpha-plugins --enable-exec
  helm.valuesFileSchemes: http, https
  oidc.tls.insecure.skip.verify: "true"
  oidc.config: |
    {name: Okta, issuer: "https://example.okta.com", clientID: argocd, clientSecret: oidc-client-secret-DEMO-99887766}
  dex.config: |
    connectors:
      - {type: github, id: github, config: {clientID: abc123, clientSecret: dex-client-secret-0123456789}}
      - {type: ldap, id: ldap, config: {host: "ldap.example.com:636", insecureSkipVerify: true}}
  repositories: |
    - {url: "http://git.example.com/platform/deploy.git", insecure: true}
    - url: git@github.com:example-org/private.git
      insecureIgnoreHostKey: true
      sshPrivateKey: |
        -----BEGIN OPENSSH PRIVATE KEY-----
        b3BlbnNzaC1rZXktdjEAAAAABG5vbmUAAAAEbm9uZQAAAAAAAAABDEMO
        -----END OPENSSH PRIVATE KEY-----
---
apiVersion: v1
kind: ConfigMap
metadata: {name: argocd-rbac-cm, namespace: argocd}
data:
  policy.default: role:admin
  policy.matchMode: regex
  policy.csv: |
    p, *, *, *, *, allow
    p, role:dev, exec, create, */*, allow
    p, role:dev, clusters, *, *, allow
    p, role:dev, applications, *, */*, allow
    p, *, applications, get, .*, allow
    g, authenticated, role:admin
---
apiVersion: v1
kind: ConfigMap
metadata: {name: argocd-cmd-params-cm, namespace: argocd}
data: {server.insecure: "true", server.disable.auth: "true", reposerver.disable.tls: "true",
       server.repo.server.strict.tls: "false", server.tls.minversion: "1.0", server.log.level: debug,
       application.namespaces: "*", applicationsetcontroller.namespaces: "*", server.x.frame.options: ""}
---
apiVersion: v1
kind: Secret
metadata: {name: argocd-secret, namespace: argocd}
stringData: {admin.password: admin123-plaintext, server.secretkey: s3rv3r-s3cr3tk3y-demo-material}
---
apiVersion: v1
kind: Secret
metadata: {name: private-repo, namespace: argocd, labels: {argocd.argoproj.io/secret-type: repository}}
stringData:
  url: http://ci:ghp_DEMOtokenDEMOtokenDEMOtoken12345@git.example.com/org/repo.git
  password: ghp_DEMOtokenDEMOtokenDEMOtoken12345
  insecure: "true"
---
apiVersion: v1
kind: Secret
metadata: {name: prod-cluster, labels: {argocd.argoproj.io/secret-type: cluster}}
stringData:
  server: https://prod.k8s.example.com
  config: '{"bearerToken": "eyJhbGciOiJIUzI1NiJ9.DEMO.bearer-cluster-token", "tlsClientConfig": {"insecure": true}}'
---
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: {name: tenants, namespace: argocd}
spec:
  sourceRepos: ['*']
  sourceNamespaces: ["*"]
  destinations:
    - {server: "https://kubernetes.default.svc", namespace: '*'}
    - {name: in-cluster, namespace: argocd}
  clusterResourceWhitelist: [{group: '*', kind: '*'}]
  roles:
    - name: ci
      policies: ["p, proj:tenants:ci, applications, *, tenants/*, allow"]
      jwtTokens: [{iat: 1700000000}]
---
apiVersion: argoproj.io/v1alpha1
kind: AppProject
metadata: {name: default, namespace: argocd}
spec:
  sourceRepos: ['*']
  destinations: [{server: '*', namespace: '*'}]
  clusterResourceWhitelist: [{group: '*', kind: '*'}]
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: payments, namespace: argocd}
spec:
  project: tenants
  source:
    repoURL: http://git.example.com/payments/deploy.git
    targetRevision: HEAD
    helm:
      values: |
        db:
          host: db.internal
          password: SuperS3cretDbPassw0rd!
        redis: {auth: {password: redis-pa55-demo-value}}
      parameters:
        - {name: apiToken, value: ghp_DEMOtokenDEMOtokenDEMOtoken12345}
  destination: {server: "https://kubernetes.default.svc", namespace: argocd}
  syncPolicy:
    automated: {prune: true, selfHeal: true, allowEmpty: true}
    syncOptions: [Replace=true, CreateNamespace=true]
  ignoreDifferences: [{kind: Secret, jsonPointers: ["/data"]}]
---
apiVersion: argoproj.io/v1alpha1
kind: Application
metadata: {name: legacy, namespace: argocd}
spec:
  source: {repoURL: "https://github.com/example-org/legacy.git", targetRevision: main, path: .}
  destination: {name: in-cluster, namespace: legacy}
  syncPolicy: {automated: {}}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: argocd-server, namespace: argocd}
spec:
  template:
    spec:
      containers:
        - {name: argocd-server, image: "quay.io/argoproj/argocd:v2.11.0", args: ["--insecure", "--disable-auth"]}
"""



_DEMO_FLUX_WEAK = """# OArgoX demo — deliberately insecure Flux CD tenant
apiVersion: source.toolkit.fluxcd.io/v1beta1
kind: GitRepository
metadata: {name: apps, namespace: flux-system}
spec: {url: "http://git.example.com/org/apps.git", insecure: true, recurseSubmodules: true, ref: {branch: main}}
---
apiVersion: source.toolkit.fluxcd.io/v1
kind: HelmRepository
metadata: {name: charts, namespace: flux-system}
spec: {url: "http://charts.example.com", passCredentials: true, secretRef: {name: charts-auth}}
---
apiVersion: source.toolkit.fluxcd.io/v1beta2
kind: OCIRepository
metadata: {name: manifests, namespace: flux-system}
spec: {url: "oci://registry.example.com/manifests", insecure: true, ref: {tag: latest}}
---
apiVersion: kustomize.toolkit.fluxcd.io/v1
kind: Kustomization
metadata: {name: cluster-infra, namespace: tenant-a}
spec:
  {path: ./infrastructure, prune: true, force: true, sourceRef: {kind: GitRepository, name: apps, namespace: flux-system},
   postBuild: {substitute: {cluster_name: prod, db_password: SuperS3cretDbPassw0rd!}}}
---
apiVersion: helm.toolkit.fluxcd.io/v2beta1
kind: HelmRelease
metadata: {name: web, namespace: tenant-a}
spec:
  chart:
    spec: {chart: web, version: "*", sourceRef: {kind: HelmRepository, name: charts, namespace: flux-system}}
  values: {admin: {password: redis-pa55-demo-value}}
  upgrade: {force: true, disableOpenAPIValidation: true}
  postRenderers:
    - kustomize:
        patches:
          - target: {kind: Deployment}
            patch: |
              - op: add
                path: /spec/template/spec/containers/0/securityContext
                value: {privileged: true}
---
apiVersion: notification.toolkit.fluxcd.io/v1beta3
kind: Provider
metadata: {name: slack, namespace: tenant-a}
spec:
  type: slack
  address: http://hooks.slack.com/services/XOXBDEMO1234/B000DEMO/abcdefDEMOslackTOKEN
  proxy: http://proxy.example.com:3128
---
apiVersion: notification.toolkit.fluxcd.io/v1
kind: Receiver
metadata: {name: github, namespace: tenant-a}
spec: {type: github, resources: [{kind: GitRepository, name: '*'}]}
---
apiVersion: v1
kind: Secret
metadata: {name: db-credentials, namespace: tenant-a}
data: {password: U3VwZXJTM2NyZXREYlBhc3N3MHJkIQ==}
---
apiVersion: apps/v1
kind: Deployment
metadata: {name: kustomize-controller, namespace: flux-system}
spec:
  template:
    spec:
      containers:
        - name: manager
          image: ghcr.io/fluxcd/kustomize-controller:v1.2.0
          args: [--events-addr=http://notification-controller.flux-system.svc, --insecure-kubeconfig-exec=true]
"""



_DEMO_SOPS_SECRET = """apiVersion: v1
kind: Secret
metadata: {name: team-a-db, namespace: team-a}
type: Opaque
data:
  password: ENC[AES256_GCM,data:Tr7o=,iv:1=,tag:2=,type:str]
sops:
  age:
    - recipient: age1qyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqszqgpqyqs3290gq
  lastmodified: "2026-01-01T00:00:00Z"
  version: 3.8.1
"""



_DEMO_EXPECT: Dict[str, List[str]] = {
    "argocd": ["OAX-001", "OAX-002", "OAX-003", "OAX-004", "OAX-005", "OAX-006", "OAX-007",
               "OAX-009", "OAX-011", "OAX-014", "OAX-015", "OAX-016", "OAX-017",
               "OAX-018", "OAX-019", "OAX-020", "OAX-021", "OAX-022", "OAX-024",
               "OAX-030", "OAX-032", "OAX-033", "OAX-034", "OAX-035", "OAX-036",
               "OAX-038", "OAX-040", "OAX-042", "OAX-043", "OAX-050", "OAX-051", "OAX-052",
               "OAX-053", "OAX-054", "OAX-055", "OAX-056", "OAX-057",
               "OAX-070", "OAX-072", "OAX-073", "OAX-074", "OAX-075", "OAX-077",
               "OAX-134", "OAX-142", "OAX-143"],
    "flux": ["OAX-016", "OAX-072", "OAX-090", "OAX-091", "OAX-092", "OAX-093", "OAX-094",
             "OAX-100", "OAX-101", "OAX-102", "OAX-104", "OAX-105", "OAX-106", "OAX-108", "OAX-109",
             "OAX-120", "OAX-121", "OAX-122", "OAX-130", "OAX-131",
             "OAX-132", "OAX-133"],
}



_DEMO_EXPECT_PASS: List[str] = ["OAX-160", "OAX-161", "OAX-162", "OAX-163", "OAX-140"]



_KIND_HINTS: Dict[str, Tuple[str, str, str]] = {
    "argocd": ("Audit Argo CD install manifests",
               "argocd-cm, argocd-rbac-cm, argocd-cmd-params-cm, argocd-secret, AppProjects, Applications …",
               "Tip: kubectl -n argocd get cm,secret,appprojects,applications -o yaml > argocd-dump.yaml"),
    "flux": ("Audit Flux CD manifests",
             "GitRepository / OCIRepository / HelmRepository / Kustomization / HelmRelease / Provider / Receiver.",
             "Tip: point at the bootstrap repo root to include flux-system lockdown patches."),
}



# ═══════════════════════════════════════════════════════════════
# CLI MODE
# ═══════════════════════════════════════════════════════════════

_EPILOG = """examples:
  OArgoX ./gitops-repo                                  audit every Argo CD / Flux manifest in a tree
  OArgoX argocd-cm.yaml argocd-rbac-cm.yaml             audit individual files (multi-doc ok)
  kubectl -n argocd get cm,secret,appproj,app -o yaml | OArgoX -
  OArgoX ./clusters --sarif -o oargox.sarif --min-severity medium --fail-on high
  OArgoX --list-rules --format md
  OArgoX --explain OAX-032
  OArgoX --template flux > flux-hardened.yaml
  OArgoX --demo                                         self-test (exit 3 if a detection is missed)

exit codes: 0 ok · 1 error · 2 --fail-on threshold reached · 3 demo self-test failed
"""

__all__ = ['Any', 'CATEGORIES', 'Dict', 'HARDENED_TEMPLATES', 'List', 'Optional', 'PRODUCTS', 'Path', 'SEVERITIES', 'Set', 'Tuple', '_APP_DIR', '_BCRYPT_RE', '_BROAD_GROUPS', '_CONFIG_FILE', '_DEFAULT_CONFIG', '_DEMO_ARGO_WEAK', '_DEMO_EXPECT', '_DEMO_EXPECT_PASS', '_DEMO_FLUX_WEAK', '_DEMO_SECRETS', '_DEMO_SOPS_SECRET', '_EPILOG', '_FLUX_CONTROLLERS', '_FLUX_SOURCE_KINDS', '_GITOPS_SYSTEM_NS', '_HOOK_TOKEN_RE', '_IN_CLUSTER_SERVERS', '_KIND_HINTS', '_OCI_HELM_REPOS', '_PEM_PRIV_RE', '_PLAINTEXT_PARAMS', '_PRIV_PATCH_RE', '_PRODUCT_OF', '_RELEVANT_RE', '_SARIF_LEVEL', '_SECRET_KEY_EXCLUDE_RE', '_SECRET_KEY_RE', '_SENSITIVE_DIFF_KINDS', '_SENSITIVE_RESOURCES', '_SEV_ICON', '_SEV_PENALTY', '_SEV_RANK', '_SKIP_DIRS', '_SYSTEM_NAMESPACES', '_TEMPLATE_RE', '_URL_CRED_RE', '_WELL_KNOWN_BCRYPT', '__author__', '__edition__', '__license__', '__version__', '__website__', 'annotations', 'argparse', 'base64', 'binascii', 'cf', 'csv', 'datetime', 'io', 'json', 'os', 're', 'shutil', 'subprocess', 'sys', 'tempfile', 'textwrap', 'time', 'timezone', 'traceback', 'urlsplit']

