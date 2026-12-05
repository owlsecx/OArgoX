from .common import *  # noqa: F401,F403



# ═══════════════════════════════════════════════════════════════
# RULE CATALOGUE  (id → metadata; CWE + MITRE ATT&CK mapping)
# ═══════════════════════════════════════════════════════════════

def _rule(rid: str, cat: str, sev: str, title: str, cwe: str, mitre: str,
          desc: str, fix: str, prod: str = "all") -> Tuple[str, Dict[str, str]]:
    return rid, {"id": rid, "category": cat, "severity": sev, "title": title,
                 "cwe": cwe, "mitre": mitre, "description": desc, "remediation": fix,
                 "product": prod}



RULES: Dict[str, Dict[str, str]] = dict([
    # ── Argo CD authentication / argocd-cm ───────────────────────────────
    _rule('OAX-001', 'auth', 'critical', 'Anonymous access enabled (users.anonymous.enabled)', 'CWE-306', 'T1078.001',
          'argocd-cm sets users.anonymous.enabled: "true". Every unauthenticated visitor of the API / UI receives the permissions of '
          'policy.default, which lets an attacker enumerate applications, clusters and repositories and — with a permissive default role '
          '— sync arbitrary manifests into clusters.',
          'Remove users.anonymous.enabled or set it to "false"; require SSO / local accounts for every session.', 'argocd'),
    _rule('OAX-002', 'auth', 'medium', 'Built-in admin account enabled', 'CWE-1392', 'T1078.001',
          'admin.enabled is not "false". The local admin is a shared, non-attributable super-user whose initial password is stored in '
          'argocd-initial-admin-secret and is a prime brute-force / credential-stuffing target.',
          'After configuring SSO, set admin.enabled: "false" in argocd-cm and delete argocd-initial-admin-secret.', 'argocd'),
    _rule('OAX-003', 'auth', 'high', 'Web terminal (exec.enabled) turned on', 'CWE-250', 'T1609',
          'exec.enabled: "true" lets any principal holding the exec/create permission open an interactive shell in managed pods from the '
          'Argo CD UI, bypassing kubectl audit trails and cluster RBAC for that user.',
          'Keep exec.enabled "false" unless strictly needed; if enabled, grant exec,create only to a narrow role and '
          'restrict exec.shells.', 'argocd'),
    _rule('OAX-004', 'auth', 'high', 'Dex connector skips TLS verification', 'CWE-295', 'T1557',
          'A dex.config connector sets insecureSkipVerify / insecureSkipEmailVerified / insecureEnableGroups without verification. '
          'Tokens and identity claims from the IdP can be spoofed via a MITM.',
          'Remove insecureSkipVerify, provide rootCA / rootCAData for private IdPs and never skip email verification.', 'argocd'),
    _rule('OAX-005', 'auth', 'high', 'OIDC TLS verification disabled', 'CWE-295', 'T1557',
          'oidc.tls.insecure.skip.verify is "true" (or oidc.config sets insecureSkipVerify). Argo CD accepts any certificate from the '
          'OIDC issuer, allowing ID-token forgery through interception.',
          'Set oidc.tls.insecure.skip.verify: "false" and configure rootCA in oidc.config for internal issuers.', 'argocd'),
    _rule('OAX-006', 'auth', 'high', 'OIDC / Dex client secret stored in plaintext', 'CWE-312', 'T1552.001',
          'clientSecret in oidc.config or dex.config is a literal value instead of a $secret-key reference, so the IdP client credential '
          'is readable by everybody with ConfigMap read access and in Git history.',
          'Store the secret in argocd-secret and reference it as clientSecret: $oidc.clientSecret.', 'argocd'),
    _rule('OAX-007', 'auth', 'medium', 'Argo CD external URL is plain HTTP', 'CWE-319', 'T1040',
          'url in argocd-cm uses http://. SSO redirect URIs and session cookies are then issued for a cleartext origin and can be '
          'intercepted.',
          'Publish Argo CD only over https:// and set url accordingly.', 'argocd'),
    _rule('OAX-009', 'auth', 'medium', 'Local account with apiKey capability', 'CWE-798', 'T1528',
          'accounts.<name> grants the apiKey capability. Long-lived API tokens are frequently copied into CI systems and never rotated.',
          'Prefer SSO and short-lived project tokens; if apiKey is required, set expiry when generating tokens and rotate '
          'them.', 'argocd'),
    _rule('OAX-011', 'server', 'high', 'Kustomize exec / alpha plugins enabled', 'CWE-94', 'T1059',
          'kustomize.buildOptions contains --enable-alpha-plugins or --enable-exec. Any repository can then run arbitrary binaries '
          'inside the repo-server, which holds every repository credential.',
          'Remove --enable-alpha-plugins / --enable-exec; use sidecar Config Management Plugins with review.', 'argocd'),
    _rule('OAX-014', 'secrets', 'low', 'resource.exclusions does not hide sensitive kinds', 'CWE-200', 'T1552.007',
          'resource.exclusions is missing or does not exclude high-churn / sensitive objects (e.g. cert-manager CertificateRequests, '
          'Vault / ExternalSecret tokens). Argo CD then caches and displays them in its UI and Redis.',
          'Define resource.exclusions for kinds that Argo CD must never read, for example cluster-generated token Secrets '
          'and *.cilium.io / CertificateRequest objects.', 'argocd'),
    _rule('OAX-015', 'repo', 'high', 'Repository configured with insecure TLS / ignored host key', 'CWE-295', 'T1557',
          'A repository or repo-creds entry sets insecure: true or insecureIgnoreHostKey: true. Repository content — and therefore what '
          'gets deployed — can be substituted by a MITM.',
          'Remove insecure flags; register the server certificate in argocd-tls-certs-cm and the SSH host keys in '
          'argocd-ssh-known-hosts-cm.', 'argocd'),
    _rule('OAX-016', 'repo', 'high', 'Repository URL uses plain HTTP / git://', 'CWE-319', 'T1195.002',
          'The repository is fetched over http:// or git:// without integrity protection; manifests and Helm charts can be modified in '
          'transit, giving cluster-level code execution.',
          'Use https:// or ssh:// with pinned host keys.', 'all'),
    _rule('OAX-017', 'repo', 'critical', 'Repository credential (password / SSH key / token) committed in plaintext', 'CWE-312', 'T1552.001',
          'A repository / repo-creds / helm credential is stored as a literal value in a manifest (argocd-cm repositories, or a Secret '
          'with stringData). Anyone with Git or ConfigMap read access obtains write access to the source of truth.',
          'Move credentials into Secrets managed by SOPS / Sealed Secrets / External Secrets; rotate the exposed '
          'credential.', 'argocd'),
    _rule('OAX-018', 'repo', 'high', 'Cluster Secret disables TLS verification', 'CWE-295', 'T1557',
          'A declarative cluster Secret (argocd.argoproj.io/secret-type: cluster) sets tlsClientConfig.insecure: true; the Argo CD '
          'controller will talk to a spoofable API server with a privileged token.',
          'Provide caData for the target API server and set insecure: false.', 'argocd'),
    _rule('OAX-019', 'repo', 'critical', 'Cluster bearer token committed in plaintext', 'CWE-522', 'T1552.001',
          'The cluster Secret config contains a literal bearerToken / password / keyData. The token usually has cluster-admin on the '
          'target cluster.',
          'Encrypt the Secret (SOPS / Sealed Secrets) or use workload identity (awsAuthConfig / execProviderConfig).', 'argocd'),
    # ── argocd-cmd-params-cm / component flags ───────────────────────────
    _rule('OAX-020', 'server', 'high', 'API server TLS disabled (server.insecure)', 'CWE-319', 'T1040',
          'server.insecure: "true" (or argocd-server --insecure) serves the API and UI over plaintext HTTP. This is only safe when an '
          'authenticated TLS-terminating proxy is the sole entry point.',
          'Leave server.insecure unset/false, or ensure TLS terminates at an ingress with end-to-end protection and the '
          'Service is not exposed directly.', 'argocd'),
    _rule('OAX-021', 'server', 'critical', 'Authentication disabled (server.disable.auth)', 'CWE-306', 'T1190',
          'server.disable.auth: "true" / --disable-auth turns off authentication on the API server: every request is processed as admin.',
          'Never disable auth; remove the parameter.', 'argocd'),
    _rule('OAX-022', 'server', 'medium', 'Repo-server / Dex internal TLS disabled', 'CWE-319', 'T1040',
          'reposerver.disable.tls, server.repo.server.plaintext, controller.repo.server.plaintext or dexserver.disable.tls is "true". '
          'Generated manifests and credentials travel in cleartext inside the cluster network.',
          'Keep internal TLS enabled and set *.repo.server.strict.tls: "true".', 'argocd'),
    _rule('OAX-024', 'tenancy', 'high', 'Applications allowed in any namespace', 'CWE-284', 'T1078',
          'application.namespaces is "*". Users with namespace-level create rights can create Application CRs that the controller '
          'reconciles with its cluster-wide privileges.',
          'List explicit namespaces in application.namespaces and pair each with AppProject.spec.sourceNamespaces.', 'argocd'),
    # ── argocd-rbac-cm ───────────────────────────────────────────────────
    _rule('OAX-030', 'rbac', 'critical', 'policy.default grants role:admin', 'CWE-269', 'T1078',
          'policy.default: role:admin gives every authenticated (and with anonymous access every) user full control of Argo CD, '
          'including cluster credentials and arbitrary deployment.',
          'Set policy.default to "" (deny) or role:readonly and grant admin only to an explicit group.', 'argocd'),
    _rule('OAX-032', 'rbac', 'critical', 'Wildcard RBAC policy line (p, *, *, *, allow)', 'CWE-732', 'T1078',
          'A policy line allows every action on every resource (resource/action/object all "*") — effectively admin for that subject; '
          'with subject "*" it applies to everybody.',
          'Replace wildcard policies with least-privilege lines scoped to resource, action and <project>/<app>.', 'argocd'),
    _rule('OAX-033', 'rbac', 'high', 'RBAC grants exec (web terminal) access', 'CWE-250', 'T1609',
          'A role is granted exec, create on applications, which opens interactive shells in workload pods.',
          'Restrict exec, create to a break-glass role bound to a small group.', 'argocd'),
    _rule('OAX-034', 'rbac', 'high', 'Broad group bound to role:admin', 'CWE-269', 'T1078',
          'A g, <group>, role:admin line binds a wildcard / all-authenticated / very broad group to admin.',
          'Bind role:admin only to a dedicated platform-admin group.', 'argocd'),
    _rule('OAX-035', 'rbac', 'medium', 'Role can sync / modify applications in all projects', 'CWE-284', 'T1078',
          'A non-admin role is allowed applications, * / sync / update on */* — tenant isolation between AppProjects is bypassed.',
          'Scope application permissions to <project>/* for the team that owns the project.', 'argocd'),
    _rule('OAX-036', 'rbac', 'high', 'Role can manage clusters / repositories / projects / accounts', 'CWE-269', 'T1098',
          'A non-admin role receives create/update/delete/* on clusters, repositories, repositories credentials, projects, accounts, '
          'certificates or gpgkeys. This allows registering malicious sources or adding cluster credentials — a privilege escalation '
          'path to admin.',
          'Reserve these resources for role:admin.', 'argocd'),
    _rule('OAX-038', 'rbac', 'medium', 'Policy grants permissions to subject "*"', 'CWE-284', 'T1078',
          'A p line uses "*" as subject, granting the permission to every user and token.',
          'Grant permissions to named roles and bind groups with g lines.', 'argocd'),
    # ── argocd-secret ────────────────────────────────────────────────────
    _rule('OAX-040', 'secrets', 'critical', 'admin.password is not a bcrypt hash', 'CWE-256', 'T1552.001',
          'argocd-secret admin.password must be a bcrypt hash. A plaintext or non-bcrypt value is committed to Git and directly '
          'reusable.',
          'Generate the hash with `argocd account bcrypt` (cost ≥ 10), store it encrypted, rotate the password.', 'argocd'),
    _rule('OAX-041', 'secrets', 'high', 'Weak admin bcrypt hash (low cost / well-known)', 'CWE-916', 'T1110.002',
          'The admin.password bcrypt hash uses a cost factor below 10 or matches a well-known documentation / tutorial hash (e.g. '
          '"password"), making offline cracking trivial.',
          'Regenerate with cost ≥ 12 and a strong password, then rotate.', 'argocd'),
    _rule('OAX-042', 'secrets', 'high', 'argocd-secret committed with plaintext keys', 'CWE-312', 'T1552.001',
          'argocd-secret contains server.secretkey / webhook / SSO secrets in clear stringData or base64 data in Git. server.secretkey '
          'signs all session JWTs: whoever holds it can forge admin tokens.',
          'Never commit argocd-secret unencrypted; use SOPS / Sealed Secrets / External Secrets and rotate.', 'argocd'),
    _rule('OAX-043', 'secrets', 'medium', 'Git webhook secret not configured', 'CWE-345', 'T1565',
          'argocd-secret defines no webhook.*.secret. The /api/webhook endpoint then accepts unauthenticated events, enabling '
          'refresh-storm DoS and cache poisoning.',
          'Set webhook.github.secret / gitlab / bitbucket secrets matching your SCM configuration.', 'argocd'),
    # ── AppProject ───────────────────────────────────────────────────────
    _rule('OAX-050', 'project', 'high', 'AppProject allows any source repository', 'CWE-284', 'T1195.002',
          'spec.sourceRepos contains "*". Members can deploy manifests from any Git / Helm / OCI location, including attacker-controlled '
          'repositories.',
          'List the exact repository URLs (or a tightly scoped org prefix) in sourceRepos.', 'argocd'),
    _rule('OAX-051', 'project', 'high', 'AppProject allows any destination cluster / namespace', 'CWE-284', 'T1078',
          'spec.destinations contains server "*" / name "*" or namespace "*". The project can deploy anywhere, including kube-system and '
          'the argocd namespace itself.',
          'Restrict destinations to the team namespaces on the intended clusters.', 'argocd'),
    _rule('OAX-052', 'project', 'critical', 'AppProject cluster resource whitelist is */*', 'CWE-269', 'T1098',
          'clusterResourceWhitelist allows every cluster-scoped kind (ClusterRole, ClusterRoleBinding, CRDs, '
          'Validating/MutatingWebhookConfiguration, Namespaces …). Project members become cluster-admin.',
          'Whitelist only the cluster-scoped kinds the project really needs (often none).', 'argocd'),
    _rule('OAX-053', 'project', 'critical', 'Untrusted project may deploy to the in-cluster (control-plane) cluster', 'CWE-668', 'T1610',
          'An AppProject with open sourceRepos or wildcard namespaces targets https://kubernetes.default.svc / in-cluster — the cluster '
          'that runs Argo CD itself. Deploying into it can modify Argo CD, read its Secrets and take over every managed cluster.',
          'Do not let tenant projects target in-cluster; if needed, restrict to specific namespaces other than argocd / '
          'kube-system and lock sourceRepos.', 'argocd'),
    _rule('OAX-054', 'project', 'high', 'AppProject destination includes argocd / kube-system namespace', 'CWE-668', 'T1610',
          'A destination targets argocd, kube-system or flux-system. Workloads deployed there can alter the GitOps controller or the '
          'control plane.',
          'Remove system namespaces from tenant project destinations.', 'argocd'),
    _rule('OAX-055', 'project', 'medium', 'AppProject without commit signature verification', 'CWE-347', 'T1195.002',
          'spec.signatureKeys is empty: Argo CD syncs unsigned commits, so a compromised Git account is enough to deploy.',
          'Add GPG keys to spec.signatureKeys and import them with `argocd gpg add`.', 'argocd'),
    _rule('OAX-056', 'project', 'high', 'AppProject accepts Applications from any namespace', 'CWE-284', 'T1078',
          'spec.sourceNamespaces contains "*", so any namespace may host Applications bound to this project.',
          'List explicit namespaces in sourceNamespaces.', 'argocd'),
    _rule('OAX-057', 'project', 'medium', 'Project role with wildcard policy', 'CWE-732', 'T1078',
          'A spec.roles[].policies entry grants "*" actions or wildcard applications for the project role; project tokens become '
          'all-powerful.',
          'Grant specific actions (get, sync) to project roles.', 'argocd'),
    # ── Application ──────────────────────────────────────────────────────
    _rule('OAX-070', 'app', 'high', 'Automated prune + selfHeal from an unpinned revision', 'CWE-494', 'T1195.002',
          'syncPolicy.automated has prune and selfHeal enabled while targetRevision is HEAD, a branch or empty. Any push to that branch '
          'is applied — and deletions propagated — without review or rollback window.',
          'Pin targetRevision to a signed tag or commit SHA, or require a promotion PR; combine with signatureKeys.', 'argocd'),
    _rule('OAX-071', 'app', 'low', 'Application tracks an unpinned revision', 'CWE-1357', 'T1195.002',
          'targetRevision is HEAD / a branch / missing. Builds are not reproducible and a moved branch changes what is deployed.',
          'Prefer immutable tags or commit SHAs for production.', 'argocd'),
    _rule('OAX-072', 'secrets', 'high', 'Plaintext secret in Helm values / parameters', 'CWE-312', 'T1552.001',
          'Helm values, valuesObject, parameters, plugin env or postBuild substitutions contain a credential-like key with a literal '
          'value. It is stored in Git, in the Application / HelmRelease CR and visible to everyone who can read it.',
          'Reference existing Secrets (existingSecret, valuesFrom secretKeyRef) or use SOPS / External Secrets.', 'all'),
    _rule('OAX-073', 'app', 'medium', 'Application uses the default project', 'CWE-1188', 'T1078',
          'spec.project is "default" (or missing). The default project usually has no restrictions.',
          'Create dedicated AppProjects per team and assign Applications to them.', 'argocd'),
    _rule('OAX-074', 'app', 'high', 'Application deploys into a system namespace of in-cluster', 'CWE-668', 'T1610',
          'destination is in-cluster with namespace argocd / kube-system / flux-system.',
          'Only platform-owned Applications in a locked project may target system namespaces.', 'argocd'),
    _rule('OAX-075', 'app', 'high', 'Automated prune with allowEmpty', 'CWE-1068', 'T1485',
          'automated.allowEmpty: true lets an empty commit (or an emptied path) delete every resource of the application — a one-commit '
          'destructive action.',
          'Keep allowEmpty false.', 'argocd'),
    _rule('OAX-077', 'app', 'medium', 'ignoreDifferences hides drift of security-sensitive objects', 'CWE-778', 'T1562.001',
          'ignoreDifferences targets Secrets, RBAC objects or webhook configurations; manual tampering of these objects will not be '
          'reported or reverted.',
          'Narrow ignoreDifferences to specific non-security fields.', 'argocd'),
    # ── Flux sources ─────────────────────────────────────────────────────
    _rule('OAX-090', 'source', 'high', 'Flux source allows insecure connection (insecure: true)', 'CWE-295', 'T1557',
          'GitRepository / HelmRepository / OCIRepository / Bucket sets spec.insecure: true (plain HTTP or no TLS verification). '
          'Artifacts can be replaced in transit.',
          'Remove insecure; use https / oci with certSecretRef for private CAs.', 'flux'),
    _rule('OAX-091', 'source', 'medium', 'GitRepository without commit signature verification', 'CWE-347', 'T1195.002',
          'spec.verify is missing, so the source-controller accepts unsigned / forged commits and tags.',
          'Add spec.verify { mode: HEAD (or Tag), secretRef: <gpg-public-keys> }.', 'flux'),
    _rule('OAX-092', 'source', 'medium', 'OCI artifact / Helm chart without cosign / notation verification', 'CWE-347', 'T1195.002',
          'OCIRepository (or HelmChart / OCI HelmRepository chart) has no spec.verify; any image pushed to the registry tag is '
          'reconciled.',
          'Sign artifacts with cosign / notation and configure spec.verify { provider: cosign, matchOIDCIdentity }.', 'flux'),
    _rule('OAX-093', 'source', 'low', 'Flux source tracks a mutable branch / tag', 'CWE-1357', 'T1195.002',
          'ref.branch, a "latest" tag or a wildcard semver range is used; what gets deployed changes silently.',
          'Pin ref.tag / ref.semver to a fixed range, or ref.commit / ref.digest for production.', 'flux'),
    _rule('OAX-094', 'source', 'high', 'HelmRepository passes credentials to other hosts', 'CWE-522', 'T1552',
          'spec.passCredentials: true forwards repository credentials to chart download URLs on different hosts.',
          'Keep passCredentials false.', 'flux'),
    # ── Flux reconcile ───────────────────────────────────────────────────
    _rule('OAX-100', 'reconcile', 'high', 'Kustomization runs with the controller identity (no serviceAccountName)', 'CWE-250', 'T1078.004',
          'spec.serviceAccountName is missing, so kustomize-controller applies the manifests with its own cluster-admin ServiceAccount. '
          'Any path in the source can create cluster-wide privileges.',
          'Set serviceAccountName to a tenant ServiceAccount with namespace-scoped RBAC, and enforce '
          '--default-service-account on the controller.', 'flux'),
    _rule('OAX-101', 'reconcile', 'high', 'Cluster-scope prune without impersonation', 'CWE-1068', 'T1485',
          'prune: true with no targetNamespace and no serviceAccountName: removing files from Git deletes cluster-scoped objects '
          '(Namespaces, CRDs — and all their custom resources) with admin rights.',
          'Use a scoped serviceAccountName / targetNamespace and annotate critical objects with '
          'kustomize.toolkit.fluxcd.io/prune: disabled.', 'flux'),
    _rule('OAX-102', 'secrets', 'high', 'Plaintext Secret in Git without SOPS decryption', 'CWE-312', 'T1552.001',
          'The scanned tree contains Kubernetes Secret manifests with data / stringData that are not SOPS encrypted, and the Flux '
          'Kustomization has no spec.decryption — secrets are stored in clear in Git.',
          'Encrypt with SOPS (age / KMS) and add spec.decryption { provider: sops, secretRef }.', 'flux'),
    _rule('OAX-103', 'secrets', 'medium', 'Kustomization lacks decryption while repo uses SOPS', 'CWE-311', 'T1552',
          'SOPS-encrypted Secrets were found, but this Kustomization has no spec.decryption; secrets either fail to apply or someone '
          'will be tempted to commit them decrypted.',
          'Add spec.decryption { provider: sops, secretRef: { name: sops-age } }.', 'flux'),
    _rule('OAX-104', 'tenancy', 'medium', 'Cross-namespace source / chart reference', 'CWE-284', 'T1078',
          'sourceRef / chartRef / dependsOn points to another namespace. Without --no-cross-namespace-refs a tenant can consume another '
          "tenant's (or flux-system's) sources.",
          'Keep sources in the tenant namespace and run controllers with --no-cross-namespace-refs=true.', 'flux'),
    _rule('OAX-105', 'reconcile', 'medium', 'Kustomization / HelmRelease uses force apply', 'CWE-1068', 'T1485',
          'force: true (or upgrade.force) recreates immutable resources, which can destroy data (PVC bound workloads, Jobs) on every '
          'drift.',
          'Use force only temporarily for migrations.', 'flux'),
    _rule('OAX-106', 'reconcile', 'high', 'HelmRelease post-renderer injects privileged settings', 'CWE-250', 'T1611',
          'spec.postRenderers patches add privileged: true, hostNetwork / hostPID, hostPath volumes, ClusterRoleBindings or new images — '
          'bypassing chart review.',
          'Review post-renderer patches like code; never escalate pod security through them.', 'flux'),
    _rule('OAX-108', 'reconcile', 'high', 'HelmRelease runs with the controller identity (no serviceAccountName)', 'CWE-250', 'T1078.004',
          'helm-controller installs the chart with its cluster-admin ServiceAccount; any chart can create cluster-wide RBAC.',
          'Set spec.serviceAccountName to a tenant ServiceAccount.', 'flux'),
    _rule('OAX-109', 'reconcile', 'medium', 'HelmRelease chart version unpinned', 'CWE-1357', 'T1195.002',
          'chart.spec.version is missing, "*" or an open range: new chart releases are installed automatically.',
          'Pin chart versions (exact or patch-level range) and update through PRs.', 'flux'),
    # ── Flux notification ────────────────────────────────────────────────
    _rule('OAX-120', 'notify', 'medium', 'Notification Provider sends to plain HTTP endpoint', 'CWE-319', 'T1040',
          'Provider.spec.address uses http://; event payloads (resource names, errors, revisions) and any token in the URL travel in '
          'clear.',
          'Use https:// and certSecretRef for private CAs.', 'flux'),
    _rule('OAX-121', 'notify', 'high', 'Webhook URL / token inline in Provider', 'CWE-798', 'T1552.001',
          'Provider.spec.address embeds a webhook token (Slack / Teams / Discord / generic ?token=) or spec.channel/token fields are '
          'literal, instead of using spec.secretRef.',
          'Move the URL into a Secret (key "address") and reference it with spec.secretRef.', 'flux'),
    _rule('OAX-122', 'notify', 'high', 'Receiver without HMAC secret', 'CWE-306', 'T1190',
          'A Receiver has no spec.secretRef: the webhook endpoint triggers reconciliations without authentication (DoS, forced reconcile '
          'of attacker-timed revisions).',
          'Set spec.secretRef with a random token and configure it in the SCM webhook.', 'flux'),
    # ── Controller hardening / multi-tenancy ─────────────────────────────
    _rule('OAX-130', 'tenancy', 'medium', 'Flux cross-namespace references allowed', 'CWE-284', 'T1078',
          'Flux controllers are not started with --no-cross-namespace-refs=true. Tenants can reference sources and secrets in other '
          'namespaces (including flux-system).',
          'Patch kustomize/helm/notification/image controllers with --no-cross-namespace-refs=true (multi-tenancy '
          'lockdown).', 'flux'),
    _rule('OAX-131', 'tenancy', 'medium', 'Flux default service account not enforced', 'CWE-250', 'T1078.004',
          'kustomize-controller / helm-controller run without --default-service-account, so objects without serviceAccountName are '
          'reconciled as cluster-admin.',
          'Add --default-service-account=default to the controllers.', 'flux'),
    _rule('OAX-132', 'tenancy', 'low', 'Remote kustomize bases allowed', 'CWE-829', 'T1195.002',
          'kustomize-controller is not run with --no-remote-bases=true; kustomization.yaml may pull remote bases that bypass source '
          'verification.',
          'Add --no-remote-bases=true.', 'flux'),
    _rule('OAX-133', 'tenancy', 'high', 'Insecure kubeconfig exec / TLS enabled on Flux controller', 'CWE-78', 'T1059',
          '--insecure-kubeconfig-exec or --insecure-kubeconfig-tls is enabled; tenant supplied kubeconfigs can run binaries in the '
          'controller or skip TLS checks.',
          'Remove these flags.', 'flux'),
    _rule('OAX-134', 'server', 'high', 'Argo CD component started with insecure / disable-auth flag', 'CWE-306', 'T1190',
          'An Argo CD Deployment passes --insecure, --disable-auth or --repo-server-plaintext on the command line.',
          'Remove the flags; manage behaviour through argocd-cmd-params-cm.', 'argocd'),
    # ── Generic secrets / hygiene ────────────────────────────────────────
    _rule('OAX-140', 'secrets', 'info', 'SOPS-encrypted Secret detected', 'CWE-311', 'T1552.001',
          'A Secret manifest carries a sops: metadata block (encrypted). Good practice.',
          '—', 'all'),
    _rule('OAX-142', 'secrets', 'high', 'Private key material in manifest', 'CWE-321', 'T1552.004',
          'A PEM private key (-----BEGIN … PRIVATE KEY-----) is present unencrypted in a GitOps manifest.',
          'Remove the key from Git history, rotate it and store it encrypted.', 'all'),
    _rule('OAX-143', 'secrets', 'medium', 'URL with embedded credentials', 'CWE-522', 'T1552.001',
          'A repository / address URL contains user:password@ credentials.',
          'Use credential Secrets instead of userinfo in URLs.', 'all'),
    _rule('OAX-150', 'parser', 'info', 'Manifest audited', 'CWE-1059', 'T1592',
          'Summary of the documents parsed from this file.',
          '—', 'all'),
    _rule('OAX-151', 'parser', 'low', 'YAML document could not be parsed', 'CWE-20', 'T1562',
          'A document in the stream is not valid for the built-in YAML subset parser; its checks were skipped.',
          'Validate the manifest with kubeconform / yamllint.', 'all'),
    _rule('OAX-152', 'parser', 'info', 'Internal check error', 'CWE-754', 'T1562',
          'A check raised an unexpected exception; the remaining checks continued.',
          'Report this to owlsec.org.', 'all'),
    _rule('OAX-153', 'parser', 'info', 'File could not be read', 'CWE-552', 'T1005',
          'I/O error reading a manifest file.',
          'Check path and permissions.', 'all'),
    _rule('OAX-160', 'project', 'pass', 'AppProject is tightly scoped', 'CWE-284', 'T1078',
          'Explicit source repositories, destinations and no wildcard cluster resources.',
          '—', 'argocd'),
    _rule('OAX-161', 'source', 'pass', 'Flux source verification configured', 'CWE-347', 'T1195.002',
          'spec.verify is set on the source.',
          '—', 'flux'),
    _rule('OAX-162', 'reconcile', 'pass', 'Reconciler impersonates a tenant ServiceAccount', 'CWE-250', 'T1078.004',
          'serviceAccountName is set.',
          '—', 'flux'),
    _rule('OAX-163', 'secrets', 'pass', 'SOPS decryption configured', 'CWE-311', 'T1552.001',
          'spec.decryption.provider is sops.',
          '—', 'flux'),
])
