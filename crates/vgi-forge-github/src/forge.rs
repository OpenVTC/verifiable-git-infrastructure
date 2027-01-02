//! [`GitHubForge`]: the `Forge` implementation.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, RwLock};

use base64::Engine;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use http::HeaderMap;
use reqwest::Method;
use serde::Deserialize;
use serde_json::{Value, json};
use vgi_forge::{
    AccessSource, ApplyReport, BindCallback, BindRequest, BindStep, BootstrapStep, Capabilities,
    Collaborator, Drift, Forge, ForgeAccount, ForgeError, ForgeEvent, ForgeHooks, ForgeKind,
    ForgeRole, HookDecision, IndirectAccess, LinkCallback, LinkMethod, LinkStep, Namespace,
    NamespaceBinding, NamespaceKind, Projection, ProtectionSpec, ProtectionState, RepoSpec,
    RepoState, RequiredCheckKind, Resource, Result, RoleAssignment, RoleChange, RoleOutcome,
    StepAction, StepOutcome, Unlisted, VgiConfig, Visibility, async_trait, collapse_to_ladder,
    default_diff, validate_repo_path,
};

use crate::api::{Api, Auth};
use crate::config::{GitHubConfig, JwtIssuer};
use crate::jwt::{AppKeySigner, app_jwt};
use crate::manifest::missing_permissions;
use crate::plan::{
    CENTRAL_REPO, CODEOWNERS_PATH, CheckGuard, GUARDED_PATH, ORG_RULESET_NAME, RULESET_NAME,
    WORKFLOW_PATH, github_plan, render_codeowners,
};
use crate::secret::Secret;
use crate::webhook;

mod guard;

/// The role ladder of an organisation repository.
const ORG_LADDER: [ForgeRole; 5] = [
    ForgeRole::Read,
    ForgeRole::Triage,
    ForgeRole::Write,
    ForgeRole::Maintain,
    ForgeRole::Admin,
];

/// A personal account's repositories have collaborators, and collaborators
/// are always `write` (§3, §8).
const USER_LADDER: [ForgeRole; 1] = [ForgeRole::Write];

/// Installation-token permissions per kind of job. Each token also names
/// the one repository it is for wherever a repository exists yet.
///
/// `inspect` asks for administration *write* although it only reads: GitHub
/// shows a ruleset's bypass actors only to a caller who could edit it, and
/// an inspect that could not see them would report "no bypass" for a ruleset
/// that has one.
const PERMS_ADMIN: &[(&str, &str)] = &[("administration", "write"), ("metadata", "read")];
const PERMS_CONTENTS: &[(&str, &str)] = &[("contents", "write"), ("metadata", "read")];
const PERMS_VARIABLES: &[(&str, &str)] = &[("actions_variables", "write"), ("metadata", "read")];
const PERMS_READ_CONTENTS: &[(&str, &str)] = &[("contents", "read"), ("metadata", "read")];
const PERMS_METADATA: &[(&str, &str)] = &[("metadata", "read")];
/// Reading someone's access to a repository and — in an organisation —
/// the teams and membership it comes from.
const PERMS_ACCESS: &[(&str, &str)] = &[("administration", "read"), ("metadata", "read")];
const PERMS_ACCESS_ORG: &[(&str, &str)] = &[
    ("administration", "read"),
    ("members", "read"),
    ("metadata", "read"),
];
/// Org rulesets. *Write* even to read them: GitHub lists every
/// `/orgs/{org}/rulesets` endpoint under organization Administration
/// (write), and shows bypass actors only to a caller who could edit them.
/// Minted with no repositories: it grants nothing on any repository.
const PERMS_ORG_RULESETS: &[(&str, &str)] = &[("organization_administration", "write")];

/// The namespace workflow an org ruleset pins (§9): which `.vgi` commit it
/// runs, and the check name its job reports.
///
/// The bridge records one per namespace when the `required-workflow` step
/// runs, and `inspect` compares the org ruleset against it: a pin the bridge
/// did not make is drift. Persist it (it is small and not secret) and hand it
/// back with [`GitHubForge::set_required_workflow_pin`] after a restart;
/// without it, `inspect` reports the pin as unverified until the step runs
/// again.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct RequiredWorkflowPin {
    /// Numeric id of `<org>/.vgi`.
    pub repository_id: u64,
    /// The pinned commit.
    pub sha: String,
    /// The check (job) name the workflow reports.
    pub check: String,
}

impl RequiredWorkflowPin {
    /// A pin.
    pub fn new(repository_id: u64, sha: impl Into<String>, check: impl Into<String>) -> Self {
        RequiredWorkflowPin {
            repository_id,
            sha: sha.into(),
            check: check.into(),
        }
    }
}

/// How long GitHub lets a device code live (15 minutes). Polling never runs
/// longer, whatever the caller says.
const DEVICE_CODE_MAX_LIFETIME_SECS: u64 = 900;

/// Shortest bind `state` accepted: 128 bits of base64url.
const MIN_STATE_LEN: usize = 22;

/// The GitHub adapter: one community's App on one GitHub (github.com or a
/// GHES instance).
///
/// Holds the App's key (behind [`AppKeySigner`]), its webhook secret, and
/// the namespaces the core has bound. It holds no forge token between calls:
/// each operation mints an installation token scoped to the one repository
/// and the permissions that operation needs, and drops it on return.
pub struct GitHubForge {
    config: GitHubConfig,
    api: Api,
    signer: Arc<dyn AppKeySigner>,
    webhook_secret: Secret,
    namespaces: RwLock<BTreeMap<Resource, Namespace>>,
    actions_app_id: Mutex<Option<u64>>,
    client_secret: Option<Secret>,
    /// Per organisation: whether org rulesets (and so a required workflow)
    /// are available. Absent means not known, which plans the owner-review
    /// fallback — safe everywhere.
    required_workflow: RwLock<BTreeMap<Resource, bool>>,
    /// Per namespace: whether its installation grants what the
    /// bridge-posted check needs (permissions and event subscriptions).
    /// Absent means not known, which keeps the in-repo workflow.
    check_ready: RwLock<BTreeMap<Resource, bool>>,
    pins: RwLock<BTreeMap<Resource, RequiredWorkflowPin>>,
    /// Per organisation: the forge ids of the repositories the bridge
    /// manages — what the org ruleset lists. From the bridge's store.
    managed: RwLock<BTreeMap<Resource, BTreeSet<u64>>>,
    /// One org-ruleset read-modify-write at a time per namespace.
    org_locks: Mutex<BTreeMap<Resource, Arc<tokio::sync::Mutex<()>>>>,
    /// The verify-trust action the last plan used, for the Actions-policy
    /// check in `inspect`.
    verify_trust_action: Mutex<Option<String>>,
}

impl std::fmt::Debug for GitHubForge {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("GitHubForge")
            .field("host", &self.config.host)
            .field("app_id", &self.config.app_id)
            .field("signer", &"<redacted>")
            .field("webhook_secret", &self.webhook_secret)
            .finish_non_exhaustive()
    }
}

impl GitHubForge {
    /// An adapter for `config`'s App, signing with `signer` and verifying
    /// webhooks with `webhook_secret`.
    pub fn new(
        config: GitHubConfig,
        signer: Arc<dyn AppKeySigner>,
        webhook_secret: Secret,
    ) -> Result<Self> {
        if webhook_secret.expose().is_empty() {
            return Err(ForgeError::Config("empty webhook secret".into()));
        }
        let slug_ok = !config.app_slug.is_empty()
            && config
                .app_slug
                .bytes()
                .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !slug_ok {
            return Err(ForgeError::Config(format!(
                "App slug `{}` must be lowercase letters, digits and `-`",
                config.app_slug
            )));
        }
        let api = Api::new(
            config.api_base.clone(),
            config.web_base.clone(),
            config.request_timeout,
        )?;
        let actions_app_id = Mutex::new(config.actions_integration_id);
        Ok(GitHubForge {
            config,
            api,
            signer,
            webhook_secret,
            namespaces: RwLock::new(BTreeMap::new()),
            actions_app_id,
            client_secret: None,
            required_workflow: RwLock::new(BTreeMap::new()),
            check_ready: RwLock::new(BTreeMap::new()),
            pins: RwLock::new(BTreeMap::new()),
            managed: RwLock::new(BTreeMap::new()),
            org_locks: Mutex::new(BTreeMap::new()),
            verify_trust_action: Mutex::new(None),
        })
    }

    /// Give the adapter the App's OAuth client secret (from the manifest
    /// exchange). With it, the member's user token from an account link is
    /// revoked as soon as their id is read; without it the token is only
    /// dropped and lapses on its own (eight hours for an expiring App user
    /// token), because revocation is authenticated with the client secret.
    pub fn with_client_secret(mut self, secret: Secret) -> Self {
        self.client_secret = Some(secret);
        self
    }

    /// The configuration.
    pub fn config(&self) -> &GitHubConfig {
        &self.config
    }

    pub(crate) fn api(&self) -> &Api {
        &self.api
    }

    pub(crate) fn webhook_secret(&self) -> &Secret {
        &self.webhook_secret
    }

    /// An installation token for `repo` alone, with `perms`, plus its owner
    /// and name — for the crate's other modules.
    pub(crate) async fn repo_token_for(
        &self,
        repo: &Resource,
        perms: &[(&str, &str)],
    ) -> Result<(Secret, String, String)> {
        self.repo_token(repo, perms).await
    }

    /// Tell the adapter about a bound namespace (from the VTC's store, after
    /// the admin confirmed the bind). Operations on repositories in a
    /// namespace that was never registered are refused with
    /// [`ForgeError::NotBound`]: the binding, not whatever the App happens
    /// to be installed on, is what authorises the bridge to act.
    pub fn register_namespace(&self, ns: Namespace) -> Result<()> {
        if ns.resource.host() != self.config.host || !ns.resource.is_namespace() {
            return Err(ForgeError::WrongResource {
                resource: ns.resource.to_string(),
                expected: format!("a namespace on `{}`", self.config.host),
            });
        }
        self.namespaces
            .write()
            .expect("namespace lock poisoned")
            .insert(ns.resource.clone(), ns);
        Ok(())
    }

    /// Forget a namespace (unbind).
    pub fn unregister_namespace(&self, ns: &Resource) {
        self.namespaces
            .write()
            .expect("namespace lock poisoned")
            .remove(ns);
        self.required_workflow
            .write()
            .expect("lock poisoned")
            .remove(ns);
        self.pins.write().expect("lock poisoned").remove(ns);
        self.managed.write().expect("lock poisoned").remove(ns);
        self.check_ready.write().expect("lock poisoned").remove(ns);
    }

    /// Tell the adapter which repositories (by forge id) it manages in
    /// organisation `ns`, from the bridge's store: at start-up and whenever
    /// the set changes. The org ruleset lists exactly these (plus a
    /// repository being bootstrapped); ids GitHub lists that are not here —
    /// archived, deleted or never managed — are dropped from it. Until it
    /// is set, the `required-workflow` step refuses to run rather than
    /// guess the set from GitHub.
    pub fn set_managed_repositories(&self, ns: &Resource, ids: impl IntoIterator<Item = u64>) {
        self.managed
            .write()
            .expect("lock poisoned")
            .insert(ns.clone(), ids.into_iter().collect());
    }

    /// The managed set as the adapter holds it (it adds each repository it
    /// bootstraps under a required workflow, and drops each it archives).
    pub fn managed_repositories(&self, ns: &Resource) -> Option<BTreeSet<u64>> {
        self.managed.read().expect("lock poisoned").get(ns).cloned()
    }

    fn org_lock(&self, ns: &Resource) -> Arc<tokio::sync::Mutex<()>> {
        self.org_locks
            .lock()
            .expect("lock poisoned")
            .entry(ns.clone())
            .or_default()
            .clone()
    }

    /// Record whether `ns`'s installation carries the bridge-posted check
    /// (from [`GitHubForge::detect_bridge_checks`], or the bridge's store
    /// after a restart). Until it is known, a namespace without a required
    /// workflow keeps the in-repo Actions workflow.
    pub fn set_bridge_checks_ready(&self, ns: &Resource, ready: bool) {
        self.check_ready
            .write()
            .expect("lock poisoned")
            .insert(ns.clone(), ready);
    }

    /// Whether `ns`'s installation is known to carry the bridge-posted
    /// check (`None`: not known yet).
    pub fn bridge_checks_ready(&self, ns: &Resource) -> Option<bool> {
        self.check_ready
            .read()
            .expect("lock poisoned")
            .get(ns)
            .copied()
    }

    /// Read `ns`'s installation and record whether it grants what the
    /// bridge-posted check needs: `checks: write`, `pull_requests: read`,
    /// `merge_queues: read` and the `pull_request` and `merge_group`
    /// subscriptions ([`crate::manifest::check_ready`]). An App registered
    /// before these were in the manifest lacks them until its owner updates
    /// the App's settings and each installation approves the change; the
    /// bridge probes again when an installation accepts new permissions.
    pub async fn detect_bridge_checks(&self, ns: &Resource) -> Result<bool> {
        Ok(self.detect_installation(ns).await?.0)
    }

    /// [`GitHubForge::detect_bridge_checks`], and what the installation
    /// lacks of what the App asks for (as `name:level`, and `event:<name>`
    /// for a missing subscription) — the same list a bind reports in
    /// [`NamespaceBinding::missing_permissions`], read again now (after an
    /// owner approved an upgrade, say).
    pub async fn detect_installation(&self, ns: &Resource) -> Result<(bool, Vec<String>)> {
        let namespace = self.namespace(ns)?;
        let Some(installation) = namespace.installation_id else {
            self.set_bridge_checks_ready(ns, false);
            return Ok((false, Vec::new()));
        };
        let jwt = self.jwt().await?;
        let inst: InstallationJson = self
            .api
            .json(
                Method::GET,
                self.api
                    .url(&["app", "installations", &installation.to_string()]),
                Auth::Bearer(&jwt),
                None,
                "installation",
            )
            .await?;
        let ready = crate::manifest::check_ready(&inst.permissions, &inst.events);
        self.set_bridge_checks_ready(ns, ready);
        Ok((ready, installation_missing(&inst)))
    }

    /// Record whether org rulesets — and so a required workflow — are
    /// available in organisation `ns` (from [`GitHubForge::detect_required_workflow`],
    /// or from the bridge's store after a restart). Until it is known the
    /// namespace plans the owner-review fallback.
    pub fn set_required_workflow(&self, ns: &Resource, available: bool) {
        self.required_workflow
            .write()
            .expect("lock poisoned")
            .insert(ns.clone(), available);
    }

    /// Restore the pin the `required-workflow` step last made in `ns`.
    pub fn set_required_workflow_pin(&self, ns: &Resource, pin: RequiredWorkflowPin) {
        self.pins
            .write()
            .expect("lock poisoned")
            .insert(ns.clone(), pin);
    }

    /// The pin the `required-workflow` step last made in `ns`, to persist.
    pub fn required_workflow_pin(&self, ns: &Resource) -> Option<RequiredWorkflowPin> {
        self.pins.read().expect("lock poisoned").get(ns).cloned()
    }

    /// Find out whether organisation `ns` can have a required workflow, and
    /// record the answer.
    ///
    /// The probe is `GET /orgs/{org}/rulesets` with an organization
    /// Administration token. Org rulesets exist on GitHub Team and
    /// Enterprise plans only; on a Free organisation, or where the owner has
    /// not granted the App organization Administration, GitHub refuses
    /// (403/404, or 422 when minting the token) and the answer is `false`.
    /// A personal account, or manual mode, is always `false`. Network and
    /// rate-limit failures are returned, not guessed at.
    ///
    /// A `true` here is necessary, not sufficient: GitHub documents the
    /// workflows rule for Enterprise Cloud. If the org ruleset is then
    /// refused, the `required-workflow` step records `false` and asks for a
    /// re-plan.
    pub async fn detect_required_workflow(&self, ns: &Resource) -> Result<bool> {
        let namespace = self.namespace(ns)?;
        let available = self.probe_org_rulesets(&namespace).await?;
        self.set_required_workflow(ns, available);
        Ok(available)
    }

    /// Ask GitHub again whether organisation `ns` has org rulesets, and
    /// record nothing: a changed answer changes who posts the required
    /// check, which is not for a question to decide.
    ///
    /// `Ok(false)` only when GitHub names the organisation's plan as the
    /// reason. Any other refusal (a permission not granted, a suspended or
    /// removed installation) is returned as an error: it says nothing about
    /// the plan. As with [`GitHubForge::detect_required_workflow`], `true`
    /// does not promise the workflows rule.
    pub async fn ask_org_rulesets(&self, ns: &Resource) -> Result<bool> {
        let namespace = self.namespace(ns)?;
        let token = self
            .installation_token(&namespace, None, PERMS_ORG_RULESETS)
            .await?;
        let url = self
            .api
            .url(&["orgs", namespace.resource.owner(), "rulesets"]);
        let answer = self
            .api
            .send_or_refusal(Method::GET, url, Auth::Bearer(&token), None, "org rulesets")
            .await?;
        match answer {
            Ok(_) => Ok(true),
            Err(refusal) if guard::workflows_rule_unsupported(&refusal) => Ok(false),
            Err(refusal) => Err(refusal.error),
        }
    }

    async fn probe_org_rulesets(&self, ns: &Namespace) -> Result<bool> {
        if ns.kind != NamespaceKind::Organization || ns.installation_id.is_none() {
            return Ok(false);
        }
        let token = match self.installation_token(ns, None, PERMS_ORG_RULESETS).await {
            Ok(t) => t,
            Err(ForgeError::Rejected { status: 422, .. } | ForgeError::Forbidden(_)) => {
                return Ok(false);
            }
            Err(e) => return Err(e),
        };
        let url = self.api.url(&["orgs", ns.resource.owner(), "rulesets"]);
        match self
            .api
            .get_all::<Value>(url, Auth::Bearer(&token), "org rulesets")
            .await
        {
            Ok(_) => Ok(true),
            Err(ForgeError::Forbidden(_) | ForgeError::NotFound { .. }) => Ok(false),
            Err(e) => Err(e),
        }
    }

    fn required_workflow_known(&self, ns: &Resource) -> bool {
        self.required_workflow
            .read()
            .expect("lock poisoned")
            .get(ns)
            .copied()
            .unwrap_or(false)
    }

    /// A fresh bind `state` nonce: 256 bits from the system CSPRNG,
    /// base64url. The caller stores it with its expiry and hands it back to
    /// [`Forge::complete_bind`].
    pub fn new_state() -> Result<String> {
        let mut bytes = [0u8; 32];
        aws_lc_rs::rand::fill(&mut bytes)
            .map_err(|_| ForgeError::Config("system RNG unavailable".into()))?;
        Ok(URL_SAFE_NO_PAD.encode(bytes))
    }

    /// Download GitHub's `web-flow` public key (`<web>/web-flow.gpg`) for the
    /// platform keyring. Never called implicitly: the keyring is
    /// configuration, and fetching it is a choice the operator makes and
    /// can review.
    pub async fn fetch_web_flow_key(&self) -> Result<Vec<u8>> {
        let url = self.api.web_url(&["web-flow.gpg"]);
        let resp = self
            .api
            .send(Method::GET, url, Auth::None, None, "web-flow key")
            .await?;
        resp.bytes()
            .await
            .map(|b| b.to_vec())
            .map_err(|e| ForgeError::Unavailable(e.without_url().to_string()))
    }

    // ── credentials ──────────────────────────────────────────────────────

    async fn jwt(&self) -> Result<Secret> {
        let issuer = match self.config.jwt_issuer {
            JwtIssuer::AppId => self.config.app_id.to_string(),
            _ => self.config.client_id.clone(),
        };
        app_jwt(self.signer.as_ref(), &issuer).await
    }

    /// Mint an installation token for `ns`, limited to `repo` (when given)
    /// and `perms`. Dropped by the caller when the operation returns.
    async fn installation_token(
        &self,
        ns: &Namespace,
        repo: Option<&str>,
        perms: &[(&str, &str)],
    ) -> Result<Secret> {
        let installation = ns.installation_id.ok_or_else(|| ForgeError::Unsupported {
            operation: "forge automation".into(),
            hint: format!(
                "namespace `{}` is in manual mode (no App installation); run the steps by hand \
                 with `vgi repo init`",
                ns.resource
            ),
        })?;
        let jwt = self.jwt().await?;
        let permissions: BTreeMap<_, _> = perms.iter().copied().collect();
        let mut body = json!({ "permissions": permissions });
        if let Some(repo) = repo {
            body["repositories"] = json!([repo]);
        }
        let url = self.api.url(&[
            "app",
            "installations",
            &installation.to_string(),
            "access_tokens",
        ]);
        #[derive(Deserialize)]
        struct Token {
            token: String,
        }
        let t: Token = self
            .api
            .json(
                Method::POST,
                url,
                Auth::Bearer(&jwt),
                Some(&body),
                "installation token",
            )
            .await
            .map_err(|e| match e {
                // GitHub answers 422 too when the installation has not
                // granted a permission the token asks for (an App whose
                // owner has not approved an upgrade): that is "forbidden",
                // and the namespace's `missingPermissions` says which.
                ForgeError::Rejected {
                    status: 422,
                    ref message,
                } if message.contains("permissions requested are not granted") => {
                    ForgeError::Forbidden(format!(
                        "the App installation on `{}` does not grant {}: {message}",
                        ns.resource,
                        perms
                            .iter()
                            .map(|(n, l)| format!("{n}:{l}"))
                            .collect::<Vec<_>>()
                            .join(", ")
                    ))
                }
                // GitHub answers 422 when a named repository is not in the
                // installation — for the caller that is "not found".
                ForgeError::Rejected { status: 422, .. } if repo.is_some() => {
                    ForgeError::NotFound {
                        what: format!(
                            "{}/{} (not visible to the App installation)",
                            ns.resource,
                            repo.unwrap_or_default()
                        ),
                    }
                }
                e => e,
            })?;
        Ok(Secret::new(t.token))
    }

    fn namespace(&self, ns: &Resource) -> Result<Namespace> {
        self.namespaces
            .read()
            .expect("namespace lock poisoned")
            .get(ns)
            .cloned()
            .ok_or_else(|| ForgeError::NotBound {
                namespace: ns.to_string(),
            })
    }

    /// Check `repo` is a repository on this forge and return its namespace,
    /// owner and name.
    fn locate<'r>(&self, repo: &'r Resource) -> Result<(Namespace, &'r str, &'r str)> {
        if repo.host() != self.config.host {
            return Err(ForgeError::WrongResource {
                resource: repo.to_string(),
                expected: format!("a repository on `{}`", self.config.host),
            });
        }
        // A `Resource` from a bridge job was validated against the general
        // grammar (any depth). Splitting `github.com/acme/evil/widgets` into
        // first and last segment would act on `acme/widgets`.
        repo.require_owner_repo()?;
        let name = repo.repo_name().ok_or_else(|| ForgeError::WrongResource {
            resource: repo.to_string(),
            expected: "a repository (`<host>/<owner>/<repo>`), not a namespace".into(),
        })?;
        Ok((self.namespace(&repo.namespace())?, repo.owner(), name))
    }

    async fn repo_token(
        &self,
        repo: &Resource,
        perms: &[(&str, &str)],
    ) -> Result<(Secret, String, String)> {
        let (ns, owner, name) = self.locate(repo)?;
        let token = self.installation_token(&ns, Some(name), perms).await?;
        Ok((token, owner.to_string(), name.to_string()))
    }

    /// The GitHub Actions App's id — what the required check is pinned to.
    async fn actions_app_id(&self, token: &Secret) -> Result<u64> {
        if let Some(id) = *self.actions_app_id.lock().expect("lock poisoned") {
            return Ok(id);
        }
        #[derive(Deserialize)]
        struct App {
            id: u64,
        }
        let app: App = self
            .api
            .json(
                Method::GET,
                self.api.url(&["apps", "github-actions"]),
                Auth::Bearer(token),
                None,
                "GitHub Actions app",
            )
            .await?;
        *self.actions_app_id.lock().expect("lock poisoned") = Some(app.id);
        Ok(app.id)
    }

    /// `DELETE /applications/{client_id}/token`, authenticated with the
    /// client id and secret. Best effort: the link already succeeded, and a
    /// token that could not be revoked still lapses on its own — so a
    /// failure is logged, not returned.
    async fn revoke_user_token(&self, token: &Secret) {
        let Some(secret) = &self.client_secret else {
            return;
        };
        let url = self
            .api
            .url(&["applications", &self.config.client_id, "token"]);
        let body = json!({ "access_token": token.expose() });
        if let Err(e) = self
            .api
            .basic_delete(url, &self.config.client_id, secret, &body)
            .await
        {
            tracing::warn!(error = %e, "could not revoke a member's user token after linking");
        }
    }

    // ── reads ────────────────────────────────────────────────────────────

    /// Where repository `id` is now, as namespace `ns`'s installation sees it
    /// (`GET /repositories/{id}` with that installation's token): `None` if
    /// it cannot see it. What a transfer into `ns` is confirmed by — GitHub's
    /// word, not a webhook's.
    pub async fn repository_by_id(&self, ns: &Resource, id: u64) -> Result<Option<Resource>> {
        let namespace = self.namespace(ns)?;
        let token = self
            .installation_token(&namespace, None, PERMS_METADATA)
            .await?;
        let url = self.api.url(&["repositories", &id.to_string()]);
        let r: Option<RepoJson> = self
            .api
            .get_opt(url, Auth::Bearer(&token), "repository")
            .await?;
        match r {
            Some(r) if r.id == id => Ok(Some(Resource::parse_owner_repo(&format!(
                "{}/{}",
                self.config.host, r.full_name
            ))?)),
            _ => Ok(None),
        }
    }

    fn repo_state(&self, r: &RepoJson) -> Result<RepoState> {
        let resource =
            Resource::parse_owner_repo(&format!("{}/{}", self.config.host, r.full_name))?;
        let mut state = RepoState::new(resource, r.id);
        state.visibility = match r.visibility.as_deref() {
            Some("public") => Visibility::Public,
            Some("internal") => Visibility::Internal,
            Some("private") => Visibility::Private,
            _ if r.private => Visibility::Private,
            _ => Visibility::Public,
        };
        state.archived = r.archived;
        state.default_branch = r.default_branch.clone();
        Ok(state)
    }

    async fn collaborators(
        &self,
        token: &Secret,
        owner: &str,
        name: &str,
    ) -> Result<Vec<CollaboratorJson>> {
        let mut url = self.api.url(&["repos", owner, name, "collaborators"]);
        url.query_pairs_mut().append_pair("affiliation", "direct");
        self.api
            .get_all(url, Auth::Bearer(token), "collaborators")
            .await
    }

    async fn invitations(
        &self,
        token: &Secret,
        owner: &str,
        name: &str,
    ) -> Result<Vec<InvitationJson>> {
        let url = self.api.url(&["repos", owner, name, "invitations"]);
        self.api
            .get_all(url, Auth::Bearer(token), "invitations")
            .await
    }

    async fn managed_ruleset(
        &self,
        token: &Secret,
        owner: &str,
        name: &str,
    ) -> Result<Option<RulesetJson>> {
        let mut url = self.api.url(&["repos", owner, name, "rulesets"]);
        url.query_pairs_mut()
            .append_pair("includes_parents", "false");
        let list: Vec<RulesetSummary> = self
            .api
            .get_all(url, Auth::Bearer(token), "rulesets")
            .await?;
        let Some(summary) = list.into_iter().find(|r| r.name == RULESET_NAME) else {
            return Ok(None);
        };
        let url = self
            .api
            .url(&["repos", owner, name, "rulesets", &summary.id.to_string()]);
        self.api.get_opt(url, Auth::Bearer(token), "ruleset").await
    }

    fn protection(
        &self,
        rs: &RulesetJson,
        default_branch: Option<&str>,
        actions_id: Option<u64>,
    ) -> ProtectionState {
        protection_of(rs, default_branch, actions_id)
    }

    // ── bootstrap steps ──────────────────────────────────────────────────

    async fn write_file(
        &self,
        repo: &Resource,
        path: &str,
        contents: &[u8],
        message: &str,
    ) -> Result<StepOutcome> {
        validate_repo_path(path)?;
        let (token, owner, name) = self.repo_token(repo, PERMS_CONTENTS).await?;
        self.write_file_with(&token, &owner, &name, path, contents, message)
            .await
    }

    /// [`GitHubForge::write_file`] with a contents token already in hand.
    async fn write_file_with(
        &self,
        token: &Secret,
        owner: &str,
        name: &str,
        path: &str,
        contents: &[u8],
        message: &str,
    ) -> Result<StepOutcome> {
        validate_repo_path(path)?;
        let mut segments = vec!["repos", owner, name, "contents"];
        segments.extend(path.split('/'));
        let url = self.api.url(&segments);

        // A directory at `path` answers with a JSON array, a file with an
        // object: read it untyped first so the conflict is reported as one.
        let existing: Option<Value> = self
            .api
            .get_opt(url.clone(), Auth::Bearer(token), path)
            .await?;
        let existing = match existing {
            Some(Value::Array(_)) => {
                return Err(ForgeError::Rejected {
                    status: 409,
                    message: format!("`{path}` exists and is a directory, not a file"),
                });
            }
            Some(v) => Some(
                serde_json::from_value::<ContentJson>(v)
                    .map_err(|e| ForgeError::Protocol(format!("{path}: {e}")))?,
            ),
            None => None,
        };
        let sha = match existing {
            Some(c) if c.kind != "file" => {
                return Err(ForgeError::Rejected {
                    status: 409,
                    message: format!("`{path}` exists and is a {}, not a file", c.kind),
                });
            }
            Some(c) => {
                if decode_content(&c)? == contents {
                    return Ok(StepOutcome::Unchanged);
                }
                Some(c.sha)
            }
            None => None,
        };

        let mut body = json!({ "message": message, "content": STANDARD.encode(contents) });
        if let Some(sha) = &sha {
            body["sha"] = json!(sha);
        }
        self.api
            .send(Method::PUT, url, Auth::Bearer(token), Some(&body), path)
            .await
            .map_err(|e| match e {
                ForgeError::Rejected { status, message } => ForgeError::Rejected {
                    status,
                    message: format!(
                        "{message} — if the default branch is already protected, this file can \
                         only change through a pull request (the ruleset has no bypass actors, \
                         by design)"
                    ),
                },
                e => e,
            })?;
        Ok(if sha.is_some() {
            StepOutcome::Updated
        } else {
            StepOutcome::Created
        })
    }

    async fn set_variable(&self, repo: &Resource, var: &str, value: &str) -> Result<StepOutcome> {
        check_variable_name(var)?;
        let (token, owner, name) = self.repo_token(repo, PERMS_VARIABLES).await?;
        let url = self
            .api
            .url(&["repos", &owner, &name, "actions", "variables", var]);
        #[derive(Deserialize)]
        struct Variable {
            value: String,
        }
        let body = json!({ "name": var, "value": value });
        match self
            .api
            .get_opt::<Variable>(url.clone(), Auth::Bearer(&token), var)
            .await?
        {
            Some(v) if v.value == value => Ok(StepOutcome::Unchanged),
            Some(_) => {
                self.api
                    .send(Method::PATCH, url, Auth::Bearer(&token), Some(&body), var)
                    .await?;
                Ok(StepOutcome::Updated)
            }
            None => {
                let url = self
                    .api
                    .url(&["repos", &owner, &name, "actions", "variables"]);
                self.api
                    .send(Method::POST, url, Auth::Bearer(&token), Some(&body), var)
                    .await?;
                Ok(StepOutcome::Created)
            }
        }
    }

    async fn protect(&self, repo: &Resource, spec: &ProtectionSpec) -> Result<StepOutcome> {
        let (ns, _, _) = self.locate(repo)?;
        let (token, owner, name) = self.repo_token(repo, PERMS_ADMIN).await?;
        let bridge_posted = self.capabilities(&ns).bridge_posted_check;
        self.protect_with(&token, &owner, &name, spec, bridge_posted)
            .await
    }

    /// The App a required check is pinned to: this App where the bridge
    /// posts the check itself, the GitHub Actions App otherwise.
    async fn check_integration_id(&self, token: &Secret, bridge_posted: bool) -> Result<u64> {
        if bridge_posted {
            Ok(self.config.app_id)
        } else {
            self.actions_app_id(token).await
        }
    }

    /// Converge the managed ruleset on `owner/name` to `spec`, with a token
    /// holding administration on it. `bridge_posted` pins the required check
    /// to this App instead of GitHub Actions.
    async fn protect_with(
        &self,
        token: &Secret,
        owner: &str,
        name: &str,
        spec: &ProtectionSpec,
        bridge_posted: bool,
    ) -> Result<StepOutcome> {
        // Looked up only when this rule carries the check: under a required
        // workflow the org ruleset does.
        let actions_id = if spec.require_status_check {
            Some(self.check_integration_id(token, bridge_posted).await?)
        } else {
            None
        };
        let repo_json: RepoJson = self
            .api
            .json(
                Method::GET,
                self.api.url(&["repos", owner, name]),
                Auth::Bearer(token),
                None,
                name,
            )
            .await?;
        let body = ruleset_body(spec, actions_id);

        match self.managed_ruleset(token, owner, name).await? {
            Some(rs) => {
                let observed =
                    self.protection(&rs, repo_json.default_branch.as_deref(), actions_id);
                if satisfies(&observed, spec) && rules_match(&rs, spec) {
                    return Ok(StepOutcome::Unchanged);
                }
                let url = self
                    .api
                    .url(&["repos", owner, name, "rulesets", &rs.id.to_string()]);
                self.api
                    .send(
                        Method::PUT,
                        url,
                        Auth::Bearer(token),
                        Some(&body),
                        "ruleset",
                    )
                    .await?;
                Ok(StepOutcome::Updated)
            }
            None => {
                let url = self.api.url(&["repos", owner, name, "rulesets"]);
                self.api
                    .send(
                        Method::POST,
                        url,
                        Auth::Bearer(token),
                        Some(&body),
                        "ruleset",
                    )
                    .await?;
                Ok(StepOutcome::Created)
            }
        }
    }

    /// Make sure `path` is absent from the default branch.
    async fn remove_file(&self, repo: &Resource, path: &str, message: &str) -> Result<StepOutcome> {
        validate_repo_path(path)?;
        let (token, owner, name) = self.repo_token(repo, PERMS_CONTENTS).await?;
        let Some((_, sha)) = self.file_at(&token, &owner, &name, path, None).await? else {
            return Ok(StepOutcome::Unchanged);
        };
        let mut segments = vec!["repos", owner.as_str(), name.as_str(), "contents"];
        segments.extend(path.split('/'));
        let body = json!({ "message": message, "sha": sha });
        self.api
            .send(
                Method::DELETE,
                self.api.url(&segments),
                Auth::Bearer(&token),
                Some(&body),
                path,
            )
            .await
            .map_err(|e| match e {
                ForgeError::Rejected { status, message } => ForgeError::Rejected {
                    status,
                    message: format!(
                        "{message} — the default branch is protected, so this clean-up has to \
                         land through a pull request"
                    ),
                },
                e => e,
            })?;
        Ok(StepOutcome::Updated)
    }

    /// Make sure CI variable `var` is absent.
    async fn remove_variable(&self, repo: &Resource, var: &str) -> Result<StepOutcome> {
        check_variable_name(var)?;
        let (token, owner, name) = self.repo_token(repo, PERMS_VARIABLES).await?;
        let url = self
            .api
            .url(&["repos", &owner, &name, "actions", "variables", var]);
        if self
            .api
            .get_opt::<Value>(url.clone(), Auth::Bearer(&token), var)
            .await?
            .is_none()
        {
            return Ok(StepOutcome::Unchanged);
        }
        self.api
            .send(Method::DELETE, url, Auth::Bearer(&token), None, var)
            .await?;
        Ok(StepOutcome::Updated)
    }

    // ── roles ────────────────────────────────────────────────────────────

    /// Whether `id` is the account holder of a personal-account namespace:
    /// the repository's implicit admin, never a collaborator to add, report
    /// or remove.
    fn is_personal_owner(ns: &Namespace, id: u64) -> bool {
        ns.kind == NamespaceKind::User && Some(id) == ns.owner_id
    }

    /// Drop assignments GitHub cannot express: the owner of a personal
    /// account is its implicit admin and cannot be added as a collaborator.
    fn expressible(&self, ns: &Namespace, desired: &[RoleAssignment]) -> Vec<RoleAssignment> {
        desired
            .iter()
            .filter(|a| !Self::is_personal_owner(ns, a.account.id))
            .cloned()
            .collect()
    }

    async fn login_for(&self, token: &Secret, id: u64) -> Result<String> {
        // The numeric id is the binding; the login is looked up fresh so a
        // renamed-and-re-registered login never receives the role.
        let user: UserJson = self
            .api
            .json(
                Method::GET,
                self.api.url(&["user", &id.to_string()]),
                Auth::Bearer(token),
                None,
                "user",
            )
            .await?;
        if user.id != id {
            return Err(ForgeError::Protocol(format!(
                "asked for user {id}, GitHub answered with {}",
                user.id
            )));
        }
        Ok(user.login)
    }

    #[allow(clippy::too_many_arguments)]
    async fn change_role(
        &self,
        token: &Secret,
        ns: &Namespace,
        owner: &str,
        name: &str,
        account: &ForgeAccount,
        to: ForgeRole,
        current: Option<&Current>,
    ) -> Result<RoleOutcome> {
        let auth = Auth::Bearer(token);
        match (current, to) {
            (Some(Current::Invited { id, .. }), ForgeRole::None) => {
                let url = self
                    .api
                    .url(&["repos", owner, name, "invitations", &id.to_string()]);
                self.api
                    .send(Method::DELETE, url, auth, None, "invitation")
                    .await?;
                Ok(RoleOutcome::Applied)
            }
            (Some(Current::Member { login, .. }), ForgeRole::None) => {
                let url = self
                    .api
                    .url(&["repos", owner, name, "collaborators", login]);
                self.api
                    .send(Method::DELETE, url, auth, None, "collaborator")
                    .await?;
                Ok(RoleOutcome::Applied)
            }
            (None, ForgeRole::None) => Ok(RoleOutcome::Applied),
            (Some(Current::Invited { id, .. }), role) => {
                let url = self
                    .api
                    .url(&["repos", owner, name, "invitations", &id.to_string()]);
                let body = json!({ "permissions": invitation_permission(role) });
                self.api
                    .send(Method::PATCH, url, auth, Some(&body), "invitation")
                    .await?;
                Ok(RoleOutcome::Invited)
            }
            (_, role) => {
                let login = self.login_for(token, account.id).await?;
                let url = self
                    .api
                    .url(&["repos", owner, name, "collaborators", &login]);
                // Personal-account repos take no permission: collaborators
                // there are always `write`.
                let body = (ns.kind == NamespaceKind::Organization)
                    .then(|| json!({ "permission": put_permission(role) }));
                let resp = self
                    .api
                    .send(Method::PUT, url, auth, body.as_ref(), "collaborator")
                    .await?;
                Ok(if resp.status() == reqwest::StatusCode::CREATED {
                    RoleOutcome::Invited
                } else {
                    RoleOutcome::Applied
                })
            }
        }
    }

    /// Where `login`'s access to an organisation's repository comes from,
    /// other than a direct role: owning the organisation, the teams with
    /// access to the repository that they are in, or — failing both — the
    /// organisation's base permission for members. Best effort: a lookup
    /// GitHub refuses leaves that source out, and the access is still
    /// reported.
    async fn access_sources(
        &self,
        token: &Secret,
        owner: &str,
        name: &str,
        login: &str,
    ) -> Vec<AccessSource> {
        let auth = Auth::Bearer(token);
        let membership = |url| async move {
            self.api
                .get_opt::<MembershipJson>(url, auth, "membership")
                .await
                .ok()
                .flatten()
                .filter(|m| m.state == "active")
        };
        let mut via = Vec::new();
        let org = membership(self.api.url(&["orgs", owner, "memberships", login])).await;
        if org.as_ref().is_some_and(|m| m.role == "admin") {
            via.push(AccessSource::OrgOwner(owner.to_string()));
        }
        let teams: Vec<TeamJson> = self
            .api
            .get_all(
                self.api.url(&["repos", owner, name, "teams"]),
                auth,
                "repository teams",
            )
            .await
            .unwrap_or_default();
        for t in teams {
            let url = self
                .api
                .url(&["orgs", owner, "teams", &t.slug, "memberships", login]);
            if membership(url).await.is_some() {
                via.push(AccessSource::Team(t.name));
            }
        }
        if via.is_empty() && org.is_some() {
            via.push(AccessSource::OrgMember(owner.to_string()));
        }
        via
    }
}

/// Where someone stands on a repository before a change.
enum Current {
    Member { login: String, role: ForgeRole },
    Invited { id: u64, role: ForgeRole },
}

impl Current {
    fn role(&self) -> ForgeRole {
        match self {
            Current::Member { role, .. } | Current::Invited { role, .. } => *role,
        }
    }
}

#[async_trait]
impl Forge for GitHubForge {
    fn kind(&self) -> ForgeKind {
        ForgeKind::GitHub
    }

    fn host(&self) -> &str {
        &self.config.host
    }

    fn capabilities(&self, ns: &Namespace) -> Capabilities {
        let automated = ns.installation_id.is_some();
        let mut c = Capabilities::default();
        c.automation = automated;
        c.required_checks = RequiredCheckKind::Ruleset;
        c.account_link = LinkMethod::DeviceFlow;
        c.webhooks = automated;
        c.per_repo_tokens = automated;
        c.required_workflow = automated
            && ns.kind == NamespaceKind::Organization
            && self.required_workflow_known(&ns.resource);
        // Without a namespace workflow the bridge posts the check itself
        // when configured to (§9, forged check runs): then nothing in the
        // repository is on the check's path at all.
        c.bridge_posted_check = automated
            && !c.required_workflow
            && self.config.bridge_checks
            && self.bridge_checks_ready(&ns.resource) == Some(true);
        // Otherwise a single-owner repository gets no review requirement on
        // its workflow (the user's decision: there is nobody else to review,
        // and its owner controls the repository anyway).
        c.single_owner_repos_unreviewed = !c.required_workflow && !c.bridge_posted_check;
        match ns.kind {
            NamespaceKind::User => {
                // §8: only the account holder can create repositories, and
                // every collaborator is `write`.
                c.bot_can_create_repos = false;
                c.role_levels = USER_LADDER.to_vec();
            }
            _ => {
                c.bot_can_create_repos = automated;
                c.role_levels = ORG_LADDER.to_vec();
            }
        }
        c
    }

    async fn begin_bind(&self, req: BindRequest) -> Result<BindStep> {
        if req.namespace.host() != self.config.host || !req.namespace.is_namespace() {
            return Err(ForgeError::WrongResource {
                resource: req.namespace.to_string(),
                expected: format!("a namespace on `{}`", self.config.host),
            });
        }
        if req.state.len() < MIN_STATE_LEN
            || !req
                .state
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_')
        {
            return Err(ForgeError::Config(format!(
                "bind state must be at least {MIN_STATE_LEN} base64url characters from a CSPRNG \
                 (see GitHubForge::new_state)"
            )));
        }
        let mut url = self
            .api
            .web_url(&["apps", &self.config.app_slug, "installations", "new"]);
        url.query_pairs_mut().append_pair("state", &req.state);
        Ok(BindStep::Redirect {
            url: url.to_string(),
        })
    }

    async fn complete_bind(&self, cb: BindCallback) -> Result<NamespaceBinding> {
        let reject = |m: String| Err(ForgeError::BindRejected(m));
        let state = cb.params.get("state").map(String::as_str).unwrap_or("");
        if cb.expected_state.len() < MIN_STATE_LEN
            || aws_lc_rs::constant_time::verify_slices_are_equal(
                state.as_bytes(),
                cb.expected_state.as_bytes(),
            )
            .is_err()
        {
            return reject("the `state` does not match a bind this VTC started".into());
        }
        match cb.params.get("setup_action").map(String::as_str) {
            Some("install") | Some("update") | None => {}
            Some("request") => {
                return reject(
                    "the installation was requested but an owner has not approved it yet".into(),
                );
            }
            Some(other) => return reject(format!("unexpected setup_action `{other}`")),
        }
        if cb.expected_namespace.host() != self.config.host || !cb.expected_namespace.is_namespace()
        {
            return reject(format!(
                "`{}` is not a namespace on `{}`",
                cb.expected_namespace, self.config.host
            ));
        }
        let installation_id: u64 = match cb.params.get("installation_id").map(|s| s.parse()) {
            Some(Ok(id)) => id,
            _ => return reject("missing or malformed `installation_id`".into()),
        };

        // Authenticated as the App, this only finds installations of *this*
        // App — another App's id is a 404.
        let jwt = self.jwt().await?;
        let url = self
            .api
            .url(&["app", "installations", &installation_id.to_string()]);
        let inst: InstallationJson = match self
            .api
            .json(Method::GET, url, Auth::Bearer(&jwt), None, "installation")
            .await
        {
            Ok(i) => i,
            Err(ForgeError::NotFound { .. }) => {
                return reject(format!(
                    "installation {installation_id} is not an installation of this App"
                ));
            }
            Err(e) => return Err(e),
        };
        if inst.id != installation_id {
            return reject("GitHub returned a different installation".into());
        }
        if !inst
            .account
            .login
            .eq_ignore_ascii_case(cb.expected_namespace.owner())
        {
            return reject(format!(
                "the App was installed on `{}`, but the bind was for `{}`",
                inst.account.login, cb.expected_namespace
            ));
        }
        if inst.suspended_at.is_some() {
            return reject("the installation is suspended".into());
        }
        let kind = match inst.account.kind.as_str() {
            "Organization" => NamespaceKind::Organization,
            "User" => NamespaceKind::User,
            other => return reject(format!("unsupported account type `{other}`")),
        };
        let namespace = Namespace::new(cb.expected_namespace.clone(), kind)
            .with_owner_id(inst.account.id)
            .with_installation(installation_id);
        // Whether this org can have a required workflow (§9). Best effort:
        // a failure leaves it unknown, which plans the owner-review fallback
        // until `detect_required_workflow` is run again.
        let probed = match self.probe_org_rulesets(&namespace).await {
            Ok(available) => {
                self.set_required_workflow(&namespace.resource, available);
                true
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not tell whether org rulesets are available");
                false
            }
        };
        // Whether the installation carries the bridge-posted check: its
        // permissions *and* its event subscriptions (an App registered before
        // they were in the manifest lacks both until its owner approves).
        self.set_bridge_checks_ready(
            &namespace.resource,
            crate::manifest::check_ready(&inst.permissions, &inst.events),
        );
        let binding = NamespaceBinding::new(namespace, installation_missing(&inst));
        // Handed back as data for the bridge to persist; the adapter's copy
        // is in memory only.
        Ok(if probed {
            let caps = self.capabilities(&binding.namespace);
            binding.with_capabilities(caps)
        } else {
            binding
        })
    }

    async fn begin_account_link(&self, member: &str) -> Result<LinkStep> {
        tracing::debug!(member, "starting GitHub device flow");
        let url = self.api.web_url(&["login", "device", "code"]);
        let resp: DeviceCodeJson = self
            .api
            .oauth(url, &json!({ "client_id": self.config.client_id }))
            .await?;
        if let Some(err) = resp.error {
            return Err(ForgeError::LinkFailed(format!(
                "{err}: {}",
                resp.error_description.unwrap_or_default()
            )));
        }
        let missing = || ForgeError::Protocol("device code response is incomplete".into());
        Ok(LinkStep::DeviceCode {
            device_code: resp.device_code.ok_or_else(missing)?,
            user_code: resp.user_code.ok_or_else(missing)?,
            verification_uri: resp.verification_uri.ok_or_else(missing)?,
            expires_in: resp.expires_in.ok_or_else(missing)?,
            interval: resp.interval.unwrap_or(5),
        })
    }

    async fn complete_account_link(&self, cb: LinkCallback) -> Result<ForgeAccount> {
        let LinkCallback::DeviceCode {
            device_code,
            mut interval,
            expires_in,
        } = cb
        else {
            return Err(ForgeError::Unsupported {
                operation: "redirect account link".into(),
                hint: "GitHub links accounts through the device flow".into(),
            });
        };
        let url = self.api.web_url(&["login", "oauth", "access_token"]);
        let body = json!({
            "client_id": self.config.client_id,
            "device_code": device_code,
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code",
        });
        // `expires_in` comes back from the caller, not from GitHub; never
        // poll longer than GitHub lets a device code live.
        let expires_in = expires_in.min(DEVICE_CODE_MAX_LIFETIME_SECS);
        let mut waited = 0u64;
        let token = loop {
            if waited >= expires_in {
                return Err(ForgeError::LinkFailed(
                    "the device code expired before the member approved; start again".into(),
                ));
            }
            tokio::time::sleep(self.config.device_poll_unit * interval.max(1) as u32).await;
            waited += interval.max(1);
            let poll: TokenPollJson = self.api.oauth(url.clone(), &body).await?;
            if let Some(token) = poll.access_token {
                break Secret::new(token);
            }
            match next_poll(interval, &poll)? {
                Some(next) => interval = next,
                None => unreachable!("next_poll returns Some or Err when there is no token"),
            }
        };

        let user: UserJson = self
            .api
            .json(
                Method::GET,
                self.api.url(&["user"]),
                Auth::Bearer(&token),
                None,
                "authenticated user",
            )
            .await?;
        // The bridge needs the id, not a standing credential for the
        // member's account: revoke the token when we can, and drop (wipe) it
        // either way.
        self.revoke_user_token(&token).await;
        Ok(ForgeAccount::new(user.id, user.login))
    }

    async fn inspect(&self, repo: &Resource) -> Result<RepoState> {
        let (ns, _, _) = self.locate(repo)?;
        let (token, owner, name) = self.repo_token(repo, PERMS_ADMIN).await?;
        let auth = Auth::Bearer(&token);
        let r: RepoJson = self
            .api
            .json(
                Method::GET,
                self.api.url(&["repos", &owner, &name]),
                auth,
                None,
                repo.as_str(),
            )
            .await?;
        let mut state = self.repo_state(&r)?;

        for c in self.collaborators(&token, &owner, &name).await? {
            if Self::is_personal_owner(&ns, c.id) {
                continue;
            }
            let role = c.role();
            state
                .collaborators
                .push(Collaborator::new(ForgeAccount::new(c.id, c.login), role));
        }
        for i in self.invitations(&token, &owner, &name).await? {
            if let Some(user) = i.invitee {
                state.collaborators.push(Collaborator::invited(
                    ForgeAccount::new(user.id, user.login),
                    role_from_name(&i.permissions).unwrap_or(ForgeRole::Read),
                ));
            }
        }
        let caps = self.capabilities(&ns);
        let rs = self.managed_ruleset(&token, &owner, &name).await?;
        if let Some(rs) = &rs {
            // Only a check pinned to the App that should post it counts.
            let check_app = self
                .check_integration_id(&token, caps.bridge_posted_check)
                .await?;
            state.protection = self.protection(rs, r.default_branch.as_deref(), Some(check_app));
        }
        if !caps.bridge_posted_check {
            // Actions runs the check only where the bridge does not.
            self.inspect_actions_policy(&token, &owner, &name, &mut state.protection)
                .await?;
        }
        drop(token);
        if caps.bridge_posted_check {
            // Nothing in the repository is on the check's path: the bridge
            // runs verify-trust from its own build and posts as its App.
            state.protection.check_source_guard = vgi_forge::CheckSourceGuard::BridgePosted;
        } else if caps.required_workflow {
            self.inspect_required_workflow(&ns, r.id, &mut state.protection)
                .await?;
        } else if caps.automation {
            self.inspect_owner_review(
                repo,
                &owner,
                &name,
                rs.as_ref(),
                r.default_branch.as_deref(),
                &mut state.protection,
            )
            .await?;
        }
        Ok(state)
    }

    async fn create_repo(&self, spec: &RepoSpec) -> Result<RepoState> {
        let (ns, owner, name) = self.locate(&spec.resource)?;
        if !self.capabilities(&ns).bot_can_create_repos {
            return Err(ForgeError::Unsupported {
                operation: "repository creation".into(),
                hint: format!(
                    "the bridge cannot create repositories in `{}`; the account holder runs \
                     `gh repo create {owner}/{name}` and `vgi repo init`, then the repo is adopted",
                    ns.resource
                ),
            });
        }
        // No repository to scope to yet: this token is org-wide, but only
        // for administration. Accepted residual (review F6): for the life of
        // this one call the token could administer every repository the
        // installation covers. GitHub offers no narrower grant for
        // `POST /orgs/{org}/repos`; the token is not reused and is dropped on
        // return.
        let token = self.installation_token(&ns, None, PERMS_ADMIN).await?;
        let auth = Auth::Bearer(&token);
        if let Some(existing) = self
            .api
            .get_opt::<RepoJson>(
                self.api.url(&["repos", owner, name]),
                auth,
                spec.resource.as_str(),
            )
            .await?
        {
            return Err(ForgeError::AlreadyExists {
                resource: spec.resource.to_string(),
                forge_id: Some(existing.id),
            });
        }
        let mut body = json!({
            "name": name,
            "visibility": match spec.visibility {
                Visibility::Private => "private",
                Visibility::Internal => "internal",
                _ => "public",
            },
            // A first commit gives the repo a default branch for the
            // bootstrap to commit to and the ruleset to cover.
            "auto_init": true,
        });
        if let Some(d) = &spec.description {
            body["description"] = json!(d);
        }
        let created: RepoJson = self
            .api
            .json(
                Method::POST,
                self.api.url(&["orgs", owner, "repos"]),
                auth,
                Some(&body),
                spec.resource.as_str(),
            )
            .await
            .map_err(|e| match e {
                ForgeError::Rejected {
                    status: 422,
                    message,
                } if message.contains("already exists") => ForgeError::AlreadyExists {
                    resource: spec.resource.to_string(),
                    forge_id: None,
                },
                e => e,
            })?;
        self.repo_state(&created)
    }

    async fn archive_repo(&self, repo: &Resource) -> Result<()> {
        let (token, owner, name) = self.repo_token(repo, PERMS_ADMIN).await?;
        let url = self.api.url(&["repos", &owner, &name]);
        let r: RepoJson = self
            .api
            .json(
                Method::GET,
                url.clone(),
                Auth::Bearer(&token),
                None,
                repo.as_str(),
            )
            .await?;
        if let Some(set) = self
            .managed
            .write()
            .expect("lock poisoned")
            .get_mut(&repo.namespace())
        {
            // An archived repository takes no pull requests: the org ruleset
            // drops it on its next convergence.
            set.remove(&r.id);
        }
        if r.archived {
            return Ok(());
        }
        self.api
            .send(
                Method::PATCH,
                url,
                Auth::Bearer(&token),
                Some(&json!({ "archived": true })),
                repo.as_str(),
            )
            .await?;
        Ok(())
    }

    async fn apply_roles(
        &self,
        repo: &Resource,
        desired: &[RoleAssignment],
        unlisted: Unlisted,
    ) -> Result<ApplyReport> {
        let (ns, owner, name) = self.locate(repo)?;
        let ladder = self.capabilities(&ns).role_levels;
        let desired = self.expressible(&ns, desired);
        let mut wanted: BTreeMap<u64, (ForgeAccount, ForgeRole)> = BTreeMap::new();
        for a in &desired {
            // Round down onto the ladder again: never trust the caller to
            // have done it, and never ask GitHub for more than it offers.
            let role = collapse_to_ladder(a.role, &ladder);
            if let Some((_, prev)) = wanted.insert(a.account.id, (a.account.clone(), role))
                && prev != role
            {
                return Err(ForgeError::Config(format!(
                    "account {} is assigned two different roles",
                    a.account.id
                )));
            }
        }

        let token = self
            .installation_token(&ns, Some(name), PERMS_ADMIN)
            .await?;
        let mut current: BTreeMap<u64, (ForgeAccount, Current)> = BTreeMap::new();
        for c in self.collaborators(&token, owner, name).await? {
            if Self::is_personal_owner(&ns, c.id) {
                continue;
            }
            let role = c.role();
            current.insert(
                c.id,
                (
                    ForgeAccount::new(c.id, c.login.clone()),
                    Current::Member {
                        login: c.login,
                        role,
                    },
                ),
            );
        }
        for i in self.invitations(&token, owner, name).await? {
            if let Some(user) = i.invitee {
                let role = role_from_name(&i.permissions).unwrap_or(ForgeRole::Read);
                current.entry(user.id).or_insert((
                    ForgeAccount::new(user.id, user.login),
                    Current::Invited { id: i.id, role },
                ));
            }
        }

        let mut report = ApplyReport::default();
        let mut todo: Vec<(ForgeAccount, ForgeRole)> = Vec::new();
        for (id, (account, role)) in &wanted {
            let have = current.get(id).map_or(ForgeRole::None, |(_, c)| c.role());
            if have == *role {
                if *role != ForgeRole::None {
                    report.unchanged.push(account.clone());
                }
            } else {
                todo.push((account.clone(), *role));
            }
        }
        for (id, (account, c)) in &current {
            if wanted.contains_key(id) {
                continue;
            }
            match unlisted {
                Unlisted::Remove => todo.push((account.clone(), ForgeRole::None)),
                _ => {
                    let mut collab = Collaborator::new(account.clone(), c.role());
                    collab.pending = matches!(c, Current::Invited { .. });
                    report.kept_unlisted.push(collab);
                }
            }
        }

        // The App's own bot user, by the login GitHub reports for it now: a
        // `[bot]` login cannot be registered by a person.
        let own_bot = format!("{}[bot]", self.config.app_slug);
        for (account, to) in todo {
            let cur = current.get(&account.id).map(|(_, c)| c);
            let from = cur.map_or(ForgeRole::None, Current::role);
            if to == ForgeRole::None
                && let Some(Current::Member { login, .. }) = cur
                && login.eq_ignore_ascii_case(&own_bot)
            {
                report.changes.push(RoleChange::new(
                    account,
                    from,
                    to,
                    RoleOutcome::Failed("the bridge's own App is never removed".into()),
                ));
                continue;
            }
            let outcome = match self
                .change_role(&token, &ns, owner, name, &account, to, cur)
                .await
            {
                Ok(o) => o,
                // Credentials and rate limits fail the whole job; anything
                // else is this one person's problem.
                Err(e @ (ForgeError::Unauthorized(_) | ForgeError::RateLimited { .. })) => {
                    return Err(e);
                }
                Err(e) => RoleOutcome::Failed(e.to_string()),
            };
            report
                .changes
                .push(RoleChange::new(account, from, to, outcome));
        }
        Ok(report)
    }

    /// GitHub's effective permission for the account
    /// (`/collaborators/{username}/permission` counts teams, organisation
    /// ownership and the base permission), then where it comes from.
    async fn indirect_access(
        &self,
        repo: &Resource,
        account: &ForgeAccount,
    ) -> Result<Option<IndirectAccess>> {
        let (ns, owner, name) = self.locate(repo)?;
        let org = ns.kind == NamespaceKind::Organization;
        let perms = if org { PERMS_ACCESS_ORG } else { PERMS_ACCESS };
        let token = self.installation_token(&ns, Some(name), perms).await?;
        let login = match self.login_for(&token, account.id).await {
            Ok(l) => l,
            // No such account any more: it has no access.
            Err(ForgeError::NotFound { .. }) => return Ok(None),
            Err(e) => return Err(e),
        };
        let url = self
            .api
            .url(&["repos", owner, name, "collaborators", &login, "permission"]);
        let Some(p) = self
            .api
            .get_opt::<PermissionJson>(url, Auth::Bearer(&token), "collaborator permission")
            .await?
        else {
            return Ok(None);
        };
        let role = p
            .role_name
            .as_deref()
            .and_then(role_from_name)
            .or_else(|| role_from_name(&p.permission))
            .unwrap_or(ForgeRole::None);
        if role == ForgeRole::None {
            return Ok(None);
        }
        if role == ForgeRole::Read {
            // Everyone reads a public repository (and every enterprise
            // member an internal one): that is no access to report.
            let r: RepoJson = self
                .api
                .json(
                    Method::GET,
                    self.api.url(&["repos", owner, name]),
                    Auth::Bearer(&token),
                    None,
                    repo.as_str(),
                )
                .await?;
            if self.repo_state(&r)?.visibility != Visibility::Private {
                return Ok(None);
            }
        }
        let via = if org {
            self.access_sources(&token, owner, name, &login).await
        } else {
            Vec::new()
        };
        Ok(Some(IndirectAccess::new(role, via)))
    }

    fn bootstrap_plan(&self, repo: &RepoSpec, cfg: &VgiConfig) -> Result<Vec<BootstrapStep>> {
        if repo.resource.host() != self.config.host {
            return Err(ForgeError::WrongResource {
                resource: repo.resource.to_string(),
                expected: format!("a repository on `{}`", self.config.host),
            });
        }
        repo.resource.require_owner_repo()?;
        let ns = self.namespace(&repo.resource.namespace())?;
        let guard = self.check_guard(&ns, repo);
        *self.verify_trust_action.lock().expect("lock poisoned") =
            Some(cfg.verify_trust_action.clone());
        github_plan(repo, cfg, &self.config.checkout_action, &guard)
    }

    async fn run_step(&self, repo: &Resource, step: &BootstrapStep) -> Result<StepOutcome> {
        match &step.action {
            StepAction::WriteFile {
                path,
                contents,
                message,
            } => self.write_file(repo, path, contents, message).await,
            StepAction::SetVariable { name, value } => self.set_variable(repo, name, value).await,
            StepAction::ProtectDefaultBranch(spec) => self.protect(repo, spec).await,
            StepAction::RequireNamespaceWorkflow {
                contents,
                check,
                message,
            } => {
                self.require_namespace_workflow(repo, contents, check, message)
                    .await
            }
            StepAction::RequireOwnerReview {
                paths,
                owners,
                community_rules,
                message,
            } => {
                self.require_owner_review(repo, paths, owners, community_rules, message)
                    .await
            }
            StepAction::RemoveFile { path, message } => self.remove_file(repo, path, message).await,
            StepAction::RemoveVariable { name } => self.remove_variable(repo, name).await,
            other => Err(ForgeError::Unsupported {
                operation: format!("bootstrap step {other:?}"),
                hint: "this GitHub adapter does not know that step".into(),
            }),
        }
    }

    async fn pull_request(&self, repo: &Resource, number: u64) -> Result<vgi_forge::PullRequest> {
        self.read_pull_request(repo, number).await
    }

    async fn has_own_comment(&self, repo: &Resource, number: u64, marker: &str) -> Result<bool> {
        self.find_own_comment(repo, number, marker).await
    }

    async fn comment_on_pull_request(
        &self,
        repo: &Resource,
        number: u64,
        body: &str,
    ) -> Result<()> {
        self.post_pull_request_comment(repo, number, body).await
    }

    async fn close_pull_request(&self, repo: &Resource, number: u64) -> Result<()> {
        self.patch_pull_request_closed(repo, number).await
    }

    fn parse_event(&self, headers: &HeaderMap, body: &[u8]) -> Result<Option<ForgeEvent>> {
        webhook::parse(&self.webhook_secret, &self.config.host, headers, body)
    }

    /// The default comparison, plus the owner-review guard against the
    /// projection's owners (§9, the user's decision on solo repositories):
    /// two or more owners must all be reviewers of a healthy guard; one
    /// owner needs no guard, and a guard left over from when there were
    /// more is a re-plan (it would lock the solo owner out).
    fn diff(&self, observed: &RepoState, desired: &Projection) -> Vec<Drift> {
        let mut drift = default_diff(observed, desired);
        if desired.required_check.is_some() {
            let ns = self.namespace(&desired.resource.namespace()).ok();
            drift.extend(guard::owner_review_drift(ns.as_ref(), observed, desired));
        }
        guard::merge_protection_drift(drift)
    }
}

impl ForgeHooks for GitHubForge {
    /// In a personal-account namespace the owner is the repository's
    /// implicit admin and GitHub refuses to add them as a collaborator, so
    /// they are dropped from the desired set before it reaches GitHub (and
    /// before the core reports their "missing" role as drift).
    fn before_apply_roles(
        &self,
        repo: &Resource,
        desired: &[RoleAssignment],
    ) -> HookDecision<Vec<RoleAssignment>> {
        let Ok(ns) = self.namespace(&repo.namespace()) else {
            return HookDecision::Continue;
        };
        let kept = self.expressible(&ns, desired);
        if kept.len() == desired.len() {
            HookDecision::Continue
        } else {
            HookDecision::Modify(kept)
        }
    }
}

/// What a ruleset enforces, read from GitHub's own shape of it. A required
/// check counts only when pinned to `actions_id` (the App the check must
/// come from).
fn protection_of(
    rs: &RulesetJson,
    default_branch: Option<&str>,
    actions_id: Option<u64>,
) -> ProtectionState {
    let mut p = ProtectionState::default();
    p.present = true;
    p.enforced = rs.enforcement == "active";

    let refs = |key: &str| -> Vec<String> {
        rs.conditions
            .as_ref()
            .and_then(|c| c.get("ref_name"))
            .and_then(|r| r.get(key))
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(Value::as_str)
                    .map(str::to_string)
                    .collect()
            })
            .unwrap_or_default()
    };
    let mut default_names = vec!["~DEFAULT_BRANCH".to_string(), "~ALL".to_string()];
    if let Some(b) = default_branch {
        default_names.push(format!("refs/heads/{b}"));
    }
    let (include, exclude) = (refs("include"), refs("exclude"));
    // Any exclusion at all counts as not covering: `refs/heads/*` or a
    // pattern matching the default branch excludes it as surely as its
    // literal name, and the managed ruleset is created with none.
    p.covers_default_branch = rs.target.as_deref().unwrap_or("branch") == "branch"
        && include.iter().any(|r| default_names.contains(r))
        && exclude.is_empty();

    for rule in &rs.rules {
        match rule.kind.as_str() {
            "pull_request" => {
                p.requires_pull_request = true;
                // Approvals count only as the bridge sets them: dismissed by
                // a later push and not the last pusher's own. Without those,
                // an approval can outlive the change it approved.
                let param = |k: &str| rule.parameters.as_ref().and_then(|v| v.get(k));
                let on = |k: &str| param(k).and_then(Value::as_bool) == Some(true);
                if on("dismiss_stale_reviews_on_push") && on("require_last_push_approval") {
                    p.required_approvals = param("required_approving_review_count")
                        .and_then(Value::as_u64)
                        .map_or(0, |n| u8::try_from(n).unwrap_or(u8::MAX));
                }
            }
            "non_fast_forward" => p.blocks_force_push = true,
            "deletion" => p.blocks_deletion = true,
            "required_status_checks" => {
                let checks = rule
                    .parameters
                    .as_ref()
                    .and_then(|v| v.get("required_status_checks"))
                    .and_then(Value::as_array)
                    .cloned()
                    .unwrap_or_default();
                // Only a check pinned to the Actions App counts: an
                // unpinned one is satisfied by any status of that name,
                // which anyone with write access can post.
                p.required_checks.extend(checks.iter().filter_map(|c| {
                    let pinned = actions_id.is_some()
                        && c.get("integration_id").and_then(Value::as_u64) == actions_id;
                    pinned
                        .then(|| c.get("context").and_then(Value::as_str))
                        .flatten()
                        .map(str::to_string)
                }));
            }
            _ => {}
        }
    }

    match &rs.bypass_actors {
        Some(actors) => {
            p.bypass_actors = actors
                .iter()
                .map(|a| {
                    format!(
                        "{}:{}:{}",
                        a.actor_type,
                        a.actor_id.map_or_else(|| "-".into(), |i| i.to_string()),
                        a.bypass_mode.as_deref().unwrap_or("always")
                    )
                })
                .collect()
        }
        // Not visible to us is not the same as none: fail closed.
        None => p.bypass_actors = vec!["<bypass actors not visible to the bridge>".into()],
    }
    if let Some(mode) = rs.current_user_can_bypass.as_deref()
        && mode != "never"
    {
        p.bypass_actors.push(format!("bridge-app:{mode}"));
    }
    p
}

/// The ruleset GitHub is asked for: default branch, PR required, the check
/// required and pinned to the Actions App, no force-push, no deletion, and
/// an empty bypass list.
///
/// Public so a client acting as the repository's own admin (`vgi repo
/// init`) asks GitHub for exactly the ruleset the bridge would.
pub fn ruleset_body(spec: &ProtectionSpec, actions_id: Option<u64>) -> Value {
    let mut rules = Vec::new();
    if spec.block_deletion {
        rules.push(json!({ "type": "deletion" }));
    }
    if spec.block_force_push {
        rules.push(json!({ "type": "non_fast_forward" }));
    }
    if spec.require_pull_request {
        rules.push(json!({
            "type": "pull_request",
            "parameters": {
                // Owner review (§9), or a community's required approvals:
                // approvals (a code owner's where one is named and owner
                // review is on), dismissed by any later push, and not the
                // last pusher's own — or a reviewed change could be swapped
                // after approval, or approved by its author.
                "required_approving_review_count": spec.approvals_needed(),
                "dismiss_stale_reviews_on_push": spec.approvals_needed() > 0,
                "require_code_owner_review": spec.require_code_owner_review,
                "require_last_push_approval": spec.approvals_needed() > 0,
                "required_review_thread_resolution": false,
            }
        }));
    }
    if let (true, Some(actions_id)) = (spec.require_status_check, actions_id) {
        rules.push(json!({
            "type": "required_status_checks",
            "parameters": {
                "strict_required_status_checks_policy": false,
                "required_status_checks": [
                    { "context": spec.required_check, "integration_id": actions_id }
                ],
            }
        }));
    }
    json!({
        "name": RULESET_NAME,
        "target": "branch",
        "enforcement": "active",
        "bypass_actors": [],
        "conditions": { "ref_name": { "include": ["~DEFAULT_BRANCH"], "exclude": [] } },
        "rules": rules,
    })
}

/// Whether `ruleset` — GitHub's JSON for one repository ruleset, as `GET
/// /repos/{owner}/{repo}/rulesets/{id}` returns it — already enforces `spec`
/// on a repository whose default branch is `default_branch`, with the
/// required check pinned to `actions_id`. The same test the adapter runs
/// before it rewrites its managed ruleset, so a client that converges on it
/// leaves a ruleset alone exactly when the bridge would.
pub fn ruleset_satisfies(
    ruleset: &Value,
    default_branch: Option<&str>,
    actions_id: Option<u64>,
    spec: &ProtectionSpec,
) -> Result<bool> {
    let rs: RulesetJson = serde_json::from_value(ruleset.clone())
        .map_err(|e| ForgeError::Protocol(format!("ruleset: {e}")))?;
    let observed = protection_of(&rs, default_branch, actions_id);
    Ok(satisfies(&observed, spec) && rules_match(&rs, spec))
}

fn check_variable_name(var: &str) -> Result<()> {
    if var.is_empty()
        || !var
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        return Err(ForgeError::Config(format!(
            "variable name `{var}` must be [A-Z0-9_]"
        )));
    }
    Ok(())
}

/// Whether the ruleset's pull-request parameters and status-check rule are
/// exactly what `spec` asks for — no stricter either: a leftover code-owner
/// requirement locks a solo owner out, and a leftover status check is the
/// old guard's (L4).
fn rules_match(rs: &RulesetJson, spec: &ProtectionSpec) -> bool {
    let has_status = rs.rules.iter().any(|r| r.kind == "required_status_checks");
    let review = spec.require_code_owner_review;
    let approvals = spec.approvals_needed();
    let pr_ok = !spec.require_pull_request
        || rs.rules.iter().any(|r| {
            let param = |k: &str| r.parameters.as_ref().and_then(|p| p.get(k)).cloned();
            let flag = |k: &str| param(k).and_then(|v| v.as_bool()).unwrap_or(false);
            r.kind == "pull_request"
                && param("required_approving_review_count")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(0)
                    == u64::from(approvals)
                && flag("require_code_owner_review") == review
                && flag("dismiss_stale_reviews_on_push") == (approvals > 0)
                && flag("require_last_push_approval") == (approvals > 0)
        });
    has_status == spec.require_status_check && pr_ok
}

fn satisfies(observed: &ProtectionState, spec: &ProtectionSpec) -> bool {
    observed.present
        && observed.enforced
        && observed.covers_default_branch
        && observed.bypass_actors.is_empty()
        && (!spec.require_status_check || observed.required_checks.contains(&spec.required_check))
        && (!spec.require_pull_request || observed.requires_pull_request)
        && (!spec.block_force_push || observed.blocks_force_push)
        && (!spec.block_deletion || observed.blocks_deletion)
}

/// The next poll interval after a device-flow poll that returned no token:
/// `Some(interval)` to keep polling, `Err` to stop.
///
/// `slow_down` adds five seconds (RFC 8628 §3.5) unless GitHub names the new
/// interval itself.
pub(crate) fn next_poll(interval: u64, poll: &TokenPollJson) -> Result<Option<u64>> {
    match poll.error.as_deref() {
        Some("authorization_pending") => Ok(Some(interval)),
        Some("slow_down") => Ok(Some(
            poll.interval.unwrap_or(interval + 5).max(interval + 5),
        )),
        Some("expired_token") => Err(ForgeError::LinkFailed(
            "the device code expired before the member approved; start again".into(),
        )),
        Some("access_denied") => Err(ForgeError::LinkFailed(
            "the member declined the authorisation".into(),
        )),
        Some(other) => Err(ForgeError::LinkFailed(format!(
            "{other}: {}",
            poll.error_description.as_deref().unwrap_or("")
        ))),
        None => Err(ForgeError::Protocol(
            "token response has neither a token nor an error".into(),
        )),
    }
}

fn decode_content(c: &ContentJson) -> Result<Vec<u8>> {
    match c.encoding.as_deref() {
        Some("base64") => {
            let compact: String = c
                .content
                .as_deref()
                .unwrap_or("")
                .chars()
                .filter(|ch| !ch.is_whitespace())
                .collect();
            STANDARD
                .decode(compact)
                .map_err(|e| ForgeError::Protocol(format!("file content: {e}")))
        }
        // Over 1 MB GitHub returns `encoding: "none"` and no content. Nothing
        // the bootstrap writes is that large, so a file that is must have
        // been put there by someone else: refuse rather than overwrite what
        // we cannot see.
        Some("none") => Err(ForgeError::Rejected {
            status: 409,
            message: "the existing file is too large for GitHub to return inline (over 1 MB); \
                      it was not written by the bootstrap — remove or rename it"
                .into(),
        }),
        other => Err(ForgeError::Protocol(format!(
            "file content in unknown encoding {other:?}"
        ))),
    }
}

fn role_from_name(name: &str) -> Option<ForgeRole> {
    Some(match name {
        "admin" => ForgeRole::Admin,
        "maintain" => ForgeRole::Maintain,
        "write" | "push" => ForgeRole::Write,
        "triage" => ForgeRole::Triage,
        "read" | "pull" => ForgeRole::Read,
        _ => return None,
    })
}

fn put_permission(role: ForgeRole) -> &'static str {
    match role {
        ForgeRole::Admin => "admin",
        ForgeRole::Maintain => "maintain",
        ForgeRole::Write => "push",
        ForgeRole::Triage => "triage",
        _ => "pull",
    }
}

fn invitation_permission(role: ForgeRole) -> &'static str {
    match role {
        ForgeRole::Admin => "admin",
        ForgeRole::Maintain => "maintain",
        ForgeRole::Write => "write",
        ForgeRole::Triage => "triage",
        _ => "read",
    }
}

// ── wire shapes ──────────────────────────────────────────────────────────

#[derive(Deserialize)]
struct RepoJson {
    id: u64,
    full_name: String,
    #[serde(default)]
    visibility: Option<String>,
    #[serde(default)]
    private: bool,
    #[serde(default)]
    archived: bool,
    #[serde(default)]
    default_branch: Option<String>,
}

#[derive(Deserialize)]
struct UserJson {
    id: u64,
    login: String,
}

/// `GET /repos/{owner}/{repo}/collaborators/{username}/permission`: the
/// account's effective permission, whatever it comes from.
#[derive(Deserialize)]
struct PermissionJson {
    #[serde(default)]
    permission: String,
    #[serde(default)]
    role_name: Option<String>,
}

/// An organisation or team membership.
#[derive(Deserialize)]
struct MembershipJson {
    #[serde(default)]
    state: String,
    #[serde(default)]
    role: String,
}

#[derive(Deserialize)]
struct TeamJson {
    name: String,
    slug: String,
}

#[derive(Deserialize)]
struct CollaboratorJson {
    id: u64,
    login: String,
    #[serde(default)]
    role_name: Option<String>,
    #[serde(default)]
    permissions: Option<PermsJson>,
}

impl CollaboratorJson {
    /// `role_name`, or — for a custom role — the highest base permission.
    fn role(&self) -> ForgeRole {
        if let Some(role) = self.role_name.as_deref().and_then(role_from_name) {
            return role;
        }
        let p = self.permissions.as_ref();
        let has = |f: fn(&PermsJson) -> bool| p.is_some_and(f);
        if has(|p| p.admin) {
            ForgeRole::Admin
        } else if has(|p| p.maintain) {
            ForgeRole::Maintain
        } else if has(|p| p.push) {
            ForgeRole::Write
        } else if has(|p| p.triage) {
            ForgeRole::Triage
        } else {
            ForgeRole::Read
        }
    }
}

#[derive(Deserialize, Default)]
#[serde(default)]
struct PermsJson {
    admin: bool,
    maintain: bool,
    push: bool,
    triage: bool,
}

#[derive(Deserialize)]
struct InvitationJson {
    id: u64,
    #[serde(default)]
    invitee: Option<UserJson>,
    permissions: String,
}

#[derive(Deserialize)]
struct RulesetSummary {
    id: u64,
    name: String,
}

#[derive(Deserialize)]
struct RulesetJson {
    id: u64,
    #[serde(default)]
    target: Option<String>,
    enforcement: String,
    /// Absent when the caller may not edit the ruleset — which is exactly
    /// when it must not be read as "none".
    #[serde(default)]
    bypass_actors: Option<Vec<BypassJson>>,
    #[serde(default)]
    current_user_can_bypass: Option<String>,
    #[serde(default)]
    conditions: Option<Value>,
    #[serde(default)]
    rules: Vec<RuleJson>,
}

#[derive(Deserialize)]
struct BypassJson {
    #[serde(default)]
    actor_id: Option<u64>,
    actor_type: String,
    #[serde(default)]
    bypass_mode: Option<String>,
}

#[derive(Deserialize)]
struct RuleJson {
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    parameters: Option<Value>,
}

#[derive(Deserialize)]
struct InstallationJson {
    id: u64,
    account: AccountJson,
    #[serde(default)]
    permissions: BTreeMap<String, String>,
    #[serde(default)]
    events: Vec<String>,
    #[serde(default)]
    suspended_at: Option<String>,
}

/// What an installation lacks of what the App asks for: permissions as
/// `name:level`, subscriptions as `event:<name>`.
fn installation_missing(inst: &InstallationJson) -> Vec<String> {
    let mut missing = missing_permissions(&inst.permissions);
    missing.extend(
        crate::manifest::CHECK_EVENTS
            .iter()
            .filter(|e| !inst.events.iter().any(|x| x == *e))
            .map(|e| format!("event:{e}")),
    );
    missing
}

#[derive(Deserialize)]
struct AccountJson {
    id: u64,
    login: String,
    #[serde(rename = "type")]
    kind: String,
}

#[derive(Deserialize)]
struct ContentJson {
    sha: String,
    #[serde(rename = "type")]
    kind: String,
    #[serde(default)]
    content: Option<String>,
    #[serde(default)]
    encoding: Option<String>,
}

#[derive(Deserialize)]
struct DeviceCodeJson {
    device_code: Option<String>,
    user_code: Option<String>,
    verification_uri: Option<String>,
    expires_in: Option<u64>,
    interval: Option<u64>,
    error: Option<String>,
    error_description: Option<String>,
}

#[derive(Deserialize, Default)]
pub(crate) struct TokenPollJson {
    pub(crate) access_token: Option<String>,
    pub(crate) error: Option<String>,
    pub(crate) error_description: Option<String>,
    pub(crate) interval: Option<u64>,
}

impl std::fmt::Debug for TokenPollJson {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TokenPollJson")
            .field(
                "access_token",
                &self.access_token.as_ref().map(|_| "<redacted>"),
            )
            .field("error", &self.error)
            .field("interval", &self.interval)
            .finish()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pr_rule(body: &Value) -> Value {
        body["rules"]
            .as_array()
            .unwrap()
            .iter()
            .find(|r| r["type"] == "pull_request")
            .cloned()
            .expect("a pull_request rule")
    }

    /// `required_approvals` asks GitHub for that many approvals, dismissed by
    /// a later push and not the last pusher's own — without turning on code-
    /// owner review — and a ruleset that asks for fewer does not satisfy it.
    #[test]
    fn required_approvals_reach_the_ruleset_and_its_comparison() {
        let spec = ProtectionSpec::standard("Verify commit trust").with_required_approvals(2);
        let body = ruleset_body(&spec, Some(15368));
        let p = &pr_rule(&body)["parameters"];
        assert_eq!(p["required_approving_review_count"], 2);
        assert_eq!(p["dismiss_stale_reviews_on_push"], true);
        assert_eq!(p["require_last_push_approval"], true);
        assert_eq!(p["require_code_owner_review"], false);

        let as_read = |mut b: Value| -> RulesetJson {
            b["id"] = json!(1);
            serde_json::from_value(b).unwrap()
        };
        assert!(rules_match(&as_read(body.clone()), &spec));
        let fewer = ruleset_body(
            &ProtectionSpec::standard("Verify commit trust"),
            Some(15368),
        );
        assert!(
            !rules_match(&as_read(fewer), &spec),
            "a ruleset without the approvals is rewritten"
        );

        // Owner review needs one at least; a larger community count wins.
        let both = ProtectionSpec::standard("c")
            .with_code_owner_review()
            .with_required_approvals(3);
        assert_eq!(
            pr_rule(&ruleset_body(&both, None))["parameters"]["required_approving_review_count"],
            3
        );
        let owner_only = ProtectionSpec::standard("c").with_code_owner_review();
        assert_eq!(owner_only.approvals_needed(), 1);
    }

    /// The observed count is read back for the drift comparison — but only
    /// when approvals are dismissed by a later push and not the pusher's own,
    /// the shape the bridge writes; otherwise an approval can outlive what it
    /// approved, and it counts as none.
    #[test]
    fn observed_approvals_count_only_in_the_shape_the_bridge_writes() {
        let spec = ProtectionSpec::standard("c").with_required_approvals(2);
        let mut body = ruleset_body(&spec, Some(15368));
        body["id"] = json!(1);
        let rs: RulesetJson = serde_json::from_value(body.clone()).unwrap();
        assert_eq!(
            protection_of(&rs, Some("main"), Some(15368)).required_approvals,
            2
        );

        let rules = body["rules"].as_array_mut().unwrap();
        for r in rules.iter_mut().filter(|r| r["type"] == "pull_request") {
            r["parameters"]["dismiss_stale_reviews_on_push"] = json!(false);
        }
        let rs: RulesetJson = serde_json::from_value(body).unwrap();
        assert_eq!(
            protection_of(&rs, Some("main"), Some(15368)).required_approvals,
            0
        );
    }

    fn poll(error: &str, interval: Option<u64>) -> TokenPollJson {
        TokenPollJson {
            error: Some(error.into()),
            interval,
            ..TokenPollJson::default()
        }
    }

    #[test]
    fn device_polling_backs_off_on_slow_down() {
        assert_eq!(
            next_poll(5, &poll("authorization_pending", None)).unwrap(),
            Some(5)
        );
        assert_eq!(next_poll(5, &poll("slow_down", None)).unwrap(), Some(10));
        assert_eq!(
            next_poll(5, &poll("slow_down", Some(15))).unwrap(),
            Some(15)
        );
        // A smaller server-named interval never speeds us up past +5.
        assert_eq!(next_poll(5, &poll("slow_down", Some(1))).unwrap(), Some(10));
        assert!(matches!(
            next_poll(5, &poll("expired_token", None)),
            Err(ForgeError::LinkFailed(_))
        ));
        assert!(matches!(
            next_poll(5, &poll("access_denied", None)),
            Err(ForgeError::LinkFailed(_))
        ));
    }

    #[test]
    fn roles_map_both_ways() {
        for role in [
            ForgeRole::Read,
            ForgeRole::Triage,
            ForgeRole::Write,
            ForgeRole::Maintain,
            ForgeRole::Admin,
        ] {
            assert_eq!(role_from_name(invitation_permission(role)), Some(role));
            assert_eq!(role_from_name(put_permission(role)), Some(role));
        }
        let custom = CollaboratorJson {
            id: 1,
            login: "x".into(),
            role_name: Some("security-reviewer".into()),
            permissions: Some(PermsJson {
                triage: true,
                ..PermsJson::default()
            }),
        };
        assert_eq!(custom.role(), ForgeRole::Triage);
    }
}
