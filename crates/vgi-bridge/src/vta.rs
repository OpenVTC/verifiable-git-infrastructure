//! VTA mode: the bridge works off the VTC's VTA (design §5.7, decided
//! 2026-09-25).
//!
//! The bridge's identity and secrets live in **its own trust context** of the
//! VTC's VTA, and this host holds only an ephemeral, context-scoped VTA
//! credential (a `did:key`) that can be revoked and re-issued:
//!
//! - the bridge's DID (a `did:webvh` the VTA minted into the context) and its
//!   keys — Ed25519 for Trust Task proofs, job results and Dependabot
//!   re-signs, X25519 for TSP and DIDComm — are fetched into memory at start-up
//!   ([`Session::load_identity`]) and never written to disk or logs. Which
//!   keys it holds is what its current DID document lists, through every
//!   step of a rotation ([`refresh_keys`]). They are the
//!   bridge's own keys: nothing the bridge signs claims the VTC's authority;
//! - the GitHub App's credentials, webhook secrets and Forgejo tokens, and the
//!   bridge's own state (namespaces, managed repositories, pins, the
//!   provenance ledger), are records in the context's `vta/app-state`
//!   ([`VtaAppState`], [`crate::appstate`]). The local store is a cache.
//!
//! Recovery after a lost host is therefore: issue a new context credential,
//! start the bridge on an empty data directory. The DID does not change.
//!
//! **What the credential can reach.** Exporting a key's secret is gated on
//! the VTA's `key-export` capability, which only the `admin` role derives, so
//! the credential is an admin **scoped to the bridge's context**: it can read
//! and use that context's keys and app-state (and administer that context),
//! but every key, sign and app-state operation checks the key's or record's
//! own context, so it reaches no other context — the VTC's included — and no
//! unscoped key. `vgi-bridge vta setup` checks that it sees no other context.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use anyhow::{Context, Result, anyhow, bail};
use async_trait::async_trait;
use serde_json::{Value, json};
use vta_sdk::client::VtaClient;
use vta_sdk::credentials::CredentialBundle;
use vta_sdk::did_secrets::DidSecretsBundle;
use vta_sdk::error::VtaError;
use vta_sdk::protocols::app_state::{
    AppStateGetResponse, AppStateListResponse, AppStatePutResponse,
};
use zeroize::{Zeroize, Zeroizing};

use crate::appstate::{
    AppState, Listing, ListingMode, NAMESPACE, PutError, REQUEST_TIMEOUT, Record,
};
use crate::config::VtaConfig;
use crate::identity::BridgeIdentity;
use crate::seal::MasterKey;

/// Read the credential bundle from the file or environment variable the
/// config names. The caller clears the variable (only `main`, while it is
/// single-threaded, may).
pub fn load_credential(cfg: &VtaConfig) -> Result<CredentialBundle> {
    let text = if let Some(path) = &cfg.credential_file {
        crate::seal::check_owner_only(path)?;
        Zeroizing::new(
            std::fs::read_to_string(path)
                .with_context(|| format!("reading the VTA credential {}", path.display()))?,
        )
    } else if let Some(var) = &cfg.credential_env {
        Zeroizing::new(std::env::var(var).with_context(|| {
            format!("the VTA credential variable `{var}` is not set (or not UTF-8)")
        })?)
    } else {
        bail!("`[vta]` names no credential (`credential_file` or `credential_env`)");
    };
    parse_credential(&text)
}

/// A credential bundle: its JSON, or the JSON base64-encoded.
pub fn parse_credential(text: &str) -> Result<CredentialBundle> {
    use base64::Engine as _;
    let t = text.trim();
    if t.starts_with("-----BEGIN") {
        bail!(
            "this is a sealed bundle: open it first (`pnm bootstrap open --bundle <file> \
             --expect-digest <digest> --out <credential.json>`) and point the bridge at the \
             credential JSON"
        );
    }
    let json = if t.starts_with('{') {
        Zeroizing::new(t.to_string())
    } else {
        let bytes = Zeroizing::new(
            base64::engine::general_purpose::STANDARD
                .decode(t)
                .or_else(|_| base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(t))
                .context("the VTA credential is neither JSON nor base64")?,
        );
        Zeroizing::new(
            String::from_utf8(bytes.to_vec()).context("the VTA credential is not UTF-8")?,
        )
    };
    let bundle: CredentialBundle =
        serde_json::from_str(&json).context("parsing the VTA credential bundle")?;
    if !bundle.did.starts_with("did:key:") {
        bail!(
            "the VTA credential's `did` must be a did:key, got `{}`",
            bundle.did
        );
    }
    Ok(bundle)
}

/// Whether credentials may travel to `url`: https, or cleartext to loopback
/// only (parsed, not prefix-matched).
fn url_is_secure(url: &str) -> bool {
    match url::Url::parse(url) {
        Ok(u) if u.scheme() == "https" => true,
        Ok(u) if u.scheme() == "http" => matches!(
            u.host(),
            Some(url::Host::Domain("localhost"))
                | Some(url::Host::Ipv4(std::net::Ipv4Addr::LOCALHOST))
                | Some(url::Host::Ipv6(std::net::Ipv6Addr::LOCALHOST))
        ),
        _ => false,
    }
}

/// An authenticated session with the VTA, in the bridge's context.
///
/// Clones share one connection, and [`Session::reconnect`] replaces it for
/// every clone (the key refresh, the app-state mirror): each request takes
/// the current client ([`Session::client`]), so none holds on to a dead one.
#[derive(Clone)]
pub struct Session {
    client: Arc<std::sync::RwLock<VtaClient>>,
    context: String,
    /// How to connect again; `None` for a session over a client handed in
    /// ([`Session::from_client`]), which cannot.
    redial: Option<Arc<Redial>>,
}

/// What a [`Session`] needs to connect again, and when it next may.
///
/// The credential stays in memory for as long as the session can reconnect.
/// That adds no exposure: the live client holds the same private key to
/// authenticate with, for as long as the bridge runs. It is wiped on drop.
struct Redial {
    cfg: VtaConfig,
    cred: CredentialBundle,
    /// One reconnect at a time, across clones.
    one: tokio::sync::Mutex<()>,
    /// The old connection is shut down and no new one is up yet: the next
    /// check must reconnect whatever the breaker says.
    down: std::sync::atomic::AtomicBool,
    /// When the next reconnect may start, and the wait after that one.
    backoff: std::sync::Mutex<(tokio::time::Instant, Duration)>,
}

impl Drop for Redial {
    fn drop(&mut self) {
        zeroize::Zeroize::zeroize(&mut self.cred.private_key_multibase);
    }
}

/// The first wait between reconnects that did not bring replies back, and
/// the most it doubles to.
const REDIAL_MIN: Duration = Duration::from_secs(60);
const REDIAL_MAX: Duration = Duration::from_secs(30 * 60);

impl std::fmt::Debug for Session {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Session")
            .field("context", &self.context)
            .finish_non_exhaustive()
    }
}

impl Session {
    /// A session over an already-authenticated client (tests drive a
    /// loopback one).
    pub fn from_client(client: VtaClient, context: impl Into<String>) -> Self {
        Session {
            client: Arc::new(std::sync::RwLock::new(client)),
            context: context.into(),
            redial: None,
        }
    }

    /// Authenticate once, through `vta.mediator_did` (the bridge's mediator
    /// by default): over TSP when the VTA's DID document advertises it (a
    /// DIDComm session holds the mediator socket, and Trust Tasks go over a
    /// TSP leg — vta-sdk's own shape for this), else over DIDComm. Never
    /// REST: the VTA releases the bridge's keys only over a channel
    /// confidential end to end, and TSP and DIDComm both are.
    ///
    /// A TSP leg that cannot be established (and only that) falls back to
    /// DIDComm, loudly (vta-sdk's `Auto` policy): the fallback is to an
    /// equally end-to-end channel, and a bridge that cannot fetch its keys
    /// cannot run at all.
    pub async fn connect(cfg: &VtaConfig, cred: &CredentialBundle) -> Result<Self> {
        let client = Self::connect_client(cfg, cred).await?;
        Ok(Session::from_client(client, cfg.context.clone()).with_redial(cfg, cred))
    }

    /// This session, able to [`reconnect`](Session::reconnect) with `cfg` and
    /// `cred`.
    fn with_redial(mut self, cfg: &VtaConfig, cred: &CredentialBundle) -> Self {
        self.redial = Some(Arc::new(Redial {
            cfg: cfg.clone(),
            cred: cred.clone(),
            one: tokio::sync::Mutex::new(()),
            down: std::sync::atomic::AtomicBool::new(false),
            backoff: std::sync::Mutex::new((tokio::time::Instant::now(), REDIAL_MIN)),
        }));
        self
    }

    /// [`Session::connect`]'s connection, without the session around it.
    async fn connect_client(cfg: &VtaConfig, cred: &CredentialBundle) -> Result<VtaClient> {
        let mediator = cfg
            .mediator_did
            .as_deref()
            .context("`vta.mediator_did` is not set (the config fills it from `mediator_did`)")?;
        let url = cfg
            .url
            .as_ref()
            .map(|u| u.as_str().trim_end_matches('/').to_string())
            .or_else(|| cred.vta_url.clone())
            .unwrap_or_default();
        if !url.is_empty() && !url_is_secure(&url) {
            bail!("the VTA URL must be https (cleartext only to loopback), got `{url}`");
        }
        if let Some(tsp_mediator) = vta_tsp_mediator(&cred.vta_did).await {
            match VtaClient::connect_didcomm_with_tsp(
                &cred.did,
                &cred.private_key_multibase,
                &cred.vta_did,
                mediator,
                &tsp_mediator,
                (!url.is_empty()).then(|| url.clone()),
            )
            .await
            {
                Ok(client) => {
                    tracing::info!(tsp_mediator = %tsp_mediator, "reached the VTA over TSP");
                    return Ok(client);
                }
                // Only the TSP leg's failure is retried over DIDComm: a
                // DIDComm or authentication failure would fail the same way
                // again, and is reported as itself.
                Err(e @ vta_sdk::error::VtaError::TspTransport(_)) => {
                    tracing::warn!(tsp_mediator = %tsp_mediator, "TSP connect failed: {e}; using DIDComm")
                }
                Err(e) => {
                    return Err(anyhow!("authenticating to the VTA as `{}`: {e}", cred.did));
                }
            }
        }
        let connected = VtaClient::connect_auto(vta_sdk::client::AutoConnect {
            vta_url: &url,
            vta_did: &cred.vta_did,
            credential_did: &cred.did,
            private_key_multibase: &cred.private_key_multibase,
            mediator_did: Some(mediator),
        })
        .await
        .map_err(|e| anyhow!("authenticating to the VTA as `{}`: {e}", cred.did))?;
        Ok(connected.client)
    }

    /// [`Session::connect`], retried with capped backoff for up to
    /// `cfg.start_timeout_secs` — the bridge cannot start without its keys,
    /// and a VTA restarting alongside it should not fail the start. A refusal
    /// (the credential revoked or wrong) is not retried.
    pub async fn connect_retrying(cfg: &VtaConfig, cred: &CredentialBundle) -> Result<Self> {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(cfg.start_timeout_secs);
        let mut backoff = Duration::from_secs(1);
        loop {
            match Session::connect(cfg, cred).await {
                Ok(s) => return Ok(s),
                Err(e) if is_refusal(&e) => return Err(e),
                Err(e) if tokio::time::Instant::now() + backoff > deadline => {
                    return Err(e.context("the VTA did not answer in time"));
                }
                Err(e) => {
                    tracing::warn!(error = %e, "the VTA is not reachable yet; retrying in {backoff:?}");
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(Duration::from_secs(30));
                }
            }
        }
    }

    /// The context id.
    pub fn context(&self) -> &str {
        &self.context
    }

    /// The current client. Take it per request: a [`Session::reconnect`]
    /// replaces it.
    pub fn client(&self) -> VtaClient {
        self.client
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone()
    }

    /// Close the session (a mediator session holds a mediator slot).
    pub async fn shutdown(&self) {
        self.client().shutdown().await;
    }

    /// Whether this session must reconnect: replies from the VTA have stopped
    /// reaching it (vta-sdk's breaker is open — every request since has
    /// failed at once, and nothing more is queued for an inbox that is not
    /// being collected), or a reconnect shut the old connection down and did
    /// not bring a new one up. Requests cannot recover either; only a new
    /// connection can.
    pub fn needs_reconnect(&self) -> bool {
        self.redial
            .as_ref()
            .is_some_and(|r| r.down.load(std::sync::atomic::Ordering::Acquire))
            || self.client().receive_health().replies_not_arriving()
    }

    /// Whether a reconnect may start now: the first at once, then each after
    /// a wait that doubles from [`REDIAL_MIN`] to [`REDIAL_MAX`] until replies
    /// come back ([`Session::replies_arriving`] resets it). Always `false`
    /// for a session that cannot reconnect.
    pub fn reconnect_due(&self) -> bool {
        self.reconnect_due_at(tokio::time::Instant::now())
    }

    /// [`Session::reconnect_due`] at `now`.
    fn reconnect_due_at(&self, now: tokio::time::Instant) -> bool {
        self.redial.as_ref().is_some_and(|r| {
            now >= r
                .backoff
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner)
                .0
        })
    }

    /// Replies are arriving again: the next reconnect, if one is ever needed,
    /// may start at once.
    pub fn replies_arriving(&self) {
        if let Some(r) = &self.redial {
            *r.backoff
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner) =
                (tokio::time::Instant::now(), REDIAL_MIN);
        }
    }

    /// Replace the connection with a new one, for every clone. The old one is
    /// shut down **first**: the mediator holds one websocket per DID, and a
    /// new session beside the old would duel it for the slot. If the new one
    /// then fails, the session stays down ([`Session::needs_reconnect`]) and
    /// the next due check tries again.
    pub async fn reconnect(&self) -> Result<()> {
        let redial = self
            .redial
            .as_ref()
            .context("this VTA session was handed a client and cannot reconnect")?;
        let _one = redial.one.lock().await;
        {
            let mut b = redial
                .backoff
                .lock()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            let wait = b.1;
            *b = (
                tokio::time::Instant::now() + wait,
                (wait * 2).min(REDIAL_MAX),
            );
        }
        if !redial.down.load(std::sync::atomic::Ordering::Acquire) {
            self.client().shutdown().await;
            redial
                .down
                .store(true, std::sync::atomic::Ordering::Release);
        }
        let fresh = Self::connect_client(&redial.cfg, &redial.cred).await?;
        *self
            .client
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = fresh;
        redial
            .down
            .store(false, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    /// The bridge's identity: its context's DID, and the keys of it the
    /// bridge holds — every signing (`assertionMethod`) and key-agreement
    /// key the DID's **current document** lists, with its private half from
    /// the VTA or, for a key the VTA no longer releases but the document
    /// still lists (a rotation's overlap), from `held`. A key the document
    /// does not list is not held, whatever the VTA exports; a key it stops
    /// listing is dropped. Which listed key signs is `policy`'s
    /// ([`SigningPolicy`]); the returned policy has this listing recorded.
    /// Fetched in one call and held in memory only. `want`: the DID the
    /// config names, which the context's must be.
    pub async fn load_identity(
        &self,
        want: Option<&str>,
        docs: &dyn DidDocuments,
        held: Option<&BridgeIdentity>,
        policy: &SigningPolicy,
    ) -> Result<(BridgeIdentity, SigningPolicy)> {
        let mut bundle = self
            .client()
            .fetch_did_secrets_bundle(&self.context)
            .await
            .map_err(|e| explain(e, &self.context, "fetching the bridge's keys"))?;
        let out = async {
            check_did(&bundle.did, want)?;
            let created = key_ages(self, &bundle.did).await?;
            let doc = docs.current(&bundle.did).await?;
            reconcile(&bundle, held, &doc, &created, policy)
        }
        .await;
        wipe(&mut bundle);
        out
    }

    /// The key the bridge seals its secrets with before they go to
    /// app-state: derived (HKDF-SHA256) from a dedicated key in the context,
    /// labelled [`SEAL_KEY_LABEL`], which only an admin of the context can
    /// export. Created on first use when `create`. Derived keys are in the
    /// VTA's backups and recoverable from its mnemonic, so a restored VTA
    /// still opens them.
    pub async fn sealing_key(&self, create: bool) -> Result<MasterKey> {
        let listed = active_keys(&self.client(), &self.context).await?;
        // With its owner: under `keys/_shared/0.2` a bare key name means the
        // caller's own namespace, and the sealing key may live in another's
        // (`vta setup` run with an operator's credential, say). The listing
        // names the owner; the export must name it too, or the VTA looks in
        // the wrong namespace and finds nothing.
        let labelled: Vec<(String, Option<String>)> = listed
            .iter()
            .filter(|k| {
                k.label.as_deref() == Some(SEAL_KEY_LABEL)
                    && k.context_id.as_deref() == Some(self.context.as_str())
            })
            .map(|k| (k.key_id.clone(), k.owner.clone()))
            .collect();
        // Exactly one: a second key under the label could be someone else's,
        // and which one sealed a secret must never be a guess.
        if labelled.len() > 1 {
            bail!(
                "the context `{}` has {} active keys labelled `{SEAL_KEY_LABEL}` ({}): the bridge \
                 seals its secrets under exactly one. Revoke the ones you did not create with \
                 `vta setup`, or recreate the context",
                self.context,
                labelled.len(),
                labelled
                    .iter()
                    .map(|(id, _)| id.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            );
        }
        let found = labelled.into_iter().next();
        let (key_id, owner) = match found {
            Some(found) => found,
            None if create => {
                let mut req =
                    vta_sdk::client::CreateKeyRequest::new(vta_sdk::keys::KeyType::Ed25519);
                req.label = Some(SEAL_KEY_LABEL.into());
                req.context_id = Some(self.context.clone());
                let created =
                    self.client().create_key(req).await.map_err(|e| {
                        explain(e, &self.context, "creating the bridge's sealing key")
                    })?;
                tracing::info!(key = %created.key_id, "created the key the bridge seals its secrets in the VTA with");
                // Created by this credential, so in its own namespace.
                (created.key_id, None)
            }
            None => bail!(
                "the context `{}` has no sealing key (`{SEAL_KEY_LABEL}`) yet: run `vgi-bridge vta setup`",
                self.context
            ),
        };
        let mut secret = self
            .client()
            .get_key_secret(match owner.as_deref() {
                Some(owner) => vta_sdk::keys::KeyRef::owned_by(owner, &key_id),
                None => vta_sdk::keys::KeyRef::own(&key_id),
            })
            .await
            .map_err(|e| explain(e, &self.context, "fetching the bridge's sealing key"))?;
        let seed = Zeroizing::new(
            vta_sdk::did_key::decode_private_key_multibase(&secret.private_key_multibase)
                .map_err(|e| anyhow!("the sealing key does not decode: {e}"))?,
        );
        secret.private_key_multibase.zeroize();
        derive_seal(&seed)
    }

    /// The contexts this credential can see (setup's isolation check).
    pub async fn visible_contexts(&self) -> Result<Vec<String>> {
        let list = self
            .client()
            .list_contexts()
            .await
            .map_err(|e| anyhow!("listing contexts: {e}"))?;
        Ok(list.contexts.into_iter().map(|c| c.id).collect())
    }

    /// The context's DID, as the VTA records it.
    pub async fn context_did(&self) -> Result<Option<String>> {
        let ctx = self
            .client()
            .get_context(&self.context)
            .await
            .map_err(|e| explain(e, &self.context, "reading the context"))?;
        Ok(ctx.did)
    }
}

/// Where the bridge reads its own DID document: as published **now**,
/// never a cached copy — the document decides which keys the bridge holds.
#[async_trait]
pub trait DidDocuments: Send + Sync {
    /// `did`'s current document.
    async fn current(&self, did: &str) -> Result<Value>;
}

/// The production [`DidDocuments`]: the DID resolver, with the DID evicted
/// from its cache before every read.
pub struct Resolver(Arc<affinidi_tdk::did_resolver::DIDCacheClient>);

impl Resolver {
    /// A resolver of its own.
    pub async fn new() -> Result<Self> {
        use affinidi_tdk::did_resolver::DIDCacheClient;
        use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;
        Ok(Resolver(Arc::new(
            DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
                .await
                .context("building the DID resolver")?,
        )))
    }
}

#[async_trait]
impl DidDocuments for Resolver {
    async fn current(&self, did: &str) -> Result<Value> {
        let _ = self.0.remove(did).await;
        let r = self
            .0
            .resolve(did)
            .await
            .map_err(|e| anyhow!("resolving the bridge's DID `{did}`: {e}"))?;
        Ok(serde_json::to_value(&r.doc)?)
    }
}

/// Check the VTA again and put the result in service
/// ([`crate::Bridge::replace_identity`]): keys the document now lists are
/// taken up, keys it stopped listing are dropped, and the signing key moves
/// on when [`SigningPolicy`] says so. `Ok(true)` if the keys in service
/// changed.
pub async fn refresh_once(
    bridge: &crate::Bridge,
    session: &Session,
    cfg: &VtaConfig,
    docs: &dyn DidDocuments,
) -> Result<bool> {
    refresh_once_at(bridge, session, cfg, docs, crate::bridge::now()).await
}

/// [`refresh_once`] as of `now` (Unix seconds).
pub(crate) async fn refresh_once_at(
    bridge: &crate::Bridge,
    session: &Session,
    cfg: &VtaConfig,
    docs: &dyn DidDocuments,
    now: i64,
) -> Result<bool> {
    let held = bridge.identity();
    let policy = SigningPolicy::load(bridge.store(), cfg, now)?;
    let (fresh, policy) = session
        .load_identity(cfg.did.as_deref(), docs, Some(&held), &policy)
        .await?;
    policy.save(bridge.store())?;
    let changed = bridge.replace_identity(fresh)?;
    if changed {
        let now = bridge.identity();
        tracing::info!(
            did = %bridge.did(),
            keys = now.messaging_secrets().len(),
            signing = %now.signing_key_id(),
            "the bridge's keys changed (a rotation); the ones its DID document lists are in service"
        );
    }
    Ok(changed)
}

/// Where the first-listed times are kept: the mirrored bookkeeping table,
/// so a restart or a new host keeps them.
pub const FIRST_LISTED_META: &str = "vta/signing-keys-first-listed";

/// Which listed signing key signs.
///
/// A verifier (the VTC) may hold a copy of the bridge's DID document for up
/// to its cache horizon, so a key newly listed there is not yet known to all
/// of them. The bridge records the first time it sees each signing key
/// listed, and keeps signing with the **oldest** listed key it may use until
/// a newer one has been listed for `vta.signing_switch_after_secs` (default
/// 24 h, the proposed verifier cache cap) — then with the newest such key. A
/// key the document stops listing is simply gone, so the next one signs at
/// once.
///
/// TODO(VTI #638): once the VTA exposes key-role states (the
/// `vta/webvh/dids/keys/*` tasks with `rotation.activatesAt`), switch at
/// `activatesAt` and drop this heuristic.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SigningPolicy {
    /// When each signing key was first seen listed (Unix seconds).
    pub first_listed: BTreeMap<String, i64>,
    /// Seconds a newer key must have been listed before it signs.
    pub switch_after: i64,
    /// Now (Unix seconds).
    pub now: i64,
}

impl SigningPolicy {
    /// With nothing recorded (setup's dry run).
    pub fn fresh(cfg: &VtaConfig, now: i64) -> Self {
        SigningPolicy {
            first_listed: BTreeMap::new(),
            switch_after: i64::try_from(cfg.signing_switch_after_secs).unwrap_or(i64::MAX),
            now,
        }
    }

    /// As recorded in `store` (mirrored from the VTA).
    pub fn load(store: &crate::store::Store, cfg: &VtaConfig, now: i64) -> Result<Self> {
        let mut p = Self::fresh(cfg, now);
        if let Some(m) = store.get(crate::store::Table::Meta, FIRST_LISTED_META)? {
            p.first_listed = m;
        }
        Ok(p)
    }

    /// Record in `store` (and so in the VTA), if it changed.
    pub fn save(&self, store: &crate::store::Store) -> Result<()> {
        let have: Option<BTreeMap<String, i64>> =
            store.get(crate::store::Table::Meta, FIRST_LISTED_META)?;
        if have.as_ref() != Some(&self.first_listed) {
            store.put(
                crate::store::Table::Meta,
                FIRST_LISTED_META,
                &self.first_listed,
            )?;
        }
        Ok(())
    }

    /// Record the signing keys listed now: new ones as first seen now,
    /// unlisted ones forgotten (if one comes back, it is new again).
    fn observe<'a>(&mut self, listed: impl Iterator<Item = &'a String>) {
        let listed: std::collections::BTreeSet<&String> = listed.collect();
        self.first_listed.retain(|k, _| listed.contains(k));
        for k in listed {
            self.first_listed.entry(k.clone()).or_insert(self.now);
        }
    }

    /// Of `usable` (listed keys the bridge may sign with), the one that
    /// signs: the newest that has been listed for the horizon, else the
    /// oldest. `order` breaks ties (the VTA's creation, the key number).
    fn choose<'a, T>(
        &self,
        usable: &'a [T],
        id: impl Fn(&T) -> &str,
        order: impl Fn(&T) -> (i64, i64),
    ) -> Option<&'a T> {
        let seen = |t: &T| self.first_listed.get(id(t)).copied().unwrap_or(self.now);
        let key = |t: &&T| (seen(t), order(t));
        usable
            .iter()
            .filter(|t| seen(t).saturating_add(self.switch_after) <= self.now)
            .max_by_key(key)
            .or_else(|| usable.iter().min_by_key(key))
    }

    /// Whether a listed key newer than `current` has now been listed for
    /// the horizon: the signing key should move on, though nothing else
    /// changed.
    pub fn switch_due(&self, current: &str) -> bool {
        let Some(mine) = self.first_listed.get(current) else {
            return false;
        };
        self.first_listed.iter().any(|(k, t)| {
            k != current && t > mine && t.saturating_add(self.switch_after) <= self.now
        })
    }
}

/// Every active key record in `context`, across pages. `keys/list` caps a
/// page at 100 (`KEYS_LIST_MAX_LIMIT`), and vta-sdk refuses a larger `limit`
/// before sending, so the SDK's own pager reads it: at that size, to an
/// absent `nextCursor`, and never returning a partial list.
async fn active_keys(client: &VtaClient, context: &str) -> Result<Vec<vta_sdk::keys::KeyRecord>> {
    client
        .list_all_keys(Some("active"), Some(context))
        .await
        .map_err(|e| explain(e, context, "listing the context's keys"))
}

/// What a rotation changes, without exporting anything: the DID's keys as
/// the VTA lists them, and the keys its document lists.
async fn fingerprint(
    session: &Session,
    did: &str,
    docs: &dyn DidDocuments,
) -> Result<(Vec<(String, String)>, Listed)> {
    let listed = active_keys(&session.client(), &session.context).await?;
    let mut keys: Vec<(String, String)> = listed
        .into_iter()
        .filter_map(|k| Some((key_id_of(did, &k.key_id)?, k.public_key)))
        .collect();
    keys.sort();
    Ok((keys, listed_keys(did, &docs.current(did).await?)?))
}

/// Milliseconds since the Unix epoch; an instant before it counts as the epoch.
fn unix_millis(t: std::time::SystemTime) -> i64 {
    t.duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| i64::try_from(d.as_millis()).unwrap_or(i64::MAX))
}

/// When each of the DID's keys was created in the VTA (for "newest").
async fn key_ages(session: &Session, did: &str) -> Result<BTreeMap<String, i64>> {
    let listed = active_keys(&session.client(), &session.context).await?;
    Ok(listed
        .into_iter()
        .filter_map(|k| Some((key_id_of(did, &k.key_id)?, unix_millis(k.created_at))))
        .collect())
}

/// The id the DID `did` uses a VTA key record under, if the record is one of
/// its keys: the record's own id when it is under `did`, or, for a did:scid
/// identity, the did:scid id of a record the VTA names by the identity's
/// did:webvh log (VTI-KEY-161). A did:scid `?src=` on `did` is ignored: the
/// identity's keys are under the bare DID.
fn key_id_of(did: &str, record_key_id: &str) -> Option<String> {
    let did = vta_sdk::did_scid::identity(did);
    if record_key_id.starts_with(&format!("{did}#")) {
        return Some(record_key_id.to_string());
    }
    vta_sdk::did_scid::presented_reference(&did, record_key_id)
}

/// Serve until `stop`: every `cfg.key_refresh_secs`, compare the DID's keys
/// as the VTA lists them and as its current document lists them (public
/// halves only), and re-fetch the secrets ([`refresh_once`]) only when
/// either changed — so the VTA's audit log shows an export per rotation
/// step, not per minute. SIGHUP re-fetches at once. A failed check keeps
/// the keys in service and tries again at the next tick.
///
/// This is also what keeps the VTA session alive: when replies stop
/// reaching it ([`Session::needs_reconnect`]) no request can succeed again,
/// so it reconnects, with backoff, rather than send into a dead inbox every
/// tick. The bridge's health ([`crate::Bridge::vta_session_health`]) reports
/// a session that stays broken.
pub async fn refresh_keys(
    bridge: Arc<crate::Bridge>,
    session: Session,
    cfg: VtaConfig,
    docs: Arc<dyn DidDocuments>,
    mut stop: tokio::sync::watch::Receiver<bool>,
) {
    let every = Duration::from_secs(cfg.key_refresh_secs.max(30));
    let mut tick = tokio::time::interval_at(tokio::time::Instant::now() + every, every);
    #[cfg(unix)]
    let mut hup = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::hangup()).ok();
    let mut last = fingerprint(&session, bridge.did(), docs.as_ref())
        .await
        .ok();
    loop {
        #[cfg(unix)]
        let hangup = async {
            match hup.as_mut() {
                Some(h) => {
                    h.recv().await;
                }
                None => std::future::pending::<()>().await,
            }
        };
        #[cfg(not(unix))]
        let hangup = std::future::pending::<()>();
        let forced = tokio::select! {
            _ = tick.tick() => false,
            _ = hangup => {
                tracing::info!("SIGHUP: checking the VTA and the DID document for rotated keys");
                true
            }
            _ = stop.changed() => return,
        };
        if session.needs_reconnect() {
            if !session.reconnect_due() {
                continue;
            }
            tracing::warn!(
                "replies from the VTA are not reaching the bridge's session; reconnecting it"
            );
            match session.reconnect().await {
                Ok(()) => tracing::info!("reconnected to the VTA"),
                Err(e) => {
                    tracing::warn!(error = %e, "could not reconnect to the VTA; trying again later");
                    bridge.vta_session_failing(format!("reconnecting to the VTA failed: {e:#}"));
                    continue;
                }
            }
        }
        let now = match fingerprint(&session, bridge.did(), docs.as_ref()).await {
            Ok(k) => {
                session.replies_arriving();
                bridge.vta_session_ok();
                Some(k)
            }
            Err(e) => {
                tracing::warn!(error = %e, "could not check for rotated keys; the current ones stay in service");
                bridge.vta_session_failing(format!("checking for rotated keys failed: {e:#}"));
                continue;
            }
        };
        let due = SigningPolicy::load(bridge.store(), &cfg, crate::bridge::now())
            .map(|p| p.switch_due(bridge.identity().signing_key_id()))
            .unwrap_or(false);
        if !forced && !due && now == last {
            continue;
        }
        match refresh_once(&bridge, &session, &cfg, docs.as_ref()).await {
            Ok(_) => last = now,
            Err(e) => {
                tracing::warn!(error = %e, "could not take up the rotated keys; the current ones stay in service")
            }
        }
    }
}

/// The label of the context key the bridge's secrets are sealed under.
pub const SEAL_KEY_LABEL: &str = "vgi-bridge/app-state-seal";

/// The AES-256-GCM key for app-state secrets, from the sealing key's seed.
fn derive_seal(seed: &[u8; 32]) -> Result<MasterKey> {
    use aws_lc_rs::hkdf;
    let prk = hkdf::Salt::new(hkdf::HKDF_SHA256, b"vgi-bridge").extract(seed);
    let okm = prk
        .expand(&[b"app-state secrets v1"], hkdf::HKDF_SHA256)
        .map_err(|_| anyhow!("deriving the sealing key"))?;
    let mut out = Zeroizing::new([0u8; 32]);
    okm.fill(out.as_mut())
        .map_err(|_| anyhow!("deriving the sealing key"))?;
    Ok(MasterKey::from_bytes(*out))
}

/// The context's DID must be one, and the one the config names (if any).
fn check_did(did: &str, want: Option<&str>) -> Result<()> {
    if let Some(w) = want
        && w != did
    {
        bail!(
            "the VTA context's DID is `{did}`, but `vta.did` names `{w}`: point the bridge at the \
             right context, or correct `vta.did`"
        );
    }
    if !did.starts_with("did:") {
        bail!("the VTA context has no DID yet: provision one for the bridge (see BRIDGE.md)");
    }
    Ok(())
}

/// The keys a DID document lists, by verification-method id: its
/// `assertionMethod` (signing) and `keyAgreement` keys, each with its raw
/// public key.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Listed {
    signing: BTreeMap<String, Vec<u8>>,
    agreement: BTreeMap<String, Vec<u8>>,
}

/// Read [`Listed`] from `doc` (ids made absolute against `did`; references
/// and embedded methods both; `publicKeyMultibase` keys only).
pub(crate) fn listed_keys(did: &str, doc: &Value) -> Result<Listed> {
    // A relative reference is under the document's DID, which for a did:scid
    // is the bare DID, not the DID URL with `?src=` it was resolved through.
    let did = vta_sdk::did_scid::identity(did);
    let abs = |id: &str| {
        if id.starts_with('#') {
            format!("{did}{id}")
        } else {
            id.to_string()
        }
    };
    let key_of = |vm: &Value| -> Option<(String, Vec<u8>)> {
        let id = abs(vm.get("id")?.as_str()?);
        let mb = vm.get("publicKeyMultibase")?.as_str()?;
        let raw = vgi_core::decode_multikey(mb)?;
        // Multicodec-prefixed (ed25519-pub 0xed01, x25519-pub 0xec01) or bare.
        let bytes = match raw.as_slice() {
            [0xed, 0x01, rest @ ..] | [0xec, 0x01, rest @ ..] if rest.len() == 32 => rest.to_vec(),
            r if r.len() == 32 => r.to_vec(),
            _ => return None,
        };
        Some((id, bytes))
    };
    let methods: BTreeMap<String, Vec<u8>> = doc
        .get("verificationMethod")
        .and_then(Value::as_array)
        .map(|a| a.iter().filter_map(key_of).collect())
        .unwrap_or_default();
    let relation = |name: &str| -> BTreeMap<String, Vec<u8>> {
        doc.get(name)
            .and_then(Value::as_array)
            .map(|a| {
                a.iter()
                    .filter_map(|e| match e {
                        Value::String(r) => {
                            let id = abs(r);
                            methods.get(&id).map(|k| (id, k.clone()))
                        }
                        other => key_of(other),
                    })
                    .collect()
            })
            .unwrap_or_default()
    };
    Ok(Listed {
        signing: relation("assertionMethod"),
        agreement: relation("keyAgreement"),
    })
}

/// The keys to hold: of what the VTA exports now (`fetched`) and what the
/// bridge already holds (`held`), exactly those the document lists under
/// the right relationship **with the same public key**. The newest listed
/// signing key the VTA still exports signs (by its creation in the VTA,
/// then its `#key-N` number); if the VTA exports none, the bridge refuses.
fn reconcile(
    fetched: &DidSecretsBundle,
    held: Option<&BridgeIdentity>,
    doc: &Value,
    created: &BTreeMap<String, i64>,
    policy: &SigningPolicy,
) -> Result<(BridgeIdentity, SigningPolicy)> {
    use affinidi_tdk::affinidi_crypto::KeyType;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    // The identity's keys are under the bare DID, whatever `?src=` the bundle
    // names it with (VTI-KEY-160).
    let did = vta_sdk::did_scid::identity(&fetched.did);
    let did = did.as_str();
    let listed = listed_keys(did, doc)?;
    let prefix = format!("{did}#");
    let exported: Vec<Secret> = vta_sdk::did_key::secrets_from_bundle(fetched)
        .map_err(|e| anyhow!("DID secrets bundle: {e}"))?;
    let exported_ids: std::collections::BTreeSet<String> =
        exported.iter().map(|s| s.id.clone()).collect();
    let mut candidates: BTreeMap<String, Secret> = BTreeMap::new();
    if let Some(h) = held
        && vta_sdk::did_scid::same_reference(h.did(), did)
    {
        for s in h.secrets() {
            candidates.insert(s.id.clone(), s.clone());
        }
    }
    for s in exported {
        candidates.insert(s.id.clone(), s);
    }
    let keep: Vec<Secret> = candidates
        .into_values()
        .filter(|s| s.id.starts_with(&prefix))
        .filter(|s| {
            let want = match s.get_key_type() {
                KeyType::Ed25519 => listed.signing.get(&s.id),
                KeyType::X25519 => listed.agreement.get(&s.id),
                _ => None,
            };
            let ok = want.is_some_and(|p| p.as_slice() == s.get_public_bytes());
            if want.is_some() && !ok {
                tracing::warn!(key = %s.id, "the DID document lists another public key under this id; not using it");
            }
            ok
        })
        .collect();
    let number = |id: &str| {
        id.rsplit_once("#key-")
            .and_then(|(_, n)| n.parse::<i64>().ok())
            .unwrap_or(-1)
    };
    let age = |s: &Secret| {
        (
            created.get(&s.id).copied().unwrap_or(i64::MIN),
            number(&s.id),
        )
    };
    let signing_candidates: Vec<&Secret> = keep
        .iter()
        .filter(|s| s.get_key_type() == KeyType::Ed25519)
        .collect();
    // Only a key the VTA still releases signs: one it stopped releasing is
    // on its way out (retired, or withdrawn), and is kept only so what was
    // encrypted or signed under it still resolves while the document lists
    // it.
    let mut policy = policy.clone();
    policy.observe(listed.signing.keys());
    let usable: Vec<&Secret> = signing_candidates
        .iter()
        .filter(|s| exported_ids.contains(&s.id))
        .copied()
        .collect();
    let signing = policy
        .choose(&usable, |s| s.id.as_str(), |s| age(s))
        .map(|s| (*s).clone())
        .with_context(|| {
            format!(
                "the DID document of `{did}` lists no signing (assertionMethod) key the VTA still \
                 releases to the bridge: refusing to sign with a key the VTA has withdrawn"
            )
        })?;
    if !keep.iter().any(|s| s.get_key_type() == KeyType::X25519) {
        bail!(
            "the DID document of `{did}` lists no key-agreement key the bridge holds a private \
             key for; DIDComm needs one"
        );
    }
    // The bridge is addressed as the bundle names it: a did:scid keeps the
    // `?src=` a peer meeting it for the first time needs (VTI-KEY-163).
    Ok((
        BridgeIdentity::from_secrets(&fetched.did, signing, keep)?,
        policy,
    ))
}

/// Overwrite a bundle's key material.
fn wipe(bundle: &mut DidSecretsBundle) {
    for s in &mut bundle.secrets {
        s.private_key_multibase.zeroize();
    }
}

/// Whether an error is the VTA saying no (not worth retrying).
fn is_refusal(e: &anyhow::Error) -> bool {
    e.chain().any(|c| {
        c.downcast_ref::<VtaError>()
            .is_some_and(|v| matches!(v, VtaError::Auth(_) | VtaError::Forbidden(_)))
    }) || {
        let s = format!("{e:#}");
        s.contains("authentication failed") || s.contains("forbidden")
    }
}

/// A VTA error with the operator's next step.
fn explain(e: VtaError, context: &str, doing: &str) -> anyhow::Error {
    match e {
        VtaError::Forbidden(m) => anyhow!(
            "{doing}: the VTA refused ({m}). The bridge's credential must be an `admin` scoped to \
             the context `{context}` (exporting its own keys needs `key-export`, which only that \
             role carries): `pnm acl create --did <credential did:key> --role admin --contexts \
             {context}`"
        ),
        // Not only a missing context: a key named in the wrong owner's
        // namespace is "not found" too, so say what the VTA said.
        VtaError::NotFound(m) => {
            anyhow!("{doing}: the VTA found nothing under the context `{context}` ({m})")
        }
        other => anyhow!("{doing}: {other}"),
    }
}

/// The context's `vta/app-state`, as the bridge's [`AppState`].
pub struct VtaAppState {
    /// The session, not its client: a reconnect replaces the client.
    session: Session,
    context: String,
}

impl VtaAppState {
    /// Over `session`'s client and context.
    pub fn new(session: &Session) -> Self {
        VtaAppState {
            session: session.clone(),
            context: session.context.clone(),
        }
    }

    /// Every page of the change feed from 0 (`feed`), or of the snapshot.
    async fn pages(&self, feed: bool) -> Result<Listing> {
        let mut out = Listing {
            mode: if feed {
                ListingMode::Feed
            } else {
                ListingMode::Snapshot
            },
            ..Listing::default()
        };
        let mut cursor: Option<String> = None;
        loop {
            let v = bounded(async {
                if feed {
                    self.session
                        .client()
                        .app_state_changes_since(
                            &self.context,
                            NAMESPACE,
                            0,
                            None,
                            true,
                            Some(500),
                            cursor.as_deref(),
                        )
                        .await
                } else {
                    self.session
                        .client()
                        .app_state_list(
                            &self.context,
                            Some(NAMESPACE),
                            None,
                            true,
                            Some(500),
                            cursor.as_deref(),
                        )
                        .await
                }
            })
            .await
            .map_err(|e| explain(e, &self.context, "listing the bridge's app-state"))?;
            let page: AppStateListResponse =
                serde_json::from_value(v).context("decoding an app-state list")?;
            if let Some(w) = page.high_watermark {
                out.watermark = out.watermark.max(w);
            }
            for r in page.records {
                out.watermark = out.watermark.max(r.version);
                out.records.push(Record {
                    key: r.key,
                    version: r.version,
                    deleted: r.deleted,
                    value: r.value.unwrap_or(Value::Null),
                    updated_at: unix_seconds(&r.updated_at),
                });
            }
            // `vta/app-state/list/1.1`: a page with no `nextCursor` is the
            // last.
            match page.next_cursor {
                Some(c) => cursor = Some(c),
                None => return Ok(out),
            }
        }
    }

    async fn current_version(&self, key: &str) -> Option<u64> {
        self.get(key).await.ok().flatten().map(|r| r.version)
    }
}

/// An RFC 3339 time as unix seconds (`None` if it is not one).
fn unix_seconds(t: &str) -> Option<i64> {
    affinidi_time::parse_rfc3339(t)
        .ok()
        .map(affinidi_time::unix_seconds)
}

/// One app-state request, given up after [`REQUEST_TIMEOUT`] — well inside
/// the writer's lease, so a request is never still being waited on once the
/// lease it was sent under could have run out.
async fn bounded<T>(
    f: impl std::future::Future<Output = std::result::Result<T, VtaError>>,
) -> std::result::Result<T, VtaError> {
    tokio::time::timeout(REQUEST_TIMEOUT, f)
        .await
        .unwrap_or_else(|_| {
            Err(VtaError::Protocol(format!(
                "the VTA did not answer an app-state request within {}s",
                REQUEST_TIMEOUT.as_secs()
            )))
        })
}

/// A precondition failure, however the transport reported it (sdk 0.51
/// folds the trust-task error into a message).
fn is_conflict(e: &VtaError) -> bool {
    matches!(e, VtaError::Conflict(_)) || e.to_string().contains("versionConflict")
}

#[async_trait]
impl AppState for VtaAppState {
    /// The change feed from the start: every record's latest version,
    /// **tombstones included**, and the namespace counter. When the VTA has
    /// reaped tombstones older than the start (`watermarkTooOld`), the
    /// snapshot of live records instead, marked as such: only then may a
    /// record the mirror wrote and no longer finds be taken for deleted
    /// (in the feed, it is a rollback).
    async fn list(&self) -> Result<Listing> {
        match self.pages(true).await {
            Ok(l) => Ok(l),
            Err(e) if format!("{e:#}").contains("watermarkTooOld") => self.pages(false).await,
            Err(e) => Err(e),
        }
    }

    async fn get(&self, key: &str) -> Result<Option<Record>> {
        match bounded(
            self.session
                .client()
                .app_state_get(&self.context, NAMESPACE, key, false),
        )
        .await
        {
            Ok(v) => {
                let r: AppStateGetResponse =
                    serde_json::from_value(v).context("decoding an app-state record")?;
                if r.record.deleted {
                    return Ok(None);
                }
                Ok(Some(Record {
                    key: r.record.key,
                    version: r.record.version,
                    deleted: false,
                    value: r.record.value.unwrap_or(Value::Null),
                    updated_at: unix_seconds(&r.record.updated_at),
                }))
            }
            Err(VtaError::NotFound(_)) => Ok(None),
            Err(e) => Err(explain(e, &self.context, "reading the bridge's app-state")),
        }
    }

    async fn put(
        &self,
        key: &str,
        value: Value,
        expected: Option<u64>,
    ) -> std::result::Result<u64, PutError> {
        match bounded(self.session.client().app_state_put(
            &self.context,
            NAMESPACE,
            key,
            value,
            expected,
        ))
        .await
        {
            Ok(v) => {
                let r: AppStatePutResponse = serde_json::from_value(v)
                    .map_err(|e| PutError::Other(anyhow!("decoding an app-state write: {e}")))?;
                Ok(r.version)
            }
            Err(e) if is_conflict(&e) => Err(PutError::Conflict(self.current_version(key).await)),
            Err(e) => Err(PutError::Other(explain(
                e,
                &self.context,
                "writing the bridge's app-state",
            ))),
        }
    }

    async fn delete(
        &self,
        key: &str,
        expected: Option<u64>,
    ) -> std::result::Result<Option<u64>, PutError> {
        // `Some(0)` is never a valid delete precondition.
        let expected = expected.filter(|v| *v > 0);
        match bounded(self.session.client().app_state_delete(
            &self.context,
            NAMESPACE,
            key,
            expected,
        ))
        .await
        {
            Ok(v) => Ok(serde_json::from_value::<
                vta_sdk::protocols::app_state::AppStateDeleteResponse,
            >(v)
            .ok()
            .and_then(|r| if r.existed { r.version } else { None })),
            Err(VtaError::NotFound(_)) => Ok(None),
            Err(e) if is_conflict(&e) => Err(PutError::Conflict(self.current_version(key).await)),
            Err(e) => Err(PutError::Other(explain(
                e,
                &self.context,
                "deleting from the bridge's app-state",
            ))),
        }
    }
}

/// The bridge's app-state, retried: every call on `inner` is tried again
/// with backoff while the VTA is unreachable, up to `budget`.
pub async fn with_retry<T, F, Fut>(budget: Duration, what: &str, mut f: F) -> Result<T>
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = Result<T>>,
{
    let deadline = tokio::time::Instant::now() + budget;
    let mut backoff = Duration::from_millis(500);
    loop {
        match f().await {
            Ok(v) => return Ok(v),
            // Refused state is final: the same pull refuses it again.
            Err(e) if crate::appstate::is_state_refused(&e) => {
                return Err(e.context(format!("{what}: refused, not retried")));
            }
            Err(e) if is_refusal(&e) || tokio::time::Instant::now() + backoff > deadline => {
                return Err(e.context(format!("{what} (the VTA did not answer in time)")));
            }
            Err(e) => {
                tracing::warn!(error = %e, "{what}: retrying in {backoff:?}");
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(30));
            }
        }
    }
}

/// What a data directory's cache was filled for: refuse to run a cache
/// built for another context or DID (or by a bridge not in VTA mode) against
/// this one, which would write that bridge's state into this context.
pub const BINDING_META: &str = "vta/binding";

/// Check (and on first use, record) that the local cache belongs to this
/// VTA context and DID.
pub fn check_cache_binding(
    store: &crate::store::Store,
    vta_did: &str,
    context: &str,
    did: &str,
) -> Result<()> {
    use crate::store::Table;
    let want = json!({ "vtaDid": vta_did, "context": context, "did": did });
    match store.get::<Value>(Table::Meta, BINDING_META)? {
        Some(have) if have == want => Ok(()),
        Some(have) => bail!(
            "the data directory is the cache of another VTA context or DID ({have}); this bridge \
             is `{did}` in `{context}`. Use an empty `data_dir` (the state comes back from the VTA)"
        ),
        None => {
            // Only the self-contained modes ever seal secrets into the file.
            if !store.is_empty(Table::Secrets)? || !store.is_empty(Table::Namespaces)? {
                bail!(
                    "the data directory holds the store of a bridge not in VTA mode; VTA mode starts \
                     from an empty `data_dir` (its state lives in the VTA). Keep the old store for \
                     the self-contained mode, or move it aside"
                );
            }
            // Written without marking it for the mirror: the binding is this
            // cache's, not the context's.
            store.put_cached(Table::Meta, BINDING_META, &want)
        }
    }
}

/// `vgi-bridge vta setup`: what was checked, for the operator.
#[derive(Debug, Default)]
pub struct SetupReport {
    /// The bridge's DID.
    pub did: String,
    /// Lines to print, in order (`ok …` / `warning …`).
    pub lines: Vec<String>,
    /// Anything that stops the bridge from working.
    pub failed: bool,
}

impl SetupReport {
    fn ok(&mut self, s: impl Into<String>) {
        self.lines.push(format!("ok       {}", s.into()));
    }
    fn warn(&mut self, s: impl Into<String>) {
        self.lines.push(format!("warning  {}", s.into()));
    }
    fn fail(&mut self, s: impl Into<String>) {
        self.failed = true;
        self.lines.push(format!("FAILED   {}", s.into()));
    }
}

/// Verify a VTA context is ready for the bridge: it exists and has a DID
/// with an Ed25519 and an X25519 key, the credential can fetch them and use
/// app-state, and it reaches no other context.
pub async fn setup(
    session: &Session,
    cfg: &VtaConfig,
    mediator_did: &str,
    docs: &dyn DidDocuments,
) -> SetupReport {
    let mut r = SetupReport::default();
    let ctx = session.context().to_string();
    match session.context_did().await {
        Ok(Some(did)) => r.ok(format!("context `{ctx}` exists, DID `{did}`")),
        Ok(None) => {
            r.fail(format!(
                "context `{ctx}` has no DID: provision a did:webvh for the bridge into it (an \
                 Ed25519 signing key and an X25519 key-agreement key, and a TSPTransport and a \
                 DIDCommMessaging service naming `{mediator_did}`)"
            ));
            return r;
        }
        Err(e) => {
            r.fail(format!("{e:#}"));
            return r;
        }
    }
    let policy = SigningPolicy::fresh(cfg, crate::bridge::now());
    match session
        .load_identity(cfg.did.as_deref(), docs, None, &policy)
        .await
    {
        Ok((id, _)) => {
            r.did = id.did().to_string();
            r.ok(format!(
                "the credential fetches the DID's keys, and its current document lists {} of \
                 them (signing with `{}`); held in memory only",
                id.messaging_secrets().len(),
                id.signing_key_id()
            ));
            match crate::identity::check_reachable(id.did(), mediator_did) {
                Ok(None) => {}
                Ok(Some(w)) => r.warn(w),
                Err(e) => r.fail(format!("{e:#}")),
            }
        }
        Err(e) => r.fail(format!("{e:#}")),
    }
    match session.sealing_key(true).await {
        Ok(_) => r.ok(format!(
            "the key secrets are sealed under (`{SEAL_KEY_LABEL}`) is in the context and exports"
        )),
        Err(e) => r.fail(format!("{e:#}")),
    }
    let remote = VtaAppState::new(session);
    let probe = "setup/probe";
    let probed = async {
        // Under the lease: a running bridge's writes stay predictable.
        let lease = crate::appstate::Lease::acquire(
            &remote,
            &format!("setup-{}", crate::wire::new_id()),
            Duration::from_secs(60),
        )
        .await?;
        let v = remote
            .put(probe, json!({ "at": crate::bridge::now() }), None)
            .await
            .map_err(|e| anyhow!("{e}"));
        let v = match v {
            Ok(v) => v,
            Err(e) => {
                lease.release(&remote).await;
                return Err(e);
            }
        };
        let back = remote
            .get(probe)
            .await?
            .context("the probe did not read back")?;
        if back.version != v {
            bail!("the probe read back at another version");
        }
        let deleted = remote
            .delete(probe, Some(v))
            .await
            .map_err(|e| anyhow!("{e}"));
        lease.release(&remote).await;
        deleted?;
        anyhow::Ok(())
    };
    match probed.await {
        Ok(()) => r.ok(format!(
            "the credential writes, reads and deletes app-state (`{NAMESPACE}`)"
        )),
        Err(e) => r.fail(format!("app-state: {e:#}")),
    }
    match remote.list().await {
        Ok(listing) => {
            let live = || listing.records.iter().filter(|x| !x.deleted);
            let secrets = live().filter(|x| x.key.starts_with("secret/")).count();
            let state = live().filter(|x| x.key.starts_with("state/")).count();
            r.ok(format!(
                "app-state holds {secrets} secrets and {state} state records"
            ));
        }
        Err(e) => r.fail(format!("{e:#}")),
    }
    match session.visible_contexts().await {
        Ok(ids) => {
            let prefix = format!("{ctx}/");
            let others: Vec<_> = ids
                .iter()
                .filter(|i| **i != ctx && !i.starts_with(&prefix))
                .cloned()
                .collect();
            if others.is_empty() {
                r.ok(format!("the credential reaches `{ctx}` only"));
            } else {
                r.warn(format!(
                    "the credential also reaches {others:?}: it should be an admin scoped to `{ctx}` \
                     alone (`pnm acl create --did <did:key> --role admin --contexts {ctx}`), so a \
                     compromised bridge host cannot touch the VTC's keys"
                ));
            }
        }
        Err(e) => r.warn(format!(
            "could not list the contexts the credential sees: {e:#}"
        )),
    }
    r
}

/// Build the in-memory half of VTA mode and pull the context's state into
/// `store`: returns the store (a cache now) and the mirror to run.
pub async fn attach(
    session: &Session,
    store: crate::store::Store,
    budget: Duration,
) -> Result<(
    crate::store::Store,
    Arc<crate::appstate::Mirror>,
    Arc<dyn AppState>,
)> {
    let seal = with_retry(budget, "fetching the bridge's sealing key", || {
        session.sealing_key(true)
    })
    .await?;
    let mirror = crate::appstate::Mirror::new(seal);
    let store = store.with_mirror(mirror.clone());
    let remote: Arc<dyn AppState> = Arc::new(VtaAppState::new(session));
    with_retry(budget, "pulling the bridge's state from the VTA", || {
        mirror.pull(remote.as_ref(), &store)
    })
    .await?;
    Ok((store, mirror, remote))
}

/// The mediator the VTA's `#tsp` (`TSPTransport`) service names, if its DID
/// document advertises TSP. `None` when it does not, or the document cannot
/// be read here (the DIDComm connect then reports the real failure).
async fn vta_tsp_mediator(vta_did: &str) -> Option<String> {
    use affinidi_tdk::did_resolver::DIDCacheClient;
    use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;
    let resolver = DIDCacheClient::new(DIDCacheConfigBuilder::default().build())
        .await
        .ok()?;
    let resolved = match resolver.resolve(vta_did).await {
        Ok(r) => r,
        Err(e) => {
            tracing::debug!(error = %e, "could not read the VTA's DID document for TSP");
            return None;
        }
    };
    let doc = serde_json::to_value(&resolved.doc).ok()?;
    vta_sdk::protocol::matching::ServiceCapabilities::from_did_document(&doc).tsp
}

#[cfg(test)]
pub(crate) mod testing {
    #![allow(dead_code)]
    //! A scripted VTA behind the SDK's loopback transport: the context's
    //! DID bundle, contexts, and app-state with the VTA's versioning.

    use super::*;
    use std::collections::BTreeMap;
    use std::sync::Mutex;
    use vta_sdk::client::loopback::LoopbackSink;
    use vta_sdk::trust_tasks as tt;

    /// A namespace counter and its records by key (`None`: a tombstone).
    type Versioned = (u64, BTreeMap<String, (u64, Option<Value>)>);

    /// A key in the fake: id, label, private multibase, owner DID.
    type MadeKey = (String, String, String, Option<String>);

    pub struct FakeVta {
        pub context: String,
        pub bundle: Mutex<Value>,
        pub contexts: Vec<String>,
        state: Mutex<Versioned>,
        pub forbid_secrets: bool,
        /// Keys created in the context: id, label, private multibase, and the
        /// owner DID when another credential's namespace holds it (`None`:
        /// the caller's own, as a key the bridge creates is).
        keys_made: Mutex<Vec<MadeKey>>,
        /// The DID's keys the VTA has ever held: id → (key type, created
        /// at, millis). Listed while the bundle carries them.
        did_keys: Mutex<BTreeMap<String, (String, i64)>>,
    }

    /// The bridge's DID document as published, set by the test.
    pub struct FakeDocs(pub Mutex<Value>);

    impl FakeDocs {
        pub fn listing(did: &str, bundles: &[&DidSecretsBundle]) -> Arc<Self> {
            Arc::new(FakeDocs(Mutex::new(doc_for(did, bundles))))
        }
        /// Publish a new document listing `bundles`' keys.
        pub fn publish(&self, did: &str, bundles: &[&DidSecretsBundle]) {
            *self.0.lock().unwrap() = doc_for(did, bundles);
        }
    }

    #[async_trait]
    impl DidDocuments for FakeDocs {
        async fn current(&self, _did: &str) -> Result<Value> {
            Ok(self.0.lock().unwrap().clone())
        }
    }

    /// A DID document listing every key of `bundles`: Ed25519 keys under
    /// `assertionMethod`, X25519 under `keyAgreement`.
    pub fn doc_for(did: &str, bundles: &[&DidSecretsBundle]) -> Value {
        use affinidi_tdk::secrets_resolver::secrets::Secret;
        let mut vms = Vec::new();
        let (mut sign, mut agree) = (Vec::new(), Vec::new());
        for b in bundles {
            for e in &b.secrets {
                let secret =
                    Secret::from_multibase(&e.private_key_multibase, Some(&e.key_id)).unwrap();
                let prefix: [u8; 2] = match e.key_type {
                    vta_sdk::keys::KeyType::Ed25519 => {
                        sign.push(json!(e.key_id));
                        [0xed, 0x01]
                    }
                    _ => {
                        agree.push(json!(e.key_id));
                        [0xec, 0x01]
                    }
                };
                let mut raw = prefix.to_vec();
                raw.extend_from_slice(secret.get_public_bytes());
                vms.push(json!({
                    "id": e.key_id, "type": "Multikey", "controller": did,
                    "publicKeyMultibase": multibase::encode(multibase::Base::Base58Btc, raw),
                }));
            }
        }
        json!({
            "id": did, "verificationMethod": vms,
            "assertionMethod": sign, "authentication": sign.clone(), "keyAgreement": agree,
        })
    }

    /// Two bundles' keys as one (the VTA holding both during a rotation).
    pub fn merged(a: &DidSecretsBundle, b: &DidSecretsBundle) -> DidSecretsBundle {
        let mut out = a.clone();
        out.secrets.extend(b.secrets.iter().cloned());
        out
    }

    /// The wire form of a DID secrets bundle.
    pub fn bundle_json(bundle: &DidSecretsBundle) -> Value {
        json!({
            "did": bundle.did,
            "secrets": bundle.secrets.iter().map(|e| json!({
                "keyId": e.key_id,
                "keyType": e.key_type,
                "privateKeyMultibase": e.private_key_multibase,
            })).collect::<Vec<_>>(),
        })
    }

    /// A fresh key pair for `did` (a `did:webvh` stand-in: `#key-0`
    /// Ed25519, `#key-1` X25519), as a secrets bundle.
    pub fn webvh_bundle(did: &str) -> DidSecretsBundle {
        webvh_bundle_from(did, 0)
    }

    /// As [`webvh_bundle`], numbered from `#key-{first}`.
    pub fn webvh_bundle_from(did: &str, first: usize) -> DidSecretsBundle {
        let (_, mut b) = BridgeIdentity::generate_did_peer("did:web:mediator.example").unwrap();
        for (i, e) in b.secrets.iter_mut().enumerate() {
            e.key_id = format!("{did}#key-{}", first + i);
        }
        b.did = did.to_string();
        b
    }

    impl FakeVta {
        pub fn new(context: &str, bundle: &DidSecretsBundle) -> Self {
            FakeVta {
                context: context.into(),
                // The wire's spelling (lowerCamelCase), not the bundle's.
                bundle: Mutex::new(bundle_json(bundle)),
                contexts: vec![context.into()],
                state: Mutex::new((0, BTreeMap::new())),
                forbid_secrets: false,
                keys_made: Mutex::new(Vec::new()),
                did_keys: Mutex::new(Self::ages(&BTreeMap::new(), bundle)),
            }
        }

        /// A key under `label` in `owner`'s namespace, as one made by another
        /// credential (an operator running `vta setup`) is.
        pub fn seed_key_owned_by(&self, label: &str, owner: &str) {
            let (_, b) = BridgeIdentity::generate_did_peer("did:web:m.example").unwrap();
            let mb = b
                .secrets
                .iter()
                .find(|e| e.key_type == vta_sdk::keys::KeyType::Ed25519)
                .unwrap()
                .private_key_multibase
                .clone();
            let mut keys = self.keys_made.lock().unwrap();
            let id = format!("m/26'/2'/14'/{}'", keys.len());
            keys.push((id, label.into(), mb, Some(owner.into())));
        }

        fn ages(
            known: &BTreeMap<String, (String, i64)>,
            bundle: &DidSecretsBundle,
        ) -> BTreeMap<String, (String, i64)> {
            let mut out = known.clone();
            let mut next = known.values().map(|(_, t)| *t).max().unwrap_or(0);
            for e in &bundle.secrets {
                out.entry(e.key_id.clone()).or_insert_with(|| {
                    next += 1000;
                    let ty = match e.key_type {
                        vta_sdk::keys::KeyType::Ed25519 => "ed25519",
                        _ => "x25519",
                    };
                    (ty.to_string(), next)
                });
            }
            out
        }

        pub fn session(self: &Arc<Self>) -> Session {
            let sink: Arc<dyn LoopbackSink> = self.clone();
            Session::from_client(VtaClient::loopback(sink), self.context.clone())
        }

        /// The VTA now holds (and releases) exactly `bundle`'s keys.
        pub fn rotate(&self, bundle: &DidSecretsBundle) {
            let mut ages = self.did_keys.lock().unwrap();
            *ages = Self::ages(&ages, bundle);
            *self.bundle.lock().unwrap() = bundle_json(bundle);
        }

        /// The live keys.
        pub fn keys(&self) -> Vec<String> {
            let st = self.state.lock().unwrap();
            st.1.iter()
                .filter(|(_, (_, v))| v.is_some())
                .map(|(k, _)| k.clone())
                .collect()
        }

        fn record(&self, key: &str, version: u64, value: Option<&Value>) -> Value {
            let mut r = json!({
                "contextId": self.context, "namespace": NAMESPACE, "key": key,
                "version": version, "deleted": value.is_none(),
                "updatedAt": crate::bridge::now_rfc3339(),
            });
            if let Some(v) = value {
                r["value"] = v.clone();
            }
            r
        }
    }

    impl LoopbackSink for FakeVta {
        fn dispatch(&self, uri: &str, p: &Value) -> std::result::Result<Value, VtaError> {
            if let Some(c) = p.get("contextId").and_then(Value::as_str)
                && c != self.context
            {
                return Err(VtaError::Forbidden(format!("no access to context {c}")));
            }
            let key = p
                .get("key")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_string();
            let mut st = self.state.lock().unwrap();
            let conflict = || {
                VtaError::Protocol(
                    "trust task failed [vta/app-state/put:versionConflict]: record is at another version"
                        .into(),
                )
            };
            match uri {
                u if u == tt::TASK_CONTEXTS_SECRETS_1_0 => {
                    if self.forbid_secrets {
                        return Err(VtaError::Forbidden("key-export required".into()));
                    }
                    Ok(self.bundle.lock().unwrap().clone())
                }
                // vta-sdk asks for 0.5 (falling back to 0.4, then 0.3); the
                // record shape the bridge reads is the same in each (0.5 adds
                // the `mlkem1024` key type, 0.4 `mldsa87`).
                u if u == tt::TASK_KEYS_LIST_0_2
                    || u == tt::TASK_KEYS_LIST_0_3
                    || u == tt::TASK_KEYS_LIST_0_4
                    || u == tt::TASK_KEYS_LIST_0_5 =>
                {
                    // The spec caps a page at 100. The loopback transport skips
                    // the SDK's pre-send schema check, so the fake holds the
                    // bridge to the cap a real VTA path refuses (0.47.x sent 500).
                    let limit = p.get("limit").and_then(Value::as_u64).unwrap_or(0);
                    assert!(
                        limit <= vta_sdk::client::KEYS_LIST_MAX_LIMIT,
                        "keys/list limit {limit} is over the spec's maximum"
                    );
                    let keys = self.keys_made.lock().unwrap();
                    let mut out: Vec<Value> = keys.iter().map(|(id, label, _, owner)| {
                        let mut k = json!({
                            "keyId": id, "derivationPath": "m/1", "keyType": "ed25519",
                            "status": "active", "publicKey": "z", "label": label,
                            "contextId": self.context,
                            "createdAt": "2026-09-25T00:00:00Z", "updatedAt": "2026-09-25T00:00:00Z",
                        });
                        if let Some(owner) = owner {
                            k["owner"] = json!(owner);
                        }
                        k
                    }).collect();
                    let bundle = self.bundle.lock().unwrap().clone();
                    let ages = self.did_keys.lock().unwrap();
                    for e in bundle["secrets"].as_array().unwrap() {
                        let id = e["keyId"].as_str().unwrap();
                        let (ty, at) = ages[id].clone();
                        let at = crate::bridge::rfc3339_utc_offset(
                            std::time::UNIX_EPOCH
                                + std::time::Duration::from_millis(
                                    u64::try_from(1_790_000_000_000 + at).unwrap(),
                                ),
                        );
                        out.push(json!({
                            "keyId": id, "derivationPath": "m/2", "keyType": ty,
                            "status": "active", "publicKey": format!("z{id}"),
                            "contextId": self.context, "createdAt": at, "updatedAt": at,
                        }));
                    }
                    Ok(json!({ "keys": out }))
                }
                // vta-sdk 0.111 asks for 0.4 (falling back to 0.3, then 0.2).
                u if u == tt::TASK_KEYS_CREATE_0_1
                    || u == tt::TASK_KEYS_CREATE_0_2
                    || u == tt::TASK_KEYS_CREATE_0_3
                    || u == tt::TASK_KEYS_CREATE_0_4 =>
                {
                    let mut keys = self.keys_made.lock().unwrap();
                    let id = format!("key-{}", keys.len());
                    // Any Ed25519 private key in the VTA's multibase form.
                    let (_, b) = BridgeIdentity::generate_did_peer("did:web:m.example").unwrap();
                    let mb = b
                        .secrets
                        .iter()
                        .find(|e| e.key_type == vta_sdk::keys::KeyType::Ed25519)
                        .unwrap()
                        .private_key_multibase
                        .clone();
                    keys.push((
                        id.clone(),
                        p["label"].as_str().unwrap_or("").to_string(),
                        mb,
                        None,
                    ));
                    Ok(json!({ "key": {
                        "keyId": id, "keyType": "ed25519", "derivationPath": "m/1",
                        "publicKey": "z", "status": "active", "label": p["label"],
                        "createdAt": "2026-09-25T00:00:00Z",
                    }}))
                }
                // vta-sdk 0.111 asks for 0.4 (falling back to 0.3, then 0.2).
                u if u == tt::TASK_KEYS_EXPORT_SECRET_0_1
                    || u == tt::TASK_KEYS_EXPORT_SECRET_0_2
                    || u == tt::TASK_KEYS_EXPORT_SECRET_0_3
                    || u == tt::TASK_KEYS_EXPORT_SECRET_0_4 =>
                {
                    // A bare name is the caller's own namespace; another
                    // owner's key is found only when the request names it.
                    let keys = self.keys_made.lock().unwrap();
                    let id = p["keyId"].as_str().unwrap_or("");
                    let named = p.get("keyOwner").and_then(Value::as_str);
                    let (_, _, mb, _) = keys
                        .iter()
                        .find(|(k, _, _, owner)| k == id && owner.as_deref() == named)
                        .ok_or_else(|| {
                            VtaError::NotFound(format!(
                                "no key this caller may act on is named `{id}` in the namespace \
                                 the request names"
                            ))
                        })?;
                    Ok(json!({ "keyId": id, "keyType": "ed25519",
                        "publicKeyMultibase": "z", "privateKeyMultibase": mb }))
                }
                u if u == tt::TASK_CONTEXTS_GET_1_0 => Ok(json!({
                    "id": self.context, "name": self.context,
                    "did": self.bundle.lock().unwrap()["did"].clone(), "basePath": "m/0", "index": 0,
                    "createdAt": "2026-09-25T00:00:00Z", "updatedAt": "2026-09-25T00:00:00Z",
                })),
                u if u == tt::TASK_CONTEXTS_LIST_1_0 => Ok(json!({
                    "contexts": self.contexts.iter().map(|c| json!({
                        "id": c, "name": c, "basePath": "m/0", "index": 0,
                        "createdAt": "2026-09-25T00:00:00Z", "updatedAt": "2026-09-25T00:00:00Z",
                    })).collect::<Vec<_>>()
                })),
                u if u == tt::TASK_VTA_APP_STATE_GET_1_0 => match st.1.get(&key) {
                    Some((v, Some(value))) => {
                        Ok(json!({ "record": self.record(&key, *v, Some(value)) }))
                    }
                    _ => Err(VtaError::NotFound(key)),
                },
                u if u == tt::TASK_VTA_APP_STATE_PUT_1_1 => {
                    let current = st.1.get(&key).and_then(|(v, x)| x.as_ref().map(|_| *v));
                    let expected = p.get("expectedVersion").and_then(Value::as_u64);
                    let ok = match (expected, current) {
                        (None, _) | (Some(0), None) => true,
                        (Some(e), Some(c)) => e == c,
                        _ => false,
                    };
                    if !ok {
                        return Err(conflict());
                    }
                    st.0 += 1;
                    let v = st.0;
                    st.1.insert(key.clone(), (v, Some(p["value"].clone())));
                    Ok(json!({
                        "contextId": self.context, "namespace": NAMESPACE, "key": key,
                        "version": v, "wasCreated": current.is_none(), "updatedAt": crate::bridge::now_rfc3339(),
                    }))
                }
                u if u == tt::TASK_VTA_APP_STATE_DELETE_1_0 => {
                    let current = st.1.get(&key).and_then(|(v, x)| x.as_ref().map(|_| *v));
                    if let Some(e) = p.get("expectedVersion").and_then(Value::as_u64)
                        && Some(e) != current
                    {
                        return Err(conflict());
                    }
                    let Some(_) = current else {
                        return Ok(json!({ "contextId": self.context, "namespace": NAMESPACE,
                            "key": key, "existed": false }));
                    };
                    st.0 += 1;
                    let v = st.0;
                    st.1.insert(key.clone(), (v, None));
                    Ok(
                        json!({ "contextId": self.context, "namespace": NAMESPACE, "key": key,
                        "existed": true, "version": v, "deletedAt": "2026-09-25T00:00:00Z" }),
                    )
                }
                u if u == tt::TASK_VTA_APP_STATE_LIST_1_1 => {
                    // The change feed (`sinceVersion`) carries tombstones; the
                    // snapshot does not.
                    let feed = p.get("sinceVersion").is_some();
                    let records: Vec<Value> =
                        st.1.iter()
                            .filter(|(_, (_, value))| feed || value.is_some())
                            .map(|(k, (v, value))| self.record(k, *v, value.as_ref()))
                            .collect();
                    Ok(json!({ "records": records, "highWatermark": st.0 }))
                }
                other => Err(VtaError::Validation(format!(
                    "the fake VTA does not do {other}"
                ))),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::testing::FakeVta;
    use super::*;
    use crate::seal::MasterKey;
    use crate::store::{Store, Table};

    const MEDIATOR: &str = "did:web:mediator.acme-vtc.example";

    /// RFC 3339 → unix seconds as chrono's `parse_from_rfc3339(..).timestamp()`
    /// gave it (expected values from chrono 0.4.46): any offset, a fraction
    /// rounds toward the earlier second, a leap second reads as :59.
    #[test]
    fn unix_seconds_matches_chrono() {
        assert_eq!(unix_seconds("2026-10-07T15:12:02Z"), Some(1_791_385_922));
        assert_eq!(
            unix_seconds("2026-10-07T20:42:02+05:30"),
            Some(1_791_385_922)
        );
        assert_eq!(unix_seconds("2026-10-07t15:12:02z"), Some(1_791_385_922));
        assert_eq!(unix_seconds("1969-12-31T23:59:59.5Z"), Some(-1));
        assert_eq!(unix_seconds("2016-12-31T23:59:60Z"), Some(1_483_228_799));
        assert_eq!(unix_seconds("2026-10-07T15:12:02"), None);
        assert_eq!(unix_seconds("not a time"), None);
    }

    /// A signing policy with nothing recorded, as of now, the default horizon.
    fn policy() -> SigningPolicy {
        SigningPolicy {
            first_listed: BTreeMap::new(),
            switch_after: 86_400,
            now: crate::bridge::now(),
        }
    }

    fn fake() -> (Arc<FakeVta>, BridgeIdentity, Arc<super::testing::FakeDocs>) {
        let (id, bundle) = BridgeIdentity::generate_did_peer(MEDIATOR).unwrap();
        let docs = super::testing::FakeDocs::listing(id.did(), &[&bundle]);
        (Arc::new(FakeVta::new("vgi-bridge", &bundle)), id, docs)
    }

    #[test]
    fn credentials_parse_as_json_or_base64_and_must_be_did_key() {
        let json = r#"{"did":"did:key:z6MkX","privateKeyMultibase":"z1","vtaDid":"did:web:vta.example","vtaUrl":"https://vta.example"}"#;
        assert_eq!(parse_credential(json).unwrap().did, "did:key:z6MkX");
        use base64::Engine as _;
        let b64 = base64::engine::general_purpose::STANDARD.encode(json);
        assert_eq!(
            parse_credential(&b64).unwrap().vta_did,
            "did:web:vta.example"
        );
        assert!(parse_credential(&json.replace("did:key:z6MkX", "did:web:x")).is_err());
        assert!(parse_credential("-----BEGIN VTA SEALED BUNDLE-----").is_err());
        assert!(url_is_secure("https://vta.example"));
        assert!(url_is_secure("http://localhost:8100"));
        assert!(!url_is_secure("http://localhost.evil.example"));
        assert!(!url_is_secure("http://vta.example"));
    }

    #[tokio::test]
    async fn the_identity_comes_from_the_context_and_signs_as_before() {
        let (vta, minted, docs) = fake();
        let s = vta.session();
        let id = s
            .load_identity(None, docs.as_ref(), None, &policy())
            .await
            .unwrap()
            .0;
        assert_eq!(id.did(), minted.did());
        assert_eq!(id.messaging_secrets().len(), 2);
        assert_eq!(
            id.git_signing_key().unwrap().key.to_bytes(),
            minted.git_signing_key().unwrap().key.to_bytes()
        );
        // The config naming another DID is refused.
        let err = s
            .load_identity(
                Some("did:webvh:QmOther:x.example"),
                docs.as_ref(),
                None,
                &policy(),
            )
            .await
            .unwrap_err();
        assert!(err.to_string().contains("vta.did"), "{err}");
        // A document that lists none of the keys the VTA releases: refused.
        *docs.0.lock().unwrap() = json!({ "id": id.did() });
        let err = s
            .load_identity(None, docs.as_ref(), None, &policy())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("lists no signing"), "{err}");
    }

    #[tokio::test]
    async fn a_credential_without_key_export_is_told_what_role_it_needs() {
        let (id, bundle) = BridgeIdentity::generate_did_peer(MEDIATOR).unwrap();
        let docs = super::testing::FakeDocs::listing(id.did(), &[&bundle]);
        let mut f = FakeVta::new("vgi-bridge", &bundle);
        f.forbid_secrets = true;
        let err = Arc::new(f)
            .session()
            .load_identity(None, docs.as_ref(), None, &policy())
            .await
            .unwrap_err();
        assert!(
            err.to_string()
                .contains("--role admin --contexts vgi-bridge"),
            "{err}"
        );
    }

    #[tokio::test]
    async fn app_state_round_trips_with_versions_and_conflicts() {
        let (vta, _, _) = fake();
        let remote = VtaAppState::new(&vta.session());
        let v1 = remote.put("state/meta/a", json!(1), Some(0)).await.unwrap();
        assert!(matches!(
            remote.put("state/meta/a", json!(2), Some(0)).await,
            Err(PutError::Conflict(Some(v))) if v == v1
        ));
        let v2 = remote
            .put("state/meta/a", json!(2), Some(v1))
            .await
            .unwrap();
        assert_eq!(
            remote.get("state/meta/a").await.unwrap().unwrap().version,
            v2
        );
        assert_eq!(remote.list().await.unwrap().records.len(), 1);
        remote.delete("state/meta/a", Some(v2)).await.unwrap();
        assert!(remote.get("state/meta/a").await.unwrap().is_none());
        remote.delete("state/meta/a", None).await.unwrap();
    }

    #[tokio::test]
    async fn a_new_host_rebuilds_from_the_vta() {
        let (vta, _, _) = fake();
        let session = vta.session();
        let store = Store::in_memory(MasterKey::generate().unwrap()).unwrap();
        let (store, mirror, remote) = attach(&session, store, Duration::from_secs(1))
            .await
            .unwrap();
        store
            .put_secret("github/github.com/app", b"{\"pem\":\"k\"}")
            .unwrap();
        store
            .put(Table::Namespaces, "ns_1", &json!({ "id": "ns_1" }))
            .unwrap();
        mirror.sync_once(remote.as_ref(), &store).await.unwrap();
        assert!(
            store.raw_secret_rows().unwrap().is_empty(),
            "no secret on disk"
        );
        assert_eq!(
            vta.keys(),
            ["secret/github/github.com/app", "state/namespaces/ns_1"]
        );

        // The host is lost: a new one, an empty data directory.
        let fresh = Store::in_memory(MasterKey::generate().unwrap()).unwrap();
        let (fresh, m2, _) = attach(&session, fresh, Duration::from_secs(1))
            .await
            .unwrap();
        assert_eq!(m2.pending(), 0);
        assert_eq!(
            &*fresh.get_secret("github/github.com/app").unwrap().unwrap(),
            b"{\"pem\":\"k\"}"
        );
        assert!(
            fresh
                .get::<Value>(Table::Namespaces, "ns_1")
                .unwrap()
                .is_some()
        );
    }

    #[tokio::test]
    async fn setup_checks_the_context_and_warns_about_a_wide_credential() {
        let (id, bundle) = BridgeIdentity::generate_did_peer(MEDIATOR).unwrap();
        let docs = super::testing::FakeDocs::listing(id.did(), &[&bundle]);
        let mut f = FakeVta::new("vgi-bridge", &bundle);
        let cfg: VtaConfig =
            toml::from_str("context = \"vgi-bridge\"\ncredential_file = \"/x\"").unwrap();
        let r = setup(
            &Arc::new(FakeVta::new("vgi-bridge", &bundle)).session(),
            &cfg,
            MEDIATOR,
            docs.as_ref(),
        )
        .await;
        assert!(!r.failed, "{:#?}", r.lines);
        assert_eq!(r.did, id.did());
        assert!(
            r.lines
                .iter()
                .any(|l| l.contains("reaches `vgi-bridge` only")),
            "{:#?}",
            r.lines
        );

        f.contexts.push("vtc".into());
        let r = setup(&Arc::new(f).session(), &cfg, MEDIATOR, docs.as_ref()).await;
        assert!(
            r.lines
                .iter()
                .any(|l| l.starts_with("warning") && l.contains("vtc")),
            "{:#?}",
            r.lines
        );
    }

    #[test]
    fn a_cache_is_bound_to_its_context_and_did() {
        let s = Store::in_memory(MasterKey::generate().unwrap()).unwrap();
        check_cache_binding(&s, "did:web:vta", "vgi-bridge", "did:webvh:Qm:b").unwrap();
        check_cache_binding(&s, "did:web:vta", "vgi-bridge", "did:webvh:Qm:b").unwrap();
        assert!(check_cache_binding(&s, "did:web:vta", "other", "did:webvh:Qm:b").is_err());
        // A sealed-mode store is not reused as a cache.
        let old = Store::in_memory(MasterKey::generate().unwrap()).unwrap();
        old.put_secret("identity", b"x").unwrap();
        assert!(check_cache_binding(&old, "did:web:vta", "vgi-bridge", "did:webvh:Qm:b").is_err());
    }

    /// A verification-method resolver that knows one set of keys — the
    /// DID document as the VTC would resolve it after the rotation. Every
    /// key it knows is authorised for every purpose: it stands in for a
    /// resolved DID document in tests that are not exercising the
    /// proof-purpose check itself.
    struct Published(std::collections::BTreeMap<String, Vec<u8>>);

    #[async_trait]
    impl trust_tasks_proof::affinidi::ProofPurposeResolver for Published {
        async fn resolve_vm_for_purpose(
            &self,
            vm: &str,
            _purpose: trust_tasks_proof::affinidi::ProofPurpose,
        ) -> std::result::Result<
            affinidi_data_integrity::did_vm::ResolvedKey,
            affinidi_data_integrity::DataIntegrityError,
        > {
            self.0
                .get(vm)
                .map(|k| {
                    affinidi_data_integrity::did_vm::ResolvedKey::new(
                        affinidi_tdk::affinidi_crypto::KeyType::Ed25519,
                        k.clone(),
                    )
                })
                .ok_or_else(|| {
                    affinidi_data_integrity::DataIntegrityError::Resolver(format!(
                        "{vm} is not published"
                    ))
                })
        }
    }

    fn published(id: &BridgeIdentity) -> trust_tasks_proof::affinidi::Verifier {
        let k = id.git_signing_key().unwrap();
        let map = [(
            k.verification_method.clone(),
            k.key.verifying_key().to_bytes().to_vec(),
        )]
        .into_iter()
        .collect();
        trust_tasks_proof::affinidi::Verifier::with_resolver(Arc::new(Published(map)))
    }

    /// A reconnect shuts the old connection down first (the mediator holds one
    /// websocket per DID). One that then cannot connect leaves the session
    /// down — so the next due check reconnects whatever vta-sdk's breaker says
    /// — and backs off: at once, then after `REDIAL_MIN`, then twice that,
    /// until replies arrive again.
    #[tokio::test]
    async fn a_failed_reconnect_stays_down_and_backs_off() {
        use super::testing::webvh_bundle_from;
        let vta = Arc::new(FakeVta::new(
            "vgi-bridge",
            &webvh_bundle_from("did:webvh:QmBridge:bridge.acme.example", 0),
        ));
        // No `mediator_did`: the connect fails at once, off the network.
        let cfg: VtaConfig =
            toml::from_str("context = \"vgi-bridge\"\ncredential_file = \"/x\"").unwrap();
        let cred = CredentialBundle {
            did: "did:key:z6MkCredential".into(),
            private_key_multibase: "z-not-a-key".into(),
            vta_did: "did:key:z6MkVta".into(),
            vta_url: None,
        };
        let session = vta.session().with_redial(&cfg, &cred);
        let other = session.clone();

        assert!(!session.needs_reconnect(), "a working session");
        let t0 = tokio::time::Instant::now();
        assert!(
            session.reconnect_due_at(t0),
            "the first reconnect may start at once"
        );
        assert!(session.reconnect().await.is_err());
        assert!(
            other.needs_reconnect(),
            "the old connection is gone and no new one is up: every clone must reconnect"
        );
        assert!(!session.reconnect_due_at(t0 + REDIAL_MIN / 2));
        assert!(session.reconnect_due_at(t0 + REDIAL_MIN + Duration::from_secs(1)));

        let t1 = tokio::time::Instant::now();
        assert!(session.reconnect().await.is_err());
        assert!(
            !session.reconnect_due_at(t1 + REDIAL_MIN + Duration::from_secs(1)),
            "the wait doubles"
        );
        assert!(session.reconnect_due_at(t1 + REDIAL_MIN * 2 + Duration::from_secs(1)));

        session.replies_arriving();
        assert!(
            session.reconnect_due_at(tokio::time::Instant::now()),
            "replies arriving reset the backoff"
        );
    }

    /// A VTA session that fails is reported only once it has failed for the
    /// grace period (a reconnect or two may bring it back first), and an
    /// answer clears it.
    #[tokio::test]
    async fn a_broken_vta_session_is_unhealthy_only_after_the_grace() {
        use crate::bridge::VTA_SESSION_GRACE;
        use crate::transport::memory::ChannelLink;
        let (vtc, _) = BridgeIdentity::generate_did_key().unwrap();
        let (identity, _) = BridgeIdentity::generate_did_key().unwrap();
        let cfg = crate::config::BridgeConfig::parse(&format!(
            r#"
vtc_did = "{}"
trust_registry_did = "did:webvh:QmReg:registry.acme.example"
mediator_did = "did:web:mediator.acme.example"
public_url = "https://bridge.acme.example/"
[verify_trust]
action = "OpenVTC/verifiable-git-infrastructure/.github/actions/verify-trust@0123456789abcdef0123456789abcdef01234567"
version = "v0.5.0"
"#,
            vtc.did()
        ))
        .unwrap();
        let (link, _inbox) = ChannelLink::new();
        let bridge = crate::Bridge::new(crate::BridgeParts::new(
            cfg,
            identity,
            Store::in_memory(MasterKey::generate().unwrap()).unwrap(),
            crate::registry::Adapters::new(),
            Arc::new(link),
            Arc::new(trust_tasks_proof::affinidi::Verifier::for_did_key()),
        ));
        let t0 = tokio::time::Instant::now();
        assert!(bridge.vta_session_health_at(t0).is_ok());

        bridge.vta_session_failing("replies are not arriving".into());
        // A later failure keeps the first one's start.
        bridge.vta_session_failing("reconnecting failed".into());
        assert!(
            bridge
                .vta_session_health_at(t0 + VTA_SESSION_GRACE / 2)
                .is_ok()
        );
        let why = bridge
            .vta_session_health_at(t0 + VTA_SESSION_GRACE + Duration::from_secs(1))
            .unwrap_err();
        assert!(why.contains("reconnecting failed"), "{why}");

        bridge.vta_session_ok();
        assert!(
            bridge
                .vta_session_health_at(t0 + VTA_SESSION_GRACE * 2)
                .is_ok()
        );
    }

    /// A session handed a client cannot reconnect, and never asks to.
    #[tokio::test]
    async fn a_session_over_a_handed_client_never_reconnects() {
        use super::testing::webvh_bundle_from;
        let vta = Arc::new(FakeVta::new(
            "vgi-bridge",
            &webvh_bundle_from("did:webvh:QmBridge:bridge.acme.example", 0),
        ));
        let session = vta.session();
        assert!(!session.reconnect_due());
        assert!(session.reconnect().await.is_err());
    }

    /// A rotation, step by step: the bridge holds every key its current DID
    /// document lists, signs with the newest, keeps the old ones while the
    /// document still lists them (a message encrypted to either opens), and
    /// drops a key only when the document stops listing it. Jobs keep
    /// flowing throughout.
    #[tokio::test]
    async fn the_bridge_holds_what_its_did_document_lists_through_a_rotation() {
        use super::testing::{FakeDocs, merged, webvh_bundle_from};
        use crate::transport::InboundDoc;
        use crate::transport::memory::ChannelLink;
        const DID: &str = "did:webvh:QmBridge:bridge.acme.example";
        let old_keys = webvh_bundle_from(DID, 0);
        let new_keys = webvh_bundle_from(DID, 2);
        let vta = Arc::new(FakeVta::new("vgi-bridge", &old_keys));
        let docs = FakeDocs::listing(DID, &[&old_keys]);
        let session = vta.session();
        let cfg_vta: VtaConfig =
            toml::from_str("context = \"vgi-bridge\"\ncredential_file = \"/x\"").unwrap();

        let (vtc, _) = BridgeIdentity::generate_did_key().unwrap();
        let cfg = crate::config::BridgeConfig::parse(&format!(
            r#"
vtc_did = "{}"
trust_registry_did = "did:webvh:QmReg:registry.acme.example"
mediator_did = "did:web:mediator.acme.example"
public_url = "https://bridge.acme.example/"
[verify_trust]
action = "OpenVTC/verifiable-git-infrastructure/.github/actions/verify-trust@0123456789abcdef0123456789abcdef01234567"
version = "v0.5.0"
"#,
            vtc.did()
        ))
        .unwrap();
        let identity = session
            .load_identity(None, docs.as_ref(), None, &policy())
            .await
            .unwrap()
            .0;
        let old = identity.clone();
        let store = Store::in_memory(MasterKey::generate().unwrap()).unwrap();
        let (link, mut inbox) = ChannelLink::new();
        let bridge = crate::Bridge::new(crate::BridgeParts::new(
            cfg,
            identity,
            store,
            crate::registry::Adapters::new(),
            Arc::new(link),
            Arc::new(trust_tasks_proof::affinidi::Verifier::for_did_key()),
        ));
        let rotations = bridge.rotations();
        let ids = |b: &crate::Bridge| -> Vec<String> {
            let mut v: Vec<String> = b
                .identity()
                .messaging_secrets()
                .iter()
                .map(|s| s.id.rsplit('#').next().unwrap().to_string())
                .collect();
            v.sort();
            v
        };

        let mut n = 0;
        let mut answer = async |bridge: &Arc<crate::Bridge>| -> Value {
            n += 1;
            let id = crate::wire::new_id();
            let doc = json!({
                "id": id, "type": "https://trusttasks.org/spec/git-ns/bridge/job/0.1",
                "threadId": id, "issuer": vtc.did(), "recipient": DID,
                "issuedAt": crate::bridge::now_rfc3339(),
                "payload": { "jobId": format!("job_{n}"), "namespace": "ns_unknown",
                             "kind": "inspect", "repo": "github.com/acme/widgets" },
            });
            let doc = vtc.sign(&doc).await.unwrap();
            let arc = bridge;
            arc.handle_inbound(InboundDoc {
                doc,
                authenticated_sender: Some(vtc.did().into()),
                via: crate::transport::Via::Didcomm,
            })
            .await;
            inbox.try_recv().expect("the bridge answered").1
        };

        const T0: i64 = 1_800_000_000;
        const DAY: i64 = 86_400;
        let refresh = |t: i64| {
            let (bridge, session, cfg_vta, docs) = (&bridge, &session, &cfg_vta, docs.clone());
            async move {
                refresh_once_at(bridge, session, cfg_vta, docs.as_ref(), t)
                    .await
                    .unwrap()
            }
        };
        let a = answer(&bridge).await;
        published(&old)
            .verify_raw(&a)
            .await
            .expect("the key in service signs");
        assert!(!refresh(T0).await);

        // 1. The VTA mints the successor keys, not yet in the document: not
        //    held, not used.
        vta.rotate(&merged(&old_keys, &new_keys));
        assert!(!refresh(T0 + 10).await);
        assert_eq!(ids(&bridge), ["key-0", "key-1"]);

        // 2. The document lists both (the overlap): all four held — a job
        //    encrypted to either key opens — but the old key keeps signing
        //    until the new one has been listed for the verifiers' cache
        //    horizon.
        docs.publish(DID, &[&old_keys, &new_keys]);
        assert!(refresh(T0 + 20).await);
        assert!(
            rotations.has_changed().unwrap(),
            "DIDComm reconnects with every listed key"
        );
        assert_eq!(ids(&bridge), ["key-0", "key-1", "key-2", "key-3"]);
        assert!(bridge.identity().signing_key_id().ends_with("#key-0"));
        let a = answer(&bridge).await;
        published(&old)
            .verify_raw(&a)
            .await
            .expect("the old key still signs inside the horizon");
        assert!(
            !refresh(T0 + 20 + DAY - 1).await,
            "one second short: no switch"
        );
        assert!(bridge.identity().signing_key_id().ends_with("#key-0"));

        // …and switches once the horizon has passed, though nothing else
        // changed.
        let policy = SigningPolicy::load(bridge.store(), &cfg_vta, T0 + 20 + DAY).unwrap();
        assert!(policy.switch_due(bridge.identity().signing_key_id()));
        assert!(refresh(T0 + 20 + DAY).await);
        let new = bridge.identity();
        assert!(
            new.signing_key_id().ends_with("#key-2"),
            "{}",
            new.signing_key_id()
        );
        let a = answer(&bridge).await;
        published(&new)
            .verify_raw(&a)
            .await
            .expect("the new key signs after the horizon");
        assert!(published(&old).verify_raw(&a).await.is_err());
        // The first-listed times are in the mirrored state (a new host keeps
        // them).
        let recorded: BTreeMap<String, i64> = bridge
            .store()
            .get(crate::store::Table::Meta, FIRST_LISTED_META)
            .unwrap()
            .unwrap();
        assert_eq!(recorded[&format!("{DID}#key-0")], T0);
        assert_eq!(recorded[&format!("{DID}#key-2")], T0 + 20);

        // 3. The VTA stops releasing the old keys, but the document still
        //    lists them: the bridge keeps its copies.
        vta.rotate(&new_keys);
        refresh(T0 + DAY + 100).await;
        assert_eq!(ids(&bridge), ["key-0", "key-1", "key-2", "key-3"]);

        // 4. The document stops listing them (the end of the overlap): gone.
        docs.publish(DID, &[&new_keys]);
        assert!(refresh(T0 + DAY + 200).await);
        assert_eq!(ids(&bridge), ["key-2", "key-3"]);
        let a = answer(&bridge).await;
        published(&new)
            .verify_raw(&a)
            .await
            .expect("jobs keep flowing");
        assert_eq!(
            bridge.identity().git_signing_key().unwrap().key.to_bytes(),
            new.git_signing_key().unwrap().key.to_bytes(),
            "the re-sign key moved too"
        );

        // A document whose key id carries another public key is not trusted
        // with it, and a context that suddenly names another DID is refused;
        // the keys in service stay.
        let impostor = webvh_bundle_from(DID, 2);
        docs.publish(DID, &[&impostor]);
        assert!(
            refresh_once_at(&bridge, &session, &cfg_vta, docs.as_ref(), T0 + DAY + 300)
                .await
                .is_err()
        );
        let other = webvh_bundle_from("did:webvh:QmOther:elsewhere.example", 0);
        docs.publish(DID, &[&new_keys]);
        vta.rotate(&other);
        assert!(
            refresh_once_at(&bridge, &session, &cfg_vta, docs.as_ref(), T0 + DAY + 400)
                .await
                .is_err()
        );
        assert_eq!(ids(&bridge), ["key-2", "key-3"]);
    }

    /// A document listing only signing keys the VTA no longer releases:
    /// refused, never signed with a withdrawn key.
    #[tokio::test]
    async fn a_signing_key_the_vta_withdrew_is_never_used() {
        use super::testing::{FakeDocs, webvh_bundle_from};
        const DID: &str = "did:webvh:QmBridge:bridge.acme.example";
        let old_keys = webvh_bundle_from(DID, 0);
        let vta = Arc::new(FakeVta::new("vgi-bridge", &old_keys));
        let docs = FakeDocs::listing(DID, &[&old_keys]);
        let s = vta.session();
        let held = s
            .load_identity(None, docs.as_ref(), None, &policy())
            .await
            .unwrap()
            .0;
        // The VTA withdraws them (releases others the document does not list).
        vta.rotate(&webvh_bundle_from(DID, 4));
        let err = s
            .load_identity(None, docs.as_ref(), Some(&held), &policy())
            .await
            .unwrap_err();
        assert!(err.to_string().contains("withdrawn"), "{err}");
    }

    /// A sealing key in another credential's namespace (`vta setup` run as an
    /// operator) is exported by naming its owner, as the listing does. A bare
    /// name is the caller's own namespace, where the VTA finds nothing.
    #[tokio::test]
    async fn a_sealing_key_another_credential_owns_is_exported_by_its_owner() {
        let (vta, _, _) = fake();
        vta.seed_key_owned_by(SEAL_KEY_LABEL, "did:key:z6MkOperator");
        let s = vta.session();
        s.sealing_key(false).await.unwrap();
        // And the owner really is what found it.
        let bare = s.client().get_key_secret("m/26'/2'/14'/0'").await;
        assert!(matches!(bare, Err(VtaError::NotFound(_))), "{bare:?}");
    }

    /// Two keys under the sealing label: the bridge refuses to guess.
    #[tokio::test]
    async fn a_second_sealing_key_is_refused() {
        let (vta, _, _) = fake();
        let s = vta.session();
        s.sealing_key(true).await.unwrap();
        let mut req = vta_sdk::client::CreateKeyRequest::new(vta_sdk::keys::KeyType::Ed25519);
        req.label = Some(SEAL_KEY_LABEL.into());
        req.context_id = Some("vgi-bridge".into());
        s.client().create_key(req).await.unwrap();
        let err = s.sealing_key(true).await.unwrap_err();
        assert!(err.to_string().contains("exactly one"), "{err}");
    }

    /// The signing choice on its own: the oldest listed key signs until a
    /// newer one has been listed for the horizon; an unlisted key is gone at
    /// once, so its successor signs immediately.
    #[test]
    fn the_signing_key_moves_on_at_the_horizon_or_when_the_old_one_is_unlisted() {
        let mut p = SigningPolicy {
            first_listed: BTreeMap::new(),
            switch_after: 100,
            now: 1_000,
        };
        let (old, new) = ("did:x#key-0".to_string(), "did:x#key-2".to_string());
        p.observe([&old].into_iter());
        let order = |_: &&String| (0, 0);
        let pick = |p: &SigningPolicy, keys: &[&String]| {
            p.choose(keys, |k| k.as_str(), order).map(|k| (*k).clone())
        };
        // The new key is listed at 1 050.
        p.now = 1_050;
        p.observe([&old, &new].into_iter());
        assert_eq!(
            pick(&p, &[&old, &new]),
            Some(old.clone()),
            "inside the horizon"
        );
        assert!(!p.switch_due(&old));
        p.now = 1_149;
        assert_eq!(pick(&p, &[&old, &new]), Some(old.clone()));
        p.now = 1_150;
        assert!(p.switch_due(&old));
        assert_eq!(pick(&p, &[&old, &new]), Some(new.clone()), "at the horizon");

        // The old key unlisted before the horizon: the new one at once.
        let mut q = SigningPolicy {
            first_listed: BTreeMap::new(),
            switch_after: 100,
            now: 1_000,
        };
        q.observe([&old].into_iter());
        q.now = 1_010;
        q.observe([&old, &new].into_iter());
        q.now = 1_020;
        q.observe([&new].into_iter());
        assert!(
            !q.first_listed.contains_key(&old),
            "an unlisted key is forgotten"
        );
        assert_eq!(pick(&q, &[&new]), Some(new.clone()));
    }

    #[test]
    fn the_switch_horizon_is_at_least_the_did_cache_lifetime() {
        let base = crate::config::tests_example();
        let with = |extra: &str| {
            crate::config::BridgeConfig::parse(&format!(
                "{base}\n[vta]\ncontext = \"b\"\ncredential_env = \"X\"\n{extra}"
            ))
        };
        assert_eq!(
            with("").unwrap().vta.unwrap().signing_switch_after_secs,
            86_400
        );
        assert!(
            with("signing_switch_after_secs = 30").is_err(),
            "below the 60 s DID cache"
        );
        assert!(with("signing_switch_after_secs = 60").is_ok());
    }
    // ─── did:scid ───────────────────────────────────────────────────────

    const SCID: &str = "did:scid:vh:1:QmScid";
    const SCID_URL: &str = "did:scid:vh:1:QmScid?src=bridge.acme.example";
    const LOG: &str = "did:webvh:QmScid:bridge.acme.example";

    #[test]
    fn a_did_scid_bridge_finds_its_keys_among_the_log_named_records() {
        // The VTA names key records by the did:webvh log's method ids; the
        // did:scid identity uses them under the bare DID (VTI-KEY-161).
        for did in [SCID, SCID_URL] {
            assert_eq!(
                key_id_of(did, &format!("{LOG}#key-1")).as_deref(),
                Some("did:scid:vh:1:QmScid#key-1")
            );
            assert_eq!(
                key_id_of(did, "did:scid:vh:1:QmScid#key-2").as_deref(),
                Some("did:scid:vh:1:QmScid#key-2")
            );
            assert_eq!(key_id_of(did, "did:webvh:QmOther:x.example#key-1"), None);
        }
        // A did:webvh bridge is unchanged, and does not take did:scid ids.
        assert_eq!(
            key_id_of(LOG, &format!("{LOG}#key-1")).as_deref(),
            Some(format!("{LOG}#key-1").as_str())
        );
        assert_eq!(key_id_of(LOG, "did:scid:vh:1:QmScid#key-1"), None);
    }

    #[test]
    fn a_did_scid_document_lists_its_keys_under_the_bare_did() {
        let doc = json!({
            "id": SCID,
            "verificationMethod": [
                { "id": "#key-1", "type": "Multikey",
                  "publicKeyMultibase": "z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK" }
            ],
            "assertionMethod": ["#key-1"],
        });
        let listed = listed_keys(SCID_URL, &doc).unwrap();
        assert!(
            listed.signing.contains_key("did:scid:vh:1:QmScid#key-1"),
            "{:?}",
            listed.signing.keys().collect::<Vec<_>>()
        );
    }

    #[test]
    fn a_listed_key_over_the_length_limit_is_skipped_and_the_others_count() {
        let key = |id: &str, encoded: String| json!({ "id": id, "type": "Multikey", "publicKeyMultibase": encoded });
        // Hex text of a bare 32-byte key, and one just over the limit.
        let good = format!("f{}", "07".repeat(32));
        let long = format!("f{}", "0".repeat(vgi_core::MAX_MULTIKEY_CHARS));
        let doc = json!({
            "id": LOG,
            "verificationMethod": [key("#key-1", long.clone()), key("#key-2", good)],
            "assertionMethod": ["#key-1", "#key-2"],
            "keyAgreement": [key("#key-3", long)],
        });
        let listed = listed_keys(LOG, &doc).unwrap();
        assert_eq!(
            listed.signing.into_iter().collect::<Vec<_>>(),
            vec![(format!("{LOG}#key-2"), vec![7; 32])]
        );
        assert!(listed.agreement.is_empty());
    }

    #[test]
    fn a_did_scid_bundle_reconciles_and_keeps_its_src() {
        use affinidi_tdk::secrets_resolver::secrets::Secret;
        let mut sign = Secret::generate_ed25519(None, None);
        sign.id = format!("{SCID}#key-1");
        let mut agree = Secret::generate_x25519(None, None).unwrap();
        agree.id = format!("{SCID}#key-2");
        let entry = |s: &Secret, key_type| vta_sdk::did_secrets::SecretEntry {
            key_id: s.id.clone(),
            key_type,
            private_key_multibase: s.get_private_keymultibase().unwrap(),
        };
        let bundle = DidSecretsBundle {
            did: SCID_URL.to_string(),
            secrets: vec![
                entry(&sign, vta_sdk::keys::KeyType::Ed25519),
                entry(&agree, vta_sdk::keys::KeyType::X25519),
            ],
        };
        let doc = json!({
            "id": SCID,
            "verificationMethod": [
                { "id": format!("{SCID}#key-1"), "type": "Multikey",
                  "publicKeyMultibase": sign.get_public_keymultibase().unwrap() },
                { "id": format!("{SCID}#key-2"), "type": "Multikey",
                  "publicKeyMultibase": agree.get_public_keymultibase().unwrap() }
            ],
            "assertionMethod": [format!("{SCID}#key-1")],
            "keyAgreement": [format!("{SCID}#key-2")],
        });
        let (id, _) = reconcile(&bundle, None, &doc, &BTreeMap::new(), &policy()).unwrap();
        // Addressed with its src; keys under the bare DID.
        assert_eq!(id.did(), SCID_URL);
        assert_eq!(id.signing_key_id(), format!("{SCID}#key-1"));
        assert_eq!(id.messaging_secrets().len(), 2);
        // The git trailer names the key with the src a verifier needs.
        assert_eq!(
            id.git_signing_key().unwrap().verification_method,
            format!("{SCID_URL}#key-1")
        );
    }
}
