//! Reaching the Trust Registry: which binding to use, and the bindings.
//!
//! The registry's DID document advertises one service per binding it serves:
//! `#tsp` and `#didcomm` (whose endpoints are the registry's **mediator DID**)
//! and, optionally, `#rest` (a base URL). [`discover_registry_route`] picks
//! the highest-preference binding present in both that document and this
//! build — TSP, then DIDComm, then HTTPS — so a registry that publishes no
//! REST service at all is queried over a mediator instead.
//!
//! # Who asks, and why the answer can be believed
//!
//! Over the mediator bindings a query has to come *from* a DID, so the reply
//! has somewhere to go: **a fresh `did:peer:2` per run**
//! ([`Registry::ephemeral`]). It is generated in memory when the first query
//! is sent, carries a DIDComm service naming the registry's mediator so
//! replies route back, and is never written anywhere: not to disk, not to a
//! log, not to the environment. It identifies nothing and is trusted for
//! nothing — it is a return address. The mediator accepts it only if it
//! admits unknown DIDs; one that refuses it fails the query, and so the
//! check, closed.
//!
//! The sender's identity is not what makes the answer trustworthy. That rests
//! on the **registry's** key: a reply is accepted only when the binding
//! authenticated it as the registry DID and it answers the query sent.
//!
//! - **DIDComm:** the raw envelope must be authcrypt (`ECDH-1PU`) whose
//!   protected header's `skid` is the registry's key *and* whose `apu` — the
//!   party info the key agreement actually binds — names that same key
//!   ([`authcrypt_sender_kid`]). The unpacked message must then report that
//!   key as its sender, `from` must name the registry, and any signature on
//!   it must be the registry's. The registry does not sign its replies today
//!   (authcrypt is the proof of origin); a signature by anyone else refuses
//!   the reply.
//! - **TSP:** the sender VID the message's signature verified against must be
//!   the registry DID.
//!
//! Each query goes out under a fresh random id (UUID v4 from the OS CSPRNG),
//! whatever id the client chose, and a reply must carry that id as its
//! thread. Anything else — a correlated reply from some other DID, a problem
//! report nobody authenticated — is ignored, and a query that never gets a
//! proven answer times out as `registryUnavailable`, never as a pass.
//!
//! # Querying as a caller's own DID
//!
//! A caller that already holds a stable DID and a live mediator session —
//! the bridge — queries through [`Registry::over_channel`] instead, so its
//! queries go out as its own DID on the socket it already has (the mediator
//! permits one websocket per DID). The channel receives replies already
//! unpacked, so it cannot re-check the envelope header above; it relies on
//! the messaging SDK's own binding of the authcrypt sender to the key used
//! (affinidi-messaging-sdk 0.27.2 / affinidi-messaging-didcomm 0.15.9 and
//! later, which this crate requires). verify-trust still gives every channel
//! query a fresh random id, requires the reply to answer it, and latches the
//! first transport failure for the rest of the check.
//!
//! Over HTTPS the answer carries no signature, as before: trust rests on
//! reaching the endpoint the registry's DID document names (or the explicit
//! `--registry-url` override).

use std::sync::Arc;
#[cfg(any(feature = "didcomm", feature = "tsp"))]
use std::time::Duration;

use anyhow::{Context, Result, bail};
use serde_json::Value;
use trql_client::{
    HttpsTransport, HttpsTransportConfig, ServiceCapabilities, TransportChoice, TransportKind,
    TrqlClient, TrqlError, TrqlTransport,
};
use trust_tasks_trql::TrustTask;

#[cfg(any(feature = "didcomm", feature = "tsp"))]
pub use mediated::EphemeralIdentity;

/// The bindings this build can query over, in preference order.
///
/// HTTPS is always present; DIDComm and TSP follow the crate features of the
/// same names (both default).
#[must_use]
// The pushes are feature-gated, which `vec![]` cannot express.
#[allow(clippy::vec_init_then_push)]
pub fn supported_transports() -> Vec<TransportKind> {
    let mut kinds = Vec::with_capacity(3);
    #[cfg(feature = "tsp")]
    kinds.push(TransportKind::Tsp);
    #[cfg(feature = "didcomm")]
    kinds.push(TransportKind::Didcomm);
    kinds.push(TransportKind::Https);
    kinds
}

/// Which binding to use: the strict preference order, or one named binding.
///
/// `Auto` takes the highest-preference binding the registry advertises and
/// this build speaks (TSP, then DIDComm, then HTTPS). There is **no
/// fallback**: if that binding then fails — a mediator that refuses the run's
/// DID, say — the query fails; it is never retried over a lower one. A named
/// binding is used only if the registry advertises it and this build speaks
/// it; otherwise the run fails, naming both sides.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, clap::ValueEnum)]
pub enum TransportSelector {
    /// TSP, then DIDComm, then HTTPS — whichever is advertised first.
    #[default]
    Auto,
    /// TSP only.
    Tsp,
    /// DIDComm only.
    Didcomm,
    /// HTTPS only: the `#rest` endpoint the DID document names.
    Https,
}

impl TransportSelector {
    /// The one binding this names; `None` for `Auto`.
    #[must_use]
    pub fn kind(self) -> Option<TransportKind> {
        match self {
            Self::Auto => None,
            Self::Tsp => Some(TransportKind::Tsp),
            Self::Didcomm => Some(TransportKind::Didcomm),
            Self::Https => Some(TransportKind::Https),
        }
    }
}

impl std::fmt::Display for TransportSelector {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self.kind() {
            Some(kind) => write!(f, "{kind}"),
            None => f.write_str("auto"),
        }
    }
}

/// The binding `selector` picks from `caps`, given what `ours` can build.
///
/// `Auto` is [`select_route`]. A named binding must be in `ours` and
/// advertised in `caps` (with a mediator DID for TSP/DIDComm); anything else
/// is an error that names what each side offers — never a quiet substitute.
pub fn choose_route(
    caps: &ServiceCapabilities,
    selector: TransportSelector,
    ours: &[TransportKind],
) -> Result<TransportChoice> {
    let Some(kind) = selector.kind() else {
        return Ok(select_route(caps, ours)?);
    };
    if !ours.contains(&kind) {
        bail!(
            "transport {kind} was requested, but this verifier cannot query over it \
             (it speaks: {})",
            list(ours)
        );
    }
    let Some(endpoint) = caps.endpoint(kind) else {
        bail!(
            "transport {kind} was requested, but the registry's DID document advertises no \
             {kind} service (it advertises: {})",
            list(&caps.advertised())
        );
    };
    if kind != TransportKind::Https && !endpoint.starts_with("did:") {
        bail!(
            "transport {kind} was requested, but the registry's {kind} endpoint {endpoint} is \
             not a mediator DID"
        );
    }
    Ok(TransportChoice::new(kind, endpoint))
}

fn list(kinds: &[TransportKind]) -> String {
    if kinds.is_empty() {
        return "nothing".to_string();
    }
    kinds
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>()
        .join(", ")
}

/// Discover how to reach `registry_did`: resolve its DID document and pick
/// the binding `selector` asks for among those in both it and `ours` (see
/// [`choose_route`]).
///
/// There is deliberately **no fallback to guessing a URL from the DID's
/// domain**: a wrong host is one whose authorization answers we would
/// believe. A registry that advertises nothing usable is an error, and
/// `--registry-url` is the explicit override.
pub async fn discover_registry_route(
    tdk: &affinidi_tdk::TDK,
    registry_did: &str,
    selector: TransportSelector,
    ours: &[TransportKind],
) -> Result<TransportChoice> {
    let response = tdk
        .did_resolver()
        .resolve(registry_did)
        .await
        .map_err(|e| anyhow::anyhow!("could not resolve registry DID {registry_did}: {e}"))?;
    let doc = serde_json::to_value(&response.doc)
        .with_context(|| format!("DID document for {registry_did} did not serialize"))?;
    let choice = choose_route(&ServiceCapabilities::from_document(&doc), selector, ours)
        .with_context(|| format!("no usable Trust Registry transport on {registry_did}"))?;
    tracing::debug!(kind = %choice.kind, endpoint = %choice.endpoint, "selected registry binding");
    Ok(choice)
}

/// The highest-preference binding advertised in `caps` that `ours` can
/// construct.
///
/// A TSP or DIDComm endpoint must be a DID (the mediator's); one that is not
/// cannot be routed to, so that binding is passed over for the next one
/// rather than handed to a transport as if it were an address. When nothing
/// is left the error names both sides' bindings.
pub fn select_route(
    caps: &ServiceCapabilities,
    ours: &[TransportKind],
) -> Result<TransportChoice, TrqlError> {
    let mut remaining = ours.to_vec();
    loop {
        let choice = caps.select(&remaining)?;
        match choice.kind {
            TransportKind::Https => return Ok(choice),
            _ if choice.endpoint.starts_with("did:") => return Ok(choice),
            kind => {
                tracing::warn!(
                    %kind,
                    endpoint = %choice.endpoint,
                    "registry advertises a {kind} endpoint that is not a mediator DID; skipping it"
                );
                remaining.retain(|k| *k != kind);
            }
        }
    }
}

/// A channel to the registry owned by the caller, for [`Registry::over_channel`].
///
/// The bridge implements this over its existing mediator session, so its
/// queries go out as its own DID on the socket it already holds.
///
/// # Security
///
/// **Implementing this trait is security-critical.** verify-trust does not
/// see the transport envelope on this path, so it cannot check who sent a
/// reply: the channel is the only thing standing between a forged answer and
/// an authorization verdict. An implementation **MUST** return from
/// [`exchange`](Self::exchange) only a reply whose *transport-verified*
/// sender is the registry DID it was sent to — authenticated by the
/// registry's own key (for DIDComm, authcrypt whose sender the key agreement
/// actually used, never a sender merely claimed in a header or the body) —
/// and **MUST** drop anything else (unauthenticated, anoncrypt, another
/// sender) rather than return it. A channel that
/// cannot prove the sender must not be used with [`Registry::over_channel`].
#[async_trait::async_trait]
pub trait RegistryChannel: Send + Sync {
    /// The binding this channel speaks.
    fn kind(&self) -> TransportKind;

    /// The DID queries are sent as. Stamped as the documents' `issuer`, which
    /// the registry checks against the transport-authenticated sender.
    fn sender_did(&self) -> &str;

    /// Send the Trust Task `request` document to `recipient` and return the
    /// reply document.
    ///
    /// **Contract:** return only a reply that the transport authenticated as
    /// sent by `recipient` — a verified sender whose key the key agreement
    /// actually used — and whose `threadId` is the request's `id`. Everything
    /// above this (the tuple echo, the verdict) assumes it. The wait must be
    /// finite: a registry that never answers is a [`TrqlError::Timeout`].
    async fn exchange(&self, recipient: &str, request: Value) -> Result<Value, TrqlError>;
}

/// [`TrqlTransport`] over a [`RegistryChannel`], in JSON so the channel's
/// owner needs no `trust-tasks-rs`.
///
/// Every query goes out under a fresh random id (whatever the client chose),
/// a reply must carry that id as its thread, and the first transport failure
/// or timeout is latched: later queries in the same check fail at once with
/// it rather than each waiting out their own timeout.
struct ChannelTransport {
    channel: Arc<dyn RegistryChannel>,
    failed: std::sync::Mutex<Option<String>>,
}

impl ChannelTransport {
    fn new(channel: Arc<dyn RegistryChannel>) -> Self {
        Self {
            channel,
            failed: std::sync::Mutex::new(None),
        }
    }

    fn latched(&self) -> std::sync::MutexGuard<'_, Option<String>> {
        self.failed.lock().unwrap_or_else(|p| p.into_inner())
    }
}

#[async_trait::async_trait]
impl TrqlTransport for ChannelTransport {
    fn kind(&self) -> TransportKind {
        self.channel.kind()
    }

    async fn exchange(&self, mut request: TrustTask<Value>) -> Result<TrustTask<Value>, TrqlError> {
        let kind = self.channel.kind();
        if let Some(why) = self.latched().clone() {
            return Err(TrqlError::Transport { kind, detail: why });
        }
        let recipient = request.recipient.clone().ok_or_else(|| {
            TrqlError::Config("request document has no recipient to route to".to_string())
        })?;
        let client_id = std::mem::replace(&mut request.id, random_task_id());
        let sent_id = request.id.clone();
        let body = serde_json::to_value(&request)
            .map_err(|e| TrqlError::Contract(format!("request did not serialize: {e}")))?;
        let reply = match self.channel.exchange(&recipient, body).await {
            Ok(reply) => reply,
            Err(e @ (TrqlError::Timeout { .. } | TrqlError::Transport { .. })) => {
                *self.latched() = Some(format!("an earlier registry query failed: {e}"));
                return Err(e);
            }
            Err(e) => return Err(e),
        };
        let mut reply: TrustTask<Value> = serde_json::from_value(reply)
            .map_err(|e| TrqlError::Contract(format!("reply is not a Trust Task document: {e}")))?;
        if reply.thread_id.as_deref() != Some(sent_id.as_str()) {
            return Err(TrqlError::Contract(format!(
                "reply threadId {:?} does not answer request {sent_id}",
                reply.thread_id
            )));
        }
        reply.thread_id = Some(client_id);
        Ok(reply)
    }
}

/// A Trust Task id from the OS CSPRNG (UUID v4).
pub(crate) fn random_task_id() -> String {
    format!("urn:uuid:{}", uuid::Uuid::new_v4())
}

/// How verify-trust queries the registry for one run: the client, and the
/// session behind it when there is one.
pub struct Registry {
    client: TrqlClient,
    kind: TransportKind,
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    session: Option<Arc<mediated::MediatedTransport>>,
}

impl std::fmt::Debug for Registry {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Registry")
            .field("kind", &self.kind)
            .finish_non_exhaustive()
    }
}

impl Registry {
    /// Query over HTTPS, at `url` (`POST <url>/trust-tasks`), for a URL
    /// taken from the registry's DID document: the transport refuses
    /// loopback, private, link-local and other non-public addresses.
    pub fn https(url: &str, registry_did: &str) -> Result<Self> {
        Self::https_with(HttpsTransportConfig::new(url), registry_did)
    }

    /// Query over HTTPS at a URL the operator configured (`--registry-url`,
    /// the bridge's registry override), which may name a registry on a
    /// private network or on this machine, so non-public addresses are
    /// allowed. Never pass a URL taken from a DID document here.
    pub fn https_configured(url: &str, registry_did: &str) -> Result<Self> {
        Self::https_with(
            HttpsTransportConfig::new(url).with_allow_non_public_addresses(true),
            registry_did,
        )
    }

    fn https_with(config: HttpsTransportConfig, registry_did: &str) -> Result<Self> {
        let transport = HttpsTransport::new(config)?;
        Ok(Self {
            client: TrqlClient::new(Arc::new(transport), registry_did),
            kind: TransportKind::Https,
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            session: None,
        })
    }

    /// Query through a channel the caller owns (the bridge's session), as the
    /// channel's DID ([`RegistryChannel::sender_did`] is stamped as each
    /// document's `issuer`).
    ///
    /// # Security
    ///
    /// The verdict is only as trustworthy as `channel`: this constructor
    /// cannot check that replies came from `registry_did`. The channel
    /// **MUST** meet [`RegistryChannel`]'s security contract — deliver only
    /// replies whose transport-verified sender is `registry_did`.
    pub fn over_channel(channel: Arc<dyn RegistryChannel>, registry_did: &str) -> Self {
        let kind = channel.kind();
        let sender = channel.sender_did().to_string();
        Self {
            client: TrqlClient::new(Arc::new(ChannelTransport::new(channel)), registry_did)
                .with_client_did(sender),
            kind,
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            session: None,
        }
    }

    /// Query over an arbitrary transport — tests only. A real transport must
    /// prove every reply came from the registry; this constructor cannot
    /// check that it does.
    #[doc(hidden)]
    pub fn with_transport(transport: Arc<dyn TrqlTransport>, registry_did: &str) -> Self {
        Self {
            kind: transport.kind(),
            client: TrqlClient::new(transport, registry_did),
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            session: None,
        }
    }

    /// Query over the TSP or DIDComm binding at `route`, as a fresh
    /// `did:peer:2` generated for this run (see the module docs).
    ///
    /// Nothing is generated or connected here: the identity is minted and the
    /// session opened when the first query is sent, so a range with nothing to
    /// ask about never touches the mediator. A session that cannot be opened
    /// fails every query with the reason — `registryUnavailable` per signer,
    /// never a pass.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    pub fn ephemeral(
        tdk: &affinidi_tdk::TDK,
        route: &TransportChoice,
        registry_did: &str,
    ) -> Result<Self> {
        Self::ephemeral_with_timeout(tdk, route, registry_did, None)
    }

    /// [`Registry::ephemeral`], waiting at most `reply_timeout` (default
    /// 30s) for each answer — for tests that expect none.
    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[doc(hidden)]
    pub fn ephemeral_with_timeout(
        tdk: &affinidi_tdk::TDK,
        route: &TransportChoice,
        registry_did: &str,
        reply_timeout: Option<Duration>,
    ) -> Result<Self> {
        let mut transport = mediated::MediatedTransport::new(
            tdk.get_shared_state(),
            route.kind,
            &route.endpoint,
            registry_did,
        )?;
        if let Some(timeout) = reply_timeout {
            transport = transport.with_reply_timeout(timeout);
        }
        let transport = Arc::new(transport);
        Ok(Self {
            client: TrqlClient::new(transport.clone(), registry_did),
            kind: route.kind,
            session: Some(transport),
        })
    }

    /// The client for `route`: HTTPS directly, the mediator bindings as an
    /// ephemeral sender ([`Registry::ephemeral`]).
    pub fn for_route(
        tdk: &affinidi_tdk::TDK,
        route: &TransportChoice,
        registry_did: &str,
    ) -> Result<Self> {
        match route.kind {
            TransportKind::Https => Self::https(&route.endpoint, registry_did),
            #[cfg(any(feature = "didcomm", feature = "tsp"))]
            _ => Self::ephemeral(tdk, route, registry_did),
            #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
            kind => {
                let _ = tdk;
                bail!("this verify-trust was built without the {kind} binding")
            }
        }
    }

    /// The binding in use.
    #[must_use]
    pub fn kind(&self) -> TransportKind {
        self.kind
    }

    /// The query client, for a caller asking something other than the
    /// commit check (the bridge's start-up grant probe).
    #[must_use]
    pub fn client(&self) -> &TrqlClient {
        &self.client
    }

    /// End the run's session, if one was opened: the websocket closes and the
    /// ephemeral keys are dropped from the resolver. Idempotent.
    pub async fn close(&self) {
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        if let Some(session) = &self.session {
            session.close().await;
        }
    }
}

/// Bind an authcrypt envelope's sender key id to the key agreement actually
/// used, and return that key id.
///
/// A DIDComm authcrypt JWE names its sender twice in the protected header:
/// `skid`, the key id a recipient looks up, and `apu`, the PartyUInfo the
/// ECDH-1PU key agreement is computed over. Only `apu` is bound by the key
/// agreement, so a key id is believed here only when both name the same key:
/// `alg` is `ECDH-1PU…`, `skid` and `apu` are present, and
/// `base64url(apu)` decodes to exactly `skid`. A sender naming either member
/// outside the protected header (the `unprotected` or per-recipient header,
/// where it would not be integrity-protected) is refused outright.
///
/// Anything else — anoncrypt, a plaintext or signed-only message, a header
/// that does not parse — is not an authenticated sender and is an error.
pub fn authcrypt_sender_kid(packed: &str) -> Result<String, String> {
    use base64::Engine;
    use base64::engine::general_purpose::URL_SAFE_NO_PAD;

    const SENDER_MEMBERS: [&str; 4] = ["alg", "skid", "apu", "epk"];

    let jwe: Value =
        serde_json::from_str(packed).map_err(|e| format!("not a JSON-serialized JWE: {e}"))?;
    let protected = jwe
        .get("protected")
        .and_then(Value::as_str)
        .ok_or("not a JWE: no protected header")?;
    let header: Value = URL_SAFE_NO_PAD
        .decode(protected.trim_end_matches('='))
        .map_err(|e| format!("protected header is not base64url: {e}"))
        .and_then(|b| {
            serde_json::from_slice(&b).map_err(|e| format!("protected header is not JSON: {e}"))
        })?;
    let unprotected = std::iter::once(jwe.get("unprotected")).chain(
        jwe.get("recipients")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .map(|r| r.get("header")),
    );
    for h in unprotected.flatten() {
        if let Some(m) = SENDER_MEMBERS.iter().find(|m| h.get(**m).is_some()) {
            return Err(format!("`{m}` appears outside the protected header"));
        }
    }
    let alg = header.get("alg").and_then(Value::as_str).unwrap_or("");
    if !alg.starts_with("ECDH-1PU") {
        return Err(format!("not authcrypt (alg {alg:?})"));
    }
    let skid = header
        .get("skid")
        .and_then(Value::as_str)
        .ok_or("authcrypt without skid")?;
    let apu = header
        .get("apu")
        .and_then(Value::as_str)
        .ok_or("authcrypt without apu")?;
    let apu = URL_SAFE_NO_PAD
        .decode(apu.trim_end_matches('='))
        .map_err(|e| format!("apu is not base64url: {e}"))?;
    if apu != skid.as_bytes() {
        return Err(format!(
            "skid {skid} is not the key the key agreement names (apu {:?})",
            String::from_utf8_lossy(&apu)
        ));
    }
    Ok(skid.to_string())
}

/// The DID part of a DID URL (`did:x:y#key-1` → `did:x:y`).
#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
fn did_of(did_url: &str) -> &str {
    did_url.split_once('#').map_or(did_url, |(did, _)| did)
}

/// Whether a mediator-delivered reply is one we may believe: the binding
/// proved it came from `registry_did`, and it answers `request_id`.
///
/// Pure, so the rule every binding applies is tested once. `authenticated_as`
/// is the sender the transport *proved* (the DIDComm authcrypt key's DID, or
/// the TSP-verified sender VID) — `None` for anything anonymous. `claimed_from`
/// is the plaintext sender header where the binding has one.
#[cfg_attr(not(any(feature = "didcomm", feature = "tsp")), allow(dead_code))]
pub(crate) fn accept_reply(
    authenticated_as: Option<&str>,
    claimed_from: Option<&str>,
    registry_did: &str,
    document: &TrustTask<Value>,
    request_id: &str,
) -> Result<(), String> {
    let Some(proven) = authenticated_as else {
        return Err("reply was not authenticated to any sender".to_string());
    };
    if did_of(proven) != registry_did {
        return Err(format!(
            "reply was authenticated as {}, not the registry {registry_did}",
            did_of(proven)
        ));
    }
    if let Some(claimed) = claimed_from
        && did_of(claimed) != registry_did
    {
        return Err(format!(
            "reply claims to be from {claimed}, not the registry {registry_did}"
        ));
    }
    if document.thread_id.as_deref() != Some(request_id) {
        return Err(format!(
            "reply threadId {:?} does not answer request {request_id}",
            document.thread_id
        ));
    }
    Ok(())
}

#[cfg(any(feature = "didcomm", feature = "tsp"))]
mod mediated {
    //! The TSP and DIDComm bindings, as a fresh `did:peer:2` on the
    //! registry's mediator.

    use super::*;

    use affinidi_tdk::common::TDKSharedState;
    use affinidi_tdk::dids::{DID, KeyType, PeerKeyRole};
    use affinidi_tdk::messaging::ATM;
    use affinidi_tdk::messaging::config::ATMConfig;
    use affinidi_tdk::messaging::profiles::ATMProfile;
    use affinidi_tdk::secrets_resolver::SecretsResolver;
    use affinidi_tdk::secrets_resolver::secrets::Secret;
    use tokio::time::Instant;

    /// `trust-tasks-didcomm`'s envelope message type (0.21 line).
    #[cfg_attr(not(feature = "didcomm"), allow(dead_code))]
    pub(crate) const DIDCOMM_ENVELOPE_TYPE: &str =
        "https://trusttasks.org/binding/didcomm/0.1/envelope";
    /// `trust-tasks-tsp`'s envelope `type` (0.21 line).
    #[cfg_attr(not(feature = "tsp"), allow(dead_code))]
    pub(crate) const TSP_ENVELOPE_TYPE: &str = "https://trusttasks.org/binding/tsp/0.1/envelope";
    /// DIDComm problem reports: how a mediator says it refused a message.
    #[cfg(feature = "didcomm")]
    const PROBLEM_REPORT_TYPE: &str = "https://didcomm.org/report-problem/2.0/problem-report";

    /// Connecting to the mediator (resolve, authenticate, websocket).
    const CONNECT_TIMEOUT: Duration = Duration::from_secs(30);
    /// Waiting for the registry's answer to one query (or to a TSP
    /// relationship invite). A registry that answers at all answers in well
    /// under a second; this bounds how long a mediator that silently drops
    /// the query can hold the check.
    const REPLY_TIMEOUT: Duration = Duration::from_secs(30);
    /// One pickup poll.
    const POLL: Duration = Duration::from_secs(5);
    /// The run identity's profile alias in the SDK.
    const PROFILE_ALIAS: &str = "verify-trust";

    /// A per-run `did:peer:2`: an Ed25519 key (V) and an X25519 key (E), and
    /// a DIDComm service whose endpoint is the mediator DID the replies are
    /// to be routed through.
    ///
    /// The keys exist only in this value and in the in-memory secrets
    /// resolver the session hands them to; `Debug` prints the DID alone.
    pub struct EphemeralIdentity {
        did: String,
        pub(crate) secrets: Vec<Secret>,
    }

    impl std::fmt::Debug for EphemeralIdentity {
        fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.debug_struct("EphemeralIdentity")
                .field("did", &self.did)
                .finish_non_exhaustive()
        }
    }

    impl EphemeralIdentity {
        /// A fresh identity whose replies route through `mediator_did`.
        pub fn generate(mediator_did: &str) -> Result<Self> {
            let (did, secrets) = DID::generate_did_peer(
                vec![
                    (PeerKeyRole::Verification, KeyType::Ed25519),
                    (PeerKeyRole::Encryption, KeyType::X25519),
                ],
                Some(mediator_did.to_string()),
            )
            .map_err(|e| anyhow::anyhow!("generating the run's did:peer: {e}"))?;
            Ok(Self { did, secrets })
        }

        /// The DID.
        #[must_use]
        pub fn did(&self) -> &str {
            &self.did
        }
    }

    /// An open session: the messaging SDK, and the run identity's profile on
    /// the mediator.
    struct Session {
        atm: ATM,
        profile: Arc<ATMProfile>,
        #[cfg_attr(not(feature = "didcomm"), allow(dead_code))]
        did: String,
        secret_ids: Vec<String>,
    }

    #[derive(Default)]
    struct State {
        session: Option<Session>,
        /// Why queries now fail without being sent: the session could not be
        /// opened, or an earlier query went unanswered. Set once, never
        /// cleared — a mediator that refused or dropped one query is not
        /// asked again in the same run, so a range with many signers fails in
        /// one timeout rather than one per signer.
        failed: Option<String>,
        closed: bool,
    }

    /// [`TrqlTransport`] for the TSP and DIDComm bindings, as an ephemeral
    /// sender, checking every reply with [`accept_reply`].
    pub(crate) struct MediatedTransport {
        kind: TransportKind,
        mediator_did: String,
        registry_did: String,
        shared: Arc<TDKSharedState>,
        state: tokio::sync::Mutex<State>,
        reply_timeout: Duration,
        /// The last run DID minted, so a test can check its keys are gone.
        #[cfg(test)]
        pub(crate) last_did: std::sync::Mutex<Option<String>>,
    }

    impl MediatedTransport {
        pub(crate) fn new(
            shared: Arc<TDKSharedState>,
            kind: TransportKind,
            mediator_did: &str,
            registry_did: &str,
        ) -> Result<Self> {
            match kind {
                #[cfg(feature = "didcomm")]
                TransportKind::Didcomm => {}
                #[cfg(feature = "tsp")]
                TransportKind::Tsp => {}
                other => bail!("the {other} binding is not a mediator binding in this build"),
            }
            if !mediator_did.starts_with("did:") {
                bail!("the {kind} endpoint {mediator_did} is not a mediator DID");
            }
            Ok(Self {
                kind,
                mediator_did: mediator_did.to_string(),
                registry_did: registry_did.to_string(),
                shared,
                state: tokio::sync::Mutex::new(State::default()),
                reply_timeout: REPLY_TIMEOUT,
                #[cfg(test)]
                last_did: std::sync::Mutex::new(None),
            })
        }

        fn transport_error(&self, detail: impl Into<String>) -> TrqlError {
            TrqlError::Transport {
                kind: self.kind,
                detail: detail.into(),
            }
        }

        /// Mint the run identity, connect it to the mediator, and (TSP) form
        /// the relationship with the registry. On any failure the keys are
        /// dropped from the resolver and the SDK is shut down before the
        /// error is returned.
        async fn open(&self) -> Result<Session, String> {
            let identity =
                EphemeralIdentity::generate(&self.mediator_did).map_err(|e| e.to_string())?;
            let did = identity.did.clone();
            #[cfg(test)]
            {
                *self.last_did.lock().unwrap_or_else(|p| p.into_inner()) = Some(did.clone());
            }
            let secret_ids: Vec<String> = identity.secrets.iter().map(|s| s.id.clone()).collect();
            for secret in identity.secrets {
                self.shared.secrets_resolver().insert(secret).await;
            }
            let forget_keys = || async {
                for id in &secret_ids {
                    let _ = self.shared.secrets_resolver().remove_secret(id).await;
                }
            };

            let atm = match ATMConfig::builder().build() {
                Ok(config) => ATM::new(config, Arc::clone(&self.shared))
                    .await
                    .map_err(|e| format!("messaging SDK: {e}")),
                Err(e) => Err(format!("messaging config: {e}")),
            };
            let atm = match atm {
                Ok(atm) => atm,
                Err(e) => {
                    forget_keys().await;
                    return Err(e);
                }
            };
            let profile = match self.connect(&atm, &did).await {
                Ok(p) => p,
                Err(e) => {
                    let _ = atm.profile_remove(PROFILE_ALIAS).await;
                    atm.graceful_shutdown().await;
                    forget_keys().await;
                    return Err(e);
                }
            };
            let session = Session {
                atm,
                profile,
                did,
                secret_ids,
            };
            #[cfg(feature = "tsp")]
            if self.kind == TransportKind::Tsp
                && let Err(e) = self.form_relationship(&session).await
            {
                close_session(&self.shared, session).await;
                return Err(e);
            }
            Ok(session)
        }

        /// Register the run identity's profile and open its websocket.
        async fn connect(&self, atm: &ATM, did: &str) -> Result<Arc<ATMProfile>, String> {
            let profile = ATMProfile::new(
                atm,
                Some(PROFILE_ALIAS.to_string()),
                did.to_string(),
                Some(self.mediator_did.clone()),
            )
            .await
            .map_err(|e| format!("mediator {}: {e}", self.mediator_did))?;
            let profile = atm
                .profile_add(&profile, false)
                .await
                .map_err(|e| format!("messaging profile: {e}"))?;
            // DIDComm frames are taken packed, so the envelope's sender
            // binding can be checked before it is unpacked
            // (`authcrypt_sender_kid`); TSP frames arrive packed either way.
            let connect = async {
                if self.kind == TransportKind::Didcomm {
                    atm.profile_start_live_streaming(&profile, false, true)
                        .await
                } else {
                    atm.profile_enable_websocket(&profile).await
                }
            };
            match tokio::time::timeout(CONNECT_TIMEOUT, connect).await {
                Ok(Ok(())) => Ok(profile),
                Ok(Err(e)) => Err(format!(
                    "mediator {} did not accept this run's ephemeral DID — it must admit DIDs \
                     it has not seen (acl mode explicit_deny, and a global_acl_default \
                     granting LOCAL): {e}",
                    self.mediator_did
                )),
                Err(_) => Err(format!(
                    "mediator {} did not answer within {}s",
                    self.mediator_did,
                    CONNECT_TIMEOUT.as_secs()
                )),
            }
        }

        pub(crate) fn with_reply_timeout(mut self, timeout: Duration) -> Self {
            self.reply_timeout = timeout;
            self
        }

        pub(crate) async fn close(&self) {
            let mut state = self.state.lock().await;
            state.closed = true;
            if let Some(session) = state.session.take() {
                close_session(&self.shared, session).await;
            }
        }
    }

    async fn close_session(shared: &TDKSharedState, session: Session) {
        let _ = session.atm.profile_remove(PROFILE_ALIAS).await;
        session.atm.graceful_shutdown().await;
        for id in &session.secret_ids {
            let _ = shared.secrets_resolver().remove_secret(id).await;
        }
    }

    #[async_trait::async_trait]
    impl TrqlTransport for MediatedTransport {
        fn kind(&self) -> TransportKind {
            self.kind
        }

        async fn exchange(
            &self,
            mut request: TrustTask<Value>,
        ) -> Result<TrustTask<Value>, TrqlError> {
            // One exchange at a time: the session has one pickup stream, and
            // queries are sequential anyway.
            let mut state = self.state.lock().await;
            if let Some(why) = &state.failed {
                return Err(self.transport_error(why.clone()));
            }
            if state.closed {
                return Err(self.transport_error("the registry session is closed"));
            }
            if state.session.is_none() {
                match self.open().await {
                    Ok(session) => {
                        tracing::debug!(
                            kind = %self.kind,
                            mediator = %self.mediator_did,
                            "opened an ephemeral registry session"
                        );
                        state.session = Some(session);
                    }
                    Err(e) => {
                        state.failed = Some(e.clone());
                        return Err(self.transport_error(e));
                    }
                }
            }
            let Some(session) = state.session.as_ref() else {
                return Err(self.transport_error("no registry session"));
            };
            // The client's id is not assumed unguessable (trql-client falls
            // back to a clock-and-counter id in some builds). Every query goes
            // out under a fresh random id, the reply must answer that id, and
            // the client is handed back the correlation it expects.
            let client_id = std::mem::replace(&mut request.id, random_task_id());
            let result = match self.kind {
                #[cfg(feature = "didcomm")]
                TransportKind::Didcomm => self.didcomm_exchange(session, request).await,
                #[cfg(feature = "tsp")]
                TransportKind::Tsp => self.tsp_exchange(session, request).await,
                other => Err(self.transport_error(format!("{other} is not a mediator binding"))),
            };
            if let Err(e @ (TrqlError::Timeout { .. } | TrqlError::Transport { .. })) = &result {
                state.failed = Some(format!("an earlier registry query failed: {e}"));
            }
            result.map(|mut reply| {
                reply.thread_id = Some(client_id);
                reply
            })
        }
    }

    #[cfg(feature = "didcomm")]
    impl MediatedTransport {
        async fn didcomm_exchange(
            &self,
            session: &Session,
            request: TrustTask<Value>,
        ) -> Result<TrustTask<Value>, TrqlError> {
            use affinidi_tdk::didcomm::Message;

            let request_id = request.id.clone();
            let body = serde_json::to_value(&request)
                .map_err(|e| TrqlError::Contract(format!("request did not serialize: {e}")))?;
            let envelope_id = uuid::Uuid::new_v4().to_string();
            let envelope =
                Message::build(envelope_id.clone(), DIDCOMM_ENVELOPE_TYPE.to_string(), body)
                    .from(session.did.clone())
                    .to(self.registry_did.clone())
                    .thid(request_id.clone())
                    .finalize();
            let (packed, _) = session
                .atm
                .pack_encrypted(
                    &envelope,
                    &self.registry_did,
                    Some(&session.did),
                    Some(&session.did),
                )
                .await
                .map_err(|e| self.transport_error(format!("packing for the registry: {e}")))?;
            session
                .atm
                .forward_and_send_message(
                    &session.profile,
                    false,
                    &packed,
                    Some(&envelope_id),
                    &self.mediator_did,
                    &self.registry_did,
                    None,
                    None,
                    false,
                )
                .await
                .map_err(|e| {
                    self.transport_error(format!(
                        "mediator {} refused the query: {e}",
                        self.mediator_did
                    ))
                })?;

            let deadline = Instant::now() + self.reply_timeout;
            loop {
                let wait = deadline.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    return Err(TrqlError::Timeout {
                        kind: self.kind,
                        waited_secs: self.reply_timeout.as_secs(),
                    });
                }
                let packed = session
                    .atm
                    .message_pickup()
                    .live_stream_next_packed(&session.profile, Some(wait.min(POLL)), true)
                    .await
                    .map_err(|e| self.transport_error(format!("pickup: {e}")))?;
                let Some(packed) = packed else {
                    continue;
                };
                match self.proven_didcomm(session, &packed).await {
                    Ok(Proven::Reply(message)) => {
                        let document: TrustTask<Value> = match serde_json::from_value(message.body)
                        {
                            Ok(d) => d,
                            Err(e) => {
                                tracing::warn!("ignoring a malformed Trust Task envelope: {e}");
                                continue;
                            }
                        };
                        // The binding and the key agreement are checked; the
                        // sender here is the proven registry key.
                        match accept_reply(
                            message.from.as_deref(),
                            message.from.as_deref(),
                            &self.registry_did,
                            &document,
                            &request_id,
                        ) {
                            Ok(()) => return Ok(document),
                            Err(why) => tracing::warn!("ignoring a DIDComm reply: {why}"),
                        }
                    }
                    Ok(Proven::Refusal(detail)) => return Err(self.transport_error(detail)),
                    Err(why) => tracing::warn!("ignoring a DIDComm message: {why}"),
                }
            }
        }

        /// Unpack `packed` only if its sender is proven to be the registry
        /// (or, for a problem report, the registry's mediator), and classify
        /// it. `Err`: not proven — ignore it; it must not end the query.
        async fn proven_didcomm(&self, session: &Session, packed: &str) -> Result<Proven, String> {
            let skid = authcrypt_sender_kid(packed)?;
            let sender = did_of(&skid).to_string();
            let from_registry = sender == self.registry_did;
            if !from_registry && sender != self.mediator_did {
                return Err(format!(
                    "sent by {sender}, not the registry or its mediator"
                ));
            }
            let (message, meta) = session
                .atm
                .unpack(packed)
                .await
                .map_err(|e| format!("did not unpack: {e}"))?;
            if !meta.authenticated
                || meta.anonymous_sender
                || meta.encrypted_from_kid.as_deref() != Some(skid.as_str())
            {
                return Err(format!(
                    "unpacked sender {:?} is not the bound key {skid}",
                    meta.encrypted_from_kid
                ));
            }
            if message.from.as_deref().map(did_of) != Some(sender.as_str()) {
                return Err(format!(
                    "`from` {:?} is not the authenticated sender {sender}",
                    message.from
                ));
            }
            // The registry does not sign its replies today; a signature by
            // anyone but the sender, or one that did not verify, refuses it.
            if !meta.unverified_signers.is_empty()
                || meta.signers.iter().any(|kid| did_of(kid) != sender)
            {
                return Err(format!("signed by someone other than {sender}"));
            }
            if message.typ == PROBLEM_REPORT_TYPE {
                return Ok(Proven::Refusal(format!(
                    "{sender} reported a problem: {}",
                    problem_comment(&message.body)
                )));
            }
            if !from_registry {
                return Err(format!("a {} from the mediator, not a reply", message.typ));
            }
            if message.typ != DIDCOMM_ENVELOPE_TYPE {
                return Err(format!("not a Trust Task envelope ({})", message.typ));
            }
            Ok(Proven::Reply(Box::new(message)))
        }
    }

    /// A DIDComm message whose sender was proven.
    #[cfg(feature = "didcomm")]
    enum Proven {
        /// The registry's reply envelope.
        Reply(Box<affinidi_tdk::didcomm::Message>),
        /// A problem report from the registry or its mediator.
        Refusal(String),
    }

    /// A problem report's human-readable `comment`, or the whole body.
    #[cfg(feature = "didcomm")]
    fn problem_comment(body: &Value) -> String {
        body.get("comment")
            .and_then(Value::as_str)
            .map_or_else(|| body.to_string(), str::to_string)
    }

    #[cfg(feature = "tsp")]
    impl MediatedTransport {
        /// Rev 3 §7.2.2: an application message needs a relationship first.
        /// Send the invite and wait for the registry's accept, so the query
        /// that follows is not processed ahead of the invite and dropped.
        async fn form_relationship(&self, session: &Session) -> Result<(), String> {
            use affinidi_tdk::messaging::protocols::tsp::InboundTsp;
            use affinidi_tdk::tsp::message::control::ControlType;

            session
                .atm
                .tsp()
                .form_relationship(&session.profile, &self.registry_did)
                .await
                .map_err(|e| format!("TSP relationship invite to the registry: {e}"))?;
            let deadline = Instant::now() + self.reply_timeout;
            loop {
                let wait = deadline.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    return Err(format!(
                        "the registry did not accept the TSP relationship within {}s",
                        self.reply_timeout.as_secs()
                    ));
                }
                let Some(frame) = self.next_tsp(session, wait).await? else {
                    continue;
                };
                if let InboundTsp::Control {
                    control, sender, ..
                } = frame
                {
                    if sender != self.registry_did {
                        tracing::warn!("ignoring a TSP control message from {sender}");
                        continue;
                    }
                    session
                        .atm
                        .tsp()
                        .record_incoming_control(&session.profile, &sender, &control)
                        .await
                        .map_err(|e| format!("recording the registry's TSP answer: {e}"))?;
                    match control.control_type {
                        ControlType::RelationshipFormingAccept => return Ok(()),
                        ControlType::RelationshipCancel => {
                            return Err("the registry declined the TSP relationship".to_string());
                        }
                        ControlType::RelationshipFormingInvite => {}
                    }
                }
            }
        }

        /// The next TSP frame on the session, unpacked. `Ok(None)`: nothing
        /// usable arrived this poll.
        async fn next_tsp(
            &self,
            session: &Session,
            wait: Duration,
        ) -> Result<Option<affinidi_tdk::messaging::protocols::tsp::InboundTsp>, String> {
            use affinidi_tdk::messaging::protocols::message_pickup::InboundFrame;

            let frame = session
                .atm
                .message_pickup()
                .live_stream_next_frame(&session.profile, Some(wait.min(POLL)), true)
                .await
                .map_err(|e| format!("pickup: {e}"))?;
            match frame {
                Some(InboundFrame::Tsp(packed)) => {
                    let tsp = session.atm.tsp();
                    let qb2 = match tsp.decode(&packed) {
                        Ok(b) => b,
                        Err(e) => {
                            tracing::warn!("ignoring an undecodable TSP frame: {e}");
                            return Ok(None);
                        }
                    };
                    match tsp.unpack_message(&session.profile, &qb2).await {
                        Ok(m) => Ok(Some(m)),
                        Err(e) => {
                            tracing::warn!("ignoring a TSP frame that did not unpack: {e}");
                            Ok(None)
                        }
                    }
                }
                // DIDComm frames on a TSP session (a mediator problem report,
                // say) are not proven here, so they neither answer nor end the
                // query: an unauthenticated "no" is ignored like any other.
                _ => Ok(None),
            }
        }

        async fn tsp_exchange(
            &self,
            session: &Session,
            request: TrustTask<Value>,
        ) -> Result<TrustTask<Value>, TrqlError> {
            use affinidi_tdk::messaging::protocols::tsp::InboundTsp;

            let request_id = request.id.clone();
            let envelope = build_tsp_envelope(&request)?;
            session
                .atm
                .tsp()
                .send(&session.profile, &self.registry_did, &envelope)
                .await
                .map_err(|e| {
                    self.transport_error(format!(
                        "mediator {} refused the query: {e}",
                        self.mediator_did
                    ))
                })?;

            let deadline = Instant::now() + self.reply_timeout;
            loop {
                let wait = deadline.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    return Err(TrqlError::Timeout {
                        kind: self.kind,
                        waited_secs: self.reply_timeout.as_secs(),
                    });
                }
                let frame = self
                    .next_tsp(session, wait)
                    .await
                    .map_err(|e| self.transport_error(e))?;
                let Some(InboundTsp::Application { payload, sender }) = frame else {
                    continue;
                };
                let document = match parse_tsp_envelope(&payload) {
                    Ok(d) => d,
                    Err(e) => {
                        tracing::warn!("ignoring a TSP message from {sender}: {e}");
                        continue;
                    }
                };
                // The TSP sender VID is the one the message's signature was
                // verified against; there is no separate plaintext claim.
                match accept_reply(
                    Some(&sender),
                    None,
                    &self.registry_did,
                    &document,
                    &request_id,
                ) {
                    Ok(()) => return Ok(document),
                    Err(why) => tracing::warn!("ignoring a TSP reply: {why}"),
                }
            }
        }
    }

    /// Frame a document in the `trust-tasks-tsp` binding envelope.
    #[cfg(feature = "tsp")]
    pub(crate) fn build_tsp_envelope(document: &TrustTask<Value>) -> Result<Vec<u8>, TrqlError> {
        let document = serde_json::to_value(document)
            .map_err(|e| TrqlError::Contract(format!("request did not serialize: {e}")))?;
        serde_json::to_vec(&serde_json::json!({ "type": TSP_ENVELOPE_TYPE, "document": document }))
            .map_err(|e| TrqlError::Contract(format!("envelope did not serialize: {e}")))
    }

    /// Parse a `trust-tasks-tsp` binding envelope.
    #[cfg(feature = "tsp")]
    pub(crate) fn parse_tsp_envelope(payload: &[u8]) -> Result<TrustTask<Value>, String> {
        let envelope: Value = serde_json::from_slice(payload)
            .map_err(|e| format!("invalid TSP envelope JSON: {e}"))?;
        match envelope.get("type").and_then(Value::as_str) {
            Some(t) if t == TSP_ENVELOPE_TYPE => {}
            other => return Err(format!("unexpected TSP envelope type: {other:?}")),
        }
        let document = envelope
            .get("document")
            .cloned()
            .ok_or_else(|| "TSP envelope missing `document`".to_string())?;
        serde_json::from_value(document).map_err(|e| format!("invalid Trust Task document: {e}"))
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;

    const REGISTRY: &str = "did:webvh:QmRegistryScid:registry.example";

    fn reply_to(request_id: &str) -> TrustTask<Value> {
        let mut doc = TrustTask::new(
            "urn:uuid:reply".to_string(),
            "https://trusttasks.org/spec/registry/authorization/0.2#response"
                .parse()
                .unwrap(),
            serde_json::json!({}),
        );
        doc.thread_id = Some(request_id.to_string());
        doc
    }

    #[test]
    fn this_build_speaks_every_binding_in_preference_order() {
        // The published crate's default features are the release binaries'.
        let kinds = supported_transports();
        #[cfg(all(feature = "tsp", feature = "didcomm"))]
        assert_eq!(
            kinds,
            vec![
                TransportKind::Tsp,
                TransportKind::Didcomm,
                TransportKind::Https
            ]
        );
        assert_eq!(kinds.last(), Some(&TransportKind::Https));
    }

    fn caps_only(kind: &str, endpoint: &str) -> ServiceCapabilities {
        ServiceCapabilities::from_document(&serde_json::json!({
            "id": REGISTRY,
            "service": [{
                "id": format!("{REGISTRY}#x"),
                "type": kind,
                "serviceEndpoint": endpoint
            }]
        }))
    }

    #[cfg(feature = "tsp")]
    #[test]
    fn a_tsp_only_registry_is_selected_not_refused() {
        // No #rest service at all: this used to fail with "set --registry-url".
        let choice = select_route(
            &caps_only("TSPTransport", "did:web:mediator.example"),
            &supported_transports(),
        )
        .unwrap();
        assert_eq!(choice.kind, TransportKind::Tsp);
        assert_eq!(choice.endpoint, "did:web:mediator.example");
    }

    #[cfg(feature = "didcomm")]
    #[test]
    fn a_didcomm_only_registry_is_selected_not_refused() {
        let choice = select_route(
            &caps_only("DIDCommMessaging", "did:web:mediator.example"),
            &supported_transports(),
        )
        .unwrap();
        assert_eq!(choice.kind, TransportKind::Didcomm);
    }

    fn all_three() -> ServiceCapabilities {
        ServiceCapabilities::from_document(&serde_json::json!({
            "id": REGISTRY,
            "service": [
                { "id": "#rest", "type": "TRQPRest",
                  "serviceEndpoint": { "uri": "https://registry.example" } },
                { "id": "#dc", "type": "DIDCommMessaging",
                  "serviceEndpoint": { "uri": "did:web:mediator.example" } },
                { "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": "did:web:mediator.example" }
            ]
        }))
    }

    #[test]
    fn a_named_transport_picks_that_binding_and_auto_is_strict_preference() {
        let every = [
            TransportKind::Tsp,
            TransportKind::Didcomm,
            TransportKind::Https,
        ];
        let pick = |s| choose_route(&all_three(), s, &every).unwrap();
        assert_eq!(pick(TransportSelector::Auto).kind, TransportKind::Tsp);
        assert_eq!(pick(TransportSelector::Tsp).kind, TransportKind::Tsp);
        assert_eq!(
            pick(TransportSelector::Didcomm).kind,
            TransportKind::Didcomm
        );
        let https = pick(TransportSelector::Https);
        assert_eq!(https.kind, TransportKind::Https);
        assert_eq!(
            https.endpoint, "https://registry.example",
            "the #rest endpoint"
        );
    }

    #[test]
    fn a_named_transport_the_registry_does_not_advertise_is_an_error() {
        // Never a quiet substitute: asking for HTTPS of a registry with no
        // #rest fails, even though TSP is right there.
        let caps = caps_only("TSPTransport", "did:web:mediator.example");
        let every = [
            TransportKind::Tsp,
            TransportKind::Didcomm,
            TransportKind::Https,
        ];
        for s in [TransportSelector::Https, TransportSelector::Didcomm] {
            let e = choose_route(&caps, s, &every).unwrap_err().to_string();
            assert!(e.contains("advertises no") && e.contains("tsp"), "{e}");
        }
    }

    #[test]
    fn a_named_transport_this_build_cannot_speak_is_an_error() {
        let e = choose_route(
            &all_three(),
            TransportSelector::Tsp,
            &[TransportKind::Https],
        )
        .unwrap_err()
        .to_string();
        assert!(
            e.contains("cannot query over it") && e.contains("https"),
            "{e}"
        );
    }

    #[test]
    fn a_named_mediator_transport_needs_a_mediator_did() {
        let caps = caps_only("TSPTransport", "https://oops.example");
        let e = choose_route(&caps, TransportSelector::Tsp, &[TransportKind::Tsp])
            .unwrap_err()
            .to_string();
        assert!(e.contains("not a mediator DID"), "{e}");
    }

    #[test]
    fn an_https_only_build_still_refuses_a_mediator_only_registry() {
        let error = select_route(
            &caps_only("TSPTransport", "did:web:mediator.example"),
            &[TransportKind::Https],
        )
        .unwrap_err()
        .to_string();
        assert!(error.contains("https") && error.contains("tsp"), "{error}");
    }

    #[cfg(all(feature = "tsp", feature = "didcomm"))]
    #[test]
    fn a_mediator_endpoint_that_is_not_a_did_is_passed_over() {
        // A TSP endpoint that is a URL cannot be routed to as a mediator; the
        // next binding is used rather than a transport being handed a URL.
        let caps = ServiceCapabilities::from_document(&serde_json::json!({
            "id": REGISTRY,
            "service": [
                { "id": "#tsp", "type": "TSPTransport", "serviceEndpoint": "https://oops.example" },
                { "id": "#dc", "type": "DIDCommMessaging",
                  "serviceEndpoint": { "uri": "did:web:mediator.example" } }
            ]
        }));
        let choice = select_route(&caps, &supported_transports()).unwrap();
        assert_eq!(choice.kind, TransportKind::Didcomm);
    }

    // --- the reply rule ---

    #[test]
    fn a_reply_authenticated_as_the_registry_is_accepted() {
        let doc = reply_to("urn:uuid:q");
        accept_reply(
            Some(&format!("{REGISTRY}#key-2")),
            Some(REGISTRY),
            REGISTRY,
            &doc,
            "urn:uuid:q",
        )
        .unwrap();
        // TSP: the verified sender VID, no separate claim.
        accept_reply(Some(REGISTRY), None, REGISTRY, &doc, "urn:uuid:q").unwrap();
    }

    #[test]
    fn a_correlated_reply_from_anyone_else_is_refused() {
        // The thread id is right; the sender is not the registry. This is the
        // check trql-client's own mediator transports do not make.
        let doc = reply_to("urn:uuid:q");
        let why = accept_reply(
            Some("did:peer:2.Vz6MkAttacker#key-1"),
            Some("did:peer:2.Vz6MkAttacker"),
            REGISTRY,
            &doc,
            "urn:uuid:q",
        )
        .unwrap_err();
        assert!(why.contains("not the registry"), "{why}");
    }

    #[test]
    fn an_anonymous_reply_is_refused() {
        let doc = reply_to("urn:uuid:q");
        assert!(accept_reply(None, Some(REGISTRY), REGISTRY, &doc, "urn:uuid:q").is_err());
    }

    #[test]
    fn a_from_header_contradicting_the_proven_sender_is_refused() {
        let doc = reply_to("urn:uuid:q");
        assert!(
            accept_reply(
                Some(&format!("{REGISTRY}#key-2")),
                Some("did:web:someone.else"),
                REGISTRY,
                &doc,
                "urn:uuid:q",
            )
            .is_err()
        );
    }

    #[test]
    fn an_uncorrelated_reply_from_the_registry_is_refused() {
        let doc = reply_to("urn:uuid:other");
        assert!(accept_reply(Some(REGISTRY), None, REGISTRY, &doc, "urn:uuid:q").is_err());
    }

    // --- the authcrypt sender binding ---

    fn jwe(header: serde_json::Value, extra: serde_json::Value) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::URL_SAFE_NO_PAD;
        let mut jwe = serde_json::json!({
            "protected": URL_SAFE_NO_PAD.encode(header.to_string()),
            "recipients": [{ "header": { "kid": "did:peer:2.Vx#key-2" }, "encrypted_key": "AA" }],
            "iv": "AA", "ciphertext": "AA", "tag": "AA"
        });
        if let (Some(j), Some(e)) = (jwe.as_object_mut(), extra.as_object()) {
            for (k, v) in e {
                j.insert(k.clone(), v.clone());
            }
        }
        jwe.to_string()
    }

    fn b64(s: &str) -> String {
        use base64::Engine;
        base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(s)
    }

    const REG_KEY: &str = "did:webvh:QmRegistryScid:registry.example#key-2";
    const MALLORY_KEY: &str = "did:peer:2.VzMallory#key-2";

    #[test]
    fn an_authcrypt_whose_apu_names_its_skid_is_bound() {
        let packed = jwe(
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": REG_KEY, "apu": b64(REG_KEY) }),
            serde_json::json!({}),
        );
        assert_eq!(authcrypt_sender_kid(&packed).unwrap(), REG_KEY);
    }

    #[test]
    fn a_skid_the_key_agreement_does_not_name_is_refused() {
        // Both directions of the mismatch: the key id looked up is not the
        // one the key agreement was computed over.
        for (skid, apu) in [(MALLORY_KEY, REG_KEY), (REG_KEY, MALLORY_KEY)] {
            let packed = jwe(
                serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": skid, "apu": b64(apu) }),
                serde_json::json!({}),
            );
            let e = authcrypt_sender_kid(&packed).unwrap_err();
            assert!(e.contains("is not the key the key agreement names"), "{e}");
        }
    }

    #[test]
    fn anything_but_a_complete_authcrypt_header_is_refused() {
        for header in [
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": REG_KEY }),
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "apu": b64(REG_KEY) }),
            serde_json::json!({ "alg": "ECDH-ES+A256KW", "skid": REG_KEY, "apu": b64(REG_KEY) }),
            serde_json::json!({ "skid": REG_KEY, "apu": b64(REG_KEY) }),
        ] {
            assert!(
                authcrypt_sender_kid(&jwe(header.clone(), serde_json::json!({}))).is_err(),
                "{header}"
            );
        }
        assert!(
            authcrypt_sender_kid("{\"payload\":\"x\"}").is_err(),
            "a JWS is not authcrypt"
        );
        assert!(authcrypt_sender_kid("not json").is_err());
    }

    #[test]
    fn sender_members_outside_the_protected_header_are_refused() {
        let good =
            serde_json::json!({ "alg": "ECDH-1PU+A256KW", "skid": REG_KEY, "apu": b64(REG_KEY) });
        let e = authcrypt_sender_kid(&jwe(
            good.clone(),
            serde_json::json!({ "unprotected": { "skid": MALLORY_KEY } }),
        ))
        .unwrap_err();
        assert!(e.contains("outside the protected header"), "{e}");
        let e = authcrypt_sender_kid(&jwe(
            good,
            serde_json::json!({ "recipients": [{ "header": { "kid": "x", "apu": b64(MALLORY_KEY) } }] }),
        ))
        .unwrap_err();
        assert!(e.contains("outside the protected header"), "{e}");
    }

    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[test]
    fn query_ids_are_random_uuid_v4() {
        let a = random_task_id();
        let b = random_task_id();
        assert_ne!(a, b);
        let uuid = uuid::Uuid::parse_str(a.strip_prefix("urn:uuid:").unwrap()).unwrap();
        assert_eq!(uuid.get_version(), Some(uuid::Version::Random));
    }

    // --- a caller-owned channel ---

    /// A channel that answers with `reply(request)`, counting calls.
    struct Scripted<F: Fn(&Value) -> Result<Value, TrqlError> + Send + Sync> {
        reply: F,
        calls: std::sync::atomic::AtomicUsize,
        ids: std::sync::Mutex<Vec<String>>,
    }

    #[async_trait::async_trait]
    impl<F: Fn(&Value) -> Result<Value, TrqlError> + Send + Sync> RegistryChannel for Scripted<F> {
        fn kind(&self) -> TransportKind {
            TransportKind::Didcomm
        }
        fn sender_did(&self) -> &str {
            "did:webvh:QmBridge:bridge.example"
        }
        async fn exchange(&self, recipient: &str, request: Value) -> Result<Value, TrqlError> {
            assert_eq!(recipient, REGISTRY);
            self.calls.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            self.ids
                .lock()
                .unwrap()
                .push(request["id"].as_str().unwrap().to_string());
            (self.reply)(&request)
        }
    }

    fn scripted<F: Fn(&Value) -> Result<Value, TrqlError> + Send + Sync>(f: F) -> Arc<Scripted<F>> {
        Arc::new(Scripted {
            reply: f,
            calls: Default::default(),
            ids: Default::default(),
        })
    }

    fn authorized(request: &Value, thread: &Value) -> Value {
        let p = &request["payload"];
        serde_json::json!({
            "id": "urn:uuid:reply",
            "type": "https://trusttasks.org/spec/registry/authorization/0.2#response",
            "threadId": thread,
            "payload": {
                "entityId": p["entityId"], "authorityId": p["authorityId"],
                "action": p["action"], "resource": p["resource"],
                "authorized": true, "evaluatedAt": "2026-09-25T00:00:00Z"
            }
        })
    }

    fn channel_query() -> trql_client::TrqpQuery {
        trql_client::TrqpQuery::new("did:example:e", "did:example:a", "git.commit.sign", "r")
    }

    #[tokio::test]
    async fn a_channel_query_goes_out_as_the_channel_owner_under_a_random_id() {
        let channel = scripted(|req| {
            assert_eq!(req["issuer"], "did:webvh:QmBridge:bridge.example");
            Ok(authorized(req, &req["id"]))
        });
        let registry = Registry::over_channel(channel.clone(), REGISTRY);
        assert!(
            registry
                .client()
                .authorization(channel_query())
                .await
                .unwrap()
                .authorized
        );
        assert!(
            registry
                .client()
                .authorization(channel_query())
                .await
                .unwrap()
                .authorized
        );
        let ids = channel.ids.lock().unwrap().clone();
        assert_ne!(ids[0], ids[1]);
        for id in ids {
            let uuid = uuid::Uuid::parse_str(id.strip_prefix("urn:uuid:").unwrap()).unwrap();
            assert_eq!(uuid.get_version(), Some(uuid::Version::Random));
        }
    }

    #[tokio::test]
    async fn a_channel_reply_to_another_thread_is_refused() {
        let channel = scripted(|req| Ok(authorized(req, &serde_json::json!("urn:uuid:other"))));
        let registry = Registry::over_channel(channel, REGISTRY);
        let e = registry
            .client()
            .authorization(channel_query())
            .await
            .unwrap_err();
        assert!(matches!(e, TrqlError::Contract(_)), "{e}");
    }

    #[tokio::test]
    async fn a_channel_failure_is_latched_for_the_rest_of_the_check() {
        let channel = scripted(|_| {
            Err(TrqlError::Timeout {
                kind: TransportKind::Didcomm,
                waited_secs: 30,
            })
        });
        let registry = Registry::over_channel(channel.clone(), REGISTRY);
        let first = registry
            .client()
            .authorization(channel_query())
            .await
            .unwrap_err();
        assert!(matches!(first, TrqlError::Timeout { .. }), "{first}");
        let second = registry
            .client()
            .authorization(channel_query())
            .await
            .unwrap_err();
        assert!(matches!(second, TrqlError::Transport { .. }), "{second}");
        assert_eq!(
            channel.calls.load(std::sync::atomic::Ordering::SeqCst),
            1,
            "the second query is not sent"
        );
    }

    // --- the run identity ---

    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn the_run_identity_is_fresh_routes_via_the_mediator_and_prints_no_key() {
        let mediator = "did:web:mediator.example";
        let a = EphemeralIdentity::generate(mediator).unwrap();
        let b = EphemeralIdentity::generate(mediator).unwrap();
        assert!(a.did().starts_with("did:peer:2."), "{}", a.did());
        assert_ne!(a.did(), b.did(), "a fresh DID per run");

        // did:peer:2 is self-describing: its document carries the service
        // that tells the registry where to send the reply.
        let tdk = crate::build_resolver(false).await.unwrap();
        let doc = tdk.did_resolver().resolve(a.did()).await.unwrap().doc;
        let doc = serde_json::to_value(doc).unwrap();
        assert!(
            doc.to_string().contains(mediator),
            "the service names the mediator: {doc}"
        );

        // No key material in what a log line would print.
        let debug = format!("{a:?}");
        for secret in &a.secrets {
            let private = hex::encode(secret.get_private_bytes());
            assert!(!debug.contains(&private));
        }
        assert!(debug.contains(a.did()));
    }

    #[cfg(any(feature = "didcomm", feature = "tsp"))]
    #[tokio::test]
    async fn a_mediator_that_cannot_be_reached_fails_every_query_closed() {
        // The mediator DID names a non-public host, which the resolver's
        // public-hosts-only policy refuses without touching the network: the
        // session cannot open. Every query must fail as a transport error —
        // which `query_registry` records as `registryUnavailable` — and the
        // second must fail at once rather than trying again.
        let tdk = crate::build_resolver(false).await.unwrap();
        let route = TransportChoice::new(supported_transports()[0], "did:web:127.0.0.1%3A9");
        let registry = Registry::ephemeral(&tdk, &route, REGISTRY).unwrap();
        let query = || trql_client::TrqpQuery::new("did:example:e", "did:example:a", "x", "y");

        let first = registry.client().authorization(query()).await.unwrap_err();
        assert!(
            matches!(first, TrqlError::Transport { .. }),
            "expected a transport failure, got {first}"
        );
        let started = std::time::Instant::now();
        let second = registry.client().authorization(query()).await.unwrap_err();
        assert!(matches!(second, TrqlError::Transport { .. }));
        assert!(started.elapsed() < Duration::from_secs(1), "fails fast");

        // The run's keys lived only in the in-memory resolver, and a session
        // that failed to open has already dropped them from it.
        use affinidi_tdk::secrets_resolver::SecretsResolver;
        let session = registry.session.as_ref().unwrap();
        let did = session
            .last_did
            .lock()
            .unwrap()
            .clone()
            .expect("a DID was minted");
        for key in ["#key-1", "#key-2"] {
            assert!(
                tdk.get_shared_state()
                    .secrets_resolver()
                    .get_secret(&format!("{did}{key}"))
                    .await
                    .is_none(),
                "{did}{key} must not outlive the failed session"
            );
        }
        registry.close().await;
    }

    #[cfg(feature = "tsp")]
    #[test]
    fn the_tsp_envelope_round_trips_and_names_the_binding() {
        let mut doc = reply_to("urn:uuid:q");
        doc.id = "urn:uuid:1".into();
        let bytes = mediated::build_tsp_envelope(&doc).unwrap();
        let back = mediated::parse_tsp_envelope(&bytes).unwrap();
        assert_eq!(back.id, "urn:uuid:1");
        let wrong =
            serde_json::to_vec(&serde_json::json!({"type": "https://x", "document": {}})).unwrap();
        assert!(mediated::parse_tsp_envelope(&wrong).is_err());
    }

    #[test]
    fn the_envelope_types_are_the_bindings_the_registry_serves() {
        // Hard-coded to avoid two more crates on the trust-tasks line; pinned
        // here against the registry's own constants' values.
        #[cfg(any(feature = "didcomm", feature = "tsp"))]
        {
            assert_eq!(
                mediated::DIDCOMM_ENVELOPE_TYPE,
                "https://trusttasks.org/binding/didcomm/0.1/envelope"
            );
            assert_eq!(
                mediated::TSP_ENVELOPE_TYPE,
                "https://trusttasks.org/binding/tsp/0.1/envelope"
            );
        }
    }
}
