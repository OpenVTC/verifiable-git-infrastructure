//! `verify-trust`: verify a git commit range against the VTC Trust Registry.
//!
//! For every commit in a range this module answers two questions, in order:
//!
//! 1. **Who signed it, cryptographically?** The commit names a DID on its
//!    `committer` header; that DID is resolved, its document must publish the
//!    Ed25519 key embedded in the commit's sshsig, and the signature must
//!    verify over the exact bytes git signed.
//! 2. **Is that DID trusted, right now?** The signer DID is checked against
//!    the Trust Registry with a TRQP authorization query
//!    (`{entity: signer, authority, action, resource}`) via `trql-client`,
//!    where `authority` is the **VTC's** DID — the community the tuple is
//!    evaluated under.
//!
//! How to reach the registry is discovered from its DID document rather than
//! configured alongside it: [`registry::discover_registry_route`] picks the
//! highest-preference binding both sides support — TSP, then DIDComm, then
//! HTTPS — so the registry's REST interface is optional. Over TSP and DIDComm
//! the answer is authenticated as the registry's DID (see [`registry`] for
//! who the query is sent as, and why that does not matter to the verdict).
//! Over HTTPS the answer carries no signature — the registry DID is only
//! stamped on the *outgoing* request as `recipient` — so the endpoint is what
//! the answer's trustworthiness rests on, and deriving it from the DID
//! document keeps it bound to an identifier with integrity behind it.
//!
//! The signer set is **derived from the commits themselves** — there is no
//! per-repository allowlist. The committer header is author-controlled text,
//! so it is treated strictly as a lookup hint: the claim is only ever as good
//! as the two checks that follow it. A commit claiming a DID it cannot sign
//! for fails step 1 (the DID does not publish the signing key, or the
//! signature does not verify over a payload that includes the claim itself);
//! a commit signed by a DID nobody enrolled fails step 2.
//!
//! That places every question of *who may sign here* in the registry, where
//! enrolment, rotation and revocation already live. `--resource` is
//! consequently the only thing scoping a signer to this repository, and is
//! security-relevant input: widening it, or widening `--fallback-resource`,
//! widens who may sign, with nothing in the repository to contradict it.
//! [`resource`] decides which form it takes (`owner/repo`, or forge-qualified
//! `github.com/owner/repo`) and derives its default from the CI environment.
//!
//! Failure is closed at every layer: an unsigned commit, a committer naming no
//! DID, a DID that will not resolve, a signature by a key that DID does not
//! publish, a cryptographically invalid signature, an unauthorized DID, and an
//! unreachable registry all fail the check — each with its own status so an
//! operator can tell which remediation applies.
//!
//! Signers are reported by **agent name** where one is available
//! (`example.com/@alice`) rather than by raw DID. Names come out of the DID
//! documents this crate already resolves, and render through
//! [`vta_sdk::display_name`] — the same seam the PNM, CNM and VTC operator
//! surfaces use, so a DID is abbreviated identically wherever it appears.

pub mod pgp_exempt;
pub mod registry;
pub mod resource;

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;

use anyhow::{Context, Result, bail};
use serde::Serialize;
use ssh_key::{
    SshSig,
    public::{EcdsaPublicKey, KeyData},
};
use trql_client::{TransportKind, TrqlClient, TrqlError, TrqpQuery};
use vgi_core::{
    GIT_SSHSIG_NAMESPACE, PublishedKey, committer_identity, conflicting_signer_dids,
    normalize_sshsig_armor, signer_did, signing_keys_from_doc, split_signed_commit,
};
use vta_sdk::display_name::{DisplayName, NameBook, NameSource};

use crate::pgp_exempt::ExemptKeyring;
pub use crate::registry::{Registry, RegistryChannel, TransportSelector};

/// Everything `verify-trust` needs for one run.
#[derive(Debug, Clone)]
pub struct VerifyTrustArgs {
    /// Repository to verify (a working tree with `git` available). Required
    /// by [`verify_prepared_with`]; not read by [`verify_prepared_with_facts`].
    pub repo_dir: PathBuf,
    /// Commit range in `git rev-list` syntax, e.g. `origin/main..HEAD`.
    /// Required by [`verify_prepared_with`]; not read by
    /// [`verify_prepared_with_facts`].
    pub range: String,
    /// Ceiling on the number of *distinct* DIDs a range may claim, each of
    /// which costs one resolution.
    ///
    /// The signer set is derived from the commits, so a pull request chooses
    /// which identifiers CI resolves — and for the network-resolved methods
    /// (`did:web`, `did:webvh`) that means an outbound fetch to a host the
    /// author picked. Distinct DIDs are deduplicated first; this bounds what
    /// remains. Exceeding it fails the run rather than resolving anyway.
    pub max_signers: usize,
    /// Explicit HTTPS override: query the registry's REST interface at this
    /// base URL (`POST <url>/trust-tasks`) instead of discovering a binding.
    ///
    /// `None` (the default) discovers the binding from `registry_did`'s DID
    /// document — TSP, then DIDComm, then HTTPS, whichever it advertises — so
    /// a registry need not run a REST interface at all. Set this for a local
    /// or dev registry that publishes no service, or to pin HTTPS.
    /// [`verify_prepared`] queries over HTTPS and so requires it;
    /// [`verify_prepared_with`] takes a [`Registry`] instead.
    ///
    /// Prefer discovery. Over the HTTPS binding the registry's answer is not
    /// signed — `registry_did` is only stamped on the outgoing request as
    /// `recipient` — so trust in "is this DID authorized" rests on reaching
    /// the right host. A URL from the DID document inherits that DID's
    /// integrity; this one is a second, independently mutable value that
    /// nothing cross-checks.
    pub registry_url: Option<String>,
    /// Which registry binding to use ([`TransportSelector`]): `Auto` for the
    /// strict TSP > DIDComm > HTTPS preference with no fallback, or one
    /// named binding. With `registry_url` set, only `Auto` and `Https` are
    /// accepted — the URL is an HTTPS endpoint.
    pub transport: TransportSelector,
    /// DID of the registry (the `recipient` on every query document, and what
    /// the endpoint is discovered from).
    pub registry_did: String,
    /// DID of the **VTC** — the community whose authority the trust tuple is
    /// evaluated under, sent as TRQP's `authorityId`.
    pub vtc_did: String,
    /// TRQP action, e.g. `git.commit.sign`.
    pub action: String,
    /// TRQP resource, forge-qualified (`github.com/org/repo`). Already in its
    /// final form here — [`resource::select_resources`] chooses it.
    ///
    /// With no committed signer index, this is the **only** thing scoping a
    /// signer to this repository: a grant is accepted exactly when the
    /// registry authorizes the tuple under this resource (or the fallback).
    /// Treat it as security-relevant configuration.
    pub resource: String,
    /// Broader resource to try when the primary one does not authorize
    /// (e.g. the org for an org-wide grant). Grant semantics are
    /// `resource OR fallback`: the registry's wire contract cannot
    /// distinguish "no record" from an explicit `authorized: false`, so a
    /// repo-level record cannot veto an org-level grant.
    pub fallback_resource: Option<String>,
    /// Optional armored PGP keyring of exempt platform keys (e.g. GitHub's
    /// web-flow key); relative paths resolve against `repo_dir`. Absent means
    /// no exemptions: every PGP-signed commit fails.
    pub exempt_keyring: Option<PathBuf>,
    /// Round-trip the agent names the signers' DID documents claim, so a
    /// verified name renders unqualified instead of tagged `[unverified]`.
    ///
    /// Costs one outbound HTTPS fetch per claimed name, to a host the
    /// *document's author* chose, so it is opt-in — the same rule the PNM and
    /// CNM CLIs apply to their `--resolve-agent-names` flag. With it off the
    /// claims still show (they come free with the documents this crate must
    /// resolve anyway), but as the self-assertions they are.
    pub resolve_agent_names: bool,
    /// Emit machine-readable JSON on stdout instead of human lines.
    pub json: bool,
}

/// Outcome for one commit. Ordered worst-first so a report can sort on it.
#[derive(Debug, Clone, PartialEq, Serialize)]
#[serde(rename_all = "camelCase", tag = "status", content = "detail")]
pub enum CommitStatus {
    /// No `gpgsig` header on the commit.
    Unsigned,
    /// The signature did not parse as an Ed25519 sshsig.
    Malformed(String),
    /// Signed, but the `committer` header names no DID, so the commit asserts
    /// no identity to resolve or authorize.
    NoSignerDid { committer: String },
    /// The commit carries both a `Signed-by-DID:` trailer and a DID committer
    /// identity, and they name different DIDs.
    ConflictingSignerDids { trailer: String, committer: String },
    /// The claimed DID could not be resolved, so its published keys are
    /// unknown. Fails closed: an unresolvable signer is not a trusted one.
    UnresolvedSigner { did: String, error: String },
    /// The claimed DID resolved, but publishes no verification method holding
    /// the key that signed this commit.
    UnknownKey { did: String, fingerprint: String },
    /// The DID publishes the key, but the signature does not verify.
    BadSignature { signer_did: String },
    /// Valid signature, but the registry did not authorize the signer.
    Unauthorized { signer_did: String },
    /// Valid signature, but the registry could not be consulted. Fails the
    /// run (closed), distinctly from a denial.
    RegistryUnavailable { signer_did: String, error: String },
    /// PGP-signed (a platform commit), but the signature verifies against no
    /// key in the exempt keyring — or no keyring is configured.
    PgpRejected { detail: String },
    /// Signed by an exempt platform key, but not a merge commit: a web-UI
    /// file edit, a REST Contents API commit, a squash merge or a Dependabot
    /// commit. The platform signs whatever it writes on anyone's behalf, so
    /// its signature on a single-parent commit vouches for nobody. Fix:
    /// re-sign the commit with `did-git-sign` (see the runbook, §5).
    PlatformSignedEdit { fingerprint: String },
    /// A merge signed by an exempt platform key, but `parent` neither passes
    /// in this range nor lies below the range's base. The merge would carry
    /// that parent's unverified content in with it.
    PlatformMergeUnverifiedParent { fingerprint: String, parent: String },
    /// A merge signed by an exempt platform key whose tree is not the clean
    /// merge of its parents — typically conflicts resolved in the web UI,
    /// which writes content no verified parent holds.
    PlatformMergeAltered { fingerprint: String, detail: String },
    /// A merge commit PGP-signed by a key in the committed exempt keyring
    /// (e.g. a GitHub web-UI merge), whose parents all pass and whose tree is
    /// their clean merge. Passes, reported distinctly from `Trusted`.
    Exempt { fingerprint: String },
    /// Valid signature by a registry-authorized signer. `resource` is the
    /// tuple resource the grant was found under (the primary one or the
    /// fallback).
    Trusted {
        signer_did: String,
        resource: String,
    },
}

impl CommitStatus {
    /// Signed by a registry-authorized DID.
    pub fn is_trusted(&self) -> bool {
        matches!(self, Self::Trusted { .. })
    }

    /// Whether the commit passes the check: DID-trusted or keyring-exempt.
    pub fn passes(&self) -> bool {
        matches!(self, Self::Trusted { .. } | Self::Exempt { .. })
    }
}

/// One commit's verdict, as reported.
#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct CommitVerdict {
    pub sha: String,
    #[serde(flatten)]
    pub status: CommitStatus,
}

/// The full report for a range.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct TrustReport {
    pub ok: bool,
    pub commits: Vec<CommitVerdict>,
    /// Claimed DIDs whose resolution failed, each with the reason. Their
    /// commits already carry `unresolvedSigner`; this aggregates the set for
    /// a consumer that wants it without walking every commit.
    pub unresolved_signers: BTreeMap<String, String>,
    /// Display name per named signer DID, with its provenance. Only DIDs that
    /// have a name appear. The commit entries keep full DIDs, so a consumer
    /// that does not care about names is unaffected.
    pub signer_names: BTreeMap<String, DisplayName>,
}

/// The DIDs a range claimed, resolved: the keys each publishes, why any of
/// them could not be resolved, and what to call them.
///
/// Produced by [`resolve_signer_keys`] and consumed by [`verify_with_keys`],
/// which tests construct directly via [`ResolvedSigners::from_keys`].
#[derive(Debug, Default)]
pub struct ResolvedSigners {
    /// DID → the signing keys its document publishes. Keyed by DID rather
    /// than by key so a commit is checked against *the identity it claims*,
    /// not against whatever identity happens to publish the signing key.
    pub keys: BTreeMap<String, Vec<PublishedKey>>,
    /// Claimed DID → why it did not resolve.
    pub unresolved: BTreeMap<String, String>,
    /// DID → display name, for every signer whose document names it.
    pub names: NameBook,
}

impl ResolvedSigners {
    /// A signer set with keys but no names — the shape a test wants when it
    /// supplies keys directly instead of resolving DID documents.
    #[must_use]
    pub fn from_keys<I, D, K>(keys: I) -> Self
    where
        I: IntoIterator<Item = (D, Vec<K>)>,
        D: Into<String>,
        K: Into<PublishedKey>,
    {
        Self {
            keys: keys
                .into_iter()
                .map(|(did, k)| (did.into(), k.into_iter().map(Into::into).collect()))
                .collect(),
            ..Self::default()
        }
    }

    /// The keys `did` publishes, or `None` if it never resolved.
    fn published(&self, did: &str) -> Option<&[PublishedKey]> {
        self.keys.get(did).map(Vec::as_slice)
    }
}

/// Run the check end to end: discover how to reach the registry, collect the
/// DIDs the range claims, resolve them, then verify. Returns the process exit
/// code (0 = every commit passes).
///
/// Over TSP or DIDComm the queries go out as a `did:peer:2` minted for this
/// run (see [`registry`]); its session is opened on the first query and
/// closed before this returns.
pub async fn handle_verify_trust(args: VerifyTrustArgs) -> Result<i32> {
    let exempt = load_exempt_keyring(&args)?;
    let commits = read_range(&args.repo_dir, &args.range)?;
    let claimed = claimed_signer_dids(&commits, args.max_signers)?;

    // One resolver for both lookups: the registry's binding and the signers'
    // keys come from the same cache.
    let tdk = build_resolver(args.resolve_agent_names).await?;
    let registry = match &args.registry_url {
        Some(url) => https_override(url, args.transport, &args.registry_did)?,
        None => {
            let route = registry::discover_registry_route(
                &tdk,
                &args.registry_did,
                args.transport,
                &registry::supported_transports(),
            )
            .await?;
            Registry::for_route(&tdk, &route, &args.registry_did)?
        }
    };
    tracing::debug!(kind = %registry.kind(), "querying the registry");
    let signers = resolve_signer_keys(&tdk, &claimed).await?;

    let report = verify_prepared_with(&args, &commits, &signers, exempt.as_ref(), &registry).await;
    registry.close().await;
    let report = report?;
    print_report(&args, &report)?;
    Ok(if report.ok { 0 } else { 1 })
}

/// `--registry-url`: the explicit HTTPS override, which only `auto` or
/// `https` may accompany.
fn https_override(url: &str, transport: TransportSelector, registry_did: &str) -> Result<Registry> {
    match transport {
        TransportSelector::Auto | TransportSelector::Https => {
            Registry::https_configured(url, registry_did)
        }
        other => bail!(
            "--registry-url is an HTTPS endpoint and cannot be combined with --transport \
             {other}; drop one of them"
        ),
    }
}

/// One commit of the range, read once so the object is not fetched again for
/// the claim pass and the verification pass.
#[derive(Debug, Clone)]
pub struct RangeCommit {
    pub sha: String,
    pub raw: Vec<u8>,
}

/// Read every commit object in the range, oldest first.
pub fn read_range(repo_dir: &Path, range: &str) -> Result<Vec<RangeCommit>> {
    list_commits(repo_dir, range)?
        .into_iter()
        .map(|sha| {
            let raw = read_commit_raw(repo_dir, &sha)?;
            Ok(RangeCommit { sha, raw })
        })
        .collect()
}

/// The distinct DIDs the range's commits claim on their committer headers.
///
/// Deduplicated, then bounded by `max_signers`: the set is chosen by whoever
/// wrote the commits, and each entry costs a resolution. Commits claiming no
/// DID contribute nothing here — they fail later, individually, with a status
/// that says so.
pub fn claimed_signer_dids(commits: &[RangeCommit], max_signers: usize) -> Result<Vec<String>> {
    let dids: BTreeSet<String> = commits
        .iter()
        .filter(|commit| conflicting_signer_dids(&commit.raw).is_none())
        .filter_map(|commit| signer_did(&commit.raw))
        .collect();
    if dids.len() > max_signers {
        bail!(
            "range claims {} distinct signer DIDs, over the limit of {max_signers}; \
             each costs a resolution to a host the commit's author chose. Raise \
             --max-signers only if this range is legitimately that wide.",
            dids.len()
        );
    }
    Ok(dids.into_iter().collect())
}

/// Verify commits already read and resolved, querying the registry over
/// HTTPS at [`VerifyTrustArgs::registry_url`]. Split from
/// [`handle_verify_trust`] so tests can supply keys without a live resolver.
pub async fn verify_prepared(
    args: &VerifyTrustArgs,
    commits: &[RangeCommit],
    signers: &ResolvedSigners,
    exempt: Option<&ExemptKeyring>,
) -> Result<TrustReport> {
    let registry_url = args.registry_url.as_deref().context(
        "registry URL not resolved: discover it from --registry-did or pass --registry-url",
    )?;
    let registry = Registry::https_configured(registry_url, &args.registry_did)?;
    verify_prepared_with(args, commits, signers, exempt, &registry).await
}

/// [`verify_prepared`], querying through `registry` — any binding
/// ([`Registry::for_route`]; over TSP and DIDComm, as the run's ephemeral
/// DID). `args.registry_url` is not read.
///
/// A registry that cannot be consulted fails each signer's commits as
/// [`CommitStatus::RegistryUnavailable`]; it is never a pass.
///
/// Platform-signed merges are checked against the repository at
/// `args.repo_dir` over `args.range`, with git. A caller with no such
/// checkout uses [`verify_prepared_with_facts`].
///
/// An empty `repo_dir` or `range` is refused before anything is verified.
/// git reads `-C ""` as the current directory, so with them empty the
/// platform-merge policy ran in whatever directory the caller was started in
/// — the bridge's own, in SEC-4045 / VGI-01. Refusing them outright, rather
/// than only when a platform merge reaches git, makes a caller that drifts
/// back onto this path fail on its first check of any commit.
pub async fn verify_prepared_with(
    args: &VerifyTrustArgs,
    commits: &[RangeCommit],
    signers: &ResolvedSigners,
    exempt: Option<&ExemptKeyring>,
    registry: &Registry,
) -> Result<TrustReport> {
    if args.repo_dir.as_os_str().is_empty() || args.range.trim().is_empty() {
        bail!(
            "verify_prepared_with needs the repository and the revision range the commits came \
             from (repo_dir and range are empty); a caller with no checkout passes what git \
             would have answered to verify_prepared_with_facts instead"
        );
    }
    let source = MergeSource::Git {
        repo_dir: &args.repo_dir,
        range: &args.range,
    };
    verify_prepared_inner(args, commits, signers, exempt, registry, source).await
}

/// [`verify_prepared_with`] for a caller that holds the commits but no
/// checkout of their repository (the bridge: commit objects fetched by id).
/// The platform-merge policy takes what it would have asked git from
/// `facts`; `args.repo_dir` and `args.range` are not read. A platform merge
/// `facts` has no recomputation for fails closed.
pub async fn verify_prepared_with_facts(
    args: &VerifyTrustArgs,
    commits: &[RangeCommit],
    signers: &ResolvedSigners,
    exempt: Option<&ExemptKeyring>,
    registry: &Registry,
    facts: &MergeFacts,
) -> Result<TrustReport> {
    let source = MergeSource::Facts(facts);
    verify_prepared_inner(args, commits, signers, exempt, registry, source).await
}

/// What the platform-merge policy needs from the repository, supplied by a
/// caller instead of read with git (see [`verify_prepared_with_facts`]).
#[derive(Debug, Clone, Default)]
pub struct MergeFacts {
    /// Commits outside the range that are parents of commits in it **and**
    /// on the branch the range is measured against — what
    /// [`range_boundary`] computes from a full clone. The caller vouches for
    /// this set: a parent in it is treated as already verified.
    pub boundary: BTreeSet<String>,
    /// By merge commit id, its two parents' merge, recomputed as
    /// [`merge_tree_args`] does it.
    pub merges: BTreeMap<String, MergeOutcome>,
}

/// The result of recomputing a two-parent merge ([`merge_outcome`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MergeOutcome {
    /// The parents merge cleanly, to this tree.
    Clean { tree: String },
    /// The parents do not merge cleanly.
    Conflict,
    /// The merge could not be recomputed, and why.
    Unavailable(String),
}

/// Where the platform-merge policy gets its answers.
#[derive(Clone, Copy)]
enum MergeSource<'a> {
    /// Ask git, in a checkout, about a revision range.
    Git { repo_dir: &'a Path, range: &'a str },
    /// Take them from the caller.
    Facts(&'a MergeFacts),
}

async fn verify_prepared_inner(
    args: &VerifyTrustArgs,
    commits: &[RangeCommit],
    signers: &ResolvedSigners,
    exempt: Option<&ExemptKeyring>,
    registry: &Registry,
    source: MergeSource<'_>,
) -> Result<TrustReport> {
    // Pass 1: cryptographic verification, collecting the DIDs that signed.
    let mut checked = Vec::with_capacity(commits.len());
    let mut signer_dids = BTreeSet::new();
    for commit in commits {
        let signature = check_commit_signature(&commit.raw, signers, exempt);
        if let SignatureCheck::Valid { signer_did } = &signature {
            signer_dids.insert(signer_did.clone());
        }
        checked.push((commit.sha.clone(), signature));
    }

    // Pass 2: one registry query per distinct signer DID.
    let decisions = query_registry(args, registry.client(), &signer_dids).await;

    let mut verdicts: Vec<CommitVerdict> = checked
        .into_iter()
        .map(|(sha, signature)| CommitVerdict {
            sha,
            status: status_of(signature, &decisions),
        })
        .collect();

    // Pass 3: a platform signature exempts only merges of passing parents.
    apply_platform_merge_policy(source, commits, &mut verdicts)?;
    let commits = verdicts;

    // Names are reported for the signers that actually signed something here
    // — a name for a DID absent from the range is noise.
    let signer_names = signer_dids
        .iter()
        .filter_map(|did| {
            signers
                .names
                .get(did)
                .map(|name| (did.clone(), name.clone()))
        })
        .collect();

    // An empty range passes vacuously (nothing new to verify).
    let ok = commits.iter().all(|c| c.status.passes());
    Ok(TrustReport {
        ok,
        commits,
        unresolved_signers: signers.unresolved.clone(),
        signer_names,
    })
}

// --- platform-signed commits -----------------------------------------------------

/// Narrow the platform-key exemption to merge commits, in place.
///
/// The signature layer reports every commit that verifies against the exempt
/// keyring as `Exempt`. That alone proves only that *the platform* wrote the
/// bytes — and GitHub's `web-flow` key signs everything GitHub writes on
/// anyone's behalf: web-UI file edits (including a fork author editing their
/// own branch on github.com), commits made through the REST Contents API by
/// any writer, squash merges and Dependabot commits alike. Accepting the
/// signature as-is let a single-parent web edit skip DID signing entirely.
///
/// What a platform signature *can* vouch for is a merge, because a merge
/// introduces no content of its own: its tree is determined by its parents.
/// So a platform-signed commit keeps `Exempt` only if
///
/// 1. it is a merge — a single-parent or root commit is `PlatformSignedEdit`;
/// 2. each parent either passes in this range (`Trusted`, or itself an
///    `Exempt` merge) or is a **boundary** commit of the range — excluded from
///    it and therefore reachable from its base, i.e. already on the branch the
///    range is measured against. A merge must not launder a parent that did
///    not verify, so anything else is `PlatformMergeUnverifiedParent`;
/// 3. its tree is exactly the clean merge of those parents, recomputed here
///    with `git merge-tree --write-tree` (the merge-ort machinery GitHub's own
///    merges use). "Content derives from the parents" is only true of a clean
///    merge: GitHub's web conflict editor lets whoever can push the head
///    branch — a fork author included — write arbitrary text into the
///    conflicted files and have web-flow sign the result. A tree that differs,
///    or parents that do not merge cleanly, is `PlatformMergeAltered`.
///
///    The recomputation ignores `.gitattributes`: a checked-out attribute such
///    as `merge=union` would turn a conflict into a "clean" merge and so
///    accept a hand-written resolution. Attributes are read from the empty
///    tree (`--attr-source`, git 2.40+) with no global attributes file; an
///    older git is a hard error rather than an unpinned recomputation. A
///    repository whose real merges depend on committed merge attributes gets
///    `PlatformMergeAltered` for them — failing closed.
///
/// The parent and tree headers are read from the commit object the platform
/// signature covers, so they cannot be rewritten without breaking it.
///
/// Dependabot commits are single-parent and are **not** exempted. Their only
/// distinguishing mark is the `author` header (`dependabot[bot]`), with the
/// same `GitHub <noreply@github.com>` committer as any web edit, and nothing
/// binds that header to the Dependabot app: GitHub documents no guarantee
/// that a web-flow-signed commit's author is the actor who caused it, does
/// not document who the author of a squash commit is, and a flaw in exactly
/// this check once let anyone obtain web-flow-signed commits with an
/// arbitrary author (<https://iter.ca/post/gh-sig-pwn/>, fixed 2023). A
/// maintainer re-signs a Dependabot PR's commits with `did-git-sign`, or the
/// PR lands through a clean merge commit on top of a verified base.
///
/// A merge can appear before a parent merge in `rev-list` order when commit
/// dates are skewed, so verdicts are settled to a fixpoint rather than in one
/// pass.
fn apply_platform_merge_policy(
    source: MergeSource<'_>,
    commits: &[RangeCommit],
    verdicts: &mut [CommitVerdict],
) -> Result<()> {
    let mut undecided: BTreeSet<usize> = verdicts
        .iter()
        .enumerate()
        .filter(|(_, v)| matches!(v.status, CommitStatus::Exempt { .. }))
        .map(|(i, _)| i)
        .collect();
    if undecided.is_empty() {
        return Ok(());
    }
    let position: BTreeMap<&str, usize> = commits
        .iter()
        .enumerate()
        .map(|(i, c)| (c.sha.as_str(), i))
        .collect();
    // Fetched only if some platform merge has a parent outside the range.
    let mut boundary: Option<BTreeSet<String>> = None;
    // Checked once, before the first merge is recomputed.
    let mut git_checked = false;

    while !undecided.is_empty() {
        let mut settled = Vec::new();
        for &i in &undecided {
            let CommitStatus::Exempt { fingerprint } = &verdicts[i].status else {
                continue;
            };
            let fingerprint = fingerprint.clone();
            let parents = commit_parents(&commits[i].raw);
            if parents.len() < 2 {
                settled.push((i, CommitStatus::PlatformSignedEdit { fingerprint }));
                continue;
            }

            let mut failed = None;
            let mut waiting = false;
            for parent in &parents {
                match position.get(parent.as_str()) {
                    Some(&j) if undecided.contains(&j) => waiting = true,
                    Some(&j) if verdicts[j].status.passes() => {}
                    Some(_) => {
                        failed = Some(parent.clone());
                        break;
                    }
                    None => {
                        let boundary = match &mut boundary {
                            Some(set) => set,
                            empty => empty.insert(match source {
                                MergeSource::Git { repo_dir, range } => {
                                    range_boundary(repo_dir, range)?
                                }
                                MergeSource::Facts(facts) => facts.boundary.clone(),
                            }),
                        };
                        if !boundary.contains(parent) {
                            failed = Some(parent.clone());
                            break;
                        }
                    }
                }
            }

            let status = if let Some(parent) = failed {
                CommitStatus::PlatformMergeUnverifiedParent {
                    fingerprint,
                    parent,
                }
            } else if waiting {
                continue;
            } else {
                if !git_checked && let MergeSource::Git { repo_dir, .. } = source {
                    require_attr_source_git(repo_dir)?;
                }
                git_checked = true;
                let recompute = |ours: &str, theirs: &str| match source {
                    MergeSource::Git { repo_dir, .. } => recompute_merge(repo_dir, ours, theirs),
                    MergeSource::Facts(facts) => facts
                        .merges
                        .get(&commits[i].sha)
                        .cloned()
                        .unwrap_or_else(|| {
                            MergeOutcome::Unavailable(
                                "the merge was not recomputed for this check".to_string(),
                            )
                        }),
                };
                match clean_merge_mismatch(&commits[i].raw, &parents, recompute) {
                    None => CommitStatus::Exempt { fingerprint },
                    Some(detail) => CommitStatus::PlatformMergeAltered {
                        fingerprint,
                        detail,
                    },
                }
            };
            settled.push((i, status));
        }

        if settled.is_empty() {
            // Unreachable for a real commit graph (it is acyclic), but a
            // verdict that cannot be settled must not stay a pass.
            for &i in &undecided {
                if let CommitStatus::Exempt { fingerprint } = &verdicts[i].status {
                    verdicts[i].status = CommitStatus::PlatformMergeUnverifiedParent {
                        fingerprint: fingerprint.clone(),
                        parent: "(cyclic parent chain)".to_string(),
                    };
                }
            }
            break;
        }
        for (i, status) in settled {
            undecided.remove(&i);
            verdicts[i].status = status;
        }
    }
    Ok(())
}

/// The header block of a raw commit object: everything before the first
/// blank line, without continuation lines (the `gpgsig` armor).
///
/// Split on bytes before decoding: the message (and an `encoding` header's
/// charset) need not be UTF-8, and must not cost the commit its parents.
/// A header line that is not UTF-8 is skipped; `tree` and `parent` are hex.
fn commit_headers(raw: &[u8]) -> impl Iterator<Item = &str> {
    let end = raw
        .windows(2)
        .position(|w| w == b"\n\n")
        .unwrap_or(raw.len());
    raw[..end]
        .split(|&b| b == b'\n')
        .filter(|line| !line.starts_with(b" "))
        .filter_map(|line| std::str::from_utf8(line).ok())
}

/// The commit's parent SHAs, in order, from its raw object.
pub fn commit_parents(raw: &[u8]) -> Vec<String> {
    commit_headers(raw)
        .filter_map(|line| line.strip_prefix("parent "))
        .map(str::to_string)
        .collect()
}

/// `None` if the commit's tree is the clean merge of `parents`, as
/// `recompute` finds it; otherwise why not.
fn clean_merge_mismatch(
    raw: &[u8],
    parents: &[String],
    recompute: impl FnOnce(&str, &str) -> MergeOutcome,
) -> Option<String> {
    let [ours, theirs] = parents else {
        return Some(format!(
            "{}-parent merge; the platform creates only two-parent merges",
            parents.len()
        ));
    };
    let Some(tree) = commit_headers(raw).find_map(|line| line.strip_prefix("tree ")) else {
        return Some("commit has no tree header".to_string());
    };
    match recompute(ours, theirs) {
        MergeOutcome::Clean { tree: merged } if merged == tree => None,
        MergeOutcome::Clean { tree: merged } => Some(format!(
            "tree {tree} is not the clean merge of its parents ({merged}); \
             the merge added content of its own"
        )),
        MergeOutcome::Conflict => Some(
            "its parents do not merge cleanly, so the conflicts were resolved by hand \
             (e.g. in the web UI) and that resolution is unsigned content"
                .to_string(),
        ),
        MergeOutcome::Unavailable(why) => Some(format!("could not recompute the merge: {why}")),
    }
}

/// The git arguments that recompute the merge of `ours` and `theirs` as the
/// platform-merge policy requires: `merge-tree --write-tree` (merge-ort, as
/// the platform's own merges), with attributes read from the empty tree and
/// no global attributes file, so a committed `merge=union` cannot turn a
/// conflict into a "clean" merge. Everything after `git` (and any `-C`/`-c`
/// of the caller's own); needs git 2.40+.
///
/// `merge_base` pins the merge base instead of letting git search history
/// for it — for a repository holding too little history to find it (a
/// shallow fetch). With several merge bases (a criss-cross), one pinned base
/// can merge differently from git's recursive virtual base; that shows as a
/// mismatch, which fails closed.
pub fn merge_tree_args(ours: &str, theirs: &str, merge_base: Option<&str>) -> Vec<String> {
    let mut args = vec![
        format!("--attr-source={EMPTY_TREE}"),
        "-c".to_string(),
        "core.attributesFile=/dev/null".to_string(),
        "merge-tree".to_string(),
        "--write-tree".to_string(),
        "--no-messages".to_string(),
    ];
    if let Some(base) = merge_base {
        args.push(format!("--merge-base={base}"));
    }
    args.push("--end-of-options".to_string());
    args.push(ours.to_string());
    args.push(theirs.to_string());
    args
}

/// Read the result of running [`merge_tree_args`].
///
/// Exit 1 is a conflict — except that git also exits 1 when a parent is not
/// a commit it has ("not something we can merge": an unknown id, or one
/// beyond a shallow cut), which is the repository's gap, not the merge's
/// fault, and is reported as such (SEC-4045 / VGI-05).
pub fn merge_outcome(code: Option<i32>, stdout: &[u8], stderr: &[u8]) -> MergeOutcome {
    let stderr = String::from_utf8_lossy(stderr);
    match code {
        Some(0) => MergeOutcome::Clean {
            tree: String::from_utf8_lossy(stdout)
                .lines()
                .next()
                .unwrap_or("")
                .trim()
                .to_string(),
        },
        Some(1) if stderr.contains("not something we can merge") => MergeOutcome::Unavailable(
            format!("a parent is not in the repository: {}", stderr.trim()),
        ),
        Some(1) => MergeOutcome::Conflict,
        _ => MergeOutcome::Unavailable(stderr.trim().to_string()),
    }
}

/// Recompute the merge of `ours` and `theirs` in the checkout at `repo_dir`.
fn recompute_merge(repo_dir: &Path, ours: &str, theirs: &str) -> MergeOutcome {
    // A parent the repository lacks makes merge-tree fail in a way that
    // reads as a conflict; name the gap instead (VGI-05).
    for parent in [ours, theirs] {
        let present = Command::new("git")
            .arg("-C")
            .arg(repo_dir)
            .args(["cat-file", "-e", "--end-of-options"])
            .arg(format!("{parent}^{{commit}}"))
            .output()
            .is_ok_and(|o| o.status.success());
        if !present {
            return MergeOutcome::Unavailable(format!(
                "parent {parent} is not in the repository (it needs the full history, not a \
                 shallow clone)"
            ));
        }
    }
    match Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(merge_tree_args(ours, theirs, None))
        .output()
    {
        Ok(output) => match merge_outcome(output.status.code(), &output.stdout, &output.stderr) {
            MergeOutcome::Unavailable(why) => MergeOutcome::Unavailable(format!(
                "it needs the full history, not a shallow clone: {why}"
            )),
            outcome => outcome,
        },
        Err(e) => MergeOutcome::Unavailable(format!("could not run git merge-tree: {e}")),
    }
}

/// git's well-known empty tree.
const EMPTY_TREE: &str = "4b825dc642cb6eb9a060e54bf8d69288fbee4904";

/// The oldest git whose merge recomputation can be pinned to no attributes:
/// `--attr-source` arrived in 2.40 (`merge-tree --write-tree` in 2.38).
const MIN_GIT: (u32, u32) = (2, 40);

/// Refuse to recompute merges on a git that cannot ignore `.gitattributes`.
fn require_attr_source_git(repo_dir: &Path) -> Result<()> {
    let version = git(repo_dir, &["version"])?;
    match parse_git_version(&version) {
        Some(found) if found >= MIN_GIT => Ok(()),
        _ => bail!(
            "verifying platform-signed merges needs git {}.{} or newer (for \
             --attr-source), found {version:?}; GitHub-hosted runners ship a newer git",
            MIN_GIT.0,
            MIN_GIT.1
        ),
    }
}

/// `(major, minor)` from `git version 2.50.1 (Apple Git-155)`.
fn parse_git_version(output: &str) -> Option<(u32, u32)> {
    let number = output.trim().strip_prefix("git version ")?;
    let mut parts = number.split(|c: char| !c.is_ascii_digit());
    let major = parts.next()?.parse().ok()?;
    let minor = parts.next()?.parse().ok()?;
    Some((major, minor))
}

// --- signature layer ---------------------------------------------------------

/// Result of the cryptographic check for one commit.
#[derive(Debug, Clone, PartialEq)]
pub enum SignatureCheck {
    Unsigned,
    Malformed(String),
    NoSignerDid { committer: String },
    ConflictingSignerDids { trailer: String, committer: String },
    UnresolvedSigner { did: String, error: String },
    UnknownKey { did: String, fingerprint: String },
    BadSignature { signer_did: String },
    PgpRejected { detail: String },
    Exempt { fingerprint: String },
    Valid { signer_did: String },
}

/// Verify one raw commit object against the resolved signers.
///
/// The identity comes from the commit's own `committer` header, and is checked
/// against itself: the DID it claims must publish the key that signed, and the
/// signature must verify over a payload that includes that very header. The
/// claim is therefore never trusted — it only selects which document to check
/// the key against, and a commit naming a DID it cannot sign for fails here.
pub fn check_commit_signature(
    raw: &[u8],
    signers: &ResolvedSigners,
    exempt: Option<&ExemptKeyring>,
) -> SignatureCheck {
    let (payload, pem) = match split_signed_commit(raw) {
        Ok(Some(parts)) => parts,
        Ok(None) => return SignatureCheck::Unsigned,
        Err(e) => return SignatureCheck::Malformed(e.to_string()),
    };
    // Platform commits (GitHub web-UI merges and edits, Dependabot) are
    // PGP-signed; they can pass only via the explicitly committed exempt
    // keyring. `Exempt` here is provisional: `verify_prepared` keeps it only
    // for clean merges of passing parents (see `apply_platform_merge_policy`).
    if pem.starts_with("-----BEGIN PGP SIGNATURE-----") {
        let Some(keyring) = exempt else {
            return SignatureCheck::PgpRejected {
                detail: "PGP-signed commit, but no exempt keyring is configured".to_string(),
            };
        };
        return match keyring.verify(&pem, &payload) {
            Ok(fingerprint) => SignatureCheck::Exempt { fingerprint },
            Err(detail) => SignatureCheck::PgpRejected { detail },
        };
    }
    let sig = match SshSig::from_pem(normalize_sshsig_armor(&pem).as_bytes()) {
        Ok(sig) => sig,
        Err(e) => return SignatureCheck::Malformed(format!("sshsig did not parse: {e}")),
    };
    let key = match signing_key(&sig) {
        Ok(key) => key,
        Err(detail) => return SignatureCheck::Malformed(detail),
    };

    // The identity is read from the payload — the bytes the signature covers —
    // so a claim that survives verification is one the signer committed to.
    if let Some((trailer, committer)) = conflicting_signer_dids(&payload) {
        return SignatureCheck::ConflictingSignerDids { trailer, committer };
    }
    let Some(claimed) = signer_did(&payload) else {
        return SignatureCheck::NoSignerDid {
            committer: committer_identity(&payload).unwrap_or_else(|| "(absent)".to_string()),
        };
    };
    let Some(published) = signers.published(&claimed) else {
        let error = signers
            .unresolved
            .get(&claimed)
            .cloned()
            .unwrap_or_else(|| "not resolved".to_string());
        return SignatureCheck::UnresolvedSigner {
            did: claimed,
            error,
        };
    };
    if !published.contains(&key) {
        return SignatureCheck::UnknownKey {
            did: claimed,
            fingerprint: hex::encode(key.as_bytes()),
        };
    }
    let public_key = ssh_key::PublicKey::from(sig.public_key().clone());
    match public_key.verify(GIT_SSHSIG_NAMESPACE, &payload, &sig) {
        Ok(()) => SignatureCheck::Valid {
            signer_did: claimed,
        },
        Err(_) => SignatureCheck::BadSignature {
            signer_did: claimed,
        },
    }
}

/// The FIDO application every OpenSSH security key is enrolled under unless
/// the user overrides it.
const FIDO_SSH_APPLICATION: &str = "ssh:";

/// FIDO authenticator-data flag: the user was present (touched the key).
const FIDO_USER_PRESENT: u8 = 0x01;

/// The key `sig` was made with, in the form a DID document publishes it.
///
/// OpenSSH's four signing types are accepted: Ed25519 and P-256, each either
/// as a software key or as a FIDO security key (`sk-`). A FIDO signature must
/// carry the user-presence flag — OpenSSH's own default, so a key that signs
/// without a touch cannot sign as its DID — and its key must be enrolled under
/// the `ssh:` application.
fn signing_key(sig: &SshSig) -> Result<PublishedKey, String> {
    let p256 = |key: &EcdsaPublicKey| match key {
        EcdsaPublicKey::NistP256(point) => <[u8; 33]>::try_from(point.compress().as_bytes())
            .map(PublishedKey::P256)
            .map_err(|_| "P-256 public key is not a curve point".to_string()),
        other => Err(format!(
            "unsupported signature algorithm: {}",
            other.algorithm()
        )),
    };
    let (key, application) = match sig.public_key() {
        KeyData::Ed25519(key) => return Ok(PublishedKey::Ed25519(key.0)),
        KeyData::Ecdsa(key) => return p256(key),
        KeyData::SkEd25519(sk) => (PublishedKey::Ed25519(sk.public_key().0), sk.application()),
        KeyData::SkEcdsaSha2NistP256(sk) => (
            p256(&EcdsaPublicKey::NistP256(*sk.ec_point()))?,
            sk.application(),
        ),
        _ => {
            return Err(format!(
                "unsupported signature algorithm: {}",
                sig.algorithm()
            ));
        }
    };
    if application != FIDO_SSH_APPLICATION {
        return Err(format!(
            "FIDO key enrolled under application {application:?}, not {FIDO_SSH_APPLICATION:?}"
        ));
    }
    // The signature ends with the authenticator's flags byte and a 4-byte
    // counter (PROTOCOL.u2f).
    let bytes = sig.signature_bytes();
    let flags = bytes
        .len()
        .checked_sub(5)
        .map(|at| bytes[at])
        .ok_or_else(|| "FIDO signature is truncated".to_string())?;
    if flags & FIDO_USER_PRESENT == 0 {
        return Err("FIDO signature was made without user presence (no touch)".to_string());
    }
    Ok(key)
}

/// Load the exempt keyring named by the args, resolving relative to the repo.
fn load_exempt_keyring(args: &VerifyTrustArgs) -> Result<Option<ExemptKeyring>> {
    let Some(path) = &args.exempt_keyring else {
        return Ok(None);
    };
    let path = if path.is_absolute() {
        path.clone()
    } else {
        args.repo_dir.join(path)
    };
    Ok(Some(ExemptKeyring::load(&path)?))
}

// --- DID resolution ----------------------------------------------------------

/// Build the DID resolver used for both the registry endpoint and the signers.
///
/// `resolve_agent_names` turns on the resolver's shortcut derivation, which
/// round-trips each claimed name before it is treated as its DID's — see
/// [`VerifyTrustArgs::resolve_agent_names`].
///
/// **Public hosts only.** Every DID this resolver is asked about is chosen by
/// the author of the commits under review: the `Signed-by-DID` trailer and the
/// committer header are attacker-supplied on a fork pull request, and resolving
/// a `did:web`/`did:webvh` DID is an outbound fetch of the host the DID names.
/// On a self-hosted runner with internal reachability, that would be an SSRF
/// primitive with the per-signer resolution error as its oracle. `PublicOnly`
/// refuses non-public names outright, refuses a name whose resolved addresses
/// are non-public, connects only to the addresses it checked, follows no
/// redirect and ignores proxy environment variables.
///
/// It is stated rather than left to the default deliberately: `with_host_policy`
/// does not exist before `affinidi-did-resolver-cache-sdk` 0.8.37, the release
/// that first guards `did:webvh`, so a downgrade fails to compile instead of
/// quietly reopening the fetch. There is **no opt-out here by design** — a DID
/// on an internal host is not an identity this verifier can be asked to trust,
/// and `max_signers` bounds the count rather than the reach.
pub async fn build_resolver(resolve_agent_names: bool) -> Result<affinidi_tdk::TDK> {
    build_resolver_with_cache_ttl(resolve_agent_names, DEFAULT_DID_CACHE_TTL_SECS).await
}

/// How long a resolved DID document is trusted before it is resolved again,
/// by default (the resolver's own default, stated so it cannot drift).
pub const DEFAULT_DID_CACHE_TTL_SECS: u32 = 300;

/// [`build_resolver`] with an explicit cache lifetime for resolved DID
/// documents: how long a key the signer has since rotated out can still be
/// trusted, and a key it rotated in can go unseen — a long-running service
/// states it rather than inherit it.
pub async fn build_resolver_with_cache_ttl(
    resolve_agent_names: bool,
    cache_ttl_secs: u32,
) -> Result<affinidi_tdk::TDK> {
    use affinidi_did_resolver_cache_sdk::network_resolvers::HostPolicy;
    use affinidi_tdk::TDK;
    use affinidi_tdk::common::config::TDKConfig;
    use affinidi_tdk::did_resolver::config::DIDCacheConfigBuilder;

    // `with_resolve_shortcuts` exists because `vta-sdk/agent-names` turns on
    // `affinidi-did-resolver-cache-sdk/agent-names`, which cargo unifies onto
    // the resolver the TDK builds here.
    TDK::new(
        TDKConfig::builder()
            .with_load_environment(false)
            .with_did_resolver_config(
                DIDCacheConfigBuilder::default()
                    .with_cache_ttl(cache_ttl_secs)
                    .with_host_policy(HostPolicy::PublicOnly)
                    .with_resolve_shortcuts(resolve_agent_names)
                    .build(),
            )
            .build()
            .context("TDK config")?,
        None,
    )
    .await
    .context("TDK init")
}

/// The Trust Registry's **REST** endpoint, from its DID document.
///
/// HTTPS only: for a caller that can speak nothing else. A registry that
/// advertises no REST service — which is allowed; the interface is optional
/// — is an error here, naming what it does advertise. To reach any registry,
/// use [`registry::discover_registry_route`] with
/// [`registry::supported_transports`] and [`Registry::for_route`].
///
/// There is deliberately **no fallback to guessing a URL from the DID's
/// domain**. `vta-sdk` does that for a VTA, where a wrong host merely fails
/// authentication; here a wrong host is one whose authorization answers we
/// would believe.
pub async fn resolve_registry_endpoint(
    tdk: &affinidi_tdk::TDK,
    registry_did: &str,
) -> Result<String> {
    let choice = registry::discover_registry_route(
        tdk,
        registry_did,
        TransportSelector::Https,
        &[TransportKind::Https],
    )
    .await?;
    tracing::debug!(endpoint = %choice.endpoint, "discovered registry REST endpoint");
    Ok(choice.endpoint)
}

/// Resolve every DID the range claimed: collect the Ed25519 keys their
/// documents publish, and name each signer from the same document. A DID that
/// fails to resolve is recorded (its commits fail as `unresolvedSigner`)
/// without blocking the others.
pub async fn resolve_signer_keys(
    tdk: &affinidi_tdk::TDK,
    dids: &[String],
) -> Result<ResolvedSigners> {
    let mut signers = ResolvedSigners::default();
    for did in dids {
        match tdk.did_resolver().resolve(did).await {
            Ok(response) => {
                // A shortcut is only ever set after the resolver checked the
                // claimed name resolves back to this DID; anything else the
                // document claims is a bare self-assertion.
                let name = signer_display_name(
                    response.shortcut.as_ref().map(|s| s.label()),
                    &vta_sdk::display_name::agent_name::claimed_names(&response.doc),
                );
                if let Some(name) = name {
                    signers.names.insert(did.clone(), name);
                }

                let doc = serde_json::to_value(&response.doc)
                    .with_context(|| format!("DID document for {did} did not serialize"))?;
                let published = signing_keys_from_doc(&doc);
                if published.is_empty() {
                    // Left out of `keys` deliberately: a document with no
                    // signing key can verify nothing, and recording it as
                    // resolved-but-empty would report its commits as an
                    // unknown key rather than as this, the actual cause.
                    signers.unresolved.insert(
                        did.clone(),
                        "DID document lists no Ed25519 or P-256 key under assertionMethod"
                            .to_string(),
                    );
                } else {
                    signers.keys.insert(did.clone(), published);
                }
            }
            Err(e) => {
                signers
                    .unresolved
                    .insert(did.clone(), format!("resolution failed: {e}"));
            }
        }
    }
    Ok(signers)
}

/// Pick what to call a signer, given the name its resolution verified (if any)
/// and the names its document claims.
///
/// A verified shortcut wins outright. Otherwise the first claim is reported
/// **unverified**: `alsoKnownAs` is self-asserted, so a hostile DID can claim
/// `mybank.com/@treasury` and a verifier that printed that bare would have
/// told the reviewer, in an authoritative voice, that the bank signed this
/// commit. The claim still surfaces — a DID *attempting* to present as
/// someone else is exactly what a reviewer should see — but tagged, and
/// ranked below every trusted source. See [`vta_sdk::display_name`].
fn signer_display_name(verified: Option<&str>, claimed: &[String]) -> Option<DisplayName> {
    if let Some(name) = verified {
        return Some(DisplayName::new(
            name,
            NameSource::AgentName { verified: true },
        ));
    }
    claimed
        .first()
        .map(|name| DisplayName::new(name, NameSource::AgentName { verified: false }))
}

// --- registry layer -----------------------------------------------------------

/// Per-DID registry decision: `Ok(Some(resource))` = authorized under that
/// tuple resource, `Ok(None)` = denied everywhere queried, `Err` =
/// registry unavailable.
type RegistryDecisions = BTreeMap<String, Result<Option<String>, String>>;

/// One TRQP authorization query per distinct signer DID.
async fn query_registry(
    args: &VerifyTrustArgs,
    client: &TrqlClient,
    signer_dids: &BTreeSet<String>,
) -> RegistryDecisions {
    let mut decisions = RegistryDecisions::new();
    if signer_dids.is_empty() {
        return decisions;
    }
    // The primary resource, then the broader fallback if it did not grant.
    let mut resources = vec![args.resource.clone()];
    if let Some(fallback) = &args.fallback_resource
        && fallback != &args.resource
    {
        resources.push(fallback.clone());
    }
    for did in signer_dids {
        let mut decision: Result<Option<String>, String> = Ok(None);
        for resource in &resources {
            // The VTC's DID is TRQP's `authorityId`. A registry records
            // identities: a did:scid without its `?src=` locator (VTI-KEY-160).
            let query = TrqpQuery::new(
                vgi_core::signer_identity(did),
                vgi_core::signer_identity(&args.vtc_did),
                &args.action,
                resource,
            );
            match client.authorization(query).await {
                Ok(response) if response.authorized => {
                    decision = Ok(Some(resource.clone()));
                    break;
                }
                Ok(_) => {}
                Err(
                    e @ TrqlError::Rejected {
                        retryable: true, ..
                    },
                ) => {
                    // The registry answered but could not decide (e.g. its
                    // data is stale): an availability problem, not a denial.
                    // Fail closed as for an unreachable registry.
                    decision = Err(e.to_string());
                    break;
                }
                Err(e @ TrqlError::Rejected { .. }) => {
                    // The registry answered and said no (e.g. unknown tuple
                    // rejected rather than answered false) — a denial, not
                    // an availability problem; the fallback may still grant.
                    tracing::debug!("registry rejected the query for {did}: {e}");
                }
                Err(e) => {
                    // Fail closed: with any scope undeterminable, "denied"
                    // cannot be distinguished from "unreachable".
                    decision = Err(e.to_string());
                    break;
                }
            }
        }
        decisions.insert(did.clone(), decision);
    }
    decisions
}

/// Combine the signature check with the registry decision.
fn status_of(signature: SignatureCheck, decisions: &RegistryDecisions) -> CommitStatus {
    match signature {
        SignatureCheck::Unsigned => CommitStatus::Unsigned,
        SignatureCheck::Malformed(detail) => CommitStatus::Malformed(detail),
        SignatureCheck::NoSignerDid { committer } => CommitStatus::NoSignerDid { committer },
        SignatureCheck::ConflictingSignerDids { trailer, committer } => {
            CommitStatus::ConflictingSignerDids { trailer, committer }
        }
        SignatureCheck::UnresolvedSigner { did, error } => {
            CommitStatus::UnresolvedSigner { did, error }
        }
        SignatureCheck::UnknownKey { did, fingerprint } => {
            CommitStatus::UnknownKey { did, fingerprint }
        }
        SignatureCheck::BadSignature { signer_did } => CommitStatus::BadSignature { signer_did },
        SignatureCheck::PgpRejected { detail } => CommitStatus::PgpRejected { detail },
        SignatureCheck::Exempt { fingerprint } => CommitStatus::Exempt { fingerprint },
        SignatureCheck::Valid { signer_did } => match decisions.get(&signer_did) {
            Some(Ok(Some(resource))) => CommitStatus::Trusted {
                signer_did,
                resource: resource.clone(),
            },
            Some(Ok(None)) => CommitStatus::Unauthorized { signer_did },
            Some(Err(error)) => CommitStatus::RegistryUnavailable {
                signer_did,
                error: error.clone(),
            },
            None => CommitStatus::RegistryUnavailable {
                signer_did,
                error: "no registry decision recorded".to_string(),
            },
        },
    }
}

// --- git plumbing --------------------------------------------------------------

/// List the commits in `range`, oldest first.
///
/// `range` is caller-supplied (a CI input), so it must never reach git as an
/// option: a leading `-` is rejected outright, and `--end-of-options` (git
/// 2.24+) makes git itself treat whatever follows as a revision.
pub fn list_commits(repo_dir: &Path, range: &str) -> Result<Vec<String>> {
    if range.starts_with('-') {
        bail!("--range must be a revision range, not an option: {range:?}");
    }
    let output = git(
        repo_dir,
        &["rev-list", "--reverse", "--end-of-options", range],
    )?;
    Ok(output.lines().map(str::to_string).collect())
}

/// The range's boundary: commits outside it that are parents of commits in
/// it. Git computes these as the excluded parents reachable from the range's
/// negative side (the `A` of `A..B`), so a boundary commit is one already on
/// the base branch. A parent missing from the repository (a shallow clone) is
/// never on this list.
pub fn range_boundary(repo_dir: &Path, range: &str) -> Result<BTreeSet<String>> {
    if range.starts_with('-') {
        bail!("--range must be a revision range, not an option: {range:?}");
    }
    let output = git(
        repo_dir,
        &["rev-list", "--boundary", "--end-of-options", range],
    )?;
    Ok(output
        .lines()
        .filter_map(|line| line.strip_prefix('-'))
        .map(str::to_string)
        .collect())
}

/// Read one raw commit object.
pub fn read_commit_raw(repo_dir: &Path, sha: &str) -> Result<Vec<u8>> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(["cat-file", "commit", sha])
        .output()
        .context("running git cat-file")?;
    if !output.status.success() {
        bail!(
            "git cat-file commit {sha} failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(output.stdout)
}

fn git(repo_dir: &Path, args: &[&str]) -> Result<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(repo_dir)
        .args(args)
        .output()
        .with_context(|| format!("running git {}", args.join(" ")))?;
    if !output.status.success() {
        bail!(
            "git {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&output.stderr)
        );
    }
    Ok(String::from_utf8(output.stdout)?.trim_end().to_string())
}

// --- reporting ------------------------------------------------------------------

fn print_report(args: &VerifyTrustArgs, report: &TrustReport) -> Result<()> {
    if args.json {
        println!("{}", serde_json::to_string_pretty(report)?);
        return Ok(());
    }

    // Per-commit lines name the signer and abbreviate its DID; the signer
    // block below carries every DID in full, so nothing a reviewer has to
    // check against the registry is lost to the abbreviation.
    let signer = |did: &str| render_signer(report, did);

    for commit in &report.commits {
        let short = &commit.sha[..commit.sha.len().min(12)];
        match &commit.status {
            CommitStatus::Trusted {
                signer_did,
                resource,
            } => {
                println!(
                    "TRUSTED      {short}  {} (via {resource})",
                    signer(signer_did)
                );
            }
            CommitStatus::Exempt { fingerprint } => {
                println!("EXEMPT       {short}  PGP-signed by exempt platform key {fingerprint}");
            }
            CommitStatus::PgpRejected { detail } => {
                println!("PGP-REJECTED {short}  {detail}");
            }
            CommitStatus::PlatformSignedEdit { fingerprint } => {
                println!(
                    "PLAT-EDIT    {short}  signed by platform key {fingerprint}, but not a merge: \
                     the platform signs any web or API edit, so only merges are exempt. \
                     Re-sign this commit with did-git-sign: `git rebase -i <base>` and add \
                     `exec git commit --amend --no-edit -S` after its pick (runbook §5)"
                );
            }
            CommitStatus::PlatformMergeUnverifiedParent {
                fingerprint,
                parent,
            } => {
                println!(
                    "PLAT-MERGE   {short}  merge signed by platform key {fingerprint} has parent \
                     {parent}, which neither passes nor is on the base branch; fix that commit"
                );
            }
            CommitStatus::PlatformMergeAltered {
                fingerprint,
                detail,
            } => {
                println!(
                    "PLAT-MERGE   {short}  merge signed by platform key {fingerprint}: {detail}; \
                     merge locally and sign it with did-git-sign"
                );
            }
            CommitStatus::Unauthorized { signer_did } => {
                println!(
                    "UNAUTHORIZED {short}  {} is not authorized by the registry",
                    signer(signer_did)
                );
            }
            CommitStatus::RegistryUnavailable { signer_did, error } => {
                println!(
                    "UNAVAILABLE  {short}  signed by {}; registry check failed: {error}",
                    signer(signer_did)
                );
            }
            CommitStatus::BadSignature { signer_did } => {
                println!(
                    "BAD-SIG      {short}  signature by {} does not verify",
                    signer(signer_did)
                );
            }
            CommitStatus::UnknownKey { did, fingerprint } => {
                println!(
                    "UNKNOWN-KEY  {short}  {} publishes no key {fingerprint}: the signer's DID \
                     no longer publishes the key this commit was signed with (usually a key \
                     rotation since it was signed). Re-sign the commit with the current key: \
                     `git rebase -i <base>` and add `exec git commit --amend --no-edit -S` \
                     after its pick (runbook §5)",
                    signer(did)
                );
            }
            CommitStatus::UnresolvedSigner { did, error } => {
                println!("UNRESOLVED   {short}  claimed signer {did} did not resolve: {error}");
            }
            CommitStatus::NoSignerDid { committer } => {
                println!("NO-SIGNER    {short}  committer <{committer}> is not a DID");
            }
            CommitStatus::ConflictingSignerDids { trailer, committer } => {
                println!(
                    "CONFLICT     {short}  Signed-by-DID {trailer} disagrees with committer DID {committer}"
                );
            }
            CommitStatus::Malformed(detail) => {
                println!("MALFORMED    {short}  {detail}");
            }
            CommitStatus::Unsigned => {
                println!("UNSIGNED     {short}  commit carries no signature");
            }
        }
    }

    print_signer_block(args, report);

    let passing = report.commits.iter().filter(|c| c.status.passes()).count();
    println!(
        "{}: {passing}/{} commits pass",
        if report.ok { "PASS" } else { "FAIL" },
        report.commits.len()
    );
    Ok(())
}

/// A signer for one commit line: `name (did:webvh:QmXk…:example.com)`, or the
/// abbreviated DID alone when nothing names it. Unverified names carry the
/// `[unverified]` tag `NameBook` appends — surfaces must not strip it.
fn render_signer(report: &TrustReport, did: &str) -> String {
    match report.signer_names.get(did) {
        Some(name) if name.is_trusted() => {
            format!(
                "{} ({})",
                name.name,
                vta_sdk::display_name::shorten_did(did)
            )
        }
        Some(name) => format!(
            "{}{} ({})",
            name.name,
            vta_sdk::display_name::UNVERIFIED_SUFFIX,
            vta_sdk::display_name::shorten_did(did)
        ),
        None => vta_sdk::display_name::shorten_did(did),
    }
}

/// The signers that signed this range, each with its full DID.
///
/// Emitted only when something was named — on a repo whose signers claim no
/// agent names this would be a list of DIDs already on every line above.
fn print_signer_block(args: &VerifyTrustArgs, report: &TrustReport) {
    if report.signer_names.is_empty() {
        return;
    }
    println!();
    println!("Signers:");
    for (did, name) in &report.signer_names {
        let tag = if name.is_trusted() {
            String::new()
        } else {
            format!(" {}", vta_sdk::display_name::UNVERIFIED_SUFFIX.trim())
        };
        println!("  {}{tag}", name.name);
        println!("    {did}");
    }
    if !args.resolve_agent_names && report.signer_names.values().any(|n| !n.is_trusted()) {
        println!();
        println!(
            "  Names above are claimed by the DID and were not checked. Pass \
             --resolve-agent-names to resolve each claim back to its DID."
        );
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used, clippy::expect_used)]

    use super::*;
    use ed25519_dalek::SigningKey;
    use std::sync::Arc;
    use trql_client::ServiceCapabilities;
    use vgi_core::create_ssh_signature;

    fn test_key() -> (SigningKey, [u8; 32]) {
        let signing = SigningKey::from_bytes(&[7u8; 32]);
        let public = signing.verifying_key().to_bytes();
        (signing, public)
    }

    const SIGNER: &str = "did:webvh:QmSigner:example.com";

    /// The signing keys `resolve_signer_keys` takes from a resolved document,
    /// which reaches it typed and is re-serialized: `assertionMethod` has to
    /// survive that round trip, or every signer would come back keyless.
    /// Shaped as the VTA issues a did:webvh — Ed25519 `#key-0` for signing,
    /// X25519 `#key-1` for agreement — plus a second Ed25519 key the document
    /// holds for authentication only, which must not sign (VGI-02).
    #[test]
    fn only_assertion_method_keys_survive_the_typed_document() {
        let multikey = |prefix: [u8; 2], seed: u8| {
            let public = SigningKey::from_bytes(&[seed; 32])
                .verifying_key()
                .to_bytes();
            let mut bytes = prefix.to_vec();
            bytes.extend_from_slice(&public);
            (
                public,
                multibase::encode(multibase::Base::Base58Btc, &bytes),
            )
        };
        let (signing, signing_mb) = multikey(vgi_core::ED25519_MULTICODEC_PREFIX, 1);
        let (_, agreement_mb) = multikey([0xEC, 0x01], 2);
        let (_, auth_only_mb) = multikey(vgi_core::ED25519_MULTICODEC_PREFIX, 3);
        let method = |fragment: &str, key: &str| {
            serde_json::json!({
                "id": format!("{SIGNER}#{fragment}"),
                "type": "Multikey",
                "controller": SIGNER,
                "publicKeyMultibase": key,
            })
        };
        let doc: affinidi_tdk::did_common::Document = serde_json::from_value(serde_json::json!({
            "@context": ["https://www.w3.org/ns/did/v1"],
            "id": SIGNER,
            "verificationMethod": [
                method("key-0", &signing_mb),
                method("key-1", &agreement_mb),
                method("key-2", &auth_only_mb),
            ],
            "authentication": [format!("{SIGNER}#key-0"), format!("{SIGNER}#key-2")],
            "assertionMethod": [format!("{SIGNER}#key-0")],
            "keyAgreement": [format!("{SIGNER}#key-1")],
        }))
        .unwrap();

        let reserialized = serde_json::to_value(&doc).unwrap();
        assert_eq!(
            signing_keys_from_doc(&reserialized),
            vec![PublishedKey::Ed25519(signing)]
        );
    }

    /// An unsigned commit whose committer claims `SIGNER`, as `did-git-sign`
    /// writes it: `user.email` is the verification-method id.
    fn unsigned_commit() -> String {
        commit_committed_by(&format!("{SIGNER}#key-0"))
    }

    fn commit_committed_by(committer: &str) -> String {
        format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             author A U Thor <a@example.com> 1700000000 +0000\n\
             committer A U Thor <{committer}> 1700000000 +0000\n\
             \n\
             a message\n"
        )
    }

    /// A signer set in which `SIGNER` publishes `public`.
    fn signers_publishing(public: [u8; 32]) -> ResolvedSigners {
        ResolvedSigners::from_keys([(SIGNER, vec![public])])
    }

    /// Insert a gpgsig header before the blank line, continuation-indented,
    /// exactly as git stores it.
    fn signed_commit(payload: &str, armored: &str) -> String {
        let (headers, body) = payload.split_once("\n\n").unwrap();
        let mut sig_header = String::from("gpgsig ");
        let mut lines = armored.trim_end().split('\n');
        sig_header.push_str(lines.next().unwrap());
        for line in lines {
            sig_header.push('\n');
            sig_header.push(' ');
            sig_header.push_str(line);
        }
        format!("{headers}\n{sig_header}\n\n{body}")
    }

    // --- the four OpenSSH signing key types ---

    const FIDO_UP: u8 = 0x01;

    fn p256_key() -> p256::ecdsa::SigningKey {
        p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap()
    }

    fn p256_published(key: &p256::ecdsa::SigningKey) -> PublishedKey {
        let point = key.verifying_key().to_encoded_point(true);
        PublishedKey::P256(point.as_bytes().try_into().unwrap())
    }

    fn p256_key_data(key: &p256::ecdsa::SigningKey) -> EcdsaPublicKey {
        EcdsaPublicKey::from_sec1_bytes(key.verifying_key().to_encoded_point(false).as_bytes())
            .unwrap()
    }

    /// The bytes a FIDO authenticator signs over (PROTOCOL.u2f).
    fn fido_signed_data(application: &str, flags: u8, message: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        let mut data = sha2::Sha256::digest(application.as_bytes()).to_vec();
        data.push(flags);
        data.extend(7u32.to_be_bytes());
        data.extend(sha2::Sha256::digest(message));
        data
    }

    fn fido_trailer(mut signature: Vec<u8>, flags: u8) -> Vec<u8> {
        signature.push(flags);
        signature.extend(7u32.to_be_bytes());
        signature
    }

    enum TestKey {
        Ed25519,
        P256,
        SkEd25519 {
            application: &'static str,
            flags: u8,
        },
        SkP256 {
            application: &'static str,
            flags: u8,
        },
    }

    /// Sign `payload` as git would with an OpenSSH key of `kind`, returning
    /// the signed commit and the key as the signer's DID publishes it.
    fn sign_commit_as(payload: &str, kind: &TestKey) -> (String, PublishedKey) {
        use p256::ecdsa::signature::Signer as _;
        use ssh_key::public::{Ed25519PublicKey, SkEcdsaSha2NistP256, SkEd25519};
        use ssh_key::{Algorithm, HashAlg, Signature};

        let message =
            SshSig::signed_data(GIT_SSHSIG_NAMESPACE, HashAlg::Sha512, payload.as_bytes()).unwrap();
        let (ed25519, ed25519_public) = test_key();
        let p256 = p256_key();
        let (key_data, signature, published) = match *kind {
            TestKey::Ed25519 => {
                return (sign_commit(payload, &ed25519), ed25519_public.into());
            }
            TestKey::P256 => {
                let sig: p256::ecdsa::Signature = p256.sign(&message);
                (
                    KeyData::Ecdsa(p256_key_data(&p256)),
                    Signature::try_from(sig).unwrap(),
                    p256_published(&p256),
                )
            }
            TestKey::SkEd25519 { application, flags } => {
                use ed25519_dalek::Signer as _;
                let sig = ed25519.sign(&fido_signed_data(application, flags, &message));
                (
                    KeyData::SkEd25519(SkEd25519::new(
                        Ed25519PublicKey(ed25519_public),
                        application,
                    )),
                    Signature::new(
                        Algorithm::SkEd25519,
                        fido_trailer(sig.to_bytes().to_vec(), flags),
                    )
                    .unwrap(),
                    ed25519_public.into(),
                )
            }
            TestKey::SkP256 { application, flags } => {
                let sig: p256::ecdsa::Signature =
                    p256.sign(&fido_signed_data(application, flags, &message));
                let EcdsaPublicKey::NistP256(point) = p256_key_data(&p256) else {
                    unreachable!()
                };
                (
                    KeyData::SkEcdsaSha2NistP256(SkEcdsaSha2NistP256::new(point, application)),
                    Signature::new(
                        Algorithm::SkEcdsaSha2NistP256,
                        fido_trailer(Signature::try_from(sig).unwrap().as_bytes().to_vec(), flags),
                    )
                    .unwrap(),
                    p256_published(&p256),
                )
            }
        };
        let is_sk_p256 = signature.algorithm() == Algorithm::SkEcdsaSha2NistP256;
        let data_len = signature.as_bytes().len();
        let mut sshsig = SshSig::new(key_data, GIT_SSHSIG_NAMESPACE, HashAlg::Sha512, signature)
            .unwrap()
            .to_pem(ssh_key::LineEnding::LF)
            .unwrap();
        if is_sk_p256 {
            sshsig = openssh_sk_p256_armor(&sshsig, data_len);
        }
        (signed_commit(payload, &sshsig), published)
    }

    /// ssh-key 0.6.7 encodes an `sk-ecdsa` signature with the FIDO flags and
    /// counter inside the signature string; OpenSSH (and ssh-key's own
    /// decoder) puts them after it. The signature is the blob's last field,
    /// so rewrite its length to exclude the 5-byte trailer — the bytes
    /// OpenSSH would have written.
    fn openssh_sk_p256_armor(pem: &str, data_len: usize) -> String {
        use base64::Engine;
        use base64::engine::general_purpose::STANDARD;
        let body: String = pem.lines().filter(|l| !l.starts_with("-----")).collect();
        let mut blob = STANDARD.decode(body).unwrap();
        let at = blob.len() - data_len - 4;
        assert_eq!(blob[at..at + 4], (data_len as u32).to_be_bytes());
        blob[at..at + 4].copy_from_slice(&(data_len as u32 - 5).to_be_bytes());
        let encoded = STANDARD.encode(blob);
        let lines: Vec<&str> = encoded
            .as_bytes()
            .chunks(70)
            .map(|c| std::str::from_utf8(c).unwrap())
            .collect();
        format!(
            "-----BEGIN SSH SIGNATURE-----\n{}\n-----END SSH SIGNATURE-----\n",
            lines.join("\n")
        )
    }

    #[test]
    fn every_openssh_signing_key_type_verifies() {
        for kind in [
            TestKey::Ed25519,
            TestKey::P256,
            TestKey::SkEd25519 {
                application: "ssh:",
                flags: FIDO_UP,
            },
            TestKey::SkP256 {
                application: "ssh:",
                flags: FIDO_UP | 0x04,
            },
        ] {
            let (commit, published) = sign_commit_as(&unsigned_commit(), &kind);
            let signers = ResolvedSigners::from_keys([(SIGNER, vec![published])]);
            assert_eq!(
                check_commit_signature(commit.as_bytes(), &signers, None),
                SignatureCheck::Valid {
                    signer_did: SIGNER.to_string()
                }
            );
        }
    }

    /// A security key that signed without a touch is refused, as OpenSSH
    /// refuses it by default — even though the signature itself verifies.
    #[test]
    fn a_fido_signature_without_user_presence_is_refused() {
        for kind in [
            TestKey::SkEd25519 {
                application: "ssh:",
                flags: 0,
            },
            TestKey::SkP256 {
                application: "ssh:",
                flags: 0x04,
            },
        ] {
            let (commit, published) = sign_commit_as(&unsigned_commit(), &kind);
            let signers = ResolvedSigners::from_keys([(SIGNER, vec![published])]);
            match check_commit_signature(commit.as_bytes(), &signers, None) {
                SignatureCheck::Malformed(detail) => {
                    assert!(detail.contains("user presence"), "{detail}");
                }
                other => panic!("expected Malformed, got {other:?}"),
            }
        }
    }

    #[test]
    fn a_fido_key_enrolled_for_another_application_is_refused() {
        let (commit, published) = sign_commit_as(
            &unsigned_commit(),
            &TestKey::SkEd25519 {
                application: "ssh:other",
                flags: FIDO_UP,
            },
        );
        let signers = ResolvedSigners::from_keys([(SIGNER, vec![published])]);
        match check_commit_signature(commit.as_bytes(), &signers, None) {
            SignatureCheck::Malformed(detail) => {
                assert!(detail.contains("application"), "{detail}");
            }
            other => panic!("expected Malformed, got {other:?}"),
        }
    }

    /// A P-256 key is matched to the DID's published key, and a signature
    /// over other bytes does not verify.
    #[test]
    fn p256_keys_are_checked_against_the_did_and_the_payload() {
        let (commit, _) = sign_commit_as(&unsigned_commit(), &TestKey::P256);
        let (_, ed25519) = test_key();
        let signers = ResolvedSigners::from_keys([(SIGNER, vec![ed25519])]);
        assert!(matches!(
            check_commit_signature(commit.as_bytes(), &signers, None),
            SignatureCheck::UnknownKey { .. }
        ));

        let (commit, published) = sign_commit_as(
            &unsigned_commit(),
            &TestKey::SkP256 {
                application: "ssh:",
                flags: FIDO_UP,
            },
        );
        let tampered = commit.replace("a message", "another message");
        let signers = ResolvedSigners::from_keys([(SIGNER, vec![published])]);
        assert_eq!(
            check_commit_signature(tampered.as_bytes(), &signers, None),
            SignatureCheck::BadSignature {
                signer_did: SIGNER.to_string()
            }
        );
    }

    fn sign_commit(payload: &str, key: &SigningKey) -> String {
        let armored = create_ssh_signature(
            key,
            &key.verifying_key(),
            GIT_SSHSIG_NAMESPACE,
            payload.as_bytes(),
        )
        .unwrap();
        signed_commit(payload, &armored)
    }

    #[test]
    fn split_returns_none_for_unsigned_commit() {
        assert!(
            split_signed_commit(unsigned_commit().as_bytes())
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn split_recovers_exact_payload_and_signature() {
        let payload = unsigned_commit();
        let (key, _) = test_key();
        let commit = sign_commit(&payload, &key);

        let (recovered_payload, pem) = split_signed_commit(commit.as_bytes()).unwrap().unwrap();
        assert_eq!(recovered_payload, payload.as_bytes());
        assert!(pem.starts_with("-----BEGIN SSH SIGNATURE-----"));
        assert!(pem.trim_end().ends_with("-----END SSH SIGNATURE-----"));
    }

    #[test]
    fn our_encoder_and_the_decoder_agree() {
        // Cross-check: a signature produced by sign.rs verifies through the
        // ssh-key crate's independent implementation.
        let payload = unsigned_commit();
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key);

        let check = check_commit_signature(commit.as_bytes(), &signers_publishing(public), None);
        assert_eq!(
            check,
            SignatureCheck::Valid {
                signer_did: SIGNER.to_string()
            }
        );
    }

    #[test]
    fn the_signer_is_the_did_the_commit_claims() {
        // The identity is not configuration: it comes off the commit's own
        // committer header, with the fragment stripped.
        let payload = unsigned_commit();
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key);

        let SignatureCheck::Valid { signer_did } =
            check_commit_signature(commit.as_bytes(), &signers_publishing(public), None)
        else {
            panic!("expected a valid signature");
        };
        assert_eq!(signer_did, SIGNER, "the bare DID, not the key id");
    }

    #[test]
    fn claiming_a_did_that_does_not_publish_the_signing_key_fails() {
        // The spoof the committer header invites: sign with your own key while
        // naming someone else's DID. The claim selects whose document to
        // check, and that document does not publish this key.
        let payload = commit_committed_by("did:webvh:QmVictim:example.com#key-0");
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key);

        let signers = ResolvedSigners::from_keys([
            (SIGNER, vec![public]),
            ("did:webvh:QmVictim:example.com", vec![[0u8; 32]]),
        ]);
        assert_eq!(
            check_commit_signature(commit.as_bytes(), &signers, None),
            SignatureCheck::UnknownKey {
                did: "did:webvh:QmVictim:example.com".to_string(),
                fingerprint: hex::encode(public),
            },
            "a key published by another DID must not authenticate this claim"
        );
    }

    #[test]
    fn a_committer_that_is_not_a_did_has_no_identity_to_check() {
        let payload = commit_committed_by("alice@example.com");
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key);

        assert_eq!(
            check_commit_signature(commit.as_bytes(), &signers_publishing(public), None),
            SignatureCheck::NoSignerDid {
                committer: "alice@example.com".to_string()
            }
        );
    }

    /// A `---` line is text in a commit message, not a patch divider. The
    /// claim is read from the final paragraph, so a trailer written above the
    /// `---` (did-git-sign's v1 commit-msg hook did this) is no claim at all,
    /// and one written at the end — the v2 hook — verifies.
    #[test]
    fn the_claim_is_read_past_a_dash_dash_dash_line() {
        let commit_with = |message: &str| {
            format!(
                "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                 author A U Thor <a@example.com> 1700000000 +0000\n\
                 committer A U Thor <a@example.com> 1700000000 +0000\n\
                 \n\
                 {message}"
            )
        };
        let (key, public) = test_key();

        let v1 = commit_with(&format!(
            "chore(deps): bump x\n\nBumps x.\n\nSigned-by-DID: {SIGNER}#key-0\n---\n\
             updated-dependencies:\n- dependency-name: x\n"
        ));
        assert_eq!(
            check_commit_signature(
                sign_commit(&v1, &key).as_bytes(),
                &signers_publishing(public),
                None
            ),
            SignatureCheck::NoSignerDid {
                committer: "a@example.com".to_string()
            }
        );

        let v2 = commit_with(&format!(
            "chore(deps): bump x\n\nBumps x.\n---\n\
             updated-dependencies:\n- dependency-name: x\n\nSigned-by-DID: {SIGNER}#key-0\n"
        ));
        assert_eq!(
            check_commit_signature(
                sign_commit(&v2, &key).as_bytes(),
                &signers_publishing(public),
                None
            ),
            SignatureCheck::Valid {
                signer_did: SIGNER.to_string()
            }
        );
    }

    #[test]
    fn conflicting_trailer_and_committer_dids_fail_closed() {
        let payload = format!(
            "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
             author A U Thor <a@example.com> 1700000000 +0000\n\
             committer A U Thor <did:webvh:QmCommitter:example.com#key-0> 1700000000 +0000\n\
             \n\
             a message\n\
             \n\
             Signed-by-DID: {SIGNER}#key-0\n"
        );
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key);

        assert_eq!(
            check_commit_signature(commit.as_bytes(), &signers_publishing(public), None),
            SignatureCheck::ConflictingSignerDids {
                trailer: SIGNER.to_string(),
                committer: "did:webvh:QmCommitter:example.com".to_string(),
            }
        );
    }

    #[test]
    fn a_claimed_did_that_did_not_resolve_fails_closed() {
        let payload = unsigned_commit();
        let (key, _) = test_key();
        let commit = sign_commit(&payload, &key);

        let mut signers = ResolvedSigners::default();
        signers
            .unresolved
            .insert(SIGNER.to_string(), "resolution failed: no such host".into());

        assert_eq!(
            check_commit_signature(commit.as_bytes(), &signers, None),
            SignatureCheck::UnresolvedSigner {
                did: SIGNER.to_string(),
                error: "resolution failed: no such host".to_string(),
            },
            "an unresolvable signer is not a trusted one"
        );
    }

    #[test]
    fn the_claim_is_read_from_the_bytes_the_signature_covers() {
        // Rewriting the committer after signing invalidates the signature, so
        // a surviving claim is one the signer committed to.
        let payload = unsigned_commit();
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key).replace(
            &format!("{SIGNER}#key-0"),
            "did:webvh:QmOther:example.com#key-0",
        );

        let signers = ResolvedSigners::from_keys([
            (SIGNER, vec![public]),
            ("did:webvh:QmOther:example.com", vec![public]),
        ]);
        assert_eq!(
            check_commit_signature(commit.as_bytes(), &signers, None),
            SignatureCheck::BadSignature {
                signer_did: "did:webvh:QmOther:example.com".to_string()
            },
            "tampering with the claimed identity breaks the signature over it"
        );
    }

    #[test]
    fn distinct_claimed_dids_are_deduplicated_and_bounded() {
        let (key, _) = test_key();
        let commits: Vec<RangeCommit> = ["QmA", "QmB", "QmA"]
            .iter()
            .enumerate()
            .map(|(i, scid)| RangeCommit {
                sha: format!("{i:040}"),
                raw: sign_commit(
                    &commit_committed_by(&format!("did:webvh:{scid}:example.com#key-0")),
                    &key,
                )
                .into_bytes(),
            })
            .collect();

        let claimed = claimed_signer_dids(&commits, 32).unwrap();
        assert_eq!(
            claimed,
            vec![
                "did:webvh:QmA:example.com".to_string(),
                "did:webvh:QmB:example.com".to_string(),
            ],
            "three commits, two identities, two resolutions"
        );
        assert!(
            claimed_signer_dids(&commits, 1).is_err(),
            "a range may not make CI resolve more hosts than the cap allows"
        );
    }

    #[test]
    fn legacy_76_column_armor_still_verifies() {
        // Signatures created before sign.rs matched ssh-keygen's 70-column
        // wrapping are permanent in git history and must keep verifying.
        let payload = unsigned_commit();
        let (key, public) = test_key();
        let armored = create_ssh_signature(
            &key,
            &key.verifying_key(),
            GIT_SSHSIG_NAMESPACE,
            payload.as_bytes(),
        )
        .unwrap();
        let body: String = armored
            .lines()
            .filter(|l| !l.starts_with("-----"))
            .collect();
        let mut legacy = String::from("-----BEGIN SSH SIGNATURE-----\n");
        for chunk in body.as_bytes().chunks(76) {
            legacy.push_str(std::str::from_utf8(chunk).unwrap());
            legacy.push('\n');
        }
        legacy.push_str("-----END SSH SIGNATURE-----\n");

        let commit = signed_commit(&payload, &legacy);
        assert_eq!(
            check_commit_signature(commit.as_bytes(), &signers_publishing(public), None),
            SignatureCheck::Valid {
                signer_did: SIGNER.to_string()
            }
        );
    }

    #[test]
    fn a_key_the_claimed_did_does_not_publish_is_reported_with_its_fingerprint() {
        let payload = unsigned_commit();
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key);

        // The DID resolved, but publishes a different key.
        let signers = ResolvedSigners::from_keys([(SIGNER, vec![[3u8; 32]])]);
        assert_eq!(
            check_commit_signature(commit.as_bytes(), &signers, None),
            SignatureCheck::UnknownKey {
                did: SIGNER.to_string(),
                fingerprint: hex::encode(public),
            }
        );
    }

    #[test]
    fn tampered_payload_is_a_bad_signature() {
        let payload = unsigned_commit();
        let (key, public) = test_key();
        let commit = sign_commit(&payload, &key).replace("a message", "b message");

        let check = check_commit_signature(commit.as_bytes(), &signers_publishing(public), None);
        assert_eq!(
            check,
            SignatureCheck::BadSignature {
                signer_did: SIGNER.to_string()
            }
        );
    }

    #[test]
    fn parents_are_read_from_the_header_block_only() {
        // A body line, or a line of the signature armor, that happens to read
        // `parent …` must not add a parent — that would turn an edit into a
        // "merge".
        let merge = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                     parent 1111111111111111111111111111111111111111\n\
                     parent 2222222222222222222222222222222222222222\n\
                     author A U Thor <a@example.com> 1700000000 +0000\n\
                     committer GitHub <noreply@github.com> 1700000000 +0000\n\
                     \n\
                     Merge pull request #1\n";
        assert_eq!(
            commit_parents(merge.as_bytes()),
            vec!["1".repeat(40), "2".repeat(40),]
        );

        let edit = "tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                    parent 1111111111111111111111111111111111111111\n\
                    author A U Thor <a@example.com> 1700000000 +0000\n\
                    committer GitHub <noreply@github.com> 1700000000 +0000\n\
                    \n\
                    Update a.txt\n\
                    \n\
                    parent 2222222222222222222222222222222222222222\n";
        let signed = signed_commit(
            edit,
            "-----BEGIN PGP SIGNATURE-----\n\
             parent 3333333333333333333333333333333333333333\n\
             -----END PGP SIGNATURE-----\n",
        );
        assert_eq!(commit_parents(signed.as_bytes()), vec!["1".repeat(40)]);
    }

    #[test]
    fn a_non_utf8_message_does_not_cost_a_merge_its_parents() {
        let mut merge = b"tree 4b825dc642cb6eb9a060e54bf8d69288fbee4904\n\
                          parent 1111111111111111111111111111111111111111\n\
                          parent 2222222222222222222222222222222222222222\n\
                          author A U Thor <a@example.com> 1700000000 +0000\n\
                          committer GitHub <noreply@github.com> 1700000000 +0000\n\
                          encoding ISO-8859-1\n\
                          \n\
                          Merge "
            .to_vec();
        merge.extend_from_slice(&[0xe9, 0xe8, 0xff, b'\n']);
        assert!(std::str::from_utf8(&merge).is_err());
        assert_eq!(commit_parents(&merge).len(), 2);
        assert_eq!(
            commit_headers(&merge).find_map(|l| l.strip_prefix("tree ")),
            Some(EMPTY_TREE)
        );
    }

    #[test]
    fn git_versions_parse_and_compare() {
        assert_eq!(
            parse_git_version("git version 2.50.1 (Apple Git-155)\n"),
            Some((2, 50))
        );
        assert_eq!(parse_git_version("git version 2.39.5"), Some((2, 39)));
        assert_eq!(
            parse_git_version("git version 2.40.0.windows.1"),
            Some((2, 40))
        );
        assert!(parse_git_version("git version 2.39.5").unwrap() < MIN_GIT);
        assert!(parse_git_version("git version 3.0.0").unwrap() >= MIN_GIT);
        assert_eq!(parse_git_version("not git"), None);
    }

    #[test]
    fn unsigned_commit_is_unsigned() {
        let check = check_commit_signature(
            unsigned_commit().as_bytes(),
            &ResolvedSigners::default(),
            None,
        );
        assert_eq!(check, SignatureCheck::Unsigned);
    }

    // --- registry endpoint discovery ---

    /// The `service` block from the Trust Registry DID document in the
    /// workspace's DID_SERVICE_DISCOVERY design note: one entry per binding,
    /// `#rest` carrying both types via the set form, TSP/DIDComm endpoints
    /// being mediator DIDs rather than URLs.
    fn registry_document() -> serde_json::Value {
        serde_json::json!({
            "id": "did:webvh:QmRegistryScid:registry.example",
            "service": [
                {
                    "id": "did:webvh:QmRegistryScid:registry.example#rest",
                    "type": ["TRQPRest", "TrustRegistry"],
                    "serviceEndpoint": {
                        "uri": "https://registry.example",
                        "profile": "https://trustoverip.org/profiles/trqp/v2"
                    }
                },
                {
                    "id": "did:webvh:QmRegistryScid:registry.example#didcomm",
                    "type": "DIDCommMessaging",
                    "serviceEndpoint": {
                        "uri": "did:web:mediator.example",
                        "accept": ["didcomm/v2"],
                        "routingKeys": []
                    }
                },
                {
                    "id": "did:webvh:QmRegistryScid:registry.example#tsp",
                    "type": "TSPTransport",
                    "serviceEndpoint": "did:web:mediator.example"
                }
            ]
        })
    }

    #[test]
    fn all_three_bindings_are_parsed_from_the_registry_document() {
        let caps = ServiceCapabilities::from_document(&registry_document());
        assert_eq!(caps.https.as_deref(), Some("https://registry.example"));
        assert_eq!(caps.tsp.as_deref(), Some("did:web:mediator.example"));
        assert_eq!(caps.didcomm.as_deref(), Some("did:web:mediator.example"));
        assert_eq!(
            caps.advertised(),
            vec![
                TransportKind::Tsp,
                TransportKind::Didcomm,
                TransportKind::Https
            ],
            "advertised order is the preference order: TSP, DIDComm, HTTPS"
        );
    }

    #[test]
    fn selection_prefers_tsp_then_didcomm_then_https() {
        let caps = ServiceCapabilities::from_document(&registry_document());
        // Against a client that speaks everything, TSP wins outright.
        assert_eq!(
            caps.select(&[
                TransportKind::Tsp,
                TransportKind::Didcomm,
                TransportKind::Https
            ])
            .unwrap()
            .kind,
            TransportKind::Tsp
        );
        // Drop TSP and DIDComm is next, ahead of the HTTPS floor.
        assert_eq!(
            caps.select(&[TransportKind::Didcomm, TransportKind::Https])
                .unwrap()
                .kind,
            TransportKind::Didcomm
        );
    }

    #[test]
    fn this_build_selects_the_most_preferred_binding_the_registry_offers() {
        // verify-trust constructs the mediator bindings itself (with its
        // registry-sender check), so selection runs against what *this* crate
        // can build, not trql-client's `compiled()`.
        let choice = registry::select_route(
            &ServiceCapabilities::from_document(&registry_document()),
            &registry::supported_transports(),
        )
        .unwrap();
        #[cfg(feature = "tsp")]
        assert_eq!(choice.kind, TransportKind::Tsp);
        #[cfg(all(feature = "didcomm", not(feature = "tsp")))]
        assert_eq!(choice.kind, TransportKind::Didcomm);
        #[cfg(not(any(feature = "didcomm", feature = "tsp")))]
        assert_eq!(choice.endpoint, "https://registry.example");
    }

    #[test]
    fn the_rest_helper_still_finds_the_https_endpoint_beside_the_others() {
        // `resolve_registry_endpoint` (HTTPS only) picks `#rest` even when
        // TSP and DIDComm are advertised ahead of it.
        let choice = registry::select_route(
            &ServiceCapabilities::from_document(&registry_document()),
            &[TransportKind::Https],
        )
        .unwrap();
        assert_eq!(choice.kind, TransportKind::Https);
        assert_eq!(choice.endpoint, "https://registry.example");
    }

    #[test]
    fn a_registry_offering_no_binding_we_speak_fails_with_both_sides_named() {
        // TSP and DIDComm only. Failing loudly beats guessing a URL: the error
        // carries what each side offers so the mismatch is diagnosable.
        let doc = serde_json::json!({
            "id": "did:webvh:QmRegistryScid:registry.example",
            "service": [{
                "id": "did:webvh:QmRegistryScid:registry.example#tsp",
                "type": "TSPTransport",
                "serviceEndpoint": "did:web:mediator.example"
            }]
        });
        let error = ServiceCapabilities::from_document(&doc)
            .select(&[TransportKind::Https])
            .unwrap_err();
        let rendered = error.to_string();
        assert!(
            rendered.contains("https") && rendered.contains("tsp"),
            "the error must name both sides' transports: {rendered}"
        );
    }

    #[test]
    fn a_document_advertising_nothing_yields_no_endpoint() {
        // No service block at all: there is nothing to discover, and no
        // domain-guessing fallback exists to paper over it.
        let caps = ServiceCapabilities::from_document(&serde_json::json!({
            "id": "did:webvh:QmRegistryScid:registry.example"
        }));
        assert_eq!(caps, ServiceCapabilities::default());
        assert!(registry::select_route(&caps, &registry::supported_transports()).is_err());
    }

    #[test]
    fn statuses_compose_signature_and_registry_decisions() {
        let did = "did:example:signer".to_string();
        let mut decisions = RegistryDecisions::new();
        decisions.insert(did.clone(), Ok(Some("example/repo".to_string())));
        assert!(
            status_of(
                SignatureCheck::Valid {
                    signer_did: did.clone()
                },
                &decisions
            )
            .is_trusted()
        );

        decisions.insert(did.clone(), Ok(None));
        assert_eq!(
            status_of(
                SignatureCheck::Valid {
                    signer_did: did.clone()
                },
                &decisions
            ),
            CommitStatus::Unauthorized {
                signer_did: did.clone()
            }
        );

        decisions.insert(did.clone(), Err("connect refused".to_string()));
        assert!(matches!(
            status_of(SignatureCheck::Valid { signer_did: did }, &decisions),
            CommitStatus::RegistryUnavailable { .. }
        ));
    }

    // --- querying through a Registry ---

    /// A transport standing in for a mediator session: answers every query
    /// with `authorized` (in `registry/authorization` 0.2, or — as a registry
    /// released before 0.29 does — refusing 0.2 `unsupportedVersion` and
    /// answering 0.1 when `v0_1_only`), rejects it with a `trust-task-error`
    /// carrying `rejection`, or fails every exchange with `failure`, recording
    /// what it was sent.
    struct FakeChannel {
        authorized: bool,
        v0_1_only: bool,
        rejection: Option<trust_tasks_trql::ErrorPayload>,
        failure: Option<TrqlError>,
        seen: std::sync::Mutex<Vec<serde_json::Value>>,
    }

    impl FakeChannel {
        fn answering(authorized: bool) -> Self {
            Self {
                authorized,
                v0_1_only: false,
                rejection: None,
                failure: None,
                seen: std::sync::Mutex::new(Vec::new()),
            }
        }

        fn failing(failure: TrqlError) -> Self {
            Self {
                failure: Some(failure),
                ..Self::answering(false)
            }
        }

        fn rejecting(rejection: trust_tasks_trql::ErrorPayload) -> Self {
            Self {
                rejection: Some(rejection),
                ..Self::answering(false)
            }
        }

        fn answering_v0_1_only(authorized: bool) -> Self {
            Self {
                v0_1_only: true,
                ..Self::answering(authorized)
            }
        }
    }

    #[async_trait::async_trait]
    impl trql_client::TrqlTransport for FakeChannel {
        fn kind(&self) -> TransportKind {
            TransportKind::Didcomm
        }

        async fn exchange(
            &self,
            request: trust_tasks_trql::TrustTask<serde_json::Value>,
        ) -> Result<trust_tasks_trql::TrustTask<serde_json::Value>, TrqlError> {
            let typed = request;
            let request = serde_json::to_value(&typed).unwrap();
            assert_eq!(request["recipient"], "did:example:registry");
            self.seen.lock().unwrap().push(request.clone());
            if let Some(rejection) = &self.rejection {
                let error = typed.reject_with("urn:uuid:error", rejection.clone());
                // Reserialize like a wire hop: the seam carries untyped documents.
                return Ok(serde_json::from_value(serde_json::to_value(&error).unwrap()).unwrap());
            }
            if let Some(failure) = &self.failure {
                // TrqlError is not Clone; rebuild the one variant tests use.
                return Err(match failure {
                    TrqlError::Timeout { kind, waited_secs } => TrqlError::Timeout {
                        kind: *kind,
                        waited_secs: *waited_secs,
                    },
                    other => TrqlError::Transport {
                        kind: TransportKind::Didcomm,
                        detail: other.to_string(),
                    },
                });
            }
            let p = &request["payload"];
            let asked_v0_2 = request["type"]
                .as_str()
                .is_some_and(|t| t.contains("/registry/authorization/0.2"));
            if self.v0_1_only {
                if asked_v0_2 {
                    let error = typed.reject_with(
                        "urn:uuid:error",
                        trust_tasks_trql::ErrorPayload::new(
                            trust_tasks_trql::StandardCode::UnsupportedVersion,
                        ),
                    );
                    return Ok(
                        serde_json::from_value(serde_json::to_value(&error).unwrap()).unwrap(),
                    );
                }
                return Ok(serde_json::from_value(serde_json::json!({
                    "id": "urn:uuid:reply",
                    "type": "https://trusttasks.org/spec/registry/authorization/0.1#response",
                    "threadId": request["id"],
                    "issuer": "did:example:registry",
                    "payload": {
                        "entity_id": p["entity_id"],
                        "authority_id": p["authority_id"],
                        "action": p["action"],
                        "resource": p["resource"],
                        "authorized": self.authorized,
                        "time_evaluated": "2026-09-25T00:00:00Z"
                    }
                }))
                .unwrap());
            }
            assert!(asked_v0_2, "asked {}", request["type"]);
            Ok(serde_json::from_value(serde_json::json!({
                "id": "urn:uuid:reply",
                "type": "https://trusttasks.org/spec/registry/authorization/0.2#response",
                "threadId": request["id"],
                "issuer": "did:example:registry",
                "payload": {
                    "entityId": p["entityId"],
                    "authorityId": p["authorityId"],
                    "action": p["action"],
                    "resource": p["resource"],
                    "authorized": self.authorized,
                    "evaluatedAt": "2026-09-25T00:00:00Z"
                }
            }))
            .unwrap())
        }
    }

    fn args_for_registry() -> VerifyTrustArgs {
        VerifyTrustArgs {
            // Never read: these ranges hold no platform-signed merge.
            repo_dir: PathBuf::from("."),
            range: "HEAD".to_string(),
            max_signers: 32,
            registry_url: None,
            transport: TransportSelector::Auto,
            registry_did: "did:example:registry".to_string(),
            vtc_did: "did:example:vtc".to_string(),
            action: "git.commit.sign".to_string(),
            resource: "github.com/acme/widgets".to_string(),
            fallback_resource: Some("github.com/acme".to_string()),
            exempt_keyring: None,
            resolve_agent_names: false,
            json: false,
        }
    }

    fn one_signed_commit() -> (Vec<RangeCommit>, ResolvedSigners) {
        let (key, public) = test_key();
        let commit = RangeCommit {
            sha: "a".repeat(40),
            raw: sign_commit(&unsigned_commit(), &key).into_bytes(),
        };
        (vec![commit], signers_publishing(public))
    }

    #[test]
    fn the_https_override_implies_https_and_refuses_another_transport() {
        for ok in [TransportSelector::Auto, TransportSelector::Https] {
            let r = https_override("https://registry.example", ok, "did:example:registry");
            assert_eq!(r.unwrap().kind(), TransportKind::Https);
        }
        for bad in [TransportSelector::Tsp, TransportSelector::Didcomm] {
            let e = https_override("https://registry.example", bad, "did:example:registry")
                .unwrap_err()
                .to_string();
            assert!(e.contains("cannot be combined"), "{e}");
        }
    }

    /// VGI-01 cannot come back by a caller drifting onto the git path with
    /// no checkout: git reads `-C ""` as the current directory, so an empty
    /// `repo_dir` (or `range`) is refused — before the registry is asked,
    /// and even for a range with no platform merge in it.
    #[tokio::test]
    async fn the_git_path_refuses_an_empty_repository_or_range() {
        let channel = Arc::new(FakeChannel::answering(true));
        let registry = Registry::with_transport(channel.clone(), "did:example:registry");
        let (commits, signers) = one_signed_commit();
        for (repo_dir, range) in [("", "HEAD"), (".", ""), (".", "  "), ("", "")] {
            let args = VerifyTrustArgs {
                repo_dir: PathBuf::from(repo_dir),
                range: range.to_string(),
                ..args_for_registry()
            };
            let err = verify_prepared_with(&args, &commits, &signers, None, &registry)
                .await
                .unwrap_err()
                .to_string();
            assert!(err.contains("verify_prepared_with_facts"), "{err}");
        }
        assert!(
            channel.seen.lock().unwrap().is_empty(),
            "refused before any query"
        );
        // The facts path takes the same empty fields: it never asks git.
        let args = VerifyTrustArgs {
            repo_dir: PathBuf::new(),
            range: String::new(),
            ..args_for_registry()
        };
        let report = verify_prepared_with_facts(
            &args,
            &commits,
            &signers,
            None,
            &registry,
            &MergeFacts::default(),
        )
        .await
        .unwrap();
        assert!(report.ok, "{:?}", report.commits);
    }

    #[tokio::test]
    async fn an_authorized_answer_through_a_registry_passes() {
        let channel = Arc::new(FakeChannel::answering(true));
        let registry = Registry::with_transport(channel.clone(), "did:example:registry");
        let (commits, signers) = one_signed_commit();
        let report =
            verify_prepared_with(&args_for_registry(), &commits, &signers, None, &registry)
                .await
                .unwrap();
        assert!(report.ok, "{:?}", report.commits);
        assert_eq!(
            channel.seen.lock().unwrap()[0]["recipient"],
            "did:example:registry"
        );
    }

    #[tokio::test]
    async fn a_registry_that_cannot_be_reached_fails_closed_as_unavailable() {
        // The ExplicitAllow case: the mediator refuses the sender, or drops
        // the query. The verdict is UNAVAILABLE, and the run fails.
        for failure in [
            TrqlError::Transport {
                kind: TransportKind::Didcomm,
                detail: "mediator refused the sender".to_string(),
            },
            TrqlError::Timeout {
                kind: TransportKind::Tsp,
                waited_secs: 30,
            },
        ] {
            let registry = Registry::with_transport(
                Arc::new(FakeChannel::failing(failure)),
                "did:example:registry",
            );
            let (commits, signers) = one_signed_commit();
            let report =
                verify_prepared_with(&args_for_registry(), &commits, &signers, None, &registry)
                    .await
                    .unwrap();
            assert!(!report.ok);
            assert!(
                matches!(
                    report.commits[0].status,
                    CommitStatus::RegistryUnavailable { .. }
                ),
                "{:?}",
                report.commits[0].status
            );
        }
    }

    #[tokio::test]
    async fn a_denial_over_a_channel_is_unauthorized_after_the_fallback() {
        let channel = Arc::new(FakeChannel::answering(false));
        let registry = Registry::with_transport(channel.clone(), "did:example:registry");
        let (commits, signers) = one_signed_commit();
        let report =
            verify_prepared_with(&args_for_registry(), &commits, &signers, None, &registry)
                .await
                .unwrap();
        assert!(matches!(
            report.commits[0].status,
            CommitStatus::Unauthorized { .. }
        ));
        // The repository, then the namespace.
        assert_eq!(channel.seen.lock().unwrap().len(), 2);
    }

    /// A registry that answers with a retryable `trust-task-error` (e.g. its
    /// data is stale) could not decide: UNAVAILABLE, failing closed, and the
    /// fallback is not asked — not a denial blamed on the signer.
    #[tokio::test]
    async fn a_retryable_rejection_fails_closed_as_unavailable() {
        use trust_tasks_trql::{ErrorPayload, StandardCode};
        for rejection in [
            ErrorPayload::new(StandardCode::Unavailable),
            ErrorPayload::new(StandardCode::PermissionDenied).with_retryable(true),
        ] {
            let channel = Arc::new(FakeChannel::rejecting(rejection));
            let registry = Registry::with_transport(channel.clone(), "did:example:registry");
            let (commits, signers) = one_signed_commit();
            let report =
                verify_prepared_with(&args_for_registry(), &commits, &signers, None, &registry)
                    .await
                    .unwrap();
            assert!(!report.ok);
            assert!(
                matches!(
                    report.commits[0].status,
                    CommitStatus::RegistryUnavailable { .. }
                ),
                "{:?}",
                report.commits[0].status
            );
            assert_eq!(channel.seen.lock().unwrap().len(), 1);
        }
    }

    /// A registry released before trql-client 0.29 serves
    /// `registry/authorization` 0.1 only and refuses 0.2 `unsupportedVersion`:
    /// the client asks again at 0.1, remembers that, and the answer counts.
    #[tokio::test]
    async fn a_registry_on_authorization_0_1_still_authorizes() {
        let channel = Arc::new(FakeChannel::answering_v0_1_only(true));
        let registry = Registry::with_transport(channel.clone(), "did:example:registry");
        let (commits, signers) = one_signed_commit();
        let report =
            verify_prepared_with(&args_for_registry(), &commits, &signers, None, &registry)
                .await
                .unwrap();
        assert!(report.ok, "{:?}", report.commits[0].status);
        let seen = channel.seen.lock().unwrap();
        let types: Vec<&str> = seen.iter().map(|d| d["type"].as_str().unwrap()).collect();
        assert_eq!(
            types,
            [
                "https://trusttasks.org/spec/registry/authorization/0.2",
                "https://trusttasks.org/spec/registry/authorization/0.1",
            ]
        );
    }

    /// A non-retryable `trust-task-error` is the registry saying no: a denial,
    /// after the fallback resource has been asked too.
    #[tokio::test]
    async fn a_final_rejection_is_unauthorized_after_the_fallback() {
        use trust_tasks_trql::{ErrorPayload, StandardCode};
        let channel = Arc::new(FakeChannel::rejecting(ErrorPayload::new(
            StandardCode::PermissionDenied,
        )));
        let registry = Registry::with_transport(channel.clone(), "did:example:registry");
        let (commits, signers) = one_signed_commit();
        let report =
            verify_prepared_with(&args_for_registry(), &commits, &signers, None, &registry)
                .await
                .unwrap();
        assert!(matches!(
            report.commits[0].status,
            CommitStatus::Unauthorized { .. }
        ));
        assert_eq!(channel.seen.lock().unwrap().len(), 2);
    }

    #[tokio::test]
    async fn a_range_with_nothing_to_ask_never_queries_the_registry() {
        // An unsigned range queries nobody — and since the ephemeral session
        // opens on the first query, a CI run on it never mints a DID or
        // touches the mediator.
        let channel = Arc::new(FakeChannel::answering(true));
        let registry = Registry::with_transport(channel.clone(), "did:example:registry");
        let commits = vec![RangeCommit {
            sha: "b".repeat(40),
            raw: unsigned_commit().into_bytes(),
        }];
        let _ = verify_prepared_with(
            &args_for_registry(),
            &commits,
            &ResolvedSigners::default(),
            None,
            &registry,
        )
        .await
        .unwrap();
        assert!(channel.seen.lock().unwrap().is_empty());
    }

    // --- signer naming ---

    #[test]
    fn a_verified_shortcut_is_the_name() {
        let name = signer_display_name(
            Some("example.com/@alice"),
            &["https://example.com/@alice".to_string()],
        )
        .unwrap();
        assert_eq!(name.name, "example.com/@alice");
        assert!(name.is_trusted());
    }

    #[test]
    fn an_unchecked_claim_is_never_trusted() {
        // The spoof this exists for: a signer's document claims the bank's
        // name. Nothing resolved it back, so it must not render as the bank.
        let name =
            signer_display_name(None, &["https://mybank.com/@treasury".to_string()]).unwrap();
        assert_eq!(name.source, NameSource::AgentName { verified: false });
        assert!(!name.is_trusted());
    }

    #[test]
    fn a_signer_claiming_nothing_has_no_name() {
        assert!(signer_display_name(None, &[]).is_none());
    }

    #[test]
    fn an_unverified_name_renders_tagged_beside_its_did() {
        let did = "did:webvh:QmScidAbCdEfGhIj:example.com:ops";
        let report = TrustReport {
            ok: true,
            commits: Vec::new(),
            unresolved_signers: BTreeMap::new(),
            signer_names: BTreeMap::from([(
                did.to_string(),
                DisplayName::new(
                    "mybank.com/@treasury",
                    NameSource::AgentName { verified: false },
                ),
            )]),
        };
        let rendered = render_signer(&report, did);
        assert!(
            rendered.contains("unverified"),
            "an unchecked claim must never render as a plain name: {rendered}"
        );
        assert!(
            rendered.contains("example.com"),
            "the DID must stay visible beside the name: {rendered}"
        );
    }

    #[test]
    fn an_unnamed_signer_falls_back_to_its_did() {
        let did = "did:webvh:QmScidAbCdEfGhIj:example.com:ops";
        let report = TrustReport {
            ok: true,
            commits: Vec::new(),
            unresolved_signers: BTreeMap::new(),
            signer_names: BTreeMap::new(),
        };
        assert_eq!(
            render_signer(&report, did),
            vta_sdk::display_name::shorten_did(did)
        );
    }
}
