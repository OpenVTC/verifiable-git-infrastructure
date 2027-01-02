//! The daily question whether a GitHub organisation still has, or now has,
//! org rulesets, which a required workflow needs.
//!
//! **The answer is only logged.** What the bridge holds as
//! [`NamespaceRecord::required_workflow`] decides who posts the check the
//! organisation's repositories require, and each repository was set up for
//! one or the other:
//!
//! - Turned on, the bridge would stop posting its own check, while the
//!   repositories set up with it still require it. And GitHub lists org
//!   rulesets on plans where it refuses the workflows rule.
//! - Turned off, the next set-up of a repository would require the bridge's
//!   check (where the bridge posts checks) beside the org ruleset, which the
//!   bridge can then neither read nor change.
//!
//! So it changes with a bind, or when GitHub refuses the rule itself.

use crate::bridge::Bridge;
use crate::store::{NamespaceRecord, NamespaceState, RulesetsQuestion, Table};

const HOUR: i64 = 3_600;
/// The least time between two questions.
const PAUSE: i64 = 23 * HOUR;
/// Up to this is added to it, so that not all organisations are asked at once.
const SPREAD: i64 = 2 * HOUR;

/// What a question about one namespace came to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RulesetsAnswer {
    /// As recorded.
    Unchanged,
    /// Recorded as not available, and GitHub lists org rulesets now.
    Listed,
    /// Recorded as available, and the organisation's plan does not have them.
    NotOnPlan,
    /// No answer, or one that says nothing about the plan.
    Failed,
}

/// A number of seconds from 0 up to `below`.
fn some_of(below: i64) -> i64 {
    let mut b = [0u8; 4];
    aws_lc_rs::rand::fill(&mut b).expect("system RNG");
    i64::from(u32::from_be_bytes(b)) % below
}

impl Bridge {
    /// Ask GitHub for the org rulesets of each bound organisation that is due
    /// at `now` (Unix seconds), about once a day each, and log a changed
    /// answer. Called every hour, in a task of its own; an organisation never
    /// asked about gets its first turn within a day. Returns what came of
    /// each question.
    pub async fn ask_for_org_rulesets(&self, now: i64) -> Vec<(String, RulesetsAnswer)> {
        let mut answers = Vec::new();
        let Ok(all) = self.store.list::<NamespaceRecord>(Table::Namespaces) else {
            return answers;
        };
        for (id, ns) in all {
            let asks = ns.state == NamespaceState::Bound
                && ns.binding.as_ref().is_some_and(|b| {
                    b.namespace.kind == vgi_forge::NamespaceKind::Organization
                        && b.namespace.installation_id.is_some()
                });
            if !asks {
                continue;
            }
            let Some(adapter) = self.adapters.for_resource(&ns.resource) else {
                continue;
            };
            let Some(github) = adapter.github() else {
                continue;
            };
            let Some(question) = ns.rulesets_question else {
                self.note_question(&id, now + some_of(PAUSE), None);
                continue;
            };
            // A turn further off than any pause was set by a clock that has
            // been put back since.
            if now < question.next_at && question.next_at <= now + PAUSE + SPREAD {
                continue;
            }
            let found = github.ask_org_rulesets(&ns.resource).await;
            let last = found.as_ref().ok().copied().or(question.last);
            self.note_question(&id, now + PAUSE + some_of(SPREAD), last);
            let answer = match (found, ns.required_workflow) {
                (Err(e), _) => {
                    tracing::debug!(namespace = %id, error = %e,
                        "could not ask whether the organisation has org rulesets");
                    RulesetsAnswer::Failed
                }
                (Ok(false), Some(true)) => {
                    // Repeated every day on purpose: repositories may be
                    // without their check until somebody acts.
                    tracing::warn!(
                        namespace = %id,
                        owner = %ns.resource,
                        "GitHub says that the organisation's plan has no org rulesets any more, so \
                         the required workflow may no longer protect its repositories; check the \
                         plan, or bind the organisation again and set its repositories up again"
                    );
                    RulesetsAnswer::NotOnPlan
                }
                (Ok(true), Some(false) | None) => {
                    // On a plan without the workflows rule this stays so:
                    // said once, not every day.
                    if question.last != Some(true) {
                        tracing::info!(
                            namespace = %id,
                            owner = %ns.resource,
                            "GitHub lists org rulesets for the organisation; if its plan includes \
                             required workflows, bind it again and set its repositories up again \
                             to use them"
                        );
                    }
                    RulesetsAnswer::Listed
                }
                _ => RulesetsAnswer::Unchanged,
            };
            answers.push((id, answer));
        }
        answers
    }

    fn note_question(&self, id: &str, next_at: i64, last: Option<bool>) {
        let noted = self
            .store
            .update::<NamespaceRecord, _>(Table::Namespaces, id, |n| {
                Ok((
                    n.map(|mut n| {
                        n.rulesets_question = Some(RulesetsQuestion { next_at, last });
                        n
                    }),
                    (),
                ))
            });
        if let Err(e) = noted {
            tracing::warn!(namespace = %id, error = %e, "could not note the next question");
        }
    }
}
