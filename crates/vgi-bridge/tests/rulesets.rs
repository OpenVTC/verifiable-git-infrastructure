//! The daily question whether an organisation has org rulesets: when it is
//! asked, and that no answer changes who posts the required check. The clock
//! is the `now` handed in, and GitHub a mock.

mod common;

use common::*;
use serde_json::{Value, json};
use std::sync::Arc;
use std::sync::atomic::Ordering;
use std::time::Duration;
use tokio::time::timeout;
use vgi_bridge::rulesets::RulesetsAnswer::{self, Failed, Listed, NotOnPlan, Unchanged};
use vgi_bridge::store::{NamespaceRecord, NamespaceState, OutboxEntry, RulesetsQuestion, Table};
use wiremock::matchers::{method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

const HOUR: i64 = 3_600;
/// Far less than GitHub takes in the slow case.
const SOON: Duration = Duration::from_secs(20);
const START: i64 = 1_790_000_000;

fn plan_refusal() -> Value {
    json!({ "message": "Upgrade to GitHub Team to enable this feature." })
}

/// GitHub's answer to the question, `times` at most.
async fn github_says(s: &MockServer, status: u16, body: Value, times: u64) {
    Mock::given(method("GET"))
        .and(path("/orgs/acme/rulesets"))
        .respond_with(ResponseTemplate::new(status).set_body_json(body))
        .up_to_n_times(times)
        .mount(s)
        .await;
}

async fn questions(s: &MockServer) -> usize {
    let all = s.received_requests().await.unwrap();
    all.iter()
        .filter(|r| r.url.path() == "/orgs/acme/rulesets")
        .count()
}

fn record(w: &World) -> NamespaceRecord {
    let found = w.bridge.store().get(Table::Namespaces, NS).unwrap();
    found.unwrap()
}

fn change(w: &World, f: impl FnOnce(&mut NamespaceRecord)) {
    let mut n = record(w);
    f(&mut n);
    w.bridge.store().put(Table::Namespaces, NS, &n).unwrap();
}

async fn ask(w: &World, now: i64) -> Option<RulesetsAnswer> {
    let answers = w.bridge.ask_for_org_rulesets(now).await;
    assert!(answers.len() <= 1, "{answers:?}");
    answers.into_iter().next().map(|(id, answer)| {
        assert_eq!(id, NS);
        answer
    })
}

fn due_at(w: &World) -> i64 {
    record(w).rulesets_question.unwrap().next_at
}

#[tokio::test]
async fn an_organisation_is_asked_about_once_a_day() {
    let w = world(Options::default()).await;
    mount_any_token(&w.server).await;
    github_says(&w.server, 403, plan_refusal(), 100).await;

    // Never asked about: it gets a turn within a day, and not at once.
    assert_eq!(ask(&w, START).await, None);
    let first = due_at(&w);
    assert!((START..START + 24 * HOUR).contains(&first), "{first}");

    // The hourly tick, for ten days.
    let mut asked = Vec::new();
    for hour in 1..=240 {
        let now = START + hour * HOUR;
        if let Some(answer) = ask(&w, now).await {
            assert_eq!(answer, Unchanged);
            let wait = due_at(&w) - now;
            assert!((23 * HOUR..25 * HOUR).contains(&wait), "{wait}");
            asked.push(now);
        }
    }
    assert!((9..=11).contains(&asked.len()), "{asked:?}");
    assert_eq!(questions(&w.server).await, asked.len());
}

#[tokio::test]
async fn no_answer_changes_what_is_recorded() {
    for (recorded, status, body, expected) in [
        (true, 200, json!([]), Unchanged),
        (true, 403, plan_refusal(), NotOnPlan),
        (
            true,
            403,
            json!({ "message": "Resource not accessible by integration" }),
            Failed,
        ),
        (true, 404, json!({ "message": "Not Found" }), Failed),
        (true, 503, json!({}), Failed),
        (false, 200, json!([]), Listed),
        (false, 403, plan_refusal(), Unchanged),
        (false, 401, json!({ "message": "Bad credentials" }), Failed),
    ] {
        let w = world(Options {
            required_workflow: recorded,
            ..Options::default()
        })
        .await;
        mount_any_token(&w.server).await;
        github_says(&w.server, status, body.clone(), 100).await;
        let before = record(&w);
        let forge = |w: &World| {
            let adapter = w
                .bridge
                .adapters()
                .get_github("github.com", "acme")
                .unwrap();
            let namespace = before.binding.as_ref().unwrap().namespace.clone();
            let caps = adapter.forge().capabilities(&namespace);
            (caps.required_workflow, caps.bridge_posted_check)
        };
        let posts = forge(&w);

        ask(&w, START).await;
        let now = START + 25 * HOUR;
        assert_eq!(ask(&w, now).await, Some(expected), "{recorded} {body}");

        let after = record(&w);
        assert_eq!(after.required_workflow, Some(recorded), "{status} {body}");
        assert_eq!(after.capabilities, before.capabilities);
        assert_eq!(forge(&w), posts, "who posts the check: {status} {body}");
        assert!(due_at(&w) >= now + 23 * HOUR, "the next turn is a day off");
    }
}

#[tokio::test]
async fn a_failed_question_keeps_the_last_answer() {
    let w = world(Options::default()).await;
    mount_any_token(&w.server).await;
    github_says(&w.server, 200, json!([]), 1).await;
    github_says(&w.server, 503, json!({}), 100).await;
    ask(&w, START).await;
    assert_eq!(ask(&w, START + 25 * HOUR).await, Some(Listed));
    assert_eq!(ask(&w, START + 50 * HOUR).await, Some(Failed));
    assert_eq!(record(&w).rulesets_question.unwrap().last, Some(true));
}

#[tokio::test]
async fn a_turn_far_in_the_future_is_taken_now() {
    let w = world(Options::default()).await;
    mount_any_token(&w.server).await;
    github_says(&w.server, 200, json!([]), 100).await;
    change(&w, |n| {
        n.rulesets_question = Some(RulesetsQuestion {
            next_at: START + 400 * 24 * HOUR,
            last: None,
        });
    });
    assert_eq!(ask(&w, START).await, Some(Listed));
    assert!(due_at(&w) < START + 25 * HOUR);
}

#[tokio::test]
async fn only_bound_organisations_of_the_app_are_asked_about() {
    let due = Some(RulesetsQuestion {
        next_at: START,
        last: None,
    });
    let w = world(Options::default()).await;
    change(&w, |n| {
        n.rulesets_question = due;
        n.state = NamespaceState::Orphaned;
    });
    assert_eq!(ask(&w, START).await, None, "orphaned");
    change(&w, |n| {
        n.state = NamespaceState::Bound;
        n.binding.as_mut().unwrap().namespace.installation_id = None;
    });
    assert_eq!(ask(&w, START).await, None, "manual mode");
    let w = world(Options {
        kind: vgi_forge::NamespaceKind::User,
        ..Options::default()
    })
    .await;
    change(&w, |n| n.rulesets_question = due);
    assert_eq!(ask(&w, START).await, None, "a personal account");
    assert_eq!(questions(&w.server).await, 0);
}

/// GitHub takes a minute over its answer: meanwhile what the VTC has not
/// acknowledged is sent again, and a shutdown waits for nothing.
#[tokio::test]
async fn a_slow_answer_holds_up_neither_resends_nor_a_shutdown() {
    let mut w = world(Options::default()).await;
    mount_any_token(&w.server).await;
    Mock::given(method("GET"))
        .and(path("/orgs/acme/rulesets"))
        .respond_with(
            ResponseTemplate::new(200)
                .set_body_json(json!([]))
                .set_delay(Duration::from_secs(60)),
        )
        .mount(&w.server)
        .await;
    change(&w, |n| {
        n.rulesets_question = Some(RulesetsQuestion {
            next_at: 0,
            last: None,
        });
    });
    let (stop, stopped) = tokio::sync::watch::channel(false);
    let background = tokio::spawn(Arc::clone(&w.bridge).background(stopped));
    timeout(SOON, async {
        while questions(&w.server).await == 0 {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    })
    .await
    .expect("GitHub is asked");
    // Should the bridge fail over the answer, this one waits for its day.
    assert!(due_at(&w) > 0, "the next turn is noted before the answer");

    // The link drops and comes back. The first send after it is this test's;
    // it tells the background loop, which sends everything once more.
    let result = OutboxEntry::result(json!({ "jobId": "waiting" }));
    let outbox = w.bridge.store();
    outbox
        .put(Table::Outbox, "result:waiting", &result)
        .unwrap();
    for down in [true, false] {
        w.link_down.store(down, Ordering::Release);
        w.bridge.resend_unacknowledged(true).await;
    }
    timeout(SOON, async {
        let mut sent = 0;
        while sent < 2 {
            let (_, doc) = w.inbox.recv().await.expect("the link is open");
            sent += usize::from(doc["payload"]["jobId"] == "waiting");
        }
    })
    .await
    .expect("the loop sends again while GitHub has not answered");

    stop.send(true).unwrap();
    timeout(SOON, background)
        .await
        .expect("a shutdown does not wait for GitHub")
        .unwrap();
}
