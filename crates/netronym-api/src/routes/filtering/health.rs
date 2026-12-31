//! `GET /filtering/lists/health` and `GET /filtering/lists/{id}/top-rules`: how the filter lists
//! are doing. The work is [`netronym_server::listhealth`]; with `node=cluster` the hits and rule
//! counts of every node are added up (rules, overlap and staleness come from the answering
//! node: the configuration is the same everywhere).

use axum::extract::RawQuery;
use netronym_server::listhealth::{
    self, DEFAULT_DAYS, ListTopRules, ListsHealth, MAX_DAYS, RULE_SCAN, TOP_RULES_DEFAULT,
    TOP_RULES_MAX,
};
use netronym_stats::ListHits;

use super::*;
use crate::clusterview::{self, Target};

const DAY_MS: i64 = 86_400_000;

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct HealthQuery {
    /// The window in days, 1 to 90 (default 7).
    #[serde(default)]
    days: Option<u32>,
    /// A node's name, or `cluster` for the sum over every node.
    #[serde(default)]
    node: Option<String>,
}

#[derive(Deserialize, IntoParams)]
#[into_params(parameter_in = Query)]
pub struct TopRulesQuery {
    /// The window in days, 1 to 90 (default 7).
    #[serde(default)]
    days: Option<u32>,
    /// At most this many rules (default 20, at most 100).
    #[serde(default)]
    limit: Option<usize>,
    /// A node's name, or `cluster` for the sum over every node.
    #[serde(default)]
    node: Option<String>,
}

fn check_days(days: Option<u32>) -> ApiResult<u32> {
    let days = days.unwrap_or(DEFAULT_DAYS);
    if (1..=MAX_DAYS).contains(&days) {
        Ok(days)
    } else {
        Err(ApiError::bad_request(format!(
            "days must be between 1 and {MAX_DAYS}"
        )))
    }
}

/// Hits, overlap, idleness and staleness of every filter list.
///
/// `hits`: queries in the window decided (blocked, allowed or rewritten) by a rule the list
/// holds, where the list is one of the client's lists; every list holding the rule is credited.
/// `sole_hits`: those where no other list of the client holds the rule ("only here"). Counted
/// like the statistics (`[statistics]` on, the client's `statistics` policy). `idle`: an
/// enforced, loaded list with no hits, loaded and counted for the whole window. Hits and rule
/// counts are this node's, or the sum over every node with `node=cluster`.
#[utoipa::path(get, path = "/filtering/lists/health", tag = "filtering", params(HealthQuery),
    responses((status = 200, body = ListsHealth), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn lists_health(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Query(q): Query<HealthQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<ListsHealth>> {
    auth.require(Section::Filtering, Access::View)?;
    let days = check_days(q.days)?;
    let path = format!(
        "filtering/lists/health?{}",
        clusterview::local_query(raw.as_deref())
    );
    let user = &auth.0.username;
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            return Ok(Json(clusterview::get_one(&cs, &node, &path, user).await?));
        }
        Target::Cluster(cs) => {
            let local = local_health(&s, days).await?;
            let asks = cs
                .nodes
                .iter()
                .filter(|n| n.id != cs.self_id)
                .map(|n| (n.clone(), path.clone()));
            let mut others = Vec::new();
            let mut unreachable = Vec::new();
            for (n, a) in clusterview::get_all::<ListsHealth>(&cs, asks, user).await {
                match a {
                    Ok(h) => others.push(h),
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster list health");
                        unreachable.push(n.name.clone());
                    }
                }
            }
            let mut merged = listhealth::merge(local, others);
            merged.unreachable_nodes = unreachable;
            return Ok(Json(merged));
        }
    }
    Ok(Json(local_health(&s, days).await?))
}

async fn local_health(s: &ApiState, days: u32) -> ApiResult<ListsHealth> {
    let server = s.server()?;
    let section = written(server).await?;
    let serving = server.filters.current();
    let store = server.filters.store();
    let stats = server.pipeline.stats().cloned();
    let now = netronym_stats::now_ms();
    netronym_server::audit::spawn_blocking(move || {
        let (hits, statistics) = match &stats {
            Some(st) => (
                st.list_hits(now - i64::from(days) * DAY_MS)?,
                st.settings().statistics.enabled,
            ),
            None => (ListHits::default(), false),
        };
        Ok::<_, String>(listhealth::compute(
            &section,
            &store,
            serving.filter(),
            &hits,
            statistics,
            days,
            now,
        ))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)
}

/// The rules of one filter list that decided the most logged queries in the window.
///
/// Read from the query log (so it follows the query log's settings and retention). A rule
/// counts for every list that holds it, not only the one logged. A disabled list has none.
#[utoipa::path(get, path = "/filtering/lists/{id}/top-rules", tag = "filtering",
    params(("id" = u32, Path), TopRulesQuery),
    responses((status = 200, body = ListTopRules), (status = 400, body = ErrorBody),
        (status = 401, body = ErrorBody), (status = 403, body = ErrorBody),
        (status = 404, body = ErrorBody)),
    security(("session" = []), ("token" = [])))]
pub(super) async fn top_rules(
    State(s): State<Arc<ApiState>>,
    auth: Auth,
    Path(id): Path<u32>,
    Query(q): Query<TopRulesQuery>,
    RawQuery(raw): RawQuery,
) -> ApiResult<Json<ListTopRules>> {
    auth.require(Section::Filtering, Access::View)?;
    let days = check_days(q.days)?;
    let limit = q.limit.unwrap_or(TOP_RULES_DEFAULT).clamp(1, TOP_RULES_MAX);
    let path = format!(
        "filtering/lists/{id}/top-rules?{}",
        clusterview::local_query(raw.as_deref())
    );
    let user = &auth.0.username;
    match clusterview::target(&s, q.node.as_deref())? {
        Target::Local => {}
        Target::Node(cs, node) => {
            return Ok(Json(clusterview::get_one(&cs, &node, &path, user).await?));
        }
        Target::Cluster(cs) => {
            let local = local_top(&s, id, days, limit).await?;
            let asks = cs
                .nodes
                .iter()
                .filter(|n| n.id != cs.self_id)
                .map(|n| (n.clone(), path.clone()));
            let mut parts = vec![local.rules.clone()];
            let mut query_log = local.query_log;
            let mut unreachable = Vec::new();
            for (n, a) in clusterview::get_all::<ListTopRules>(&cs, asks, user).await {
                match a {
                    Ok(t) => {
                        query_log |= t.query_log;
                        parts.push(t.rules);
                    }
                    Err(e) => {
                        tracing::debug!(node = %n.name, error = %e, "cluster list top rules");
                        unreachable.push(n.name.clone());
                    }
                }
            }
            return Ok(Json(ListTopRules {
                query_log,
                rules: listhealth::merge_top(parts, limit),
                unreachable_nodes: unreachable,
                ..local
            }));
        }
    }
    Ok(Json(local_top(&s, id, days, limit).await?))
}

async fn local_top(s: &ApiState, id: u32, days: u32, limit: usize) -> ApiResult<ListTopRules> {
    let server = s.server()?;
    let l = written(server)
        .await?
        .lists
        .into_iter()
        .find(|l| l.id == id)
        .ok_or_else(|| ApiError::not_found(format!("no filter list with id {id}")))?;
    let serving = server.filters.current();
    let stats = server.pipeline.stats().cloned();
    let since = netronym_stats::now_ms() - i64::from(days) * DAY_MS;
    let (query_log, rules) = netronym_server::audit::spawn_blocking(move || {
        let Some(st) = stats else {
            return Ok((false, Vec::new()));
        };
        let query_log = st.settings().query_log.enabled;
        if !l.enabled {
            return Ok((query_log, Vec::new()));
        }
        let rows = st.rule_hits(since, RULE_SCAN)?;
        Ok::<_, String>((
            query_log,
            listhealth::top_rules(serving.filter(), &l, rows, limit),
        ))
    })
    .await
    .map_err(|e| ApiError::internal(e.to_string()))?
    .map_err(ApiError::internal)?;
    Ok(ListTopRules {
        list_id: id,
        days,
        query_log,
        rules,
        unreachable_nodes: Vec::new(),
    })
}
