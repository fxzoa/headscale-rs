use axum::{
    Form,
    extract::{Path, State},
    http::{HeaderValue, StatusCode, header},
    response::{Html, IntoResponse, Response},
};
use blake2::{Blake2s256, Digest};
use serde::Deserialize;
use std::{sync::Arc, time::Duration};

use crate::{api::AppState, db::{Node, User}};

#[derive(Deserialize)]
pub(crate) struct WebApproveForm {
    pub(crate) user: String,
    #[serde(default)]
    pub(crate) admin_token: String,
}

fn html_escape(raw: &str) -> String {
    raw.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#x27;")
}

/// Constant-time comparison of secrets via fixed-length BLAKE2s-256 digests so
/// neither contents nor secret length leak through timing.
pub(crate) fn constant_time_secret_eq(provided: &str, expected: &str) -> bool {
    if provided.is_empty() || expected.is_empty() {
        return false;
    }
    let a = Blake2s256::digest(provided.as_bytes());
    let b = Blake2s256::digest(expected.as_bytes());
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0 && provided.len() == expected.len()
}

fn no_store_html(status: StatusCode, body: String) -> Response {
    let mut resp = (status, Html(body)).into_response();
    resp.headers_mut().insert(
        header::CACHE_CONTROL,
        HeaderValue::from_static("no-store, no-cache, must-revalidate"),
    );
    resp
}

fn web_login_disabled_response() -> Response {
    no_store_html(
        StatusCode::FORBIDDEN,
        "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>headscale-rs Web ログイン無効</title></head><body style=\"font-family:'Segoe UI','Meiryo',sans-serif;background:#f8fafc;color:#0f172a;padding:24px\"><main style=\"max-width:600px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-left:5px solid #b91c1c;border-radius:8px;padding:20px 24px\"><h1 style=\"margin-top:0;font-size:22px;color:#b91c1c\">Web ログイン承認は無効です</h1><p>セキュリティ保護のため、ブラウザからのノード承認は無効化されています。</p><p>管理者がサーバー側で Pre-Auth Key を発行し、端末側で <code>tailscale up --login-server=&lt;URL&gt; --authkey=&lt;KEY&gt;</code> を実行してください。</p></main></body></html>"
            .to_string(),
    )
}

pub(crate) async fn web_register_page(
    State(state): State<Arc<AppState>>,
    Path(auth_id): Path<String>,
) -> Response {
    if !state.config.web_login.is_active() {
        return web_login_disabled_response();
    }

    let Some(pending) = state.pending_auths.get(&auth_id).await else {
        return no_store_html(
            StatusCode::NOT_FOUND,
            "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>headscale-rs 認証</title></head><body style=\"font-family:sans-serif;padding:24px\"><h2>認証セッションが見つからないか期限切れです</h2><p>端末側で <code>tailscale up</code> を再実行してください。</p></body></html>"
                .to_string(),
        );
    };

    let user_note = if state.config.web_login.allow_user_creation {
        "既存ユーザー名、または新規作成するユーザー名を入力してください。"
    } else {
        "事前に登録済みの既存ユーザー名を入力してください（未登録ユーザーの自動作成は無効です）。"
    };

    let html = format!(
        r#"<!DOCTYPE html>
<html lang="ja">
<head>
  <meta charset="UTF-8">
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <title>headscale-rs Web ログイン承認</title>
</head>
<body style="font-family:'Segoe UI','Meiryo',sans-serif;background:#f8fafc;color:#0f172a;margin:0;padding:24px">
  <main style="max-width:600px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-left:5px solid #0f766e;border-radius:8px;padding:20px 24px">
    <h1 style="margin-top:0;font-size:22px">headscale-rs 端末ログイン承認</h1>
    <p>以下の Tailscale クライアントからのログイン要求を承認するには、割り当てユーザー名と<strong>管理者承認トークン</strong>を入力してください。</p>
    <dl style="background:#f1f5f9;padding:12px 14px;border-radius:6px;font-family:monospace;font-size:13px;word-break:break-all">
      <dt style="font-weight:700">Hostname</dt><dd style="margin:0 0 8px 0">{hostname}</dd>
      <dt style="font-weight:700">Machine Key</dt><dd style="margin:0 0 8px 0">{mkey}</dd>
      <dt style="font-weight:700">Node Key</dt><dd style="margin:0">{nkey}</dd>
    </dl>
    <form method="POST" action="/register/{aid}" style="margin-top:16px">
      <div style="margin-bottom:14px">
        <label for="user" style="display:block;font-weight:600;margin-bottom:6px">割り当てユーザー</label>
        <input id="user" type="text" name="user" autocomplete="username" placeholder="例: alice" required style="padding:8px;width:100%;max-width:360px;border:1px solid #cbd5e1;border-radius:4px;box-sizing:border-box">
        <p style="margin:6px 0 0 0;font-size:12px;color:#475569">{user_note}</p>
      </div>
      <div style="margin-bottom:16px">
        <label for="admin_token" style="display:block;font-weight:600;margin-bottom:6px">管理者承認トークン</label>
        <input id="admin_token" type="password" name="admin_token" autocomplete="current-password" required style="padding:8px;width:100%;max-width:360px;border:1px solid #cbd5e1;border-radius:4px;box-sizing:border-box">
      </div>
      <div>
        <button type="submit" style="background:#0f766e;color:#fff;border:none;padding:10px 18px;border-radius:6px;font-size:15px;font-weight:600;cursor:pointer">この端末を承認してログイン完了</button>
      </div>
    </form>
  </main>
</body>
</html>"#,
        hostname = html_escape(&pending.hostname),
        mkey = html_escape(&pending.machine_key),
        nkey = html_escape(&pending.node_key),
        aid = html_escape(&pending.auth_id),
        user_note = user_note,
    );

    no_store_html(StatusCode::OK, html)
}

async fn resolve_or_create_web_user(
    state: &AppState,
    auth_id: &str,
    username: &str,
) -> Result<User, Response> {
    match state.db.get_user_by_name(username).await {
        Ok(Some(u)) => Ok(u),
        Ok(None) if state.config.web_login.allow_user_creation => {
            state.db.create_user(username).await.map_err(|err| {
                no_store_html(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    format!(
                        "<h2>ユーザー作成に失敗しました: {}</h2>",
                        html_escape(&err.to_string())
                    ),
                )
            })
        }
        Ok(None) => {
            tracing::warn!(
                auth_id = %auth_id,
                requested_user = %username,
                "rejected Web Login approval: unknown user and allow_user_creation=false"
            );
            Err(no_store_html(
                StatusCode::BAD_REQUEST,
                format!(
                    "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>ユーザー未登録</title></head><body style=\"font-family:'Segoe UI','Meiryo',sans-serif;padding:24px\"><h2>ユーザー <code>{}</code> は登録されていません</h2><p>先にサーバー側で <code>headscale-rs users create {}</code> を実行してから再承認してください。</p></body></html>",
                    html_escape(username),
                    html_escape(username),
                ),
            ))
        }
        Err(err) => Err(no_store_html(
            StatusCode::INTERNAL_SERVER_ERROR,
            format!("<h2>DB エラー: {}</h2>", html_escape(&err.to_string())),
        )),
    }
}

fn render_web_register_approved(node: &Node, user: &User) -> String {
    format!(
        r#"<!DOCTYPE html>
<html lang="ja">
<head><meta charset="UTF-8"><title>headscale-rs 承認完了</title></head>
<body style="font-family:'Segoe UI','Meiryo',sans-serif;background:#f8fafc;color:#0f172a;padding:24px">
  <main style="max-width:560px;margin:24px auto;background:#fff;border:1px solid #e2e8f0;border-left:5px solid #0f766e;border-radius:8px;padding:20px 24px">
    <h1 style="margin-top:0;font-size:22px;color:#0f766e">ログインを承認しました</h1>
    <p>端末側の <code>tailscale up</code> が自動的に完了します。このタブは閉じて問題ありません。</p>
    <ul>
      <li><strong>Hostname:</strong> {hostname}</li>
      <li><strong>User:</strong> {user}</li>
      <li><strong>IPv4:</strong> <code>{ipv4}</code></li>
      <li><strong>IPv6:</strong> <code>{ipv6}</code></li>
    </ul>
  </main>
</body>
</html>"#,
        hostname = html_escape(&node.hostname),
        user = html_escape(&user.name),
        ipv4 = html_escape(&node.ipv4),
        ipv6 = html_escape(&node.ipv6),
    )
}

pub(crate) async fn web_register_approve(
    State(state): State<Arc<AppState>>,
    Path(auth_id): Path<String>,
    Form(form): Form<WebApproveForm>,
) -> Response {
    let Some(expected_token) = state
        .config
        .web_login
        .effective_admin_token()
        .filter(|_| state.config.web_login.enabled)
    else {
        return web_login_disabled_response();
    };

    if !constant_time_secret_eq(form.admin_token.trim(), &expected_token) {
        tracing::warn!(
            auth_id = %auth_id,
            "rejected Web Login approval: invalid admin_token"
        );
        tokio::time::sleep(Duration::from_millis(500)).await;
        return no_store_html(
            StatusCode::UNAUTHORIZED,
            "<!DOCTYPE html><html lang=\"ja\"><head><meta charset=\"UTF-8\"><title>認証エラー</title></head><body style=\"font-family:'Segoe UI','Meiryo',sans-serif;padding:24px\"><h2 style=\"color:#b91c1c\">管理者承認トークンが正しくありません</h2><p>ブラウザの戻るボタンで戻り、正しい管理者承認トークンを入力してください。</p></body></html>"
                .to_string(),
        );
    }

    let username = form.user.trim();
    if username.is_empty() {
        return no_store_html(
            StatusCode::BAD_REQUEST,
            "<!DOCTYPE html><html lang=\"ja\"><body><h2>ユーザー名を指定してください</h2></body></html>"
                .to_string(),
        );
    }

    let Some(pending) = state.pending_auths.get(&auth_id).await else {
        return no_store_html(
            StatusCode::NOT_FOUND,
            "<!DOCTYPE html><html lang=\"ja\"><body><h2>認証セッションが見つからないか、すでに承認済みです</h2></body></html>"
                .to_string(),
        );
    };

    let user = match resolve_or_create_web_user(&state, &auth_id, username).await {
        Ok(u) => u,
        Err(resp) => return resp,
    };

    // Commit node & routes to SQLite BEFORE waking up the client's Followup long-poll.
    let node = match state
        .db
        .upsert_node(
            &pending.machine_key,
            &pending.node_key,
            "",
            &pending.hostname,
            user.id,
        )
        .await
    {
        Ok(n) => n,
        Err(err) => {
            return no_store_html(
                StatusCode::INTERNAL_SERVER_ERROR,
                format!(
                    "<h2>ノード登録に失敗しました: {}</h2>",
                    html_escape(&err.to_string())
                ),
            );
        }
    };

    if !pending.routable_ips.is_empty()
        && let Err(err) = state
            .db
            .sync_advertised_routes(node.id, &pending.routable_ips)
            .await
    {
        tracing::warn!(node_id = node.id, error = %err, "failed to sync advertised routes on web login approval");
    }

    let _ = state.pending_auths.complete(&auth_id, user.id).await;
    let _ = state.map_updates_tx.send(());

    tracing::info!(
        node_id = node.id,
        hostname = %node.hostname,
        ipv4 = %node.ipv4,
        user = %user.name,
        "approved node via Web Login UI"
    );

    no_store_html(StatusCode::OK, render_web_register_approved(&node, &user))
}
