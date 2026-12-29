use axum::response::{Html, IntoResponse};

pub async fn admin_ui_page() -> impl IntoResponse {
    Html(ADMIN_HTML)
}

const ADMIN_HTML: &str = include_str!("webui.html");
