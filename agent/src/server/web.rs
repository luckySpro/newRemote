//! 内嵌管理后台网页（编译期把 server/web 打进二进制）。

use axum::{
    http::{header, StatusCode, Uri},
    response::{IntoResponse, Redirect, Response},
};
use include_dir::{include_dir, Dir};

static WEB: Dir<'static> = include_dir!("$CARGO_MANIFEST_DIR/../server/web");

fn mime(path: &str) -> &'static str {
    match path.rsplit('.').next().unwrap_or("") {
        "html" => "text/html; charset=utf-8",
        "js" => "text/javascript; charset=utf-8",
        "css" => "text/css; charset=utf-8",
        "json" => "application/json",
        "svg" => "image/svg+xml",
        "png" => "image/png",
        "ico" => "image/x-icon",
        "woff2" => "font/woff2",
        _ => "text/plain; charset=utf-8",
    }
}

/// 取一个内嵌网页文件（客户端本机页面的直连控制台也用它）。
pub fn file(rel: &str) -> Option<(&'static [u8], &'static str)> {
    if rel.split('/').any(|seg| seg == "..") {
        return None;
    }
    WEB.get_file(rel).map(|f| (f.contents(), mime(rel)))
}

pub async fn serve(uri: Uri) -> Response {
    let path = uri.path();
    // 与 Go http.FileServer 一致：/index.html 重定向到 /
    if path == "/index.html" {
        return Redirect::permanent("/").into_response();
    }
    let rel = path.trim_start_matches('/');
    let rel = if rel.is_empty() || rel.ends_with('/') {
        format!("{rel}index.html")
    } else {
        rel.to_string()
    };
    if rel.split('/').any(|seg| seg == "..") {
        return (StatusCode::BAD_REQUEST, "bad path").into_response();
    }
    match WEB.get_file(&rel) {
        Some(f) => ([(header::CONTENT_TYPE, mime(&rel))], f.contents()).into_response(),
        None => (StatusCode::NOT_FOUND, "404 page not found").into_response(),
    }
}
