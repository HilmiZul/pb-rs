//! Special system UI pages (`apis/internal/systemui`).
//!
//! These pages are rendered by the server and are available even when the
//! admin UI is not embedded. The templates intentionally mirror the upstream
//! Go templates byte-for-byte, including their whitespace and the confirm
//! page's closing `</nav>`.

use std::path::Path;
use std::sync::Mutex;

/// The stylesheet href used by the system pages (`/_/assets/index-*.css`).
///
/// The CLI sets this while building the router because the API layer does not
/// know where the UI directory lives. When no UI is available the link is
/// omitted, matching the oracle's `no_ui` build.
static INDEX_CSS: Mutex<Option<String>> = Mutex::new(None);

pub fn set_index_css(css: Option<String>) {
    if let Ok(mut current) = INDEX_CSS.lock() {
        *current = css;
    }
}

/// Finds the single `assets/index*.css` entry in the admin UI directory.
pub fn index_css_for_dir(dir: &Path) -> Option<String> {
    let assets = dir.join("assets");
    let mut matches = Vec::new();
    for entry in std::fs::read_dir(assets).ok()?.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if name.starts_with("index") && name.ends_with(".css") {
            matches.push(name);
        }
    }
    if matches.len() == 1 {
        Some(format!("/_/assets/{}", matches[0]))
    } else {
        None
    }
}

fn current_index_css() -> Option<String> {
    INDEX_CSS.lock().ok().and_then(|css| css.clone())
}

/// `html/template`-style escaping for the small set of values we interpolate.
fn escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&#34;"),
            '\'' => out.push_str("&#39;"),
            '+' => out.push_str("&#43;"),
            _ => out.push(ch),
        }
    }
    out
}

fn layout(title: &str, body: &str) -> String {
    let css = current_index_css();
    let css_block = match css {
        Some(href) => format!(
            "\n    \n    \n    <link rel=\"stylesheet\" type=\"text/css\" href=\"{}\">\n    \n",
            escape(&href)
        ),
        None => "\n    \n    \n".to_string(),
    };

    format!(
        "<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n    <title>{}</title>\n{}</head>\n<body>\n    {}\n</body>\n</html>\n",
        escape(title),
        css_block,
        body
    )
}

pub fn render_oauth2_redirect_failure() -> String {
    layout(
        "Authentication failed",
        "\n<div class=\"wrapper p-base txt-center\">\n    <h3>Authentication failed</h3>\n    <main class=\"m-t-base txt-lg\">\n        <p>You can close this window and go back to the app to try again.</p>\n    </main>\n    <script>window.close()</script>\n</div>\n",
    )
}

pub fn render_oauth2_redirect_success() -> String {
    layout(
        "Authentication completed",
        "\n<div class=\"wrapper p-base txt-center\">\n    <h3>Authentication completed</h3>\n    <main class=\"m-t-base txt-lg\">\n        <p>You can close this window and go back to the app.</p>\n    </main>\n    <script>window.close()</script>\n</div>\n",
    )
}

pub fn render_oauth2_redirect_confirm(
    state: &str,
    key: &str,
    redirect_ip: &str,
    connection_ip: &str,
) -> String {
    let main_content = if connection_ip.is_empty() || connection_ip == redirect_ip {
        "        \n            <p>The host that initiated the authentication differs from the redirect.</p>\n            <p><strong>If you don't trust the origin of the request, please cancel the authentication.</strong></p>\n        \n"
            .to_string()
    } else {
        format!(
            "        \n            <p>We need an extra confirmation to ensure that it was you who initiated the request.</p>\n            <p>The client IP (<strong>{}</strong>) that started the authentication is different from the one that was just authorized (<strong>{}</strong>).</p>\n            <p><strong>If you don't recognize the above IP addresses, please cancel the authentication.</strong></p>\n        \n",
            escape(connection_ip),
            escape(redirect_ip)
        )
    };
    let body = format!(
        "\n<div class=\"wrapper p-base txt-center\">\n    <h3>Confirm authentication</h3>\n\n    <main class=\"m-t-base txt-lg\">\n{}    </main>\n\n    <form action=\"/api/oauth2-redirect/confirm\" method=\"POST\" class=\"wrapper sm m-t-base\">\n        <input type=\"hidden\" name=\"state\" value=\"{}\">\n        <div class=\"grid\">\n            <div class=\"col-sm-6\">\n                <button type=\"submit\" class=\"btn lg block outline danger\">Cancel authentication</button>\n            </div>\n            <div class=\"col-sm-6\">\n                <button type=\"submit\" name=\"key\" value=\"{}\" class=\"btn lg block\">Confirm authentication</button>\n            </div>\n        </div>\n    </nav>\n</div>\n",
        main_content,
        escape(state),
        escape(key)
    );
    layout("Confirm authentication", &body)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `INDEX_CSS` is process-global; serialize the tests that mutate it.
    static TEST_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    #[test]
    fn failure_page_matches_the_oracle_layout() {
        let _guard = TEST_LOCK.lock().unwrap();
        set_index_css(Some("/_/assets/index-DaUYoOaI.css".to_string()));
        let html = render_oauth2_redirect_failure();
        assert!(html.starts_with("<!DOCTYPE html>\n<html>\n<head>\n"));
        assert!(html.contains("<title>Authentication failed</title>"));
        assert!(html.contains(
            "<link rel=\"stylesheet\" type=\"text/css\" href=\"/_/assets/index-DaUYoOaI.css\">"
        ));
        assert!(
            html.contains("<p>You can close this window and go back to the app to try again.</p>")
        );
        assert!(html.ends_with("</html>\n"));
    }

    #[test]
    fn confirm_page_escapes_values_and_keeps_the_upstream_nav_quirk() {
        let _guard = TEST_LOCK.lock().unwrap();
        set_index_css(None);
        let html = render_oauth2_redirect_confirm("a&b", "k\"ey", "1.2.3.4", "5.6.7.8");
        assert!(html.contains("value=\"a&amp;b\""));
        assert!(html.contains("value=\"k&#34;ey\""));
        assert!(html.contains("</nav>"));
        assert!(!html.contains("</form>"));
    }

    #[test]
    fn pages_match_v044_templates_byte_for_byte() {
        let _guard = TEST_LOCK.lock().unwrap();

        let layout_head = |title: &str, css: Option<&str>| match css {
            Some(href) => format!(
                "<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n    <title>{title}</title>\n\n    \n    \n    <link rel=\"stylesheet\" type=\"text/css\" href=\"{href}\">\n    \n</head>\n<body>\n    \n"
            ),
            None => format!(
                "<!DOCTYPE html>\n<html>\n<head>\n    <meta charset=\"utf-8\">\n    <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n    <title>{title}</title>\n\n    \n    \n</head>\n<body>\n    \n"
            ),
        };
        let layout_tail = "\n\n</body>\n</html>\n";

        // Failure + success pages without the UI stylesheet.
        set_index_css(None);
        let failure = render_oauth2_redirect_failure();
        let expected_failure = format!(
            "{}<div class=\"wrapper p-base txt-center\">\n    <h3>Authentication failed</h3>\n    <main class=\"m-t-base txt-lg\">\n        <p>You can close this window and go back to the app to try again.</p>\n    </main>\n    <script>window.close()</script>\n</div>{}",
            layout_head("Authentication failed", None),
            layout_tail
        );
        assert_eq!(failure, expected_failure);

        let success = render_oauth2_redirect_success();
        let expected_success = format!(
            "{}<div class=\"wrapper p-base txt-center\">\n    <h3>Authentication completed</h3>\n    <main class=\"m-t-base txt-lg\">\n        <p>You can close this window and go back to the app.</p>\n    </main>\n    <script>window.close()</script>\n</div>{}",
            layout_head("Authentication completed", None),
            layout_tail
        );
        assert_eq!(success, expected_success);

        // Confirm page: no connection IP -> host branch.
        let confirm_host = render_oauth2_redirect_confirm("a&b", "k\"ey", "1.2.3.4", "");
        let expected_host = format!(
            "{}<div class=\"wrapper p-base txt-center\">\n    <h3>Confirm authentication</h3>\n\n    <main class=\"m-t-base txt-lg\">\n        \n            <p>The host that initiated the authentication differs from the redirect.</p>\n            <p><strong>If you don't trust the origin of the request, please cancel the authentication.</strong></p>\n        \n    </main>\n\n    <form action=\"/api/oauth2-redirect/confirm\" method=\"POST\" class=\"wrapper sm m-t-base\">\n        <input type=\"hidden\" name=\"state\" value=\"a&amp;b\">\n        <div class=\"grid\">\n            <div class=\"col-sm-6\">\n                <button type=\"submit\" class=\"btn lg block outline danger\">Cancel authentication</button>\n            </div>\n            <div class=\"col-sm-6\">\n                <button type=\"submit\" name=\"key\" value=\"k&#34;ey\" class=\"btn lg block\">Confirm authentication</button>\n            </div>\n        </div>\n    </nav>\n</div>{}",
            layout_head("Confirm authentication", None),
            layout_tail
        );
        assert_eq!(confirm_host, expected_host);

        // Confirm page: equal connection IP also takes the host branch.
        assert_eq!(
            render_oauth2_redirect_confirm("s", "k", "1.2.3.4", "1.2.3.4"),
            render_oauth2_redirect_confirm("s", "k", "1.2.3.4", "")
        );

        // Confirm page: differing connection IP takes the IP branch, with CSS.
        set_index_css(Some("/_/assets/index-CGa3_j8g.css".to_string()));
        let confirm_ip = render_oauth2_redirect_confirm("s", "k", "1.2.3.4", "5.6.7.8");
        let expected_ip = format!(
            "{}<div class=\"wrapper p-base txt-center\">\n    <h3>Confirm authentication</h3>\n\n    <main class=\"m-t-base txt-lg\">\n        \n            <p>We need an extra confirmation to ensure that it was you who initiated the request.</p>\n            <p>The client IP (<strong>5.6.7.8</strong>) that started the authentication is different from the one that was just authorized (<strong>1.2.3.4</strong>).</p>\n            <p><strong>If you don't recognize the above IP addresses, please cancel the authentication.</strong></p>\n        \n    </main>\n\n    <form action=\"/api/oauth2-redirect/confirm\" method=\"POST\" class=\"wrapper sm m-t-base\">\n        <input type=\"hidden\" name=\"state\" value=\"s\">\n        <div class=\"grid\">\n            <div class=\"col-sm-6\">\n                <button type=\"submit\" class=\"btn lg block outline danger\">Cancel authentication</button>\n            </div>\n            <div class=\"col-sm-6\">\n                <button type=\"submit\" name=\"key\" value=\"k\" class=\"btn lg block\">Confirm authentication</button>\n            </div>\n        </div>\n    </nav>\n</div>{}",
            layout_head("Confirm authentication", Some("/_/assets/index-CGa3_j8g.css")),
            layout_tail
        );
        assert_eq!(confirm_ip, expected_ip);

        set_index_css(None);
    }

    #[test]
    fn index_css_requires_exactly_one_match() {
        let dir = std::env::temp_dir().join(format!("pb-rs-systemui-{}", std::process::id()));
        let assets = dir.join("assets");
        std::fs::create_dir_all(&assets).unwrap();
        std::fs::write(assets.join("index-abc.css"), "").unwrap();
        assert_eq!(
            index_css_for_dir(&dir),
            Some("/_/assets/index-abc.css".to_string())
        );
        std::fs::write(assets.join("index-def.css"), "").unwrap();
        assert_eq!(index_css_for_dir(&dir), None);
        let _ = std::fs::remove_dir_all(&dir);
    }
}
