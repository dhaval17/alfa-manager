//! Grouping host names by site ("registrable domain": `i.ytimg.com` ->
//! `ytimg.com`, `news.bbc.co.uk` -> `bbc.co.uk`) using the Public Suffix
//! List the system already has (`publicsuffix` package, as browsers use),
//! and friendly names for well-known services.

use std::collections::HashSet;
use std::sync::OnceLock;

const PSL_FILES: [&str; 2] = [
    "/usr/share/publicsuffix/public_suffix_list.dat",
    "/usr/share/publicsuffix/effective_tld_names.dat",
];

#[derive(Default)]
pub struct Suffixes {
    rules: HashSet<String>,
    /// `*.ck` stored as `ck`
    wildcards: HashSet<String>,
    /// `!www.ck` stored as `www.ck`
    exceptions: HashSet<String>,
}

impl Suffixes {
    pub fn parse(text: &str) -> Self {
        let mut s = Suffixes::default();
        for line in text.lines() {
            let Some(rule) = line.split_whitespace().next() else {
                continue;
            };
            if rule.starts_with("//") {
                continue;
            }
            let rule = rule.to_ascii_lowercase();
            if let Some(r) = rule.strip_prefix('!') {
                s.exceptions.insert(r.to_string());
            } else if let Some(r) = rule.strip_prefix("*.") {
                s.wildcards.insert(r.to_string());
            } else {
                s.rules.insert(rule);
            }
        }
        s
    }

    fn is_empty(&self) -> bool {
        self.rules.is_empty()
    }

    /// The registrable domain of a host name.
    pub fn site(&self, host: &str) -> String {
        let labels: Vec<&str> = host.split('.').collect();
        let n = labels.len();
        if n <= 2 || self.is_empty() {
            return last_labels(&labels, 2);
        }
        // Longest matching public suffix, as the number of labels in it.
        let mut suffix = 1; // the implicit "*" rule: the last label
        for i in 0..n {
            let cand = labels[i..].join(".");
            if self.exceptions.contains(&cand) {
                suffix = n - i - 1;
                break;
            }
            if self.rules.contains(&cand)
                || (i + 1 < n && self.wildcards.contains(&labels[i + 1..].join(".")))
            {
                suffix = n - i;
                break;
            }
        }
        if suffix >= n {
            return host.to_string(); // the name is itself a public suffix
        }
        last_labels(&labels, suffix + 1)
    }
}

fn last_labels(labels: &[&str], k: usize) -> String {
    labels[labels.len().saturating_sub(k)..].join(".")
}

fn suffixes() -> &'static Suffixes {
    static S: OnceLock<Suffixes> = OnceLock::new();
    S.get_or_init(|| {
        PSL_FILES
            .iter()
            .find_map(|p| std::fs::read_to_string(p).ok())
            .map(|t| Suffixes::parse(&t))
            .unwrap_or_default()
    })
}

/// Site of a host name (falls back to the last two labels without the list).
pub fn site_of(host: &str) -> String {
    suffixes().site(host)
}

/// A friendly name for sites of well-known services (many are CDNs whose
/// names don't say whose they are).
pub fn service(site: &str) -> Option<&'static str> {
    const KNOWN: &[(&str, &str)] = &[
        ("youtube.com", "YouTube"),
        ("googlevideo.com", "YouTube video"),
        ("ytimg.com", "YouTube images"),
        ("youtu.be", "YouTube"),
        ("google.com", "Google"),
        ("googleapis.com", "Google services"),
        ("gstatic.com", "Google (static files)"),
        ("googleusercontent.com", "Google (user content)"),
        ("gvt1.com", "Google downloads"),
        ("gvt2.com", "Google"),
        ("doubleclick.net", "Google ads"),
        ("googlesyndication.com", "Google ads"),
        ("google-analytics.com", "Google Analytics"),
        ("android.com", "Android"),
        ("apple.com", "Apple"),
        ("icloud.com", "iCloud"),
        ("icloud-content.com", "iCloud files"),
        ("apple-dns.net", "Apple"),
        ("aaplimg.com", "Apple"),
        ("mzstatic.com", "Apple App Store"),
        ("cdn-apple.com", "Apple downloads"),
        ("whatsapp.net", "WhatsApp"),
        ("whatsapp.com", "WhatsApp"),
        ("facebook.com", "Facebook"),
        ("fbcdn.net", "Facebook/Instagram media"),
        ("instagram.com", "Instagram"),
        ("cdninstagram.com", "Instagram media"),
        ("tiktok.com", "TikTok"),
        ("tiktokcdn.com", "TikTok media"),
        ("tiktokv.com", "TikTok"),
        ("byteoversea.com", "TikTok"),
        ("netflix.com", "Netflix"),
        ("nflxvideo.net", "Netflix video"),
        ("spotify.com", "Spotify"),
        ("scdn.co", "Spotify media"),
        ("twitter.com", "X (Twitter)"),
        ("x.com", "X (Twitter)"),
        ("twimg.com", "X (Twitter) media"),
        ("snapchat.com", "Snapchat"),
        ("amazon.com", "Amazon"),
        ("amazonaws.com", "Amazon Web Services"),
        ("cloudfront.net", "Amazon CloudFront (CDN)"),
        ("akamaized.net", "Akamai (CDN)"),
        ("akamaihd.net", "Akamai (CDN)"),
        ("cloudflare.com", "Cloudflare"),
        ("microsoft.com", "Microsoft"),
        ("live.com", "Microsoft"),
        ("windows.com", "Windows"),
        ("office.com", "Microsoft Office"),
        ("telegram.org", "Telegram"),
        ("discord.com", "Discord"),
        ("reddit.com", "Reddit"),
        ("redd.it", "Reddit media"),
        ("wikipedia.org", "Wikipedia"),
        ("linkedin.com", "LinkedIn"),
        ("samsung.com", "Samsung"),
        ("xiaomi.com", "Xiaomi"),
    ];
    KNOWN.iter().find(|(s, _)| *s == site).map(|(_, n)| *n)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn groups_by_registrable_domain() {
        let s = Suffixes::parse(
            "// comment\ncom\nuk\nco.uk\n*.ck\n!www.ck\ngithub.io\n\n// ===BEGIN PRIVATE===\n",
        );
        assert_eq!(s.site("rr3.sn-x.googlevideo.com"), "googlevideo.com");
        assert_eq!(s.site("news.bbc.co.uk"), "bbc.co.uk");
        assert_eq!(s.site("a.b.foo.ck"), "b.foo.ck");
        assert_eq!(s.site("a.www.ck"), "www.ck");
        assert_eq!(s.site("someone.github.io"), "someone.github.io");
        assert_eq!(s.site("deep.someone.github.io"), "someone.github.io");
        assert_eq!(s.site("example.com"), "example.com");
        assert_eq!(s.site("x.y.unknowntld"), "y.unknowntld");
        assert_eq!(Suffixes::default().site("a.b.c.example.org"), "example.org");
    }

    #[test]
    fn system_list_when_installed() {
        if PSL_FILES.iter().any(|p| std::path::Path::new(p).exists()) {
            assert_eq!(site_of("www.bbc.co.uk"), "bbc.co.uk");
            assert_eq!(site_of("i.ytimg.com"), "ytimg.com");
        }
        assert_eq!(service("googlevideo.com"), Some("YouTube video"));
        assert_eq!(service("example.com"), None);
    }
}
