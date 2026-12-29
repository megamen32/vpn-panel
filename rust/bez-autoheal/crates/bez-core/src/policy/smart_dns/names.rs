//! The names that Smart DNS knows from the start.
pub const PROTECTED_PROXY_SUFFIXES: &[&str] = &["ua", "hailuo.ai"];

pub(super) const SMART_DNS_LOCAL: &str = "127.0.0.1";
pub(super) const SMART_DNS_SITE_IP: &str = "203.0.113.1";
pub(super) const SMART_DNS_VIRTUAL_NET: &str = "198.18.0.0/15";
pub(super) const SMART_DNS_UPSTREAM_IP: &str = "1.1.1.1";
pub(super) const SMART_DNS_UPSTREAM_HOST: &str = "cloudflare-dns.com";
pub(super) const SMART_DNS_MACOS_PORT: u16 = 28_153;
pub(super) const SMART_DNS_WINDOWS_PORT: u16 = 53;

pub const RU_DIRECT_SUFFIXES: &[&str] = &["ru", "su", "xn--p1ai", "vk.com"];
pub(super) const DIRECT_SUFFIXES: &[&str] = &[
    "local",
    "lan",
    "z.ai",
    "github.com",
    "github.io",
    "githubcopilot.com",
    "githubassets.com",
    "githubusercontent.com",
];
pub(super) const DIRECT_DOMAINS: &[&str] = &["localhost"];
pub(super) const VPN2_SUFFIXES: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "oaistatsig.com",
    "openaimerge.com",
    "workos.com",
    "workoscdn.com",
    "openrouter.ai",
    "default-exp-tas.com",
    "claude.ai",
    "claude.com",
    "claudeusercontent.com",
    "anthropic.com",
    "spotify.com",
    "scdn.co",
    "spotifycdn.com",
    "sponsor.ajay.app",
    "notion.com",
    "notion.so",
    "notion.site",
    "notion-static.com",
    "notionusercontent.com",
    "notion-status.com",
    "qoder.com",
];
pub(super) const VPN2_EXACT_DOMAINS: &[&str] = &["cdn.auth0.com"];
pub(super) const INTERNAL_VPN2_SUFFIXES: &[&str] = &[
    "youtube.com",
    "youtu.be",
    "youtube-nocookie.com",
    "youtube.googleapis.com",
    "youtubei.googleapis.com",
    "googlevideo.com",
    "ytimg.com",
    "ggpht.com",
    "gvt1.com",
    "gvt2.com",
    "discord.com",
    "discord.gg",
    "discordapp.com",
    "discordapp.net",
    "discord.media",
    "discordstatus.com",
    "whatsapp.com",
    "whatsapp.net",
    "wa.me",
    "facebook.com",
    "facebook.net",
    "fb.com",
    "fbsbx.com",
    "messenger.com",
    "m.me",
    "threads.net",
    "threads.com",
    "instagram.com",
    "cdninstagram.com",
    "fbcdn.net",
    "ig.me",
    "x.com",
    "twitter.com",
    "t.co",
    "twimg.com",
    "grok.com",
    "x.ai",
    "signal.org",
    "signal.art",
    "viber.com",
    "viber.me",
    "viber.net",
    "linkedin.com",
    "licdn.com",
];
pub(super) const VPN_DIRECT_SUFFIXES: &[&str] = &["cloudflare.com"];
pub(super) const VUSA_SUFFIXES: &[&str] = &[
    "telegram.org",
    "telegram.me",
    "t.me",
    "tdesktop.com",
    "telesco.pe",
    "telegra.ph",
];
pub(super) const OPENAI_LAN_SUFFIXES: &[&str] = &[
    "openai.com",
    "chatgpt.com",
    "oaistatic.com",
    "oaiusercontent.com",
    "oaistatsig.com",
    "openaimerge.com",
    "sora.com",
    "gemini.google.com",
    "generativelanguage.googleapis.com",
    "aistudio.google.com",
];
pub(super) const OPENAI_LAN_EXACT_DOMAINS: &[&str] = &[
    "cdn.workos.com",
    "forwarder.workos.com",
    "frontend-apps-multi-region.workos.com",
    "images.workoscdn.com",
    "setup.workos.com",
    "workos.imgix.net",
];
