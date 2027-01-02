//! Leaked-credential detection: current files, committed .env files and git history.
//!
//! Three rules this module never breaks:
//!   1. The secret value itself never leaves this file. A `Leak` carries only a masked preview and
//!      a one-way fingerprint used to tell two leaks apart.
//!   2. A key is never tried against its provider. Whether it still works is for the owner to check.
//!   3. Patterns use the linear-time `regex` engine, because the input is somebody else's repository.
use crate::model::{finding, Finding};
use crate::util::{basename, extension, program};
use aho_corasick::AhoCorasick;
use regex::Regex;
use serde::Serialize;
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::io::{BufRead, BufReader};
use std::path::Path;
use std::process::Stdio;
use std::sync::OnceLock;
use std::time::{Duration, Instant};

pub struct Detector {
    pub id: &'static str,
    pub name: &'static str,
    pub severity: &'static str,
    /// Group 1 is the secret.
    pattern: &'static str,
    /// Minimum Shannon entropy (bits per character); 0 when the format alone is proof enough.
    entropy: f64,
    pub revoke_url: &'static str,
    pub revoke: &'static str,
}

const fn d(id: &'static str, name: &'static str, severity: &'static str, pattern: &'static str, entropy: f64, revoke_url: &'static str, revoke: &'static str) -> Detector {
    Detector { id, name, severity, pattern, entropy, revoke_url, revoke }
}

// Order matters: where two patterns match the same text, the first one names it.
pub const DETECTORS: &[Detector] = &[
    d("SEC-PRIVKEY", "Private key", "critical", r"(-----BEGIN (?:RSA |EC |OPENSSH |DSA |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----)", 0.0, "",
      "Generate a new key pair, install the new public key wherever the old one was trusted, then remove the old one."),
    d("SEC-ANTHROPIC", "Anthropic API key", "critical", r"\b(sk-ant-[a-z0-9]+-[A-Za-z0-9_\-]{40,})", 3.0, "https://console.anthropic.com/settings/keys",
      "Delete the key in the Anthropic Console and create a new one."),
    d("SEC-OPENROUTER", "OpenRouter API key", "critical", r"\b(sk-or-v1-[0-9a-f]{64})\b", 3.0, "https://openrouter.ai/settings/keys",
      "Delete the key in OpenRouter and create a new one."),
    d("SEC-OPENAI", "OpenAI API key", "critical", r"\b(sk-(?:(?:proj|svcacct|admin)-[A-Za-z0-9_\-]{40,}|[A-Za-z0-9]{20}T3BlbkFJ[A-Za-z0-9]{20}))", 3.0, "https://platform.openai.com/api-keys",
      "Revoke the key in the OpenAI dashboard, create a new one, and check usage for calls you didn't make."),
    d("SEC-GROQ", "Groq API key", "high", r"\b(gsk_[A-Za-z0-9]{50,60})\b", 3.0, "https://console.groq.com/keys", "Delete the key in the Groq console and create a new one."),
    d("SEC-HUGGINGFACE", "Hugging Face token", "high", r"\b(hf_[A-Za-z0-9]{34,40})\b", 3.0, "https://huggingface.co/settings/tokens", "Invalidate the token in Hugging Face settings and create a new one."),
    d("SEC-REPLICATE", "Replicate token", "high", r"\b(r8_[A-Za-z0-9]{37,40})\b", 3.0, "https://replicate.com/account/api-tokens", "Disable the token in Replicate and create a new one."),
    d("SEC-AWS", "AWS access key", "critical", r"\b((?:AKIA|ASIA)[0-9A-Z]{16})\b", 0.0, "https://console.aws.amazon.com/iam/home#/security_credentials",
      "Make the key inactive in IAM, create a new one, then delete the old one. Check CloudTrail for use you don't recognise."),
    d("SEC-AWS-SECRET", "AWS secret access key", "critical", r#"(?i)aws[a-z0-9_.\-]{0,20}secret[a-z0-9_.\-]{0,20}["']?\s*[:=]\s*["']?([A-Za-z0-9/+]{40})(?:["'\s,;]|$)"#, 3.5, "https://console.aws.amazon.com/iam/home#/security_credentials",
      "Make the key pair inactive in IAM, create a new one, then delete the old one."),
    d("SEC-GITHUB", "GitHub token", "critical", r"\b(gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{60,})\b", 3.0, "https://github.com/settings/tokens",
      "Delete the token in GitHub settings, create a new one with fewer permissions, and review the security log."),
    d("SEC-GITLAB", "GitLab token", "critical", r"\b(glpat-[A-Za-z0-9_\-]{20,})", 3.0, "https://gitlab.com/-/user_settings/personal_access_tokens", "Revoke the token in GitLab and create a new one."),
    d("SEC-NPM", "npm access token", "critical", r"\b(npm_[A-Za-z0-9]{36})\b", 3.0, "https://www.npmjs.com/settings/~/tokens", "Delete the token on npmjs.com, create a new one, and check no unexpected version was published."),
    d("SEC-PYPI", "PyPI token", "critical", r"\b(pypi-AgE[A-Za-z0-9_\-]{50,})", 3.0, "https://pypi.org/manage/account/", "Remove the token on pypi.org, create a new one, and check no unexpected version was published."),
    d("SEC-STRIPE", "Stripe or Clerk live key", "critical", r"\b((?:sk|rk)_live_[0-9a-zA-Z]{20,})\b", 3.0, "https://dashboard.stripe.com/apikeys", "Roll the key in the dashboard of Stripe (or Clerk, whose keys look the same) and review recent payments and payouts."),
    d("SEC-STRIPE-WEBHOOK", "Stripe webhook secret", "high", r"\b(whsec_[A-Za-z0-9+/=]{24,})", 3.0, "https://dashboard.stripe.com/webhooks", "Roll the endpoint's signing secret in the Stripe dashboard."),
    d("SEC-STRIPE-TEST", "Stripe test key", "low", r"\b((?:sk|rk)_test_[0-9a-zA-Z]{20,})\b", 3.0, "https://dashboard.stripe.com/test/apikeys", "Test keys can't move real money. Roll it when convenient and keep it out of the code."),
    d("SEC-RAZORPAY", "Razorpay live key ID", "medium", r"\b(rzp_live_[A-Za-z0-9]{14})\b", 2.5, "https://dashboard.razorpay.com/app/website-app-settings/api-keys", "The ID alone is not secret, but its secret is often nearby. If the secret was exposed too, regenerate the key."),
    d("SEC-GOOGLE-OAUTH", "Google OAuth client secret", "critical", r"\b(GOCSPX-[A-Za-z0-9_\-]{28})", 3.0, "https://console.cloud.google.com/apis/credentials", "Reset the client secret in Google Cloud credentials."),
    d("SEC-GOOGLE", "Google API key", "high", r"\b(AIza[0-9A-Za-z_\-]{35})", 3.0, "https://console.cloud.google.com/apis/credentials",
      "If this is a Firebase or Maps key used in a web page it is meant to be public: restrict it to your domain and APIs. Otherwise, or if it can call Gemini or other paid APIs, delete it and create a new one."),
    d("SEC-SLACK", "Slack token", "high", r"\b(xox[baprs]-[0-9A-Za-z\-]{10,})", 2.5, "https://api.slack.com/apps", "Revoke the token in the Slack app's settings and reinstall the app."),
    d("SEC-SLACK-WEBHOOK", "Slack webhook URL", "medium", r"(https://hooks\.slack\.com/services/T[A-Z0-9]+/B[A-Z0-9]+/[A-Za-z0-9]{20,})", 0.0, "https://api.slack.com/apps", "Remove the webhook in the Slack app's settings and add a new one."),
    d("SEC-DISCORD-WEBHOOK", "Discord webhook URL", "medium", r"(https://(?:\w+\.)?discord(?:app)?\.com/api/webhooks/\d{15,}/[A-Za-z0-9_\-]{50,})", 0.0, "", "Delete the webhook in the Discord channel's Integrations settings and create a new one."),
    d("SEC-DISCORD", "Discord bot token", "critical", r"\b([MNO][A-Za-z\d_\-]{23,27}\.[\w\-]{6}\.[\w\-]{27,40})\b", 3.8, "https://discord.com/developers/applications", "Reset the bot token in the Discord developer portal."),
    d("SEC-TELEGRAM", "Telegram bot token", "high", r"\b(\d{8,10}:AA[A-Za-z0-9_\-]{33})", 3.0, "https://t.me/BotFather", "Send /revoke to @BotFather to replace the token."),
    d("SEC-SENDGRID", "SendGrid API key", "high", r"\b(SG\.[A-Za-z0-9_\-]{22}\.[A-Za-z0-9_\-]{43})", 3.0, "https://app.sendgrid.com/settings/api_keys", "Delete the key in SendGrid and create a new one."),
    d("SEC-RESEND", "Resend API key", "high", r"\b(re_[A-Za-z0-9]{8}_[A-Za-z0-9]{24})\b", 3.0, "https://resend.com/api-keys", "Delete the key in Resend and create a new one."),
    d("SEC-MAILGUN", "Mailgun API key", "high", r"\b(key-[0-9a-f]{32})\b", 3.0, "https://app.mailgun.com/settings/api_security", "Delete the key in Mailgun and create a new one."),
    d("SEC-TWILIO", "Twilio API key", "medium", r"\b(SK[0-9a-f]{32})\b", 3.0, "https://console.twilio.com/", "Delete the API key in the Twilio console and create a new one."),
    d("SEC-DIGITALOCEAN", "DigitalOcean token", "critical", r"\b(do[opr]_v1_[0-9a-f]{64})\b", 3.0, "https://cloud.digitalocean.com/account/api/tokens", "Delete the token in DigitalOcean and create a new one."),
    d("SEC-SHOPIFY", "Shopify token", "critical", r"\b(shp(?:at|ca|pa|ss)_[0-9a-fA-F]{32})\b", 3.0, "https://admin.shopify.com/", "Uninstall or rotate the app's credentials in Shopify."),
    d("SEC-SUPABASE", "Supabase secret key", "critical", r"\b(sb_secret_[A-Za-z0-9_\-]{20,}|sbp_[0-9a-f]{40})\b", 3.0, "https://supabase.com/dashboard", "Revoke the key in the Supabase dashboard and create a new one."),
    // The services that AI-made projects use most.
    d("SEC-GEMINI", "Gemini API key", "critical", r"\b(AQ\.[A-Za-z0-9_\-]{40,120})", 3.5, "https://aistudio.google.com/apikey",
      "Delete the key in Google AI Studio and create a new one."),
    d("SEC-XAI", "xAI (Grok) API key", "critical", r"\b(xai-[0-9A-Za-z_]{70,90})\b", 3.0, "https://console.x.ai/",
      "Delete the key in the xAI console and create a new one."),
    d("SEC-PERPLEXITY", "Perplexity API key", "high", r"\b(pplx-[A-Za-z0-9]{40,60})\b", 3.0, "https://www.perplexity.ai/settings/api",
      "Delete the key in Perplexity's API settings and create a new one."),
    d("SEC-FIREWORKS", "Fireworks API key", "high", r"\b(fw_[A-Za-z0-9]{20,40})\b", 3.3, "https://fireworks.ai/account/api-keys",
      "Delete the key in Fireworks and create a new one."),
    d("SEC-CEREBRAS", "Cerebras API key", "high", r"\b(csk-[a-z0-9]{40,60})\b", 3.0, "https://cloud.cerebras.ai/",
      "Delete the key in the Cerebras console and create a new one."),
    d("SEC-NVIDIA", "NVIDIA API key", "high", r"\b(nvapi-[A-Za-z0-9_\-]{60,70})", 3.0, "https://build.nvidia.com/settings/api-keys",
      "Delete the key at build.nvidia.com and create a new one."),
    d("SEC-TAVILY", "Tavily API key", "high", r"\b(tvly-(?:dev-|prod-)?[A-Za-z0-9_\-]{28,60})", 3.0, "https://app.tavily.com/",
      "Delete the key in Tavily and create a new one."),
    d("SEC-FIRECRAWL", "Firecrawl API key", "high", r"\b(fc-[0-9a-f]{32})\b", 3.0, "https://www.firecrawl.dev/app/api-keys",
      "Delete the key in Firecrawl and create a new one."),
    d("SEC-ELEVENLABS", "ElevenLabs API key", "high", r"\b(sk_[0-9a-f]{48})\b", 3.0, "https://elevenlabs.io/app/settings/api-keys",
      "Delete the key in ElevenLabs and create a new one."),
    d("SEC-PINECONE", "Pinecone API key", "high", r"\b(pcsk_[A-Za-z0-9]{4,8}_[A-Za-z0-9]{50,70})\b", 3.0, "https://app.pinecone.io/",
      "Delete the key in the Pinecone console and create a new one."),
    d("SEC-LANGSMITH", "LangSmith API key", "high", r"\b(lsv2_(?:pt|sk)_[0-9a-f]{32}_[0-9a-f]{10})\b", 3.0, "https://smith.langchain.com/settings",
      "Delete the key in LangSmith and create a new one."),
    d("SEC-LANGFUSE", "Langfuse secret key", "high", r"\b(sk-lf-[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12})\b", 3.0, "https://cloud.langfuse.com/",
      "Delete the key pair in Langfuse's project settings and create a new one."),
    d("SEC-AI-KEY", "AI service key", "high", r"\b(sk-(?:[0-9a-f]{32}|[A-Za-z0-9]{40,64}))\b", 3.0, "",
      "This is the format that DeepSeek, Moonshot and other AI services use. Delete it where you created it and make a new one."),
    d("SEC-E2B", "E2B API key", "high", r"\b(e2b_[0-9a-f]{40})\b", 3.0, "https://e2b.dev/dashboard",
      "Delete the key in E2B and create a new one."),
    d("SEC-APIFY", "Apify token", "high", r"\b(apify_api_[A-Za-z0-9]{30,40})\b", 3.0, "https://console.apify.com/settings/integrations",
      "Delete the token in Apify and create a new one."),
    d("SEC-VERCEL", "Vercel token", "critical", r"\b(vc[pkiar]_[A-Za-z0-9_]{24,80})\b", 3.3, "https://vercel.com/account/settings/tokens",
      "Delete the token in Vercel and create a new one."),
    d("SEC-VERCEL-BLOB", "Vercel Blob token", "high", r"\b(vercel_blob_rw_[A-Za-z0-9]{10,24}_[A-Za-z0-9]{24,40})\b", 3.0, "https://vercel.com/dashboard/stores",
      "Replace the token in the store's settings in Vercel."),
    d("SEC-NETLIFY", "Netlify token", "critical", r"\b(nfp_[A-Za-z0-9_]{36,40})\b", 3.0, "https://app.netlify.com/user/applications#personal-access-tokens",
      "Delete the token in Netlify and create a new one."),
    d("SEC-NEON", "Neon API key", "critical", r"\b(napi_[a-z0-9]{50,70})\b", 3.0, "https://console.neon.tech/app/settings/api-keys",
      "Revoke the key in Neon and create a new one."),
    d("SEC-PLANETSCALE", "PlanetScale password or token", "critical", r"\b(pscale_(?:tkn|pw|oauth)_[A-Za-z0-9_.\-]{32,64})", 3.0, "https://app.planetscale.com/",
      "Delete it in PlanetScale and create a new one."),
    d("SEC-CLOUDFLARE", "Cloudflare token", "critical", r"\b(cf(?:ut|at|k)_[A-Za-z0-9]{40}[0-9a-f]{8})\b", 3.0, "https://dash.cloudflare.com/profile/api-tokens",
      "Roll or delete the token in Cloudflare."),
    d("SEC-NOTION", "Notion token", "high", r"\b(ntn_[0-9]{9,13}[A-Za-z0-9]{30,40}|secret_[A-Za-z0-9]{43})\b", 3.3, "https://www.notion.so/profile/integrations",
      "Refresh the secret in the Notion integration's settings."),
    d("SEC-LINEAR", "Linear API key", "high", r"\b(lin_(?:api|oauth)_[A-Za-z0-9]{32,64})\b", 3.0, "https://linear.app/settings/account/security",
      "Revoke the key in Linear and create a new one."),
    d("SEC-AIRTABLE", "Airtable token", "high", r"\b(pat[A-Za-z0-9]{14}\.[0-9a-f]{64})\b", 3.0, "https://airtable.com/create/tokens",
      "Delete the token in Airtable and create a new one."),
    d("SEC-FIGMA", "Figma token", "high", r"\b(fig[dp]_[A-Za-z0-9_\-]{38,54})", 3.0, "https://www.figma.com/settings",
      "Revoke the token in Figma's security settings and create a new one."),
    d("SEC-POSTMAN", "Postman API key", "high", r"\b(PMAK-[0-9a-f]{24}-[0-9a-f]{34})\b", 3.0, "https://go.postman.co/settings/me/api-keys",
      "Delete the key in Postman and create a new one."),
    d("SEC-SENTRY", "Sentry token", "high", r"\b(sntry[us]_[A-Za-z0-9+/=_]{60,500})", 3.0, "https://sentry.io/settings/account/api/auth-tokens/",
      "Revoke the token in Sentry and create a new one."),
    d("SEC-POSTHOG", "PostHog personal key", "high", r"\b(phx_[A-Za-z0-9_]{40,50})\b", 3.0, "https://app.posthog.com/settings/user-api-keys",
      "Delete the key in PostHog and create a new one."),
    d("SEC-BREVO", "Brevo API key", "high", r"\b(xkeysib-[0-9a-f]{64}-[A-Za-z0-9]{16})\b", 3.0, "https://app.brevo.com/settings/keys/api",
      "Delete the key in Brevo and create a new one."),
    d("SEC-GRAFANA", "Grafana token", "high", r"\b(glsa_[A-Za-z0-9]{32}_[0-9A-Fa-f]{8}|glc_[A-Za-z0-9+/=]{32,400})", 3.0, "https://grafana.com/orgs",
      "Delete the token in Grafana and create a new one."),
    d("SEC-DATABRICKS", "Databricks token", "critical", r"\b(dapi[0-9a-f]{32}(?:-\d)?)\b", 3.0, "https://docs.databricks.com/en/dev-tools/auth/pat.html",
      "Revoke the token in Databricks and create a new one."),
    d("SEC-DOCKER", "Docker Hub token", "critical", r"\b(dckr_(?:pat|oat)_[A-Za-z0-9_\-]{27,32})", 3.0, "https://app.docker.com/settings/personal-access-tokens",
      "Delete the token in Docker Hub, create a new one, and check no unexpected image was pushed."),
    d("SEC-MAPBOX", "Mapbox secret token", "high", r"\b(sk\.eyJ[A-Za-z0-9_\-]{40,200}\.[A-Za-z0-9_\-]{20,30})", 3.0, "https://console.mapbox.com/account/access-tokens/",
      "Delete the token in Mapbox and create a new one. Tokens that start with pk. may be public, this one may not."),
    d("SEC-SQUARE", "Square secret", "critical", r"\b((?:sandbox-)?sq0csp-[0-9A-Za-z_\-]{40,50}|sq0atp-[0-9A-Za-z_\-]{22})", 3.0, "https://developer.squareup.com/apps",
      "Replace the secret in the Square developer dashboard."),
    d("SEC-ATLASSIAN", "Atlassian token", "critical", r"\b(AT(?:ATT3xFfG|CTT3xFfG|BB)[A-Za-z0-9+/=_\-]{20,240})", 3.0, "https://id.atlassian.com/manage-profile/security/api-tokens",
      "Revoke the token in your Atlassian account and create a new one."),
    d("SEC-SLACK-APP", "Slack app token", "high", r"\b(xapp-\d-[A-Z0-9]+-\d+-[A-Za-z0-9]{20,})\b", 3.0, "https://api.slack.com/apps",
      "Revoke the token in the Slack app's settings and create a new one."),
    d("SEC-GOOGLE-TOKEN", "Google sign-in token", "high", r"\b(ya29\.[A-Za-z0-9_\-]{30,}|1//0[A-Za-z0-9_\-]{40,})", 3.0, "https://myaccount.google.com/connections",
      "Remove the app's access to your Google account, then connect it again."),
    d("SEC-VAULT", "Vault token", "critical", r"\b(hv[sb]\.[A-Za-z0-9_\-]{24,300})", 3.0, "",
      "Revoke the token in Vault and issue a new one."),
    d("SEC-FACEBOOK", "Facebook access token", "high", r"\b(EAA[A-Za-z0-9]{90,400})\b", 3.5, "https://developers.facebook.com/apps/",
      "Reset the token in the Meta developer dashboard."),
    d("SEC-AZURE", "Azure storage key", "critical", r"(?i)\bAccountKey=([A-Za-z0-9+/]{86}==)", 3.5, "https://portal.azure.com/",
      "Rotate the key under the storage account's Access keys."),
    d("SEC-NEWRELIC", "New Relic key", "high", r"\b(NRAK-[A-Z0-9]{27})\b", 3.0, "https://one.newrelic.com/api-keys",
      "Delete the key in New Relic and create a new one."),
    d("SEC-HEROKU", "Heroku token", "critical", r"\b(HRKU-AA[0-9A-Za-z_\-]{58})", 3.0, "https://dashboard.heroku.com/account/applications",
      "Revoke the token in Heroku and create a new one."),
    d("SEC-DOPPLER", "Doppler token", "critical", r"\b(dp\.(?:pt|st|ct|sa)\.[A-Za-z0-9_.\-]{40,60})", 3.0, "https://dashboard.doppler.com/",
      "Revoke the token in Doppler and create a new one."),
    d("SEC-URL-LOGIN", "Address with a password in it", "high", r#"(?i)\b((?:https?|ftps?|sftp|ssh|smtps?|ldaps?)://[^\s:/@'"`<>?#]{1,80}:[^\s@/'"`<>]{6,200}@[a-z0-9][^\s'"`<>/]*)"#, 0.0, "",
      "Change that password or token where it was issued, and give the address without it."),
    d("SEC-DB-URL", "Database URL with password", "critical", r#"(?i)\b((?:postgres(?:ql)?|mysql|mariadb|mongodb(?:\+srv)?|rediss?|amqps?|mssql)(?:\+\w+)?://[^\s:/@'"`<>]*:[^\s@/'"`<>]{3,}@[^\s'"`<>/]+)"#, 0.0, "",
      "Change the database user's password and limit which addresses can connect."),
    d("SEC-JWT", "Signed token (JWT)", "medium", r"\b(eyJ[A-Za-z0-9_\-]{10,}\.eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{20,})", 3.0, "", "If the token can still be used, sign the user out or change the signing secret so it stops working."),
];

const GENERIC_ID: &str = "SEC-GENERIC";
const ENV_ID: &str = "SEC-ENV-COMMITTED";

/// Where to go, and what to do there, for a rule id.
pub fn guidance(rule: &str) -> (&'static str, &'static str) {
    DETECTORS.iter().find(|x| x.id == rule).map(|x| (x.revoke_url, x.revoke)).unwrap_or(("", "Change this password or key where it was issued, then store the new one outside the code."))
}

const GENERIC: &str = r#"(?i)\b[\w-]*(?:api[_-]?key|secret|passw(?:or)?d|pwd|token|access[_-]?key)[\w-]*\b\\?["']?\s*(?::|=|=>)\s*\\?["']([^'"\s\\]{8,200})\\?["']"#;

const WORD: &str = r"api[_-]?key|secret|passw(?:or)?d|passphrase|pwd|token|access[_-]?key|private[_-]?key|auth[_-]?key|encryption[_-]?key|credential";
/// A word that says it is about a key, without being one.
const NOT_THE_KEY: &str = r"(?i)(?:file|path|url|uri|ttl|expir\w*|expires_?in|length|len|min|max|name|id|type|policy|enabled|count|limit|version|algo\w*|header|prefix|regex|pattern|field|hint|label|arn|ref|provider|store|issuer|endpoint|hash|salt|rotation|scope|audience|mode|rounds|host|user|command|kind|title|text|placeholder|message|msg|error|event|action|status|reason|button|description|tooltip|class|style|colou?r)$";

/// Text that must be present before a detector's pattern is worth running. Checking all of these
/// at once is far cheaper than any regex, and almost every line of code contains none of them.
const HINTS: &[(&str, &str)] = &[
    ("-----BEGIN", "SEC-PRIVKEY"), ("sk-ant-", "SEC-ANTHROPIC"), ("sk-or-", "SEC-OPENROUTER"), ("sk-proj-", "SEC-OPENAI"), ("sk-svcacct-", "SEC-OPENAI"),
    ("sk-admin-", "SEC-OPENAI"), ("T3BlbkFJ", "SEC-OPENAI"), ("gsk_", "SEC-GROQ"), ("hf_", "SEC-HUGGINGFACE"), ("r8_", "SEC-REPLICATE"), ("AKIA", "SEC-AWS"),
    ("ASIA", "SEC-AWS"), ("aws", "SEC-AWS-SECRET"), ("AWS", "SEC-AWS-SECRET"), ("Aws", "SEC-AWS-SECRET"), ("ghp_", "SEC-GITHUB"), ("gho_", "SEC-GITHUB"), ("ghu_", "SEC-GITHUB"), ("ghs_", "SEC-GITHUB"),
    ("ghr_", "SEC-GITHUB"), ("github_pat_", "SEC-GITHUB"), ("glpat-", "SEC-GITLAB"), ("npm_", "SEC-NPM"), ("pypi-AgE", "SEC-PYPI"), ("k_live_", "SEC-STRIPE"),
    ("whsec_", "SEC-STRIPE-WEBHOOK"), ("k_test_", "SEC-STRIPE-TEST"), ("rzp_live_", "SEC-RAZORPAY"), ("GOCSPX-", "SEC-GOOGLE-OAUTH"), ("AIza", "SEC-GOOGLE"),
    ("xox", "SEC-SLACK"), ("hooks.slack.com", "SEC-SLACK-WEBHOOK"), ("/api/webhooks/", "SEC-DISCORD-WEBHOOK"), (":AA", "SEC-TELEGRAM"), ("SG.", "SEC-SENDGRID"),
    ("re_", "SEC-RESEND"), ("key-", "SEC-MAILGUN"), ("SK", "SEC-TWILIO"), ("_v1_", "SEC-DIGITALOCEAN"), ("shp", "SEC-SHOPIFY"), ("sb_secret_", "SEC-SUPABASE"),
    ("sbp_", "SEC-SUPABASE"), ("eyJ", "SEC-JWT"),
    ("AQ.", "SEC-GEMINI"), ("xai-", "SEC-XAI"), ("pplx-", "SEC-PERPLEXITY"), ("fw_", "SEC-FIREWORKS"), ("csk-", "SEC-CEREBRAS"), ("nvapi-", "SEC-NVIDIA"), ("tvly-", "SEC-TAVILY"), ("fc-", "SEC-FIRECRAWL"), ("sk_", "SEC-ELEVENLABS"), ("pcsk_", "SEC-PINECONE"), ("lsv2_", "SEC-LANGSMITH"), ("sk-lf-", "SEC-LANGFUSE"), ("sk-", "SEC-AI-KEY"), ("e2b_", "SEC-E2B"), ("apify_api_", "SEC-APIFY"), ("vcp_", "SEC-VERCEL"), ("vck_", "SEC-VERCEL"), ("vci_", "SEC-VERCEL"), ("vca_", "SEC-VERCEL"), ("vcr_", "SEC-VERCEL"), ("vercel_blob_rw_", "SEC-VERCEL-BLOB"), ("nfp_", "SEC-NETLIFY"), ("napi_", "SEC-NEON"), ("pscale_", "SEC-PLANETSCALE"), ("cfut_", "SEC-CLOUDFLARE"), ("cfat_", "SEC-CLOUDFLARE"), ("cfk_", "SEC-CLOUDFLARE"), ("ntn_", "SEC-NOTION"), ("secret_", "SEC-NOTION"), ("lin_api_", "SEC-LINEAR"), ("lin_oauth_", "SEC-LINEAR"), ("pat", "SEC-AIRTABLE"), ("figd_", "SEC-FIGMA"), ("figp_", "SEC-FIGMA"), ("PMAK-", "SEC-POSTMAN"), ("sntryu_", "SEC-SENTRY"), ("sntrys_", "SEC-SENTRY"), ("phx_", "SEC-POSTHOG"), ("xkeysib-", "SEC-BREVO"), ("glsa_", "SEC-GRAFANA"), ("glc_", "SEC-GRAFANA"), ("dapi", "SEC-DATABRICKS"), ("dckr_", "SEC-DOCKER"), ("sk.eyJ", "SEC-MAPBOX"), ("sq0csp-", "SEC-SQUARE"), ("sq0atp-", "SEC-SQUARE"), ("ATATT3xFfG", "SEC-ATLASSIAN"), ("ATCTT3xFfG", "SEC-ATLASSIAN"), ("ATBB", "SEC-ATLASSIAN"), ("xapp-", "SEC-SLACK-APP"), ("ya29.", "SEC-GOOGLE-TOKEN"), ("1//0", "SEC-GOOGLE-TOKEN"), ("hvs.", "SEC-VAULT"), ("hvb.", "SEC-VAULT"), ("EAA", "SEC-FACEBOOK"), ("AccountKey=", "SEC-AZURE"), ("NRAK-", "SEC-NEWRELIC"), ("HRKU-AA", "SEC-HEROKU"), ("dp.pt.", "SEC-DOPPLER"), ("dp.st.", "SEC-DOPPLER"), ("dp.ct.", "SEC-DOPPLER"), ("dp.sa.", "SEC-DOPPLER"),
];

/// Text that stands where a value still has to go.
const STAND_IN: &str = r"(?i)example|AKIAIOSFODNN7|placeholder|dummy|x{4,}|your[A-Z]|\*{3}|\.{3}|your[_\-]|_here\b|<|>|\$\{|\{\{|process\.env|os\.environ|getenv";

struct Engine {
    hints: AhoCorasick,
    hint_to: Vec<usize>,
    words: AhoCorasick,
    db_url: usize,
    web_url: usize,
    discord: usize,
    each: Vec<Regex>,
    generic: Regex,
    env: Regex,
    placeholder: Regex,
    stand_in: Regex,
    loose: Regex,
    assigned: Regex,
    not_the_key: Regex,
    header: Regex,
    login: Regex,
    docker: Regex,
    some_key: Regex,
    open_key: Regex,
    address: Regex,
    fallback: Regex,
    compared: Regex,
    told: Regex,
    decoder: Regex,
}

fn index_of(id: &str) -> usize {
    DETECTORS.iter().position(|x| x.id == id).expect("known detector")
}

fn engine() -> &'static Engine {
    static E: OnceLock<Engine> = OnceLock::new();
    E.get_or_init(|| Engine {
        hints: AhoCorasick::new(HINTS.iter().map(|h| h.0)).unwrap(),
        hint_to: HINTS.iter().map(|h| index_of(h.1)).collect(),
        words: AhoCorasick::builder().ascii_case_insensitive(true).build(["key", "secret", "passw", "pwd", "token"]).unwrap(),
        db_url: index_of("SEC-DB-URL"),
        web_url: index_of("SEC-URL-LOGIN"),
        discord: index_of("SEC-DISCORD"),
        each: DETECTORS.iter().map(|x| Regex::new(x.pattern).expect(x.id)).collect(),
        generic: Regex::new(GENERIC).unwrap(),
        loose: Regex::new(&format!(r#"(?i)^\s*(?:-\s+|export\s+|set\s+|env\s+|arg\s+|\$env:)?["']?([\w.\-]*(?:{WORD})[\w.\-]*)["']?\s*[:=]\s*([^\s"'#,;{{}}\[\]<>|()$%`][^\s"',;{{}}\[\]<>()`]{{7,200}})\s*(?:[#;\\].*)?$"#)).unwrap(),
        assigned: Regex::new(r#"(?:^|[\s"'`(;])([A-Z][A-Z0-9_]*(?:KEY|SECRET|TOKEN|PASSWORD|PASSWD|PWD)[A-Z0-9_]*)=([A-Za-z0-9_\-.+/=!%&*@^~]{12,200})"#).unwrap(),
        not_the_key: Regex::new(NOT_THE_KEY).unwrap(),
        login: Regex::new(r#"(?i)(?:["'`]|-\s|:\s)(?:(bearer|token)|basic)\s+([A-Za-z0-9_\-.+/=~]{12,400})"#).unwrap(),
        docker: Regex::new(r#""auth"\s*:\s*"([A-Za-z0-9+/]{8,400}={0,2})""#).unwrap(),
        some_key: Regex::new(r#"\b([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*_KEY)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-+/=.]{16,200})"#).unwrap(),
        open_key: Regex::new(r"PUBLIC|PUBLISHABLE|PRIMARY|FOREIGN|ANON|SITE|CACHE|STORAGE|SORT|PARTITION|INDEX|QUERY|LOCAL|MAPS|FIREBASE|POSTHOG|VAPID").unwrap(),
        header: Regex::new(r#"(?i)\b(?:proxy-)?authorization\b[\\"'\]]*\s*[:=,]\s*[\\"'`]*\s*(?:bearer|basic|token|apikey|key)\s+([A-Za-z0-9_\-.+/=~]{16,400})"#).unwrap(),
        address: Regex::new(r#"(?i)[?&](?:appid|app_?key|api_?key|key|access_?token|auth_?token|token|client_?secret|secret|auth)=([A-Za-z0-9_\-.]{16,200})"#).unwrap(),
        fallback: Regex::new(&format!(r#"(?i)env(?:iron)?[\w.]*[.\[(]+["']?[\w]*(?:{WORD})[\w]*["']?\s*[\])]?\s*(?:\|\||\?\?|,|\bor\b)\s*["'`]([^"'`\s]{{8,200}})["'`]"#)).unwrap(),
        compared: Regex::new(&format!(r#"(?i)[\w.\-]*(?:{WORD})\w*["'\])]*\s*(?:===?|!==?|\.equals\()\s*["'`]([^"'`\s]{{6,200}})["'`]"#)).unwrap(),
        told: Regex::new(r#"(?i)\b(?:password|passcode|passphrase|secret|token|api[ _-]?key|pin)\b(?:\s+[\w']+){0,3}?\s*(?:\bis\b|=|:|->)\s*[`"'*]{0,3}([^\s`"'*<>]{8,200})"#).unwrap(),
        decoder: Regex::new(r#"(?i)\batob\(|base64|b64decode|from_base64"#).unwrap(),
        env: Regex::new(r#"^\s*(?:export\s+)?([A-Z0-9_]*(?:KEY|SECRET|PASSWORD|PASS|TOKEN|CREDENTIALS?)[A-Z0-9_]*)\s*=\s*["']?([^\s"'#]{4,400})"#).unwrap(),
        placeholder: Regex::new(&format!(r"{STAND_IN}|(?i)change.?(?:me|this|it)|(?i)^(?:test|none|null|true|false|undefined|password|secret|token)$")).unwrap(),
        stand_in: Regex::new(STAND_IN).unwrap(),
    })
}

fn entropy(s: &str) -> f64 {
    let mut counts: HashMap<char, f64> = HashMap::new();
    let mut n = 0.0;
    for c in s.chars() {
        *counts.entry(c).or_default() += 1.0;
        n += 1.0;
    }
    counts.values().map(|c| { let p = c / n; -p * p.log2() }).sum()
}

#[derive(Clone, Copy, PartialEq)]
enum Kind { Known(usize), Generic, Env }

struct Hit { kind: Kind, start: usize, end: usize, name: Option<String>, severity: &'static str }

/// Where a line comes from decides how a value may be written there.
#[derive(Clone, Copy, PartialEq)]
enum Place_ { Env, Settings, Text, Code }

fn place_of(rel: &str) -> Place_ {
    if is_real_env(rel) { return Place_::Env; }
    let n = basename(rel).to_lowercase();
    match extension(&n).as_str() {
        ".yml" | ".yaml" | ".toml" | ".ini" | ".properties" | ".conf" | ".cfg" | ".cnf" | ".config" | ".sh" | ".bash" | ".zsh" | ".ps1" | ".bat" | ".cmd" | ".tfvars" | ".env" => Place_::Settings,
        ".md" | ".mdx" | ".mdc" | ".txt" | ".rst" | ".log" => Place_::Text,
        _ if n.contains("dockerfile") || n.starts_with(".env") || [".npmrc", ".netrc", ".pypirc", "credentials", ".cursorrules", ".windsurfrules", ".bash_history", ".zsh_history", "procfile", "makefile"].contains(&n.as_str()) => Place_::Settings,
        _ => Place_::Code,
    }
}

fn jwt_severity(token: &str) -> Option<&'static str> {
    // Supabase's "anon" JWT is published on purpose; its "service_role" JWT bypasses every rule.
    let payload = b64url(token.split('.').nth(1)?)?;
    // The keys every local copy of Supabase starts with.
    if payload.contains("supabase-demo") { return Some("low"); }
    if payload.contains("\"service_role\"") { return Some("critical"); }
    if payload.contains("\"anon\"") && payload.contains("\"role\"") { return None; }
    Some("medium")
}

fn b64url(s: &str) -> Option<String> {
    let (mut out, mut acc, mut bits) = (Vec::new(), 0u32, 0);
    for b in s.bytes() {
        let v = match b { b'A'..=b'Z' => b - b'A', b'a'..=b'z' => b - b'a' + 26, b'0'..=b'9' => b - b'0' + 52, b'-' | b'+' => 62, b'_' | b'/' => 63, _ => return None };
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 { bits -= 8; out.push((acc >> bits) as u8); acc &= (1 << bits) - 1; }
    }
    Some(String::from_utf8_lossy(&out).into_owned())
}

/// The password part of scheme://user:password@host.
fn url_password(url: &str) -> Option<(usize, usize)> {
    let auth = url.find("://")? + 3;
    let at = auth + url[auth..].find('@')?;
    let colon = auth + url[auth..at].find(':')? + 1;
    Some((colon, at))
}

fn overlaps(out: &[Hit], s: usize, t: usize) -> bool { out.iter().any(|h| s < h.end && h.start < t) }

/// Keys in the format of a known service.
fn known(line: &str) -> Vec<Hit> {
    let e = engine();
    let mut out: Vec<Hit> = Vec::new();
    let mut run = [false; DETECTORS.len()];
    for m in e.hints.find_overlapping_iter(line) { run[e.hint_to[m.pattern().as_usize()]] = true; }
    run[e.db_url] = line.contains("://") && line.contains('@');
    run[e.web_url] = run[e.db_url];
    // Discord tokens have no prefix, only a shape: three dotted parts, 59 characters or more.
    run[e.discord] = line.len() >= 58 && line.contains('.') && line.bytes().any(|b| matches!(b, b'M' | b'N' | b'O'));
    for i in (0..DETECTORS.len()).filter(|i| run[*i]) {
        let det = &DETECTORS[i];
        for caps in e.each[i].captures_iter(line) {
            let m = match caps.get(1) { Some(m) => m, None => continue };
            let v = m.as_str();
            let mut severity = det.severity;
            if det.entropy > 0.0 && entropy(v) < det.entropy { continue; }
            if det.id == "SEC-DB-URL" || det.id == "SEC-URL-LOGIN" {
                let pw = url_password(v).map(|(a, b)| &v[a..b]).unwrap_or("");
                let host = v.rsplit('@').next().unwrap_or("");
                if e.placeholder.is_match(pw) || pw.starts_with('$') || pw.starts_with('%') || pw.starts_with('{') || (det.id == "SEC-URL-LOGIN" && !a_real_login(v, pw)) { continue; }
                if not_a_value(pw) { continue; }
                // A name without a dot is this computer, or a neighbour inside Docker.
                let host = host.split([':', '/', '?']).next().unwrap_or("");
                if !host.contains('.') || ["127.0.0.1", "0.0.0.0"].contains(&host) || ["example.com", "example.org", "example.net"].iter().any(|d| host.ends_with(d)) { severity = "low"; }
            } else if det.id == "SEC-JWT" {
                match jwt_severity(v) { Some(s) => severity = s, None => continue }
            } else if det.id == "SEC-PRIVKEY" {
                if only_mentions_a_key(line) { continue; }
            } else if e.placeholder.is_match(v) {
                continue;
            }
            if !overlaps(&out, m.start(), m.end()) {
                out.push(Hit { kind: Kind::Known(i), start: m.start(), end: m.end(), name: None, severity });
            }
        }
    }
    out
}

fn hits(line: &str, place: Place_) -> Vec<Hit> {
    let e = engine();
    let mut out = known(line);
    if place == Place_::Env {
        if let Some(c) = e.env.captures(line) {
            let m = c.get(2).unwrap();
            if !e.placeholder.is_match(m.as_str()) && !public_by_design(&c[1], m.as_str()) && !m.as_str().starts_with('$') && !overlaps(&out, m.start(), m.end()) {
                out.push(Hit { kind: Kind::Env, start: m.start(), end: m.end(), name: Some(c[1].to_string()), severity: "high" });
            }
        }
        return out;
    }
    let about_a_key = e.words.is_match(line);
    if about_a_key && line.contains(['"', '\'', '`']) {
        for c in e.generic.captures_iter(line) {
            let m = c.get(1).unwrap();
            let name = c.get(0).map(|w| w.as_str().split([':', '=']).next().unwrap_or("").trim_matches(|x: char| !x.is_ascii_alphanumeric())).unwrap_or("");
            if !public_by_design(name, m.as_str()) && !a_plain_word(name, m.as_str()) && entropy(m.as_str()) >= 3.0 && !e.placeholder.is_match(m.as_str()) && !not_a_value(m.as_str()) && !overlaps(&out, m.start(), m.end()) {
                out.push(Hit { kind: Kind::Generic, start: m.start(), end: m.end(), name: None, severity: "high" });
            }
        }
    }
    // Places where a value has no quotes around it, or no name next to it. Each asks for a value that looks made by a machine.
    let mut add = |m: regex::Match, name: &str, least: f64| {
        let v = m.as_str().trim_end_matches(['.', ',', ';', '\\']);
        let mixed = v.bytes().any(|b| b.is_ascii_digit() || (least < 3.0 && b"!$%&*#@^".contains(&b))) && v.bytes().any(|b| b.is_ascii_alphabetic());
        if mixed && !public_by_design("", v) && entropy(v) >= least && !e.placeholder.is_match(v) && !not_a_value(v) && !dated(v) && !overlaps(&out, m.start(), m.start() + v.len()) {
            out.push(Hit { kind: Kind::Generic, start: m.start(), end: m.start() + v.len(), name: Some(name.to_string()), severity: "high" });
        }
    };
    if about_a_key {
        if place == Place_::Settings { if let Some(c) = e.loose.captures(line) { if !e.not_the_key.is_match(&c[1]) && !a_hash(&c[1], &c[2]) { add(c.get(2).unwrap(), "Password, key or token", 2.9); } } }
        // `TOKEN=... node deploy.js` in a guide, a script or the list of commands an AI tool may run.
        if place != Place_::Settings && line.contains('=') { for c in e.assigned.captures_iter(line) { if !e.not_the_key.is_match(&c[1]) { add(c.get(2).unwrap(), "Password, key or token", 3.3); } } }
        if line.contains("env") { for c in e.fallback.captures_iter(line) { add(c.get(1).unwrap(), "Key in the code, as a fallback", 3.0); } }
        if (line.contains("==") || line.contains("equals(")) && !line.trim_start().starts_with(['/', '#', '*']) { for c in e.compared.captures_iter(line) { add(c.get(1).unwrap(), "Password in the code, in a check", 2.8); } }
        if place == Place_::Text { for c in e.told.captures_iter(line) { if a_hash(&c[0], &c[1]) { continue; } add(c.get(1).unwrap(), "Password, key or token in a text", 3.0); } }
    }
    if line.contains("uthorization") || line.contains("UTHORIZATION") { for c in e.header.captures_iter(line) { add(c.get(1).unwrap(), "Login written in a request", 3.3); } }
    if line.contains("earer ") || line.contains("asic ") {
        for c in e.login.captures_iter(line) {
            let m = c.get(2).unwrap();
            if c.get(1).is_some() || opens_to_a_login(m.as_str()) { add(m, "Login written in a request", if c.get(1).is_some() { 3.3 } else { 2.5 }); }
        }
    }
    if line.contains("\"auth\"") { for c in e.docker.captures_iter(line) { if opens_to_a_login(&c[1]) { add(c.get(1).unwrap(), "Login for a Docker registry", 2.5); } } }
    if line.contains("_KEY") { for c in e.some_key.captures_iter(line) { if !e.open_key.is_match(&c[1]) { add(c.get(2).unwrap(), "Password, key or token", 3.5); } } }
    if line.contains('=') && line.contains(['?', '&']) { for c in e.address.captures_iter(line) { add(c.get(1).unwrap(), "Key in a web address", 3.0); } }
    out
}

/// The word for "password" on a page in another language.
fn translated(rel: &str, v: &str) -> bool {
    let words = v.chars().all(|c| c.is_alphabetic() || matches!(c, '-' | '\'' | '.' | '!' | '?' | ':'));
    let path = rel.to_lowercase();
    words && (["locale", "i18n", "l10n", "/lang", "translation", "messages"].iter().any(|w| path.contains(w)) || (v.starts_with(char::is_uppercase) && ["passwort", "kennwort", "contraseña", "contrasena", "senha", "wachtwoord", "hasło", "lösenord", "adgangskode", "passord", "salasana", "heslo", "jelszó", "parola", "şifre", "пароль", "geheimnis"].contains(&v.to_lowercase().trim_end_matches([':', '.', '!', '?']))))
}

/// How many lines of a key or certificate are still to come after this one.
fn in_block(left: u32, line: &str) -> u32 {
    if line.contains("-----END") { 0 } else if line.contains("-----BEGIN ") { 130 } else { left.saturating_sub(1) }
}

/// What to call a value that has no format of its own: by the name it is given to.
fn called(name: &str, v: &str) -> String {
    let n = name.to_ascii_lowercase();
    if crate::guess::easy(v) { return "Password that is easy to guess".into(); }
    [("pass", "Password"), ("pwd", "Password"), ("token", "Token"), ("secret", "Secret"), ("key", "Key")].iter().find(|w| n.contains(w.0)).map_or("Password, key or token", |w| w.1).into()
}

/// Every credential on this line. Our model rates the ones without the format of a known service, and adds those that no
/// rule describes. With each goes whether it is most likely a test value. In a `block` such as a certificate or a private
/// key, the lines are parts of one thing that is already known.
fn judged(line: &str, rel: &str, place: Place_, block: bool) -> Vec<(Hit, bool)> {
    use crate::guess::{MAYBE, SURE, UNLIKELY};
    let found = hits(line, place);
    let all = crate::guess::judge(line, rel);
    let rate = |s: usize, e: usize| all.iter().filter(|(p, _)| p.start < e && s < p.end).map(|p| p.1).reduce(f32::max).unwrap_or_else(|| crate::guess::about_this(line, rel, s, e));
    let mut out: Vec<(Hit, bool)> = found.into_iter().map(|mut h| {
        let v = &line[h.start..h.end];
        let fake = match h.rule() {
            GENERIC_ID => {
                let p = rate(h.start, h.end);
                h.severity = if p >= SURE { h.severity } else if p >= UNLIKELY { "medium" } else { "low" };
                p < UNLIKELY || says_it_is_fake(v)
            }
            "SEC-DB-URL" | "SEC-URL-LOGIN" => { let (a, b) = url_password(v).unwrap_or((0, v.len())); rate(h.start + a, h.start + b) < UNLIKELY }
            _ => false,
        };
        (h, fake)
    }).collect();
    // A commit message is full of ids that only look like keys.
    let block = block || rel == "(commit message)";
    for (p, chance) in all.iter().filter(|p| p.1 >= MAYBE && !block) {
        let (name, v) = (&line[p.name.0..p.name.1], &line[p.start..p.end]);
        if out.iter().any(|h| p.start < h.0.end && h.0.start < p.end) || public_by_design(name, v) { continue; }
        let low = v.to_ascii_lowercase();
        // `password: "password"` is a password, if a bad one. Other such words, and text that stands in for a value, are none.
        if low != "password" && (not_a_value(v) || engine().stand_in.is_match(v) || matches!(low.as_str(), "none" | "null" | "true" | "false" | "undefined")) { continue; }
        // `[password]="passwordStrength"` in a page names a piece of the page; `seed = 0x7a6f` only starts a dice roll.
        let piece = p.name.0 > 0 && matches!(line.as_bytes()[p.name.0 - 1], b'[' | b':' | b'(') && matches!(extension(rel).as_str(), ".html" | ".vue" | ".svelte") && v.bytes().all(|b| b.is_ascii_alphabetic() || b == b'.');
        if piece || translated(rel, v) || (v.starts_with("0x") && v.len() < 20) || (name.to_ascii_lowercase().ends_with("seed") && v.bytes().all(|b| b.is_ascii_digit())) { continue; }
        // The one that came with it. Anyone would try that first, but there is no key to replace.
        let left = ["changeme", "changeit", "changethis"].iter().any(|w| low.bytes().filter(u8::is_ascii_alphabetic).map(char::from).collect::<String>().contains(w));
        let words = a_plain_word(name, v);
        if (left || words) && (*chance < SURE || sample_path(rel) || basename(rel).contains("example") || basename(rel).contains("sample")) { continue; }
        let weak = left || words || crate::guess::easy(v);
        out.push((Hit { kind: Kind::Generic, start: p.start, end: p.end, name: Some(called(name, v)), severity: if *chance >= SURE && !weak { "high" } else { "medium" } }, left || says_it_is_fake(v)));
    }
    out
}

/// `dXNlcjpwYXNz` is "user:pass" in base64, which every request with a simple login carries.
fn opens_to_a_login(v: &str) -> bool {
    crate::hidden::from_base64(v.as_bytes()).is_some_and(|t| t.split_once(':').is_some_and(|(user, pw)| !user.contains(' ') && pw.len() >= 6 && !engine().placeholder.is_match(pw) && !matches!(pw, "password" | "secret" | "passwd" | "pass123" | "password1")))
}

/// A password that was already turned into a fingerprint.
fn a_hash(name: &str, v: &str) -> bool { matches!(v.len(), 32 | 40 | 64 | 128) && v.bytes().all(|b| b.is_ascii_hexdigit()) && name.to_ascii_lowercase().contains("pass") }

/// Guides and tests are full of `https://user:pass@example.com`.
fn a_real_login(url: &str, pw: &str) -> bool {
    static ESCAPE: OnceLock<Regex> = OnceLock::new();
    let host = url.rsplit('@').next().unwrap_or("").split([':', '/', '?']).next().unwrap_or("").to_lowercase();
    let plain = ESCAPE.get_or_init(|| Regex::new(r"%[0-9A-Fa-f]{2}").unwrap()).replace_all(pw, "");
    !(["example.com", "example.org", "example.net", "localhost", "127.0.0.1"].contains(&host.trim_start_matches("www.")) || !host.contains('.') || host.ends_with(".test") || host.ends_with(".example"))
        && entropy(&plain) >= 2.8 && plain.bytes().any(|b| b.is_ascii_digit())
}

/// `v1.2.3-2024`, `2024-11-20`, `10.0.0.1:8080`, `3.5s-per-1000`: digits and letters, but a version, a date or an address.
fn dated(v: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)^(?:v?\d+(?:\.\d+)+[\w.+\-]{0,12}|\d{4}-\d\d-\d\d.*|[\d.]+:\d+|[\w\-]+(?:\.[a-z][\w\-]*){1,6}|[\w.\-]+/[\w./\-]+|[a-z]+(?:[-_][a-z0-9]{1,12})*)$").unwrap()).is_match(v)
}

/// `text.replace("-----BEGIN PRIVATE KEY-----", "")` handles keys; it doesn't contain one.
pub fn only_mentions_a_key(line: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let r = R.get_or_init(|| Regex::new(r#"PRIVATE KEY(?: BLOCK)?-{0,5}["'`]\s*(?:[,);\]:]|$)|PRIVATE KEY(?: BLOCK)?-{0,5}["'`]\s*(?:in|not|===?|!==?|and|or|&&|\|\|)\b"#).unwrap());
    r.is_match(line)
}

/// Text that sits where a password would, but can't be one: a shell variable, a file path to a secret,
/// or a validation rule such as `required|min:8`.
pub fn not_a_value(v: &str) -> bool {
    let starts = |p: &[&str]| p.iter().any(|x| v.starts_with(x));
    starts(&["$", "%(", "%{", "{{", "env(", "ENV[", "pm_card_", "/run/secrets", "/etc/", "/var/", "./", "../", "http://", "https://", "vault:", "ssm:", "arn:", "secrets.", "data:"])
        || (v.contains(['_', '-']) && v.chars().all(|c| c.is_ascii_uppercase() || c == '_' || c == '-')) // the name of a setting or header
        || (v.starts_with('/') && v.bytes().all(|b| b.is_ascii_lowercase() || b == b'/' || b == b'-')) // the address of a page
        || v.chars().any(|c| !c.is_ascii() && c.is_alphabetic()) // words on a page in another language
        || (v.contains('|') && ["required", "min:", "max:", "confirmed", "nullable", "string"].iter().any(|w| v.contains(w)))
        || matches!(v.to_ascii_lowercase().trim_end_matches(['.', '!', ':']), "updated" | "secrets" | "tokens" | "passwords" | "credentials" | "invalid" | "incorrect" | "required" | "missing" | "password" | "username" | "changed" | "success" | "failed" | "string" | "notsupplied" | "not-supplied" | "new-password" | "current-password" | "one-time-code")
}

/// Keys that are made to be seen: every visitor's browser gets them, and the service expects that.
pub fn public_by_design(name: &str, v: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    ["pk_live_", "pk_test_", "sb_publishable_", "phc_", "$2a$", "$2b$", "$2y$", "$argon2"].iter().any(|p| v.starts_with(p)) // the last four are hashes
        || R.get_or_init(|| Regex::new(r"(?i)(?:ANON|PUBLISHABLE|PUBLIC|SITE)_?KEY|FIREBASE_(?:API_)?KEY|(?:VAPID|RECAPTCHA|TURNSTILE)_(?:PUBLIC|SITE)").unwrap()).is_match(name)
}

/// `token: "comment.doc"` in an editor theme, `'x-token': 'default'` in a benchmark, `TOKEN_KEY = 'token-key'`: words
/// about a key. A password can well be a word, so most of this is for tokens alone.
pub fn a_plain_word(name: &str, v: &str) -> bool {
    static LONGER: OnceLock<Regex> = OnceLock::new();
    let name = name.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    let n = name.to_ascii_lowercase();
    let letters = v.bytes().all(|b| b.is_ascii_alphabetic() || b"-_.: ".contains(&b));
    // `tokenType = 'Bearer'`, `passwordField: 'new-password'`: about a key, and only a word.
    if letters && engine().not_the_key.is_match(&n) { return true; }
    // `tokenizer`, `secretary`: the word goes on.
    let longer = LONGER.get_or_init(|| Regex::new(r"(?:[Tt]oken|[Ss]ecret)(?:iz|is[ei]|router|harbor|ar[iy]|omics|ly)[a-z]*").unwrap());
    if longer.is_match(name) && !engine().words.is_match(&*longer.replace_all(name, "")) { return true; }
    // `MAX_TOKENS = "maxTokens"`: the value only repeats the name.
    let squash = |s: &str| s.bytes().filter(u8::is_ascii_alphanumeric).map(|b| b.to_ascii_lowercase() as char).collect::<String>();
    let (a, b) = (squash(name), squash(v));
    // A secret that only repeats its name is a bad secret, but it is one.
    if letters && b.len() >= 6 && !a.is_empty() && !a.contains("secret") && (a.contains(&b) || (b.contains(&a) && !a.contains("passw"))) { return true; }
    n.ends_with("token") && !["secret", "passw", "pwd", "key"].iter().any(|w| n.contains(w)) && letters && v.len() < 48 && {
        let words: Vec<String> = v.split(['.', '-', '_', ':', ' ']).flat_map(|w| { let mut cut = vec![0]; cut.extend(w.bytes().enumerate().skip(1).filter(|(i, b)| b.is_ascii_uppercase() && w.as_bytes()[i - 1].is_ascii_lowercase()).map(|(i, _)| i)); cut.push(w.len()); cut.windows(2).map(|c| w[c[0]..c[1]].to_string()).collect::<Vec<_>>() }).collect();
        // Random letters fall apart into bits of one or two.
        words.iter().all(|w| (1..=16).contains(&w.len()) && w.bytes().skip(1).all(|b| b.is_ascii_lowercase())) && words.iter().any(|w| w.len() >= 3) && v.len() >= words.len() * 3
    }
}

/// Are these the settings of a Firebase web or phone app?
pub fn firebase(text: &str) -> bool { ["authDomain", "firebaseapp.com", "\"project_info\""].iter().any(|w| text.contains(w)) }

/// `test-only-password`, `fake-key`: the value itself says that it isn't real.
fn says_it_is_fake(v: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    R.get_or_init(|| Regex::new(r"(?i)(?:^|[^a-z])(?:test(?:ing)?|fake|mock|dummy|invalid|wrong|incorrect|synthetic|hard-?coded|missing|sample|stub|fixture|local|prueba|troca|troque|ejemplo|exemplo|exemple|beispiel|validation|insecure|replace|default|demo)(?:[^a-z]|$)").unwrap()).is_match(v)
}

/// What follows the first line of a private key, if the key is really there. Code that reads, checks or looks for
/// keys has that first line too.
pub fn key_follows(after: &str) -> bool {
    static R: OnceLock<Regex> = OnceLock::new();
    let end = (0..=after.len().min(900)).rev().find(|i| after.is_char_boundary(*i)).unwrap_or(0);
    let after = &after[..end];
    R.get_or_init(|| Regex::new(r"[A-Za-z0-9+/]{40}").unwrap()).find(after.split("-----END").next().unwrap_or("")).is_some_and(|m| entropy(m.as_str()) > 3.2)
}

fn preview(v: &str) -> String {
    if v.starts_with("-----BEGIN") { return "-----BEGIN … PRIVATE KEY-----".into(); }
    if let (true, Some((a, _))) = (v.contains("://"), url_password(v)) {
        let host = v.rsplit('@').next().unwrap_or("");
        return format!("{}****@{host}", &v[..a]);
    }
    if v.starts_with("https://") { return format!("{}/****", v.split('/').take(4).collect::<Vec<_>>().join("/")); }
    let n = v.chars().count();
    let keep = if n >= 20 { 6 } else if n > 8 { 3 } else { 0 };
    format!("{}****", v.chars().take(keep).collect::<String>())
}

/// Replace every credential in a piece of text with its masked form.
pub fn redact(text: &str) -> String {
    text.split('\n').map(|line| {
        let mut hs = hits(line, Place_::Text);
        // `NAME=value` is how keys get pasted into a chat, so treat it as a credential here too.
        for h in hits(line, Place_::Env) {
            if !hs.iter().any(|x| h.start < x.end && x.start < h.end) { hs.push(h); }
        }
        for (p, chance) in crate::guess::judge(line, "") { if chance >= crate::guess::SURE && !line[p.start..p.end].contains("****") && !overlaps(&hs, p.start, p.end) { hs.push(Hit { kind: Kind::Generic, start: p.start, end: p.end, name: None, severity: "high" }); } }
        let mut marks: Vec<(usize, usize, String)> = hs.iter().map(|h| (h.start, h.end, preview(&line[h.start..h.end]))).collect();
        // A key in base64 or spelled out as numbers is still a key.
        for p in crate::hidden::on_line(line) {
            if !known(&p.text).is_empty() && !marks.iter().any(|m| p.start < m.1 && m.0 < p.end) { marks.push((p.start, p.end, "(hidden key)".into())); }
        }
        marks.sort_by_key(|m| std::cmp::Reverse(m.0));
        let mut s = line.to_string();
        for (a, b, to) in marks { s.replace_range(a..b, &to); }
        s
    }).collect::<Vec<_>>().join("\n")
}

#[derive(Clone, Serialize, serde::Deserialize)]
pub struct Place {
    pub file: String,
    pub line: usize,
    pub commit: String,
    pub date: String,
    /// The branch it is on, if that isn't the one people see first.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub branch: String,
}

#[derive(Clone, Serialize)]
pub struct Leak {
    /// "key" for anything that opens a door, "data" for information about people, "public" for a key that visitors are meant to have.
    pub kind: &'static str,
    /// How it was hidden, if it was.
    #[serde(skip_serializing_if = "str::is_empty")]
    pub hidden: &'static str,
    pub rule: String,
    pub name: String,
    pub severity: String,
    pub preview: String,
    /// One-way fingerprint of the value: identifies a leak without revealing it.
    pub fingerprint: String,
    /// True if it is in today's files; false if it only survives in git history.
    pub in_files: bool,
    /// Every place it was found lives in tests, docs or examples.
    pub sample_only: bool,
    /// Our own model thinks every copy of it is a test value or placeholder.
    pub likely_fake: bool,
    pub places: Vec<Place>,
    pub place_count: usize,
    pub revoke_url: String,
    pub revoke: String,
}

/// Leaks that were written down earlier, to go on from. There are a few hundred at most, so their words may stay in memory.
pub fn reread(v: &serde_json::Value) -> Vec<Leak> {
    let word = |l: &serde_json::Value, k: &str| l[k].as_str().unwrap_or("").to_string();
    v.as_array().into_iter().flatten().map(|l| Leak {
        kind: word(l, "kind").leak(), hidden: word(l, "hidden").leak(), rule: word(l, "rule"), name: word(l, "name"), severity: word(l, "severity"), preview: word(l, "preview"), fingerprint: word(l, "fingerprint"),
        in_files: l["in_files"] == true, sample_only: l["sample_only"] == true, likely_fake: l["likely_fake"] == true, places: serde_json::from_value(l["places"].clone()).unwrap_or_default(),
        place_count: l["place_count"].as_u64().unwrap_or(0) as usize, revoke_url: word(l, "revoke_url"), revoke: word(l, "revoke"),
    }).collect()
}

#[derive(Clone, Default)]
pub struct Leaks { map: HashMap<String, Leak>, order: Vec<String>, others: HashMap<String, String>, unpacked: usize, /** Lines still to come of a key or certificate that is being read. */ block: u32 }

const MAX_PLACES: usize = 5;
const MAX_LEAKS: usize = 300;

pub fn sample_path(rel: &str) -> bool {
    let l = rel.to_lowercase();
    l.split('/').any(|p| ["test", "tests", "__tests__", "spec", "specs", "fixtures", "fixture", "testdata", "examples", "example", "samples", "docs", "docs_src", "mocks", "__mocks__", "testes", "pruebas", "testing"].contains(&p) || p.starts_with("e2e"))
        || rel.split('/').rev().skip(1).any(|p| p.ends_with("Tests") || p.ends_with("Test")) // `MyAppTests`, the way Xcode names them
        || l.contains(".test.") || l.contains(".spec.") || l.contains("_test.") || basename(&l).starts_with("test_") || l.ends_with(".md")
}

pub fn is_real_env(rel: &str) -> bool {
    let n = basename(rel).to_lowercase();
    (n == ".env" || n.starts_with(".env.") || n.ends_with(".env")) && !["example", "sample", "template", "dist", "defaults"].iter().any(|w| n.contains(w))
}

fn fingerprint(s: &str) -> String { Sha256::digest(s.as_bytes()).iter().take(8).map(|b| format!("{b:02x}")).collect() }

impl Hit { fn rule(&self) -> &'static str { match self.kind { Kind::Known(i) => DETECTORS[i].id, Kind::Generic => GENERIC_ID, Kind::Env => ENV_ID } } }

impl Leaks {
    fn line(&mut self, rel: &str, lineno: usize, line: &str, commit: Option<(&str, &str)>) {
        if line.contains("helperbot-ignore") { return; }
        self.block = in_block(self.block, line);
        let place = place_of(rel);
        for chunk in chunks(line) {
            for (h, fake) in judged(chunk, rel, place, self.block > 0) {
                // A private key goes on over the next lines; `across` looks at those.
                if h.rule() == "SEC-PRIVKEY" && !key_follows(&chunk[h.end..]) { continue; }
                let (start, end) = (h.start, h.end);
                self.add(rel, lineno, &chunk[start..end], h, fake, "", commit);
            }
            self.hidden(rel, lineno, chunk, commit);
        }
    }

    fn hidden(&mut self, rel: &str, lineno: usize, line: &str, commit: Option<(&str, &str)>) {
        for p in crate::hidden::on_line(line) {
            let found = known(&p.text);
            // A password has no format of its own; the name next to it and the decoding have to say what it is.
            if found.is_empty() && p.how == crate::hidden::BASE64 && engine().decoder.is_match(line) && engine().words.is_match(line) { self.named(rel, lineno, line, &p.text, p.how, commit); }
            for h in found { let v = p.text[h.start..h.end].to_string(); self.add(rel, lineno, &v, h, false, p.how, commit); }
        }
    }

    /// A value that came out of hiding, judged as if it stood there in the open.
    fn named(&mut self, rel: &str, lineno: usize, name: &str, value: &str, how: &'static str, commit: Option<(&str, &str)>) {
        let value = value.trim();
        if value.len() < 8 || value.contains([' ', '"', '\n', '\t']) { return; }
        let open = format!("{}password = \"{value}\"", if name.len() < 80 && name.chars().all(|c| c.is_ascii_alphanumeric() || "_-.".contains(c)) { format!("{name}_") } else { String::new() });
        for h in hits(&open, Place_::Code) {
            let fake = crate::guess::about_this(&open, rel, h.start, h.end) < crate::guess::UNLIKELY;
            self.add(rel, lineno, value, h, fake, how, commit);
        }
    }

    /// A whole file: its lines, and what only shows when lines are read together.
    fn file(&mut self, rel: &str, text: &str, commit: Option<(&str, &str)>) {
        self.block = 0;
        for (i, line) in text.lines().enumerate() { self.line(rel, i + 1, line, commit); }
        self.across(rel, text, 0, commit);
        // What counts inside a zip is the name of the file in there.
        if crate::people::worth_it(rel.rsplit(": ").next().unwrap_or(rel)) {
            let mut p = crate::people::People::default();
            for (i, l) in text.lines().enumerate() { for c in chunks(l) { p.line(i + 1, c); } }
            self.people(rel, &p, commit);
        }
    }

    /// A file too large to hold in memory, such as a copy of a database: a few megabytes at a time, cut between two lines.
    fn large(&mut self, rel: &str, at: &Path) -> std::io::Result<()> {
        use std::io::Read;
        const PIECE: usize = 4 << 20;
        // A key that stands across a cut in one endless line is found because the next piece starts a little earlier.
        const AGAIN: usize = 4096;
        let mut from = std::fs::File::open(at)?;
        let (mut piece, mut before, mut people) = (Vec::with_capacity(PIECE + AGAIN), 0, crate::people::People::default());
        let who = crate::people::worth_it(rel);
        self.block = 0;
        loop {
            let held = piece.len();
            let n = (&mut from).take((PIECE + AGAIN).saturating_sub(held) as u64).read_to_end(&mut piece)?;
            if before == 0 && held == 0 && as_text(&piece).is_none() { return Ok(()); }
            let end = if n == 0 { piece.len() } else { piece.iter().rposition(|b| *b == b'\n').map_or(piece.len(), |i| i + 1) };
            let whole = end < piece.len() || piece.ends_with(b"\n");
            let text = String::from_utf8_lossy(&piece[..end]).into_owned();
            for (i, line) in text.lines().enumerate() {
                self.line(rel, before + i + 1, line, None);
                if who { for c in chunks(line) { people.line(before + i + 1, c); } }
            }
            self.across(rel, &text, before, None);
            if n == 0 { break; }
            before += text.matches('\n').count();
            piece.drain(..if whole { end } else { end.saturating_sub(AGAIN) });
        }
        if who { self.people(rel, &people, None); }
        Ok(())
    }

    /// Keys that only show when lines are read together. `before` is how many lines stand above `text`.
    fn across(&mut self, rel: &str, text: &str, before: usize, commit: Option<(&str, &str)>) {
        if text.contains("helperbot-ignore") { return; }
        // Plain data has no code that could put pieces together.
        let code = !matches!(extension(rel).as_str(), ".json" | ".csv" | ".tsv" | ".sql" | ".xml" | ".md" | ".txt" | ".log" | ".yml" | ".yaml" | ".toml");
        for j in if code { crate::hidden::pieces(text) } else { vec![] } {
            for h in known(&j.text) {
                // In one piece it was already found.
                let key = h.rule() == "SEC-PRIVKEY";
                if key && !key_follows(&j.text[h.end..]) || !key && !j.seams.iter().any(|s| h.start < *s && *s < h.end) { continue; }
                let v = j.text[h.start..h.end].to_string();
                self.add(rel, before + j.line, &v, h, false, crate::hidden::PIECES, commit);
            }
        }
        if text.contains("-----BEGIN") {
            let mut at = 0;
            for (i, line) in text.split_inclusive('\n').enumerate() {
                if line.contains("-----BEGIN") { for h in known(line) { if h.rule() == "SEC-PRIVKEY" && key_follows(&text[at + h.end..]) { let v = line[h.start..h.end].to_string(); self.add(rel, before + i + 1, &v, h, false, "", commit); } } }
                at += line.len();
            }
        }
        // Firebase gives every web and phone app a key that looks like the secret ones. It only says which project it is.
        if firebase(text) {
            static WEB: OnceLock<Regex> = OnceLock::new();
            for m in WEB.get_or_init(|| Regex::new(r"AIza[0-9A-Za-z_\-]{20,}").unwrap()).find_iter(text).take(20) {
                if let Some(l) = self.map.get_mut(&fingerprint(m.as_str())) {
                    l.severity = "low".into();
                    l.name = "Firebase web key".into();
                    l.kind = "public";
                    l.revoke = "This key is meant to be public, so you don't need to replace it. Your Firebase rules protect the data. In the Google Cloud console, limit the key to your website and to the Firebase services, so nobody can use it for Gemini or Maps on your bill.".into();
                    l.revoke_url = "https://console.cloud.google.com/apis/credentials".into();
                }
            }
        }
        if text.contains("kind: Secret") || text.contains("kind: \"Secret\"") { self.kubernetes(rel, text, before, commit); }
    }

    /// A zip, a spreadsheet, a document or a database: the same checks on what is inside.
    fn packed(&mut self, rel: &str, bytes: &[u8], commit: Option<(&str, &str)>) {
        for (inside, text) in crate::unpack::texts(rel, bytes) {
            // A hundred small zips could hold a mountain of text.
            self.unpacked += text.len();
            if self.unpacked > 60_000_000 { return; }
            if !inside.is_empty() && !worth_reading(&inside) { continue; }
            self.file(&if inside.is_empty() { rel.to_string() } else { format!("{rel}: {inside}") }, &text, commit);
        }
    }

    /// A Kubernetes Secret is only base64, although it looks locked.
    fn kubernetes(&mut self, rel: &str, text: &str, before: usize, commit: Option<(&str, &str)>) {
        let mut inside = false;
        for (i, line) in text.lines().enumerate() {
            if !line.starts_with([' ', '\t']) { inside = line.starts_with("data:"); continue; }
            let Some((name, value)) = line.split_once(':').filter(|_| inside) else { continue };
            let value = value.trim().trim_matches(['"', '\'']);
            if value.len() < 8 { continue; }
            if let Some(t) = crate::hidden::from_base64(value.as_bytes()) { if known(&t).is_empty() && engine().words.is_match(name) {
                // The line itself may already be listed, with the password as it is written there.
                let raw = fingerprint(value);
                if self.map.get(&raw).is_some_and(|l| l.place_count == 1 && l.places[0].file == rel) { self.map.remove(&raw); self.order.retain(|f| *f != raw); } self.named(rel, before + i + 1, name.trim(), &t, crate::hidden::BASE64, commit); } }
        }
    }

    fn people(&mut self, rel: &str, p: &crate::people::People, commit: Option<(&str, &str)>) {
        for d in p.sum_up() { self.data(rel, d.line, d.rule, &d.name, &d.what, d.severity, commit); }
    }

    #[allow(clippy::too_many_arguments)]
    fn data(&mut self, rel: &str, line: usize, rule: &str, name: &str, what: &str, severity: &str, commit: Option<(&str, &str)>) {
        let fp = fingerprint(&format!("{rule}{rel}"));
        if self.map.contains_key(&fp) || self.map.len() >= MAX_LEAKS { return; }
        let place = self.place(rel, line, commit);
        self.order.push(fp.clone());
        self.map.insert(fp.clone(), Leak {
            kind: "data", hidden: "", rule: rule.into(), name: name.into(), severity: severity.into(), preview: what.into(), fingerprint: fp, in_files: commit.is_none(),
            sample_only: sample_path(rel), likely_fake: false, places: vec![place], place_count: 1, revoke_url: String::new(), revoke: crate::people::what_to_do(rule).into(),
        });
    }

    fn place(&self, rel: &str, lineno: usize, commit: Option<(&str, &str)>) -> Place {
        // A database or a spreadsheet has no lines to point at.
        let lineno = if crate::unpack::might(rel) { 0 } else { lineno };
        Place { file: rel.into(), line: lineno, commit: commit.map(|c| c.0.chars().take(10).collect()).unwrap_or_default(), date: commit.map(|c| c.1.into()).unwrap_or_default(),
            branch: commit.and_then(|c| self.others.get(c.0)).cloned().unwrap_or_default() }
    }

    #[allow(clippy::too_many_arguments)]
    fn add(&mut self, rel: &str, lineno: usize, value: &str, h: Hit, fake: bool, how: &'static str, commit: Option<(&str, &str)>) {
        // All private-key headers look alike, so the file tells them apart.
        let seed = if value.starts_with("-----BEGIN") { format!("{value}{rel}") } else { value.to_string() };
        let fp = fingerprint(&seed);
        let sample = sample_path(rel);
        let place = self.place(rel, lineno, commit);
        if let Some(l) = self.map.get_mut(&fp) {
            if commit.is_none() { l.in_files = true; }
            l.sample_only &= sample;
            l.likely_fake &= fake;
            if l.rule == GENERIC_ID && h.rule() == GENERIC_ID && crate::model::severity_rank(h.severity) < crate::model::severity_rank(&l.severity) { l.severity = h.severity.into(); }
            // Once it is in the open somewhere, it isn't hidden.
            if how.is_empty() { l.hidden = ""; }
            // The same file seen again in history is the same place, not another one.
            if l.places.iter().any(|p| p.file == rel && (commit.is_some() || p.line == lineno)) { return; }
            l.place_count += 1;
            if l.places.len() < MAX_PLACES { l.places.push(place); }
            return;
        }
        // Hundreds of test passwords must not push out the one real key.
        if self.map.len() >= if h.rule() == GENERIC_ID && (sample || fake) { MAX_LEAKS / 2 } else { MAX_LEAKS } { return; }
        let (rule, name) = match h.kind {
            Kind::Known(i) => (DETECTORS[i].id, DETECTORS[i].name.to_string()),
            Kind::Generic => (GENERIC_ID, h.name.unwrap_or_else(|| "Password, key or token".to_string())),
            Kind::Env => (ENV_ID, format!("{} in a committed .env file", h.name.unwrap_or_default())),
        };
        let (url, todo) = guidance(rule);
        self.order.push(fp.clone());
        self.map.insert(fp.clone(), Leak {
            kind: "key", hidden: how, rule: rule.into(), name, severity: h.severity.into(), preview: preview(value), fingerprint: fp, in_files: commit.is_none(),
            sample_only: sample, likely_fake: fake, places: vec![place], place_count: 1, revoke_url: url.into(), revoke: todo.into(),
        });
    }

    pub fn finish(mut self) -> Vec<Leak> {
        let mut v: Vec<Leak> = self.order.iter().filter_map(|k| self.map.remove(k)).collect();
        for l in &mut v {
            // A key in a test or a README is usually fake, but not always: keep it, further down.
            // The same goes for one our model doubts: it moves down, it never disappears.
            if (l.sample_only || l.likely_fake) && l.severity != "low" { l.severity = if l.sample_only && l.likely_fake || l.rule == GENERIC_ID && l.severity == "medium" { "low" } else { "medium" }.into(); }
        }
        v.sort_by(|a, b| crate::model::severity_rank(&a.severity).cmp(&crate::model::severity_rank(&b.severity)).then(b.in_files.cmp(&a.in_files)));
        v
    }
}

/// Bundled files put a whole app on one line; look at them in overlapping windows.
fn chunks(line: &str) -> Vec<&str> {
    const SIZE: usize = 16_384;
    const OVERLAP: usize = 512;
    if line.len() <= SIZE { return vec![line]; }
    let floor = |mut i: usize| { while !line.is_char_boundary(i) { i -= 1; } i };
    let (mut out, mut at) = (Vec::new(), 0);
    loop {
        let end = floor((at + SIZE).min(line.len()));
        out.push(&line[at..end]);
        if end == line.len() || out.len() > 400 { return out; }
        at = floor(end - OVERLAP);
    }
}

const SKIP_EXT: &[&str] = &[".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".gz", ".mp4", ".mp3", ".woff", ".woff2", ".ttf", ".otf", ".svg", ".wasm", ".lock", ".avif", ".bmp", ".heic", ".psd", ".eot", ".mov", ".m4v", ".webm", ".wav", ".ogg"];
const SKIP_NAME: &[&str] = &["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "poetry.lock", "Cargo.lock", "composer.lock", "go.sum"];

fn worth_reading(rel: &str) -> bool {
    !SKIP_EXT.contains(&extension(rel).as_str()) && !SKIP_NAME.contains(&basename(rel)) && !rel.split('/').any(|p| p == "node_modules" || p == ".git" || p == "venv" || p == ".venv" || crate::scope::VENDORED.contains(&p))
}

/// Look through the files as they are now. Unlike the code scan this includes built bundles, key
/// files and config of any extension, because that is where keys end up.
/// `env_is_private` skips .env files (a working folder whose .gitignore keeps them out of git).
pub fn scan_files(root: &str, env_is_private: bool, leaks: &mut Leaks) {
    for (rel, at, size) in openable(root, env_is_private) {
        if is_lock(&rel) { if let Ok(b) = std::fs::read(&at) { leaks.file(&rel, &only_sign_ins(&String::from_utf8_lossy(&b)), None); } continue; }
        if size > WHOLE && !crate::unpack::might(&rel) { let _ = leaks.large(&rel, &at); continue; }
        let Ok(b) = std::fs::read(&at) else { continue };
        if crate::unpack::can(&rel, &b) { leaks.packed(&rel, &b, None); } else if let Some(t) = as_text(&b) { leaks.file(&rel, &t, None); }
    }
}

/// Files up to this size are read in one go, larger ones a piece at a time. GitHub takes none over 100 MB.
const WHOLE: u64 = 5_000_000;
const LARGEST: u64 = 200 << 20;

/// Why a file is not opened.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Skip { Library, Private, Media, Pdf, Large }

/// The one place that decides whether a file is opened, so that what we say about it is true.
pub fn skip(rel: &str, size: u64, env_is_private: bool) -> Option<Skip> {
    let ext = extension(rel);
    if rel.split('/').any(|p| ["node_modules", ".git", "venv", ".venv"].contains(&p) || crate::scope::VENDORED.contains(&p)) { return Some(Skip::Library); }
    if env_is_private && is_real_env(rel) { return Some(Skip::Private); }
    if crate::unpack::might(rel) { return (size > crate::unpack::MOST).then_some(Skip::Large); }
    if ext == ".pdf" { return Some(Skip::Pdf); }
    if SKIP_EXT.contains(&ext.as_str()) && !is_lock(rel) { return Some(Skip::Media); }
    (size > LARGEST).then_some(Skip::Large)
}

/// Every file that is opened: its name, where it is and how large.
fn openable(root: &str, env_is_private: bool) -> impl Iterator<Item = (String, std::path::PathBuf, u64)> + '_ {
    walkdir::WalkDir::new(root).sort_by_file_name().into_iter()
        .filter_entry(|e| e.depth() == 0 || !["node_modules", ".git", "venv", ".venv", "helperbot-out", "helperbot-hardening"].contains(&e.file_name().to_string_lossy().as_ref()))
        .flatten().filter(|e| e.file_type().is_file()).filter_map(move |e| {
            let (rel, size) = (e.path().strip_prefix(root).ok()?.to_string_lossy().replace('\\', "/"), e.metadata().ok()?.len());
            skip(&rel, size, env_is_private).is_none().then(|| (rel, e.into_path(), size))
        })
}

fn is_lock(rel: &str) -> bool { SKIP_NAME.contains(&basename(rel)) || extension(rel) == ".lock" }

/// Lists of installed versions are long and full of checksums. The one secret they pick up is the sign-in of a private
/// package store, written into an address. Everything else becomes an empty line, so the line numbers stay right.
fn only_sign_ins(text: &str) -> String {
    let has = |l: &str| l.split_once("://").is_some_and(|(_, r)| { let host = r.split(['/', '"', '\'', ' ', '?', '#']).next().unwrap_or(""); host.contains('@') && host.contains(':') });
    text.lines().map(|l| if has(l) { l } else { "" }).collect::<Vec<_>>().join("\n")
}

fn as_text(bytes: &[u8]) -> Option<std::borrow::Cow<'_, str>> {
    // Windows PowerShell writes its files in UTF-16 unless told otherwise.
    if bytes.starts_with(&[0xff, 0xfe]) { return Some(String::from_utf16_lossy(&bytes[2..].chunks_exact(2).map(|p| u16::from_le_bytes([p[0], p[1]])).collect::<Vec<_>>()).into()); }
    (!bytes[..bytes.len().min(8192)].contains(&0)).then(|| String::from_utf8_lossy(bytes))
}

fn each_file(root: &str, env_is_private: bool, mut f: impl FnMut(&str, &[u8])) {
    for (rel, at, size) in openable(root, env_is_private).filter(|x| !is_lock(&x.0)) {
        if size > WHOLE && !crate::unpack::might(&rel) { continue; }
        if let Ok(b) = std::fs::read(at) { f(&rel, &b); }
    }
}

fn each_line(root: &str, mut f: impl FnMut(&str, usize, &str)) {
    each_file(root, false, |rel, bytes| {
        if extension(rel) == ".csv" || bytes[..bytes.len().min(8192)].contains(&0) { return; }
        for (i, line) in String::from_utf8_lossy(bytes).lines().enumerate() { f(rel, i + 1, line); }
    });
}

/// Ask the model about a value another rule found on this line.
pub fn looks_fake(file: &str, line: &str, start: usize, end: usize) -> bool {
    says_it_is_fake(&line[start..end]) || crate::guess::about_this(line, file, start, end) < crate::guess::UNLIKELY
}

/// The same reading, for files that are in memory.
pub fn scan_texts<'a>(files: impl Iterator<Item = (&'a String, &'a String)>, env_is_private: bool, leaks: &mut Leaks) {
    for (rel, text) in files {
        if !worth_reading(rel) || (env_is_private && is_real_env(rel)) { continue; }
        leaks.file(rel, text, None);
    }
}

/// Would this file of ours hold one of these keys? If nobody has looked for keys yet, any key that looks real counts.
pub fn carries(rel: &str, text: &str, known: &[Leak]) -> bool {
    let mut l = Leaks::default();
    l.file(rel, text, None);
    let mine: std::collections::HashSet<&str> = known.iter().filter(|k| k.kind == "key").map(|k| k.fingerprint.as_str()).collect();
    l.finish().iter().any(|l| l.kind == "key" && if known.is_empty() { !l.likely_fake } else { mine.contains(l.fingerprint.as_str()) })
}

/// One finding, for measuring: where it is and what was said about it, never its value.
#[derive(Serialize)]
pub struct Row { pub file: String, pub line: usize, pub start: usize, pub end: usize, pub rule: &'static str, pub severity: &'static str, pub sample: bool, pub fake: bool, pub fingerprint: String }

/// Every place the finder would report in this folder, line by line.
pub fn found_rows(root: &str) -> Vec<Row> {
    let (mut out, mut block) = (Vec::new(), 0);
    each_line(root, |rel, n, line| {
        block = in_block(if n == 1 { 0 } else { block }, line);
        for chunk in chunks(line) {
            let base = line[..chunk.as_ptr() as usize - line.as_ptr() as usize].chars().count();
            for (h, fake) in judged(chunk, rel, place_of(rel), block > 0) {
                let v = &chunk[h.start..h.end];
                let start = base + chunk[..h.start].chars().count();
                out.push(Row { file: rel.into(), line: n, start, end: start + v.chars().count(), rule: h.rule(), severity: h.severity, sample: sample_path(rel), fake, fingerprint: fingerprint(v) });
            }
        }
    });
    out
}

/// For training: every value that could be a credential (see guess.rs), as (file, line, start, end, fingerprint, what the
/// rules already say about it, numbers). 1: a known service's format, 2: one of the looser rules, 0: nothing yet.
pub fn guess_rows(root: &str, mut f: impl FnMut(&str, usize, usize, usize, u64, u8, &[f32])) {
    each_line(root, |rel, n, line| {
        for chunk in chunks(line) {
            let low = chunk.to_ascii_lowercase();
            let mut spots = crate::guess::spots(chunk, &low);
            let known = hits(chunk, place_of(rel));
            // What another rule finds is asked about too, so the model has to know such places.
            for h in known.iter().filter(|h| !matches!(h.kind, Kind::Known(_))) { if !spots.iter().any(|s| s.start < h.end && h.start < s.end) { spots.push(crate::guess::spot_at(chunk, h.start, h.end)); } }
            let base = line[..chunk.as_ptr() as usize - line.as_ptr() as usize].chars().count();
            for s in spots {
                let v = &chunk[s.start..s.end];
                let said = known.iter().filter(|h| h.start < s.end && s.start < h.end).map(|h| if matches!(h.kind, Kind::Known(_)) { 1 } else { 2 }).min().unwrap_or(0);
                let start = base + chunk[..s.start].chars().count();
                f(rel, n, start, start + v.chars().count(), u64::from_be_bytes(Sha256::digest(v.as_bytes())[..8].try_into().unwrap()), said, &crate::guess::features(&crate::guess::Around { line: chunk, low: &low, file: rel }, &s));
            }
        }
    });
}

#[derive(Clone, Serialize, serde::Deserialize, Default)]
#[serde(default)]
pub struct History {
    /// Commits whose changes were read; 0 when there was no history to read.
    pub commits: usize,
    /// How many branches they are on.
    pub branches: usize,
    /// Everything available was read: no time limit, no shortened clone.
    pub complete: bool,
    /// Why there was no history to read, when that needs saying.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub why: Option<String>,
    /// How many commits there are, when not all of them could be read.
    #[serde(skip_serializing_if = "nothing")]
    pub total: usize,
}

fn nothing(n: &usize) -> bool { *n == 0 }

/// Git, for a repository nobody vouched for: external diff drivers, text converters and hooks are all off.
fn git(root: &str, args: &[&str]) -> std::process::Command {
    let mut c = program("git");
    c.args(["-c", if cfg!(windows) { "core.hooksPath=NUL" } else { "core.hooksPath=/dev/null" }, "-c", "core.fsmonitor=false", "-c", "diff.external=", "-C", root]).args(args)
        .env("GIT_CONFIG_NOSYSTEM", "1").env("GIT_CONFIG_GLOBAL", if cfg!(windows) { "NUL" } else { "/dev/null" }).env("GIT_NO_LAZY_FETCH", "1").env("GIT_TERMINAL_PROMPT", "0").stderr(Stdio::null());
    c
}

/// Where the app notes which files of somebody's own folder never leave it, next to the copy it works on.
pub const PRIVATE_LIST: &str = ".private-files.json";

/// Files that git keeps out of the project: they are on this computer only, so nothing in them is exposed.
pub fn ignored(root: &str) -> std::collections::HashSet<String> {
    if Path::new(root).join(".git").exists() {
        let o = git(root, &["ls-files", "--others", "--ignored", "--exclude-standard", "-z"]).output();
        return o.map(|o| String::from_utf8_lossy(&o.stdout).split('\0').filter(|f| !f.is_empty()).map(String::from).collect()).unwrap_or_default();
    }
    Path::new(root).parent().and_then(|p| std::fs::read(p.join(PRIVATE_LIST)).ok()).and_then(|b| serde_json::from_slice(&b).ok()).unwrap_or_default()
}

/// Leaves out what only stands in those files. What was in them once and is still in the history stays.
pub fn without_private(leaks: &mut Vec<Leak>, private: &std::collections::HashSet<String>) {
    if private.is_empty() { return; }
    leaks.retain_mut(|l| {
        let all = l.places.len();
        l.places.retain(|p| !p.commit.is_empty() || !private.contains(p.file.split(": ").next().unwrap_or(&p.file)));
        l.place_count -= all - l.places.len();
        l.in_files = l.places.iter().any(|p| p.commit.is_empty());
        !l.places.is_empty()
    });
}

/// Reads what `git log -p` writes, line by line: the changes of one commit after another, oldest first, so a leak is
/// dated from when it began. In a browser the same text is put together from what GitHub answers.
#[derive(Default)]
pub struct Log {
    pub commits: usize,
    sha: String, date: String, file: Option<String>,
    line: usize, in_hunk: bool, in_message: bool,
    hunk: String, hunk_at: usize, people: Option<crate::people::People>,
    /// Files nobody can read as text, looked at once the log is through: commit, date and name.
    pub closed: Vec<(String, String, String)>,
}

impl Log {
    /// What a block of added lines says together, once it is complete.
    fn end_hunk(&mut self, leaks: &mut Leaks) {
        if let (Some(f), false) = (&self.file, self.hunk.is_empty()) { leaks.across(f, &self.hunk, self.hunk_at, Some((&self.sha, &self.date))); }
        self.hunk.clear();
    }

    pub fn end_file(&mut self, leaks: &mut Leaks) {
        self.end_hunk(leaks);
        if let (Some(f), Some(p)) = (&self.file, self.people.take()) { leaks.people(f, &p, Some((&self.sha, &self.date))); }
        self.file = None;
    }

    /// A new commit starts with `\u{1}<id> <date>`, then its message up to `\u{2}`, then the changes.
    pub fn read(&mut self, leaks: &mut Leaks, text: &str) {
        if self.in_message {
            let end = text.ends_with('\u{2}');
            leaks.line("(commit message)", 0, text.trim_end_matches('\u{2}'), Some((&self.sha, &self.date)));
            self.in_message = !end;
        } else if let Some(head) = text.strip_prefix('\u{1}') {
            self.end_file(leaks);
            self.in_message = true;
            let mut p = head.split(' ');
            self.sha = p.next().unwrap_or("").into();
            self.date = p.next().unwrap_or("").into();
            self.commits += 1;
            self.in_hunk = false;
        } else if text.starts_with("diff --git ") {
            self.in_hunk = false;
            self.end_file(leaks);
        } else if !self.in_hunk && text.starts_with("Binary files ") {
            if let Some(f) = text.strip_suffix(" differ").and_then(|t| t.rsplit_once(" and ")).and_then(|(_, f)| f.trim_matches('"').strip_prefix("b/")) {
                if (crate::unpack::might(f) || crate::people::old_file(f).is_some()) && self.closed.len() < 200 { self.closed.push((self.sha.clone(), self.date.clone(), f.into())); }
            }
        } else if !self.in_hunk && text.starts_with("+++ ") {
            self.file = text[4..].trim_matches('"').trim_end_matches('\t').strip_prefix("b/").filter(|f| worth_reading(f)).map(|s| s.to_string());
            self.people = self.file.as_deref().filter(|f| crate::people::worth_it(f)).map(|_| Default::default());
        } else if text.starts_with("@@ ") {
            self.end_hunk(leaks);
            leaks.block = 0;
            self.in_hunk = true;
            self.line = text.split('+').nth(1).and_then(|s| s.split([',', ' ']).next()).and_then(|s| s.parse().ok()).unwrap_or(0);
            self.hunk_at = self.line.saturating_sub(1);
        } else if self.in_hunk && text.starts_with('+') {
            if let Some(f) = &self.file {
                leaks.line(f, self.line, &text[1..], Some((&self.sha, &self.date)));
                if let Some(p) = &mut self.people { for c in chunks(&text[1..]) { p.line(self.line, c); } }
                if self.hunk.len() < 1_000_000 { self.hunk.push_str(&text[1..]); self.hunk.push('\n'); }
            }
            self.line += 1;
        } else if self.in_hunk && (text.starts_with(' ') || text.is_empty()) {
            // An unchanged line, which GitHub adds around every change. It was read when it was new.
            self.end_hunk(leaks);
            self.line += 1;
            self.hunk_at = self.line.saturating_sub(1);
        }
    }
}

/// A file from an older version that nobody can read as text. `bytes` is None if it couldn't be had.
pub fn old_packed(leaks: &mut Leaks, file: &str, bytes: Option<&[u8]>, at: (&str, &str)) {
    let before = leaks.map.len();
    if let Some(b) = bytes.filter(|b| crate::unpack::can(file, b)) { leaks.packed(file, b, Some(at)); }
    if let (Some(what), true) = (crate::people::old_file(file), leaks.map.len() == before) {
        leaks.data(file, 0, "DATA-OLD-FILE", what, basename(file), if what == "Key file" { "high" } else { "medium" }, Some(at));
    }
}

/// On which branch a commit is, if that isn't the one people see first.
pub fn on_branch(leaks: &mut Leaks, commit: &str, branch: &str) { leaks.others.insert(commit.into(), branch.chars().take(60).collect()); }

pub fn scan_history(root: &str, budget: Duration, leaks: &mut Leaks) -> History {
    let mut h = History::default();
    if !Path::new(root).join(".git").exists() { return h; }
    let git = |args: &[&str]| git(root, args);
    let shallow = git(&["rev-parse", "--is-shallow-repository"]).output().map(|o| o.stdout.starts_with(b"true")).unwrap_or(false);
    // Every branch counts: on GitHub anyone can look at all of them. A stash never leaves this computer.
    if let Ok(o) = git(&["for-each-ref", "--format=%(refname)", "refs/heads", "refs/remotes"]).output() {
        h.branches = String::from_utf8_lossy(&o.stdout).lines().filter(|r| !r.ends_with("/HEAD")).map(|r| r.trim_start_matches("refs/heads/").trim_start_matches("refs/remotes/origin/").to_string()).collect::<std::collections::HashSet<_>>().len();
    }
    let all = ["--exclude=refs/stash", "--all"];
    if let Ok(o) = git(&["log", "--source", "--format=%H %S", all[0], all[1], "--not", "HEAD"]).output() {
        for l in String::from_utf8_lossy(&o.stdout).lines() {
            if let Some((c, r)) = l.split_once(' ') { on_branch(leaks, c, ["refs/heads/", "refs/remotes/origin/", "refs/remotes/", "refs/tags/"].iter().find_map(|p| r.strip_prefix(p)).unwrap_or(r)); }
        }
    }
    let child = git(&["log", all[0], all[1], "--reverse", "-p", "-U0", "--no-color", "--no-ext-diff", "--no-textconv", "--no-renames", "--diff-merges=off", "--src-prefix=a/", "--dst-prefix=b/", "--format=%x01%H %cs%n%B%x02"])
        .stdout(Stdio::piped()).spawn();
    let mut child = match child { Ok(c) => c, Err(_) => return h };
    let mut reader = BufReader::with_capacity(1 << 16, child.stdout.take().unwrap());
    let start = Instant::now();
    let (mut log, mut read, mut buf, mut stopped) = (Log::default(), 0u64, Vec::new(), false);
    loop {
        buf.clear();
        match reader.read_until(b'\n', &mut buf) { Ok(0) => break, Ok(n) => read += n as u64, Err(_) => { stopped = true; break; } }
        if start.elapsed() > budget || read > 1_500_000_000 { stopped = true; break; }
        log.read(leaks, String::from_utf8_lossy(&buf).trim_end_matches(['\n', '\r']));
    }
    log.end_file(leaks);
    h.commits = log.commits;
    drop(reader);
    if stopped { let _ = child.kill(); }
    let ok = child.wait().map(|s| s.success()).unwrap_or(false);
    h.complete = !stopped && !shallow && ok;
    for (sha, date, f) in log.closed {
        if start.elapsed() > budget { h.complete = false; break; }
        if Path::new(root).join(&f).exists() { continue; }
        let spec = format!("{sha}:{f}");
        let size: u64 = git(&["cat-file", "-s", &spec]).output().ok().and_then(|o| String::from_utf8_lossy(&o.stdout).trim().parse().ok()).unwrap_or(u64::MAX);
        let bytes = (size <= crate::unpack::MOST && crate::unpack::might(&f)).then(|| git(&["cat-file", "blob", &spec]).output().ok().map(|o| o.stdout)).flatten();
        old_packed(leaks, &f, bytes.as_deref(), (&sha, &date));
    }
    h
}

/// Turn leaks into ordinary findings, so they count towards the score and appear in the report.
/// `known` is what the code scan already found; the same key on the same line isn't counted twice.
pub fn to_findings(leaks: &[Leak], known: &[Finding]) -> Vec<Finding> {
    let mut out = Vec::new();
    for l in leaks {
        if l.kind == "public" { continue; }
        let covered = l.in_files && l.places.iter().any(|p| known.iter().any(|f| f.file == p.file && f.line == p.line && if l.kind == "data" { f.rule == l.rule } else { f.rule.starts_with("SEC-") || f.cwe == "CWE-798" }));
        if covered { continue; }
        let p = &l.places[0];
        let data = l.kind == "data";
        let title = if l.in_files { format!("{}{} in the repository", l.name, if data { "" } else { " exposed" }) } else { format!("{} still readable in git history", l.name) };
        let hidden = if l.hidden.is_empty() { String::new() } else { format!(" It is {}.", l.hidden) };
        let explain = match (l.in_files, data) {
            (true, false) => format!("Anyone who can see this repository can copy this credential and use it.{hidden}"),
            (true, true) => "Anyone who can see this repository can download this data.".to_string(),
            (false, _) => format!("It was deleted from the files, but commit {} still contains it. Anyone who clones the repository can read it.{hidden}", p.commit),
        };
        let (cwe, group) = if data { ("CWE-359", "A01 Broken Access Control") } else { ("CWE-798", "A07 Identification and Authentication Failures") };
        let mut f = finding(&l.rule, &l.severity, cwe, group, &title, &explain, &l.revoke, &p.file, p.line, &l.preview, None, "report", "secrets");
        f.id = format!("{}:{}", l.rule, l.fingerprint);
        out.push(f);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::process::Command;
    // Keys are assembled at run time so this file never contains one.
    fn fake(prefix: &str, n: usize) -> String {
        let abc = b"aB3dE5fG7hJ9kL2mN4pQ6rS8tU1vW0xYzC";
        format!("{prefix}{}", (0..n).map(|i| abc[(i * 7 + i / 5) % abc.len()] as char).collect::<String>())
    }
    fn rules(line: &str, file: &str) -> Vec<String> {
        let mut l = Leaks::default();
        l.line(file, 1, line, None);
        l.finish().into_iter().map(|x| x.rule).collect()
    }

    #[test]
    fn recognises_provider_keys() {
        let hex = |p: &str, n: usize| format!("{p}{}", "0f1e2d3c4b5a69788796a5b4c3d2e1f0".chars().cycle().take(n).collect::<String>());
        for (want, key) in [
            ("SEC-OPENAI", fake("sk-proj-", 60)), ("SEC-ANTHROPIC", fake("sk-ant-api03-", 90)), ("SEC-GITHUB", fake("ghp_", 36)), ("SEC-GITHUB", fake("github_pat_", 82)),
            ("SEC-STRIPE", fake("sk_live_", 24)), ("SEC-NPM", fake("npm_", 36)), ("SEC-GOOGLE", fake("AIza", 35)), ("SEC-GROQ", fake("gsk_", 52)),
            ("SEC-HUGGINGFACE", fake("hf_", 34)), ("SEC-GITLAB", fake("glpat-", 20)), ("SEC-RAZORPAY", fake("rzp_live_", 14)), ("SEC-DIGITALOCEAN", hex("dop_v1_", 64)),
            ("SEC-TELEGRAM", fake("123456789:AA", 33)), ("SEC-SENDGRID", format!("{}{}", fake("SG.", 22), fake(".", 43))), ("SEC-OPENROUTER", hex("sk-or-v1-", 64)),
        ] {
            assert_eq!(rules(&format!("const k = '{key}';"), "src/a.js"), vec![want], "{want}");
        }
        assert_eq!(rules(&format!("DATABASE_URL=postgres://app:{}@db.acme.io:5432/app", "h7Kq92xLm"), "config.txt"), vec!["SEC-DB-URL"]);
    }

    #[test]
    fn every_detector_can_be_reached() {
        for (i, x) in DETECTORS.iter().enumerate() {
            let by_shape = x.id == "SEC-DB-URL" || x.id == "SEC-URL-LOGIN" || x.id == "SEC-DISCORD";
            assert!(by_shape || engine().hint_to.contains(&i), "{} has no hint, so it would never run", x.id);
        }
    }

    #[test]
    fn ignores_placeholders_and_ordinary_code() {
        for line in ["apiKey: 'your_api_key_here'", "const token = process.env.API_TOKEN;", "key = 'AKIAIOSFODNN7EXAMPLE'",
                     "postgres://user:${DB_PASS}@host/db", "const secretariat = 'a long ordinary sentence'", "OPENAI_API_KEY=sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx",
                     "<input type='password' placeholder='password'>", "https://github.com/a/b"] {
            assert!(rules(line, "src/a.js").is_empty(), "false alarm: {line}");
        }
        // Somebody left the password that came with it. Anyone would try that one, and it is no key to replace.
        let v = file("src/a.js", "password = 'changeme-now'");
        assert!(v.len() == 1 && v[0].likely_fake && v[0].severity == "low", "{}", v[0].severity);
        assert!(rules("API_KEY=", ".env").is_empty());
        assert!(rules("API_KEY=your-key-here-123", ".env.example").is_empty());
        // Somebody filled in the example file.
        assert_eq!(rules("API_KEY=h7Kq92xLm4zPw81c", ".env.example"), vec!["SEC-GENERIC"]);
        assert_eq!(rules("API_KEY=h7Kq92xLm4", ".env"), vec!["SEC-ENV-COMMITTED"]);
    }

    #[test]
    fn redaction_removes_every_secret_on_a_line() {
        let (a, b) = (fake("sk_live_", 30), fake("ghp_", 36));
        let r = redact(&format!("my keys: {a} and {b}\nDB_PASSWORD=h7Kq92xLm4zz"));
        assert!(!r.contains(&a[14..]) && !r.contains(&b[10..]) && !r.contains("h7Kq92xLm4zz"), "{r}");
        assert_eq!(redact("why is my score low?"), "why is my score low?");
    }

    fn file(rel: &str, text: &str) -> Vec<Leak> { let mut l = Leaks::default(); l.file(rel, text, None); l.finish() }

    #[test]
    fn hidden_keys_are_found_and_stay_masked() {
        use crate::hidden::{BASE64, PIECES};
        let key = fake("sk-proj-", 60);
        let b64 = |s: &str| { let t = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"; s.as_bytes().chunks(3).map(|c| { let n = (c[0] as u32) << 16 | (*c.get(1).unwrap_or(&0) as u32) << 8 | *c.get(2).unwrap_or(&0) as u32; (0..4).map(|i| if i <= c.len() { t[(n >> (18 - 6 * i) & 63) as usize] as char } else { '=' }).collect::<String>() }).collect::<String>() };
        let hidden = format!("const k = atob('{}');", b64(&key));
        for (text, how) in [(hidden.clone(), BASE64), (format!("const k = '{}' +\n  '{}';", &key[..20], &key[20..]), PIECES), (format!("k = ['{}', '{}'].join('')", &key[..30], &key[30..]), PIECES)] {
            let v = file("src/a.js", &text);
            assert_eq!(v.iter().map(|l| (l.rule.as_str(), l.hidden)).collect::<Vec<_>>(), [("SEC-OPENAI", how)], "{text}");
            assert!(!serde_json::to_string(&v).unwrap().contains(&key[10..30]));
        }
        assert!(!redact(&hidden).contains(&b64(&key)[10..40]), "a hidden key is a key");
        let secret = format!("apiVersion: v1\nkind: Secret\ndata:\n  DB_PASSWORD: {}\n  LOG_LEVEL: {}\n", b64("h7Kq92xLm4zz"), b64("information"));
        assert_eq!(file("k8s/app.yaml", &secret).len(), 1);
    }

    #[test]
    fn what_is_meant_to_be_public_is_no_leak() {
        let web = fake("AIza", 35);
        let v = file("src/firebase.ts", &format!("const app = {{\n  apiKey: '{web}',\n  authDomain: 'shop.firebaseapp.com',\n}};"));
        assert_eq!((v.len(), v[0].kind, v[0].severity.as_str()), (1, "public", "low"));
        assert!(to_findings(&v, &[]).is_empty());
        assert_eq!(rules(&format!("const key = '{web}';"), "src/maps.ts"), ["SEC-GOOGLE"]);
        assert!(rules(&format!("VITE_SUPABASE_PUBLISHABLE_KEY={}", fake("sb_publishable_", 30)), ".env").is_empty());
        for line in ["autoComplete={login ? 'current-password' : 'new-password'}", "const TOKENS_EXACT = 'tokens_exact'", "passwordLabel: 'Contraseña nueva'", "tokenizer: 'cl100k_base_v2'", "secret: 'env(GOOGLE_CLIENT_SECRET)'", "const tokenType = 'Bearer-token'"] {
            assert!(rules(line, "src/a.js").is_empty(), "false alarm: {line}");
        }
    }

    #[test]
    fn a_private_key_needs_more_than_its_first_line() {
        let head = ["-----BEGIN ", "PRIVATE KEY-----"].concat();
        assert!(file("src/a.js", &format!("const pem = `{head}\n${{body}}\n`;")).is_empty());
        let body = fake("", 64);
        assert_eq!(file("key.pem", &format!("{head}\n{body}\n{body}\n")).len(), 1);
        assert_eq!(file("a.json", &format!("{{\"private_key\": \"{head}\\n{body}\\n\"}}")).len(), 1);
    }

    #[test]
    fn every_branch_every_message_and_every_deleted_file() {
        let dir = std::env::temp_dir().join(format!("hb-all-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |a: &[&str]| assert!(Command::new("git").arg("-C").arg(&dir).args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(a).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success());
        git(&["init", "-q", "-b", "main"]);
        let people: String = (0..20).map(|i| format!("{i},Ann {i},ann{i}@gmail.com\n")).collect();
        std::fs::write(dir.join("people.csv"), format!("id,name,email\n{people}")).unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "one"]);
        git(&["rm", "-q", "people.csv"]);
        git(&["commit", "-qm", &format!("stop using {}", fake("npm_", 36))]);
        git(&["switch", "-qc", "idea"]);
        std::fs::write(dir.join("b.js"), format!("const t = '{}';\n", fake("ghp_", 36))).unwrap();
        git(&["add", "-A"]);
        git(&["commit", "-qm", "three"]);
        git(&["switch", "-q", "main"]);
        let mut l = Leaks::default();
        let h = scan_history(dir.to_str().unwrap(), Duration::from_secs(20), &mut l);
        let v = l.finish();
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!((h.commits, h.branches, h.complete), (3, 2, true));
        let at = |r: &str| v.iter().find(|x| x.rule == r).map(|x| (x.places[0].file.as_str(), x.places[0].branch.as_str(), x.in_files));
        assert_eq!(at("DATA-PEOPLE"), Some(("people.csv", "", false)));
        assert_eq!(at("SEC-NPM"), Some(("(commit message)", "", false)));
        assert_eq!(at("SEC-GITHUB"), Some(("b.js", "idea", false)));
        assert!(!serde_json::to_string(&v).unwrap().contains("gmail"), "people are only counted");
    }

    #[test]
    fn finds_a_key_deleted_from_the_files_but_not_from_history() {
        let dir = std::env::temp_dir().join(format!("hb-hist-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let git = |a: &[&str]| assert!(Command::new("git").arg("-C").arg(&dir).args(["-c", "user.name=t", "-c", "user.email=t@t", "-c", "commit.gpgsign=false"]).args(a).stdout(Stdio::null()).stderr(Stdio::null()).status().unwrap().success());
        git(&["init", "-q"]);
        let (gone, live) = (fake("ghp_", 36), fake("npm_", 36));
        std::fs::write(dir.join("a.js"), format!("const t = '{gone}';\n")).unwrap();
        std::fs::write(dir.join(".gitignore"), ".env\n").unwrap();
        std::fs::write(dir.join(".env"), "SESSION_SECRET=h7Kq92xLm4zz\n").unwrap();
        git(&["add", "-A", "-f"]);
        git(&["commit", "-qm", "one"]);
        std::fs::write(dir.join("a.js"), format!("const t = '{live}';\n")).unwrap();
        git(&["commit", "-qam", "two"]);
        let root = dir.to_str().unwrap();
        let mut l = Leaks::default();
        scan_files(root, false, &mut l);
        let h = scan_history(root, Duration::from_secs(20), &mut l);
        let v = l.finish();
        assert_eq!((h.commits, h.complete), (2, true));
        let by = |r: &str| v.iter().find(|x| x.rule == r).unwrap_or_else(|| panic!("missing {r}"));
        assert!(!by("SEC-GITHUB").in_files && by("SEC-NPM").in_files);
        // Listed in .gitignore, but committed anyway: this used to be missed.
        assert!(by("SEC-ENV-COMMITTED").in_files);
        let json = serde_json::to_string(&v).unwrap();
        for s in [&gone[10..], &live[10..], "h7Kq92xLm4zz"] { assert!(!json.contains(s), "a secret value escaped"); }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
