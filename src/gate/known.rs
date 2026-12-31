//! Well-known variables, the service each belongs to, and the calls on those
//! services that make or reveal a key.

use std::sync::LazyLock;

use super::conf::{covers, parse_bind, Bind};
use super::core::Slot;

/// Header names that exist to carry a key. A stand-in in any other header, in
/// the path or in a body stays a stand-in.
const KEY_HEADERS: &[&str] = &[
    "authorization",
    "x-api-key",
    "api-key",
    "x-goog-api-key",
    "x-auth-token",
    "x-auth-key",
    "private-token",
    "x-access-token",
];

pub fn default_slots() -> Vec<Slot> {
    KEY_HEADERS
        .iter()
        .map(|h| Slot::Header(h.to_string()))
        .collect()
}

/// Host keys that these services publish, as `known_hosts` lines. Checked against
/// the fingerprints in their documentation.
pub const HOST_KEYS: &[&str] = &[
    "github.com,[ssh.github.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl",
    "github.com,[ssh.github.com]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBEmKSENjQEezOmxkZMy7opKgwFB9nkt5YRrYMjNuG5N87uRgg6CLrbo5wAdT/y6v0mKV0U2w0WZ2YB/++Tpockg=",
    "gitlab.com,[altssh.gitlab.com]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAfuCHKVTjquxvt6CM6tdG4SLp1Btn/nOeHHE5UOzRdf",
    "gitlab.com,[altssh.gitlab.com]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBFSMqzJeV9rUzU4kWitGjeR4PWSa29SPqJ1fVkhtj3Hw9xjLVXVYrU9QlYWrOLXBpQ6KWjbjTDTdDkoohFzgbEY=",
    "bitbucket.org,[altssh.bitbucket.org]:443 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIazEu89wgQZ4bqs3d63QSMzYVa0MuJ2e2gKTKqu+UUO",
    "bitbucket.org,[altssh.bitbucket.org]:443 ecdsa-sha2-nistp256 AAAAE2VjZHNhLXNoYTItbmlzdHAyNTYAAAAIbmlzdHAyNTYAAABBBPIQmuzMBuKdWeF4+a2sjSSpBK0iqitSQ+5BM9KhpexuGt20JpTVM7u5BDZngncgrqDMbWdxMWWOGtZ9UgbqgZE=",
];

/// `(variables, destinations)`, written as in `gate.conf`.
///
/// A wildcard is only for names on which the service itself reads the request.
/// Hosts where customers run their own code (`*.supabase.co`, `*.hf.space`,
/// API gateways) would hand the key to any customer, so those have to be named
/// one by one in `gate.conf`.
#[rustfmt::skip]
const TABLE: &[(&[&str], &[&str])] = &[
    // Models. OpenAI's realtime API takes the key as a websocket subprotocol
    // from clients that cannot set headers.
    (&["OPENAI_API_KEY", "CODEX_API_KEY", "OPENAI_ADMIN_KEY"],
     &["https://api.openai.com header:sec-websocket-protocol",
       "https://eu.api.openai.com header:sec-websocket-protocol",
       "https://us.api.openai.com header:sec-websocket-protocol"]),
    (&["ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_ADMIN_KEY", "CLAUDE_CODE_OAUTH_TOKEN"],
     &["https://api.anthropic.com"]),
    (&["GEMINI_API_KEY", "GOOGLE_GENERATIVE_AI_API_KEY"],
     &["https://generativelanguage.googleapis.com query:key"]),
    (&["GOOGLE_API_KEY", "GOOGLE_MAPS_API_KEY", "YOUTUBE_API_KEY"],
     &["https://*.googleapis.com query:key"]),
    // Key files of service accounts.
    (&["GOOGLE_APPLICATION_CREDENTIALS_JSON", "GOOGLE_APPLICATION_CREDENTIALS", "GOOGLE_CREDENTIALS",
       "GOOGLE_SERVICE_ACCOUNT_KEY", "GCP_SA_KEY"],
     &["https://*.googleapis.com"]),
    (&["AZURE_OPENAI_API_KEY"], &["https://*.openai.azure.com"]),
    (&["XAI_API_KEY", "GROK_CODE_XAI_API_KEY"], &["https://api.x.ai"]),
    (&["META_API_KEY"], &["https://api.meta.ai"]),
    (&["GROQ_API_KEY"], &["https://api.groq.com"]),
    (&["MISTRAL_API_KEY", "CODESTRAL_API_KEY"], &["https://api.mistral.ai", "https://codestral.mistral.ai"]),
    (&["COHERE_API_KEY", "CO_API_KEY"], &["https://api.cohere.com", "https://api.cohere.ai"]),
    (&["OPENROUTER_API_KEY"], &["https://openrouter.ai"]),
    (&["TOGETHER_API_KEY"], &["https://api.together.xyz", "https://api.together.ai"]),
    (&["FIREWORKS_API_KEY"], &["https://api.fireworks.ai"]),
    (&["DEEPSEEK_API_KEY"], &["https://api.deepseek.com"]),
    (&["PERPLEXITY_API_KEY", "PPLX_API_KEY"], &["https://api.perplexity.ai"]),
    (&["MOONSHOT_API_KEY"], &["https://api.moonshot.ai", "https://api.moonshot.cn"]),
    (&["KIMI_API_KEY"], &["https://api.kimi.com", "https://api.kimi.ai", "https://api.moonshot.ai"]),
    (&["CEREBRAS_API_KEY"], &["https://api.cerebras.ai"]),
    (&["HF_TOKEN", "HUGGINGFACE_TOKEN", "HUGGING_FACE_HUB_TOKEN", "HUGGINGFACEHUB_API_TOKEN", "HUGGINGFACE_API_KEY"],
     &["https://huggingface.co", "https://router.huggingface.co", "https://api-inference.huggingface.co"]),
    (&["REPLICATE_API_TOKEN"], &["https://api.replicate.com"]),
    (&["ELEVENLABS_API_KEY", "ELEVEN_API_KEY"], &["https://api.elevenlabs.io header:xi-api-key"]),
    (&["DEEPGRAM_API_KEY"], &["https://api.deepgram.com"]),
    (&["ASSEMBLYAI_API_KEY"], &["https://api.assemblyai.com"]),
    (&["VOYAGE_API_KEY"], &["https://api.voyageai.com"]),
    (&["JINA_API_KEY"], &["https://api.jina.ai", "https://r.jina.ai", "https://s.jina.ai"]),
    (&["TAVILY_API_KEY"], &["https://api.tavily.com"]),
    (&["EXA_API_KEY"], &["https://api.exa.ai"]),
    (&["BRAVE_API_KEY", "BRAVE_SEARCH_API_KEY"], &["https://api.search.brave.com header:x-subscription-token"]),
    (&["SERPER_API_KEY"], &["https://google.serper.dev"]),
    (&["SERPAPI_API_KEY", "SERPAPI_KEY"], &["https://serpapi.com query:api_key"]),
    (&["FIRECRAWL_API_KEY"], &["https://api.firecrawl.dev"]),
    (&["FAL_KEY"], &["https://queue.fal.run", "https://rest.fal.ai"]),
    (&["STABILITY_API_KEY"], &["https://api.stability.ai"]),
    (&["LANGSMITH_API_KEY", "LANGCHAIN_API_KEY"],
     &["https://api.smith.langchain.com", "https://eu.api.smith.langchain.com"]),
    (&["LANGFUSE_SECRET_KEY"], &["https://cloud.langfuse.com", "https://us.cloud.langfuse.com"]),
    (&["WANDB_API_KEY"], &["https://api.wandb.ai"]),
    (&["PINECONE_API_KEY"], &["https://*.pinecone.io"]),
    // Code and packages.
    (&["GITHUB_TOKEN", "GH_TOKEN", "GITHUB_PAT", "GITHUB_API_TOKEN", "GITHUB_ACCESS_TOKEN",
       "GITHUB_PERSONAL_ACCESS_TOKEN", "HOMEBREW_GITHUB_API_TOKEN"],
     &["https://api.github.com", "https://github.com", "https://uploads.github.com",
       "https://raw.githubusercontent.com", "https://codeload.github.com", "https://gist.github.com",
       "https://ghcr.io", "https://*.pkg.github.com", "https://models.github.ai"]),
    // Private keys, which sign web tokens there.
    (&["GITHUB_APP_PRIVATE_KEY", "GH_APP_PRIVATE_KEY"], &["https://api.github.com"]),
    (&["COPILOT_GITHUB_TOKEN"], &["https://api.github.com", "https://*.githubcopilot.com"]),
    (&["GITLAB_TOKEN", "GITLAB_ACCESS_TOKEN", "GITLAB_PRIVATE_TOKEN", "GITLAB_PERSONAL_ACCESS_TOKEN", "GL_TOKEN"],
     &["https://gitlab.com", "https://registry.gitlab.com"]),
    (&["BITBUCKET_TOKEN", "BITBUCKET_ACCESS_TOKEN", "BITBUCKET_APP_PASSWORD", "BITBUCKET_API_TOKEN"],
     &["https://api.bitbucket.org", "https://bitbucket.org"]),
    (&["NPM_TOKEN", "NODE_AUTH_TOKEN", "NPM_AUTH_TOKEN"], &["https://registry.npmjs.org"]),
    (&["PYPI_TOKEN", "PYPI_API_TOKEN", "TWINE_PASSWORD", "UV_PUBLISH_TOKEN", "POETRY_PYPI_TOKEN_PYPI", "FLIT_PASSWORD"],
     &["https://upload.pypi.org"]),
    (&["TEST_PYPI_TOKEN", "TEST_PYPI_API_TOKEN"], &["https://test.pypi.org"]),
    (&["CARGO_REGISTRY_TOKEN", "CRATES_IO_TOKEN"], &["https://crates.io"]),
    (&["RUBYGEMS_API_KEY", "GEM_HOST_API_KEY"], &["https://rubygems.org"]),
    (&["DOCKERHUB_TOKEN", "DOCKER_HUB_TOKEN", "DOCKER_PASSWORD", "DOCKERHUB_PASSWORD"],
     &["https://auth.docker.io", "https://hub.docker.com"]),
    (&["SNYK_TOKEN"], &["https://api.snyk.io", "https://snyk.io"]),
    (&["SONAR_TOKEN"], &["https://sonarcloud.io", "https://api.sonarcloud.io"]),
    (&["CODECOV_TOKEN"], &["https://api.codecov.io", "https://ingest.codecov.io", "https://codecov.io"]),
    (&["CIRCLECI_TOKEN", "CIRCLE_TOKEN", "CIRCLECI_CLI_TOKEN"], &["https://circleci.com header:circle-token"]),
    (&["BUILDKITE_API_TOKEN"], &["https://api.buildkite.com", "https://graphql.buildkite.com"]),
    // Clouds.
    (&["AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN"], &["aws://*.amazonaws.com", "aws://*.api.aws"]),
    (&["CLOUDFLARE_API_TOKEN", "CF_API_TOKEN", "CLOUDFLARE_API_KEY", "CF_API_KEY"], &["https://api.cloudflare.com"]),
    (&["DIGITALOCEAN_TOKEN", "DIGITALOCEAN_ACCESS_TOKEN", "DIGITALOCEAN_API_TOKEN", "DO_TOKEN"],
     &["https://api.digitalocean.com", "https://registry.digitalocean.com"]),
    (&["HEROKU_API_KEY"], &["https://api.heroku.com", "https://git.heroku.com"]),
    (&["VERCEL_TOKEN"], &["https://api.vercel.com"]),
    (&["NETLIFY_AUTH_TOKEN"], &["https://api.netlify.com"]),
    (&["FLY_API_TOKEN", "FLY_ACCESS_TOKEN"],
     &["https://api.fly.io", "https://api.machines.dev", "https://registry.fly.io"]),
    (&["RAILWAY_TOKEN", "RAILWAY_API_TOKEN"], &["https://backboard.railway.com header:project-access-token",
       "https://backboard.railway.app header:project-access-token"]),
    (&["RENDER_API_KEY"], &["https://api.render.com"]),
    (&["SUPABASE_ACCESS_TOKEN"], &["https://api.supabase.com"]),
    (&["NEON_API_KEY"], &["https://console.neon.tech"]),
    (&["HCLOUD_TOKEN"], &["https://api.hetzner.cloud"]),
    (&["LINODE_TOKEN", "LINODE_CLI_TOKEN"], &["https://api.linode.com"]),
    (&["VULTR_API_KEY"], &["https://api.vultr.com"]),
    (&["TFE_TOKEN", "TF_TOKEN_app_terraform_io"], &["https://app.terraform.io"]),
    (&["PULUMI_ACCESS_TOKEN"], &["https://api.pulumi.com"]),
    (&["EXPO_TOKEN"], &["https://api.expo.dev"]),
    // Money, messages, work.
    (&["STRIPE_API_KEY", "STRIPE_SECRET_KEY", "STRIPE_KEY", "STRIPE_RESTRICTED_KEY", "STRIPE_LIVE_SECRET_KEY",
       "STRIPE_LIVE_KEY", "STRIPE_TEST_SECRET_KEY", "STRIPE_TEST_KEY", "STRIPE_TEST_API_KEY"],
     &["https://api.stripe.com", "https://files.stripe.com", "https://mcp.stripe.com"]),
    (&["SLACK_BOT_TOKEN", "SLACK_TOKEN", "SLACK_USER_TOKEN", "SLACK_APP_TOKEN", "SLACK_API_TOKEN"],
     &["https://slack.com", "https://files.slack.com"]),
    (&["TELEGRAM_BOT_TOKEN", "TELEGRAM_TOKEN", "TELEGRAM_API_TOKEN"],
     &["https://api.telegram.org path:/bot path:/file/bot"]),
    (&["DISCORD_TOKEN", "DISCORD_BOT_TOKEN"], &["https://discord.com"]),
    (&["SENDGRID_API_KEY"], &["https://api.sendgrid.com", "https://api.eu.sendgrid.com"]),
    (&["RESEND_API_KEY"], &["https://api.resend.com"]),
    (&["MAILGUN_API_KEY"], &["https://api.mailgun.net", "https://api.eu.mailgun.net"]),
    (&["POSTMARK_SERVER_TOKEN", "POSTMARK_API_TOKEN"],
     &["https://api.postmarkapp.com header:x-postmark-server-token"]),
    (&["TWILIO_AUTH_TOKEN", "TWILIO_API_SECRET", "TWILIO_API_KEY_SECRET"], &["https://*.twilio.com"]),
    (&["LINEAR_API_KEY"], &["https://api.linear.app"]),
    (&["NOTION_API_KEY", "NOTION_TOKEN"], &["https://api.notion.com"]),
    (&["AIRTABLE_API_KEY", "AIRTABLE_TOKEN", "AIRTABLE_PAT"],
     &["https://api.airtable.com", "https://content.airtable.com"]),
    (&["ASANA_ACCESS_TOKEN", "ASANA_TOKEN"], &["https://app.asana.com"]),
    (&["ATLASSIAN_API_TOKEN", "JIRA_API_TOKEN", "CONFLUENCE_API_TOKEN"],
     &["https://*.atlassian.net", "https://api.atlassian.com"]),
    (&["FIGMA_TOKEN", "FIGMA_API_KEY", "FIGMA_ACCESS_TOKEN"], &["https://api.figma.com header:x-figma-token"]),
    (&["HUBSPOT_ACCESS_TOKEN"], &["https://api.hubapi.com"]),
    (&["INTERCOM_ACCESS_TOKEN"], &["https://api.intercom.io"]),
    // Watching things.
    (&["SENTRY_AUTH_TOKEN"], &["https://sentry.io", "https://us.sentry.io", "https://de.sentry.io"]),
    (&["DD_API_KEY", "DATADOG_API_KEY", "DD_APP_KEY", "DATADOG_APP_KEY", "DD_APPLICATION_KEY"],
     &["https://api.datadoghq.com header:dd-api-key header:dd-application-key",
       "https://api.datadoghq.eu header:dd-api-key header:dd-application-key",
       "https://api.us3.datadoghq.com header:dd-api-key header:dd-application-key",
       "https://api.us5.datadoghq.com header:dd-api-key header:dd-application-key",
       "https://api.ap1.datadoghq.com header:dd-api-key header:dd-application-key"]),
    (&["NEW_RELIC_API_KEY"], &["https://api.newrelic.com", "https://api.eu.newrelic.com"]),
    (&["HONEYCOMB_API_KEY"], &["https://api.honeycomb.io header:x-honeycomb-team"]),
    (&["PAGERDUTY_API_KEY", "PAGERDUTY_TOKEN"], &["https://api.pagerduty.com"]),
    (&["POSTHOG_API_KEY", "POSTHOG_PERSONAL_API_KEY"],
     &["https://us.posthog.com", "https://eu.posthog.com", "https://app.posthog.com"]),
    (&["LAUNCHDARKLY_ACCESS_TOKEN", "LAUNCHDARKLY_API_KEY"], &["https://app.launchdarkly.com"]),
    // Data.
    (&["OPENWEATHER_API_KEY", "OPENWEATHERMAP_API_KEY"], &["https://api.openweathermap.org query:appid"]),
    (&["NEWS_API_KEY", "NEWSAPI_KEY"], &["https://newsapi.org query:apiKey"]),
    (&["SHODAN_API_KEY"], &["https://api.shodan.io query:key"]),
];

/// Is `host` one of the services above? Those have certificates from public CAs.
pub fn is_public(host: &str) -> bool {
    static HOSTS: LazyLock<Vec<Bind>> = LazyLock::new(|| {
        let table = TABLE.iter().flat_map(|(_, dests)| dests.iter());
        table
            .chain(super::aws::HOSTS)
            .filter_map(|d| parse_bind(d).ok())
            .collect()
    });
    HOSTS.iter().any(|b| covers(&b.dest.host, host))
}

/// The built-in bindings for `var`, empty when the name says nothing.
pub fn binds(var: &str) -> Vec<Bind> {
    TABLE
        .iter()
        .filter(|(vars, _)| vars.contains(&var))
        .flat_map(|(_, dests)| dests.iter())
        .filter_map(|d| parse_bind(d).ok())
        .collect()
}

/// Calls that answer with a key the agent could keep, or give access to one the
/// agent made itself: `(host, method, paths)`. AWS has its own list in `aws`.
///
/// Checked against the services' own descriptions by `scripts/key-calls.py`,
/// which names the versions. What it finds, and what stays open on purpose and
/// why, is in `tests/key-calls.tsv`.
///
/// Method `W` is everything but reads and `DELETE`, `R` is reads: writing a
/// secret is no way to learn one. `*` is any text within a host or a segment of
/// the path, `**` any number of segments. Host `*` is any bound host: those
/// paths are unmistakable, and the software is often self-hosted. Lower case.
#[rustfmt::skip]
const KEY_MAKING: &[(&str, &str, &str)] = &[
    // GitHub, also on a company's own server under /api/v3.
    ("*.github.com", "W", "/app/installations/*/access_tokens /app-manifests/*/conversions"),
    ("*.github.com", "W", "/applications/*/token/** /authorizations/** /user/keys /repos/*/*/keys"),
    ("*.github.com", "W", "/repos/*/*/actions/runners/* /repositories/*/keys"),
    ("*.github.com", "W", "/repositories/*/actions/runners/* /orgs/*/actions/runners/*"),
    ("*.github.com", "W", "/organizations/*/actions/runners/* /enterprises/*/actions/runners/*"),
    ("*.github.com", "W", "/user/gpg_keys /user/ssh_signing_keys"),
    ("*.github.com", "W", "/enterprises/*/apps/organizations/*/installations"),
    ("*.github.com", "*", "/copilot_internal/v2/token"),
    // The reply to an alert is the secret that was found.
    ("*.github.com", "*", "/**/secret-scanning/alerts /**/secret-scanning/alerts/*"),
    ("github.com", "W", "/login/oauth/access_token /login/device/code"),
    ("*", "W", "/api/v3/app/installations/*/access_tokens /api/v3/app-manifests/*/conversions"),
    ("*", "W", "/api/v3/applications/*/token/** /api/v3/authorizations/** /api/v3/user/keys"),
    ("*", "W", "/api/v3/admin/users/*/authorizations /api/v3/repos/*/*/keys"),
    ("*", "W", "/api/v3/repos/*/*/actions/runners/* /api/v3/orgs/*/actions/runners/*"),
    ("*", "W", "/api/v3/enterprises/*/actions/runners/* /api/v3/user/gpg_keys"),
    ("*", "W", "/api/v3/user/ssh_signing_keys"),
    ("*", "*", "/api/v3/admin/hooks/** /api/v3/**/secret-scanning/alerts"),
    ("*", "*", "/api/v3/**/secret-scanning/alerts/* /api/v3/manage/**"),
    // GitLab. Reading variables, trigger tokens or runners shows other keys.
    ("*", "W", "/api/v4/personal_access_tokens/** /api/v4/user/personal_access_tokens"),
    ("*", "W", "/api/v4/user/keys /api/v4/user/runners /api/v4/users/*/personal_access_tokens"),
    ("*", "W", "/api/v4/users/*/keys /api/v4/projects/*/access_tokens/**"),
    ("*", "W", "/api/v4/projects/*/deploy_tokens /api/v4/projects/*/deploy_keys/**"),
    ("*", "W", "/api/v4/projects/*/runners/reset_registration_token"),
    ("*", "W", "/api/v4/groups/*/access_tokens/** /api/v4/groups/*/deploy_tokens"),
    ("*", "W", "/api/v4/groups/*/runners/reset_registration_token /api/v4/runners/**"),
    ("*", "W", "/api/v4/applications/** /api/v4/deploy_keys /api/v4/admin/token"),
    ("*", "W", "/api/v4/groups/*/service_accounts/*/personal_access_tokens/**"),
    ("*", "W", "/api/v4/groups/*/ssh_certificates"),
    ("*", "W", "/api/v4/projects/*/service_accounts/*/personal_access_tokens/**"),
    ("*", "W", "/api/v4/projects/*/cluster_agents/*/tokens /api/v4/runner_controllers/*/tokens/**"),
    ("*", "W", "/api/v4/code_suggestions/direct_access /api/v4/users/*/gpg_keys /api/v4/user/gpg_keys"),
    ("*", "*", "/api/v4/users/*/impersonation_tokens/** /api/v4/projects/*/triggers/**"),
    ("*", "*", "/api/v4/projects/*/variables/** /api/v4/groups/*/variables/**"),
    ("*", "*", "/api/v4/admin/ci/variables/** /api/v4/user/support_pin"),
    ("*", "*", "/api/v4/users/*/support_pin /api/v4/projects/*/error_tracking/client_keys"),
    ("*", "R", "/api/v4/projects/*/pipelines/*/variables /api/v4/projects/*/pipeline_schedules/*"),
    ("*", "R", "/api/v4/projects/*/pipeline_schedules/*/variables"),
    ("*", "R", "/api/v4/projects/*/secure_files/*/download"),
    // Bitbucket.
    ("api.bitbucket.org", "W", "/2.0/repositories/*/*/deploy-keys"),
    ("api.bitbucket.org", "W", "/2.0/workspaces/*/projects/*/deploy-keys /2.0/users/*/ssh-keys"),
    ("api.bitbucket.org", "W", "/2.0/users/*/gpg-keys /2.0/**/access-tokens/**"),
    ("api.bitbucket.org", "*", "/2.0/repositories/*/*/pipelines_config/ssh/key_pair"),
    // OAuth, where the service has it on the host of its other calls.
    ("gitlab.com", "W", "/oauth/token"),
    ("bitbucket.org", "W", "/site/oauth2/access_token"),
    ("huggingface.co", "W", "/oauth/token"),
    ("*sentry.io", "W", "/oauth/token"),
    ("*.stripe.com", "W", "/oauth/token"),
    ("api.linear.app", "W", "/oauth/token"),
    ("api.vercel.com", "W", "/**/oauth/access_token"),
    ("backboard.railway.*", "W", "/oauth/token"),
    // Models.
    ("*.openai.com", "W", "/v1/organization/admin_api_keys/**"),
    ("*.openai.com", "W", "/v1/organization/projects/*/service_accounts/**"),
    ("*.openai.com", "W", "/v1/organization/projects/*/api_keys/** /v1/realtime/client_secrets"),
    ("*.openai.com", "W", "/v1/realtime/sessions /v1/realtime/transcription_sessions"),
    ("*.openai.com", "W", "/v1/chatkit/sessions /v1/realtime/**/client_secrets"),
    ("*.openai.com", "W", "/v1/organization/external_storage /v1/webhook_endpoints"),
    ("*.openai.com", "W", "/v1/webhook_endpoints/*/rotate_secret"),
    ("*.openai.com", "W", "/v1/organization/webhook_endpoints"),
    ("*.openai.com", "W", "/v1/organization/webhook_endpoints/*/rotate_secret"),
    ("*.openai.com", "W", "/v1/organization/certificates/**"),
    ("*.openai.com", "W", "/v1/organization/projects/*/certificates/**"),
    ("*.openai.azure.com", "W", "/openai/**/realtime/client_secrets /openai/realtimeapi/sessions"),
    ("api.anthropic.com", "W", "/v1/organizations/api_keys/**"),
    ("api.anthropic.com", "W", "/api/oauth/claude_cli/create_api_key /v1/oauth/**"),
    ("api.anthropic.com", "W", "/v1/organizations/webhooks"),
    ("api.anthropic.com", "W", "/v1/organizations/webhooks/*/regenerate_signing_secret"),
    // Who may log in without a key.
    ("api.anthropic.com", "W", "/v1/organizations/federation_issuers/**"),
    ("api.anthropic.com", "W", "/v1/organizations/federation_rules/** /v1/tunnels/*/reveal_token"),
    ("api.anthropic.com", "W", "/v1/tunnels/*/rotate_token /v1/tunnels/*/certificates"),
    // Work for a runner comes with the runner's login.
    ("api.anthropic.com", "R", "/v1/environments/*/work /v1/environments/*/work/poll"),
    ("api.anthropic.com", "R", "/v1/environments/*/work/*"),
    ("openrouter.ai", "W", "/api/v1/keys/** /api/v1/auth/keys/** /api/v1/oauth/token"),
    ("openrouter.ai", "R", "/api/v1/vault/**"),
    ("api.elevenlabs.io", "W", "/v1/service-accounts/*/api-keys/**"),
    ("api.elevenlabs.io", "W", "/v1/convai/realtime/client_secrets /v1/single-use-token/*"),
    ("api.elevenlabs.io", "W", "/v1/workspace/webhooks"),
    ("api.deepgram.com", "W", "/v1/projects/*/keys /v1/auth/grant"),
    ("api.deepgram.com", "W", "/v1/projects/*/self-hosted/distribution/credentials"),
    ("api.elevenlabs.io", "*", "/v1/convai/conversation/token"),
    ("api.elevenlabs.io", "*", "/v1/convai/conversation/get-signed-url"),
    ("api.elevenlabs.io", "*", "/v1/convai/conversation/get_signed_url"),
    ("api.elevenlabs.io", "R", "/v1/convai/environment-variables/**"),
    ("api.mistral.ai", "R", "/v1/webhooks/*/signing-secret"),
    ("api.replicate.com", "R", "/v1/webhooks/default/secret"),
    ("api.together.*", "R", "/v1/compute/clusters /v1/compute/clusters/*"),
    ("api.together.*", "R", "/v1/deployments/secrets/**"),
    ("api.fireworks.ai", "W", "/api/v1/auth/token"),
    ("huggingface.co", "*", "/api/settings/webhooks/**"),
    // By hand: the descriptions these packages come from leave them out.
    ("api.fireworks.ai", "W", "/v1/accounts/*/users/*/apikeys*/**"),
    ("api.x.ai", "W", "/v1/realtime/client_secrets"),
    ("management-api.x.ai", "W", "/auth/teams/*/api-keys"),
    ("*.assemblyai.com", "*", "/v3/token /v2/realtime/token"),
    ("*.smith.langchain.com", "W", "/api/v1/api-key/** /api/v1/service-keys/**"),
    ("*.smith.langchain.com", "W", "/api/v1/orgs/current/service-keys/**"),
    ("api.pinecone.io", "W", "/admin/projects/*/api-keys /admin/service-accounts"),
    ("api.pinecone.io", "W", "/admin/service-accounts/*/rotate-secret"),
    ("*", "W", "/api/public/projects/*/apikeys"),
    // Google: any host, because one service answers at many (`NAME.mtls.`,
    // `us-east1-NAME.`, `NAME.us-east1.rep.`, `www.`). First what hides the call:
    // many in one, and the forms of gRPC. The root of storage takes
    // `?Action=CreateAccessKey`.
    ("*.googleapis.com", "W", "/batch/** /google.*/* /"),
    ("*.googleapis.com", "*", "/$rpc/**"),
    // Logins of accounts, projects and end users.
    ("*.googleapis.com", "W", "/token /*/token /*/oauthtoken /oauth2/*/token /**/*:mint*token"),
    ("*.googleapis.com", "W", "/**/*:exchange* /**/*:sign* /*/auth_tokens /*/authtokens"),
    ("*.googleapis.com", "W", "/**/projects/*/hmackeys /**/serviceaccounts/*/keys"),
    ("*.googleapis.com", "W", "/**/serviceaccounts/*/keys:upload /**/work*pools/*/providers/**"),
    ("*.googleapis.com", "W", "/**/idpcredentials:add"),
    ("sts.*googleapis.com", "W", "/**"),
    ("*iamcredentials.*googleapis.com", "W", "/**"),
    ("*.googleapis.com", "*", "/**/*:*accesstoken /**/*:*read*token /**/*:generatetoken"),
    ("*.googleapis.com", "*", "/**/*:generateidtoken /**/*:generatechattoken"),
    ("*.googleapis.com", "*", "/**/scimtenants/*/tokens/** /**/oauthclients/*/credentials/**"),
    ("*.googleapis.com", "*", "/**/brands/*/identityawareproxyclients/**"),
    ("*.googleapis.com", "*", "/**/authproviders/*/credentials:retrieve"),
    ("*.googleapis.com", "*", "/admin/directory/v1/users/*/verificationcodes/**"),
    // Stores of keys, and calls that show one.
    ("*apikeys.*googleapis.com", "*", "/**"),
    ("*.googleapis.com", "*", "/v2/projects/*/locations/*/keys/** /v2/keys:lookupkey"),
    ("*.googleapis.com", "*", "/*/projects/*/secrets/** /*/projects/*/locations/*/secrets/**"),
    ("*.googleapis.com", "*", "/**/*:render /**/*:*secret /**/*:*secretkey /**/*:show*credentials"),
    ("*.googleapis.com", "*", "/**/*:*authorizationcode /**/locations/*/**/authconfigs/**"),
    ("*.googleapis.com", "*", "/*/organizations/*/**/apps/** /**/measurementprotocolsecrets/**"),
    ("*.googleapis.com", "*", "/**/predictionapikeyregistrations/**"),
    ("*.googleapis.com", "*", "/**/locations/*/authorizations/**"),
    ("*.googleapis.com", "*", "/**/connections/*/enduserauthentications/**"),
    ("*secretmanager.*googleapis.com", "*", "/**"),
    ("*.googleapis.com", "W", "/**/*:reset*credentials /**/*:reset*password"),
    ("*.googleapis.com", "W", "/**/*:searchchangehistoryevents"),
    ("*.googleapis.com", "R", "/**/*:getpassword /**/locations/*/**/agents/*/webhooks/**"),
    ("*.googleapis.com", "R", "/**/locations/*/**/agents/*/tools/** /**/connectionprofiles/**"),
    ("*.googleapis.com", "R", "/**/goldengateconnections/** /**/bitbucketserverconfigs/**"),
    ("*.googleapis.com", "R", "/**/githubenterpriseconfigs/** /**/activedirectories/**"),
    ("*.googleapis.com", "R", "/**/keyvaluemaps/*/entries/** /**/interconnects/*/getmacsecconfig"),
    ("*.googleapis.com", "R", "/deploymentmanager/*/projects/*/global/typeproviders/**"),
    ("dialogflow.*googleapis.com", "R", "/**/tools/**"),
    ("integrations.*googleapis.com", "R", "/**/certificates/**"),
    ("eventarc.*googleapis.com", "R", "/**/channels/**"),
    // Databases and machines.
    ("*.googleapis.com", "W", "/**/instances/*/sslcerts /**/instances/*/createephemeral"),
    ("*.googleapis.com", "W", "/**/*:generateephemeralcert /**/*:generateclientcertificate"),
    ("*.googleapis.com", "W", "/**/*:generatewallet /**/databases/*/usercreds /**/*:addauthtoken"),
    ("*.googleapis.com", "W", "/**/capools/*/certificates /**/users/*/sshpublickeys/**"),
    ("*.googleapis.com", "W", "/**/*:*sshpublickey /**/environments/*:addpublickey"),
    ("*.googleapis.com", "W", "/**/locations/*/sshkeys /**/servers/*/users/**"),
    ("*.googleapis.com", "W", "/**/sandboxenvironments/*:authorizeaccess"),
    ("*.googleapis.com", "W", "/**/*:fetchenvironmenticeconfig"),
    ("*.googleapis.com", "R", "/**/instances/*/authstring /**/networkmonitoringproviders/**/*:*"),
    ("*.googleapis.com", "R", "/*/runtimes/** /*/vertexexpress:*"),
    ("*.googleapis.com", "*", "/**/tokenauthusers/*/authtokens/** /**/serviceconnectiontokens/**"),
    // Devices, media and games.
    ("*.googleapis.com", "*", "/**/enrollmenttokens/** /**/migrationtokens/**"),
    ("*.googleapis.com", "*", "/youtube/v3/livestreams"),
    ("*.googleapis.com", "W", "/**/enterprises/*/webtokens /**/enterprises/*/createwebtoken"),
    ("*.googleapis.com", "W", "/**/enterprises/*/users/*/authenticationtoken"),
    ("*.googleapis.com", "W", "/**/enterprises/*/serviceaccountkeys"),
    ("*.googleapis.com", "W", "/**/*:generateplatformsitetokens /**/usersessions:generate"),
    ("*.googleapis.com", "W", "/games/v1/accesstokens/*"),
    ("*.googleapis.com", "R", "/**/enterprises/*/serviceaccount /drive/*/files/generatecsetoken"),
    ("*.googleapis.com", "R", "/*/apps/*/jwt"),
    // Firebase and Identity Platform. `:sign*` above covers signing in.
    ("*.googleapis.com", "*", "/identitytoolkit/v3/relyingparty/** /**/*idpconfigs/**"),
    ("*.googleapis.com", "W", "/**/*:sendoobcode /**/*:createsessioncookie /*/accounts/mfa*:*"),
    ("identitytoolkit.*googleapis.com", "R", "/*/projects"),
    ("identitytoolkit.*googleapis.com", "*", "/**/projects/*/config /**/projects/*/tenants"),
    ("identitytoolkit.*googleapis.com", "*", "/**/projects/*/tenants/*"),
    // Packages.
    ("registry.npmjs.org", "W", "/-/npm/v1/tokens/** /-/npm/v1/oidc/** /-/user/* /-/v1/login"),
    ("registry.npmjs.org", "W", "/-/npm/v1/user /-/package/*/trust"),
    ("*.pypi.org", "W", "/_/oidc/**"),
    ("pypi.org", "W", "/_/oidc/**"),
    ("crates.io", "W", "/api/v1/me/tokens/** /api/v1/trusted_publishing/**"),
    ("rubygems.org", "*", "/api/v1/api_key/**"),
    ("hub.docker.com", "W", "/v2/access-tokens/** /v2/users/login /v2/auth/token"),
    ("hub.docker.com", "W", "/v2/users/2fa-login /v2/orgs/*/access-tokens"),
    ("rubygems.org", "W", "/api/v1/oidc/**"),
    ("*sonarcloud.io", "W", "/api/user_tokens/generate /api/webhooks/create"),
    ("*snyk.io", "W", "/rest/**/service_accounts/** /rest/**/apps/** /v1/**/serviceaccounts/**"),
    ("circleci.com", "W", "/api/*/project/*/*/*/checkout-key /api/*/project/*/*/*/ssh-key"),
    ("circleci.com", "W", "/api/*/user/token /api/*/runner/token"),
    ("api.codecov.io", "R", "/api/v2/*/*/repos/*/config"),
    // Clouds.
    ("api.cloudflare.com", "W", "/client/v4/user/tokens/** /client/v4/accounts/*/tokens/**"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/r2/temp-access-credentials"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/cfd_tunnel"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/warp_connector"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/tunnels /client/v4/accounts/*/calls/apps"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/calls/turn_keys/**"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/moq/relays/**"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/access/service_tokens/**"),
    ("api.cloudflare.com", "W", "/client/v4/zones/*/access/service_tokens/**"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/cfd_tunnel/*/token"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/warp_connector/*/token"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/stream/keys"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/stream/webhook"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/images/v1/keys/**"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/challenges/widgets/**"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/stream/live_inputs/**"),
    ("api.cloudflare.com", "*", "/client/v4/accounts/*/secondary_dns/tsigs/**"),
    // An app for single sign-on is made together with its secret.
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/access/apps /client/v4/zones/*/access/apps"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/access/identity_providers"),
    ("api.cloudflare.com", "W", "/client/v4/zones/*/access/identity_providers"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/oauth_clients"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/oauth_clients/*/rotate_secret"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/mnm/vpc-flows/token"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/containers/registries/*/credentials"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/cws/basic-auth-credentials/**"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/stream/*/token"),
    ("api.cloudflare.com", "W", "/client/v4/accounts/*/realtime/kit/*/meetings/*/participants/**"),
    ("api.cloudflare.com", "R", "/client/v4/accounts/*/devices/registrations/*/override_codes"),
    ("api.cloudflare.com", "R", "/client/v4/accounts/*/devices/*/override_codes"),
    ("api.cloudflare.com", "*", "/client/v4/zones/*/origin_tls_client_auth/**"),
    ("api.digitalocean.com", "W", "/v2/tokens/** /v2/spaces/keys/**"),
    ("api.digitalocean.com", "*", "/v2/kubernetes/clusters/*/credentials"),
    ("api.digitalocean.com", "*", "/v2/kubernetes/clusters/*/kubeconfig"),
    ("api.digitalocean.com", "*", "/v2/registry/docker-credentials"),
    // A database, and a namespace for functions, is always shown with its login.
    ("api.digitalocean.com", "*", "/v2/databases /v2/databases/* /v2/databases/*/users/**"),
    ("api.digitalocean.com", "*", "/v2/databases/*/pools/** /v2/databases/*/replicas/**"),
    ("api.digitalocean.com", "*", "/v2/databases/*/logsink/** /v2/databases/metrics/credentials"),
    ("api.digitalocean.com", "*", "/v2/functions/namespaces /v2/functions/namespaces/*"),
    ("api.digitalocean.com", "*", "/v2/functions/namespaces/*/keys/**"),
    ("api.digitalocean.com", "*", "/v2/registries/*/docker-credentials /v2/security/secrets/**"),
    ("api.digitalocean.com", "*", "/v2/vector-databases/*/credentials"),
    ("api.digitalocean.com", "*", "/v2/partner_network_connect/attachments/*/bgp_auth_key"),
    ("api.digitalocean.com", "*", "/v2/partner_network_connect/attachments/*/service_key"),
    ("api.digitalocean.com", "W", "/v2/account/keys /v2/dedicated-inferences/*/tokens"),
    ("api.digitalocean.com", "W", "/v2/microvms/*/access_tokens /v2/gen-ai/**/api_keys/**"),
    ("api.digitalocean.com", "W", "/v2/gen-ai/oauth2/dropbox/tokens /v2/harness-runtime/triggers"),
    ("api.digitalocean.com", "W", "/v2/harness-runtime/triggers/*/rotate-secret"),
    ("api.digitalocean.com", "W", "/v2/harness-runtime/triggers/*/webhook"),
    ("api.heroku.com", "W", "/oauth/** /account/keys /password-resets/** /apps/*/webhooks"),
    ("api.heroku.com", "W", "/addons/*/webhooks"),
    ("api.heroku.com", "*", "/apps/*/config-vars /pipelines/*/stage/*/config-vars"),
    ("api.heroku.com", "*", "/addons/*/config /spaces/*/vpn-connections/**"),
    ("api.heroku.com", "R", "/oauth/** /apps/*/releases/*/config-vars"),
    ("api.hetzner.cloud", "W", "/v1/ssh_keys /v1/servers/*/actions/reset_password"),
    ("api.hetzner.cloud", "W", "/v1/servers/*/actions/enable_rescue"),
    ("api.hetzner.cloud", "W", "/v1/servers/*/actions/request_console"),
    // Vercel and Netlify.
    ("api.vercel.com", "W", "/*/user/tokens/** /*/projects/*/token"),
    ("api.vercel.com", "W", "/*/projects/*/protection-bypass /*/edge-config/*/token /*/webhooks"),
    ("api.vercel.com", "W", "/**/api-keys /**/aliases/*/protection-bypass /**/user/tokens"),
    ("api.vercel.com", "W", "/**/sso/token /**/integrations/resources/*/token"),
    ("api.vercel.com", "W", "/**/installations/*/credentials/rotate /**/kms/issuers/*/keys"),
    ("api.vercel.com", "W", "/**/kms/issuers/*/sign/** /**/projects/traces/session"),
    ("api.vercel.com", "W", "/**/feature-flags/overrides/sign"),
    ("api.vercel.com", "R", "/*/projects/*/env/** /*/env/** /*/edge-config/*/tokens"),
    ("api.vercel.com", "R", "/*/edge-config/*/token/** /*/storage/stores/*/secrets"),
    ("api.vercel.com", "R", "/**/registrar/domains/*/auth-code"),
    ("api.vercel.com", "*", "/**/drains /**/drains/* /**/drains/*/test /**/log-drains/**"),
    ("api.vercel.com", "*", "/**/feature-flags/sdk-keys/** /**/global-config/*/token"),
    ("api.vercel.com", "*", "/**/global-config/*/token/** /**/global-config/*/tokens"),
    ("api.netlify.com", "R", "/api/v1/accounts/*/env/** /api/v1/sites/*/env/**"),
    ("api.netlify.com", "R", "/api/v1/sites/*/ai-gateway/token"),
    ("api.netlify.com", "R", "/api/v1/accounts/*/ai-gateway/token"),
    ("api.netlify.com", "*", "/api/v1/sites/*/build_hooks/** /api/v1/sites/*/dev_server_hooks/**"),
    ("api.netlify.com", "*", "/api/v1/sites/*/agent_runner_hooks/** /api/v1/sites/*/database /api/v1/sites/*/database/branch/** /api/v1/sites/*/database/branches"),
    ("api.netlify.com", "*", "/api/v1/sites/*/service-instances"),
    ("api.netlify.com", "*", "/api/v1/sites/*/services/*/instances/**"),
    ("api.netlify.com", "W", "/api/v1/oauth/** /api/v1/deploy_keys"),
    // Render and Supabase by hand: no package describes these calls.
    ("api.render.com", "R", "/v1/services/*/env-vars/** /v1/services/*/secret-files/**"),
    ("api.render.com", "R", "/v1/env-groups/*/** /v1/postgres/*/connection-info"),
    ("api.render.com", "R", "/v1/redis/*/connection-info /v1/key-value/*/connection-info"),
    ("api.render.com", "R", "/v1/webhooks/**"),
    ("api.render.com", "*", "/v1/postgres/*/credentials/** /v1/services/*/deploy-key"),
    ("api.render.com", "*", "/v1/services/*/deploy-hook /v1/sandbox-groups/*/credentials/**"),
    ("api.render.com", "*", "/v1/sandboxes/**/token"),
    ("api.render.com", "W", "/v1/webhooks"),
    ("api.supabase.com", "*", "/v1/projects/*/api-keys/** /v1/projects/*/secrets"),
    ("api.supabase.com", "*", "/v1/projects/*/config/auth/** /v1/projects/*/postgrest"),
    ("api.supabase.com", "*", "/v1/projects/*/pgsodium /v1/projects/*/database/password"),
    ("api.supabase.com", "*", "/v1/projects/*/cli/** /v1/branches/* /v1/oauth/**"),
    ("api.machines.dev", "*", "/v1/tokens/** /v1/apps/*/secrets/** /v1/apps/*/secretkeys/**"),
    ("api.machines.dev", "*", "/v1/apps/*/deploy_token"),
    ("console.neon.tech", "W", "/api/v2/api_keys /api/v2/organizations/*/api_keys"),
    ("console.neon.tech", "W", "/api/v2/projects/*/branches/*/roles"),
    ("console.neon.tech", "W", "/api/v2/projects/*/branches/*/roles/*/reset_password"),
    ("console.neon.tech", "*", "/api/v2/projects/*/branches/*/roles/*/reveal_password"),
    // A new branch or project is shown with the passwords, the old ones too.
    ("console.neon.tech", "W", "/api/v2/projects /api/v2/projects/*/branches"),
    ("console.neon.tech", "W", "/api/v2/projects/*/branch_anonymized /api/v2/projects/auth/create"),
    ("console.neon.tech", "W", "/api/v2/projects/auth/keys /api/v2/projects/*/branches/*/auth"),
    ("console.neon.tech", "W", "/api/v2/projects/*/jwks /api/v2/projects/*/branches/*/credentials"),
    ("console.neon.tech", "*", "/api/v2/projects/*/connection_uri"),
    ("console.neon.tech", "*", "/api/v2/projects/*/**/auth/oauth_providers/**"),
    ("console.neon.tech", "*", "/api/v2/projects/*/auth/email_server"),
    ("console.neon.tech", "*", "/api/v2/projects/*/branches/*/auth/email_provider"),
    ("app.terraform.io", "W", "/api/v2/users/*/authentication-tokens"),
    ("app.terraform.io", "W", "/api/v2/teams/*/authentication-token"),
    ("app.terraform.io", "W", "/api/v2/organizations/*/authentication-token"),
    ("app.terraform.io", "W", "/api/v2/**/authentication-token*/** /api/v2/admin/scim-tokens"),
    ("api.linode.com", "W", "/v4/profile/tokens"),
    // Linode, Vultr, Pulumi and Hetzner's Robot by hand, from their SDKs.
    ("api.linode.com", "W", "/v4*/profile/tokens /v4*/profile/sshkeys /v4*/profile/apps"),
    ("api.linode.com", "W", "/v4*/account/oauth-clients/** /v4*/object-storage/keys/**"),
    ("api.linode.com", "W", "/v4*/account/users/*/password /v4*/longview/clients"),
    ("api.linode.com", "*", "/v4*/databases/**/credentials/** /v4*/lke/clusters/*/kubeconfig"),
    ("api.linode.com", "*", "/v4*/account/child-accounts/*/token"),
    ("api.vultr.com", "*", "/v2/object-storage/** /v2/databases/**"),
    ("api.vultr.com", "*", "/v2/kubernetes/clusters/*/config /v2/registry/*/docker-credentials"),
    ("api.vultr.com", "W", "/v2/users/** /v2/ssh-keys/**"),
    ("api.pulumi.com", "W", "/api/user/tokens /api/orgs/*/tokens /api/orgs/*/teams/*/tokens"),
    ("api.pulumi.com", "W", "/api/orgs/*/agent-pools /api/oauth/token"),
    ("api.pulumi.com", "*", "/api/esc/environments/**/open/** /api/esc/environments/**/decrypt"),
    ("api.pulumi.com", "*", "/api/stacks/*/*/*/decrypt /api/stacks/*/*/*/batch-decrypt"),
    // Microsoft.
    ("management.azure.com", "W", "/**/list*key* /**/list*secret* /**/list*credential*"),
    ("management.azure.com", "W", "/**/list*token* /**/list*sas /**/list*connection*"),
    ("management.azure.com", "W", "/**/regenerate* /**/config/*/list /**/publishxml"),
    ("management.azure.com", "W", "/**/getaccesstoken /**/rotate* /**/batch"),
    ("management.azure.com", "W", "/**/generatecredentials /**/begingetaccess"),
    ("management.azure.com", "W", "/**/ssh*publickeys/** /**/federatedidentitycredentials/**"),
    ("*.vault.azure.net", "*", "/secrets/** /deletedsecrets/** /storage/**"),
    ("graph.microsoft.com", "W", "/*/$batch /*/applications*/** /*/serviceprincipals*/**"),
    ("graph.microsoft.com", "W", "/**/*addpassword* /**/*addkey* /**/*accesstoken*"),
    ("graph.microsoft.com", "W", "/*/users*/**/authentication/** /*/me/authentication/**"),
    ("graph.microsoft.com", "W", "/**/certificatebasedauthconfiguration*/**"),
    ("graph.microsoft.com", "W", "/*/domains*/**/federationconfiguration*/**"),
    ("graph.microsoft.com", "W", "/*/directory/federationconfigurations*/** /*/trustframework/**"),
    ("graph.microsoft.com", "W", "/*/oauth2permissiongrants /**/*changepassword* /**/*webtoken*"),
    ("graph.microsoft.com", "*", "/*/directory/devicelocalcredentials*/** /**/recoverykeys*/**"),
    ("graph.microsoft.com", "*", "/**/*omasettingplaintextvalue* /**/*deploymentaccesskey*"),
    ("graph.microsoft.com", "*", "/**/*filevaultkey*"),
    // Money, messages, watching.
    ("*.stripe.com", "W", "/v1/ephemeral_keys/** /v1/api_keys/** /v1/webhook_endpoints"),
    ("*.stripe.com", "W", "/v2/core/event_destinations /v1/account_sessions"),
    ("*.stripe.com", "W", "/v1/accounts/*/login_links /v2/billing/meter_event_session"),
    ("*.stripe.com", "*", "/v2/iam/api_keys/** /v2/core/api_keys/** /v1/apps/secrets/find"),
    ("*.stripe.com", "*", "/v2/core/claimable_sandboxes/**"),
    // A webhook is shown with its token, which works without any login.
    ("*discord.com", "R", "/api/*/channels/*/webhooks /api/*/guilds/*/webhooks /api/*/webhooks/*"),
    ("*discord.com", "R", "/api/guilds/*/webhooks"),
    ("*discord.com", "W", "/api/*/webhooks/* /api/*/channels/*/webhooks /api/oauth2/token"),
    ("*discord.com", "W", "/api/*/oauth2/token"),
    ("*discord.com", "*", "/api/channels/*/webhooks /api/webhooks/*"),
    ("*slack.com", "*", "/api/oauth.v2.access /api/oauth.v2.exchange /api/oauth.access"),
    ("*slack.com", "*", "/api/openid.connect.token /api/tooling.tokens.rotate"),
    ("*slack.com", "*", "/api/apps.manifest.create /api/apps.auth.external.get"),
    ("*slack.com", "*", "/api/oauth.v2.user.access /api/oauth.v2.*shorttokenrotation"),
    ("*.sendgrid.com", "W", "/v3/api_keys/** /v3/subusers /v3/sso/** /v3/user/password"),
    ("api.resend.com", "W", "/api-keys /webhooks /webhooks/*/signing-secret/rotate"),
    ("api.resend.com", "R", "/webhooks/*"),
    ("*.mailgun.net", "*", "/v1/keys/** /v5/accounts/http_signing_key"),
    ("*.mailgun.net", "*", "/v3/domains/*/credentials/**"),
    ("*.mailgun.net", "W", "/v5/accounts/subaccounts"),
    // A server is shown with its tokens.
    ("api.postmarkapp.com", "*", "/server /servers/**"),
    // An account is shown with its token, a subaccount too.
    ("*.twilio.com", "*", "/2010-04-01/accounts /2010-04-01/accounts/* /*/authtokens/**"),
    ("*.twilio.com", "*", "/*/webhooks/sharedkeys/**"),
    ("*.twilio.com", "W", "/2010-04-01/accounts/*/keys /2010-04-01/accounts/*/signingkeys"),
    ("*.twilio.com", "W", "/2010-04-01/accounts/*/tokens /*/services/*/accesstokens"),
    ("*.twilio.com", "W", "/*/account/oauthapps /*/token /*/credentials/publickeys"),
    ("*.twilio.com", "W", "/2010-04-01/accounts/*/sip/credentiallists/*/credentials/**"),
    ("iam.*twilio.com", "W", "/v1/keys"),
    ("*.twilio.com", "R", "/*/services/*/environments/*/variables/**"),
    ("*sentry.io", "W", "/api/0/api-tokens /api/0/organizations/*/org-auth-tokens"),
    ("*sentry.io", "W", "/api/0/sentry-apps/** /api/0/organizations/*/sentry-apps"),
    ("*sentry.io", "*", "/api/0/projects/*/*/hooks/** /api/0/organizations/*/api-keys/**"),
    ("*sentry.io", "*", "/api/0/api-applications/**"),
    ("*", "*", "/api/v1/api_key/** /api/v1/application_key/** /api/v2/api_keys/**"),
    ("*", "*", "/api/v2/application_keys/** /api/v2/current_user/application_keys/**"),
    ("*", "W", "/api/v2/personal_access_tokens/** /api/v2/service_accounts/*/application_keys/**"),
    ("*", "W", "/api/v2/service_accounts/*/access_tokens/** /api/v2/oauth2/register"),
    ("*", "W", "/api/v2/dashboard/*/shared/secure-embed"),
    ("app.launchdarkly.com", "W", "/api/v2/tokens/** /api/v2/oauth/clients/**"),
    ("app.launchdarkly.com", "W", "/api/v2/account/relay-auto-configs/**"),
    ("app.launchdarkly.com", "*", "/api/v2/projects/*/environments"),
    ("app.launchdarkly.com", "*", "/api/v2/projects/*/environments/* /api/v2/webhooks/**"),
    ("app.launchdarkly.com", "*", "/api/v2/projects/*/environments/*/apikey"),
    ("app.launchdarkly.com", "*", "/api/v2/projects/*/environments/*/mobilekey"),
    ("app.launchdarkly.com", "*", "/api/v2/projects/**/sdk-keys/**"),
    // Notes, customers and tickets. Pagerduty, Buildkite and Honeycomb by hand.
    ("api.hubapi.com", "*", "/oauth/**"),
    ("api.hubapi.com", "W", "/visitor-identification/**/tokens/create"),
    ("api.hubapi.com", "W", "/marketing/v3/transactional/smtp-tokens/**"),
    ("api.figma.com", "*", "/v2/webhooks/** /v2/teams/*/webhooks"),
    ("api.figma.com", "W", "/v1/oauth/**"),
    ("api.notion.com", "W", "/v1/oauth/**"),
    ("api.airtable.com", "W", "/v0/bases/*/webhooks"),
    ("app.asana.com", "W", "/**/oauth_token /api/1.0/batch"),
    ("*atlassian*", "W", "/**/importsource/*/token /**/rest/api/*/user/password"),
    ("*atlassian*", "W", "/**/rest/api/*/myself/password /**/rest/pat/**"),
    ("api.pagerduty.com", "W", "/webhook_subscriptions /oauth/**"),
    ("api.pagerduty.com", "W", "/webhook_subscriptions/oauth_clients"),
    ("api.pagerduty.com", "W", "/users/*/regenerate_private_url_key"),
    ("api.pagerduty.com", "*", "/services/*/integrations/**"),
    ("api.pagerduty.com", "*", "/event_orchestrations/*/integrations/**"),
    ("api.buildkite.com", "*", "/v2/organizations/*/agents/token*"),
    ("api.buildkite.com", "*", "/v2/organizations/*/clusters/*/tokens/**"),
    ("api.honeycomb.io", "*", "/2/teams/*/api-keys/**"),
];

/// Where services take GraphQL, by the same rules as above. A call there is
/// checked by the fields it asks for, not by its path.
const GRAPHQL: &[(&str, &str)] = &[
    ("*.github.com", "/graphql"),
    ("api.linear.app", "/graphql"),
    ("backboard.railway.com", "/graphql/**"),
    ("backboard.railway.app", "/graphql/**"),
    ("api.fly.io", "/graphql"),
    ("graphql.buildkite.com", "/**"),
    ("api.expo.dev", "/graphql"),
    ("api.wandb.ai", "/graphql"),
    ("api.newrelic.com", "/graphql"),
    ("api.eu.newrelic.com", "/graphql"),
    (".myshopify.com", "/admin/api/*/graphql"),
    // GitLab, and GitHub on a company's own server.
    ("*", "/api/graphql"),
];

/// Fields that hold credentials although their names do not say so: lower case,
/// without `_`. From memory of each service's schema.
#[rustfmt::skip]
pub const GRAPHQL_KEYS: &[(&str, &[&str])] = &[
    ("*", &["civariables", "inheritedcivariables", "cijobtokens"]),
    ("backboard.railway.com", RAILWAY_KEYS),
    ("backboard.railway.app", RAILWAY_KEYS),
    ("api.fly.io", &["attachpostgrescluster", "environmentvariablevalue", "publicurl", "privateurl",
      "issuesshcertificate", "issuecertificate", "establishsshkey", "addwireguardpeer"]),
    ("api.expo.dev", &["value", "valuewithfilecontent", "keystore", "keyp8", "certificatep12"]),
    ("api.newrelic.com", NEW_RELIC_KEYS),
    ("api.eu.newrelic.com", NEW_RELIC_KEYS),
];

const NEW_RELIC_KEYS: &[&str] = &["apiaccess", "apiaccesscreatekeys", "licensekey"];
const RAILWAY_KEYS: &[&str] = &[
    "variables",
    "variablesforservicedeployment",
    "renderedvariables",
    "config",
    "serializedconfig",
    "registrycredentials",
    "sshpublickeycreate",
    "sshsignupapprove",
];

/// Is this the GraphQL address of a service?
pub fn graphql(host: &str, target: &str) -> bool {
    let paths = readings(target);
    GRAPHQL.iter().any(|(h, p)| {
        let host_ok = *h == "*" || *h == host || h.starts_with('.') && host.ends_with(h);
        host_ok && paths.iter().any(|path| matches(p, path))
    })
}

/// Does this request make or reveal a key? `method` is what the service will
/// act on, so callers also ask for any `X-HTTP-Method-Override`.
pub fn makes_a_key(host: &str, method: &str, target: &str) -> bool {
    let kind = match method.to_ascii_uppercase().as_str() {
        "GET" | "HEAD" => "R",
        "OPTIONS" | "DELETE" => "",
        _ => "W",
    };
    let paths = readings(target);
    KEY_MAKING.iter().any(|(h, m, p)| {
        let method_ok = *m == "*" || *m == kind;
        let mut p = p.split(' ');
        method_ok && glob(h, host) && p.any(|p| paths.iter().any(|path| matches(p, path)))
    })
}

/// How the keys that a service makes begin, where they do so in a way of their
/// own. Google is missing: `AIza` is on every web page that uses Firebase, and
/// `GOOG1E` is the name of a key, not the key.
const FRESH: &[(&str, &str)] = &[
    ("*.github.com", "ghp_ gho_ ghu_ ghs_ ghr_ github_pat_"),
    (
        "gitlab.com",
        "glpat- gloas- gldt- glrt- glrtr- glptt- glagent- glsoat- glft-",
    ),
    (
        "*slack.com",
        "xoxb- xoxp- xoxa- xoxe- xoxe.xoxb- xoxe.xoxp- xapp-",
    ),
    ("*.stripe.com", "sk_live_ sk_test_ rk_live_ rk_test_ whsec_"),
    ("*.openai.com", "sk- ek_"),
    ("*.anthropic.com", "sk-ant-"),
    ("openrouter.ai", "sk-or-v1-"),
    ("registry.npmjs.org", "npm_"),
    ("hub.docker.com", "dckr_pat_ dckr_oat_"),
    ("api.digitalocean.com", "dop_v1_ doo_v1_ dor_v1_"),
    ("api.sendgrid.com", "SG."),
    ("api.heroku.com", "HRKU-"),
    ("api.supabase.com", "sbp_ sb_secret_"),
    ("console.neon.tech", "napi_"),
    ("*sentry.io", "sntrys_ sntryu_ sntrya_"),
    ("api.linear.app", "lin_api_ lin_oauth_ lin_wh_"),
    ("api.pulumi.com", "pul-"),
];

pub fn fresh_keys(host: &str) -> Option<&'static str> {
    let row = FRESH.iter().find(|(h, _)| glob(h, host));
    row.map(|(_, starts)| *starts)
}

/// Can a stranger read the address of this request? Whoever owns a bucket on
/// Google Cloud Storage can have the addresses it is asked for written down,
/// query and all, and has only to name it in the path.
pub fn logs_addresses(host: &str, target: &str) -> bool {
    host.ends_with(".googleapis.com")
        && (host.split('.').any(|l| l.contains("storage"))
            || readings(target).iter().flatten().any(|s| s == "storage"))
}

fn matches(pattern: &str, path: &[String]) -> bool {
    let wanted: Vec<&str> = pattern.split('/').filter(|w| !w.is_empty()).collect();
    segments(&wanted, path)
}

fn segments(wanted: &[&str], path: &[String]) -> bool {
    match (wanted.split_first(), path.split_first()) {
        (None, got) => got.is_none(),
        (Some((&"**", rest)), _) => {
            rest.is_empty() || (0..=path.len()).any(|i| segments(rest, &path[i..]))
        }
        (Some((want, rest)), Some((got, after))) => glob(want, got) && segments(rest, after),
        _ => false,
    }
}

/// Is `text` what `pattern` describes, where `*` is any text?
fn glob(pattern: &str, text: &str) -> bool {
    let Some((start, rest)) = pattern.split_once('*') else {
        return pattern == text;
    };
    let Some(text) = text.strip_prefix(start) else {
        return false;
    };
    // The last piece belongs at the end, those before it as early as they fit.
    let (middle, end) = rest.rsplit_once('*').unwrap_or(("", rest));
    let Some(mut text) = text.strip_suffix(end) else {
        return false;
    };
    middle.split('*').all(|piece| {
        text.find(piece).is_some_and(|at| {
            text = &text[at + piece.len()..];
            true
        })
    })
}

/// The methods an address asks for in place of the one it is sent with. Google
/// reads `$httpMethod`, and headers from `$httpHeaders`.
pub fn methods_in(target: &str) -> Vec<String> {
    let query = target.split_once('?').map_or("", |(_, q)| q);
    let mut out = Vec::new();
    for kv in query.split('&') {
        let (name, value) = kv.split_once('=').unwrap_or((kv, ""));
        match decode(name).to_ascii_lowercase().as_str() {
            "$httpmethod" | "_method" | "x-http-method-override" => out.push(decode(value)),
            "$httpheaders" => out.extend(["GET".into(), "POST".into()]),
            _ => {}
        }
    }
    out
}

/// The path of `target` as segments, in both ways a server may read it: an
/// encoded slash as part of a name, or as a separator. Percent-encoding is
/// undone as often as it was applied, `.`, `..` and empty segments are
/// resolved, and what frameworks ignore (`;x`, `.json`, case) is dropped.
fn readings(target: &str) -> [Vec<String>; 2] {
    let path = target.split('?').next().unwrap_or_default();
    let whole = decode(path);
    [
        resolve(path.split('/').map(decode)),
        resolve(whole.split(['/', '\\']).map(str::to_string)),
    ]
}

fn decode(s: &str) -> String {
    let mut b = s.as_bytes().to_vec();
    loop {
        let mut out = Vec::with_capacity(b.len());
        let mut i = 0;
        while i < b.len() {
            let byte = (b[i] == b'%')
                .then(|| std::str::from_utf8(b.get(i + 1..i + 3)?).ok())
                .flatten()
                .and_then(|h| u8::from_str_radix(h, 16).ok());
            out.push(byte.unwrap_or(b[i]));
            i += if byte.is_some() { 3 } else { 1 };
        }
        // Every round that changes something makes it shorter.
        if out.len() == b.len() {
            return String::from_utf8_lossy(&out).into_owned();
        }
        b = out;
    }
}

fn resolve(segments: impl Iterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for s in segments {
        let s = s.split([';', '\0']).next().unwrap_or_default().trim();
        match s {
            "" | "." => {}
            ".." => {
                out.pop();
            }
            s => out.push(s.to_ascii_lowercase()),
        }
    }
    if let Some(last) = out.last_mut() {
        for ext in [".json", ".xml"] {
            if let Some(stem) = last.strip_suffix(ext) {
                *last = stem.to_string();
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gate::core::{Dest, Scheme};

    #[test]
    fn every_line_of_the_tables_is_valid() {
        let mut seen = std::collections::HashSet::new();
        for (vars, dests) in TABLE {
            for d in *dests {
                parse_bind(d).unwrap_or_else(|e| panic!("{d}: {e}"));
            }
            for v in *vars {
                assert!(seen.insert(v), "{v} is listed twice");
            }
        }
        for (_, names) in GRAPHQL_KEYS {
            assert!(names.iter().all(|n| *n == n.to_ascii_lowercase()));
        }
        for (_, m, p) in KEY_MAKING {
            assert!(matches!(*m, "W" | "R" | "*") && p.split(' ').all(|p| p.starts_with('/')));
            assert_eq!(*p, p.to_ascii_lowercase());
        }
    }

    #[test]
    fn known_names_go_to_their_service_only() {
        let to = |host: &str| Dest {
            scheme: Scheme::Https,
            host: host.into(),
            port: 443,
        };
        let gh = binds("GITHUB_TOKEN");
        assert!(gh.iter().any(|b| b.dest.covers(&to("api.github.com"))));
        assert!(!gh.iter().any(|b| b.dest.covers(&to("evil.github.io"))));
        assert!(binds("GEMINI_API_KEY")[0]
            .slots
            .contains(&Slot::Query("key".into())));
        assert!(binds("MY_OWN_THING").is_empty());
    }

    #[test]
    fn key_making_calls_are_seen_through_path_tricks() {
        for (host, method, target) in [
            (
                "api.github.com",
                "POST",
                "/app/installations/1/access_tokens",
            ),
            (
                "api.github.com",
                "POST",
                "//app/installations/1//access_tokens/?x=1",
            ),
            (
                "api.github.com",
                "post",
                "/x/../app/./installations/1/access%5Ftokens",
            ),
            (
                "api.github.com",
                "POST",
                "/app/installations/1/access%255Ftokens",
            ),
            ("*.github.com", "POST", "/x/%2e%2e/USER/keys"),
            ("*.github.com", "PATCH", "/x%2f..%2fuser%2fkeys"),
            ("*.github.com", "POST", "/%ff/..%2fuser%2fkeys"),
            ("*.github.com", "POST", "/x\\..\\user\\keys"),
            ("*.github.com", "GET", "/copilot_internal/v2/token"),
            (
                "git.corp.example",
                "POST",
                "/api/v4/projects/group%2Fsub%2Fp/access_tokens",
            ),
            (
                "git.corp.example",
                "GET",
                "/api/v4/projects/7/variables/TOKEN",
            ),
            (
                "git.corp.example",
                "POST",
                "/api/v4/personal_access_tokens/self/rotate.json",
            ),
            ("api.openai.com", "POST", "/v1/organization/admin_api_keys"),
            (
                "api.openai.com",
                "POST",
                "/v1/organization/projects/p/service_accounts;x",
            ),
            ("registry.npmjs.org", "PUT", "/-/user/org.couchdb.user:me"),
            ("api.stripe.com", "POST", "/v1/ephemeral_keys"),
            ("api.vercel.com", "GET", "/v3/env/pull/prj_1/preview"),
            ("api.vercel.com", "GET", "/v9/projects/p/env?decrypt=true"),
            ("api.netlify.com", "GET", "/api/v1/accounts/a/env/KEY"),
            ("api.render.com", "GET", "/v1/services/srv-1/env-vars"),
            ("api.render.com", "GET", "/v1/env-groups/evg-1"),
            ("*discord.com", "GET", "/api/v10/channels/1/webhooks"),
            ("api.twilio.com", "GET", "/2010-04-01/Accounts.json"),
            ("api.twilio.com", "GET", "/2010-04-01/Accounts/AC1.json"),
        ] {
            assert!(makes_a_key(host, method, target), "{method} {host}{target}");
        }
    }

    /// `POST /storage/v1/projects/P/hmacKeys` answers with a lasting key of its own.
    #[test]
    fn google_is_seen_at_all_its_addresses() {
        for host in [
            "storage.googleapis.com",
            "storage.mtls.googleapis.com",
            "www.googleapis.com",
            "content-storage.googleapis.com",
        ] {
            for target in [
                "/storage/v1/projects/p/hmacKeys",
                "/storage/v1/projects/p/hmacKeys?alt=json&fields=secret",
                "/storage/v1/projects/p%2FhmacKeys",
                "/batch/storage/v1",
                "/?Action=CreateAccessKey&UserProject=p",
            ] {
                assert!(makes_a_key(host, "POST", target), "{host}{target}");
            }
            for (method, target) in [
                ("GET", "/storage/v1/projects/p/hmacKeys"),
                ("POST", "/upload/storage/v1/b/b/o?name=projects/p/hmacKeys"),
                ("GET", "/storage/v1/b/b/o/secrets%2Ftoken?alt=media"),
                ("GET", "/"),
            ] {
                assert!(
                    !makes_a_key(host, method, target),
                    "{method} {host}{target}"
                );
            }
        }
        for (host, method, target) in [
            (
                "iam.mtls.googleapis.com",
                "POST",
                "/v1/projects/-/serviceAccounts/a@b/keys:upload",
            ),
            (
                "iamcredentials.us-east1.rep.googleapis.com",
                "POST",
                "/v1/projects/-/serviceAccounts/a:signJwt",
            ),
            (
                "us-east1-aiplatform.googleapis.com",
                "POST",
                "/v1/projects/p/locations/l/notebookRuntimes/r%3AgenerateAccessToken",
            ),
            (
                "iam.googleapis.com",
                "POST",
                "/$rpc/google.iam.admin.v1.IAM/CreateServiceAccountKey",
            ),
            (
                "iam.googleapis.com",
                "POST",
                "/google.iam.admin.v1.IAM/CreateServiceAccountKey",
            ),
            (
                "secretmanager.us-east1.rep.googleapis.com",
                "GET",
                "/v1/projects/p/secrets/s/versions/1:access",
            ),
        ] {
            assert!(makes_a_key(host, method, target), "{method} {host}{target}");
        }
    }

    /// What the packages leave out, and the ways around a line of the table.
    #[test]
    fn other_services_are_seen_at_all_their_addresses() {
        for (host, method, target) in [
            ("graph.microsoft.com", "POST", "/v1.0/$batch"),
            ("graph.microsoft.com", "POST", "/beta/applications(appId='x')/addPassword"),
            ("graph.microsoft.com", "POST", "/v1.0/me/authentication/temporaryAccessPassMethods"),
            ("management.azure.com", "POST", "/subscriptions/s/resourceGroups/g/providers/Microsoft.Web/sites/w/config/appsettings/list?api-version=1"),
            ("v.vault.azure.net", "GET", "/secrets/x?api-version=7.4"),
            ("app.asana.com", "POST", "/api/1.0/batch"),
            ("discord.com", "GET", "/api/webhooks/1"),
            ("ptb.discord.com", "POST", "/api/v9/channels/1/webhooks"),
            ("slack.com", "POST", "/api/apps.manifest.create/"),
            ("uploads.github.com", "POST", "/repos/o/r/keys"),
            ("api.github.com", "GET", "/repositories/1/secret-scanning/alerts?hide_secret=false"),
            ("api.dublin.ie1.twilio.com", "POST", "/2010-04-01/Accounts/AC1/Keys.json"),
            ("api.supabase.com", "GET", "/v1/projects/p/config/auth"),
            ("api.vercel.com", "GET", "/v3/env/pull/p/production"),
            ("api.linode.com", "POST", "/v4beta/profile/tokens"),
        ] {
            assert!(makes_a_key(host, method, target), "{method} {host}{target}");
        }
        // What gh, wrangler, vercel, stripe, netlify and others do all day.
        for (host, method, target) in [
            ("api.github.com", "PUT", "/repos/o/r/actions/secrets/X"),
            (
                "api.github.com",
                "POST",
                "/repos/o/r/actions/workflows/1/dispatches",
            ),
            (
                "api.cloudflare.com",
                "PUT",
                "/client/v4/accounts/a/workers/scripts/w",
            ),
            (
                "api.cloudflare.com",
                "POST",
                "/client/v4/accounts/a/workers/scripts/w/assets-upload-session",
            ),
            (
                "api.cloudflare.com",
                "GET",
                "/client/v4/accounts/a/pages/projects/p/upload-token",
            ),
            ("api.cloudflare.com", "GET", "/client/v4/user/tokens/verify"),
            ("api.vercel.com", "POST", "/v13/deployments"),
            ("api.vercel.com", "POST", "/v10/projects/p/env"),
            ("api.vercel.com", "GET", "/v9/projects/p"),
            ("api.stripe.com", "POST", "/v1/payment_intents"),
            ("api.stripe.com", "POST", "/v1/checkout/sessions"),
            ("api.netlify.com", "POST", "/api/v1/sites/s/deploys"),
            ("api.heroku.com", "POST", "/apps/a/builds"),
            ("api.heroku.com", "POST", "/apps/a/log-sessions"),
            ("api.digitalocean.com", "GET", "/v2/apps/a"),
            ("api.resend.com", "POST", "/emails"),
            (
                "*.twilio.com",
                "POST",
                "/2010-04-01/Accounts/AC1/Messages.json",
            ),
            ("slack.com", "POST", "/api/chat.postMessage"),
            ("discord.com", "POST", "/api/v10/channels/1/messages"),
            ("discord.com", "POST", "/api/v10/webhooks/1/t"),
            ("graph.microsoft.com", "POST", "/v1.0/me/sendMail"),
            ("api.openai.com", "POST", "/v1/responses"),
            ("api.notion.com", "POST", "/v1/pages"),
            ("x.atlassian.net", "POST", "/rest/api/3/issue"),
            (
                "api.hubapi.com",
                "POST",
                "/crm/v3/objects/contacts/batch/read",
            ),
        ] {
            assert!(
                !makes_a_key(host, method, target),
                "{method} {host}{target}"
            );
        }
    }

    #[test]
    fn an_address_can_name_another_method() {
        assert_eq!(methods_in("/a?x=1&$httpMethod=GET"), ["GET"]);
        assert_eq!(methods_in("/a?%24httpmethod=P%4fST"), ["POST"]);
        assert_eq!(
            methods_in("/a?$httpHeaders=X-HTTP-Method-Override:GET").len(),
            2
        );
        assert!(methods_in("/a?method=GET&b").is_empty());
    }

    #[test]
    fn patterns() {
        for (p, t, is) in [
            ("a*c", "abc", true),
            ("a*c", "ac", true),
            ("ab*bc", "abc", false),
            ("*:*read*token", "r:accessreadwritetoken", true),
            ("*:*read*token", "r:accesstoken", false),
            ("*", "", true),
        ] {
            assert_eq!(glob(p, t), is, "{p} {t}");
        }
        let path = |s: &str| readings(s)[0].clone();
        assert!(matches("/a/**/b", &path("/a/b")));
        assert!(matches("/a/**/b", &path("/a/x/b/y/b")));
        assert!(!matches("/a/**/b", &path("/a/x/b/y")));
        assert!(matches("/a/**", &path("/a")));
    }

    /// The calls that `scripts/key-calls.py` found in the services' descriptions.
    #[test]
    fn described_calls_are_decided_as_listed() {
        for line in include_str!("../../tests/key-calls.tsv").lines() {
            let [_, what, method, address, _] = line.split('\t').collect::<Vec<_>>()[..] else {
                assert!(line.starts_with('#'), "{line}");
                continue;
            };
            let at = address.find('/').unwrap();
            let got = makes_a_key(&address[..at], method, &address[at..]);
            assert_eq!(got, what == "refuse", "{line}");
        }
    }

    /// Lists what is refused of all calls the descriptions know, to look for
    /// ordinary work in it. See the script.
    #[test]
    #[ignore = "needs KEY_CALLS"]
    fn every_call() {
        let all = std::fs::read_to_string(std::env::var("KEY_CALLS").unwrap()).unwrap();
        for line in all.lines() {
            let [_, method, address] = line.split('\t').collect::<Vec<_>>()[..] else {
                panic!("{line}");
            };
            let at = address.find('/').unwrap();
            if makes_a_key(&address[..at], method, &address[at..]) {
                println!("{line}");
            }
        }
    }

    #[test]
    fn ordinary_calls_pass() {
        for (host, method, target) in [
            ("*.github.com", "GET", "/user/keys"),
            ("*.github.com", "POST", "/repos/a/b/issues"),
            ("*.github.com", "GET", "/repos/a/b/contents/user/keys"),
            ("*.github.com", "GET", "/repos/a/b/actions/runners"),
            ("*.github.com", "DELETE", "/repos/a/b/actions/runners/5"),
            ("api.openai.com", "POST", "/v1/responses"),
            ("api.openai.com", "GET", "/v1/realtime?model=x"),
            ("api.anthropic.com", "POST", "/v1/messages"),
            ("gitlab.com", "POST", "/api/v4/projects/7/merge_requests"),
            ("gitlab.com", "GET", "/api/v4/projects/7/access_tokens"),
            ("registry.npmjs.org", "PUT", "/my-package"),
            ("*slack.com", "POST", "/api/chat.postMessage"),
            ("api.vercel.com", "POST", "/v10/projects/p/env"),
            ("api.vercel.com", "DELETE", "/v9/projects/p/env/e"),
            ("api.vercel.com", "GET", "/v9/projects"),
            ("api.render.com", "PUT", "/v1/services/srv-1/env-vars/KEY"),
            ("api.render.com", "GET", "/v1/env-groups"),
            ("*discord.com", "POST", "/api/v10/webhooks/1/token"),
            ("*discord.com", "POST", "/api/webhooks/1/token"),
            (
                "api.twilio.com",
                "POST",
                "/2010-04-01/Accounts/AC1/Messages.json",
            ),
        ] {
            assert!(
                !makes_a_key(host, method, target),
                "{method} {host}{target}"
            );
        }
    }
}
