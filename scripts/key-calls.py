#!/usr/bin/env python3
"""Find the calls that make or reveal a key, in the services' own descriptions.

    scripts/key-calls.py fetch DIR            download the descriptions
    scripts/key-calls.py find DIR [ALL.tsv]   print tests/key-calls.tsv

`find` walks the reply of every call for fields that hold a key by their name,
and asks KEY_MAKING in src/gate/known.rs what the gate does with that call. A
call that stays open needs a reason below; one without is named on stderr, and
belongs either there or in KEY_MAKING. ALL.tsv gets every call there is, for
`KEY_CALLS=ALL.tsv cargo test every_call -- --ignored --nocapture`, which lists
all that is refused.

Nothing here sends a login. The descriptions are data: none of it is run.
"""
import concurrent.futures
import io
import json
import os
import re
import subprocess
import sys
import tarfile
import zipfile

GOOGLE = "https://www.googleapis.com/discovery/v1/apis"

# Descriptions with the replies: (service, host, prefix, package, file).
OPENAPI = [
    ("github", "api.github.com", "", "npm:@octokit/openapi@24.0.0", "generated/api.github.com.json"),
    ("github", "git.example", "/api/v3", "npm:@octokit/openapi@24.0.0", "generated/ghes-3.19.json"),
    ("netlify", "api.netlify.com", "/api/v1", "npm:@netlify/open-api@3.2.0", "dist/swagger.json"),
    ("heroku", "api.heroku.com", "", "gem:platform-api@3.9.1", "schema.json"),
]

# Services known by the source of their own SDK, which names no replies, so a
# key is looked for in the path. (service, host, prefix, package, files, start
# of a path, largest distance to the method, which comes after the path if
# negative).
SDKS = [
    ("openai", "api.openai.com", "/v1", "npm:openai@7.83.0", r"resources/.*\.js$", "/", 60),
    ("anthropic", "api.anthropic.com", "", "npm:@anthropic-ai/sdk@1.25.0", r"resources/.*\.js$", "/", 60),
    ("cloudflare", "api.cloudflare.com", "/client/v4", "npm:cloudflare@7.5.0", r"resources/.*\.js$", "/", 60),
    ("stripe", "api.stripe.com", "", "npm:stripe@23.4.0", r"esm/resources/.*\.js$", "/v", 20),
    ("vercel", "api.vercel.com", "", "npm:@vercel/sdk@1.28.82", r"src/funcs/.*\.ts$", "/", -9000),
    ("sentry", "sentry.io", "/api/0", "npm:@sentry/api@4.16.0", r"dist/operations\.js$", "/", 300),
    ("datadog", "api.datadoghq.com", "", "npm:@datadog/datadog-api-client@1.66.0", r"v[12]/apis/.*\.js$", "/", -500),
    ("digitalocean", "api.digitalocean.com", "", "pypi:pydo@0.49.0", r"operations/_operations\.py$", "/v2", -900),
    ("twilio", "", "", "npm:twilio@6.4.1", r"lib/rest/.*/.*\.js$", "/", -99999),
    ("slack", "slack.com", "/api/", "npm:@slack/web-api@8.10.0", r"dist/methods\.js$", "", 0),
    ("discord", "discord.com", "/api/v10", "npm:discord-api-types@0.38.65", r"rest/v10/index\.js$", "/", 12),
    ("jira", "x.atlassian.net", "", "npm:jira.js@6.6.0", r"dist/.*/api/.*\.js$", "/", -120),
    ("confluence", "x.atlassian.net", "", "npm:confluence.js@3.4.0", r"dist/v.*/api/.*\.js$", "/", -120),
    ("bitbucket", "api.bitbucket.org", "/2.0", "npm:bitbucket@2.12.0", r"lib/index\.js$", "/", 99999),
    ("gitlab", "gitlab.com", "/api/v4/", "npm:@gitbeaker/core@44.2.4", r"dist/index\.mjs$", "", 60),
    ("neon", "console.neon.tech", "/api/v2", "npm:@neondatabase/api-client@2.7.3", r"api\.gen\.js$", "/", 3),
    ("terraform", "app.terraform.io", "", "pypi:pytfe@1.5.0", r"resources/.*\.py$", "/api", 400),
    ("hetzner", "api.hetzner.cloud", "/v1", "pypi:hcloud@2.28.0", r"hcloud/.*\.py$", r"/|\{", -99),
    ("graph", "graph.microsoft.com", "/v1.0", "pypi:msgraph-sdk@1.68.0", r"builder\.py$", r"\{\+baseurl\}/", -99999),
    ("azure", "management.azure.com", "", "pypi:azure-mgmt-storage@25.3.0", r"_operations\.py$", "/sub", -900),
    ("postmark", "api.postmarkapp.com", "", "npm:postmark@5.1.1", r"dist/client/.*\.js$", "/", 30),
    ("resend", "api.resend.com", "", "npm:resend@6.51.3", r"dist/index\.cjs$", "/", 12),
    ("hubspot", "api.hubapi.com", "", "npm:@hubspot/api-client@14.1.3", r"apis/.*\.js$", "/", -900),
    ("asana", "app.asana.com", "/api/1.0", "npm:asana@3.4.0", r"src/api/.*\.js$", "/", -12),
    ("launchdarkly", "app.launchdarkly.com", "", "pypi:launchdarkly-api@27.0.0", r"api/.*\.py$", "/api", 60),
    ("openrouter", "openrouter.ai", "/api/v1", "npm:@openrouter/sdk@1.5.292", r"esm/funcs/.*\.js$", "/", -9000),
    ("elevenlabs", "api.elevenlabs.io", "/", "pypi:elevenlabs@2.86.0", r"raw_client\.py$", "v", -90),
    ("deepgram", "api.deepgram.com", "/", "pypi:deepgram-sdk@7.24.0", r"raw_client\.py$", "v|auth", -90),
    ("mistral", "api.mistral.ai", "", "pypi:mistralai@3.14.0", r"client/.*\.py$", "/v", 60),
    ("replicate", "api.replicate.com", "", "pypi:replicate@1.0.7", r"replicate/.*\.py$", "/v1", 30),
    ("huggingface", "huggingface.co", "", "pypi:huggingface-hub@2.9.0", r"\.py$", r"\{self.endpoint\}/api", 60),
    ("langfuse", "cloud.langfuse.com", "/", "pypi:langfuse@5.4.0", r"raw_client\.py$", "api", -90),
    ("langsmith", "api.smith.langchain.com", "", "pypi:langsmith@0.18.4", r"\.py$", "/", 60),
    ("pinecone", "api.pinecone.io", "", "pypi:pinecone@11.1.0", r"admin/.*\.py$", "/admin", 40),
]
# The kind of thing where an SDK leaves it open.
KINDS = {
    "cloudflare": (r"^/client/v4/\{x\}/\{x\}/", "/client/v4/accounts/{x}/"),
    "gitlab": (r"^/api/v4/\{x\}/", "/api/v4/projects/{x}/"),
    "hetzner": (r"^/v1/\{x\}/\{x\}(?=/|$)", "/v1/servers/{x}"),
}
KEY_PATH = re.compile(
    r"token(?!iz|_count|type)|(?<![a-z])(api|private|public|ssh|access|signing|turn_?|gpg_?|sdk)?[-_]?keys?(?![a-z])"
    r"|secret|credential|passw|env[-_]var|(?<![a-z])env(?![a-z])|variables|kubeconfig|jwt|reveal|manifest",
    re.I,
)

# A name of a field that holds a key.
KEY = re.compile(
    r"secret|passw|passphrase|passcode|token|jwt|private_?key|api_?key|key_?string|credential"
    r"|access_?key|auth_?(key|string)|shared_?key|client_?key|signer_?key|signing_?key|hmac"
    r"|connection_?string|env(ironment)?_?var|^env$|kubeconfig|wallet|webhook|authorization"
    r"|verification_?code|oob_?(code|link)|signed_?ur|(up|down)load_?ur|cookie$|^pin$|^sas|^cak$",
    re.I,
)
# Names that match and hold none: positions in a list, counts, settings, names.
PLAIN = re.compile(
    r"(page|sync|continuation|start|next\w*|resume|stream|partition|precommit|rewrite|restore"
    r"|consistency|sequence|chunk|watermark|attribution|query|assist|ranking|recommendation|version"
    r"|separator|end|trace|lock|import|source|execution|context|purchase|delivery|offer|activity"
    r"|user|subscription|navigationPoint|linking|request|media|completion|upload|readRecall)_?token$"
    r"|tokens?(count\w*|usage|info|details|limit|ids?|type|ttl|tag|uri|url|endpoint|status|data|name)$"
    r"|(max|total|num|input|output|prompt|cached?|candidates|section|audio|unresolved)\w*tokens?\w*$"
    r"|^tokens$|tokenization|_values_supported$|authorization_?(uri|url|type|mode|direction|rule)"
    r"|authorization_endpoint|token_endpoint|authorizationTimestamp\w*|^authorizations?$"
    r"|(id|ids|name|names|uid|path|paths|uri|state|status|statuses|type|mode|policy|time|version"
    r"|enabled|interval|duration|age|ttl|hash|sha256|location|locations|crc32c|scope|quality|length"
    r"|aud|audience|domain|trigger|versionname|timestampms|updatedat|timeout|latency|latencies|tags"
    r"|alias|rule|rules|fields?|model|valid|action|actions|count|counts|limit|kms_?key)$"
    r"|signedUrl(CacheMaxAgeSec|KeyNames)|SiteKeys$|CookiesToExclude|CookieNames|NamedCookies",
    re.I,
)
# What the description of a field says when no reply shows it.
HIDDEN = re.compile(
    r"input[- ]only|write[- ]only|not returned|never returned|cannot be retrieved|can't be retrieved"
    r"|secret manager|secretmanager|secret version|name of (the|a) secret|encrypted (value|password"
    r"|secret|aes)|kms encrypted|resource name|reference to|hash of",
    re.I,
)

# Calls that stay open although a field matches: (service, call, field, why).
OPEN = [
    # Google.
    ("run|cloudfunctions|appengine|composer|ml|notebooks|workflows|workstations|aiplatform|cloudbuild"
     "|clouddeploy|firebaseapphosting|devicerun|testing", "", "env|webhookKey|apiKey$",
     "settings of what is deployed: every deploy reads them first, and secrets belong in Secret Manager"),
    ("apigee", "canary", "^env$", "the name of an environment"),
    ("containeranalysis|ondemandscanning|securitycenter", "", "env|jwt|verificationCode",
     "what a scan found in an image"),
    ("compute|sqladmin|container|alloydb|appengine|iam|firestore|storagetransfer|monitoring", "",
     "sharedSecret|accessKey|jwtParams|password|clientKey|privateKey|SigningKeys|sasToken",
     "a field to write; it is not in replies, or only in those of old clusters"),
    ("bigqueryconnection|deploymentmanager|discoveryengine|merchantapi|managedidentities|apigee"
     "|dialogflow|ces|aiplatform|workloadmanager|oracledatabase|connectors|integrations|admin"
     "|agentidentity|androidmanagement|searchads360", "",
     "password|passphrase|secret|accessToken|idToken|apiKey|clientKey|privateKey|token|authKey"
     "|credential|connectionString|wallet|webhook|authorization",
     "a field to write, a name, or settings that may show a key nobody put in a store"),
    ("aiplatform|firebaseml", "", "token", "a word of the model's text, or useless without a login"),
    ("admin|calendar|drive", "watch$", "token", "the caller's own text"),
    ("calendar|meet|walletobjects|books|gkehub|iap|gmail|certificatemanager|fcm|spanner"
     "|recaptchaenterprise|identitytoolkit|serviceusage|servicemanagement|androiddeviceprovisioning"
     "|gamesConfiguration|games|cloudsupport|walletobjects|youtubereporting|baremetalsolution"
     "|ces|dialogflow|drive|oslogin|networkconnectivity|netapp|tagmanager", "", "",
     "ordinary data: opens no account"),
    ("firebasehosting|siteVerification|gmailpostmastertools|mybusinessverifications", "", "token",
     "goes on a public page to prove who owns it"),
    ("firebase", "", "apiKey", "every visitor of the web page gets it"),
    ("cloudkms", "", "sharedSecret", "ordinary data, like decrypting"),
    (".*", "", "(signed|upload|download).?ur", "the address of one file, for a short time"),
    ("firebaseappdistribution", "", "password", "the login of a test robot"),
    # The others. Read for the versions above: read again when raising one.
    ("github", "", "temp_clone_token",
     "reads one repository for a short time, and stands in every reply about it"),
    ("github", "", "scanning|(dependabot|organization)_secrets|^secrets$|access_tokens?_requests|personal_access"
     "|_url$|_at$", "the name of a setting, a right or an address"),
    ("github", "", "token$|token_last_eight|commit_signing_keys|download_token",
     "empty, a hash, or the key to a public download"),
    ("github", "/hooks", "^secret$", "shown as stars"),
    ("netlify", "", "", "the settings of a site, which every deploy reads and writes"),
    ("heroku", "", "", "the name of a drain, or a webhook without its secret"),
    ("cloudflare", "upload-token", "", "wrangler deploys with it, for some minutes"),
    ("bitbucket|datadog|deepgram|elevenlabs|gitlab|huggingface|terraform", "variables", "",
     "settings; one that is marked as secret is not shown"),
    ("sentry", "/(project-)?keys/", "", "the address to report to, which goes into public programs"),
    ("stripe", "", "", "stands for one card, person, payment or reader"),
    ("slack", "manifest", "", "the settings of an app, without its secrets"),
    ("langsmith", "feedback", "", "takes feedback on one run and nothing else"),
    ("|".join(row[0] for row in SDKS), "^GET ", "", "tells about a key; it was shown when it was made"),
    ("|".join(row[0] for row in SDKS), "", "", "takes a key or a setting, and answers with none"),
]


def get(url):
    cmd = ["curl", "-sSfL", "--retry", "3", "-m", "180", "-A", "key-calls", url]
    return subprocess.run(cmd, check=True, capture_output=True).stdout


def fetch(to):
    os.makedirs(f"{to}/google", exist_ok=True)
    apis = json.loads(get(GOOGLE))["items"]

    def one(api):
        try:
            body = get(api["discoveryRestUrl"])
            json.loads(body)
        except (subprocess.CalledProcessError, ValueError) as e:
            return f"google {api['id']}: {e}"
        with open(f"{to}/google/{api['id'].replace(':', '_')}.json", "wb") as f:
            f.write(body)

    for spec in sorted({row[3] for row in OPENAPI + SDKS}):
        fetch_package(to, spec)
    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for problem in filter(None, pool.map(one, apis)):
            print(problem, file=sys.stderr)


def package(at, spec):
    """The directory of `registry:name@version`."""
    return f"{at}/packages/" + re.sub(r"[/:]", "_", spec)


def fetch_package(at, spec):
    registry, name = spec.split(":", 1)
    name, version = name.rsplit("@", 1)
    if registry == "npm":
        url = f"https://registry.npmjs.org/{name}/-/{name.split('/')[-1]}-{version}.tgz"
    elif registry == "gem":
        url = f"https://rubygems.org/downloads/{name}-{version}.gem"
    else:
        files = json.loads(get(f"https://pypi.org/pypi/{name}/{version}/json"))["urls"]
        url = next(f["url"] for f in files if f["packagetype"] == "bdist_wheel")
    data = io.BytesIO(get(url))
    if registry == "pypi":
        zipfile.ZipFile(data).extractall(package(at, spec))
        return
    if registry == "gem":
        data = tarfile.open(fileobj=data).extractfile("data.tar.gz")
    tarfile.open(fileobj=data).extractall(package(at, spec), filter="data")


def fields(s, defs, seen=(), depth=0):
    """Names and descriptions of the strings in a schema."""
    if not isinstance(s, dict) or depth > 12:
        return
    if "$ref" in s:
        name = s["$ref"].rsplit("/", 1)[-1]
        if name not in seen:
            yield from fields(defs.get(name), defs, seen + (name,), depth + 1)
        return
    for k in ("items", "additionalProperties"):
        yield from fields(s.get(k), defs, seen, depth + 1)
    for k in ("allOf", "oneOf", "anyOf"):
        for part in s.get(k) or []:
            yield from fields(part, defs, seen, depth + 1)
    for name, p in (s.get("properties") or {}).items():
        if not isinstance(p, dict):
            continue
        inner = p
        while isinstance(inner.get("items"), dict):
            inner = inner["items"]
        texts = inner.get("additionalProperties") or {}
        kind = inner.get("type") or (texts.get("type") if isinstance(texts, dict) else None)
        kinds = kind if isinstance(kind, list) else [kind]
        named_list = "$ref" in inner and re.search(r"^env$|env_?var", name, re.I)
        if named_list or not {"string", "object"}.isdisjoint(kinds) and not inner.get("properties"):
            yield name, p.get("description") or inner.get("description") or ""
        yield from fields(p, defs, seen, depth + 1)


def google(at):
    """(service, version, host, method, path, reply fields) of every call."""
    for name in sorted(os.listdir(f"{at}/google")):
        if name.startswith("_"):
            continue
        d = json.load(open(f"{at}/google/{name}"))
        todo, defs = [d], d.get("schemas") or {}
        while todo:
            node = todo.pop()
            todo += (node.get("resources") or {}).values()
            for m in (node.get("methods") or {}).values():
                path = "/" + d["servicePath"] + (m.get("flatPath") or m["path"])
                host = d["rootUrl"].split("/")[2]
                reply = list(fields(m.get("response"), defs))
                yield d["name"], d["version"], host, m["httpMethod"], path, reply


def openapi(at):
    for service, host, prefix, spec, file in OPENAPI:
        root = package(at, spec)
        path = next(p for p in (f"{root}/package/{file}", f"{root}/{file}") if os.path.exists(p))
        d = json.load(open(path))
        if service == "heroku":
            for thing in d["definitions"].values():
                for link in thing.get("links", []):
                    reply = link.get("targetSchema") or thing
                    href = re.sub(r"\{[^}]*\}", "{x}", link["href"])
                    yield service, "", host, link["method"], href, list(heroku(reply, d))
            continue
        defs = {**d.get("definitions", {}), **d.get("components", {}).get("responses", {})}
        defs.update(d.get("components", {}).get("schemas", {}))
        for path, calls in d["paths"].items():
            for method, call in calls.items():
                if method not in ("get", "post", "put", "patch", "delete"):
                    continue
                reply = []
                for code, r in call.get("responses", {}).items():
                    if code[0] in "23":
                        r = defs.get(r["$ref"].rsplit("/", 1)[-1], {}) if "$ref" in r else r
                        for part in [r, *(r.get("content") or {}).values()]:
                            reply += fields(part.get("schema"), defs)
                yield service, "", host, method.upper(), prefix + path, reply


def heroku(s, d, seen=()):
    """Its schema refers to single fields by their path."""
    if "$ref" in s:
        if s["$ref"] not in seen:
            seen += (s["$ref"],)
            node = d
            for step in s["$ref"].lstrip("#/").split("/"):
                node = node[step]
            yield from heroku(node, d, seen)
        return
    for name, p in (s.get("properties") or {}).items():
        yield name, ""
        yield from heroku(p, d, seen)
    if isinstance(s.get("items"), dict):
        yield from heroku(s["items"], d, seen)


def sdks(at):
    methods = r"\b(?:GET|POST|PUT|PATCH|DELETE)\b|(?<=\W)_?(?:get|post|put|patch|delete)(?=\W)"
    hole = r"\$?\{(?:[^{}]|\{[^{}]*\})*\}|\$\([^)]*\)|%[svd]|(?<=/):\w+"
    for service, host, prefix, spec, files, start, far in SDKS:
        chars = r"[\w./:{}$()\[\]%,&;+*=?' \"-]*?"
        token = re.compile(rf"(?P<m>{methods})|(?P<q>[\"'`])(?P<p>(?:{start}){chars})(?P=q)")
        if service == "neon":
            token = re.compile(r"@request (?P<m>[A-Z]+):(?P<q>)(?P<p>/\S*)")
        if service == "discord":
            token = re.compile(rf"(?P<m>{methods})|(?P<q>`)(?P<p>/[^`]*)`")
        found = set()
        for dir, _, names in os.walk(package(at, spec)):
            for name in names:
                file = f"{dir}/{name}"
                if "node_modules" in dir or not re.search(files, file):
                    continue
                text = open(file, errors="replace").read()
                if service == "slack":
                    calls = re.findall(r"bindApiCall\w*\(this, '([\w.]+)'", text)
                    found |= {(host, "POST", prefix + c) for c in calls}
                    continue
                if service == "twilio":
                    host, version = re.search(r"lib/rest/(\w+)/(\w+)", file).groups()
                    prefix = "/" + version.replace("v2010", "2010-04-01")
                    host += ".twilio.com"
                last, path = None, None
                for m in token.finditer(text):
                    if service == "neon":
                        found.add((host, m["m"], prefix + m["p"]))
                    elif m["m"] and far > 0:
                        last = m["m"], m.end()
                    elif m["m"]:
                        if path and m.start() - path[1] <= -far:
                            found.add((host, m["m"].strip("_").upper(), path[0]))
                            path = path if far < -5000 else None
                    else:
                        p = re.sub(r"\{\?[^}]*\}$", "", m["p"])
                        p = re.sub(r"^\{(\+baseurl|self\.endpoint)\}", "", p)
                        p = re.sub(hole, "{x}", p).split("?")[0]
                        path = prefix + ("" if p[:1] == "/" or prefix[-1:] == "/" else "/") + p, m.end()
                        if far > 0 and last and m.start() - last[1] <= far:
                            found.add((host, last[0].strip("_").upper(), path[0]))
                            last = last if far > 5000 else None
        for host, method, path in sorted(found):
            path = re.sub(*KINDS.get(service, ("^$", "")), path)
            yield service, "", host, method, path, None


SOURCES = [google, openapi, sdks]


def table():
    src = open(os.path.join(os.path.dirname(__file__), "../src/gate/known.rs")).read()
    line = re.compile(r'^    \("([^"]*)", "([WR*])", "(/[^"]*)"\),$', re.M)
    glob = lambda p: re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    out = []
    for host, kind, paths in line.findall(src):
        for path in paths.split(" "):
            parts = [p for p in path.split("/") if p]
            body = "".join("(/[^/]+)*" if p == "**" else "/" + glob(p) for p in parts)
            out.append((re.compile(re.escape(host).replace(r"\*", ".*")), kind, re.compile(body or "/")))
    return out


def refused(rules, host, method, path):
    kind = {"GET": "R", "HEAD": "R", "DELETE": "", "OPTIONS": ""}.get(method, "W")
    path = re.sub("/+", "/", path.lower()).rstrip("/") or "/"
    return any(
        k in ("*", kind) and h.fullmatch(host) and p.fullmatch(path) for h, k, p in rules
    )


def find(at, everything):
    rules, rows, seen, reasons = table(), [], set(), set()
    out = open(everything, "w") if everything else None
    for source in SOURCES:
        for service, version, host, method, path, reply in source(at):
            sample = re.sub(r"\{[^}]*\}", "x", path)
            if out:
                print(service, method, host + sample, sep="\t", file=out)
            if reply is None:
                keys = [m[0] for m in [KEY_PATH.search(path)] if m and method != "DELETE"]
            else:
                keys = sorted(
                    {n for n, d in reply if KEY.search(n) and not PLAIN.search(n) and not HIDDEN.search(d)}
                )
            if refused(rules, host, method, sample):
                # Versions of one call count once.
                same = service, method, re.sub(r"/v\d\w*/", "/", path, count=1)
                if same not in seen and method != "DELETE":
                    seen.add(same)
                    rows.append((service, "refuse", method, host + sample, ",".join(keys[:3])))
                continue
            for key in keys:
                call = f"{method} {path}"
                why = next(
                    (w for s, c, f, w in OPEN if re.fullmatch(s, service) and re.search(c, call) and re.search(f, key, re.I)),
                    None,
                )
                if why is None:
                    print("look:", service, version, call, key, file=sys.stderr)
                elif (service, why) not in reasons:
                    reasons.add((service, why))
                    rows.append((service, "open", method, host + sample, f"{key}: {why}"))
    print("# What scripts/key-calls.py finds. Do not edit.")
    for row in sorted(rows):
        print(*row, sep="\t")


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] == "fetch":
        fetch(sys.argv[2])
    elif len(sys.argv) in (3, 4) and sys.argv[1] == "find":
        find(sys.argv[2], sys.argv[3] if len(sys.argv) == 4 else None)
    else:
        sys.exit(__doc__)
