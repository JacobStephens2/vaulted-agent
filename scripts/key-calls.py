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

GOOGLE = "https://www.googleapis.com/discovery/v1/apis"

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

    with concurrent.futures.ThreadPoolExecutor(8) as pool:
        for problem in filter(None, pool.map(one, apis)):
            print(problem, file=sys.stderr)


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


SOURCES = [google]


def table():
    src = open(os.path.join(os.path.dirname(__file__), "../src/gate/known.rs")).read()
    line = re.compile(r'^    \("([^"]*)", "([WR*])", "(/[^"]*)"\),$', re.M)
    glob = lambda p: re.escape(p).replace(r"\*\*", ".*").replace(r"\*", "[^/]*")
    out = []
    for host, kind, path in line.findall(src):
        parts = [p for p in path.split("/") if p]
        last = parts and parts[-1] == "**"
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
