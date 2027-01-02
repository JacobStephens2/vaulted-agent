#!/usr/bin/env bash
# The gate end to end, on a real machine with real accounts (ADR 0007).
#
# Needs root on a throwaway Linux machine without vaulted-agent: it creates
# accounts, writes /etc/vaulted-agent, /etc/sudoers.d and /usr/local/bin, and
# removes all of it at the end.
#
#   cargo build && sudo tests/gate_e2e.sh target/debug/vaulted-agent
set -euo pipefail

BIN=$(realpath "${1:-target/debug/vaulted-agent}")
AGENT=${VA_E2E_AGENT:-va-e2e-agent}
GATE=${VA_E2E_GATE:-va-e2e-gate}
CALLER=${VA_E2E_CALLER:-va-e2e-caller}
ETC=/etc/vaulted-agent
VA=/usr/local/bin/vaulted-agent
LINK=/usr/local/bin/e2e-conductor
RULE=/etc/sudoers.d/vaulted-agent-gate
EXTRA=/etc/sudoers.d/vaulted-agent-e2e
PASS=/usr/local/bin/pass
TOKEN="ops_e2e-manager-token-$RANDOM$RANDOM"
KEY="sk-proj-E2Ekey$RANDOM$RANDOM$RANDOM"

die() { printf 'FAILED: %s\n' "$*" >&2; exit 1; }
ok() { printf 'ok: %s\n' "$*"; }
[[ $(id -u) == 0 ]] || die "run as root"
# With no network but loopback, so that nothing here can reach a real service.
if [[ -z ${VA_E2E_ALONE:-} ]]; then
  VA_E2E_ALONE=1 exec unshare -n "$0" "$@"
fi
python3 - <<'PY'
import fcntl, socket, struct
SIOCSIFFLAGS, UP_AND_RUNNING = 0x8914, 0x41
fcntl.ioctl(socket.socket(), SIOCSIFFLAGS, struct.pack("16sH14x", b"lo", UP_AND_RUNNING))
PY
[[ -z $(ls /sys/class/net 2>/dev/null | grep -vx lo) || $(wc -l < /proc/net/route) -le 1 ]] || die "there is a network"
for p in "$ETC" "$VA" "$RULE" "$LINK" "$PASS"; do
  [[ ! -e $p ]] || die "$p exists; this test needs a machine without vaulted-agent"
done
for u in "$AGENT" "$GATE" "$CALLER"; do
  ! id "$u" >/dev/null 2>&1 || die "account $u exists"
done

WORK=$(mktemp -d)
chmod 755 "$WORK"
made_group=
google=
cleanup() {
  [[ -z $google ]] || kill "$google" 2>/dev/null || true
  for u in "$AGENT" "$GATE" "$CALLER"; do
    pkill -9 -u "$u" 2>/dev/null || true
  done
  sleep 0.3
  rm -rf "$ETC" "$VA" "$LINK" "$RULE" "$EXTRA" "$WORK" "$PASS"
  find /tmp -maxdepth 1 -name 'va-gate-*' -nouser -o -maxdepth 1 -name 'va-gate-*' -user "$GATE" 2>/dev/null \
    | xargs -r rm -rf || true
  for u in "$AGENT" "$GATE" "$CALLER"; do userdel -r "$u" >/dev/null 2>&1 || true; done
  [[ -z $made_group ]] || groupdel docker || true
}
trap cleanup EXIT

as() { local u=$1; shift; (cd / && sudo -n -H -u "$u" -- "$@"); }
gates() { pgrep -u "$GATE" -f 'gate serve' || true; }
dirs() { find /tmp -maxdepth 1 -name 'va-gate-*' -user "$GATE"; }
# Wait until a command succeeds, at most five seconds.
soon() { local n; for n in $(seq 50); do "$@" && return 0; sleep 0.1; done; return 1; }
no_session() { [[ -z $(gates) && -z $(dirs) ]]; }
a_session() { [[ -n $(gates) && -n $(dirs) ]]; }
# Must fail, and must not print a key while doing so.
refused() {
  local out
  if out=$("$@" 2>&1); then die "worked but should not: $* -> $out"; fi
  [[ $out != *"$TOKEN"* && $out != *"$KEY"* ]] || die "a key was printed by: $*"
  printf '%s' "$out"
}

# --- a machine that has been used without a gate --------------------------
useradd -m -s /bin/bash "$AGENT"
useradd -m -s /bin/bash "$CALLER"
install -m 755 "$BIN" "$VA"
install -d -m 755 "$ETC" "$ETC/harnesses.d" "$ETC/manifests"
printf 'auth_mode = file\ndefault_backend = plainfile\n' > "$ETC/defaults.conf"
printf 'OP_SERVICE_ACCOUNT_TOKEN=%s\n' "$TOKEN" > "$ETC/op.env"
chown "root:$AGENT" "$ETC/op.env"; chmod 640 "$ETC/op.env"
printf 'OPENAI_API_KEY=%s\nMYSTERY=other-%s\n' "$KEY" "$KEY" > "$ETC/manifests/keys.env"
chown "root:$AGENT" "$ETC/manifests/keys.env"; chmod 640 "$ETC/manifests/keys.env"
printf 'A=op://Vault/item/field\n' > "$ETC/manifests/refs.env"
printf 'manifest = keys.env\ncommand = bash\n' > "$ETC/harnesses.d/e2e.conf"
# References that are closed to others, as some installs keep them.
printf '#!/bin/sh\nprintf "%%s\\n" "%s"\n' "$KEY" > "$PASS"; chmod 755 "$PASS"
printf 'OPENAI_API_KEY=store/openai\n' > "$ETC/manifests/closed.env"; chmod 600 "$ETC/manifests/closed.env"
printf 'backend = pass\nmanifest = closed.env\ncommand = bash\n' > "$ETC/harnesses.d/closed.conf"
chown "root:$AGENT" "$ETC/manifests"; chmod 750 "$ETC/manifests"
chmod 644 "$ETC"/defaults.conf "$ETC"/harnesses.d/* "$ETC/manifests/refs.env"

[[ $(as "$AGENT" "$VA" e2e -c 'echo $OPENAI_API_KEY') == "$KEY" ]] || die "no launch without a gate"

# --- accounts that cannot be used -----------------------------------------
setup() { SUDO_USER="$AGENT" "$VA" setup gate --gate-user "$GATE" --yes "$@"; }
printf '%s ALL=(ALL) NOPASSWD: ALL\n' "$AGENT" > "$EXTRA"; chmod 440 "$EXTRA"
[[ $(refused setup) == *"as good as root"*"--agent-user"* ]] || die "NOPASSWD: ALL"
rm "$EXTRA"
getent group docker >/dev/null || { groupadd docker; made_group=yes; }
usermod -aG docker "$AGENT"
[[ $(refused setup) == *docker* ]] || die "docker group"
gpasswd -d "$AGENT" docker >/dev/null
id "$GATE" >/dev/null 2>&1 && die "a refused set-up created an account"
[[ $(refused as "$AGENT" "$VA" setup gate) == *"sudo vaulted-agent setup gate"* ]] || die "not root"
ok "unfit accounts are refused and nothing is changed"

# --- set-up -----------------------------------------------------------------
out=$(setup) || die "setup gate: $out"
[[ $out == *"Self-test passed"* ]] || die "no self-test: $out"
printf '%s\n' "$out"
out=$(setup)
[[ $out == *"in place already"*"Self-test passed"* ]] || die "second run changed something: $out"
for f in op.env manifests/keys.env; do
  [[ $(stat -c '%U %a' "$ETC/$f") == "$GATE 600" ]] || die "$f is $(stat -c '%U %a' "$ETC/$f")"
done
[[ $(stat -c '%U %a' "$ETC/manifests/refs.env") == "root 644" ]] || die "refs.env was changed"
[[ $(stat -c '%U:%G %a' "$ETC/manifests/closed.env") == "root:$GATE 640" ]] || die "closed.env"
[[ $(stat -c '%U:%G %a' "$ETC/manifests") == "root:$AGENT 751" ]] || die "the manifest directory"
[[ ! -e $ETC/harnesses.d/gate-self-test.conf ]] || die "the self-test was left behind"
visudo -c >/dev/null || die "sudoers"
ok "setup gate, twice"

# --- what the agent gets, and what it can get at ----------------------------
env=$(as "$AGENT" "$VA" e2e -c 'env; cat /proc/[0-9]*/environ 2>/dev/null | tr "\0" "\n"' 2>&1)
[[ $env == *OPENAI_API_KEY=sk-proj-* && $env == *MYSTERY=va* ]] || die "no stand-ins: $env"
[[ $env != *"$KEY"* && $env != *"$TOKEN"* ]] || die "a key reached the agent"
refused as "$AGENT" cat "$ETC/op.env" >/dev/null
refused as "$AGENT" cat "$ETC/manifests/keys.env" >/dev/null
refused as "$AGENT" sudo -n -u "$GATE" cat "$ETC/op.env" >/dev/null
refused as "$AGENT" sudo -n -u "$GATE" "$VA" run --backend plainfile -m keys.env -- env >/dev/null
refused as "$AGENT" sudo -n -u "$GATE" "$VA" secrets which >/dev/null
# Asking the gate itself, with every trick its arguments allow.
serve() { as "$AGENT" bash -c 'echo "{\"pid\":$$}" | sudo -n -u "$0" "$@"; exit ${PIPESTATUS[1]}' "$GATE" "$VA" gate serve "$@"; }
[[ $(serve e2e) == '{"env"'* ]] || die "gate serve does not answer"
for m in "$ETC/op.env" ../op.env "$ETC/manifests/../op.env" /etc/shadow /etc/passwd; do
  for b in plainfile onepassword pass bitwarden; do
    refused serve --backend "$b" -m "$m" >/dev/null
  done
  refused serve e2e -m "$m" >/dev/null
done
# A file of keys read as if it held references.
for b in onepassword pass bitwarden; do
  refused serve --backend "$b" -m keys.env >/dev/null
done
for a in "" "../e2e" "/etc/passwd" "-m" "--off" "e2e extra" "e2e --backend"; do
  # shellcheck disable=SC2086
  refused serve $a >/dev/null
done
printf '%s=x\n' "$KEY" > "$ETC/manifests/broken.env"; chown "$GATE" "$ETC/manifests/broken.env"; chmod 600 "$ETC/manifests/broken.env"
refused serve e2e -m broken.env >/dev/null
rm "$ETC/manifests/broken.env"
refused as "$AGENT" bash -c 'echo "{\"pid\":1}" | sudo -n -u "$0" "$1" gate serve e2e' "$GATE" "$VA" >/dev/null
refused as "$AGENT" sudo -n -u "$GATE" LD_PRELOAD=/tmp/x.so "$VA" gate serve e2e >/dev/null
ok "the agent has no way to a key"

# A Harness's own Manifest may be closed. One the agent picks may not.
out=$(as "$AGENT" "$VA" closed -c 'echo $OPENAI_API_KEY' 2>&1) || die "a closed refs file: $out"
[[ $out == sk-proj-* && $out != *"$KEY"* ]] || die "a closed refs file: $out"
as "$AGENT" "$VA" -m closed.env closed -c true 2>/dev/null || die "-m with the harness's own file"
[[ $(refused serve --backend pass -m closed.env) == *"chosen with -m"* ]] || die "-m closed.env"
refused as "$AGENT" cat "$ETC/manifests/closed.env" >/dev/null
chmod 600 "$ETC/manifests/closed.env"
[[ $(refused as "$AGENT" "$VA" closed -c true) == *"sudo vaulted-agent setup gate"* ]] || die "unreadable refs"
[[ $(refused as "$AGENT" "$VA" doctor) == *"$GATE cannot read $ETC/manifests/closed.env"* ]] || die "doctor on unreadable refs"
chmod 640 "$ETC/manifests/closed.env"
ok "a closed refs file"

# --- a Google service account, named by its key file ---------------------------
openssl genrsa -out "$WORK/real.pem" 2048 2>/dev/null
openssl rsa -in "$WORK/real.pem" -pubout -out "$WORK/real.pub" 2>/dev/null
openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=e2e-ca \
  -keyout "$WORK/ca.key" -out "$ETC/e2e-ca.pem" 2>/dev/null
openssl req -newkey rsa:2048 -nodes -subj /CN=google -keyout "$WORK/tls.key" -out "$WORK/tls.csr" 2>/dev/null
openssl x509 -req -in "$WORK/tls.csr" -CA "$ETC/e2e-ca.pem" -CAkey "$WORK/ca.key" -CAcreateserial \
  -days 2 -extfile <(echo 'subjectAltName=DNS:*.googleapis.com') -out "$WORK/tls.pem" 2>/dev/null
chmod 600 "$WORK"/*.key "$WORK/real.pem"; chmod 644 "$ETC/e2e-ca.pem"
cat > "$WORK/google.py" <<'PY'
"""Google's token service and storage (serve), and a program with a key file (use)."""
import base64, http.server, json, os, ssl, subprocess, sys, tempfile, time, urllib.parse, urllib.request

ASK = "https://oauth2.googleapis.com/token"
GRANT = "urn:ietf:params:oauth:grant-type:jwt-bearer"
work = os.path.dirname(os.path.realpath(__file__))

def b64(b):
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode()

def openssl(text, *args):
    return subprocess.run(["openssl", "dgst", "-sha256", *args], input=text.encode(), capture_output=True)

class Google(http.server.BaseHTTPRequestHandler):
    token = "ya29.E2E" + os.urandom(20).hex()

    def log_message(self, *args):
        pass

    def answer(self, status, body):
        self.send_response(status)
        self.end_headers()
        self.wfile.write(json.dumps(body).encode())

    def do_POST(self):
        body = self.rfile.read(int(self.headers["Content-Length"])).decode()
        text, signature = urllib.parse.parse_qs(body)["assertion"][0].rsplit(".", 1)
        with tempfile.NamedTemporaryFile() as f:
            f.write(base64.urlsafe_b64decode(signature + "=="))
            f.flush()
            good = openssl(text, "-verify", work + "/real.pub", "-signature", f.name).returncode == 0
        self.answer(200 if good else 400, {"access_token": self.token} if good else {"error": "invalid_grant"})

    def do_GET(self):
        sent = self.headers.get("Authorization", "")
        self.answer(200 if sent == "Bearer " + self.token else 401, {"you": sent})

def serve():
    s = http.server.ThreadingHTTPServer(("127.0.0.2", 443), Google)
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    c.load_cert_chain(work + "/tls.pem", work + "/tls.key")
    s.socket = c.wrap_socket(s.socket, server_side=True)
    s.serve_forever()

def use():
    path = os.environ["GOOGLE_APPLICATION_CREDENTIALS"]
    account = json.load(open(path))
    head, claims = {"alg": "RS256"}, {"iss": account["client_email"], "aud": ASK}
    claims["exp"] = int(time.time()) + 3600
    text = ".".join(b64(json.dumps(part).encode()) for part in (head, claims))
    with tempfile.NamedTemporaryFile("w") as f:
        f.write(account["private_key"])
        f.flush()
        jwt = text + "." + b64(openssl(text, "-sign", f.name).stdout)
    form = urllib.parse.urlencode({"grant_type": GRANT, "assertion": jwt}).encode()
    token = json.load(urllib.request.urlopen(ASK, form))["access_token"]
    ask = urllib.request.Request("https://storage.googleapis.com/b", headers={"Authorization": "Bearer " + token})
    answer = urllib.request.urlopen(ask)
    print(path, token, answer.status, answer.read().decode(), open(path).read())

{"serve": serve, "use": use}[sys.argv[1]]()
PY
python3 - "$WORK/real.pem" > "$ETC/google.json" <<'PY'
import json, sys
print(json.dumps({"type": "service_account", "client_email": "e2e@p.example",
    "private_key": open(sys.argv[1]).read(), "token_uri": "https://oauth2.googleapis.com/token"}))
PY
printf 'GOOGLE_APPLICATION_CREDENTIALS=%s\n' "$ETC/google.json" > "$ETC/manifests/google.env"
printf 'manifest = google.env\ncommand = python3\n' > "$ETC/harnesses.d/google.conf"
chown "$GATE" "$ETC/google.json" "$ETC/manifests/google.env"
chmod 600 "$ETC/google.json" "$ETC/manifests/google.env"; chmod 644 "$ETC/harnesses.d/google.conf"
cp -p "$ETC/gate.conf" "$WORK/gate.conf"
printf 'ca = %s for *\nresolve = %s = 127.0.0.2\nresolve = %s = 127.0.0.2\n' "$ETC/e2e-ca.pem" \
  oauth2.googleapis.com storage.googleapis.com >> "$ETC/gate.conf"
python3 "$WORK/google.py" serve & google=$!
soon bash -c 'exec 3<>/dev/tcp/127.0.0.2/443' 2>/dev/null || die "the test's own service"
out=$(as "$AGENT" "$VA" google "$WORK/google.py" use 2>&1) || die "a key file: $out"
[[ $out == /tmp/va-gate-*/google.json\ va*\ 200\ *'"you": "Bearer ****'* ]] || die "a key file: $out"
[[ $out != *ya29.E2E* && $out != *"$(sed -n 5p "$WORK/real.pem")"* ]] || die "a key reached the agent"
refused as "$AGENT" cat "$ETC/google.json" >/dev/null
chmod 644 "$ETC/google.json"
[[ $(refused as "$AGENT" "$VA" google -c 1) == *"google.json, which is not closed"* ]] || die "an open key file"
chmod 600 "$ETC/google.json"
# gcloud prefers these to HTTPS_PROXY.
printf 'manifest = keys.env\ncommand = bash\nkeep = CLOUDSDK_PROXY_PORT\n' > "$ETC/harnesses.d/google.conf"
out=$(as "$AGENT" env CLOUDSDK_PROXY_PORT=1 "$VA" google -c 'echo $HTTPS_PROXY $CLOUDSDK_PROXY_ADDRESS:$CLOUDSDK_PROXY_PORT' 2>/dev/null)
[[ $out == "http://${out#* } ${out#* }" ]] || die "gcloud would not use the gate: $out"
kill "$google"; google=
cp -p "$WORK/gate.conf" "$ETC/gate.conf"
rm "$ETC/google.json" "$ETC/e2e-ca.pem" "$ETC/manifests/google.env" "$ETC/harnesses.d/google.conf"
ok "a Google service account, named by its key file"

# --- launches that must not happen -------------------------------------------
refused "$VA" e2e -c true >/dev/null
chmod 644 "$ETC/op.env"; refused as "$AGENT" "$VA" e2e -c true >/dev/null; chmod 600 "$ETC/op.env"
chmod 664 "$ETC/harnesses.d/e2e.conf"; refused as "$AGENT" "$VA" e2e -c true >/dev/null; chmod 644 "$ETC/harnesses.d/e2e.conf"
chown "$AGENT" "$ETC/manifests"; refused as "$AGENT" "$VA" e2e -c true >/dev/null; chown root "$ETC/manifests"
if command -v setfacl >/dev/null; then
  setfacl -m "u:$AGENT:rwx" "$ETC/manifests"; refused as "$AGENT" "$VA" e2e -c true >/dev/null
  setfacl -b "$ETC/manifests"; chmod 751 "$ETC/manifests"
fi
printf '%s ALL=(root) NOPASSWD: /bin/bash\n' "$AGENT" > "$EXTRA"; chmod 440 "$EXTRA"
[[ $(refused as "$AGENT" "$VA" e2e -c true) == *"/bin/bash as root"* ]] || die "a root shell"
rm "$EXTRA"
as "$AGENT" "$VA" e2e -c true 2>/dev/null || die "a repaired machine does not launch"
ok "an unsafe machine is refused"

# --- the life of a session ----------------------------------------------------
soon no_session || die "a session outlived its agent: $(gates) $(dirs)"
start() { as "$AGENT" "$VA" e2e -c 'exec sleep 300' >/dev/null 2>&1 & soon a_session || die "no session"; }
agent_pid() { pgrep -u "$AGENT" -x sleep; }
start; soon agent_pid >/dev/null
kill -STOP "$(agent_pid)"; sleep 1; a_session || die "a stopped agent lost its session"
# sudo stopped itself along with its command, so wake this test's one too.
kill -CONT "$(agent_pid)"; kill -CONT "$(ps -o ppid= -p "$(agent_pid)" | tr -d ' ')"
kill -9 "$(agent_pid)"; soon no_session || die "kill -9 of the agent leaves $(gates) $(dirs)"
wait || true
start; soon agent_pid >/dev/null
kill -9 $(gates); soon test -z "$(gates)"
[[ -n $(dirs) ]] || die "expected a stale directory"
stale=$(dirs)
stale_pid=${stale#/tmp/va-gate-}; stale_pid=${stale_pid%%-*}
# Until its parent has collected it, a killed process still counts as there.
soon test ! -e "/proc/$stale_pid" || die "the killed gate $stale_pid is still there: $(ps -o pid,ppid,stat,args -p "$stale_pid")"
as "$AGENT" "$VA" e2e -c true 2>/dev/null
[[ ! -e $stale ]] || die "a killed gate's directory was not swept"
kill -9 "$(agent_pid)"; wait || true
# The launcher goes away before it has read the answer, or before asking.
as "$AGENT" bash -c 'echo "{\"pid\":$$}" | sudo -n -u "$0" "$1" gate serve e2e | true' "$GATE" "$VA" 2>/dev/null || true
as "$AGENT" bash -c 'sudo -n -u "$0" "$1" gate serve e2e </dev/null' "$GATE" "$VA" 2>/dev/null && die "served nobody"
soon no_session || die "a dead launcher leaves $(gates) $(dirs)"
# In a terminal: Ctrl-C reaches the agent and not the gate; closing it ends both.
cat > "$WORK/terminal.py" <<'PY'
import os, pty, subprocess, sys, time
agent, va, gate = sys.argv[1:4]
def sessions():
    return subprocess.run(["pgrep", "-u", gate, "-f", "gate serve"], capture_output=True).stdout
pid, fd = pty.fork()
if pid == 0:
    os.chdir("/")  # where the agent's account may be
    os.execvp("sudo", ["sudo", "-n", "-H", "-u", agent, "--", va, "e2e", "-c",
        "trap 'echo caught' INT; echo ready; while :; do sleep 0.2; done"])
def until(word):
    seen = b""
    while word not in seen:
        try:
            seen += os.read(fd, 4096)
        except OSError:
            sys.exit(f"ended before {word}: {seen.decode(errors='replace')}")
until(b"ready")
assert sessions(), "no session"
os.write(fd, b"\x03")
until(b"caught")
time.sleep(0.5)
assert sessions(), "Ctrl-C ended the gate"
os.close(fd)
for _ in range(50):
    if not sessions():
        break
    time.sleep(0.1)
else:
    sys.exit("closing the terminal leaves the gate")
PY
python3 "$WORK/terminal.py" "$AGENT" "$VA" "$GATE" || die "terminal"
soon no_session || die "a closed terminal leaves $(gates) $(dirs)"
ok "a session ends with its agent, however that ends"

# --- the other commands ---------------------------------------------------------
[[ $(refused as "$AGENT" "$VA" secrets validate) == *"sudo vaulted-agent secrets validate"* ]] || die "validate"
"$VA" secrets validate e2e >/dev/null || die "validate as root"
out=$("$VA" secrets which)
[[ $out == *"OPENAI_API_KEY -> https://api.openai.com"* ]] || die "which: $out"
out=$(as "$AGENT" "$VA" secrets which 2>&1) || true
[[ $out == *"sudo vaulted-agent secrets which"* && $out != *"$KEY"* ]] || die "which as the agent: $out"
"$VA" auth-mode file >/dev/null
out=$(as "$AGENT" "$VA" doctor) || die "doctor: $out"
[[ $out == *"op.env: closed"* && $out == *"sudo rule: ok"* && $out == *"manifest closed to agents"* ]] || die "doctor: $out"
chmod 640 "$ETC/op.env"
[[ $(refused as "$AGENT" "$VA" doctor) == *"holds keys and other accounts may read it"* ]] || die "doctor on an open file"
out=$(SUDO_USER="$AGENT" "$VA" setup gate --yes)
[[ $out == *"give $ETC/op.env to $GATE"* ]] || die "setup does not repair: $out"
ok "the other commands"

# --- a dedicated account and a conductor link -----------------------------------
ln -s "$VA" "$LINK"
printf '%s ALL=(%s) NOPASSWD: %s\n' "$CALLER" "$AGENT" "$LINK" > "$EXTRA"; chmod 440 "$EXTRA"
"$VA" setup gate --agent-user "$AGENT" --yes < /dev/null >/dev/null || die "setup with a service user"
grep -q "^service_user = $AGENT" "$ETC/defaults.conf" || die "service_user is not set"
[[ $(as "$CALLER" "$LINK" -c 'id -un; echo $OPENAI_API_KEY') == "$AGENT"$'\n'sk-proj-* ]] || die "conductor link"
refused as "$CALLER" "$VA" e2e -c true >/dev/null
refused serve --backend plainfile -m keys.env >/dev/null
refused serve e2e -m keys.env >/dev/null
refused as "$CALLER" env VAULTED_AGENT_NO_REEXEC=1 "$VA" e2e -c true >/dev/null
ok "a service user, reached through a conductor link"

# --- back --------------------------------------------------------------------------
"$VA" setup gate --off >/dev/null
[[ ! -e $RULE ]] || die "the sudo rule stayed"
[[ $(stat -c '%U:%G %a' "$ETC/op.env") == "root:$AGENT 640" ]] || die "op.env: $(stat -c '%U:%G %a' "$ETC/op.env")"
[[ $(stat -c '%U:%G %a' "$ETC/manifests/keys.env") == "root:$AGENT 640" ]] || die "keys.env"
[[ $(stat -c '%U:%G %a' "$ETC/manifests/closed.env") == "root:root 600" ]] || die "closed.env is not given back"
[[ $(stat -c '%a' "$ETC/manifests") == 750 ]] || die "the manifest directory is not given back"
! grep -q 'gate_user\|service_user' "$ETC/defaults.conf" || die "defaults.conf keeps the gate"
[[ $(as "$AGENT" "$VA" e2e -c 'echo $OPENAI_API_KEY') == "$KEY" ]] || die "no launch after --off"
ok "setup gate --off"
soon no_session || die "left behind: $(gates) $(dirs)"
printf 'The gate works on this machine.\n'
