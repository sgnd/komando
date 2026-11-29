# shellcheck shell=bash
# Logging in, as a person at a real terminal: every question a server's
# login asks (the password, a one-time code), a refused login, a wrong
# key, Ctrl-C, and an AI agent that is refused; the kept login
# (`komando test NAME`) an agent then uses, and its end (`test NAME --end`);
# the login-ask servers; and the cloud login (`komando login aws`,
# `logout aws`) against the lab's fake IAM Identity Center (test/e2e/sso).
# Servers: direct (password agentpass), otp (agentpass, then a code from
# the lab's own TOTP secret). No typed password, code or token may show on
# the screen, in the logs, the state or the audit log.
# Names start with t-login; everything is removed at the end.
L="t-login-$$"
set +e
# at TEXT ANSWER... -- ARGS...: komando ARGS at a terminal, each TEXT shown answered with ANSWER
at() {
  local a=()
  while [ "$1" != -- ]; do a+=("$1"); shift; done
  shift
  ptyexpect "${a[@]}" -- env NO_COLOR=1 TERM=dumb "$K" -o text "$@" | tr -d '\r'
}
# agent_at ARGS...: komando ARGS as an AI agent at a terminal
agent_at() {
  ptyexpect -- env CLAUDECODE=1 KOMANDO_NO_DIALOG=1 KOMANDO_E2E_ACCOUNT_HOME="$AGENT_HOME" HOME="$AGENT_HOME" \
    NO_COLOR=1 TERM=dumb "$K" -o text "$@" | tr -d '\r'
}
# totp: the otp server's code now (its lab secret, RFC 6238)
totp() {
  python3 -I -c 'import base64, hmac, struct, time
h = hmac.new(base64.b32decode("JBSWY3DPEHPK3PXP"), struct.pack(">Q", int(time.time()) // 30), "sha1").digest()
o = h[-1] & 15
print("%06d" % ((struct.unpack(">I", h[o:o + 4])[0] & 0x7fffffff) % 1000000))'
}
shows() { grep -qF -- "$1" <<<"$2" && echo True || echo False; } # shows TEXT SCREEN
# audited NAME: the audit log has a record of the command or event NAME
audited() { audit_text | jget "any('$1' in (e.get('command'), e.get('event')) for e in d['data']['entries'])"; }
kept() { $K status | jget "'$1' in [l['host'] for l in d['data']['logins']]"; }
agent_reads() { A host ssh exec "$1" --read-only -- echo agent-in </dev/null | jget 'd["ok"] and d["data"]["results"][0]["stdout"].strip()'; }
SEEN="$TMP/login-screens" # every screen of this check, for the leak checks at the end
: >"$SEEN"
wait_port "$E2E_SSH_OTP"
wait_port "$E2E_SSO"

echo "==> a server's password, typed at the terminal"
q $K host ssh add "$L-pw" "agent@127.0.0.1:$E2E_SSH_DIRECT"
O=$(A test "$L-pw" </dev/null)
check "login: an agent gets no login without a person" NO_AUTH "$(jget 'd["error"]["code"]' <<<"$O")"
check "login: the agent's hint names komando test" True "$(jget "'komando test $L-pw' in d['error']['hint']" <<<"$O")"
O=$(agent_at test "$L-pw"); RC=$?
echo "$O" >>"$SEEN"
check "login: an agent at a terminal is never asked" 0 "$(grep -c "$L-pw: Password" <<<"$O")"
check "login: the agent at a terminal stops (4)" 4 "$RC"
check "login: the agent kept nothing" False "$(kept "$L-pw")"
O=$(at "$L-pw: Password" 'wrongpass1\r' -- test "$L-pw"); RC=$?
echo "$O" >>"$SEEN"
check "login: test asks the password" 1 "$(grep -c "$L-pw: Password" <<<"$O")"
check "login: a refused password is AUTH_FAILED (4)" "4 True" "$RC $(shows AUTH_FAILED "$O")"
check "login: a refused login keeps nothing" False "$(kept "$L-pw")"
O=$(at "$L-pw: Password" '\x03' -- test "$L-pw"); RC=$?
echo "$O" >>"$SEEN"
check "login: Ctrl-C at the question stops it" "True True" "$([ "$RC" -ne 0 ] && echo True || echo False) $(grep -q -E 'CANCELLED|Stopped \(Ctrl-C\)' <<<"$O" && echo True || echo False)"
check "login: Ctrl-C keeps nothing" False "$(kept "$L-pw")"
O=$(at "$L-pw: Password" 'agentpass\r' -- test "$L-pw"); RC=$?
echo "$O" >>"$SEEN"
check "login: the right password keeps the login" 0 "$RC"
check "login: status lists the kept login" True "$(kept "$L-pw")"
check "login: an agent uses the kept login" agent-in "$(agent_reads "$L-pw")"
O=$(at -- test "$L-pw" --end); RC=$?
check "login: test --end ends it" "0 True" "$RC $(shows "ended the kept session of $L-pw" "$O")"
check "login: after the end status lists nothing" False "$(kept "$L-pw")"
check "login: after the end the agent is out" False "$(A host ssh exec "$L-pw" --read-only -- true </dev/null | jget 'd["ok"]')"
check "login: the audit log has the kept login and its end" "True True" "$(audited login.host) $(audited test.end)"

echo "==> a two-factor server: the password, then a one-time code"
q $K host ssh add "$L-2fa" "agent@127.0.0.1:$E2E_SSH_OTP"
# PAM may put a line of its own before a question: match the question alone
O=$(at "Password:" 'agentpass\r' "Verification code:" "$(totp)\\r" -- test "$L-2fa"); RC=$?
echo "$O" >>"$SEEN"
check "login: test asks the password, then the code" "1 1 True" "$(grep -c "Password:" <<<"$O") $(grep -c "Verification code:" <<<"$O") $(shows "$L-2fa: " "$O")"
check "login: both answers keep the login" "0 True" "$RC $(kept "$L-2fa")"
check "login: an agent uses the two-factor login" agent-in "$(agent_reads "$L-2fa")"
q $K test "$L-2fa" --end
printf %s agentpass | q $K credential password add "$L-2fa-pass"
q $K host ssh edit "$L-2fa" --credential "$L-2fa-pass"
O=$(A test "$L-2fa" </dev/null)
check "login: an agent cannot answer the code" AUTH_FAILED "$(jget 'd["error"]["code"]' <<<"$O")"
check "login: the agent hears it is a two-factor login" True "$(jget "'two-factor' in json.dumps(d) and 'komando test $L-2fa' in d['error']['hint']" <<<"$O")"
O=$(at "Verification code:" '000000\r' -- test "$L-2fa"); RC=$?
echo "$O" >>"$SEEN"
check "login: with a stored password only the code is asked" "0 1" "$(grep -c "Password:" <<<"$O") $(grep -c "Verification code:" <<<"$O")"
check "login: a wrong code is AUTH_FAILED (4)" "4 True" "$RC $(shows AUTH_FAILED "$O")"
check "login: a wrong code keeps nothing" False "$(kept "$L-2fa")"
O=$(at "Verification code:" "$(totp)\\r" -- test "$L-2fa"); RC=$?
echo "$O" >>"$SEEN"
check "login: the right code keeps the login" "0 True" "$RC $(kept "$L-2fa")"
q $K test "$L-2fa" --end

echo "==> a wrong key"
q $K credential key create "$L-k"
q $K host ssh add "$L-key" "agent@127.0.0.1:$E2E_SSH_DIRECT" --key "$L-k"
O=$($K test "$L-key" </dev/null)
check "login: a key the server does not know is AUTH_FAILED" AUTH_FAILED "$(jget 'd["error"]["code"]' <<<"$O")"
check "login: the hint names authorized_keys" True "$(jget "'authorized_keys' in d['error']['hint']" <<<"$O")"
O=$(at "$L-key: Password" 'wrongpass2\r' -- test "$L-key"); RC=$?
echo "$O" >>"$SEEN"
check "login: after the refused key a person is asked the password" 1 "$(grep -c "$L-key: Password" <<<"$O")"
check "login: a refused key and password are AUTH_FAILED (4)" "4 True False" "$RC $(shows AUTH_FAILED "$O") $(kept "$L-key")"
q $K credential key install "$L-k" direct
O=$(at "$L-key: Password" 'agentpass\r' -- test "$L-key"); RC=$?
check "login: a key the server knows asks nothing" "0 0" "$RC $(grep -c "$L-key: Password" <<<"$O")"

echo "==> login ask: the password typed at every connect"
q $K host ssh add "$L-ask" "agent@127.0.0.1:$E2E_SSH_DIRECT" --login ask
O=$(at "$L-ask: Password" 'wrongpass3\r' -- host ssh exec "$L-ask" --read-only -- echo ask-ran); RC=$?
echo "$O" >>"$SEEN"
check "login: login ask refuses a wrong typed password (4)" "4 True" "$RC $(shows AUTH_FAILED "$O")"
check "login: nothing ran after the refused password" False "$(shows ask-ran "$O")"
O=$(at "$L-ask: Password" 'agentpass\r' -- test "$L-ask"); RC=$?
echo "$O" >>"$SEEN"
check "login: test keeps a login-ask server's login" "0 True" "$RC $(kept "$L-ask")"
check "login: an agent uses the kept login-ask login" agent-in "$(agent_reads "$L-ask")"
q $K test "$L-ask" --end
check "login: after the end the agent needs a person again" NEEDS_PERSON "$(A host ssh exec "$L-ask" --read-only -- true </dev/null | jget 'd["error"]["code"]')"
q $K host ssh add "$L-ask2" "agent@127.0.0.1:$E2E_SSH_OTP" --login ask
O=$(at "Password:" 'agentpass\r' "Verification code:" "$(totp)\\r" -- host ssh exec "$L-ask2" --read-only -- echo ask-2fa-ran); RC=$?
echo "$O" >>"$SEEN"
check "login: login ask on a two-factor server asks both" "1 1" "$(grep -c "Password:" <<<"$O") $(grep -c "Verification code:" <<<"$O")"
check "login: login ask with both answers runs the command" "0 True" "$RC $(shows ask-2fa-ran "$O")"

echo "==> komando login aws and logout aws (the lab's fake IAM Identity Center)"
export AWS_CONFIG_FILE="$TMP/aws-config" KOMANDO_E2E_SSO_OIDC="http://127.0.0.1:$E2E_SSO" KOMANDO_E2E_SSO="http://127.0.0.1:$E2E_SSO"
cat >"$AWS_CONFIG_FILE" <<'CFG'
[profile lab]
sso_start_url = https://lab.awsapps.example/start
sso_region = us-east-1
sso_account_id = 111122223333
sso_role_name = Lab

[profile lab-refused]
sso_start_url = https://refused.awsapps.example/start
sso_region = us-east-1
sso_account_id = 111122223333
sso_role_name = Lab
CFG
CACHE="$HOME/.aws/sso/cache"
O=$($K -o text login 2>&1)
check "login: komando login names login aws and komando test" "True True" "$(shows 'login aws' "$O") $(shows 'komando test' "$O")"
O=$($K -o text logout 2>&1)
check "login: komando logout names logout aws and test --end" "True True" "$(shows 'logout aws' "$O") $(shows 'komando test --end' "$O")"
check "login: an agent cannot log in to AWS" NEEDS_PERSON "$(A login aws --profile lab </dev/null | jget 'd["error"]["code"]')"
O=$(ptyexpect -- env CLAUDECODE=1 KOMANDO_NO_DIALOG=1 KOMANDO_E2E_ACCOUNT_HOME="$AGENT_HOME" HOME="$AGENT_HOME" NO_COLOR=1 TERM=dumb "$K" -o text login aws --profile lab | tr -d '\r'); RC=$?
check "login: an agent at a terminal cannot log in to AWS (6)" "6 False" "$RC $(shows 'confirm the code' "$O")"
check "login: a script cannot log in to AWS" NEEDS_PERSON "$($K login aws --profile lab </dev/null | jget 'd["error"]["code"]')"
check "login: login aws --dry-run names the sign-in page" "https://lab.awsapps.example/start NEEDS_PERSON" "$(A login aws --profile lab --dry-run </dev/null | jget 'd["data"]["sso_start_url"] + " " + d["meta"]["would_be_blocked"]["code"]')"
check "login: nothing was saved before a person logged in" 0 "$(find "$CACHE" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
O=$(ptyexpect -- env NO_COLOR=1 TERM=dumb "$K" -o text login aws --profile lab-refused | tr -d '\r'); RC=$?
echo "$O" >>"$SEEN"
check "login: a sign-in refused in the browser is AWS_FAILED (4)" "4 True" "$RC $(shows AWS_FAILED "$O")"
check "login: the refused sign-in saved nothing" 0 "$(find "$CACHE" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
O=$(ptyexpect -- env NO_COLOR=1 TERM=dumb "$K" -o text login aws --profile lab | tr -d '\r'); RC=$?
echo "$O" >>"$SEEN"
check "login: login aws shows the code to confirm" True "$(shows 'confirm the code LABC-0DE1 at http://sso.lab.test/device' "$O")"
check "login: login aws logs in" 0 "$RC"
F=$(find "$CACHE" -name '*.json' 2>/dev/null)
check "login: the login is saved for this user only" "1 600" "$(echo "$F" | grep -c . ) $(stat -c %a "$F" 2>/dev/null)"
check "login: status lists the AWS login" True "$($K status | jget "any(l['sso_start_url'] == 'https://lab.awsapps.example/start' for l in d['data']['aws_logins'])")"
O=$(ptyexpect -- env NO_COLOR=1 TERM=dumb "$K" -o text logout aws --profile lab | tr -d '\r'); RC=$?
echo "$O" >>"$SEEN"
check "login: logout aws logs out" "0 True" "$RC $(shows 'logged out of AWS https://lab.awsapps.example/start (profiles: lab)' "$O")"
check "login: AWS ended the token too" False "$(shows 'could not be reached' "$O")"
check "login: the saved login is gone" 0 "$(find "$CACHE" -name '*.json' 2>/dev/null | wc -l | tr -d ' ')"
check "login: status lists no AWS login" 0 "$($K status | jget 'len(d["data"]["aws_logins"])')"
check "login: a second logout says there is no login" "[] ['lab']" "$($K logout aws --profile lab | jget 'str(d["data"]["logged_out"]) + " " + str(d["data"]["not_logged_in"])')"
check "login: the audit log has login.aws and logout.aws" "True True" "$(audited login.aws) $(audited logout.aws)"
unset AWS_CONFIG_FILE KOMANDO_E2E_SSO_OIDC KOMANDO_E2E_SSO

echo "==> nothing typed or given shows anywhere"
SECRETS='agentpass|wrongpass[0-9]|e2e-sso-(access|refresh)-token'
check "login: no typed password or token on any screen" 0 "$(grep -c -E "$SECRETS" "$SEEN")"
check "login: no typed password in the kept logins' logs" 0 "$(cat "$KOMANDO_HOME"/login/*.log 2>/dev/null | grep -c -E "$SECRETS")"
check "login: no typed password or token in state or audit" 0 "$({ inventory_text; audit_text; } | grep -c -E "$SECRETS")"

q $K host ssh remove "$L-pw" "$L-2fa" "$L-key" "$L-ask" "$L-ask2"
$K credential key uninstall "$L-k" direct >/dev/null 2>&1 || true
$K credential key remove "$L-k" --allow-dangerous >/dev/null 2>&1 || true
$K credential password remove "$L-2fa-pass" --allow-dangerous >/dev/null 2>&1 || true
set -e
