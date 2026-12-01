# shellcheck shell=bash
# AI agents: what an agent may not do alone, masked output, the guard hook.
set +e; A host ssh exec target --yes -- 'touch /tmp/x' >/dev/null; check "agent --yes needs a person (no screen)" 6 $?; set -e
check "agent is told to ask the user" True "$(A host ssh exec target --yes -- 'touch /tmp/x' | jget '"own terminal" in d["error"]["hint"]' || true)"
check "agent --allow-dangerous needs a person" POLICY_BLOCKED "$(A host ssh exec direct --allow-dangerous -- rm -r /tmp/somedir | jget 'd["error"]["code"]' || true)"
printf 'DB_HOST=db\nDB_PASSWORD=hunter22\nAPI_TOKEN=ghp_abcdefghijklmnopqrstuvwxyz0123456789\n' | $K copy - direct:/home/agent/app/.env -p >/dev/null
echo 'hello' | $K copy - direct:/home/agent/app/readme.txt >/dev/null
check "a script sees the file as it is" True "$($K host ssh exec direct --read-only -- cat /home/agent/app/.env | jget '"hunter22" in d["data"]["results"][0]["stdout"]')"
check "an agent sees [hidden]" "True False False" "$(A host ssh exec direct --read-only -- cat /home/agent/app/.env | jget '"DB_PASSWORD=[hidden]" in d["data"]["results"][0]["stdout"], "hunter22" in json.dumps(d), "ghp_" in json.dumps(d)')"
check "agent exec output is masked" False "$(A host ssh exec direct --read-only -- cat /home/agent/app/.env | jget '"hunter22" in json.dumps(d)')"
check "agent text output is masked" 0 "$(A host ssh exec direct --read-only -o text -- cat /home/agent/app/.env | { grep -c hunter22 || true; })"
check "agent --reveal without a person stays masked" False "$(A host ssh exec direct --read-only --reveal -- cat /home/agent/app/.env | jget '"hunter22" in json.dumps(d)')"
check "masked text is never written back" HIDDEN_VALUE "$(echo 'DB_PASSWORD=[hidden]' | A copy - direct:/home/agent/app/.env | jget 'd["error"]["code"]' || true)"
check "an agent with another KOMANDO_HOME is stopped" NEEDS_PERSON "$(CLAUDECODE=1 KOMANDO_NO_DIALOG=1 "$K" list | jget 'd["error"]["code"]' || true)"
check "an agent with HOME and KOMANDO_HOME moved together is stopped" NEEDS_PERSON "$(CLAUDECODE=1 KOMANDO_NO_DIALOG=1 HOME="$AGENT_HOME" KOMANDO_HOME="$AGENT_HOME/.komando" "$K" list | jget 'd["error"]["code"]' || true)"
check "an agent's guess of a vault value gets the answer any value gets" True "$(A host ssh exec direct --read-only -- echo opspass | jget 'd["ok"]' || true)"
check "the guess is in the audit log" True "$($K audit list --limit 5 | jget '"secret_value_in_input" in json.dumps(d) and "opspass" not in json.dumps(d)')"
check "agent cannot copy .env here" SENSITIVE_FILE "$(A copy direct:/home/agent/app/.env "$TMP/" | jget 'd["error"]["code"]' || true)"
q A copy direct:/home/agent/app "$TMP/agentcopy" -r
check "agent folder copy leaves .env behind" "False True" "$(python3 -c "import os; print(os.path.exists('$TMP/agentcopy/.env'), os.path.exists('$TMP/agentcopy/readme.txt'))")"
check "agent secret get --reveal refused" REVEAL_NEEDS_TERMINAL "$(A credential password show ops-pass --reveal | jget 'd["error"]["code"]' || true)"
check "guard stops reading the vault" deny "$(printf '{"tool_name":"Read","tool_input":{"file_path":"%s/.komando/vault.key"}}' "$HOME" | $K guide guard | jget 'd["hookSpecificOutput"]["permissionDecision"]')"
check "guard stops ssh around komando" deny "$(echo '{"tool_name":"Bash","tool_input":{"command":"ssh web1 cat .env"}}' | $K guide guard | jget 'd["hookSpecificOutput"]["permissionDecision"]')"
check "guard lets komando through" "" "$(echo '{"tool_name":"Bash","tool_input":{"command":"komando host ssh exec web1 --read-only -- cat /srv/.env"}}' | $K guide guard)"
check "guard stops a write to a name it cannot read first" deny "$(echo '{"tool_name":"Bash","tool_input":{"command":"read f < /tmp/n; echo x > \"$f\""}}' | $K guide guard | jget 'd["hookSpecificOutput"]["permissionDecision"]')"
check "guard lets a write to a named file through" "" "$(echo '{"tool_name":"Bash","tool_input":{"command":"echo x > /tmp/komando-e2e-out.txt"}}' | $K guide guard)"
mkdir -p "$TMP/home"
q env HOME="$TMP/home" "$K" agent skill install
check "agent skill install adds the Claude Code guard" True "$(jget '"guide guard" in json.dumps(d["hooks"]["PreToolUse"])' < "$TMP/home/.claude/settings.json")"
check "agent skill uninstall takes the guard out only with a yes" SAFETY_SETTING "$(env HOME="$TMP/home" "$K" agent skill uninstall | jget 'd["error"]["code"]' || true)"
q env HOME="$TMP/home" "$K" agent skill uninstall --yes
check "agent skill uninstall takes the guard out" False "$(jget '"guide guard" in json.dumps(d.get("hooks", {}))' < "$TMP/home/.claude/settings.json")"
check "agent skill uninstall takes the skill out" False "$([ -e "$TMP/home/.claude/skills/komando" ] && echo True || echo False)"
