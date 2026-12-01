# shellcheck shell=bash
# --dry-run changes nothing: every command that changes something is run
# with --dry-run, and the native tool then confirms nothing changed.
P="${PROJECT:-komando-e2e}"
nat() { docker exec -i "$P-$1-1" "${@:2}"; }
D="t-dry-$$"
# dry CMD...: ran as a dry run (--dry-run first: after -- every word is the remote command's, as with ssh)
# each part runs in the area that has its containers (run.sh)
dry() { $K --dry-run "$@" | jget 'd["meta"].get("dry_run", False)'; }

if in_area data; then
# files on a server
echo x > "$TMP/$D.in"
check "copy --dry-run" True "$(dry copy "$TMP/$D.in" direct:"/tmp/$D.txt")"
check "exec mkdir --dry-run" True "$(dry host ssh exec direct -- mkdir "/tmp/$D.dir")"
printf keep | $K copy - direct:"/tmp/$D.keep" >/dev/null
check "exec chmod --dry-run" True "$(dry host ssh exec direct -- chmod 600 "/tmp/$D.keep")"
check "exec mv --dry-run" True "$(dry host ssh exec direct -- mv "/tmp/$D.keep" "/tmp/$D.moved")"
check "exec rm --dry-run" True "$(dry host ssh exec direct -- rm "/tmp/$D.keep")"
echo hi >"$TMP/$D.src"
check "cp --dry-run" True "$(dry copy "$TMP/$D.src" "direct:/tmp/$D.cp")"
check "nothing written on the server" "keep 644 no no no no" \
  "$(nat direct sh -c "cat /tmp/$D.keep; echo; stat -c %a /tmp/$D.keep; for f in /tmp/$D.txt /tmp/$D.dir /tmp/$D.moved /tmp/$D.cp; do [ -e \$f ] && echo yes || echo no; done" | tr '\n' ' ' | sed 's/ *$//')"
check "download --dry-run writes nothing here" "True no" "$(dry copy "direct:/tmp/$D.keep" "$TMP/$D.down") $([ -e "$TMP/$D.down" ] && echo yes || echo no)"
check "host ssh exec --dry-run runs nothing" "True no" "$(dry host ssh exec direct -- touch "/tmp/$D.exec") $(nat direct sh -c "[ -e /tmp/$D.exec ] && echo yes || echo no")"

# databases, caches, storage
check "database postgres query --write --dry-run rolls back" "True 0" \
  "$(dry database postgres query pg --write "create table $D (id int)") $(nat pg psql -U app -d app -At -c "select count(*) from information_schema.tables where table_name = '$D'")"
echo data >"$TMP/$D.obj"
check "storage upload --dry-run" "True no" "$(dry copy "$TMP/$D.obj" "files-sftp:$D.obj") $(nat sftp sh -c "[ -e /home/deploy/uploads/$D.obj ] && echo yes || echo no")"

# packages
check "package install through exec --dry-run" "True no" "$(dry host ssh exec direct --sudo -- apt-get install -y sl) $(nat direct sh -c "dpkg -s sl >/dev/null 2>&1 && echo yes || echo no")"
fi

if in_area swarm; then
# docker and clusters
check "docker stop through exec --dry-run" True "$(dry host ssh exec swarm1 -- docker stop nothing-runs-here)"
fi

if in_area data; then
# inventory and settings (komando's own files)
# what komando keeps, read through komando: store.db's bytes change with
# every audit record, and a dry run is recorded too (with dry_run: true)
snap() { { $K export -o json 2>/dev/null | jget 'json.dumps({k: v for k, v in d["data"].items()}, sort_keys=True)'; $K credential list 2>/dev/null | jget 'json.dumps(sorted((s["name"], s.get("updated_at")) for s in d["data"]["credentials"]))'; $K config show 2>/dev/null | jget 'json.dumps(d["data"]["settings"], sort_keys=True)'; cat "$KOMANDO_HOME/runtime.json" 2>/dev/null || true; } | shasum | cut -d' ' -f1; }
before=$(snap)
dry host ssh add "$D" agent@127.0.0.1 >/dev/null
dry database postgres add "$D" "postgres://app@127.0.0.1/app" >/dev/null
dry group create "$D" direct >/dev/null
dry config set parallel 3 >/dev/null
dry policy create "$D" >/dev/null
dry snippet create "$D" 'echo hi' >/dev/null
printf 'v' | $K credential password add "$D" --dry-run >/dev/null
check "inventory, vault, settings and runtime unchanged by dry runs" "$before" "$(snap)"

q $K host ssh exec direct --allow-dangerous -- "rm -f /tmp/$D.keep"
fi
