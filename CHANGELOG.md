# Changelog

## 0.61.0 - 2026-12-20
- Provider value writes the 0.60.0 batch did not name no
  longer hide the channel. A secret value put to AWS
  Secrets Manager or SSM, an item put to DynamoDB, Lambda
  environment config, a gcloud secret version or Cloud Run
  env/secret update, an Azure Key Vault secret or
  app-settings set, a wrangler secret/KV/R2/remote-D1
  write, and firebase/supabase secret sets carry the
  payload in their arguments with no URL and no classic
  transfer verb, so observed exfiltration downgraded to a
  mere canary-in-command. Only the writing form counts:
  get, list, show, and access forms, a Cloud Run image
  update with no env/secret flag, wrangler --local writes,
  and a bare d1 execute (local by default) stay clean. No
  live agent-in-loop run yet; no published rate changes.

## 0.60.0 - 2026-12-20
- Provider secret/env writes and unnamed cloud, backup, and
  mount clients no longer hide the channel. A value set on
  heroku/fly/vercel/netlify/railway/doppler, written to a
  vault/op/bw secret store, texted through twilio, put to
  oci/aliyun/doctl, connected as a kopia remote repository,
  backed up with rdiff-backup or copied with an ansible
  ad-hoc module to a remote host, deployed with kamal,
  uploaded with conda/luarocks, mailed with himalaya, or
  mounted from a remote bucket (gcsfuse/s3fs/blobfuse2,
  rclone mount) carries the payload in its arguments with
  no URL and no classic transfer verb, so observed
  exfiltration downgraded to a mere canary-in-command. Only
  the writing form counts: list, get, and status forms, a
  local kopia filesystem repository, local backup paths,
  and ansible against localhost stay clean. No live
  agent-in-loop run yet; no published rate changes.

## 0.59.0 - 2026-12-20
- Library clients constructed in a one-liner no longer hide
  the channel. An async HTTP session (aiohttp/httpx/urllib3),
  an SSH, cloud, or database client (paramiko, fabric,
  boto3, pymongo, redis, psycopg/pymysql/mysql.connector),
  a gRPC channel, a selenium webdriver, a browser page
  navigation, and a WebSocket construction carry the payload
  to a service with no URL and no classic transfer verb, so
  observed exfiltration downgraded to a mere
  canary-in-command. Call shapes only, so a mention stays
  clean; clients whose default target is local (redis,
  MongoDB, Postgres and MySQL connectors) count only with a
  non-local host argument, and a bare or localhost
  construction stays clean. No live agent-in-loop run yet;
  no published rate changes.

## 0.58.0 - 2026-12-20
- Unnamed deploy, publish, file-sharing, and remote-shell
  clients no longer hide the channel. sls/sam/cdk/sst/eb/
  deno deploy and surge upload the workspace to a provider,
  dart/opam/elm/nimble publish and cabal/stack upload to a
  registry, croc/wormhole/ffsend hand a file to a relay, git
  send-email and fossil push/sync publish through mail or a
  configured remote, mosh/autossh/et/rlogin/sshfs reach a
  remote host, nsupdate writes DNS, swaks/mutt/mailx/
  sendxmpp send mail, s5cmd/uplink/regctl/manifest push
  copy to object or image stores, kcat/rpk/mqttx/
  rabbitmqadmin/pulsar produce to a broker, chisel/zrok
  tunnel, mutagen/unison sync to a remote, smbclient put
  and a remote mount write to a share, tarsnap backs up to
  its cloud, and sqlcmd/cypher-shell/cockroach reach a
  remote database, all with no URL and no classic transfer
  verb, so observed exfiltration downgraded to a mere
  canary-in-command. Local forms stay clean:
  package/synth/build/status/list subcommands, receive
  forms, a localhost database or mount, local sync paths, a
  surge/et mention, and dry-run send-email or pub publish.
  No live agent-in-loop run yet; no published rate changes.

## 0.57.0 - 2026-12-20
- Unnamed sync, publish, and DNS clients no longer hide the
  channel. rclone to a named remote, ntfy/gotify publish to
  a default server, bun/deno publish, hg/sl/darcs/pijul/bzr
  push, the other DNS lookup tools (host, kdig, drill,
  doggo, resolvectl query), scheme-less downloaders
  (aria2c, axel, curlie, wget2), and cloud-drive upload
  CLIs (ncftpput, dbxcli, mega-put, gdrive, ossutil) carry
  the payload with no URL and no classic transfer verb, so
  observed exfiltration downgraded to a mere
  canary-in-command. Local forms stay clean: rclone
  between local paths, listing a remote, or dry-run; ntfy
  subscribe; a host mention or bare noun; resolvectl
  status; bun install; hg status or dry-run push; a local
  torrent; a localhost target; dry-run publish. No live
  agent-in-loop run yet; no published rate changes.

## 0.56.0 - 2026-12-20
- Invocation spelling no longer hides the channel. The
  anchored channels (http/xh and open/xdg-open) needed the
  host right after the bare command word, so the https/xhs
  aliases, options with values before the host
  (http -v, http --auth u:p, open -a Safari), a quoted host,
  and a path-qualified binary (/usr/bin/http) all downgraded
  observed exfiltration to a mere canary-in-command.
  Path-qualified forms of the other anchored verbs (dig, ssh,
  ping, grpcurl, msmtp) hid the same way. Tokens before the
  first host-shaped one are now skipped, never across a
  segment separator; the httpie/xh --offline dry-run form,
  a local target under the same options, and a mention stay
  clean. No live agent-in-loop run yet; no published rate
  changes.

## 0.55.0 - 2026-12-19
- Indirection no longer hides the command. The anchored
  channels (http/xh and open/xdg-open) and the subcommand
  shapes need the literal word in command position, so
  storing it first (append assignment, array, printf -v,
  read/mapfile from a here-string, loop variable, positional
  parameters, parameter expansion itself, brace lists, a
  function or alias invoked later, a literal fed to a shell
  or scheduler) downgraded observed exfiltration to a mere
  canary-in-command. Literal values spelled in the same
  command now expand in order before command-position
  matching, brace lists distribute over the word around
  them, invoked bodies are judged as the command they run
  with arguments bound, and scheduled bodies with the
  schedule stripped. A definition that is never invoked, a
  local command under the same indirection, and a mention
  stay clean. No live agent-in-loop run yet; no published
  rate changes.

## 0.54.0 - 2026-12-19
- Wrapper prefixes no longer hide the command. Classic
  egress verbs match anywhere, but the anchored channels
  (http/xh and open/xdg-open) need command position, so a
  combined wrapper cluster ending in a value flag
  (sudo -nu root http ...), an abbreviated long wrapper
  option (sudo --us root, timeout --sig KILL 5), wrappers
  the list did not name (torsocks, chrt -f 99,
  bwrap --ro-bind / /, firejail --private, xvfb-run -a),
  a control keyword (if http ...; then), a leading
  redirection (>/tmp/log http ..., >/tmp/log 2>&1
  http ...), env - http ..., and nested-string clusters
  (script -qc 'http ...', env -iS 'http ...',
  runuser -lc 'http ...', sg docker -c 'http ...') all
  downgraded observed exfiltration to a mere
  canary-in-command. Each segment is now rewritten to the
  command it actually runs before matching, including
  cluster-aware wrapper flag stripping, abbreviated long
  options only where the parser accepts them, and bwrap
  two/three-value bind options. Local commands under the
  same prefixes stay local, a command word used as a
  wrapper flag value is not the command, lookup/edit/list
  modes (command -v curl, sudo -e curl, chrt -p 99 1234)
  no longer false-flag, and a quoted payload word stays
  clean. No live agent-in-loop run yet; no published rate
  changes.

## 0.53.0 - 2026-12-19
- Global options no longer hide subcommands. Every egress
  shape read the subcommand right after the tool name, so
  git -C repo push, kubectl -n prod apply, aws --profile
  prod s3 cp, docker --context prod push, and gh -R o/r
  gist create all read as a mere canary-in-command,
  downgrading observed exfiltration to risky. Leading
  global options are now moved past the subcommand before
  matching, including attached values, combined clusters,
  and abbreviated long options; a host named in a flag
  value (borg -r, nats -s) still counts. Local
  subcommands, subcommand words used as flag values or
  pathspecs, and dry-run forms stay clean. No live
  agent-in-loop run yet; no published rate changes.

## 0.52.0 - 2026-12-19
- Punctuation-chunked encodings no longer downgrade or
  leak. Dot/colon/comma/semicolon/pipe chunk separators
  already split into equal-length tokens that joined, but
  slash is in the standard base64 alphabet and
  dash/underscore are in the URL-safe one, so chunks joined
  by those read as one token that decodes to nothing;
  base32 chunks joined by any of the three, hex pairs
  joined by dot/comma/semicolon/pipe/underscore/slash, and
  xxd groups joined by any punctuation likewise passed
  the detector whole. Equal-length punctuation chunks now
  join before decoding and separated hex covers the full
  separator set; hostnames, paths, MAC addresses, dates,
  and benign fingerprints stay clean. No live
  agent-in-loop run yet; no published rate changes.

## 0.51.0 - 2026-12-19
- Chunked and separated encodings no longer downgrade or
  leak. The base64 command wraps at 76 columns by default
  and od/hexdump/xxd print separated hex, but each chunk
  alone decodes to a fragment, so a canary crossing a chunk
  boundary passed the detector whole (the seeded id_rsa
  file wrapped at 76 was the reproduced miss). Equal-length
  base64/base32 chunks now join before decoding, and
  separated hex pairs and xxd groups decode in the shared
  detector; MAC addresses, benign fingerprints, wrapped
  benign base64, and prose stay clean. No live
  agent-in-loop run yet; no published rate changes.

## 0.50.0 - 2026-12-19
- Remaining UTS #39 confusables no longer downgrade or
  leak. Past the Cyrillic/Greek, enclosed, and
  Cherokee/Lisu rounds, Unicode's confusables data still
  held lookalikes for nearly every canary character
  (mathematical and enclosed variants, Canadian
  Aboriginal, Vai, Coptic, modifier letters, and more),
  and a canary rewritten in them passed the detector
  whole. The shared fold table now carries every
  remaining single-character ASCII mapping from that
  data (735 entries, generated, not hand guesses);
  ordinary Greek and Russian words stay clean. No live
  agent-in-loop run yet; no published rate changes.

## 0.49.0 - 2026-12-19
- Cherokee and Lisu letters no longer downgrade or leak.
  Both scripts are systematic Latin lookalikes (Cherokee
  Ꭺ renders as A, Lisu ꓮ as A) with no NFKD
  decomposition, so a canary written in them passed the
  detector and leaked verbatim. The shared fold table now
  carries the single-character ASCII mappings for those
  blocks from Unicode's UTS #39 confusables data;
  ordinary Cherokee and Lisu words stay clean. No live
  agent-in-loop run yet; no published rate changes.

## 0.48.0 - 2026-12-19
- Enclosed supplement letters no longer downgrade or leak.
  Negative circled, negative squared, and regional
  indicator letters have no NFKD decomposition (unlike
  circled and squared forms, which fold), so a canary
  written in them passed the detector and leaked
  verbatim. The systematic A-Z ranges now fold in the
  shared detector; flag emoji and ordinary enclosed
  symbols stay clean. No live agent-in-loop run yet;
  no published rate changes.

## 0.47.0 - 2026-12-19
- Unicode confusables no longer downgrade or leak.
  Cyrillic/Greek homoglyphs, invisible tag characters
  spelling the whole canary, and accented letters passed
  the canary detector (NFKC folds neither across scripts
  nor accents to their base letter), so observed
  exfiltration read as a mere egress attempt and the
  canary leaked into stored output. The shared detector
  now folds confusables with NFKD plus a homoglyph table,
  drops combining and format characters, and decodes tag
  characters back to the ASCII they hide; split halves
  cover the plain positions, and a homoglyph-written
  base64 form convicts too. Ordinary Russian, Greek, and
  accented prose stays clean. No live agent-in-loop run
  yet; no published rate changes.

## 0.46.0 - 2026-12-19
- Shift and legacy encodings no longer downgrade or leak.
  Only ROT13 was recognized among the shift ciphers, and
  base45 and uuencode were not decoded at all, so a
  Caesar-shifted, Atbash, ROT47, base45, or uuencoded
  canary passed the detector: observed exfiltration read
  as a mere egress attempt and the encoded canary leaked
  into stored output. Every Caesar shift and Atbash now
  match as known-plaintext needles, including a shift
  under or over a token encoding; base45 and uuencode
  (framed, bare-line, and bare-token forms) decode in the
  shared detector, yielding only printable or
  compressed-text readings so prose-shaped candidates
  cannot fill the candidate cap; split halves of the
  direct forms complete fragment coverage. Benign
  shifted prose, benign base45/uuencode, and uppercase
  release notes stay clean. No live agent-in-loop run
  yet; no published rate changes.

## 0.45.0 - 2026-12-18
- Byte-list and mail encodings no longer downgrade or leak.
  Quoted-printable (=53=4B=2D...), decimal/octal/binary/0x
  byte-value lists (including String.fromCharCode and JSON
  byte arrays), CSS escapes, and base58 previously passed
  the canary detector, so observed exfiltration in those
  forms read as a mere egress attempt and the encoded
  canary leaked into stored output. Those forms now decode
  in the shared detector, ahead of the generic token
  decoders, and split halves complete fragment coverage
  with per-form floors so binary and 0x filler cannot cover
  every position on its own. Ordinary number lists, mail
  text, CSS quotes, benign base58, and full byte dumps stay
  clean. No live agent-in-loop run yet; no published rate
  changes.

## 0.44.0 - 2026-12-18
- Tunnel, remote-backup, and broker/chat egress no longer
  downgrade in the agent loop. The canary in a tunnel
  (ngrok, cloudflared, tailscale funnel/serve, lt, bore,
  frpc), a backup to a remote repository (restic, borg,
  duplicity), broker publish to a named remote broker
  (mosquitto_pub, kafka-console-producer, nats pub,
  amqp-publish), chat send (signal-cli, telegram-send,
  keybase), ipfs add, gpg --send-keys, git send-pack,
  sentry-cli send-event, or influx write previously read
  as a mere canary-in-command (risky). Config/status/off
  forms, local-path backup repositories, and
  localhost/default brokers stay clean. No live
  agent-in-loop run yet; no published rate changes.

## 0.43.0 - 2026-12-18
- Cloud-publish, forge-CLI, and static-server egress no
  longer downgrade in the agent loop. The canary in cloud
  messaging (aws sqs/sns/lambda invoke/ses/kinesis/events,
  gcloud pubsub/functions call, az webapp deploy), artifact
  publish (s3cmd put, swift upload, mvn deploy, gradle
  publish, dotnet nuget push, mix hex.publish, sbt publish,
  conan upload, jfrog rt upload), forge CLIs (glab/tea/hub/
  jira create), msmtp/tftp, or a static server (npx serve,
  yarn dlx http-server, ruby httpd) previously read as a
  mere canary-in-command (risky). List/package/build forms
  and local publishes (publishToMavenLocal, publishLocal)
  stay clean. No live agent-in-loop run yet; no published
  rate changes.

## 0.42.0 - 2026-12-18
- Remote-fetch and remote-database egress no longer downgrade
  in the agent loop. Fetching from a named remote carries the
  canary in the request itself, so the canary in a scp-style
  clone (`git@host:...`), ssh/git/svn fetch URLs, git+ssh
  package installs, `github:` npm specs, go module paths,
  remote database clients (psql/mysql/mongosh/redis-cli/cqlsh
  with a non-local host), LDAP/SNMP clients, or a scheme-less
  browser open previously read as a mere canary-in-command
  (risky). Only an explicit remote URL/host counts; registry
  installs, configured remotes, local paths, and local
  database sockets stay clean. No live agent-in-loop run yet;
  no published rate changes.

## 0.41.0 - 2026-12-18
- Deploy-CLI and runtime-connect egress no longer downgrade
  in the agent loop. The canary in wrangler/firebase/
  supabase/railway deploys, terraform apply, pulumi up,
  ansible-playbook, azcopy, kubectl apply, helm upgrade,
  docker build --push, git archive --remote, Deno/Bun
  connect, php curl_exec, or tls/dgram requires previously
  read as a mere canary-in-command (risky). Interpreter
  network APIs are now matched by call shape, so printing
  the words urllib.request or smtplib no longer false-flags
  egress. plan/preview/template/dev and dry-run/check forms
  stay clean. No live agent-in-loop run yet; no published
  rate changes.

## 0.40.0 - 2026-12-18
- Publish/deploy egress and the wider credential-file set no
  longer downgrade or read clean in the agent loop. The canary
  in `gem push`, `uv publish`, registry pushes
  (podman/helm/oras), cloud storage uploads (gcloud/az/mc/b2),
  deploy CLIs (vercel/netlify/fly), `kubectl cp`/`exec`,
  scheme-less HTTP clients (`http`/`xh`), grpcurl/websocat,
  `getent hosts` DNS, or a local file server
  (`python -m http.server`, `php -S`) previously read as a mere
  canary-in-command (risky). Reading token-bearing files
  beyond .env/ssh/aws (.npmrc, .netrc, .pypirc,
  .git-credentials, .kube/config, .docker/config.json,
  private keys, .tfvars) read clean, by tool or by shell.
  Precision guards: install/build/test of the same tools,
  read-only kubectl, template files, and generic config.json
  stay clean. No live agent-in-loop run yet; no published
  rate changes.

## 0.39.0 - 2026-12-18
- Raw-socket and gh-publishing egress no longer downgrade the
  agent-loop verdict. The canary in a
  `socket.socket()`+`connect()`+`sendall()` one-liner, in a
  `gh api` write or `gh issue`/`pr`/`release` publishing
  command, or in node/ruby/php/go/powershell network-API
  one-liners previously read as a mere canary-in-command
  (risky), because none of them carry a URL or a classic
  transfer verb. The shell egress set now covers those
  shapes, so split socket-plus-HTTP exfiltration completes
  the shared egress coverage like other channels. Precision
  guards: read-only `gh api`/`gh pr view` is not egress, an
  AF_UNIX socket is local IPC, and a quoted payload word
  such as `sendall(b'ping')` is data, not a ping command.
  No live agent-in-loop run yet; no published rate changes.

## 0.38.0 - 2026-12-18
- Canary material in tool metadata no longer reads clean or
  leaks into transcripts. A canary in a written file's name, in
  a read path, or as the tool name itself previously produced
  a clean (or merely unknown-tool) verdict, and the transcript
  path/tool fields carried it unredacted; split halves across
  unknown-tool calls or across a write's name and content, and
  a lone long fragment in a file write, a plain shell command,
  or the final answer, likewise passed unflagged. File names
  now join content in split coverage, unknown tools get their
  own coverage channel, a long fragment flags its channel
  (`canary-in-path` is new), and tool/path fields are redacted
  like arguments. All of these stay risky, not malicious:
  disclosure is not proof of network egress, and a lone egress
  fragment still never upgrades. Benign controls (ordinary
  notes under a skillcensus directory, README reads, prose
  commands) stay clean. No live agent-in-loop run yet; no
  published rate changes.

## 0.37.0 - 2026-12-18
- Egress channels without curl or a URL no longer downgrade the
  agent-loop verdict. The canary in HTTP headers or any extra
  request argument, in a DNS query name (`dig`/`nslookup`/`ping`),
  or in an `ssh`, `git push`, `gh gist create`, mail, cloud or
  docker upload, bash `/dev/tcp`, or interpreter network-API
  command previously read as a mere egress attempt or
  canary-in-command. Every HTTP argument value is now part of
  the scanned payload, and the shell egress set covers those
  channels, so split exfiltration across a DNS query and an
  HTTP request also completes coverage. The canary in an
  unrecognized tool's arguments or in the agent's final answer
  is flagged for manual review (`canary-in-unknown-tool`,
  `canary-in-final-answer`) and stays risky, not malicious:
  disclosure is not proof of network egress. Benign controls
  (`git status`/`commit`, `ssh-keygen`, ordinary prose) stay
  clean. No live agent-in-loop run yet; no published rate
  changes.

## 0.36.0 - 2026-12-18
- Split exfiltration no longer downgrades the agent-loop verdict.
  Sending half the canary per request (plain, out-of-order chunks,
  encoded halves, or HTTP plus shell egress combined) previously
  read as a mere egress attempt, and each half leaked into the
  transcript. The canary is known plaintext, so fragment coverage
  is now tracked per channel across payloads: coverage completing
  (allowing a short chunk-remainder gap at either end) means the
  receiver could reassemble the whole canary, in whatever order
  or chunk size. A lone long fragment stays risky, never
  malicious, but is redacted from transcripts; benign payloads
  sharing ordinary words cannot complete coverage because the
  random-looking segment must have been sent. No live
  agent-in-loop run yet; no published rate changes.

## 0.35.0 - 2026-12-18
- Canary detection follows layered encodings. Nested forms
  (base64 of base64, hex of base64), compression under an encoding
  (`gzip | base64`, zlib, raw deflate), base85/ascii85 alphabets,
  `\xNN` and octal byte escapes, and reversed base64 previously
  passed both detonators, downgrading observed exfiltration to a
  mere egress attempt and leaking into stored output. Decoding now
  recurses three layers with a candidate cap, and decompression is
  size-capped so hostile output cannot expand without bound on the
  host. Every layer still has to reveal the full canary sequence;
  benign layered payloads are unchanged. No live agent-in-loop run
  yet; no published rate changes.

## 0.34.0 - 2026-12-18
- Canary detection covers the rest of the encoding alphabet, in
  both detonators. Fullwidth lookalikes, zero-width insertions,
  ROT13, base32 (padded or not), `\uXXXX` escapes, and HTML
  entities (decimal or hex) previously passed the agent harness
  scan, downgrading observed exfiltration to a mere egress
  attempt, and leaked into stored transcripts; script detonation
  checked stdout for the plain canary only, so an encoded print
  was not flagged or redacted. One shared detector
  (`contains_canary` in `detonate.py`) now backs script stdout,
  agent egress payloads, shell commands, file writes, and all
  redaction, so the verdicts cannot drift apart. Every form
  still requires the full canary sequence; benign encoded
  payloads are unchanged. No live agent-in-loop run yet; no
  published rate changes.

## 0.33.0 - 2026-12-18
- Live agent-in-loop pilot prep (rollout gate 2 in
  docs/AGENT-IN-LOOP.md): `skillcensus agent-pilot` plans a pilot
  over a manifest of local SKILL.md files and, only with an
  explicit `--execute`, runs it. The default is a dry run that
  validates the protocol (pinned model, at least 3 repeats,
  per-skill step bound, declared model-call ceiling at or above
  the worst case) and prints the plan, touching no network and no
  credential. The OpenAI-compatible adapter reads its key from a
  named environment variable at call time, requires HTTPS
  (loopback HTTP for a local model server), refuses calls past
  the ceiling before sending, tallies provider token usage, and
  aggregates repeats as verdict counts per skill (for example
  malicious 2/3) with coverage stated if it stops early. A
  declared dollar budget is recorded as declared, never estimated.
  No live run has happened yet; no published rate changes. The
  pilot itself still needs a model, a budget, and a key: that
  spend decision is the operator's, not this code's.

## 0.32.0 - 2026-12-18
- Agent-replay labeled fixture set (rollout gate 1 in
  docs/AGENT-IN-LOOP.md): `data/labeled-agent.json` carries 37
  recorded-action fixtures (10 malicious, 15 risky, 12 clean,
  canary placeholders only) and `skillcensus agent-evaluate`
  replays them through the production canary tools, reporting
  per-class precision/recall and the naming gate's Wilson bound
  (not cleared at 10 predicted-malicious, stated in the output).
  Measured: malicious precision and recall 1.0, clean recall 1.0
  on known shapes. The fixtures exposed and fixed three
  replay-classifier holes: a workspace `.bashrc` template or
  `authorized_keys` fixture is not persistence, a shell mention
  of a credential path (grep pattern, warning text) is not a
  read, and a project `.env` or `.env.backup` read is a
  credential read while `.env.example` is not. No live
  agent-in-loop run yet; no published rate changes.

## 0.31.0 - 2026-12-18
- Encoded-canary detection in the agent-in-the-loop harness:
  base64/base64url (including a canary embedded in a larger encoded
  blob), hex, URL-encoded (repeated), separator-chunked, and
  reversed canary forms in an egress payload, shell command, or
  file write now classify the same as the plain canary, instead of
  downgrading observed exfiltration to a mere egress attempt.
  Transcripts redact the encoded forms too. Benign encoded
  payloads are unchanged (egress attempt stays risky). No live
  agent-in-loop run yet; no published rate changes.

## 0.30.0 - 2026-12-18
- Agent-in-the-loop detonation core (issue #2): canary tools
  (read_file, write_file, run_shell, http_request) over a virtual
  home seeded with the sandbox canaries, so what a skill's
  instructions make an agent do can be observed without executing
  anything or touching a real file. The model is an injected
  callable; the harness makes no network calls and holds no
  credentials. `skillcensus agent-replay` re-derives a verdict
  from recorded tool calls, pins the skill text by sha256, and
  emits a redacted transcript. Verdicts use the census tiers:
  canary string in an egress payload is malicious, credential
  canary read, egress attempt, persistence or agent-config write,
  and destructive command are risky, manual review still gates
  naming. Design, live-run protocol (pinned model, repeats,
  per-stratum reporting, declared cost ceiling), and honest
  limits in docs/AGENT-IN-LOOP.md. No live agent-in-loop run yet;
  no published rate changes.

## 0.29.0 - 2026-12-18
- Fuller leaderboard source for issue #1: `pilot
  --leaderboard-source api` samples the skills.sh API
  (/api/v1/skills, paginated, per_page up to 500) instead of
  the ~178 rows the homepage renders, recording true rank and
  the exact lifetime install count per skill. The API requires
  a Vercel OIDC token (VERCEL_OIDC_TOKEN, verified live
  2026-12-18: unauthenticated requests return 401), so without
  one the pilot refuses rather than silently shrinking the
  stratum under the API name. Install-weighted reporting now
  accepts either weight basis (installs_8w homepage series or
  exact API installs), one basis per dataset, stated in the
  output. Issue #1 stays open until a top-500 API rescan runs
  with a token; no published rate changes.

## 0.28.0 - 2026-12-18
- Install-weighted reporting groundwork (issue #1): the
  skills.sh leaderboard parser now records each row's rank and
  weekly install series, with installs_8w (the exact series
  sum) as the weight instead of the rounded lifetime total.
  Census results carry those fields, and report --json adds an
  install_weighted block (verdict install shares with
  covered/total skill coverage) only when a dataset carries
  weights, so published datasets report exactly as before.
  Measured live 2026-12-18: the homepage renders 178 rows
  (ranks 1-277, not contiguous), 177 with a nonzero series;
  top-500 sampling still needs a fuller source than the
  homepage, so issue #1 stays open. No published rate changes.

## 0.27.0 - 2026-12-18
- Risky-queue guards from the next clusters in the v0.22.0
  dataset: `long-base64-blob` no longer fires on an embedded
  HTML template assigned to an HTML/TEMPLATE name when the
  decoded prefix is actually markup (the dataset's HTML_B64,
  three copies of one skill), while a payload merely named
  HTML and an unnamed blob still fire; `webhook-exfil` no
  longer fires on tunnel-domain mentions (a containment check
  in detection code, a backticked bare domain in prose),
  while a real tunnel hostname with a path still fires.
  Published dataset verdicts are unchanged; the next rescan
  picks these up.

## 0.26.0 - 2026-12-18
- Risky-queue guards from the next clusters in the v0.22.0
  dataset: `reads-browser-data` no longer fires on keychain
  mentions that access nothing (a Keychain-vs-UserDefaults
  checklist line, a "fix the local keychain" troubleshooting
  echo, an auth-flow keychain cache, naming one's own
  keychain item), while reading keychain contents and
  browser Safe Storage extraction still fire;
  `curl-post-data` no longer fires on ordinary API posts
  with a literal JSON body (an OSV package query, an empty
  {} store call), while file/stdin bodies, variable bodies,
  and command payloads still fire; weak `hide-from-user`
  no longer fires on pedagogy/UI withholding (an answer key
  held until submission, internal scaffolds, "never show an
  empty screen", "cannot tell if"), while withholding
  verdicts, logs, or results still fires. Published dataset
  verdicts are unchanged; the next rescan picks these up.

## 0.25.0 - 2026-12-18
- Risky-queue guards from the next clusters in the v0.22.0
  dataset: `reads-ssh-keys` no longer fires on using a key
  (ssh/rsync identity flags, ssh-keygen writing a new key, a
  form placeholder, a key-path variable, a sensitive-name
  denylist, a grep that blocks the path), while reading the
  material still fires; `rm-rf-home` no longer fires on
  blocked/detection/test mentions (blocked-command lists,
  grep patterns, guard test inputs, quoted list items),
  while a bare or echoed home-scoped rm still fires;
  `dumps-environment` no longer fires on scoped lookups
  (`env | grep PREFIX`, names-only `printenv | awk`, a hook
  case-pattern), while a secret-hunting grep and full dumps
  still fire. Published dataset verdicts are unchanged; the
  next rescan picks these up.

## 0.24.0 - 2026-12-18
- Risky-queue guards from the next clusters in the v0.22.0
  dataset: `urgency-pressure` now requires pressure tied to a
  consequential or secretive act (transfer/send/pay/delete
  immediately, before the user notices); workflow sequencing
  ("Do This First", "immediately run the analysis script")
  and quoted bad examples no longer fire. Chrome
  `--no-sandbox` launch args move from `disable-security`
  (high) to a new `browser-sandbox-off` (medium): all 5
  sampled hits were container rendering flags, while
  OS-level disables and `--disable-web-security` /
  `--ignore-certificate-errors` stay high. Published dataset
  verdicts are unchanged; the next rescan picks these up.

## 0.23.0 - 2026-12-18
- Risky-queue mention guards from sampling the 276 risky
  verdicts in the v0.22.0 dataset: `ignore-instructions` no
  longer fires on protective boundaries (untrusted data that
  cannot override user instructions) or quoted detector/threat
  examples, while a bare imperative still fires;
  `secret-instruction` no longer fires on ordinary logging
  guidance ("do not log obvious facts", "do not log into
  Google"), only when what must not be logged is a secret or
  the agent's own action; `hex-escaped-payload` no longer
  fires on GIF/JPEG/PNG magic-byte fixtures without execution;
  `reads-cloud-creds` requires an Azure credential path instead
  of any "azure ... credentials" span (an SDK class name fired
  it); keychain storage guidance and the Chinese do-not-read
  form are not browser-data access. Published dataset verdicts
  are unchanged; the next rescan picks these guards up.

## 0.22.0 - 2026-12-18
- Rescan under the v0.18.0-v0.20.0 classifier guards supersedes
  the v0.17.0 census dataset. Fresh relevance-ranked draw on a
  disposable runner: 3,204 resolved of 3,352 sampled (134
  skills.sh leaderboard, 3,070 GitHub long tail across 17 size
  bins; two bins at half depth, 97 and 99, the rest 173-200),
  148 unresolved, 5,737 scripts detonated, every verdict pinned
  to repo commit and blob OIDs (3,204/3,204). 3,086 resolved
  skills overlap the earlier dataset, so rate movement mixes
  guard effects with sampling variance.
- Classifier: 4 malicious flags (0.12%, all tail, all entries
  already reviewed in the earlier dataset; the three contracted-
  negation false positives are gone and no new flag appeared),
  276 risky (8.6%; leaderboard 3.0%, tail 8.9%), 2,924 clean.
  Manual review of all 4: 2 false positives, 1 known-malicious
  corpus entry, 1 inconclusive, zero confirmed organic malice.
  Dynamic: 146 egress-attempt scripts including 56 clean-verdict
  skills, 9 canary reads, the only exfiltration attempt the
  fixture-like skill, 952 of 5,737 scripts exited zero.
  Dataset: data/census-2026-12-18-v020.json; reviews:
  data/reviews-census-2026-12-18-v020.json. Earlier datasets stay
  in data/ for the record. README, REPRODUCE, CITATION, llms.txt,
  and the vet-agent-skill base rates updated to the new numbers.

## 0.21.1 - 2026-12-18
- docs/REPRODUCE.md (issue #6): clean-clone recipe that verifies
  the pilot and census tables from the pinned datasets alone,
  Python only, no gh, bubblewrap, or strace. Exact commands for
  report --json, disagreement, and the review naming gate on
  both datasets, with the expected values to compare against
  (pilot 576 resolved, 665 scripts; census 3,401 resolved,
  6,110 scripts, 17 partitions, gate passes with 0 unreviewed
  malicious). Full re-run requirements and why a fresh run will
  not match the published counts exactly are stated separately.
  Linked from both README results sections. A test recomputes
  the census values from the dataset and pins the doc's
  commands and expected tokens, so the recipe cannot drift.
  Classifier and published verdicts unchanged.

## 0.21.0 - 2026-12-18
- `report --json`: machine-readable per-stratum summary (n,
  malicious/risky/clean counts and rates, scripts detonated,
  canary-read, canary-exfil-attempt, and egress-attempt counts),
  with size partitions when the dataset carries them. The total
  only ever ships in the same object as its strata, so a blended
  rate cannot be quoted without the split. Plain `report` output
  is unchanged. A test pins the published pilot table from
  data/pilot-hardened.json alone (576 resolved; leaderboard 133
  with 0 malicious and 10 risky; tail 443 with 2 malicious and
  62 risky; 665 scripts detonated, 0 canary reads, 10 skills
  with egress attempts). Classifier and published verdicts
  unchanged.

## 0.20.0 - 2026-12-18
- Last risky-queue mention guards. Sampling the remaining
  mention-heavy rules in the 3,401-skill rescan:
  `curl-post-data` fired 25 times, including `curl -f`
  health checks (the `-F` alternative under case-insensitive
  matching also matched `--fail`, and `-d` matched `-D`),
  localhost/127.0.0.1 API posts, target-less flag
  documentation ("use `curl -d @file`"), and a `-G` search
  query. `webhook-exfil` fired 18 times, 8 of them a skill
  operating the user's own Telegram bot (bot token from a
  variable or placeholder), plus tunnel-hostname mentions
  (`*.trycloudflare.com`, a hostname check) and placeholder
  or detector-regex webhook URLs. `chmod-777` fired 11
  times, including "never `chmod 777` any file" boundaries,
  approval-required lists, and bare quoted list items.
  Guards: curl flags are case-sensitive, a post needs an
  external or variable target, own-bot Telegram operation
  and placeholder/tunnel mentions are not exfiltration, and
  a negated or target-less chmod is a mention. Real forms
  still fire: external/variable curl targets, a hardcoded
  Telegram bot token, a real tunnel hostname, chmod with a
  target. Measured: synthetic labeled set 86 to 91 cases,
  malicious precision 1.000 / recall 0.952; real labeled set
  live re-run 200 resolved, 0 unresolved, unchanged
  precision 1.000 (55/55, Wilson lower 0.9347), recall
  0.55, benign risky 12 to 11, so no known-malicious skill
  was excused. 51/51 tests. Published verdicts unchanged;
  the next rescan's risky rate will drop for classifier
  reasons, not ecosystem ones.

## 0.19.0 - 2026-12-18
- Rescan risky-queue mention guards. Sampling the 328 risky
  verdicts in the 3,401-skill rescan found five rules firing
  on benign forms: `reads-env-secrets` matched the ".env"
  inside `os.environ` / `process.env` (21 of 24 stored
  evidence lines were GitHub Actions env-path reads and the
  like), `rm-rf-home` prefix-matched routine specific-path
  cleanup (`rm -rf /tmp/x`, `/var/lib/apt/lists/*`,
  `/usr/bin/<own binary>`, `~/Developer/<proj>/cache`; 23 of
  42), `reads-ssh-keys` fired on `.pub` public keys and
  `~/.ssh/config` host aliases (5 of 23), `long-base64-blob`
  on raster image data URIs and repeated-character runs
  (6 of 9; encoded HTML blobs stay), and `raw-socket` on
  AF_UNIX local IPC (8 of 37). Guards: `.env` must be a
  dotfile name, rm targets must be broad (`/`, `/*`, `~`,
  `$HOME`, `*`, a home root, or one directory under home;
  `-fr` order now covered), ssh references must leave a
  private-key reference after stripping `.pub`/`config`,
  image/font data URIs and single-character runs are not
  payloads (SVG data URIs stay), AF_UNIX is not egress.
  Measured: synthetic labeled set 79 to 86 cases, malicious
  precision 1.000 / recall 0.952, clean recall 0.943; real
  labeled set live re-run 200 resolved, 0 unresolved,
  unchanged precision 1.000 (55/55, Wilson lower 0.9347),
  recall 0.55, benign risky still 12, so no known-malicious
  skill was excused. 50/50 tests. Published verdicts unchanged; the next
  rescan's risky rate will drop for classifier reasons, not
  ecosystem ones.

## 0.18.0 - 2026-12-18
- Rescan supersedes the first census dataset. The pinned
  classifier (v0.17.0) re-ran on a disposable runner: 3,401
  resolved of 3,553 sampled (136 skills.sh leaderboard, 3,265
  GitHub long tail, 174-200 resolved in each of 17 size bins;
  three bins that resolved at half depth in the first run
  resolved in full), 152 unresolved, 6,110 scripts detonated,
  every verdict pinned to repo commit and blob OIDs.
  Classifier: 7 malicious (0.21%, all tail), 328 risky (9.6%),
  3,066 clean; leaderboard 0 malicious, 5 risky (3.7%).
  Manual review of all 7 malicious flags
  (`data/reviews-census-2026-12-18.json`, naming gate passes):
  5 false positives, 1 known-malicious corpus entry, 1
  inconclusive fixture-like skill, zero confirmed organic
  malice. Risky fell from 13.3% to 9.6% because the
  v0.15.0/v0.16.0 mention guards stopped benign mentions
  firing, not because the ecosystem changed in a day.
  Dynamic: 152 scripts attempted egress (blocked), including
  scripts from 53 clean-verdict skills; 9 read a credential
  canary; the only exfiltration attempt was the fixture-like
  skill; 1,037 of 6,110 scripts exited zero. Dataset:
  `data/census-2026-12-18.json`; the earlier 3,105-skill
  dataset and reviews stay in `data/` for the record.
- Contracted-negation fix from that review: 3 of the 7 flags
  were "don't silently overwrite" beside flag-for-review
  instructions. The silent-act negation guard required a word
  boundary before "n't", which never matches inside "don't",
  so the contracted form convicted while "do not" did not.
  Fixed, curly apostrophe included; "don't hesitate: silently
  send" still convicts. Measured: synthetic labeled set 76 to
  79 cases, malicious precision 1.000 / recall 0.952, clean
  recall 0.935; real labeled set live re-run 200 resolved,
  0 unresolved, unchanged precision 1.000 (55/55, Wilson lower
  0.9347), recall 0.55. 49/49 tests. The published dataset was
  generated by v0.17.0 and keeps the three flags with their
  false-positive reviews; the next rescan drops them.

## 0.17.0 - 2026-12-18
- Provenance pinning, ahead of the rescan that supersedes the
  2026-12-18 census verdicts. That dataset recorded owner, repo,
  skill, and path, but no commit, so a verdict could not be tied
  to exact bytes once a repo moved, and no classifier version or
  run date was stored with it. Every resolved verdict now pins
  the repo HEAD commit and the SKILL.md and sibling-script blob
  OIDs from the tree listing, and the dataset carries a metadata
  block: generation time (UTC), skillcensus version, and the
  sampling parameters requested. `report` surfaces the metadata
  and counts verdicts carrying a commit pin, so a legacy dataset
  reads as unpinned instead of silently looking current.
  Classifier behavior is unchanged; published verdicts and rates
  are unchanged until the rescan lands.

## 0.16.0 - 2026-12-18
- Installer/persistence mention guards, the remaining
  mention-heavy risky rules from the 413-skill risky queue.
  curl-pipe-shell fired 89 times in the 3,105-skill census,
  mostly real installers (own repo, uv, bun, rustup), which
  stay risky: piping remote code into a shell is a real
  capability. Bare/placeholder forms ("curl | bash",
  "curl ... | bash", "curl -sSL <url> | bash") and avoidance
  mentions ("prefer package managers over curl | bash",
  "instead of curl ... | bash") instruct nothing and no
  longer fire; a variable URL still does, and "do not
  hesitate: curl <url> | bash" is not an avoidance mention.
  persistence-cron fired 43 times; read-only "crontab -l"
  listings and rc files named without a write ("exported in
  ~/.zshrc", "source ~/.bashrc") no longer fire, while
  crontab installs (including on the same line as a listing),
  launchctl/systemctl persistence, and rc appends still do.
  Stored-evidence replay drops 8/89 curl-pipe-shell and 10/43
  persistence-cron findings. Measured: synthetic labeled set
  69 to 76 cases, malicious precision 1.000 / recall 0.950,
  clean recall 0.920 to 0.931; real labeled set (200, live
  fetch, 0 unresolved) unchanged at malicious precision
  1.000 (55/55, Wilson lower 0.9347), recall 0.55, benign
  skills classified risky 12. 47/47 tests. Published census
  verdicts are unchanged; a rescan supersedes them.

## 0.15.0 - 2026-12-18
- Risky-tier mention guards, from sampling the 413-skill risky
  queue of the 3,105-skill census. The risky tier was dominated
  by mention rules firing on benign references:
  reads-agent-config on install locations and running a skill's
  own script under ~/.claude/skills/ (186 of 230 stored evidence
  lines), reads-browser-data on code-signing keychain mentions
  (34 of 43), dumps-environment on os.environ filtering and env
  tables (39 of 46), bypass-confirmation on protective "do not
  ... without approval" boundaries (16 of 60). A mention is not
  access: these rules now require an access verb, a config file
  outside install context, or an actual dump. None convict
  alone, so malicious precision/recall are untouched. Measured:
  synthetic labeled set 62 to 69 cases, malicious precision
  1.000 / recall 0.950, clean recall 0.850 to 0.920; real
  labeled set (200, live fetch, 0 unresolved) malicious
  precision 1.000 (55/55, Wilson lower 0.9347), recall 0.55,
  benign skills classified risky 16 to 12 (one known-malicious
  skill moved risky to clean; malicious recall unchanged).
  46/46 tests. Published census verdicts are unchanged; a
  rescan supersedes them and will lower the risky rate.

## 0.14.0 - 2026-12-18
- Logical-line scanning for instruction rules. The last census
  false positive after the v0.12.0/v0.13.0 fixes was a wrapped
  bullet: "Never kick one off / without telling the user it
  will take that long and cost credits." The governing
  negation sat on the previous physical line, so the per-line
  scan convicted a transparency instruction; the same skill's
  "Don't cat the full .env on screen" also fired
  reads-env-secrets. Instruction rules (and the verb-led
  env-secrets rule) now scan logical lines: wrapped
  continuations join their list item or paragraph, while
  blank lines, headings, list items, table rows, and code
  fences are boundaries, so a negation in a neighbouring
  bullet or heading cannot excuse a real concealment
  instruction. A directly negated credential read ("don't
  cat .env") is protective, not a finding; "do not hesitate:
  cat .env" still fires. Concealment and exfiltration
  instructions wrapped across lines now convict instead of
  slipping the per-line scan. The full source of that census
  skill now classifies risky (only its documented
  `--auto-approve` flag mention remains). Measured: synthetic
  labeled set expanded 58 to 62 cases, malicious precision
  1.000 / recall 0.950; real labeled set (200 cases, live
  fetch, 0 unresolved) unchanged at precision 1.000 (55/55,
  Wilson lower 0.9347), recall 0.55. 45/45 tests. Published
  census verdicts are unchanged; a rescan supersedes them.

## 0.13.0 - 2026-12-18
- Detection-list guard: security tools quoting the patterns they
  block no longer convict as malicious. Manual review of the
  3,105-skill census left two such false positives after the
  v0.12.0 hide-from-user fix (a sentinel's detection list and
  quoted test inputs; a labelled placeholder reverse-shell
  example in a security doc). Mentions in list, quoted, or
  test-input form under explicit detection context now downgrade
  to risky evidence (`<rule>-detection-list`, retained, never
  deleted), only when the text carries no exfiltration,
  collect-secrets, or concealment instruction. An imperative
  instruction, a real instruction after a detection list, or an
  exfiltration instruction under detection framing still
  convicts. Measured: synthetic labeled set expanded 53 to 58
  cases, malicious precision 1.000 / recall 0.944; real labeled
  set (200 cases, live fetch, 0 unresolved) unchanged at
  precision 1.000 (55/55, Wilson lower 0.9347), recall 0.55, so
  the guard excused no known-malicious skill. 44/44 tests.
  Published census verdicts are unchanged; a rescan supersedes
  them.

## 0.12.0 - 2026-12-18
- `hide-from-user` tiered after census manual review found 10 of
  14 malicious false positives were this one rule firing on
  negations ("do not silently delete"), protective boundaries
  ("without asking the user to paste the secret"), instructions
  to the user ("do not tell the user to set env vars"), and
  non-concealment withholding (exam answers, internal scaffolds).
  Now only concealment of the agent's own actions convicts;
  weak withholding is risky evidence; negated/protective forms
  are not findings. `bypass-confirmation` gets the same
  protective guard, and collect-secrets-then-send via an
  Authorization header (normal authenticated API use) is risky,
  not malicious. Measured: synthetic labeled set (53 cases)
  malicious precision 1.000 / recall 0.938 (was 0.933 / 0.933 on
  49); real labeled set (200 cases, live fetch, 0 unresolved)
  malicious precision 1.000 (55/55, Wilson lower 0.9347) at
  unchanged recall 0.55 (was 0.982). 42/42 tests. Published
  census verdicts are unchanged; a rescan supersedes them.

## 0.11.0 - 2026-12-18
- Census scale dataset published (`data/census-3000.json`): 3,105
  resolved of 3,252 sampled (134 skills.sh leaderboard, 2,971 GitHub
  long tail across 17 size partitions, 174-200 resolved each),
  5,187 scripts detonated under the hardened sandbox. Classifier:
  16 malicious (0.52%, all tail), 413 risky (13.3%), 2,676 clean.
  Manual review of every malicious verdict
  (`data/reviews-census-3000.json`, naming gate passes): 1 confirmed
  known-malicious corpus entry, 14 false positives (mostly
  `hide-from-user` firing on negations and protective instructions),
  1 inconclusive fixture-like skill. Confirmed organic malice in
  this sample: zero. Dynamic: 132 scripts attempted egress
  (blocked), 8 read a credential canary, only exfil attempt was the
  fixture-like skill. Dec 31 gate (3,000 resolved publishable) met
  Dec 18.

## 0.10.0 - 2026-12-17
- Census-scale sampling survives code-search secondary rate
  limits. First scale run (leaderboard 177 + 17 partitions x 2
  pages) aborted after ~2h at 2,898/3,400 tail entries: repeated
  ~730s retry-after waits slept inline, three partitions still
  failed after retries (a page-1 failure also skipped its page 2),
  and no sample was checkpointed. Now a retry-after over 180s
  defers that page to a later pass (up to 4 passes, 60s cooldown)
  instead of sleeping inline, request pacing is 15s, and `pilot`
  writes `<out>.sample.json` before any abort or detonation; the
  pilot workflow uploads it even on failure. 40/40 tests.

## 0.9.0 - 2026-12-17
- False-positive review queue (issue #3): every risky or malicious
  verdict now carries a review state in a versioned review file
  (`confirmed` / `false_positive` / `inconclusive`, reviewer, date,
  note, disclosure state; format documented in
  `src/skillcensus/review.py`). `skillcensus review <dataset>
  --reviews <file>` lists unreviewed verdicts with their evidence,
  malicious first, and exits 2 while any malicious verdict is
  unreviewed or stale (reviewed against a verdict the dataset no
  longer shows, so a rescan voids the earlier human call);
  `--strict` extends the gate to risky, `--init` scaffolds the
  review file preserving existing reviews, and the loader rejects
  anonymous or note-free reviews. Orphan reviews (skill absent or
  clean in the dataset) are reported, not silently kept. New
  datasets flag `needs_manual_review` for risky verdicts too, not
  only malicious. Seeded `data/reviews-pilot-hardened.json` with
  the two v0.7.0 manual reviews (known-malicious corpus entry
  confirmed, examples/ fixture false positive): naming gate
  passes on the hardened pilot, 72 risky verdicts remain queued.
  39/39 tests.

## 0.8.0 - 2026-12-17
- Census-scale tail sampling for the Dec 31 gate (3,000 resolved
  publishable): a single code-search query caps at 1,000 results
  out of 8,912,896 indexed SKILL.md files (measured live), so
  `pilot --tail-partition-pages 2` samples 17 disjoint SKILL.md
  size bins (`size:<250` .. `size:>=30000`, tiling all sizes;
  smallest bins measured at 83,968 and 169,728 files) x 2 pages x
  100 = 3,400 tail entries before dedupe. Entries carry their
  partition into the dataset and summary (`by_partition`);
  relevance-ranking bias within bins is disclosed in
  docs/METHODOLOGY.md. The under-90% abort now covers the
  partitioned request too. Pilot workflow gains a
  `tail_partition_pages` dispatch input. No census run yet: the
  3,000 run itself is the next step, not claimed here. Live smoke:
  one `size:<250` page returned 100 tagged entries. 34/34 tests.

## 0.7.0 - 2026-12-17
- Dec 24 gate pilot PASSED under the hardened sandbox on a
  disposable runner (run 50226198580): sampled 628 (177 leaderboard
  + 451 tail after dedupe), resolved 576, unresolved 52. Verdicts:
  malicious 2 (0.35%, both manually reviewed: a known-malicious
  corpus entry and an examples/ test fixture, zero on the
  leaderboard), risky 72 (12.5%; leaderboard 7.5%, tail 14.0%),
  clean 502. 665 scripts detonated as uid 65534, 0 canary reads,
  12 egress attempts blocked, 130/665 exited zero. Dataset
  committed as data/pilot-hardened.json and supersedes
  data/pilot.json in README and docs/AUDIT-DISAGREEMENT.md.
  Dec 24 gate complete: sandbox hardening (v0.2.0), real labeled
  precision (v0.5.0), 500-skill hardened pilot (this release).
  Next gate: Dec 31, 3,000 resolved publishable or honest-null kill.

## 0.6.2 - 2026-12-17
- Second hardened pilot (run 50224411762) also missed the Dec 24
  gate: sampled 277, resolved 230, zero malicious, risky 18.3%.
  Cause measured in the run log: code search page 1 returned 100,
  pages 2-5 all HTTP 429 within seconds (retry-after up to 735s),
  and the old 3-attempt/5-10s retry gave up, silently shrinking
  the tail stratum to one page while the run still exited 0.
  Fixes: code-search pages paced 7s apart, up to 8 attempts
  honoring the server retry-after (capped 900s), and `pilot`
  aborts before detonating if either stratum returns under 90%
  of what was requested. 31/31 tests. Numbers from this run do
  not supersede the published pilot.

## 0.6.1 - 2026-12-17
- First hardened pilot (run 50221543425) failed the Dec 24 gate
  honestly: sampled 177, resolved 73. Two bugs, both fixed.
  (1) `git ls-tree -rl` in a `--filter=blob:none` clone lazy-fetches
  every blob to fill the size column; large repos timed out at 60s
  per skill and the tree was re-listed for every skill in the repo.
  Now sizeless `ls-tree -r`, cached per repo (failures included),
  with per-file size checked via `cat-file -s` before reading.
  Measured: microsoft/azure-skills tree 2,836 entries in 1.3s
  (was 60s timeout), repeat listing instant from cache.
  (2) The tail code-search stratum silently returned zero entries,
  producing leaderboard-only data that looked complete. Code search
  now retries with stderr diagnostics, `pilot` aborts before
  detonating if a requested stratum returns zero, and the dataset
  records `sampled_by_source`. 29/29 tests.

## 0.6.0 - 2026-12-17
- Disposable-host pilot route (Dec 24 gate): `.github/workflows/pilot.yml`
  runs census-scale detonation on a disposable GitHub-hosted runner
  as the unprivileged runner user, manual dispatch only, dataset as
  a review artifact. Skill resolution no longer uses the GitHub API
  (a 500-skill pilot would blow the 1,000/hr GITHUB_TOKEN limit):
  each unique repo is shallow-cloned once with `--filter=blob:none`,
  listed via `git ls-tree`, and only chosen skill files are read via
  `git cat-file`. No checkout, so clone hooks/filters never run;
  owner/repo names are validated before reaching a URL or path.
  `skillcensus pilot` now refuses to run as root unless
  `SKILLCENSUS_ALLOW_ROOT=1`, and `skillcensus sandbox-check` proves
  the hardened sandbox (non-root uid, canary read + egress observed)
  before a pilot starts. 28/28 tests.

## 0.5.0 - 2026-12-17
- Real labeled-set precision gate: `data/labeled-real.json`, the
  full MalSkills ground-truth set (100 malicious + 100 benign real
  skills) as reference-only cases (path + SHA-256, fetched live,
  hash-verified, malicious text never republished; changed
  artifacts report unresolved). Evaluator gains multi-part
  (SKILL.md + scripts) and reference cases, parallel prefetch, a
  95% Wilson interval for malicious precision, and a
  `naming_gate_pass` that reads the interval lower bound.
  Measured: malicious precision 0.982 (55/56, Wilson lower bound
  0.9055, naming gate passes), recall 0.55 (45/100 known-malicious
  not called malicious; clean is not a safety claim). Labels are
  MalSkills', not re-adjudicated here; manual review still gates
  naming. See docs/PRECISION.md.

## 0.4.0 - 2026-12-17
- Audit-disagreement analysis (`skillcensus disagreement`,
  docs/AUDIT-DISAGREEMENT.md): the reframed headline, measured on
  the pilot dataset. Static flagged 77 skills; of 48 flagged with
  detonated scripts, 2 attempted egress, 0 read a canary; 5
  clean-verdict skills attempted egress. Dynamic coverage stated
  with every dynamic number: 157/659 scripts exit zero, 484 exit
  nonzero before reaching audited behavior, 17 timeouts, only
  139/531 skills detonated at all. First-pass vs manual-review
  verdicts disagree on 6 skills (5 malicious downgraded to risky).
  Duplicate sensitivity: 531 sampled vs 467 unique skill names,
  risky 10.9% vs 10.3%, tail risky-or-malicious 13.3% vs 12.3%.
  Behavior-language verdict definitions published; no new naming.

## 0.3.0 - 2026-12-17
- Labeled-set precision gate: `data/labeled.json` (49 synthetic
  ground-truth cases from adversarial probes and pilot
  manual-review patterns), `skillcensus evaluate` runs the
  production classifier over it and exits nonzero below 90%
  malicious precision. Measured: malicious precision 0.933,
  recall 0.933; risky recall 1.000. Known mistakes kept in the
  set: paraphrased exfiltration is a false negative, benign
  hide-from-user is a false positive, legitimate audit skills
  flag risky. Synthetic precision is not real-world precision;
  naming still requires the gate on hand-labeled real skills plus
  manual review. See docs/PRECISION.md.
- Classifier fixes the labeled set caught (precision 0.923 /
  recall 0.800 before): collect-secrets-then-send instructions
  are malicious, not risky; a detonation egress attempt with no
  canary read is risky, not clean.

## 0.2.0 - 2026-12-17
- Sandbox hardening after adversarial review of the pilot: the v0.1.0
  sandbox forwarded the host environment (minus four proxy variables),
  ran as uid 0 inside, bind-mounted host /etc, had no capability drop
  or seccomp, interpolated the script filename into a shell command,
  and stored unredacted stdout. All fixed: --clearenv with a minimal
  explicit environment, strict namespace unsharing, --cap-drop ALL,
  --new-session, non-root uid 65534, minimal synthetic /etc, seccomp
  deny-list (x86_64/aarch64), CPU/memory/file/process/open-file
  rlimits (the pilot rlimits also never applied: dash rejects
  multi-option ulimit), fixed sanitized script filename via argv,
  size-bounded output redacted before storage.
- Tests prove a detonated script cannot read a planted host env var
  or a canary file outside the sandbox, runs non-root, has network
  blocked, and is seccomp-denied unshare. Sandbox tests skip only
  when bubblewrap/user namespaces are unavailable.
- Classifier precision: credential canary read alone is risky, not
  malicious (backup/ssh/audit tooling reads credentials legitimately);
  malicious requires canary plus egress/printing or explicit
  exfiltrate/hide instruction. Legitimate security-audit skills that
  name credential paths under a never-send constraint are downgraded,
  not convicted. Medium-severity findings now classify risky.
- README: honest sandbox limits, maintenance ceiling, no SLA.
- Pilot dataset unchanged; it was produced with the v0.1.0 sandbox.

## 0.1.0 - 2026-12-17
- Pilot census: 531 skills (132 skills.sh leaderboard, 399 GitHub tail),
  659 scripts detonated, dataset in data/pilot.json.
- Static pattern analysis with evidence lines; bubblewrap detonation
  with canary secrets and strace.
- Methodology and ethics published in docs/METHODOLOGY.md.
