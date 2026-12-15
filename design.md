# hemma — homelab DNS, Caddy, and auth config manager — Design Document

A Go CLI (`hemma`) that generates and reconciles split-horizon DNS records (Pi-hole/dnsmasq),
reverse-proxy site blocks (Caddy), and auth-provider config for a homelab, from a single
declarative source of truth committed to a git repository.

> This document describes the current implementation. It was reconciled against the code
> (`internal/{config,plan,render,sync,manifest,cli}`) — section references in code comments
> (`design §N`) point back here. Historical note: the binary and CLI were named `sd`, then
> `splitdns`, and are now `hemma` (renamed when the tool outgrew "split DNS" — it also manages
> Caddy and auth-provider config). The on-disk manifest name, generated filenames, Caddyfile
> import line, and .gitignore markers changed at each rename; both legacy generations are
> auto-migrated (§5, §6.4). `splitdns` remains a shipped alias of the `hemma` binary. This
> document was `sd-design.md` before the hemma rename.

## 1. Context and constraints

- The homelab is a **single git repository**, one directory per machine
  (e.g. `edge/`, `core/`).
- Deployment is **`git pull`** per machine, then a live-reload step. The generators do **not**
  deploy or SSH anywhere — they only write files into the local repo checkout. Making the
  written config *live* is a separate, explicit step run on each host: `hemma apply` (§6.3),
  which restarts Pi-hole / validates + reloads Caddy / validates + restarts the auth
  provider. (This is a change from the original
  design, which left reload to an external deploy wrapper; `apply` folds that in as a command
  but still runs per-host and never SSHes.) `hemma deploy` (§6.8) automates that per-machine
  pull + apply fan-out over ssh — the one deliberate exception to the no-SSH non-goal (§12).
- A service's artifacts fan out across **two machine directories**: its DNS record lives on
  the resolver host (`defaults.dns_host`), its Caddy site block lives on the host that runs the
  service. Therefore the source of truth must be **repo-level**, not per-machine.
- DNS uses dnsmasq `local=` + `address=` directives via Pi-hole v6
  (`FTLCONF_misc_etc_dnsmasq_d: 'true'` must be set so `/etc/dnsmasq.d/*.conf` is sourced).
  `conf-dir` does **not** recurse into subdirectories — generated `.conf` files live directly
  in `dnsmasq.d/`, with `.generated.` in the filename as the marker (§4.1).
- Caddy serves wildcard certs pushed by an external acme.sh pipeline (every cert to every host).
  The tool never touches certs or ACME; it generates the per-domain `tls_<domain>` snippet (§4.3)
  and emits site blocks that `import` it.

## 2. Core model

- **The YAML file is the desired state and the sole source of truth.** It is committed to git.
  (The one exception: the auth snippet body is read from an external file referenced by
  `defaults.auth_snippet`, §4.5.)
- The tool is **reconcile-and-report**, Terraform/`make` style: every reconcile re-derives all
  output from the YAML as far as it validly can.
- There is **no checksum / lock / adopt gate.** Because every run re-derives all output from
  the YAML, drift cannot accumulate, and git operations (merges, edits from another clone,
  cherry-picks) "just work" — the tool has no opinion about *how* the YAML reached its current
  valid state.
- **Partial success is the norm.** Invalid entries are skipped and reported; valid entries are
  still generated. The only globally fatal condition is YAML that cannot be parsed at all.
- **Reconcile is not a user command.** Unlike the original design (which exposed
  `sync --incremental|--complete`), the reconcile engine is invoked automatically as the tail
  of every mutation. The mode is chosen by the mutation's shape, not by a user flag (§6.1). The
  user-facing surface for "make it match / make it live" is `doctor --fix` (repo) and `apply`
  (running daemons).
- **Naming: mechanism for fields, horizon for horizons.** Field names describe the MECHANISM
  (`tunnel` — is a cloudflared ingress entry generated; `tunnel_dir`; `trusted_proxies`), and a
  bool field is answered `yes`/`no` on every user-facing surface (editor confirms, `list`'s
  TUNNEL column, the add summary). The words **`local`** and **`public`** mean a HORIZON and only
  that — where a request came from, or which horizon a name resolves on: they are the
  `auth.policy` keys (§4.8) and the language of this document, never a field name. This
  separation is deliberate and was learned twice: top-level `public_paths` moved under `auth` as
  `bypass_paths` (July 2026) and the service field `public` became `tunnel` (August 2026), both
  because one word was doing two jobs at different altitudes. So `tunnel: true` (mechanism, bool)
  puts a service on the *public horizon* (vocabulary), and `auth.policy.{local,public}` says what
  each horizon requires.

## 3. Source of truth: `services.yaml` (repo root)

The tool **owns** this file and rewrites it wholesale on mutation. Ordering is not preserved
and is unimportant. The file is machine-owned; human comments are not preserved (document
intent in a README, not in the YAML).

The in-memory `Config` uses a `map[string]Domain` for domains, but the on-disk (wire) form
serializes `domains` as a **plain sorted list of strings** — there is no per-domain data to
carry, so a list is cleaner than a map of empty objects.

```yaml
hosts:
  edge:       { ip: 192.0.2.1 }   # a host's name is its repo directory; `dir:` overrides only if they differ
  core: { ip: 192.0.2.2, ssh: admin@core.lan }  # optional verbatim ssh(1) destination for `deploy` (§6.8); defaults to the name

domains:
  - example.com   # TLS snippet name + cert path are derived from the domain
  - example.net

defaults:
  dns_host: edge                        # the single resolver host (set via: hemma defaults set dns-host)
  auth_snippet: authelia/forward-auth.caddy  # optional; auth directive copied into (auth) — §4.5
  auth_service: authelia              # optional; the service that IS the auth backend — §4.5
  # deploy_host: edge                   # optional; the ONE host `hemma deploy` may run from —
                                      # deploy refuses elsewhere, doctor audits readiness only there (§6.8)
  # tunnel_dir: cloudflared           # optional; where each host's cloudflared config.yml is
                                      # written (relative to that host's repo dir) — §12. Unset:
                                      # public services get no ingress entry generated for them yet.
  # local_networks: [10.0.0.0/8]      # optional; what counts as the LOCAL horizon for a
                                      # per-horizon auth.policy — §4.8. Grants nothing alone.

services:
  docs:
    fqdn: docs.example.com
    host: core                    # machine that runs the service; Caddy site block goes in its dir
    backend: docsapp:8000
    # disabled: true                  # optional; see §6.1 (enable/disable)
    # tunnel: true                    # optional; generate a cloudflared ingress entry — §12.
                                      # absent = local horizon only (pre-rename key: public)
    # auth: forward                   # optional auth mode: forward|oidc|external (or legacy true=forward) — §4.5
    # auth:                           # per-horizon requirement (§4.8), forward or oidc mode:
    #   mode: forward
    #   policy: {local: bypass, public: one_factor}
    # auth:                           # object form when groups or bypass paths are set:
    #   mode: forward
    #   groups: [admins]              # provider groups allowed access — §4.5
    #   bypass_paths: [/health]       # paths exempt from the gate (forward only) — §4.5
```

Notes:
- The A record's IP is **looked up** from `hosts[<host>].ip`. The IP is declared once per
  machine and never repeated in service entries.
- A host's repo directory defaults to its name (`hosts` key). A `dir:` field exists for the
  rare case where directory ≠ name, but the convention (and the whole fleet today) is dir == name.
- `local_networks` are the CIDRs a per-horizon `auth.policy` treats as the **local horizon**
  (§4.8). Repo-wide because it describes the network, not any one service — a VLAN renumber is one
  edit rather than one per service. It grants nothing on its own: which services vary their
  requirement by horizon is per-service and off by default.
- `deploy_host` names the **single fan-out origin** for `hemma deploy` (§6.8). Set via
  `hemma defaults set deploy-host <name>`. Two effects: deploy **refuses** to run anywhere else (before
  the preflight and before any ssh), and `doctor` audits deploy readiness only there. Both exist
  because readiness is a property of the ORIGIN, not of every host: on a segmented network a
  non-origin host may have no route to its peers, so the finding would be unfixable by design and
  a permanently failing doctor teaches people to ignore doctor. A machine matching no declared
  host counts as "not the origin" for both. Unset preserves the old behaviour — runnable and
  audited everywhere — so adoption is opt-in. Nothing is generated from it.
- `dns_host` is a **single repo-wide resolver** (`defaults.dns_host`, set via
  `hemma defaults set dns-host`). Every service's DNS record is routed through it; there is **no
  per-service override**. **Do not hardcode which host that is** — always read `defaults.dns_host`.
- `tunnel` **opts a service into the public horizon**: `true` means a cloudflared tunnel ingress
  entry is generated for its fqdn, so the internet can reach it; absent means local only. Set via
  `add/update service --tunnel` (§6.1; `--public` is still accepted as a pre-rename alias).
  A plain bool, not a tri-state — absent and `false` are the same statement.
  Named `public` until August 2026: the old name invited reading it as "not local" (it does not
  mean that — see below) and sat one word away from auth concepts that are about a request's
  ORIGIN rather than reachability. `tunnel` names the mechanism and pairs with
  `defaults.tunnel_dir`. Legacy files are migrated on load and the old key stops being emitted on
  the next rewrite (`Service.UnmarshalYAML`) — the same accept-both-then-re-emit approach as
  `public_paths`, the manifest, and the Caddyfile-import renames.
  There is no value for "local", because locality is never in question: a declared service always
  gets a Pi-hole record and a Caddy block. And there is no value for "public but not local", for
  the same reason. Why this is a bool rather than a `horizon` enum or a `horizons` array — and why
  a VPN is not a third horizon — is set out in §12.
  hemma generates the tunnel ingress entry for it directly (§12) — there is no separate
  reconciliation step; a `tunnel: true` service with no ingress entry (e.g. `tunnel_dir` unset)
  surfaces as ordinary generated-file drift, the same as a missing DNS record or Caddy block.
- `auth.bypass_paths` was a top-level `public_paths` until July 2026. It moved under `auth`
  because it is only meaningful with mode `forward`, and because the old name collided with the
  unrelated `public` field (itself since renamed to `tunnel`). Legacy files are migrated on load and the old key stops being emitted
  on the next rewrite (`Service.UnmarshalYAML`) — the same accept-both-then-re-emit approach as
  the manifest and Caddyfile-import renames.
- A service's domain is chosen by matching its `fqdn`'s longest matching registrable domain
  suffix against the `domains` list; the TLS snippet name (`tls_<domain with dots→underscores>`)
  and cert path are derived from that domain — no per-domain config.

## 4. Generated output

The tool owns dedicated subdirectories. Filenames are human-readable and carry a `generated`
marker. Every generated file starts with the header
`# GENERATED by hemma — do not edit. Source: services.yaml`.

### 4.1 DNS record (per service)
Path: `<dns_host>/pihole/data/dnsmasq.d/<service>.generated.conf`
*(directly in `dnsmasq.d/` — pihole's `conf-dir` does not recurse, so no `generated/` subdir;
the marker is in the filename. `<dns_host>` is the resolver host's repo directory.)*

Content (two directives):
```
# GENERATED by hemma — do not edit. Source: services.yaml
local=/docs.example.com/
address=/docs.example.com/192.0.2.2
```

- `local=/<fqdn>/` makes dnsmasq **authoritative for the whole name**, so query types with no
  local record — notably the **HTTPS/SVCB (type 65)** record — return NODATA instead of being
  forwarded upstream and cached. This is required, not cosmetic: `address=` alone covers only
  A/AAAA; without `local=`, dnsmasq forwards the type-65 query to Cloudflare, and SVCB-aware
  clients (Safari, Chrome/Edge) follow its public endpoint hint, bypassing split-horizon.
  (This directive is **new since the original design**, which emitted only the two `address=`
  lines and thus leaked the SVCB record.)
- The A record points at `hosts[host].ip` (the machine that RUNS the service), **not** the
  dns_host.
- **No AAAA is emitted.** `local=` already answers AAAA with NODATA, so the public AAAA never
  leaks and clients use the A record. (This replaced an `address=/<fqdn>/::` line: dnsmasq
  answers that with a real `::` record, and IPv6-first clients on a Linux host — curl, for
  one — dial `::` as the host itself, so from the resolver host a service on another host
  reached the resolver's own Caddy. `::1` is wrong for the same reason.)

### 4.2 Caddy site block (per service)
Path: `<host>/caddy/data/sites/<service>.caddy`
*(`<host>` is the service host's repo directory.)*

Content (plain service):
```
# GENERATED by hemma — do not edit. Source: services.yaml
docs.example.com {
	import tls_example_com
	reverse_proxy docsapp:8000 {
		header_up X-Forwarded-For {client_ip}
	}
}
```

- `import tls_<domain>` uses the snippet name derived from the matched domain
  (`tls_` + domain with dots→underscores, e.g. `tls_example_com`).
- `backend` is emitted verbatim as the `reverse_proxy` upstream. It is expected to be a Docker
  network reference (`container:port`) resolvable on the serving machine's Docker network — not
  a LAN IP. The tool validates only shape (`^[A-Za-z0-9._-]+:[0-9]+$`), not reachability.
- Every `reverse_proxy` sets `X-Forwarded-For` to `{client_ip}`, the client Caddy resolved from
  `trusted_proxies` (§4.7), so the app receives one address and needs to trust only Caddy. The
  examples below leave that block out unless it carries something else.
- A service's **auth mode** (`auth:`, §4.5) decides the gate. It is one of `forward`, `oidc`,
  `external`, or none (unset). Legacy `auth: true` still parses as `forward` and is re-emitted as the string
  form. When the mode is `forward`, the site imports the `(auth)` snippet before proxying, so
  Caddy runs the forward-auth check first and only proxies on success — one uniform shape
  regardless of `auth.bypass_paths`:
  ```
  docs.example.com {
  	import tls_example_com
  	import auth
  	reverse_proxy docsapp:8000
  }
  ```
  `auth.bypass_paths` (§4.5) is **not rendered in Caddy at all**: every request goes through the
  forward-auth check, and the exemptions live solely in the generated auth-provider bypass
  rules (§4.6). (**Changed from the original design**, which emitted per-path `handle` blocks
  before an auth-gated catch-all — two matchers for one intent; §4.5 has the rationale.
  The catch-all `handle` wrapper went with them: with a single branch it added nothing.)
  When the mode is `oidc`, `external`, or none, a **plain** `reverse_proxy` is emitted with
  **no** `import auth` — hemma adds no gate for any of them. They render identically on purpose;
  the mode is still recorded in `services.yaml` so the protection intent stays legible rather
  than silently "none". The three differ only in what they DECLARE, and hence in what `doctor`
  does: `oidc` means Authelia (the app drives the OIDC flow itself) and is validated against a
  registered Authelia OIDC client; `external` means authenticated by something that is **not**
  Authelia (app login, API token, edge proxy) and is validated against **nothing** — the auth
  lives outside hemma's provider boundary; none means no auth. `oidc` and `external` render the
  same but are opposites — the one predicate that separates provider-touching modes from the
  rest is `AuthMode.UsesProvider()` (true for forward/oidc only), and every provider-facing
  site (access-control generation, OIDC-client check, users-db check, wiring check) branches on
  it, so an `external` service is invisible to Authelia validation entirely. Groups and
  `bypass_paths` require a provider-backed mode for the same reason — nothing consumes them
  otherwise, so they are refused on none/external.
- When the service **is** the auth backend (`name == defaults.auth_service`, §4.5), its
  `reverse_proxy` additionally preserves the inbound `X-Forwarded-Host`:
  ```
  auth.example.com {
  	import tls_example_com
  	reverse_proxy authelia:9091 {
  		header_up X-Forwarded-For {client_ip}
  		header_up X-Forwarded-Host {header.X-Forwarded-Host}
  	}
  }
  ```
  Without this, the auth backend would reset `X-Forwarded-Host` to its own (auth) domain, so
  Authelia treats itself as the post-login target and loops the redirect. The value is whatever
  the trusted outer Caddy hop computed, so preserving it is not a spoofing vector.
- **Extra directives** (`extra_directives`, per service; `--extra-directives <file>`): a repo-relative
  path to a file of directives that hemma copies into this service's site block inside **one
  `route { }` block** — after the TLS import and any auth gate, before `reverse_proxy` — under a
  `# extra_directives: <path> (edit that file, not this one)` comment, each line two tabs deep. It
  exists for a rule hemma has no field for (a matcher plus `uri`, `header`, ...) so it survives
  regeneration instead of being hand-edited into a generated file. Named for the mechanism, like
  `tunnel` and `bypass_paths`, never for the proxy product. A blank file adds nothing, and a service
  without the field renders byte-identically to before.
  - **Why a route block: so a rule runs after the gate.** Caddy runs bare directives in its own fixed
    order, not the order written, and that order puts `rewrite`, `uri` and `header` BEFORE
    `forward_auth`: a bare `uri` rule would change the path the gate judges, whether it is written
    before or after `import auth`. Checked against a real Caddy (v2.11.7, `caddy adapt`): bare, the
    rule runs before the gate in both gated shapes; inside a route block it runs gate, then the rules in
    written order, then the app, in both gated shapes, and rules then app on a service without a gate —
    so a rule means the same whether or not the service later gets a gate. The same Jellyfin rules
    adapt to the same matchers and rewrites either way.
  - **Handler directives only.** Caddy itself refuses a site-level directive (`log`, `tls`, ...)
    inside a route block ("only handler directives can be used"), so a misplaced one is stopped at
    `caddy validate`, which `hemma apply` runs before any reload; hemma does not parse the body
    otherwise, as with `defaults.auth_snippet` (§4.5).
  - **One template.** The site block is rendered from one constant template string
    (`render.siteTemplate`, parsed once into `siteTmpl`; text in the code, not a file, and nothing in
    services.yaml can change it) with a single slot for the extras. The extras are data handed to the
    template, never parsed as template text, so a `{{` in a rule is copied as written
    (`TestCaddySiteWithDirectives_ExtrasAreNeverTemplateText`).
  - The path must be plain and inside the repository: absolute paths, `..` escapes and symlinks that
    resolve outside it are refused (`config.ValidExtraDirectivesPath`, `LoadExtraDirectives`). The
    flag also requires the file to exist now (validate before persist), and `''` clears the field.
  - **Keep-last-good on an unreadable file**, the same stance as `auth_snippet`: a service whose
    file cannot be read is NOT regenerated without its directives — that would silently drop a rule.
    Its existing site file is pinned to what is on disk (`plan.PinExtraDirectivesToDisk`, used by
    sync, drift detection, `doctor` and `doctor --fix`), the failure is reported, and sync and
    `doctor` exit non-zero. Other services are unaffected.
  - Editing the file makes the generated site stale: drift detection plans with the file's current
    content, so `hemma doctor` reports the site as modified and `hemma doctor --fix` regenerates it.
    This is exactly how an edited `auth_snippet` source behaves today (§9, *Drift*; checked against the
    real binary): nothing is rewritten on its own, and the UI's Issues tab and its Fix button are the same
    two commands.
    The interactive `update service` editor does not offer the field and leaves it as it is.

### 4.3 TLS snippet (per host × domain)
Path: `<host>/caddy/data/tls/tls_<domain>.caddy`

Content:
```
# GENERATED by hemma — do not edit. Source: services.yaml
(tls_example_com) {
	tls /etc/caddy/certs/example.com/fullchain.cer /etc/caddy/certs/example.com/privkey.key
}
```

The tool generates one snippet **per domain on every host** (the acme pipeline pushes every
cert to every host, so the snippet is valid everywhere). Cert paths follow the fixed convention
`/etc/caddy/certs/<domain>/{fullchain.cer,privkey.key}`. These files are owned/tracked under a
synthetic manifest key per domain (`@domain:<name>`, §5) and GC'd when a domain or host is
removed.

### 4.4 Caddyfile integration
Path: `<host>/caddy/data/hemma.generated.caddy` (per host)

Each host's main `Caddyfile` must import `hemma.generated.caddy`, whose content is fixed and
imports three things **in order**:
```
# GENERATED by hemma — do not edit. Source: services.yaml
import hemma.auth.generated.caddy
import tls/*.caddy
import sites/*.caddy
```
Order matters: the `(auth)` snippet (§4.5) and the `tls_*` snippets must be **defined before**
`sites/*.caddy` (the blocks that import them). `hemma.auth.generated.caddy` sits directly in
`caddy/data/` (a sibling of the import file), so it is *not* swept up by the `sites/`/`tls/`
globs and must be imported by name — which is why it is listed explicitly and first.

The tool never edits the main `Caddyfile`; it writes this import file and tracks it under the
synthetic manifest key `@caddy-import`. Its content never changes after first write, but every
reconcile ensures it exists on every host. It is not counted as a service in output.

`hemma doctor` checks that each host's `Caddyfile` contains the import line;
`hemma doctor --fix` appends it if missing (and rewrites a pre-rename `import
splitdns.generated.caddy` / `import sd.generated.caddy` line in place) (§6.4).

### 4.5 The `(auth)` snippet + auth backend

The `(auth)` snippet is a **generic** mechanism: its body can hold **any** Caddy auth directive
(`forward_auth`, `basic_auth`, a JWT check, an IP allowlist, …) and hemma is agnostic to its
contents — it copies the file through, substituting only the `@@AUTH_SERVICE@@` token (below).
The common case, and the one the "auth backend" role and loop guard below are built around, is a
`forward_auth` provider (Authelia et al.); those parts are forward-auth-specific and noted as
such.

Optional auth is a **repo-global** concern with **per-service opt-in**, split into two
generated pieces plus one config role:

**The `(auth)` snippet** — Path: `<host>/caddy/data/hemma.auth.generated.caddy` (per host,
**always generated**, synthetic manifest key `@auth-snippet`).

- `defaults.auth_snippet` is a repo-relative path to a Caddy file holding an auth
  directive. Its contents are read (`config.LoadAuthSnippet`) and copied (each line indented one
  tab) into the body of a snippet named `(auth)`. The body is **opaque** to hemma with exactly one
  exception: the `@@AUTH_SERVICE@@` token (`render.AuthServiceToken`), replaced with the
  forward-auth target resolved **for that host**. Nothing else is parsed or rewritten.
  ```
  # source: shared/auth.caddy
  forward_auth @@AUTH_SERVICE@@ {
      uri /api/authz/forward-auth
      copy_headers Remote-User Remote-Groups Remote-Name Remote-Email
      header_up X-Forwarded-Proto https
  }
  ```
  On the host that **runs** `auth_service`, the token becomes that service's own `backend`
  (`authelia:9091` — a direct container hop). On **every other** host it becomes
  `https://<its fqdn>`, resolved by the split-horizon DNS this tool already generates.

  **Why this cannot be one literal target on every host.** The FQDN is correct from a *remote*
  host: the cross-host hop arrives from that host's declared IP, which §4.7 trusts, so the
  forwarded client IP survives. On the auth service's **own** host the same FQDN hairpins — the
  subrequest leaves the container, re-enters through the host's own published port, and arrives
  source-NAT'd from the **bridge gateway**. That is not a declared host IP and not a pinned
  container IP, so Caddy distrusts it, discards `Cf-Connecting-Ip`/`X-Forwarded-For`, and resets
  the client IP to the gateway (`172.18.0.1`) — the exact reset §4.7 describes for an untrusted
  hop, except no `trusted_proxies` entry fixes it without trusting the whole NAT path, i.e. every
  container that can reach the host's `:443`. Observed as Authelia logging
  `remote_ip=172.18.0.1` for every request to a service on the auth host, which silently defeats
  `access_control` `networks:` rules (§4.8): `local_networks` can never match an infrastructure
  address. Dialling the container directly removes the hop entirely — and one TLS round trip per
  authenticated request with it.

  The token is deliberately **not** Caddy's own `{$VAR}` env syntax. A missed substitution there
  would expand to empty and dial nothing; `@@AUTH_SERVICE@@` survives into `caddy validate` as a
  visibly bad upstream instead.

  **Unresolvable target → the empty stub, reported.** If the body needs a target
  (`auth_service` unset, naming an unknown or disabled service, or one with neither `backend` nor
  `fqdn`), every host gets the empty `(auth) {}` stub rather than a half-substituted
  `forward_auth`. `Plan.UnresolvedAuthTarget` records it, and unlike the §4.8
  `UnresolvedLocalPolicy` advisory this **exits non-zero**: a stub is valid Caddy that parses,
  validates, and gates nothing, so `import auth` would leave services unprotected with every
  other signal reporting success. It fails toward *less* auth, so it is an error, not a
  did-you-mean.

  A body with a hardcoded target and no token still works unchanged — it just keeps the
  same-host hairpin described above.
- The snippet name is the concept — `"auth"`, never a provider name — so swapping the backing
  provider (Authelia → something else) is a one-file content change, not a rename everywhere.
- The file is **always generated**. With no `auth_snippet` set, an empty `(auth) {}` no-op stub
  is written. Combined with per-service `auth: true` emitting `import auth`, turning auth on/off
  is a **single-file content change** — site blocks never move.
- **Keep-last-good on unreadable source**: if `auth_snippet` is set but the file can't be read
  at reconcile time, `LoadAuthSnippet` returns the error **without** clearing the in-memory body,
  and `plan.PinAuthSnippetToDisk` rewrites the planned `(auth)` content to whatever is already on
  disk. The command reports the error and exits non-zero (report-but-proceed, §8) but the
  existing generated snippet stays in place — it is **not** reset to the empty stub. A path typo
  must never silently disable auth fleet-wide. This is the one place a generated file's content
  derives from an external source rather than purely from `services.yaml`.

**The auth backend** — `defaults.auth_service` names the single service that *is* the
forward-auth portal (parallels `dns_host`: one repo-wide role, named by service, set via
`hemma defaults set auth-service <name>`, `-` clears). That service's site block gets the
`X-Forwarded-Host` preservation described in §4.2.

**Loop guard** (§7): a service with a non-none auth mode **and** `name == defaults.auth_service`
is refused and skipped — protecting the portal with itself would recurse every auth subrequest.
(The guard keys on the service name, not on parsing the opaque snippet body.) The planner's refusal is the
backstop for a hand-edited file; the commands that could *create* the state refuse it up front, before
anything is written (validate-before-persist, §6): `add service` and `update service` will not give the
`auth_service` a mode (an entry that already has one can still be updated in other ways), and
`defaults set auth-service <name>` refuses a service that has a mode, naming `hemma update service <name>
--auth-mode none` as the way out. The interactive editors already never offer a mode for it.

**Auth modes.** A service's `auth:` is a mode, not a bool (§4.2): `forward` emits `import auth`
before the proxy line; `oidc` renders a plain `reverse_proxy` (the app
does OIDC itself, hemma adds no gate); none/unset is unprotected. Legacy `auth: true` is read
as `forward` and re-emitted as the string form. The mode is what makes an OIDC service's
protection legible despite rendering plain Caddy.

**`auth.bypass_paths`.** A `forward`-auth service may declare a list of URL paths exempt from the
auth gate (e.g. a `/health` endpoint polled without credentials). Enforcement lives entirely in
the **auth provider**: each entry becomes a `bypass` rule in the generated access-control
artifact (§4.6), and the Caddy site block stays the uniform gated shape of §4.2 — every request
still traverses the forward-auth subrequest, and Authelia answers 200 for bypassed paths
without demanding a session. Only meaningful when `auth: forward`; ignored for all other modes.

(**Changed from the original design**, which ALSO emitted per-path `handle` blocks in Caddy so
exempt paths never touched the auth provider. That meant two matchers for one intent — Caddy's
path matcher and Authelia's resource regex — which could silently drift apart, and Caddy's
prefix-style matching made bare entries broader than they read. One policy engine removes the
dual-matcher drift and makes the access-control artifact the single answer to "who may reach
what". The trade-off is availability: bypassed paths now require the auth provider to be up,
where the old `handle` blocks kept e.g. `/health` reachable through an Authelia outage. It also
makes the §4.6 wiring non-optional for exemptions to work — doctor's wiring advisory calls out
the gated paths until then, §6.4.)

*Considered and rejected*: a raw-regex entry form (`- regex: '^…'`), possible only now that the
gate is Authelia (Caddy path matchers aren't regexes). Rejected: the two sugar shapes encode
correct anchoring, escaping, and query handling for free, whereas a hand-written regex fails
silently toward a *wider* unauthenticated surface (a missing `^`/`$` or unescaped `.` exempts
more than intended); and any realistic complex pattern decomposes into several sugar entries,
which reads as clearer policy anyway.

**OIDC client validation (read-only).** For each `auth: oidc` service, hemma reads the Authelia
config at `<auth_service host dir>/authelia/data/config/configuration.yml` (fixed path convention,
`config.DefaultAutheliaConfig`; host derived from `defaults.auth_service`) and checks that some
`identity_providers.oidc.clients[].redirect_uris` entry starts with `https://<fqdn>/`.
Missing → warn with the URI to register; config absent/unparseable → softer advisory; both
report-but-proceed. hemma **never writes** the Authelia config — registering the OIDC client and
configuring the app's OIDC env are out of scope (the same internal-horizon boundary as §12). The
match is fqdn-only because callback paths are app-defined (`/login`, `/oidc/callback/`,
`/accounts/oidc/<provider>/...`) and unknown to hemma.

**Auth groups.** A service's `auth:` also accepts an object form declaring which auth-provider
group names may access it:

```yaml
auth:
  mode: forward        # required in object form: forward|oidc|none
  groups: [admins]     # optional Authelia group names
```

The bool/string forms remain valid, and the tool re-emits the SHORT form (`auth: forward`) when
no groups are set — the object form appears in the YAML only when groups carry data. Set via
`--auth-groups a,b` on `add`/`update service` (`''` clears). Groups flow into the generated
access-control artifact (§4.6); groups with `mode: none` are a per-entry validation error (§7) —
there is no gate for them to apply to.

**Half-configured warnings** (`authConfigWarnings`, non-fatal, printed after a reconcile):
`auth_snippet` set but no `auth_service` (redirect-loop risk); `auth_service` set but no
`auth_snippet` (the `(auth)` block is a no-op stub); `auth_service` names a non-existent service;
fully configured but no service opted in; plus the OIDC advisories above. Auth still functions
around them, so they warn rather than block a reconcile — with one exception: `doctor` treats
snippet-set-but-no-`auth_service` as a **problem** (exit 1, §6.4), because it reproduces the
redirect-loop hazard the `auth_service` pairing exists to prevent.

### 4.6 Generated access control (auth-provider artifact)

Path: `<auth_service host dir>/authelia/data/config/hemma.access_control.generated.yml`
(next to `configuration.yml`; synthetic manifest key `@auth-access`).

hemma generates the auth provider's access-control rules from the same `services.yaml` intent
it already renders Caddy gates from, so "who may reach this service" is declared once. Emitted
only when `defaults.auth_service` is set **and** there is something to say: `access_control`
rules for `auth: forward` services, `identity_providers.oidc.authorization_policies` for
`auth: oidc` services **with groups or a per-horizon policy** (oidc services with neither need no
provider-side policy). An oidc policy carries the same two horizons as forward (§4.8): a
`networks: local_networks` rule with the local level first, then the catch-all with the public
level — scoped by `subject` when the service has groups, otherwise by `0.0.0.0/0` + `::/0`, since
Authelia calls a rule with neither criterion invalid. OIDC has no `bypass` level (plan refuses it). When neither applies, the file is not planned at all and a previously generated one is
GC'd like any orphan. Content, in stable alphabetical-by-service order:

```yaml
# GENERATED by hemma — do not edit. Source: services.yaml
access_control:
  default_policy: 'deny'
  rules:
    # per forward service: one bypass rule per auth.bypass_paths entry first
    # (Authelia rules are first-match, so exemptions must precede the gate)…
    - domain: 'status.example.com'
      resources:
        - '^/health(\?.*)?$'       # bypass_paths entry translated to a regex (see below)
      policy: 'bypass'
    # …then the access rule:
    - domain: 'pihole.example.com'
      policy: 'one_factor'
      subject:
        - 'group:admins'           # omitted entirely when the service has no groups

identity_providers:
  oidc:
    authorization_policies:        # one section; one named policy per oidc-with-groups service
      app:
        default_policy: 'deny'
        rules:
          - policy: 'one_factor'
            subject:
              - 'group:users'
```

**Bypass regex semantics.** These regexes are the **actual** auth.bypass_paths gate — Caddy renders
no per-path branches (§4.5), so precision here matters. Authelia matches `resources` against
the request path *including* the query string, hence the optional query tail on both shapes
(regex meta in the literal path is escaped):

- `/health` (no trailing `/*`) → `^/health(\?.*)?$` — the **exact** path only, query allowed;
  `/health/live` is NOT exempt.
- `/api/v1/*` → `^/api/v1([/?].*)?$` — the path itself **and anything below**, query allowed.

(**Changed from the original design**, which emitted the subtree shape for every entry — a
mirror of Caddy's path matcher was good enough when Caddy was the gate; now that these rules
enforce, a bare path must not silently exempt its whole subtree.)

**Subject OR semantics** (easy to get backwards): in Authelia, a subject that is a string or a
flat list of strings is an **AND** of criteria; **OR** requires a list of *lists*. Membership in
ANY of a service's groups must grant access, so multiple groups are emitted as nested
single-element lists (`- ['group:a']` / `- ['group:b']`); a single group is a plain list item.

Boundary: hemma generates this file but does **not** wire it in — telling Authelia to include
it, and pointing an OIDC client at its named `authorization_policy`, are provider-config steps
the OIDC validation (§4.5) warns about read-only. The provider config itself is never written
(same non-goal as §12). Wiring is no longer silently assumed, though: whenever the artifact is
part of the plan, `doctor` verifies it read-only (§6.4) by parsing the auth host's
`docker-compose.yml` from the checkout (no docker calls) and warns — with the exact
`X_AUTHELIA_CONFIG` value to paste in — until the container actually loads the file, plus a
warning when a hand-written top-level `access_control:` section coexists with a generated one
(Authelia does not merge rule lists across config files; one silently wins).

**The auth-provider interface.** Everything provider-specific lives behind
`auth.Provider` (`internal/auth`): the provider's config-file convention path
(`ConfigPath`), the access-control artifact (`AccessControl(services) → (path,
content, ok)`, paths relative to the auth host's directory), the read-only
validation of its own config (`ValidateConfig`), of its users database
(`ValidateUsers`, §6.4; `UserGroups` feeds `list`'s Groups section, §6.6),
and of its deployment wiring (`ValidateWiring(hostDir, container, services)`,
§6.4 — is the generated artifact actually loaded, per the auth host's
compose file),
the commands `apply` runs on the auth host (`ApplyCommands(container) →
(validate, reload)`, §6.3 — Authelia: config validate, then container
restart), and credential minting + paste-in snippets
(`GenerateOIDCClient`/`OIDCClientSnippet`/`HashUserPassword`/`UserSnippet`,
§6.5 — digest algorithms, parameters, and crypt encodings are implementation
details of the provider type; the cli never sees them). `plan` and `cli` are
provider-agnostic: plan places the returned `(path, content)` under the
`@auth-access` owner, cli prints the returned warnings. Providers are resolved
through a compile-time registry keyed by name, defaulting to `"authelia"` —
the interface boundary exists so a different provider (e.g. tinyauth) is a
drop-in. *Adding a provider*: implement the `Provider` methods in a new
file in `internal/auth`, call `Register(yourProvider{})` from `init`, and keep
the single-writer rule — providers return content, they never write files.

### 4.7 Trusted proxies (per-host client-IP trust)

Path: `<host>/caddy/data/hemma.trusted_proxies.generated.caddy` (per host, **always generated**,
synthetic manifest key `@trusted-proxies:<host>`).

**Problem this solves.** Caddy's default posture is to trust nothing about a request's origin
beyond the raw TCP peer — by design, since blindly trusting a client-supplied
`X-Forwarded-For`/`Cf-Connecting-Ip` would let anyone forge their apparent source IP. This is
correct as a default, but it means every downstream consumer of "the client's IP" — most
importantly, an auth provider's `access_control` `networks:` rule (e.g. "bypass auth for LAN
sources, require login for internet sources on the same FQDN") — sees whichever proxy hop called
it last, not the real originating client, unless Caddy is explicitly told which peers to trust
and to derive the client IP from their forwarded headers instead. This applies at *every* hop in
a multi-hop chain (a Cloudflare Tunnel's `cloudflared` calling Caddy on one host; that host's
Caddy in turn calling another host's Caddy for a cross-host `forward_auth`, as when the
`auth_service` lives on a different host than the protected site) — each hop independently resets
the client IP to its own peer unless that specific hop's Caddy has been told to trust the one
calling it. The one hop this cannot rescue is a Caddy calling the auth service **on its own
host** via the public FQDN: that hairpins through the host's own NAT and arrives from the bridge
gateway, an address no `trusted_proxies` entry can name without trusting every container that
can reach the host's `:443`. hemma removes that hop instead of trusting it — see §4.5's
`@@AUTH_SERVICE@@` resolution. (Confirmed empirically end-to-end, including through a two-host chain, before this
generator was written — see the Caddyfile `servers` global options
[documentation](https://caddyserver.com/docs/caddyfile/options#trusted-proxies) for
`trusted_proxies`/`client_ip_headers`.)

**What hemma generates.** Every declared host's `Host.IP` is trusted automatically — every host
in `services.yaml` is hemma-managed infra, not an arbitrary container on a shared bridge network,
so trusting the whole declared fleet as legitimate proxy sources is a deliberately different,
narrower trust boundary than trusting an entire subnet (see the rejected alternative below). A
host's own `hosts.<name>.trusted_proxies: [ip/cidr, …]` list is appended on top of that base —
typically just that host's own Cloudflare Tunnel daemon's container IP, the one non-host proxy
in the chain. Set it with `--trusted-proxies` on `add`/`update host`, or in `update host`'s
interactive editor (§6.2):

```yaml
hosts:
    core:
        ip: 192.0.2.2
        trusted_proxies:
            - 172.18.255.10/32   # this host's own cloudflared container (pinned)
    edge:
        ip: 192.0.2.50
        trusted_proxies:
            - 172.18.255.10/32   # this host's own cloudflared container (pinned)
```

Generates, per host (`core` shown; `edge`'s list is the union of both hosts' IPs plus its own
extra entry, same shape):
```
# GENERATED by hemma — do not edit. Source: services.yaml
trusted_proxies static 192.0.2.50/32 192.0.2.2/32 172.18.255.10/32
client_ip_headers Cf-Connecting-Ip X-Forwarded-For
```
`client_ip_headers` is fixed, not user-configurable — every use case here involves a Cloudflare
Tunnel — and is exposed as a separate field only if a real need for something else ever appears.
The file is **always generated**, even with an empty `trusted_proxies` list on every host (base
list is non-empty the moment any host exists), mirroring the auth snippet's always-present
invariant (§4.5) rather than omitting the file when there is "nothing to say."

**What the app receives.** `trusted_proxies` only decides what Caddy itself believes. By default
`reverse_proxy` then keeps a trusted peer's inbound `X-Forwarded-For` and appends that peer, so a
request through the tunnel reaches the app as `client, <cloudflared>` (and ignores
`Cf-Connecting-Ip` altogether). An app that reads the header leftmost happens to get the client; one
that reads it strictly — right to left, trusting only listed proxies, as fastify does — stops at
cloudflared and would have to list every hop in front of Caddy, a second copy of this trust list
that goes stale silently. So every site's `reverse_proxy` (§4.2) sets
`header_up X-Forwarded-For {client_ip}`: the app gets the one address Caddy resolved and trusts only
Caddy. From an untrusted peer `{client_ip}` is that peer — what the header held anyway — so a local
request is unchanged and a client cannot forge one. Checked against Caddy 2.11.7 for both kinds of
peer, with no header, with `Cf-Connecting-Ip`, and with a one- and two-entry `X-Forwarded-For`.

**Container IPs are not pinned by hemma.** A cloudflared container's Docker-bridge IP is
dynamically assigned and can change on container recreation (image update, network change);
`hosts.<name>.trusted_proxies` entries referencing such an IP will silently stop matching if that
happens (fails closed — Caddy just stops trusting that peer, which breaks the trust chain rather
than opening it). Giving the container a static IP via the bridge network's compose `ipam`
config is the operator's responsibility, same as every other piece of hand-maintained
Docker/compose config hemma deliberately does not touch (§12).

Worth knowing how that drift actually presents, because "fails closed" understates the
bookkeeping problem: the stale entry does not merely stop matching, it starts matching
**whatever container Docker handed the address to next**. Observed once on a real fleet — a
recreate reshuffled every dynamic address, and the IP the trust list still named had become an
unrelated application container, which was then trusted to assert client IPs while the tunnel
was not. Pinning is therefore worth doing **outside** the dynamic allocation range (e.g.
`172.18.255.10` in a `172.18.0.0/16` bridge, where Docker allocates from the bottom), so the
pinned address cannot collide with a dynamically assigned one. Declaring `ipv4_address` at all
requires the network to carry an explicit `ipam` subnet, which for an implicitly-created compose
network means declaring it — and that recreates the network and every container attached to it.

**Caddyfile integration — the one piece that cannot be fully automatic.** Unlike
`hemma.generated.caddy` (§4.4), whose one-line import always goes at the top level, `trusted_proxies`
and `client_ip_headers` are Caddy **global options** — valid only inside a `servers {}` block
inside the file's single global options block (`{ … }`), never in a site block. A host's Caddyfile
may already have a hand-maintained global options block (e.g. `{ debug }`) that hemma has no
business rewriting — Caddy allows exactly one global options block per file, so hemma cannot
simply prepend its own without risking silently discarding whatever the operator already put
there.

hemma therefore **never writes that block** — not even when the file has none, where it
technically could. Guessing at Caddyfile structure to decide whether a write is safe buys one
typed line on a fresh host and risks appending a second global options block (which Caddy
refuses to load) whenever the guess is wrong. One consistent, boring contract instead: the
import line is a **one-time manual step per host**, and hemma's job is to make sure you can't
forget it.

That guarantee is split across two commands, deliberately:

- **`hemma doctor` (§6.4) reports it, advisory only** — it prints the missing import and the exact
  block to paste, but does **not** count it toward the exit code, because hemma cannot fix it
  mechanically and a permanently non-zero `doctor --fix` teaches people to ignore doctor (the
  same reasoning that keeps the §4.6 access-control wiring check advisory). `--fix` never edits
  the Caddyfile for this check.
- **`hemma apply` (§6.3) hard-refuses** — in its Caddy half's Phase-1 validation, before anything
  is restarted or reloaded, on the host actually missing the line. This is the crucial asymmetry
  with the `(auth)` snippet (§4.5): that snippet's *content is the operator's*, so an unimported
  snippet is merely the operator's own content going unused. A trusted-proxies file's content is
  **hemma's**, derived from `services.yaml` — leaving it unimported means hemma generated an
  assertion about a security boundary that is not in effect, while every other signal (sync
  succeeded, no drift, `caddy validate` passes — an unimported file is not a Caddy error) reports
  success. **If hemma generates the trust boundary, hemma makes it count.** `hemma deploy` (§6.8)
  inherits the refusal for free, since it fans out `hemma apply` per host.

Note this is the one apply refusal that is *not* about drift: the generated file is perfectly in
sync with `services.yaml` in this failure mode. Drift detection cannot see it, because nothing
is drifted — the file is simply inert.

*Considered and rejected*: trusting an entire subnet/bridge network (e.g. `172.18.0.0/16`) instead
of pinning individual proxy IPs. Rejected because `trusted_proxies` is the **only** control point
in the whole chain — the auth provider itself has no independent IP-trust check of its own (it
takes the first `X-Forwarded-For` value unconditionally once it's had a value forwarded to it at
all) — so a CIDR wider than the specific legitimate proxies is a direct, exploitable
authorization-bypass surface: any other container later attached to that same bridge (or, if the
bridge is reachable from elsewhere, any other reachable device) could forge a trusted-looking
source IP and ride straight through any `networks:`-scoped access-control rule. Scoping to
`/32`s (individual hosts and the one non-host proxy per host) keeps the trust boundary equal to
"things hemma actually knows are legitimate," not "everything that happens to share a network."

### 4.8 Per-horizon auth policy

Split-horizon DNS means one fqdn resolves differently depending on where you ask from (§4.1).
Per-horizon auth policy is the same idea applied to the gate: **one fqdn, one Caddy site, but a
different auth requirement depending on where the request came from.** A media server open in the
living room and gated from the internet; an admin panel that wants a login at home and a second
factor from outside.

```yaml
defaults:
    local_networks: [10.0.0.0/8]     # what counts as "the local horizon"

services:
    jellyfin:
        fqdn: watch.example.com
        auth:
            mode: forward
            policy: {local: bypass, public: one_factor}
    pihole:
        fqdn: pihole.example.com
        auth:
            mode: forward
            groups: [admins]
            policy: {public: two_factor}     # local stays at the default
```

generates (`hemma.access_control.generated.yml`, §4.6):

```yaml
    - domain: 'watch.example.com'
      networks:
        - '10.0.0.0/8'
      policy: 'bypass'
    - domain: 'watch.example.com'
      policy: 'one_factor'
    - domain: 'pihole.example.com'
      networks:
        - '10.0.0.0/8'
      policy: 'one_factor'
      subject:
        - 'group:admins'
    - domain: 'pihole.example.com'
      policy: 'two_factor'
      subject:
        - 'group:admins'
```

**The two axes are separate.** `local`/`public` here describe **where a request came from**;
`tunnel: true` (§3) describes **whether the internet can reach the service at all**. A service can
be LAN-only and still carry a public policy — it simply never fires, except for a LAN-adjacent
source outside `local_networks` (a guest VLAN, say), which is arguably the point. Keeping these
words apart is deliberate; see §2's naming rule.

**Levels** are Authelia's own four: `bypass`, `one_factor`, `two_factor`, `deny`. An unrecognized
value is a load error rather than a default — every wrong guess here silently widens (`bypass`) or
narrows (`deny`) a security statement.

**Public is never weaker than local.** Ordered by what they ask of a request — `bypass` <
`one_factor` < `two_factor` < `deny` — the effective public level must be at least the local one,
else the entry is a per-entry validation error (§7): a request from outside must not get an easier
gate than one from the LAN. Unset resolves to the default first, so `local: two_factor` alone is
refused (public would be `one_factor`); set both. `bypass` at home with a login from outside, the
motivating case, is unaffected.

**Without the tunnel, an unset public follows local.** A service that is not on the tunnel is not
reachable from the internet, so whoever arrives from outside `local_networks` got in some other way
(a VPN, a guest VLAN) and is meant to have the LAN experience. An unset `public` therefore resolves
to the service's local level instead of the default (`AuthPolicy.ForService`), which also keeps the
rule above satisfied. An explicit `public` is always honoured, and with the tunnel on nothing
changes: unset is still `one_factor`.

**Unset means the default gate** (`one_factor`), which is exactly what a bare `auth: forward` has
always generated, so the feature is purely additive: a service with no `policy` produces
byte-identical output to before it existed. A partial map overrides one horizon and leaves the
other at the default, rather than being an error.

**Identical horizons emit ONE rule.** If both resolve to the same level the networks-scoped rule is
omitted — the catch-all already says it, and a rule that changes nothing is noise in a file whose
whole job is to be auditable.

**Rule order within a service** (Authelia is first-match, so anything that relaxes must precede
the gate):

1. **path bypasses** (`auth.bypass_paths`, §4.5) — narrowest, and first so an exempt path stays
   exempt from *every* origin rather than only the public one.
2. **the local-horizon rule** — whole service, scoped by source network.
3. **the catch-all**, carrying the public policy.

**Groups and `bypass` cannot combine.** Authelia documents that the `subject` criterion *"may not
be used for the bypass policy — the minimum required authentication level to identify the subject
is one_factor"*: there is no authenticated identity to match a group against when nothing is being
authenticated. So a bypass rule is emitted without a subject, and for a
`{local: bypass}` + `groups:` service the groups restrict **only the public horizon**. If LAN users
should also be in a group, that is `{local: one_factor}`, not bypass. Authenticating local rules do
carry the subject (`networks` and `subject` combine fine).

**Per-service and off by default**, never a global switch: a repo-wide "trust the LAN" flag would
silently unauthenticate every admin panel the moment it landed. `local_networks` grants nothing on
its own — it only says what "local" *means* for the services that opt in.

**Depends on real client-IP resolution (§4.7).** Authelia matches `networks` against the IP it is
told the client has, which is whatever the reverse proxy forwarded. Without `trusted_proxies`, that
is the nearest proxy's address, which is not in `local_networks` — so no local rule ever matches
and everything falls to the public policy. The dependency fails toward **more** auth, never less.

**`local_networks` unset while a service asks for a differing local policy** is reported
(`Plan.UnresolvedLocalPolicy`), not fatal — the same posture as `tunnel_dir`/`UnresolvedTunnels`
(§3), and for the same reason: it says nothing about whether the service itself is valid. Every
file still generates, the public policy still renders as the catch-all, and the only consequence is
the local horizon being treated as strictly as the public one. Unlike the tunnel case it does **not**
force a non-zero exit: nothing is exposed and nothing is broken, so it is a did-you-mean rather
than a misconfiguration.

**Only with mode `forward` or `oidc`** — the two modes whose gate hemma writes. `forward` gets
`access_control` rules; `oidc` gets an `authorization_policy` (§4.6) whose rules take `networks`
too, so the same two horizons apply. Authelia's OIDC policies only know `one_factor`, `two_factor`
and `deny`: `bypass` with `oidc` is a validation error. `external`/`none` have no gate here at
all, so a policy on those is a per-entry validation error (§7), like `groups` with mode `none`.
Caveat from Authelia: an OIDC rule is evaluated when consent is given, so a client whose address
changes afterwards is not re-checked until its tokens expire. (§4.9 closes this for tunnelled OIDC
services with `forward_gate`, and renders a local `bypass` in Caddy so the provider is not asked.)

*Considered and rejected (for now)*: per-horizon **groups** (`public: {policy: one_factor, groups:
[remote-media]}`) — a different audience per horizon, not just a different strictness. Rejected as
premature: it turns each horizon from a scalar into a mapping, needing a shorthand and a long form
one level deeper than `auth` already has, and the motivating cases (media open locally, admin panel
hardened remotely) all want the *same* audience at *different* strictness. Groups answer "who",
horizons answer "how hard". It stays addable without a break, since a string level can grow into a
mapping via the same accept-both-then-re-emit approach used elsewhere.

### 4.9 The forward gate, and `bypass` rendered in Caddy

**The gap.** An `oidc` service renders a plain `reverse_proxy` (§4.5): the auth provider is asked
once, when the app signs the user in, and its `authorization_policy` is evaluated only then (the
caveat in §4.8). After that the **app's own session** decides, and many apps keep one for weeks. So a
tunnelled OIDC app stays logged in from the internet for as long as the app likes — the provider's
session lifetime, logging out of the provider, and a public `two_factor` do not reach it. A `forward`
service has no such gap: the provider is asked on every request, so its session bounds access.

**The field.** `auth.forward_gate: true` puts a forward-auth gate in front of an OIDC service **for
requests from outside `local_networks`**:

```yaml
services:
    paperless:
        fqdn: docs.example.com
        tunnel: true
        auth:
            mode: oidc
            forward_gate: true
            policy: {public: two_factor}
```

- **Only with `mode: oidc` and `tunnel: true`**; anything else is a per-entry validation error (§7):
  `forward` is already asked on every request; `external` exists precisely because the app's own
  clients need to reach it directly; `none` has nothing to gate; a service off the tunnel is not
  reachable from the internet. Per service and off by default, like everything in §4.8.
- Named for the **mechanism** (§2): a gate of the same forward-auth kind `mode: forward` uses. No
  horizon word is needed in the name — the tunnel requirement already says where it applies. CLI:
  `--forward-gate`; the UI offers it as a checkbox only for that combination ("Forward auth on
  internet requests") and clears it when the mode or the tunnel changes away from it.
- `bypass_paths` take effect with the gate, since mobile and API clients of a gated app cannot follow
  a provider login. (Today they are accepted on an `oidc` service but enforced only for `forward`:
  the access-control rules that carry them are generated for forward services alone, §4.6.)

**One rendering rule: Caddy asks the auth provider only on a horizon where it has something to
check.** This also changes what `policy.local: bypass` means in Caddy: today the site always imports
`auth` and the provider answers a local request with its `bypass` rule; under this rule the local
request never reaches the provider. Both cases render the same way:

```caddy
docs.example.com {
	import tls_example_com
	@hemma_outside not client_ip 10.0.0.0/8        # defaults.local_networks
	route @hemma_outside {
		import auth
	}
	reverse_proxy paperless:8000
}
```

`route` keeps the user-supplied `(auth)` snippet (§4.5) untouched — hemma does not rewrite its
content, it scopes it. Verified on Caddy 2.11 (the hosts' version): the form passes `caddy validate`,
and with a provider stub that always answers 401, a request from inside `local_networks` reaches the
app (200) while one from outside gets the provider's 401. The decision is `config.Service.GateScope`;
`render.CaddySite` takes its result.

| Service | Caddy site | Local request | Internet request |
|---|---|---|---|
| `forward` | `import auth` | provider on every request (`policy.local`) | provider on every request (`policy.public`) |
| `forward`, `policy.local: bypass` | `route @hemma_outside { import auth }` | **provider not asked** (was: asked, answered bypass) | provider on every request (`policy.public`) |
| `oidc` + tunnel | plain `reverse_proxy` | provider at login only, then the app's session | provider at login only, then the app's session |
| `oidc` + tunnel + `forward_gate` | `route @hemma_outside { import auth }` | provider at login only, then the app's session; no round trip | provider on every request (`policy.public`) + the app's OIDC login |

- **The access-control artifact (§4.6)** gets, for a gated OIDC service, the same rules a `forward`
  service with `local: bypass` gets: the networks-scoped `bypass` rule and the catch-all with
  `policy.public` (and `groups` as its subject), after any path bypasses. The local rule is now
  unused in practice — Caddy sends no local request — and stays as the provider-side statement of
  the same intent, so the artifact for existing `forward` services does not change. The OIDC
  `authorization_policy` is untouched: it still governs the app's own login.
- **Fails toward more auth.** The matcher is generated from `defaults.local_networks`, the same list
  the provider's rules use, so there is one source of truth. `client_ip` honours the host's
  `trusted_proxies` (§4.7); if client-IP resolution ever broke, tunnel traffic would appear as the
  tunnel's own address — outside `local_networks` — and **get** the gate. With `local_networks`
  unset, every request is "outside": the gate applies everywhere (and §4.8's
  `UnresolvedLocalPolicy` report already covers a forward `local: bypass` in that state).
- **No local dependency on the provider** for these sites: an outage of the auth provider does not
  stop them at home, and a local request costs no provider round trip.
- **The list icons (hemma-ui)**: a gated OIDC service is a plain filled padlock — protected; the
  rendered local `bypass` of the gate is hemma's own and never counts as the user's `policy.local`
  for the amber padlock or `doctor`'s both-horizons advisory. `forward` + `local: bypass` stays
  amber, as now.
- **How strict it really is** is the provider's session lifetime (Authelia: `session.inactivity`,
  `expiration`, and `remember_me` when ticked) — the gate makes that lifetime apply; it does not
  shorten it.
- **Rollout.** Kernel change (config, plan, render, auth): both releases (`cli-v`, `ui-v`). The new
  field is purely additive, but the rendering of every `forward` + `local: bypass` site changes, so
  after the upgrade `apply` refuses on drift until the repo is synced (§9) — the switch happens on
  that sync. Every host must run the new CLI before a config uses `forward_gate` (an old one skips
  the entry).

## 5. Manifest

- **One file**, at the repo root: `hemma-manifest.yaml`, **committed to git**.
  (Formerly `splitdns-manifest.yaml`, and `sd-manifest.yaml` before that; a pre-rename file is
  auto-migrated via `os.Rename` on first load, with a message to commit the rename.)
- Keyed by owner → list of repo-relative file paths that owner generated. Owners are service
  names **plus synthetic keys**: `@domain:<name>` (per-host TLS snippets), `@caddy-import` (the
  per-host import files), `@auth-snippet` (the per-host `(auth)` files), and `@auth-access`
  (the auth provider's access-control artifact, §4.6):

```yaml
docs:
  - core/caddy/data/sites/docs.caddy
  - edge/pihole/data/dnsmasq.d/docs.generated.conf
"@domain:example.com":
  - core/caddy/data/tls/tls_example_com.caddy
  - edge/caddy/data/tls/tls_example_com.caddy
"@caddy-import":
  - core/caddy/data/hemma.generated.caddy
  - edge/caddy/data/hemma.generated.caddy
"@auth-snippet":
  - core/caddy/data/hemma.auth.generated.caddy
  - edge/caddy/data/hemma.auth.generated.caddy
```

- Purpose:
  1. Distinguish generated files from hand-written ones (in manifest = ours).
  2. **Authority for safe deletion**: GC (Complete-mode reconcile) deletes only
     manifest-tracked files whose backing owner is gone or whose path is no longer desired.
     Files not in the manifest are **never** deleted.
  3. Detect missing/modified outputs for drift reporting (§9).
- **No per-file checksums.** Owned files are always overwritten on reconcile; that is the
  contract. Drift detection compares desired content to on-disk content at report time instead.
- **Rebuildable:** if the manifest is unparseable, it is rebuilt by re-deriving each owner's
  expected filenames from `services.yaml` and recording those that exist on disk (a warning is
  printed). A missing manifest is treated as empty, not fatal. Committing the manifest is what
  keeps since-deleted owners' files GC-able across the fleet.

## 6. Commands

All commands operate on `services.yaml` in `~/docker` by default; `-C`/`--chdir <dir>` runs as
if started in `<dir>` (git-style). There is no environment variable for the repo path. Commands
are **verb-first**: `<verb> <noun> <args>` (e.g. `add domain example.com`), routed through
`dispatchNoun` in `cli.go`. Flags have long and short aliases (e.g. `--fqdn`/`-f`, `--all`/`-a`).
`<command> --help` and `help <command>` print per-command help; the man page (`tools/genman`) is
compiled from the same strings so it can't drift.

### 6.1 Service commands

```
hemma add     service <name> --fqdn <f> --host <h> --backend <b>            (-f/-H/-b)
                             [--auth-mode forward|oidc|none] [--auth-groups g1,g2] [--auth]
hemma update  service <name> [--fqdn ...] [--host ...] [--backend ...]
                             [--auth-mode forward|oidc|none] [--auth-groups g1,g2] [--auth[=false]]
hemma remove  service <name>
hemma enable  service <name>
hemma disable service <name>
hemma rename  service <old> <new>
```

- **`add`**: validates required flags, that the fqdn matches a defined domain, and that the host
  exists — all **before** persisting, so a mistyped command never writes a half-formed entry.
  Fails loud if the name or fqdn already exists. `--auth-mode forward|oidc|none` sets the auth
  mode (§4.5); `--auth` is the back-compat shorthand for `--auth-mode forward` — passing both is
  allowed only if they agree, otherwise the conflict is refused (exit 2). `--auth-groups g1,g2`
  sets the auth-provider groups (requires a non-none mode). Then persists and reconciles
  (Incremental).
  **Interactive mode**: with zero flags, `add service <name>` opens the same style of editor as
  `update service` (TTY-gated, exit 2 on a non-terminal stdin) — empty fields instead of
  pre-filled ones (the fqdn is pre-filled to `<name>.<domain>` when exactly one domain exists),
  with the fqdn validated live against the defined domains and existing services. It refuses up
  front when no domain or no host is defined (the pickers would have nothing to offer). Strictly
  a flag collector: on submit it prints the collected fields and funnels through the **same**
  validate-before-persist path and single sync tail as the flags form (`persistNewService`).
- **`update`**: fails if the service does not exist. Only explicitly-set fields are changed;
  `--auth-mode` / `--auth[=false]` set or clear the auth mode (same conflict refusal as `add`),
  and `--auth-groups` sets the groups (`''` clears). Reconciles (Incremental).
  **Interactive mode**: with zero flags, `update service` opens an editor instead (TTY-gated:
  when stdin is not a terminal it refuses with a pointer at the flags, exit 2 — scripts that
  forgot flags fail loud, never hang). Every field is pre-filled with the current value; host and
  auth mode are pickers, and auth groups are a multi-select assembled from reality — the union of
  groups on actual users (via the provider's `UserGroups`, members shown per group,
  `(no members!)` flagged; users-db missing falls back to services-only) and groups referenced by
  services' `auth.groups` — plus a `new group…` escape hatch. The `auth_service` itself gets no
  auth fields (plan refuses self-gating anyway), just a read-only note. The editor is strictly a
  flag collector: on submit it prints the changed fields (old → new; "no changes" and Ctrl-C exit
  cleanly touching nothing) and funnels through the **same** validate-before-persist path and
  single sync tail as the flags form — zero mutation logic of its own.
- **`remove`**: deletes the entry from YAML and reconciles (Complete): that service's
  manifest-tracked files are deleted, and the files shared by several services (the access-control
  artifact, a host's cloudflared `config.yml`, TLS snippets) are re-rendered without it, or deleted
  when it was their last contributor. Like `doctor --fix`, Complete also GCs any other orphan and the
  files of a service that fails validation in that run. A removal still needs a subsequent `apply`
  on the affected hosts to drop the vhost/record from the running daemons.
  Exception: removing the `auth_service` itself deletes only its own files and reports the drift,
  because a sync without it would turn the `(auth)` snippet into the empty stub on every host and an
  `apply` would serve every forward-auth site ungated; `apply` keeps refusing until `auth_service` is
  repointed.
- **`disable`**: sets `disabled: true`, keeps the entry in YAML, and reconciles the same way as
  `remove` (Complete, same `auth_service` exception), so its generated files are **deleted
  immediately** and it stops being served. **`enable`** clears the flag and regenerates.
  Disabled services are reported separately from validation-skipped ones.
- **`rename`**: moves the entry to a new map key. Generated filenames embed the service name
  (§4.1/§4.3), so there is no in-place rename on disk: it deletes the old name's manifest-tracked
  files via the same targeted delete primitive `remove`/`disable` use, then reconciles
  (Incremental) so the new name's files are written. Refuses if `<new>` already exists (never
  silently overwrites another service), or if `<old>` is `defaults.auth_service` — renaming that
  would leave the docker-compose container name, and any hand-pasted auth-provider OIDC client
  registration (§6.5), still pointing at the old name; those are outside hemma's write authority
  (§4.6/§4.5) and must be updated by hand first, then `hemma defaults set auth-service <new>`.

**Reconcile mode by mutation shape** (`runSync`): add/update/enable use **Incremental**
(write/update, never delete). remove/disable/rename use the targeted delete primitive (rename
additionally reconciles Incremental afterward, to write the new name's files). Every
host/domain/dns-host/auth-snippet/auth-service mutation (§6.2) uses **Complete**, because they
can orphan files (a removed service's records, or a host/domain's now-dead cross-product of TLS
snippets, or auth-snippet content that changed on every host) that must be GC'd/rewritten so the
repo is left clean and `apply` won't refuse on drift.

`update`, `remove`, `enable`, `disable`, `rename` (and the read/host/domain commands) read existing state:
if `services.yaml` is **absent** (as opposed to present-but-empty), they refuse with a message
pointing at `add` and exit non-zero. `add` is exempt — it creates `services.yaml` when missing.
(A present-but-unparseable file is the §7 globally-fatal case; missing ≠ malformed.)

### 6.2 Building-block commands (host, domain) and `defaults set`

```
hemma add    host   <name> <ip> [--ssh <dest>] [--trusted-proxies <ip,cidr,...>]
hemma update host   <name> [--ip <ip>] [--ssh <dest>] [--trusted-proxies <ip,cidr,...>]
                    (zero flags → interactive editor)
hemma remove host   <name>
hemma add    domain <name>
hemma remove domain <name>
hemma defaults set dns-host     <name>
hemma defaults set auth-snippet <path>          ('-' clears)
hemma defaults set auth-service <name>          ('-' clears)
hemma defaults set deploy-host  <name>          ('-' clears)
hemma defaults set tunnel-dir   <dir>           ('-' clears)
hemma defaults set local-networks <cidr,...>    ('-' clears)
```

- **`add host <name> <ip>`**: both positional. The IP must be a valid address and unique across
  hosts. A host's name **is** its repo directory; that directory must already exist (a name with
  no matching directory is treated as a typo and rejected). Fails loud if the host exists.
  `--ssh <dest>` optionally sets the host's verbatim ssh(1) destination for `deploy` (§6.8);
  absent, the destination defaults to the host's name.
- **`update host <name> [--ip <ip>] [--ssh <dest>]`**: the update-service pattern applied to
  hosts — validate before persisting, only explicitly passed flags change. `--ip` must be valid
  and unique across hosts. `--ssh -` (or an empty string) clears the field back to its default
  (the host name). Reconcile mode by mutation shape: a **changed ip** syncs **Complete** (every
  DNS record embedding the ip is rewritten, orphans GC'd); an ssh-only change touches nothing
  generated, so **Incremental** suffices.
- **`--trusted-proxies <ip,cidr,...>`** on both `add host` and `update host` sets
  `hosts.<name>.trusted_proxies` (§4.7) — the EXTRA trusted peers for that host, on top of every
  declared host's ip, which is trusted automatically. Comma-separated, deduped, order preserved;
  `''` clears. Each entry must parse as a bare IP or a CIDR, validated **before** the YAML is
  touched: this is a trust boundary, so a typo that would silently widen or void it is a usage
  error, not a generated Caddy directive. A changed list syncs **Complete** (every host's
  generated trusted-proxies file embeds every declared host's ip, so all of them are rewritten).
- **`update host` with zero flags** opens an interactive editor (terminal only), pre-filled with
  the host's current ip / ssh / trusted_proxies — the same zero-flags convention as
  `update service` (§6.1), and the same strict split: the editor only collects fields and funnels
  through `persistUpdatedHost`, the shared tail the flags form uses, so validation and sync mode
  cannot diverge between the two entry points. The trusted-proxies field takes one entry per line
  and names the already-automatic host IPs in its description, so the field is not mistaken for
  the whole trust list.
- **`add domain <name>`**: name only; the TLS snippet name and cert path are derived (§4.3).
  Fails loud if the domain exists.
- **`defaults set dns-host <name>`**: sets `defaults.dns_host`. The named host must already exist.
  Without it, a CLI-only bootstrap leaves `dns_host` unset and reconcile refuses to route records.
- **`defaults set auth-snippet <path>`**: sets `defaults.auth_snippet` (the forward-auth block
  source, §4.5). Validates the source file exists **before** persisting, so a typo is caught here
  rather than as a keep-last-good warning at every future reconcile. `-` clears it (reverting
  `(auth)` to the empty stub).
- **`defaults set auth-service <name>`**: sets `defaults.auth_service` (the portal service, §4.5).
  The named service must exist. `-` clears it (the auth backend's block stops preserving
  `X-Forwarded-Host`).
- **`defaults set deploy-host <name>`**: sets `defaults.deploy_host` (§6.8), the single host
  `hemma deploy` may fan out from. `-` clears it (deploy runnable from anywhere again).
- **`defaults set tunnel-dir <dir>`**: sets `defaults.tunnel_dir` (§12), the per-host directory
  cloudflared's config.yml is written into. `-` clears it — every host's `config.yml` becomes an
  orphan and is GC'd on the next Complete-mode reconcile, and every `tunnel: true` service's
  DNS/Caddy files are left untouched (only the tunnel ingress entry is affected).
- **`defaults set local-networks <cidr,...>`**: sets `defaults.local_networks` (§4.8), the CIDRs a
  per-horizon `auth.policy` treats as the local horizon. Comma-separated, deduped, order preserved;
  each entry must parse as a bare IP or a CIDR, **validated before persisting** — this decides which
  requests get the looser of two auth policies, so a typo is a usage error rather than something
  that lands in a generated rule. `-` clears it, after which those services apply their public
  policy to every request (reported, not fatal — §4.8). Syncs **Complete**: the access-control
  artifact embeds these CIDRs for every service with a differing local policy.
- **`remove host` / `remove domain`**: **refuse** while any service still references the target,
  and report the blockers. A host is referenced if any service names it as `host` **or** it is
  the resolver (`defaults.dns_host`); a domain is referenced if any service's fqdn matches it
  exactly or as a suffix. Reassign/remove those services first.

All of these mutate the YAML and then reconcile in **Complete** mode, leaving the repo clean.
They emit no per-host/per-domain output of their own beyond the derived TLS/auth snippets.

**Single-writer invariant:** the command handlers must **not** contain their own
generated-file-writing logic. They mutate the YAML struct in memory, persist it, then call the
shared reconcile engine (`internal/sync`), which is the only code that writes or deletes
generated files.

### 6.3 Making config live: `apply`

```
hemma apply
```

`apply` makes the on-disk generated config **live on the host it runs on**. It is **host-split**:
it identifies which managed host it is by matching a local interface IP against `hosts[].ip`
(`localHost`), then performs the half (or halves) it owns:

- **DNS half** (if this host is `dns_host`): `docker restart pihole`. Pi-hole v6 does **not**
  reload `conf-dir` on `reloaddns`; a restart is required.
- **Caddy half** (if this host runs any non-disabled service): first, this host's `Caddyfile` must
  import `hemma.trusted_proxies.generated.caddy` (§4.7) — a generated trust boundary that is
  present on disk but never loaded is a silent security no-op that no other signal catches
  (`caddy validate` passes, nothing is drifted), so a missing import aborts the apply here.
  Then `caddy validate` **then** `caddy reload`. Validate runs before the reload because it
  provisions the TLS app (loading cert files from disk), so a missing/wrong cert aborts here with
  a clear error instead of failing mid-reload.
- **Auth half** (if this host runs the non-disabled `auth_service`): the provider's
  `ApplyCommands()` — for Authelia, validate (`docker exec <container> authelia config
  validate`) **then** restart (`docker restart <container>`; Authelia has no hot reload).
  Same validate-before-reload discipline as Caddy: a bad provider config aborts before the
  restart instead of taking the portal down.

`apply` **hard-refuses if the repo has drift** (the one command that does — everything else
reports-but-proceeds), and additionally on a missing trusted-proxies import (§4.7) — the one
refusal that is *not* a drift case, since the generated file is perfectly in sync there and simply
inert. The fix path is `doctor --fix` then `apply` again. Command output is
captured and shown only on failure; success prints just the ticks. Reload is idempotent, so
`apply` acts unconditionally on whatever this host owns. Run it on each affected host — it cannot
SSH.

### 6.4 Repo hygiene: `doctor`

```
hemma doctor [--fix]     (-f)
```

`doctor` audits the repo (no docker needed, except where noted) and, with `--fix`, repairs it. Eight checks:

1. **Gitignore**: are any generated output paths swallowed by a `.gitignore` rule (e.g. a broad
   `**/data/**`)? Such files generate fine but never commit/deploy. `--fix` writes a managed
   negation block to the repo-root `.gitignore` (inside `# >>> hemma managed >>>` markers) and
   re-verifies. (The auth-snippet source is loaded here too, so a bad `auth_snippet` path surfaces.)
2. **Caddyfile imports**: does each host's `Caddyfile` import `hemma.generated.caddy`
   (§4.4)? `--fix` appends the import line if missing.
3. **Trusted-proxies import** (§4.7, **advisory only** — never affects the exit code): does each
   host's `Caddyfile` import `hemma.trusted_proxies.generated.caddy`? Unlike check 2, this import
   must live inside the hand-maintained global `servers {}` options block (Caddy allows exactly
   one global block per file), so hemma never writes it — `--fix` does not touch the Caddyfile
   here, and this finding cannot gate `doctor`'s exit code without making `--fix` permanently
   unable to succeed. Enforcement lives in `apply` instead, which hard-refuses (§6.3/§4.7).
4. **Generated-file drift** (§9): missing / modified / orphaned generated files vs. what the
   plan says should exist. `--fix` runs a full **Complete** reconcile — rewriting missing/modified
   files and GC'ing orphaned tracked files (this is what the retired `sync --complete` did).
5. **Auth config consistency** (§4.5): the half-configured-auth warnings are printed; most are
   advisory, but snippet-set-but-no-`auth_service` counts as a problem (redirect-loop hazard).
   An unreadable `auth_snippet` source also counts as a problem (keep-last-good still applies).
   Also advisory: an enabled `forward`/`oidc` service whose effective policy (§4.8) is `bypass` on
   both horizons — unauthenticated, the same as `auth: none`. Bypass at home only is not flagged.
6. **Deploy readiness** (§6.8): for each remote target `hemma deploy` would fan out to, checks
   THIS machine's `known_hosts` already trusts that host (`ssh-keygen -F` against its declared ip
   and its ssh destination — either counts). `deploy` sshes with `BatchMode=yes`, which cannot
   answer a first-connection host-key prompt, so a missing entry fails deploy outright. Not
   `--fix`-able (hemma does not own `known_hosts`); scoped to `defaults.deploy_host` when set —
   see the rationale in §6.2 — else audited from every host.
7. **Access-control wiring** (§4.6, advisory only — never affects the exit code): when the plan
   includes the generated access-control artifact, the auth host's `docker-compose.yml` is
   parsed from the checkout (read-only, no docker calls; env in both map and list form) to find
   the `auth_service`'s container and check that its `X_AUTHELIA_CONFIG` lists the artifact.
   Warns when the artifact is generated but not loaded — and because auth.bypass_paths exemptions
   live only in the artifact's bypass rules (§4.5), that same advisory additionally lists any
   declared public paths as still auth-gated (unauthenticated probes break) until it is wired
   in — and when a hand-written top-level
   `access_control:` section in `configuration.yml` coexists with a generated one (Authelia
   does not merge rule lists across config files — one silently wins; remove the hand-written
   section once the file is wired in). A missing/unparseable compose file, or no matching
   service in it, degrades to a single soft could-not-verify advisory; `auth_service`
   unset/disabled or artifact-not-planned means silence. Warnings quote only the
   `X_AUTHELIA_CONFIG` value — never any other compose content (compose files carry secrets).
   Lives behind `auth.Provider.ValidateWiring`.
8. **Changes on disk deployed** (§4.5, §4.2 extra directives; **advisory only** — never affects the exit
   code; the one check that needs docker, and only on a host that serves sites). The proxy does not watch
   files: an edited auth snippet or extra-directives file reaches the generated site through `doctor --fix`,
   and goes live only through `apply` (on that host) or `deploy`. For each enabled service on THIS host that
   carries extra directives, or imports `(auth)` while `defaults.auth_snippet` is set, it compares the
   route(s) for that host name in the on-disk Caddyfile (adapted by the container's own `caddy adapt`) with
   the config the running proxy hands out at its admin API (`http://127.0.0.1:2019/config/`, read from inside
   the container; 127.0.0.1 because the image's busybox wget tries `::1` first). Both are canonicalised with
   keys sorted — checked against a live proxy, where the two are byte-identical in size and equal once
   sorted — so its marshalling order does not matter.

   What a user needs to know is one thing: **something changed on disk and has not been deployed**. Nothing
   user-facing names the proxy, says how it is behind (an older copy, or never loaded: the same message), or
   explains how `apply` works; the fix is "hemma apply on <host>, or hemma deploy". The check is split by the
   **source** of what was copied through (finding IDs `deployed.*`), and each reports deployed as well as not
   (✓ in the CLI, ⚠ when not), so a run always says what was compared:
   - `deployed.auth:<host>:snippet` — "the auth snippet changed on disk and not deployed". The snippet is **shared**,
     so this is binary: no counts, no list of services. It is judged by the gated services that have no extra
     directives of their own, whose route depends on the snippet alone (judging it by a service whose extras
     changed would blame the wrong file); with no such service nothing is said about it.
   - `deployed.extra:<host>:<service>` — "extra directives for <service> changed on disk and not deployed", one
     per service that has them, with the source file as its body line. A service that also imports `(auth)` is
     not reported on its own while the snippet is not deployed: the one deploy that fixes the snippet fixes it.
   - `deployed.unreachable:<host>:proxy` — when the proxy could not be asked at all (container down, admin API not
     answering, unreadable output): a soft finding, never a silent pass, and neither advisory above pretends
     to be deployed.

   A service whose site is not on disk at all is skipped (two empty answers are not agreement, and the drift
   check — a missing generated file — and the Caddyfile-import check already report it). A problem is built as
   an `auth.Advisory` (headline / body / `fix:`), like the auth advisories of §4.5, so the CLI prints it in the
   same grammar and a UI gets the same structure; a check that passed is a plain ✓ line in the CLI (as "Auth
   config is consistent." is), and the UI's Issues page, which keeps only warnings and errors, never shows it.
   Nothing to compare means nothing is asked (no docker call). Each host's own doctor runs it — the UI's Issues
   page runs every host's over ssh — because the admin API is reachable from that host only (`diagDeployed`).

Exits non-zero if any problem remains.

**Finding IDs.** Every finding (`doctor --json`, the UI's Issues) has an ID that names what it is about and never
who reported it: `<type>:<scope>:<subject>`. *type* is the kind (`drift`, `gitignore`, `caddy.import`,
`caddy.trusted`, `deploy.known_hosts`, `extra.directives`, `deployed.auth|extra|unreachable`, `auth.<code>` for
the auth advisories such as `auth.bypass.both`, `auth.oidc.noclient`, `auth.wiring.unenforced`); *scope* is the
host (folder) the subject belongs to, or `repo` when it belongs to none; *subject* is the service, file or setting
(`jellyfin`, `optiplex/caddy/data/sites/jellyfin.caddy`, `Caddyfile`, `block`). So the same problem found from two
machines has the same ID, and an ID never depends on the order of findings or how many there are (no "advisory 3":
each `auth.Advisory` carries a `Code` and `Subject`). Drift is one finding per generated file
(`drift:<host>:<path>`), keyed by the host folder the file is in; the CLI keeps printing ONE block for all of it
(an aggregate marked CLI-only that `--json` and the UI never see), and one reconcile fixes every file, whichever
finding asks first.

**Fleet view (the UI).** `DiagnoseFleet` takes this host's findings and each remote host's own `doctor --json`,
and shows a problem once: two findings are ONE card when they have the same ID in this scheme AND say the same
thing (status, title, summary, notes, list, steps); the finding lists every host that reported it (`hosts`). The
card's badge is the host the finding is about, its ID's *scope*, not the reporters: every host has a copy of the
repo, so drift in one host's folder is reported by both, and it is still that host's. When the scope host is not
among the reporters, the card adds "reported by <hosts>"; a `repo`-scoped finding (or an older hemma's ID) shows the
reporters as its badges. When
they differ — a hand edit, or a checkout one commit behind, on one host — each stays its own card (the later
one's ID gets `@<host>` appended), so a host-specific divergence is never hidden by the merge. An ID that is not
in the scheme (an older hemma on that host) is never merged and is prefixed with that host. One kind of finding
is dropped rather than shown: an `auth.*` finding whose scope is a host other than the one that reported it,
while the scope host (the one running `auth_service`) answered. Another host holds only a copy of the
hand-owned provider config, which can be behind after a missed pull, so its OIDC-client or users findings
describe that stale checkout, not the config that actually runs; the auth host's own report is authoritative.
Only the fleet view filters: `hemma doctor` on that host still prints the finding, because it is true of that
checkout. If the auth host did not answer (unreachable, or an older hemma), nothing is dropped, so there is
never a gap. **Fix only ever
repairs the deploy host's checkout** — the one the page shows and Deploy ships; a remote host is never fixed from
the UI (that left it with changes nobody committed), so a remote finding is not fixable there and says to run
`hemma doctor --fix` on that host. For the usual case — the checkout is shared through git, so every host reports
the same drift — it is one card: Fix, then Save, then Deploy.

**The two-tier contract.** Every doctor finding is one of exactly two kinds: a *problem*
`--fix` repairs mechanically (gitignore, Caddyfile imports, drift), or an *instructive
advisory* about a file hemma deliberately never writes (the OIDC client checks §4.5, the
users-database cross-checks below, the wiring check above — the compose file and provider
config are hand-owned, same rationale as §12). Advisories can't be `--fix`ed, so they must
always carry the complete, copy-pasteable fix — the exact env line to set (computed from the
current value when present), the exact `hemma create`/`hemma update` command, the exact section
to remove — never just a diagnosis.

**Advisory format.** Advisories are structured (`auth.Advisory`: headline / body / fix / then)
and every producer renders through one cli-layer printer, so future providers get the house
style for free. The shape is compiler-style:

```
⚠ <headline: one short clause stating the CONSEQUENCE, not the mechanism>
    <1–2 body lines: the mechanism/why, wrapped at ~90 cols>
    fix:  <the concrete action, paste-in content indented on its own line(s)>
    then: <follow-up command if any, e.g. hemma apply>
```

The `fix:`/`then:` labels are a fixed mini-grammar (`then:` optional; soft could-not-verify
advisories may be headline-only). A blank line separates consecutive advisories. Message
CONTENT lives in the provider; RENDERING is the cli's: on a TTY (same NO_COLOR/TTY gate as the
glyphs) the headline keeps the warn style and body/fix/then render dim; piped output stays
plain. Absolute paths under the repo root are rewritten repo-relative (`edge/docker-compose.yml`);
container paths (`/config/...`) are untouched. Whenever at least one advisory printed, the block
ends with a single dim summary line — `These advisories require manual edits (see their fix:
lines) — 'hemma doctor --fix' does not resolve them.` — in both plain and `--fix` mode (so
surviving advisories don't read as `--fix` having failed), and doctor never recommends running
`--fix` when the only findings are advisories.

Additionally, doctor runs **advisory users-database cross-checks** (never affect the exit code),
gated on the provider's users database existing next to its config (filename taken from
`authentication_backend.file.path`'s basename when declared, else `users_database.yml`): every
group referenced in `services.yaml` auth groups must exist on at least one user (catches typos),
and every group-gated service must have at least one user in an allowed group ("nobody can access
X"). The file is parsed read-only (username → groups only); warnings never contain password
hashes or email addresses. All of this lives behind `auth.Provider.ValidateUsers`.

### 6.5 Credential generation: `create`

```
hemma create app oidc <app_name> [callback_path]
hemma create user <username>
```

Absorbs the standalone `authcli` tool, with native Go crypto instead of `docker run authelia`
shell-outs. Both commands are **print-only**: they mint credentials and print paste-in snippets;
the provider's `configuration.yml` and `users_database.yml` are hand-owned, secret-bearing files
hemma never writes. Everything provider-specific — digest algorithms/parameters and snippet
YAML — lives behind `auth.Provider` (`GenerateOIDCClient`, `OIDCClientSnippet`,
`HashUserPassword`, `UserSnippet`); the Authelia implementation uses github.com/go-crypt/crypt
(the library Authelia itself uses), so digests are byte-compatible with
`authelia crypto hash validate` by construction (PBKDF2-SHA512 crypt format for OIDC client
secrets, argon2id for user passwords, Authelia's default parameters).

- **`create app oidc`** mints a 72-char client id + secret (RFC 3986 unreserved charset,
  crypto/rand) and the secret's digest. If `<app_name>` matches a configured service, the
  redirect URI uses its real fqdn, and — when the service has auth groups — the snippet
  references the generated named `authorization_policy` (§4.6) instead of `one_factor`.
  When `<app_name>` matches no configured service, the redirect host is derived from the
  repo's configured domains — `<app_name>.<first domain alphabetically>`; with no domains
  configured there is nothing to derive a host from, so the command refuses with a hint to
  add the service or a domain first. `[callback_path]` defaults to `/CHANGEME` (callback
  paths are app-defined).
- **`create user`** prompts for an email (plain) and a password (hidden, twice, via
  golang.org/x/term; requires a TTY), and prints a users-database entry with the argon2id digest.
  Groups are assigned by editing the pasted entry; `doctor` cross-checks them (§6.4).

### 6.6 Read-only inspection: `list`, `verify`, `measure`

```
hemma list   [--all]                 (-a)
hemma verify [--all] [<fqdn>]        (-a)
hemma measure [--compare] [-n <runs>] [-w <warmup>] <service|fqdn|url>   (-c/--ab, -n, -w)
```

- **`list`**: plain inventory of hosts (marking `dns_host`), domains, and services. It is **not**
  a validity view — it runs no per-service planner checks and exits 0 (except on load failure).
  It warns first if `dns_host` is unset, marks disabled services `[disabled]`, and reports repo
  drift at the end. **Services default to the current host** (matched by local IP); `--all` shows
  every host. If the local IP matches no host, it falls back to showing everything.
  The **TUNNEL** column marks each service `yes` or `no` — a direct echo of the declared
  `tunnel` field (§12), since hemma is the sole author of the cloudflared `config.yml` a `yes`
  generates an ingress entry into.
  When `auth_snippet` or `auth_service` is configured, an `== Auth ==` section (showing both,
  with a set-command hint for a missing one) precedes the services table, and the §4.5
  half-configured-auth warnings are printed at the end.
  When any auth group exists, a **Groups section** follows the services table: the union of the
  provider's users database (user → groups, via `auth.Provider.UserGroups`, read-only) and
  `services.yaml` auth groups, one block per group with its users and the services restricted to
  it. One-sided groups still list (services-but-no-users = nobody can access, which `doctor`
  warns on; users-but-no-services). A missing/unreadable users database degrades to a
  services-only view with a note. Usernames only — never password hashes or emails.
- **`verify`** (§8): live resolution/serving checks, **host-split** like `apply`. Defaults to
  services this host can actually check (it is the resolver or the service host); `--all`
  includes the rest. An explicit `<fqdn>` always reports. Needs docker.
- **`measure`**: times the HTTPS request breakdown (dns / connect / tls / ttfb) for a service,
  fqdn, or arbitrary URL, over `-n` timed runs after `-w` untimed warm-ups (embedded
  `measure.sh`; needs bash/curl/awk). `--compare` A/Bs the split-horizon path against the public
  path via `curl --resolve` (read-only IP pinning, no toggling of pihole); it is restricted to a
  configured **service** and must run **on the dns-host** (the public-IP lookup uses DoH egress,
  sanctioned only on the resolver). The target may appear on either side of the flags.

### 6.7 Other

```
hemma version | --version | -v
hemma help [<command>]
hemma completion <bash|zsh>    (prints a static shell completion script to stdout)
hemma -C, --chdir <dir> ...
```

### 6.8 Fleet deploy: `deploy`

```
hemma deploy
```

`deploy` takes **no host names**. It was written with an optional host list that restricted the targets
(`hemma deploy [<host> ...]`, from the first version, 2026-07-12); that was removed because no host list
is ever right in general. One service's change writes files on up to three hosts (§4.1, §4.2, §4.6: the
service's own host for its site and tunnel entry, the resolver host for its DNS record, the auth host for
its access rules), and `apply` is per host, so deploying fewer hosts than a change touches leaves live
state behind with nothing recording it. The fleet is the only set that is always right; making ONE
host's change live is `hemma apply` on that host (§6.3), which is explicit about being local. Passing a
host name is a usage error (exit 2) that says so. A deploy that applies only where something changed is a
later, separate piece of work: it needs a record of what each host last applied.

`deploy` is the push-based fan-out: **make the fleet match origin**. It is the one deliberate
exception to the "no SSH/orchestration" non-goal (§12) — the precedent being `apply`, which
relaxed the original "no reloads" non-goal the same way: an explicit command that folds a
per-host manual step into the tool without changing what the step *is*. Per host it runs
exactly the two commands of the manual workflow, `git pull --ff-only` then `hemma apply`, in
two strictly ordered phases:

- **Targets**: all hosts with a *role* — they run at least one non-disabled service, or are the
  `dns_host` (role-less spare hosts have nothing to apply). Passing names restricts the set
  (unknown names refused). A host is reached via `ssh -o BatchMode=yes <dest>` (BatchMode: no
  interactive prompts from inside a fan-out; auth failures then abort in phase 1, where they are
  harmless), where `<dest>` is the host's optional `ssh:` field — a **verbatim** ssh(1)
  destination (an ssh_config alias, `user@host`, anything ssh accepts; deliberately no
  ssh_user/ssh_port fields — ssh_config owns that machinery) — defaulting to the host's **name**
  (consistent with the name == repo-dir convention). The remote repo path is the tool's default
  `~/docker` (baked-in convention, no per-host override). A target whose IP matches the local
  machine (the same `localHost` rule `apply` uses) runs its commands **locally** — no
  ssh-to-self.
- **Preflight** (on the local, deploy, host — before any host is touched): refuses uncommitted files hemma
  owns (`hemma preflight`, the same check as a command: services.yaml, the manifest, the files it lists,
  and `.gitignore` / a host's Caddyfile while the one part hemma writes in them differs from HEAD — anything
  else in the repo is somebody else's work and is left alone), then brings the checkout level with origin. Deploying means "make the fleet match origin", so origin must carry the
  intent, and other hosts commit to the same repository too, so origin having work this checkout lacks is
  ordinary: `git fetch`; `git pull --rebase` when behind (transactional — a rebase that stops on a real
  conflict is `--abort`ed, the repo exactly as it was, and deploy refuses saying so); `git push` when
  ahead (a few rounds if origin moves again). The config is then read again, because the sync can change
  services.yaml and with it the targets. Finally a **drift check**: a rebase can leave generated files that
  no longer match the merged services.yaml (both sides regenerate the same files), and `apply` refuses a
  drifted repo on every host — so deploy refuses here, before any host pulls or restarts anything, and says
  to run `hemma doctor --fix`, commit and push, then deploy again. Host names and "nothing to deploy" are
  settled from the config alone, before any of this touches git.
- **Phase 1a — bring every remote level with origin** (before the pulls): each remote first runs
  `hemma preflight` — the deploy host's own dirty-tree rule, on that host with that host's manifest — and
  uncommitted files hemma owns there stop the deploy naming them: phase 3 would apply them as they are, a
  state origin has never seen. (A hemma too old to know the command fails it, and with it the deploy: every
  host needs the new hemma before a deploy can reach it.) Then each remote checkout gets the same
  sync as the local one (`git fetch`; `pull --rebase` when behind; `push` when ahead; the same three rounds and
  transactional abort), so commits made there (an updater's, say) reach origin and origin's reach it. A remote
  may hold **uncommitted edits to other files** (someone mid-change): they are left alone, and `--autostash` is used around the
  rebase only when none of those files is also changed by origin's new commits (`git diff --name-only
  HEAD...@{u}` against `git status --porcelain`) — then re-applying cannot conflict. If one is, nothing is
  touched and the deploy stops naming the files. When any remote pushed, origin gained commits this host lacks,
  so this host syncs again and re-checks drift before the pulls. Nothing is applied or restarted in 1a.
- **Phase 1 — pull everywhere, all-or-nothing at the git layer**: per host,
  `git -C ~/docker pull --ff-only`. `--ff-only` is the safe primitive: it fast-forwards or
  refuses touching nothing. **Any** failure — non-ff/divergence (the host has local commits or
  edits origin doesn't have; boxes must not fork the repo — reconcile manually), a dirty remote
  tree, an unreachable host, ssh auth — prints the host and the git/ssh output and **aborts the
  entire deploy**: phase 3 never starts and no runtime state changed anywhere.
  Pulled-but-not-applied checkouts are the normal intermediate state of the manual workflow, so
  an abort leaves nothing to undo. After the pulls, `git rev-parse HEAD` per host must agree —
  hosts on *different* commits (a push raced between the pulls) also abort: re-run deploy.
- **Phase 2 — validate the auth config on the auth host**: with every checkout on the new commit, the auth
  provider's validate (`ApplyCommands`' validate argv — for Authelia `docker exec <svc> authelia config validate`)
  runs on the host of `defaults.auth_service`, locally or over ssh; the auth host need not be the deploy host.
  A failure aborts the deploy before **any** host is applied: the auth provider signs people in (hemma-ui
  included), so a config it would refuse must never reach its restart, and must not cost the other hosts a reload
  either. `apply` validates again before it restarts (that guard stays). No auth service, a disabled one, or an
  auth host outside this deploy's targets: nothing to validate, the phase says so and continues.
- **Phase 3 — apply, per-host best-effort, remotes first and self LAST**: per host,
  `hemma apply` (which does its own validate-before-restart, §6.3). Self goes last because
  applying on self can restart the resolver, and a resolver bounce mid-fan-out would break
  DNS-resolved ssh to the remaining hosts — breadth-first: converge the leaves, bounce the
  resolver once at the end. An apply failure on one host is reported and the fan-out
  **continues** (each host's apply is internally consistent; stopping mid-fan-out just leaves a
  less converged fleet), exiting non-zero with a per-host status summary
  (`<host>: applied | failed-apply`). Honest caveat: unlike the git layer, this phase is not
  all-or-nothing — restarts that already happened cannot be rolled back; the remedy is to fix
  the failing host and re-run (`apply` is idempotent).

Output is streamed per host under bold `== <host> ==` section headers (matching `apply`'s
style), grouped under `== Phase 1: pull ==` / `== Phase 2: validate configuration ==` / `== Phase 3: apply ==` phase headers.

## 7. Validation (per-entry, non-fatal)

The planner (`plan.Build`) validates each service independently, collecting errors rather than
stopping:

- `fqdn` is well-formed (regex) and its longest matching suffix is a defined domain (else skip).
- `host` references a defined host that has a non-empty `ip` (else skip).
- `defaults.dns_host` is set and references a defined host (else skip).
- `backend` matches `name:port` shape (else skip).
- `fqdn` is unique across services (collision → **both** conflicting entries skipped, reported).
- generated output paths are unique among survivors (path collision → skipped, reported).
- **auth loop guard**: a service with a non-none auth mode whose name equals `defaults.auth_service` is
  refused and skipped — protecting the auth backend with itself creates a redirect loop (§4.5).
- auth **groups with mode none** are refused (skip) — groups grant access through the generated
  access-control rules (§4.6), and with no auth gate there is nothing for them to apply to.

Disabled services are skipped with reason `"disabled"` and reported separately (not as errors).

Globally fatal (stop, generate nothing): `services.yaml` cannot be parsed. Manifest unparseable
is **not** fatal → rebuild (§5) and continue. An unreadable `auth_snippet` source is **not**
fatal either → keep-last-good + report (§4.5, §8).

## 8. Error reporting, exit codes, and `verify`

- **Collect all errors and report them together** at the end of a run — no fix-rerun-discover
  treadmill.
- Print a summary (`Synced N/M services.`), list changed and skipped services with reasons,
  print any half-configured-auth warnings (§4.5), and print per-host `apply` next-steps when
  files changed.
- **Exit non-zero if any entry was skipped or an error occurred** (including an unreadable
  `auth_snippet` source), so a deploy script can detect partial success. Output uses colored
  glyphs (`✓ ✗ ⚠`) only when stdout is a TTY and `NO_COLOR` is unset.

**`verify`** confirms behavior against the *running* system, not config syntax. It is host-split
(§6.6) and, per applicable host, runs (all via `docker exec`):

- **Resolver side** (in the `pihole` container):
  - `dig +short A <fqdn> @127.0.0.1` must equal the service host IP (else the conf isn't loaded
    and pihole is forwarding upstream).
  - Inspect `pihole.log` to confirm the answer was `config` (answered locally), not `forwarded`
    or `cached`.
  - `dig +short AAAA <fqdn> @127.0.0.1` must be empty (NODATA).
  - `dig +short -t TYPE65 <fqdn> @127.0.0.1` must be **NODATA** (else the HTTPS/SVCB record leaks
    a public endpoint — what the §4.1 `local=` line prevents).
- **Service-host side** (in the `caddy` container):
  - `caddy adapt` the Caddyfile and confirm the fqdn appears in the *adapted* config (proves the
    imports actually loaded the generated site block).
  - `caddy validate` passes.
  - the generated site's `reverse_proxy` uses the declared backend.
  - a live local HTTPS request (`curl --resolve <fqdn>:443:127.0.0.1`) returns a real status
    code — the running-state proof that the reloaded config actually serves the host.

Exits non-zero if any check fails. (The original design used a host-side `getent` client-view
check; the implementation instead does the richer in-container checks above, which don't depend
on the host having `dnsutils`.)

## 9. Recoverability and drift

- Any interrupted command leaves a state fully repaired by a subsequent Complete reconcile
  (`doctor --fix`). No transactional file I/O is required beyond atomic single-file writes;
  reconciliation is the recovery mechanism.
- All file writes are **atomic**: write to a temp file in the same dir, `fsync`, `rename`
  (`config.atomicWrite`), so an interrupted write never leaves a half-written `.conf`/`.caddy`.
- **Deletion order**: DNS records (dnsmasq `.conf`) are deleted **before** Caddy blocks, so an
  interrupted deletion leaves the safe residual "the name no longer resolves" rather than "it
  resolves to a host that no longer routes it."
- **Drift** (`internal/cli/drift.go`) is a pure repo concept (no docker):
  - *Missing*: a desired generated file is absent on disk.
  - *Modified*: a generated file's on-disk content differs from what the plan would write. (This
    is how an edited `auth_snippet` source surfaces: the generated `(auth)` file is flagged
    modified until re-synced.)
  - *Orphaned*: a manifest-tracked file no longer desired that still exists (the GC target).
  Most commands report drift and proceed; only `apply` refuses on it (§6.3).

## 10. On-disk paths

Output subpaths under each host's directory are **fixed** (not per-host configurable, though the
directory name itself can be overridden via `hosts[].dir`):

- DNS records: `<host-dir>/pihole/data/dnsmasq.d/<service>.generated.conf`
- Caddy sites: `<host-dir>/caddy/data/sites/<service>.caddy`
- TLS snippets: `<host-dir>/caddy/data/tls/tls_<domain>.caddy`
- Caddy import: `<host-dir>/caddy/data/hemma.generated.caddy`
- Auth snippet: `<host-dir>/caddy/data/hemma.auth.generated.caddy`
- Auth access control: `<auth-host-dir>/authelia/data/config/hemma.access_control.generated.yml`
  (on the `auth_service`'s host only, §4.6; the `authelia/...` segment is the provider's
  convention path)

where `<host-dir>` is the host's `ResolvedDir` (its `dir:` or, by convention, its name).

## 11. Package layout

- `config`   — load, mutate, persist `services.yaml`; schema structs; the atomic-write
  primitive; `LoadAuthSnippet` (reads the external auth-snippet source).
- `plan`     — validate entries → desired set of `(path, content)` files; collect per-entry
  errors; synthetic `@domain:` / `@caddy-import` / `@auth-snippet` / `@auth-access` owners;
  `PinAuthSnippetToDisk` (keep-last-good).
- `auth`     — the pluggable auth-provider boundary (`Provider` interface + registry, §4.6);
  the Authelia implementation (access-control artifact rendering, read-only OIDC validation).
- `render`   — pure string rendering for the dnsmasq `.conf`, Caddy site, TLS snippet, import,
  and `(auth)` snippet files.
- `manifest` — load/save/rebuild the manifest; the deletion authority.
- `sync`     — the reconcile `Engine`: diff desired vs manifest, write/delete, GC (Complete mode),
  atomic writes. **The only writer/deleter of generated files.**
- `cli`      — command parsing (stdlib `flag`), wiring, all user-facing output; help text
  (`UsageText` + `HelpTopics`, single-sourced with the man page); thin `main.go` calls `cli.Run`.
- `tools/genman` — compiles the CLI help strings into `man/hemma.1.gz` at release time.
- `tools/gencompletions` — writes the bash/zsh completion scripts (`completions/`) at release
  time; the same generator backs `hemma completion <bash|zsh>` (§6.7).

## 12. Explicit non-goals

- No general SSH/orchestration. The generators write into the local repo checkout only; `apply`
  acts on the local host's daemons and must be run per-host. `deploy` (§6.8) is the **one
  deliberate exception** — an explicit command that SSHes to the fleet using verbatim ssh(1)
  destinations (`hosts[].ssh`, defaulting to the host name) to run exactly the manual workflow
  (`git pull --ff-only`, then `hemma apply`); nothing else ever SSHes, and hemma still never
  orchestrates anything beyond those two commands. (This mirrors how the original "no reloads"
  non-goal was relaxed when `apply` was added: fold the explicit per-host step into a command
  without widening the tool's authority.)
- No reachability/health checks of backends (only `name:port` shape validation).
- No per-file checksums or "you hand-edited my output" gate (drift *reports* modified files; it
  does not block except at `apply`).
- No editing of machines' main Caddyfiles beyond appending the one import line under
  `doctor --fix`.
- No parsing/validation of the auth snippet body — it is opaque to hemma, copied through with
  only the `@@AUTH_SERVICE@@` token substituted per host (§4.5). Substitution is a fixed-string
  replace, not a parse: hemma still never inspects the directive it sits in.
- **Public-horizon *ingress* is now generated by hemma; the docker-compose.yml boundary still
  holds absolutely.** Earlier revisions of this design kept the public horizon (public DNS +
  tunnel ingress) entirely out of hemma's hands: it read a `cloudflare.io/hostname` label off a
  hand-maintained `docker-compose.yml`, and later, read-only, surfaced that label's presence in
  `list`'s TUNNEL column and three `doctor` advisories. That label-reading architecture is
  **retired** (commit `e49d8bb`, July 2026): hemma is now the sole author of each host's
  cloudflared **`config.yml`**, generated from every service's `tunnel` field exactly like the
  Pi-hole/Caddy files (`internal/plan/plan.go`'s `planCloudflaredConfig`), gated on
  `defaults.tunnel_dir` being set (§6.2). What this changes:
  - `list`'s TUNNEL column (§6.6) is now a **direct echo** of the declared `tunnel` field, not an
    observation of foreign state — there is no longer a "what does the tunnel actually serve"
    question to reconcile against a hand-maintained file.
  - The former **auth bypass** / **declared but not served** / **undeclared exposure** doctor
    checks, which compared the label against `services.yaml`, no longer apply: there is no foreign
    file left to drift against. A `tunnel: true` service with no ingress entry (`tunnel_dir` unset,
    or the file not yet regenerated) now surfaces as ordinary **generated-file drift** (§6.4 check
    3), the same as a missing DNS record or Caddy block.
  - `defaults.public_label` and `defaults.public_proxy_label` are gone; there is nothing left to
    configure a label key for.

  **What is unaffected: `hemma never writes docker-compose.yml`.** That absolute predates and
  survives this change — hemma authors `config.yml` (cloudflared's own config file, mounted
  separately), never the compose file itself. The auth-provider wiring check (§4.6,
  `auth.ValidateWiring`) still reads a host's `docker-compose.yml` read-only for
  `X_AUTHELIA_CONFIG`, unrelated to the tunnel.

  A GC edge case is deliberately handled: unsetting `tunnel_dir` orphans every host's `config.yml`
  (removed on the next Complete-mode reconcile) but must **not** touch the affected services' own
  DNS/Caddy files — a public service losing its tunnel config stays reachable on the LAN. See the
  `tunnel_dir`-unset test coverage in `internal/plan/plan_test.go`.

  **Why the horizon opt-in is a bool, and not `horizon: local|public` or `horizons: [...]`** (settled July
  2026, after four passes over the naming — recorded here so it stops being re-litigated).

  The horizon axis has exactly **two** values, and one of them is always true:

  - **local** — unconditional. A service declared in `services.yaml` gets a Pi-hole record and a
    Caddy site block by construction, so it is reachable on the LAN whatever else is true of it.
    There is nothing to declare.
  - **public** — the only open question, and a yes/no one.

  One binary degree of freedom is a bool. `tunnel: true` is therefore the *correct* shape rather
  than a terse compromise, and `horizon`/`horizons` would model a dimension that does not exist:

  - `horizon: local | public` reads as though `public` excludes local (it does not), so the
    implication would live only in prose. It also spends an enum on a boolean.
  - `horizons: [local, public]` makes `local` a constant in 100% of entries — mandatory noise
    carrying no information. With `local` implicit it degenerates to a set of opt-ins, i.e. the
    bool with extra syntax, unless a *second* opt-in exists.
  - There is no second opt-in. The obvious candidate, **VPN, is not a horizon — it is a transport
    onto the local one**: a WireGuard/Tailscale client holds a LAN address and resolves via
    Pi-hole, so it receives the local answer and is on the local horizon by definition. (This
    holds only while the VPN pushes the resolver; a VPN client that does not use Pi-hole gets the
    public answer and hairpins in. That is a fact about the VPN's config, not a third horizon.)
  - Cloudflare Access and similar sit on the **auth** axis, not the reachability one — see the
    auth modes in §4.5, including `external`.
  - "Public but not local" is unrepresentable by construction, as above.

  Should a genuine second opt-in ever appear, the migration is mechanical and the bool is its
  one-element case: `tunnel: true` ≡ `horizons: [public]`, via the same accept-both-then-re-emit
  approach used for the manifest, import-line, and `public_paths` renames.

  Remaining gotcha: a `tunnel: true` service can still have a correct *internal* horizon (hemma
  did its job) yet be publicly unreachable if `defaults.tunnel_dir` was never set — the ingress
  entry is then never generated at all. Unlike the old label-based design this is no longer a
  silent gap: it is ordinary generated-file drift (§6.4 check 3), so `doctor` reports it and
  `doctor --fix` resolves it like any other missing file.

- **No writing of the users database — deferred, designed (July 2026).** User→group membership
  (`users_database.yml`) is read-only to hemma today: `list` joins it, `doctor` cross-checks it,
  `create user` prints a snippet but never writes. A `hemma update user <name> --groups a,b`
  was considered and **deferred, not rejected** — the boundary rationale and the design are
  recorded here so the decision isn't relitigated from scratch:
  - *Why it would be legitimate*: group membership is authorization data — the same domain hemma
    already owns on the service side (`auth.groups`). Passwords/emails are identity data and stay
    human-owned regardless. The line would move to "hemma manages authorization end-to-end;
    humans manage identity."
  - *Why deferred*: the users db is a live, secret-bearing, non-git file. A second writer on it
    has no `git diff` safety net and a bad write locks real logins out. At the current household
    scale the feature saves a one-line hand edit a few times a year.
  - *The design, if/when scale justifies it*: a provider-interface operation performing a
    **surgical node-level YAML edit** (yaml.v3 node API) that touches only the target user's
    `groups` key — preserving comments, ordering, unknown fields, and hashes byte-for-byte —
    with an atomic write plus `.bak`, refusal on unknown users, and activation via the existing
    `apply` (validate-before-restart) path. Never wholesale rewrite; never any other key.
