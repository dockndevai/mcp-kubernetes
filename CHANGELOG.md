# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.4.2] - 2026-11-30

### Maintenance
- Fixed two moderate-severity advisories by picking up the already-in-range patched `hono`/`@hono/node-server` transitive versions (`@modelcontextprotocol/sdk`'s own ranges `^4.11.4` / `^1.19.9 || ^2.0.5` already allow them): GHSA-qv5m-9pm6-hqp3, GHSA-jpvv-r467-5p4w, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq, GHSA-3gg2-335m-rxc6, GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v (via `npm audit fix`, now `hono@4.13.23` / `@hono/node-server@2.1.11`).
- Bumped `@types/node` 26.6.6 → 26.6.11 and `vitest` 5.1.1 → 5.1.2 (both patch, in-range). `npm audit` now reports 0 vulnerabilities at both `--omit=dev --audit-level=moderate` and `--audit-level=high`.
- Absorbed open Dependabot PRs #27, #28, #29 (all patch/minor) with the bumps above; GitHub Actions workflows were already on current major versions (no changes needed).
- Fixed one critical and one high-severity advisory in transitive deps via `npm audit fix`: `cross-spawn` (GHSA-ghv9-86vm-4v8m, GHSA-m6qr-m48x-3xhh, GHSA-w3gc-668g-rf8f) and `ws` (GHSA-37g9-w4hg-h9qr). `npm audit` now reports 0 vulnerabilities at both thresholds. No other outdated packages, no open Dependabot PRs, and GitHub Actions workflows are already on current major pins.
- 2026-12-14 weekly pass: `npm audit` reports 0 vulnerabilities at both `--omit=dev --audit-level=moderate` and `--audit-level=high`. Bumped `@types/node` 26.6.11 → 26.6.12 and `tsx` 4.23.15 → 4.23.16 (both patch, in-range). No open Dependabot PRs; GitHub Actions workflows already on current major pins.
- 2026-12-21 weekly pass: `npm audit` reports 0 vulnerabilities at both `--omit=dev --audit-level=moderate` and `--audit-level=high`. Bumped `@kubernetes/client-node` 2.0.2 → 2.0.3, `@modelcontextprotocol/sdk` 1.32.2 → 1.32.3, and `typescript` 7.0.2 → 7.1.2 (all patch, in-range) via `npm update`. Absorbed open Dependabot PR #30 (`@kubernetes/client-node` 2.0.2 → 2.0.3, patch) with the bump above. GitHub Actions workflows already on current major pins (checkout@v7, setup-node@v7, codeql-action@v4, gitleaks-action@v3, action-gh-release@v3).

## [0.4.1] - 2026-11-23

### Maintenance
- Bumped `vitest` from 5.1.0 to 5.1.1 (patch, within the existing `^5.0.5` range) via `npm update`.
- No `npm audit --audit-level=high` advisories were present; two pre-existing moderate-severity advisories in `hono`/`@hono/node-server` (dev/transitive, GHSA-qv5m-9pm6-hqp3, GHSA-jpvv-r467-5p4w, GHSA-4m76-xfj5-7975, GHSA-h7mg-cq63-vhpq, GHSA-3gg2-335m-rxc6, GHSA-46wx-v44x-9hh2, GHSA-4h7h-rv7c-7m2v) remain and were left as-is since they are below the high/critical threshold for this routine maintenance pass.

## [0.4.0] - 2026-11-11

### Security
- Strict mode (`*_REQUIRE_HUMAN_APPROVAL`) now refuses an action whose target's version cannot be read (it used to proceed unpinned), and the approval prompt no longer calls reversible changes (moves, config changes) irreversible.
- **Approval prompts are fully reviewable.** Arguments are shown in full up to 16 000 characters (previously cut at 1500, so a padded prefix could hide the tail of a long statement); a longer action is refused instead of approved blind. Secret redaction in prompts matches whole words (`bypass`/`tokenizer` are no longer shown as `[redacted]`).
- **Approval no longer fails open on timeout.** The human-approval prompt used the MCP SDK's default
  60 s request timeout, and a timeout fell through to "approved" (the `K8S_ALLOW_DELETE` / `K8S_ALLOW_EXEC` /
  `K8S_ALLOW_APPLY` gate had already passed). A prompt nobody answered therefore auto-approved a destructive
  operation. A timeout is now a refusal, and the wait defaults to 5 minutes.
- **Protected-namespace and allowlist checks no longer skipped for namespace-scoped targets.** `delete_resource`
  with kind `Namespace` and no `namespace` argument passed `undefined` to the policy, so `kube-system` could be
  deleted with only admin mode and `K8S_ALLOW_DELETE` (and a harmless `namespace` argument next to a protected
  name had the same effect). A `Namespace`'s own name is now what the policy checks, in `delete_resource`,
  `get_resource` and `apply_manifest`; a namespaced kind with no (or an empty) namespace is checked against the
  kube-config context's default namespace, which is where the request actually lands.
- **`get_resource` no longer returns Secret values.** `data` and `stringData` are replaced with
  `<redacted, N bytes>` (keys kept) and the `last-applied-configuration` annotation is redacted.
- **Pod logs and exec output are redacted (best effort).** `get_pod_logs` and the stdout/stderr of `exec_in_pod`
  returned whatever the workload wrote, so a credential it logged reached the model. They now pass through a
  line-oriented, linear-time redactor (`src/redact.ts`) that masks PEM private keys, values of keys ending in
  `password`/`secret`/`token`/`api_key`/... (including `Authorization: Bearer ...`), `Bearer` tokens, passwords in
  `scheme://user:pass@host` URLs, and well-known token shapes (JWTs / service-account tokens, AWS access key ids,
  GCP, GitHub, GitLab, Slack, Stripe, npm, Vault, SendGrid). On by default; `K8S_REDACT_LOGS=false` disables it.
  Heuristic defence in depth, not a guarantee: a bare random secret with no known shape or key name is not
  caught. See SECURITY.md for the full list and trade-offs.
- **Credentials in pod specs and ConfigMaps no longer reach the model.** `get_pod` and `get_resource` returned the
  full object, so `spec.containers[].env[].value` (and `initContainers`, every pod template under Deployments,
  StatefulSets, DaemonSets, Jobs, CronJobs, ...), ConfigMap `data` / `binaryData`, Route `tls.key`, command-line
  arguments such as `--password x`, and the `last-applied-configuration` annotation (a copy of the manifest) were
  returned verbatim. They now pass through `redactObject` (`src/redact.ts`): env values (and probe headers) whose
  name looks secret are replaced by `<redacted, N bytes>` (`valueFrom` references stay visible), other values are
  scrubbed for URL passwords / token shapes / `key=value` pairs / PEM keys, ConfigMap entries with secret-shaped keys or
  credential-looking values are masked, Route `tls.key` and BuildConfig webhook secrets are masked, and event messages and
  API error text are scrubbed. Secrets nested in a List or Template are redacted too. Heuristic and by name (see
  SECURITY.md for what is not caught); on by default, `K8S_REDACT_OBJECTS=false` turns off everything but the Secret
  redaction, which is never optional.
- `apiVersion` in `get_resource` / `delete_resource` / `apply_manifest` is validated (`v1` or `<group>/<version>`)
  before it is used to build a request.

### Added
- **Approvals are bound to the exact action.** The prompt shows the tool, the full (secret-redacted)
  arguments and a fingerprint; every approval and refusal is written to the audit log as
  `"audit":"approval"` with the fingerprint, resource version and `approvedBy` (`human` / `flag-only`).
  This also applies to the prompts raised by the optional laya-guard integration.
- **Approvals are bound to the target's version.** `delete_resource`, `exec_in_pod`, `apply_manifest` and
  `scale_deployment` (to 0) read the target's `metadata.uid` + `metadata.resourceVersion` before the prompt and
  again after the human answers, and refuse if it changed (including a delete + recreate under the same name).
- `delete_resource` passes the approved uid and resourceVersion to the API server as delete preconditions;
  `apply_manifest` refuses to replace an object that no longer matches the approved version.
- `K8S_REQUIRE_HUMAN_APPROVAL=true` — refuse destructive ops when the client cannot elicit.
- `delete_resource` on a namespace asks the human to type the namespace name.

### Changed
- `apply_manifest` no longer retries a failed replace as a create; an error from the replace is now reported as is.

Tracking issue: https://github.com/dockndevai/mcp-core/issues/1

## [0.3.5] - 2026-11-09

### Changed
- Routine dependency/security maintenance. `npm audit --audit-level=high` reported 0
  high/critical advisories; no `npm audit fix` was needed.
- Took safe in-range patch bumps: `@kubernetes/client-node` ^2.0.0 2.0.1 → 2.0.2,
  `vitest` ^5.0.5 5.0.5 → 5.1.0.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass; final `npm audit` is clean.

## [0.3.4] - 2026-11-02

### Changed
- Routine dependency/security maintenance. `npm audit --audit-level=high` reported 0
  high/critical advisories; a moderate `@hono/node-server` advisory (transitive via
  `@modelcontextprotocol/sdk`) was cleared via `npm audit fix` (2.1.1 → 2.1.5, no direct
  dependency change). Final `npm audit` is clean (0 vulnerabilities).
- Took a safe in-range patch bump: `@types/node` ^26.5.0 26.6.5 → 26.6.6.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass.

## [0.3.3] - 2026-10-26

### Changed
- Routine dependency/security maintenance. `npm audit --audit-level=high` reported 2 high and
  2 moderate advisories (transitive `body-parser`, `fast-uri`, `hono`, `undici`), all resolved
  via `npm audit fix` with no direct dependency changes; `npm audit` now reports 0 vulnerabilities.
- Took safe in-range patch bumps: `@kubernetes/client-node` ^2.0.0 2.0.0 → 2.0.1,
  `@modelcontextprotocol/sdk` ^1.30.0 1.32.1 → 1.32.2.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass; final `npm audit` is clean.

## [0.3.2] - 2026-10-19

### Changed
- Routine dependency/security maintenance. `npm audit --audit-level=high` reported 0
  vulnerabilities both before and after this pass (no high/critical advisories to fix).
- Took safe in-range patch bumps: `zod` ^4.6.6 → ^4.6.7, `vitest` ^5.0.3 → ^5.0.5.
- No direct dependency crossed a major version boundary; `npm run typecheck`, `npm run build`,
  and `npm test` all pass; final `npm audit` is clean.

## [0.3.1] - 2026-10-12

### Fixed
- Dependency/security maintenance: resolved 6 npm audit advisories (1 critical, 4 high, 1
  moderate) via `npm audit fix`, including `proxy-addr` (critical IP-spoofing via IPv4-mapped
  IPv6 trust subnet), `@modelcontextprotocol/sdk` (high — OAuth client could be redirected to
  send credentials to an attacker-chosen authorization server), `undici` (high — multiple DoS
  and cache-poisoning advisories), `fast-uri` (high — authority injection / host confusion /
  host-case normalization), `source-map-js` (high — event-loop DoS), and `ip-address`
  (moderate — SSRF/trust-boundary bypass). `npm audit` now reports 0 vulnerabilities.
- Took safe in-range patch/minor bumps for `@types/node`, `tsx`, `vitest`, and `zod`.

## [0.3.0] - 2026-09-27

### Added
- **Optional AI risk guard (laya-guard).** `delete_resource`, `exec_in_pod` and `apply_manifest` can
  consult a local [laya-guard](https://github.com/dockndevai/laya-guard) daemon that classifies the
  operation allow / confirm / block before it runs. Runs *after* the delete/exec/apply gates and can
  only *tighten*, never grant; fails closed. Off by default (`K8S_GUARD_MODE=monitor|enforce`).

## [0.2.2] - 2026-09-12

### Changed
- Bring dependencies and CI to current majors: `zod` ^4, TypeScript ^7, `@types/node` ^26, `tsx` ^4.23, and GitHub Actions (checkout v7, setup-node v7, action-gh-release v3, gitleaks v3, codeql-action v4). Clears the open Dependabot updates; `npm audit` reports 0 vulnerabilities.

## [0.2.1] - 2026-09-10

### Added
- Extend interactive confirmation (MCP elicitation) to `scale_deployment` **when scaling to 0** (which takes the workload offline).

## [0.2.0] - 2026-09-10

### Added
- **Human-in-the-loop confirmation for destructive actions**, via MCP [elicitation](https://modelcontextprotocol.io/specification/draft/client/elicitation). When the connected client supports elicitation, `delete_resource`, `exec_in_pod`, and `apply_manifest` now pause and ask the **human** to approve the exact action before it runs — a model can echo a confirmation string, but it cannot approve a prompt shown to the user. Clients that don't advertise elicitation fall back to the existing `*_ALLOW_*` flag gate, so enabling this is never *more* permissive than before.

## [0.1.3] - 2026-09-09

### Changed
- Require **Node 22** (previously Node 20); the updated dependency tree needs Node ≥ 22.19. CI and release workflows, the Dockerfile base image, and `engines` were updated.
- Bump `@kubernetes/client-node` → ^2.0.0, `zod` → ^4, `typescript` → ^7, and `@types/node` → ^26 (Dependabot group). Update the `apply_manifest` input schema to `z.record(z.string(), z.any())` for zod 4.
- Bump the test runner `vitest` to ^5.0.0.

### Security
- Refresh the dependency tree to clear the moderate `hono` and `qs` advisories (transitive via the MCP SDK's HTTP transport, unused by this stdio server) and the `vitest` advisory; `npm audit` now reports **0 vulnerabilities**.

## [0.1.2] - 2026-08-30

### Changed
- Bump `@modelcontextprotocol/sdk` to ^1.30.0 to clear known dependency advisories flagged by supply-chain scanners.

## [0.1.1] - 2026-08-28

### Added
- MCP **tool annotations** on every tool (`readOnlyHint`, `destructiveHint`,
  `idempotentHint`, `openWorldHint`), derived from each tool's access
  capability. Hosts can now reason about a tool's safety from structured
  metadata instead of parsing the description — read tools are advertised as
  read-only and non-destructive, admin/destructive tools as mutating.
- A test that keeps the annotations consistent with each tool's capability.

## [0.1.0]

### Added
- Initial release.
