# Web UI with roles

From 0.44.0. Every rule here is checked by `tests/test_web_ui.py` over HTTP, and in headless Chromium by
`tests/integration/web_ui_browser_check.py` (the `web-ui` CI job).

The inventory tells you what exists. A migration also needs what people decide about it: who owns an
unclaimed key, when each finding is due, which risk is accepted and until when, and who approved that. Today
those decisions live in spreadsheets and tickets, apart from the inventory, and an assessor has to piece them
together. This design adds a web UI to `keycensus serve` and `keycensus server run` where people make those
decisions, with roles, separation of duties, and every change in the audit log.

## Rules

1. The UI changes keycensus's own records only, never a key store, certificate or setting. Retiring a key
   records the decision and opens a ticket for its owner; a person retires the key (as with fix proposals,
   [PROPOSALS.md](PROPOSALS.md)).
2. Every change needs a signed-in person (OIDC). API tokens get the viewer role and nothing else, so a leaked
   Grafana token can read the pages but never approve anything.
3. Nobody approves their own request. A risk exception needs an approver who is not the person who asked
   for it, and the code checks this, not the page.
4. A risk exception always expires. When it does, the finding is open again, with its due date.
5. Every change is an event in the audit log, with who made it, from their OIDC claims, and why. The current
   state is rebuilt from the events, so the history of any decision can be shown.
6. A finding never disappears because of a decision. An accepted finding stays in the report, the CBOM and
   the CSV, marked accepted, with the exception's reason, approver and expiry.

## Roles

Roles come from OIDC groups (or e-mail addresses) in the config. A person can hold several.

```yaml
ui:
  state: /var/lib/keycensus/records.db
  roles:
    viewer: [group:everyone]                 # read the pages
    owner: [group:app-owners]                # act on assets they own
    crypto_team: [group:crypto-team]         # assign owners and due dates, request exceptions for anyone
    approver: [group:security-leads]         # approve or reject exceptions, sign off the annual review
  exceptions:
    max_days: 365                            # no exception lasts longer
    two_approvers_for: [critical, high]      # severities that need two different approvers
```

| Action | viewer | owner | crypto_team | approver |
|---|---|---|---|---|
| Read every page | yes | yes | yes | yes |
| Claim an unclaimed asset, for themselves | | yes | yes | |
| Assign an owner to any asset | | | yes | |
| Set or move a due date | | own assets | yes | |
| Mark an asset for retirement (opens a ticket) | | own assets | yes | |
| Request a risk exception | | own assets | yes | |
| Approve or reject an exception | | | | yes, not their own |
| Revoke an approved exception early | | | yes | yes |
| Sign off the annual cryptography review | | | | yes |

"Own assets" means assets whose owner, from the UI, the `applications:` block, the CMDB or CODEOWNERS, is
the person or one of their groups. Role mapping lives in the config file, not in the UI, so granting
approver is a change to a reviewed file, not a click.

Start it by adding the `ui:` block to the config of `keycensus serve` or `keycensus server run`, with
`serve.auth.oidc` for sign-in. Without OIDC the pages are read only. The pages are under `/ui/`.

## Records

| Record | Fields | Effect on the inventory |
|---|---|---|
| Owner | asset, owner (a person or group), set by, when, note | The triage plan, tickets and report use it before the CMDB and CODEOWNERS |
| Due date | finding fingerprint, date, set by, reason | Replaces the policy's due date; the report shows overdue findings |
| Retirement | asset, reason, decided by, ticket id | The asset shows "retirement decided" and the ticket; the record stays in the history after a scan no longer finds the key |
| Risk exception | finding fingerprint, reason, compensating controls, expires, requested by, approvals | While approved and not expired, the finding shows as accepted; on expiry it is open again |
| Annual review | date, scope (sources and zones), summary, signed off by | The report shows the last review and when the next is due |

Records are keyed by the finding's fingerprint or the asset id, both stable across scans. A record for an
asset or finding that a later scan no longer has is kept in the history.

The pages show a decision at once. The report, CBOM, CSV and SARIF carry it from the next rebuild, so a
signed manifest always matches the files it covers. On the central server a decision triggers a rebuild
within `rebuild_after` (a minute); on `keycensus serve`, at the next scan. When an exception expires, the
next rebuild writes `exception.expired` to the audit log, once.

## Separation of duties and PCI DSS 12.3.3

PCI DSS 4.0 requirement 12.3.3 asks for an inventory of cipher suites and protocols in use, active monitoring
of industry trends on their viability, and a documented strategy to respond to anticipated changes in
cryptographic vulnerabilities, reviewed at least once every 12 months. KeyCensus already produces the
inventory and the post-quantum timeline. The UI adds the parts that need people:

- the annual review, signed off by an approver, with the scope and the date it was done;
- exceptions for weakened algorithms that cannot move yet, each with a reason, compensating controls, an
  expiry within `max_days`, and an approver who is not the requester;
- for critical and high findings, two approvers, neither of them the requester.

## Pages

| Page | Shows | Actions |
|---|---|---|
| Overview | Assets, open, overdue and accepted findings, post-quantum readiness, last annual review | |
| Findings | Filter by zone, source, owner, severity, rule and state (open, overdue, accepted, resolved) | Set due date, request exception |
| Asset | Everything about one asset, its findings, owner, and the history of every decision | Claim, assign owner, mark retirement |
| Unclaimed | Assets with no owner from any source, with the triage plan's suggestions of whom to ask | Claim, assign |
| Exceptions | Requested, approved, expiring in 30 days, expired | Approve, reject, revoke |
| Review | Past annual reviews; a draft for the next one with the inventory's current numbers | Sign off |
| Agents | On a server: each agent, its zone, sources and last report | |

Pages are rendered on the server, with no JavaScript framework and nothing loaded from another site.

## Security

- Every change is a POST that needs an OIDC session cookie (`HttpOnly`, `SameSite=Lax`, `Secure` over HTTPS)
  and a CSRF token bound to that session. A POST whose `Origin` is another site, or `null`, is refused, and so
  is any POST that carries an `Authorization` header. (The cookie stays `Lax`, not `Strict`: the sign-in
  returns from the identity provider through a cross-site redirect, and a `Strict` cookie would not be sent
  on it. The CSRF token and the origin check do the work `Strict` would.)
- Who a person is, for separation of duties, is their verified e-mail address from the provider, or their
  subject (`sub`) when there is none. Never `preferred_username`, which some providers let users change.
- Every value from a scan (certificate subjects, key labels, descriptions) is escaped. A test plants markup
  and script in a certificate subject and a key description and checks the pages render it as text.
- A strict Content-Security-Policy: no inline script, no other origins.
- Role checks happen in one place, on the server, before any record changes. Hiding a button is never the
  check.
- Free-text fields (reasons, notes) are limited in length, and the reason for an exception is required.

## Exports

- The report, `inventory.json`, `findings.json`, the CSV and SARIF carry each finding's status, due date and
  exception. In SARIF, an accepted finding is a suppression
  with the exception's reason and approver, so code-scanning tools show it as accepted, not fixed.
- `keycensus records export -c keycensus.yml` writes every record and its history as JSON, for an assessor.
- The CSV gains `owner` and `findings_status` columns once records exist; without records the outputs do not
  change.
- `tickets sync` uses UI owners and due dates.

## Tests

1. The role matrix above, every cell: each action as each role, allowed or refused (403).
2. A requester approving their own exception is refused; for a high finding, the same approver twice is
   refused.
3. An exception past its expiry: the finding is open again, overdue if past its due date, and the expiry
   is in the audit log.
4. A POST with a bearer token, without the CSRF token, with another person's CSRF token, or from another
   origin: refused, and each refusal is in the audit log.
5. Planted markup in scan data renders as text on every page.
6. The current state rebuilt from the events matches the state the UI shows.
7. A browser test (Playwright, headless Chromium) signs in through a test OIDC provider in CI and walks the
   main flows: claim an asset, request an exception, approve it as a second person.

## Not in the first version

- Changing roles from the UI. Roles stay in the config file.
- Comments and discussion threads; the reason fields and the ticket carry the conversation.
- E-mail from the UI. Expiring exceptions go through the existing notifications (webhooks).

## Decisions

1. The UI runs in both `keycensus serve` and `keycensus server run`, with the records in their own file
   (`ui.state`).
2. Critical and high exceptions need two approvers by default (`two_approvers_for`), neither of them the
   requester.
3. An exception lasts at most 12 months by default (`max_days: 365`), the 12.3.3 review cycle.
4. Retiring a key opens a ticket through `tickets:` ([TICKETS.md](TICKETS.md)). If the ticket cannot be
   opened, nothing is recorded, and the person sees why. Without a `tickets:` block the decision is recorded
   with no ticket.
