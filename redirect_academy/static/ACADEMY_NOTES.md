# Academy practice-path notes (claude/exp-learning)

Scope: this branch only touches `redirect_academy/learning.py`, new static assets
(`redirect_academy/static/academy.css`, this file) and
`tests/test_learning_platform.py`. The `/academy` route in `portal.py` already
renders `learning.render_academy_html()`, so these changes surface automatically
without editing `portal.py`.

## What changed

The practice path grew from 20 to 35 exercises with an explicit Level 0–6
(Easy → Hard) progression and a "How to work an exercise" + level-legend panel.

New exercises (15), by level:

- **Level 0 (Easy)** — `survey-parameter-names` (the destination-parameter zoo:
  next/destination/callback/goto/target/out); `status-code-preservation`
  (301/302/303/307/308 vs the fixed-status control).
- **Level 1 (Medium)** — `refresh-header` (HTTP Refresh); `meta-refresh`
  (HTML meta refresh, browser evidence); `path-segment`; `host-header`;
  `referer-trust`; `proxy-rewrite-headers` (Forwarded + X-Original-URL);
  `auth-return-url` (login return_to + logout continue).
- **Level 2 (Medium)** — `array-parameter` (bracketed array params);
  `weak-allowlist-bypass` (substring / suffix / netloc / regex allowlists).
- **Level 3 (High)** — `decode-and-normalization` (double-encode, Unicode dot,
  numeric IPv4, backslash normalization); `redirect-chain` (multi-hop);
  `dom-navigation-sinks` (location.href / assign / replace / window.open /
  fragment).
- **Level 4 (Hard)** — `oidc-post-logout` (RP-initiated logout
  `post_logout_redirect_uri`), kept in its own exercise distinct from the SAML
  `relaystate-return` exercise so OAuth/OIDC and SAML stay conceptually separate.

Three legacy challenge ids were renamed so that no public challenge id coincides
with a private manifest identifier. The current ids are `origin-prefix-check`
(origin prefix check), `client-query-source` (query-to-DOM source), and
`relaystate-return` (SAML RelayState). The renames are purely cosmetic; the
exercises themselves are unchanged.

Every exercise keeps the existing structure: a copyable request recipe, an
"open probe target" link where a plain navigation is meaningful, progressive
hints, an evidence checklist, and a paired mitigation-control retest.

## Self-grading (browser-local, non-leaking)

Each card has a "Record your finding" selector with the same fixed option set for
every exercise (reached the sink / stayed contained / fixed destination /
inconclusive). The learner records *their own* observation; selections persist in
`localStorage` only. No correct answer is ever loaded, served, or compared, so
the ground truth cannot be inferred from the page.

## Non-leak invariant

- `learning.py` never imports `redirect_academy.manifest`.
- The rendered HTML/JS contains no private manifest `case_id` and no per-route
  `expected` (vulnerable/safe) answer label.
- The only occurrences of the word "vulnerable" are the literal request-recipe
  token `mode=vulnerable`, a request mode the learner chooses when probing the
  identity-service fixture — not a verdict about a route. The test asserts
  `count("vulnerable") == count("mode=vulnerable")`.

`tests/test_learning_platform.py` enforces all of the above by loading the
manifest *in the test only* and asserting none of its ids/labels appear in the
rendered page.
