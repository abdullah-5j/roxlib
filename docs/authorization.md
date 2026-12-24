# Authorization & scope

`Authorization` encodes what an engagement is allowed to touch and when. It is
created for you by `Engagement.create(...)`, but can be used directly.

```python
from roxlib.authorization import Authorization

auth = Authorization.create(
    assets=["*.example.com", "10.0.0.0/8"],
    exclusions=["vpn.example.com"],          # exclusions override assets
    starts="2026-12-01",
    expires="2026-12-31T23:59:59+00:00",
    windows=["Mon-Fri 18:00-06:00"],         # permitted testing windows
    authorization_ref="authorization.pdf",
    strict=True,
)
auth.allows("api.example.com")               # True / False (asset, not excluded, active, in window)
```

## Matching

- **Assets** may be exact hosts, wildcards (`*.example.com`), or CIDR networks
  (`10.0.0.0/8`).
- **Exclusions** use the same forms and always win over assets.
- A target is allowed only if it matches an asset, matches no exclusion, the
  engagement is active (within start/expiry and any testing window), and no
  emergency stop is in force.

## Strict mode

New engagements default to `strict=True`. Strict rejects, with a typed
`AuthorizationError`, configurations that would otherwise silently become
permissive:

- an empty asset list,
- an invalid timestamp or testing window,
- a start date after the expiry date,
- a malformed asset/exclusion entry.

Pass `strict=False` for an exploratory, permissive policy (the low-level `Scope`
helper is always permissive).

## Time

Naive datetimes are treated as UTC. `is_active(at=...)` and `allows(target,
at=...)` accept an explicit time, which makes tests and audits deterministic.

## Emergency stop

```python
eng.emergency_stop(reason="client paused")   # all scope checks now fail
eng.resume()                                  # explicit resumption required
```

Stop state is persisted to the manifest with the operator, reason and timestamp,
and is read from disk at decision time — so a separate process that already
loaded the engagement still observes the stop. Missing state never yields an
authorization success.

Serialization is lossless and versioned (`schema_version`); older manifests
(including the legacy testing-window string form) are migrated on load, and a
newer schema is refused rather than silently misread.
