# Process type: `customer-mirror` (experimental example)

> Not part of the v0.1 catalog; kept as an example of a private-to-customer delivery flow.

**Lifecycle:** Backlog → Developing → InReview → Delivered → Closed

For work delivered to a customer repository: the customer tracker owns the ticket (read-only for
the agent); the private repo mirrors the work, and delivery is a single squashed commit on the
customer feature branch.

## Guarantees

- Customer `develop`/`main` moves only via the customer PR.
- No private artefacts in the customer repo.
- The agent never pushes to the customer repo.
- Squash-only delivery, minus the excluded paths.
- The private PR is never merged — it is a review record.

## Assumptions (enforced outside the tool)

- The customer tracker owns the ticket; the private issue mirrors it with the customer key.
- The owner pushes the customer feature branch and opens the customer PR.

## Defaults

- Docs backend: `repo` — `docs/features/{key}.md`
- Issue key: customer key (`[XX-1234]`)
- Branch: `task/{key}` off the customer `feature|bug/<KEY>-<num>` branch
