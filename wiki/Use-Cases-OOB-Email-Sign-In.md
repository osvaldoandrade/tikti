# OOB Email Sign-In

Authenticate a user through a one-time link sent to their e-mail address. The code in the link proves control of the mailbox. It is one factor: an account with a second factor, or one that policy forces to enrol, completes MFA before it gets a session.

## Actors

- End user
- Tenant administrator or orchestrator that triggers the e-mail
- Tikti API
- Notification worker (consumes Tikti's codeQ events)

## Preconditions

- `iam.notifications.codeq` is configured, and `iam.emailSignIn.deliver` is on with `iam.emailSignIn.signInUrl` (the page that completes the sign-in).
- The account is an active password account with access to the tenant, and has no pending forced password change.
- The notification worker has a template for `identity.email_signin.requested`.

## Main flow

1. The caller sends `POST /v1/tenants/{tenantId}/oob/send` `{requestType: "EMAIL_SIGNIN", email}`. It authenticates with the API key in `X-API-Key` and an RS256 administrator Bearer for the tenant.
2. Tikti answers `202 Accepted`, without a code. The answer and its cost are the same for every address.
3. In the background, Tikti checks the account and issues a code. It then publishes `identity.email_signin.requested` to the account's own address, with the code and the address in the fragment of the sign-in link.
4. The notification worker sends the e-mail. The user opens the link and confirms on the sign-in page. The page should ask for a click, so that mail scanners do not spend the code.
5. The page sends `POST /v1/accounts/signInWithOobCode` `{email, oobCode}`.
6. Tikti validates the code: it must exist, be unexpired, be unused, have the right type and be bound to this account.
   - With MFA enrolled, or enrolment forced, it answers like a password sign-in that needs a second factor (`MFA_REQUIRED` / `MFA_ENROLLMENT_REQUIRED`).
   - Otherwise it returns the session.

### Sequence diagram

```mermaid
sequenceDiagram
    participant A as Tenant Admin / Orchestrator
    participant T as Tikti API
    participant Q as codeQ
    participant W as Notification Worker
    participant U as End User
    participant P as Sign-in Page

    A->>T: POST /v1/tenants/{tid}/oob/send (EMAIL_SIGNIN)
    T-->>A: 202 Accepted (no code)
    T->>T: Background: check account, issue code
    T->>Q: identity.email_signin.requested (code in link fragment)
    Q->>W: Task
    W->>U: E-mail with sign-in link
    U->>P: Open link, confirm
    P->>T: POST /v1/accounts/signInWithOobCode
    T->>T: Validate code, then MFA gate
    T-->>P: Session, or MFA continuation
```

## Expected outcomes

- Only the mailbox owner ever holds the code: neither the tenant administrator nor the orchestrator sees it.
- The code is single-use and expires after 15 minutes.
- A session completed by MFA records `amr` `email` instead of `pwd`.

## Compatibility path

Without `iam.emailSignIn.deliver`, a tenant administrator gets `403 OOB_DELIVERY_REQUIRED`. Only a provenance-bound platform operator still receives the code in the response (`X-Tikti-OOB-Delivery: external-required`, `Cache-Control: no-store`) and delivers it itself. That caller must keep the code out of browser responses, URLs, logs, traces, metrics and audit records. Prefer enabling delivery to granting an orchestrator platform-admin rights.

## Failure scenarios

- Too many requests per address, caller or tenant, or a full delivery queue: `429`. No link is lost silently.
- Expired, consumed or invalid code, or a mismatched request type: authentication denied. The user requests a new link.

## Related specs

- [API Specification](API-Specification)
- [codeQ Integration](codeQ-Integration)
- [Tokens and Keys](Tokens-and-Keys)
