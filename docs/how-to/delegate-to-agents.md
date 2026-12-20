---
description: Let an AI agent act for a signed-in person with OAuth 2.0 Token Exchange (RFC 8693).
icon: robot
---

# Delegate to Agents with Token Exchange

An agent that works for a person should not hold that person's token, and it should not hold a token of its own
that hides who it works for. Token exchange (RFC 8693) gives it a third kind: a short-lived token whose `sub` is
the person and whose `act` claim names the agent. A resource server sees both. Azu, for one, reads such a token as
an `Azu::Auth::Agent` whose `delegator` is the person.

The agent is an OAuth client. It sends the person's access token (the *subject token*) to the token endpoint with
the grant type `urn:ietf:params:oauth:grant-type:token-exchange`, and gets back the delegated token.

## 1. Register the agent as a client allowed to exchange

```crystal title="src/auth.cr"
Authly.clients << Authly::Client.new(
  "Release bot", "a-long-random-secret", "https://bot.example.com/callback", "release-bot",
  "repo:read repo:write", "urn:ietf:params:oauth:grant-type:token-exchange")
```

The grant type is in `Authly.config.grant_types` by default, but a client may use it only when its own list names
it, as with every other grant.

## 2. Say who may act for whom

A client allowed the grant still cannot exchange anyone's token until you say whose. There are two ways.

**A rule for every exchange.** `may_act` is asked with the person, the actor, the client and the scopes the new
token would carry:

```crystal title="src/auth.cr"
Authly.configure do |config|
  config.may_act = ->(request : Authly::MayActRequest) do
    # The release bot may act for anyone, and only with the repository scopes.
    request.client_id == "release-bot" && request.scopes.all?(&.starts_with?("repo:"))
  end
end
```

**A claim in the person's token.** When the token being exchanged has a `may_act` claim, that claim decides and
the rule is not asked. Issue it with the person's token, naming the actor's `sub`:

```crystal title="src/sign_in.cr"
options = Authly::IssuanceOptions.new("https://api.example.com", 1.hour.from_now,
  {"may_act" => "release-bot"} of String => Authly::AdditionalClaim)
token = Authly::AccessToken.new("web", "repo:read repo:write", subject: "alice", options: options)
```

Without either, every exchange is refused with `unauthorized_client`.

## 3. Exchange the token

The agent posts the person's token:

```http
POST /oauth/token
Content-Type: application/x-www-form-urlencoded

grant_type=urn:ietf:params:oauth:grant-type:token-exchange
&client_id=release-bot&client_secret=a-long-random-secret
&subject_token=eyJ0eXAiOiJKV1Qi...
&subject_token_type=urn:ietf:params:oauth:token-type:access_token
&scope=repo:read
```

```json
{
  "sub": "alice",
  "access_token": "eyJ0eXAiOiJKV1Qi...",
  "token_type": "Bearer",
  "scope": "repo:read",
  "expires_in": 900,
  "issued_token_type": "urn:ietf:params:oauth:token-type:access_token"
}
```

The new token carries:

```json
{ "sub": "alice", "cid": "release-bot", "scope": "repo:read",
  "act": { "sub": "release-bot", "client_id": "release-bot" } }
```

- **Scope** is what was asked for, and must be inside the subject token's scope (`invalid_scope` otherwise). Asking
  for none keeps the subject token's.
- **Lifetime** is `config.token_exchange_ttl` (15 minutes by default) and never past the subject token's `exp`.
- **No refresh token and no ID token.** The agent exchanges again while the person's token is alive.

## 4. Name a different actor, or chain them

When the client acts on behalf of something else, an agent instance or a worker with its own identity, send that
one's access token as `actor_token` (with `actor_token_type`). It must be an active token issued to the same
client, and its `sub` becomes `act.sub`.

A delegated token can itself be exchanged, by another agent the rules allow. The new `act` names the new actor and
keeps the earlier one inside it, so the chain from the person to the last agent stays readable:

```json
{ "sub": "alice",
  "act": { "sub": "reviewer", "client_id": "reviewer",
           "act": { "sub": "release-bot", "client_id": "release-bot" } } }
```

A chain longer than `Authly::TokenExchange::MAX_ACTORS` (8) is refused with `invalid_grant`.

## 5. Read it on the resource side

Introspection returns `act` (and `aud`) beside the usual fields, for opaque and JWT tokens alike:

```crystal title="src/api.cr"
def actor_of(token : String)
  answer = Authly.introspect(token)
  answer["act"]? # the agent, when someone acts for answer["sub"]
end
```

A JWT resource server reads the `act` claim directly. In Azu, `Azu::Auth::Principal.from_claims` turns it into an
`Azu::Auth::Agent`, which `humans_only!` refuses and `require_delegation` asks for.

## Errors

| Error | When |
| :--- | :--- |
| `unauthorized_client` | Wrong client secret, the client is not allowed the grant type, or `may_act` (claim or rule) says no. |
| `invalid_grant` | The subject or actor token is not an active access token, the actor token was issued to another client, or the chain is too long. |
| `invalid_scope` | The scope asked for is not inside the subject token's. |
| `invalid_request` | A missing `subject_token`, a token type other than `access_token` or `jwt`, or a `requested_token_type` other than `access_token`. |
