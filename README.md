# clerk-loginllama

Scores every [Clerk](https://clerk.com) sign-in for risk and revokes the risky
sessions within seconds.

Clerk checks the password. It does not ask whether the login looks right. A
correct password from a Tor exit node, a country the user has never been to, or
a bot that has just tried four thousand other accounts still gets a session.
This package asks [LoginLlama](https://loginllama.app/?utm_source=npm&utm_medium=readme&utm_campaign=clerk-loginllama) about every new session
and ends the ones that score high.

```bash
npm install clerk-loginllama
```

Next.js App Router, `app/api/webhooks/clerk/route.ts`:

```ts
import { loginLlamaWebhook } from 'clerk-loginllama';

export const POST = loginLlamaWebhook();
```

Hono, or anything else that hands you a `Request`:

```ts
const handler = loginLlamaWebhook();
app.post('/webhooks/clerk', (c) => handler(c.req.raw));
```

Then in the Clerk dashboard, under **Webhooks**, add an endpoint at that URL and
subscribe it to `session.created`.

Set these in your environment:

| Variable                       | Where to get it                                                                                                                                         |
| ------------------------------ | ------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `LOGINLLAMA_API_KEY`           | [loginllama.app/signup](https://loginllama.app/signup?utm_source=npm&utm_medium=readme&utm_campaign=clerk-loginllama). The first 1,000 checks are free. |
| `CLERK_SECRET_KEY`             | Clerk dashboard, **API keys**                                                                                                                           |
| `CLERK_WEBHOOK_SIGNING_SECRET` | The webhook endpoint you just made                                                                                                                      |

## What it does

When Clerk creates a session it calls the webhook. The handler checks the
signature, reads the IP address and browser Clerk recorded for the session, and
sends them to LoginLlama with the user's ID and primary email. It gets back a
score from 0 to 10 and reason codes such as `known_tor_exit_node`,
`known_vpn`, `impossible_travel_detected`, `new_login_location` and
`known_bot`, and a `recommended_action`. When it says `deny` (8 and above) the
handler revokes the session, which signs the user out on their next request.
It also sends a SHA-256 hash of the session id, so later events can be joined
to the sign-in.

Every sign-in shows up in the
[dashboard](https://loginllama.app/account/dashboard?utm_source=npm&utm_medium=readme&utm_campaign=clerk-loginllama) with its score and
reasons, and LoginLlama can email the user when it sees a login from somewhere
new.

If LoginLlama is down or takes longer than two seconds, the session stays. A
fraud check should never lock your users out.

The webhook runs after Clerk has made the session, so a risky user has it for
the second or two the webhook takes. Use it with Clerk's own bot protection
rather than in place of it.

## Options

```ts
loginLlamaWebhook({
  apiKey: process.env.LOGINLLAMA_API_KEY, // the default
  clerkSecretKey: process.env.CLERK_SECRET_KEY, // the default
  signingSecret: process.env.CLERK_WEBHOOK_SIGNING_SECRET, // the default
  stepUp: 'keep', // or 'revoke' for a score of 6 or 7
  blockAt: undefined // set a score to revoke at instead of following LoginLlama
});
```

By default the handler follows LoginLlama's `recommended_action`: it revokes
`deny` and keeps the rest. For a score of 6 or 7 LoginLlama recommends a step
up. With `stepUp: 'revoke'` the user is signed out and signs in again, through
Clerk's second factor if they have one.

## Requirements

`@clerk/backend` 3 or newer, Node 22.18 or newer.

## Links

- [Step-by-step guide for Clerk](https://loginllama.app/blog/clerk-suspicious-login-detection?utm_source=npm&utm_medium=readme&utm_campaign=clerk-loginllama)
- [LoginLlama for Clerk](https://loginllama.app/for-clerk?utm_source=npm&utm_medium=readme&utm_campaign=clerk-loginllama)
- [LoginLlama docs](https://loginllama.app/docs?utm_source=npm&utm_medium=readme&utm_campaign=clerk-loginllama)
- [Free IP reputation checker](https://loginllama.app/tools/ip-reputation-checker?utm_source=npm&utm_medium=readme&utm_campaign=clerk-loginllama)

## Licence

MIT
