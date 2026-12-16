import { createHash } from 'node:crypto';
import { createClerkClient } from '@clerk/backend';
import { verifyWebhook } from '@clerk/backend/webhooks';

export type LoginLlamaWebhookOptions = {
  /** Defaults to `process.env.LOGINLLAMA_API_KEY`. */
  apiKey?: string;
  /** Defaults to `process.env.CLERK_SECRET_KEY`. */
  clerkSecretKey?: string;
  /** Defaults to `process.env.CLERK_WEBHOOK_SIGNING_SECRET`. */
  signingSecret?: string;
  /**
   * Revoke the session at this score or above (0 to 10), instead of
   * following LoginLlama's `recommended_action`, which revokes at 8 and up.
   */
  blockAt?: number;
  /**
   * What to do when LoginLlama recommends a step up (a score of 6 or 7).
   * 'keep' (the default) keeps the session, and LoginLlama emails the user.
   * 'revoke' signs them out, so they sign in again with Clerk's second
   * factor or an emailed code.
   */
  stepUp?: 'keep' | 'revoke';
};

type Action = 'allow' | 'step_up' | 'deny';
type LoginCheck = {
  risk_score: number;
  risk_codes: string[];
  recommended_action?: Action;
};

// The API's ladder, for an API too old to send recommended_action.
const actionFor = (result: LoginCheck): Action =>
  result.recommended_action ??
  (result.risk_score >= 8
    ? 'deny'
    : result.risk_score >= 6
      ? 'step_up'
      : 'allow');

const CHECK_URL = 'https://loginllama.app/api/v1/login/check';

/**
 * A webhook handler for Clerk's `session.created` event. It scores the new
 * session and revokes it when the score reaches `blockAt`. Takes a standard
 * `Request`, so it mounts in Next.js, Hono, Remix or anything with fetch.
 */
export const loginLlamaWebhook = ({
  apiKey = process.env.LOGINLLAMA_API_KEY,
  clerkSecretKey = process.env.CLERK_SECRET_KEY,
  signingSecret = process.env.CLERK_WEBHOOK_SIGNING_SECRET,
  blockAt,
  stepUp = 'keep'
}: LoginLlamaWebhookOptions = {}) => {
  if (!apiKey) {
    throw new Error(
      'clerk-loginllama: set LOGINLLAMA_API_KEY or pass { apiKey }. Get a free key at https://loginllama.app/signup'
    );
  }
  if (!clerkSecretKey) {
    throw new Error(
      'clerk-loginllama: set CLERK_SECRET_KEY or pass { clerkSecretKey }.'
    );
  }

  const clerk = createClerkClient({
    secretKey: clerkSecretKey,
    apiUrl: process.env.CLERK_API_URL
  });

  // Fails open: an outage, on our side or yours, must never lock people out.
  async function check(body: object): Promise<LoginCheck | null> {
    const response = await fetch(CHECK_URL, {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        Accept: 'application/vnd.api+json',
        'X-API-KEY': apiKey!,
        'X-LOGINLLAMA-SOURCE': 'clerk-loginllama'
      },
      body: JSON.stringify(body),
      signal: AbortSignal.timeout(2000)
    }).catch(() => null);

    if (!response?.ok) return null;
    return (await response.json()).data.attributes;
  }

  return async (request: Request): Promise<Response> => {
    const event = await verifyWebhook(request, { signingSecret }).catch(
      () => null
    );
    if (!event) return new Response('invalid signature', { status: 400 });
    if (event.type !== 'session.created') return new Response('ignored');

    // The event carries the session, but Clerk fills in where it came from
    // (IP, browser) on the session it serves from the API.
    const [session, user] = await Promise.all([
      clerk.sessions.getSession(event.data.id),
      clerk.users.getUser(event.data.user_id)
    ]);
    const activity = session.latestActivity;

    const result = await check({
      identity_key: session.userId,
      email_address: user.primaryEmailAddress?.emailAddress,
      ip_address: activity?.ipAddress,
      user_agent: [activity?.browserName, activity?.browserVersion]
        .filter(Boolean)
        .join(' '),
      authentication_outcome: 'success',
      // Hashed, so later events can join this sign-in without us holding a
      // session id that Clerk's API would accept.
      session_id: createHash('sha256').update(session.id).digest('hex')
    });

    const action = result && actionFor(result);
    const revoke =
      result &&
      (blockAt === undefined
        ? action === 'deny' || (action === 'step_up' && stepUp === 'revoke')
        : result.risk_score >= blockAt);
    if (revoke) {
      await clerk.sessions.revokeSession(session.id);
      return new Response('revoked');
    }
    return new Response('ok');
  };
};
