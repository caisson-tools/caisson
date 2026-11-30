// src/auth/agentCardSigner.ts
// RFC 8785 JSON Canonicalization Scheme (JCS) + RFC 7515 JWS signer/verifier for
// A2A v1.0 `/.well-known/agent-card.json` (Doc 07 §2, E2-5). Zero external dependencies.

import crypto from 'node:crypto';

export type AgentCardSigningAlg = 'EdDSA' | 'ES256';

export interface AgentCardSignatureEntry {
  protected: string;
  signature: string;
  header?: {
    kid?: string;
  };
}

export interface SignedAgentCard extends Record<string, unknown> {
  signatures: AgentCardSignatureEntry[];
}

export interface GeneratedAgentCardKeyPair {
  alg: AgentCardSigningAlg;
  kid: string;
  privateKeyPem: string;
  publicKeyPem: string;
  publicJwk: Record<string, unknown>;
}

/**
 * RFC 8785 JSON Canonicalization Scheme (JCS).
 * Produces deterministic UTF-8 JSON with lexicographically sorted object keys
 * (by UTF-16 code units per RFC 8785 §3.2.3), no extraneous whitespace, and
 * ECMA-262 number/string serialization.
 */
export function canonicalizeJcs(value: unknown): string {
  if (value === null) return 'null';
  if (typeof value === 'boolean') return value ? 'true' : 'false';
  if (typeof value === 'number') {
    if (!Number.isFinite(value)) {
      throw new Error(`RFC 8785 JCS does not allow non-finite number: ${value}`);
    }
    return Object.is(value, -0) ? '0' : JSON.stringify(value);
  }
  if (typeof value === 'string') {
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) {
    return `[${value.map((item) => canonicalizeJcs(item === undefined ? null : item)).join(',')}]`;
  }
  if (typeof value === 'object') {
    const obj = value as Record<string, unknown>;
    const keys = Object.keys(obj)
      .filter((k) => obj[k] !== undefined)
      .sort((a, b) => (a < b ? -1 : a > b ? 1 : 0));
    const entries = keys.map((k) => `${JSON.stringify(k)}:${canonicalizeJcs(obj[k])}`);
    return `{${entries.join(',')}}`;
  }
  throw new Error(`Unsupported value type for JCS canonicalization: ${typeof value}`);
}

function toBase64Url(input: Buffer | string): string {
  return Buffer.from(input).toString('base64url');
}

function fromBase64Url(b64u: string): Buffer {
  return Buffer.from(b64u, 'base64url');
}

/** Computes RFC 7638 SHA-256 JWK thumbprint for stable `kid` generation. */
export function computeJwkThumbprint(jwk: Record<string, unknown>): string {
  let members: Record<string, unknown>;
  if (jwk.kty === 'OKP') {
    members = { crv: jwk.crv, kty: jwk.kty, x: jwk.x };
  } else if (jwk.kty === 'EC') {
    members = { crv: jwk.crv, kty: jwk.kty, x: jwk.x, y: jwk.y };
  } else if (jwk.kty === 'RSA') {
    members = { e: jwk.e, kty: jwk.kty, n: jwk.n };
  } else {
    throw new Error(`Unsupported JWK key type for RFC 7638 thumbprint: ${String(jwk.kty)}`);
  }
  return crypto.createHash('sha256').update(canonicalizeJcs(members), 'utf8').digest('base64url');
}

function inferAlgFromKey(key: crypto.KeyObject): AgentCardSigningAlg {
  if (key.asymmetricKeyType === 'ed25519') return 'EdDSA';
  if (key.asymmetricKeyType === 'ec') return 'ES256';
  throw new Error(`Unsupported signing key type: ${key.asymmetricKeyType ?? 'unknown'} (expected ed25519 or ec P-256)`);
}

/** Generates a fresh Ed25519 (`EdDSA`) or P-256 (`ES256`) keypair for A2A Agent Card signing. */
export function generateAgentCardKeyPair(alg: AgentCardSigningAlg = 'EdDSA'): GeneratedAgentCardKeyPair {
  const { publicKey, privateKey } =
    alg === 'EdDSA'
      ? crypto.generateKeyPairSync('ed25519')
      : crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });

  const rawJwk = publicKey.export({ format: 'jwk' }) as Record<string, unknown>;
  const kid = computeJwkThumbprint(rawJwk);
  const publicJwk = {
    ...rawJwk,
    kid,
    use: 'sig',
    alg,
  };

  return {
    alg,
    kid,
    privateKeyPem: privateKey.export({ type: 'pkcs8', format: 'pem' }).toString(),
    publicKeyPem: publicKey.export({ type: 'spki', format: 'pem' }).toString(),
    publicJwk,
  };
}

/** Derives the public JWK (with `kid`, `use`, `alg`) from a PEM private key for `/.well-known/jwks.json`. */
export function publicJwkFromPrivateKey(
  privateKeyPem: string,
  kidOverride?: string,
): { alg: AgentCardSigningAlg; kid: string; publicJwk: Record<string, unknown>; publicKeyPem: string } {
  const privKey = crypto.createPrivateKey(privateKeyPem);
  const pubKey = crypto.createPublicKey(privKey);
  const alg = inferAlgFromKey(privKey);
  const rawJwk = pubKey.export({ format: 'jwk' }) as Record<string, unknown>;
  const kid = kidOverride ?? computeJwkThumbprint(rawJwk);
  return {
    alg,
    kid,
    publicKeyPem: pubKey.export({ type: 'spki', format: 'pem' }).toString(),
    publicJwk: {
      ...rawJwk,
      kid,
      use: 'sig',
      alg,
    },
  };
}

/**
 * Signs an A2A v1.0 Agent Card using RFC 8785 JCS canonicalization and RFC 7515 JWS
 * (detached payload serialized in A2A `signatures: [{ protected, signature, header }]`).
 */
export function signAgentCard(
  card: Record<string, unknown>,
  opts: {
    privateKeyPem: string;
    kid?: string;
    alg?: AgentCardSigningAlg;
  },
): SignedAgentCard {
  const privKey = crypto.createPrivateKey(opts.privateKeyPem);
  const alg = opts.alg ?? inferAlgFromKey(privKey);
  const derived = publicJwkFromPrivateKey(opts.privateKeyPem, opts.kid);
  const kid = derived.kid;

  const unsignedCard: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(card)) {
    if (k !== 'signatures') unsignedCard[k] = v;
  }

  const canonicalPayload = canonicalizeJcs(unsignedCard);
  const protectedHeader = {
    alg,
    kid,
    typ: 'application/a2a+json',
    jcs: true,
  };
  const protectedB64 = toBase64Url(canonicalizeJcs(protectedHeader));
  const payloadB64 = toBase64Url(canonicalPayload);
  const signingInput = Buffer.from(`${protectedB64}.${payloadB64}`, 'ascii');

  const sigBytes =
    alg === 'EdDSA'
      ? crypto.sign(null, signingInput, privKey)
      : crypto.sign('sha256', signingInput, { key: privKey, dsaEncoding: 'ieee-p1363' });

  return {
    ...unsignedCard,
    signatures: [
      {
        protected: protectedB64,
        signature: toBase64Url(sigBytes),
        header: { kid },
      },
    ],
  };
}

export interface AgentCardVerifyResult {
  valid: boolean;
  alg?: AgentCardSigningAlg;
  kid?: string;
  error?: string;
}

/**
 * Verifies the RFC 8785 JCS + RFC 7515 JWS signature on an A2A v1.0 Agent Card.
 */
export function verifyAgentCardSignature(
  signedCard: Record<string, unknown>,
  publicKeyPemOrJwk: string | Record<string, unknown>,
): AgentCardVerifyResult {
  const sigs = signedCard.signatures;
  if (!Array.isArray(sigs) || sigs.length === 0) {
    return { valid: false, error: 'Missing signatures array on agent card' };
  }

  const entry = sigs[0] as Partial<AgentCardSignatureEntry>;
  if (typeof entry?.protected !== 'string' || typeof entry?.signature !== 'string') {
    return { valid: false, error: 'Malformed JWS signature entry (missing protected or signature)' };
  }

  let protectedHeader: { alg?: string; kid?: string; jcs?: boolean };
  try {
    protectedHeader = JSON.parse(fromBase64Url(entry.protected).toString('utf8'));
  } catch {
    return { valid: false, error: 'Invalid base64url JSON in protected JWS header' };
  }

  const alg = protectedHeader.alg;
  if (alg !== 'EdDSA' && alg !== 'ES256') {
    return { valid: false, error: `Unsupported JWS algorithm '${String(alg)}'` };
  }

  const unsignedCard: Record<string, unknown> = {};
  for (const [k, v] of Object.entries(signedCard)) {
    if (k !== 'signatures') unsignedCard[k] = v;
  }

  const canonicalPayload = canonicalizeJcs(unsignedCard);
  const payloadB64 = toBase64Url(canonicalPayload);
  const signingInput = Buffer.from(`${entry.protected}.${payloadB64}`, 'ascii');
  const sigBytes = fromBase64Url(entry.signature);

  const pubKey =
    typeof publicKeyPemOrJwk === 'string'
      ? crypto.createPublicKey(publicKeyPemOrJwk)
      : crypto.createPublicKey({ key: publicKeyPemOrJwk as crypto.JsonWebKey, format: 'jwk' });

  const ok =
    alg === 'EdDSA'
      ? crypto.verify(null, signingInput, pubKey, sigBytes)
      : crypto.verify('sha256', signingInput, { key: pubKey, dsaEncoding: 'ieee-p1363' }, sigBytes);

  return ok
    ? { valid: true, alg, kid: protectedHeader.kid }
    : { valid: false, alg, kid: protectedHeader.kid, error: 'Cryptographic JWS signature verification failed' };
}
