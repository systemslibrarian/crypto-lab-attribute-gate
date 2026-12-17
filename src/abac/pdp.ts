/**
 * MODELED, NOT CRYPTOGRAPHY: an attribute-based access control decision
 * function in the sense of NIST SP 800-162 (a policy decision point that a
 * reference monitor consults before releasing plaintext it holds).
 *
 * It evaluates the lab's own policy tree over a subject's attributes with
 * plain recursion. It deliberately shares nothing with the MSP code: the
 * lesson cross-checks it against the ABE decryptions, and two copies of one
 * evaluator would agree with each other's bugs.
 */
import type { PolicyNode } from '../fame/policy';

export interface AbacDecision {
  readonly permit: boolean;
  /** Human-readable trace, one line per gate. */
  readonly trace: readonly string[];
}

export function decide(policy: PolicyNode, attributes: ReadonlySet<string>): AbacDecision {
  const trace: string[] = [];
  const evaluate = (n: PolicyNode): boolean => {
    if (n.kind === 'attribute') return attributes.has(n.name);
    let count = 0;
    for (const c of n.children) if (evaluate(c)) count += 1;
    const ok = count >= n.threshold;
    trace.push(`${n.threshold}-of-${n.children.length}: ${count} true -> ${ok ? 'permit' : 'deny'}`);
    return ok;
  };
  const permit = evaluate(policy);
  return { permit, trace };
}

/** Where the plaintext lives, by design, in each model. Stated as data. */
export const STORE_PROPERTIES = {
  abac: {
    stored: 'plaintext',
    guard: 'a reference monitor consults the decision function on every request',
    policyChange: 'takes effect on the next request, for every record',
    whoCanRead: 'anyone who controls the store or the monitor',
  },
  abe: {
    stored: 'ciphertext',
    guard: 'none needed: the record is unreadable without a satisfying key',
    policyChange: 'does not reach records already encrypted (see the epoch lesson)',
    whoCanRead: 'any holder of a satisfying key, and the authority, which can mint any key',
  },
} as const;
