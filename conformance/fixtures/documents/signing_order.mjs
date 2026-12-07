// BRC-222 §§3.1–3.2. Published §3.1 roles and stages, plus local boundary cases.
export function signingOrderCases(bend, { list }) {
  const unknown = { $: 'UnboundKey' }
  const bound = bytes => ({ $: 'BoundKey', bytes: list(bytes) })
  const party = (party_id, role, key = unknown) => ({ $: 'Party', party_id, role: { $: role }, key })
  const stage = (members, threshold) => ({ $: 'SigningStage', members: list(members), threshold })
  const sender = party(0, 'Sender')
  const signer = party(1, 'Signer')
  const authoriser = party(2, 'Authoriser')
  const copy = party(3, 'CopyRecipient')
  const roster = [sender, signer, authoriser, copy]
  const stages = [stage([1], 1), stage([2], 1)]
  const run = (actions, policy = stages, parties = roster) =>
    bend.signing_order_valid({ $: 'SigningOrder', parties: list(parties), stages: list(policy), sequence: list(actions) })
  const sec = Buffer.from('038a86a19b251483297209914553530847176537bd4acf3d782bf080c0cd3bf6cc', 'hex')
  const keyed = key => run([1, 2], stages, [sender, { ...signer, key }, authoriser, copy])
  const large = Array.from({ length: 64 }, (_, i) => party(i, i ? 'Signer' : 'Sender'))
  return [
    ['definition-ordered-stages', run([1, 2]), true],
    ['later-stage-first', run([2, 1]), false],
    ['threshold-not-met', run([1]), false],
    ['same-stage-reordered', run([2, 1], [stage([1, 2], 2)]), true],
    ['one-of-two', run([2], [stage([1, 2], 1)]), true],
    ['closed-stage-action', run([1, 2], [stage([1, 2], 1)]), false],
    ['same-party-twice', run([1, 1], [stage([1, 2], 2)]), false],
    ['same-party-in-later-stage', run([1, 1], [stage([1], 1), stage([1], 1)]), false],
    ['duplicate-member', run([1], [stage([1, 1], 1)]), false],
    ['unknown-member', run([1], [stage([1, 7], 1)]), false],
    ['copy-in-stage', run([1], [stage([1, 3], 1)]), false],
    ['witness-in-stage', run([1], [stage([1, 3], 1)], [sender, signer, authoriser, party(3, 'Witness')]), false],
    ['empty-roster', run([], [], []), false],
    ['duplicate-party-id', run([1, 2], stages, [sender, signer, authoriser, party(2, 'CopyRecipient')]), false],
    ['unordered-roster', run([1, 2], stages, [sender, authoriser, signer]), false],
    ['sender-index', run([1, 2], stages, [party(0, 'Signer'), signer, authoriser]), false],
    ['second-sender', run([1, 2], stages, [sender, signer, authoriser, party(3, 'Sender')]), false],
    ['zero-threshold', run([], [stage([1], 0)]), false],
    ['oversized-threshold', run([1], [stage([1], 0xffffffff)]), false],
    ['threshold-over-members', run([1], [stage([1], 2)]), false],
    ['party-63', run([63], [stage([63], 1)], large), true],
    ['65-parties', run([63], [stage([63], 1)], [...large, party(64, 'Signer')]), false],
    ['hash160-reference', keyed(bound(Buffer.alloc(20, 42))), true],
    ['compressed-step-key', keyed(bound(sec)), true],
    ['old-32-byte-key', keyed(bound(Buffer.alloc(32, 2))), false],
    ['off-curve-key', keyed(bound([2, ...Buffer.alloc(32, 255)])), false],
    ['invalid-key-byte', keyed(bound([256, ...Buffer.alloc(19)])), false],
    ['malformed-nonsigning-party-key', run([1, 2], stages, [sender, signer, authoriser, { ...copy, key: bound([]) }]), false],
  ]
}
