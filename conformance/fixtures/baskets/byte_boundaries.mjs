export function basketBoundaryCases(bend, { list, u64 }) {
  const hash = list(Array(32).fill(255))
  const badHash = list([256, ...Array(31).fill(255)])
  const key = list([2, ...Array(32).fill(1)])
  const badKey = list([2, 256, ...Array(31).fill(1)])
  const result = r => r.error?.$ ?? r.$
  return [
    ['baskets-hash-octets', result(bend.basket_output(hash, 0, u64(1))), 'Done'],
    ['baskets-output-nonbyte', result(bend.basket_output(badHash, 0, u64(1))), 'BadOutput'],
    ['baskets-removal-nonbyte', result(bend.removal_request(badHash, 0, 'payments')), 'BadOutpoint'],
    ['baskets-deletion-certifier-nonbyte', result(bend.deletion_request(badKey, hash, hash)), 'BadCertifier'],
    ['baskets-deletion-serial-nonbyte', result(bend.deletion_request(key, badHash, hash)), 'BadSerialNumber'],
    ['baskets-deletion-type-nonbyte', result(bend.deletion_request(key, hash, badHash)), 'BadCertificateType'],
  ]
}
