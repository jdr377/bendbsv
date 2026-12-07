export function moduleBoundaryCases(bend, { list }) {
  const prefix = [...Buffer.from('p color ')]
  const parse = data => bend.parse_basket_id(list([...prefix, data]))
  return [
    ['modules-extension-octet', parse(255).$, 'ExtensionOk'],
    ['modules-extension-nonbyte', parse(256).error?.$, 'NonBytePayload'],
  ]
}
