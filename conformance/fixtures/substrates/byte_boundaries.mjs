export function substrateBoundaryCases(bend) {
  const request = { $: 'XdmRequest', ctype: 'CWI', is_invocation: true, id: 'request', call: 'createAction' }
  const response = { $: 'XdmResponse', ctype: 'CWI', is_invocation: false, is_trusted: true,
    id: request.id, status: 'error', code: 'failed', description: 'caf\u00e9 \u{1f512}', result_present: false }
  const bind = (patch, requestPatch) => bend.cwi_binding_str(bend.binding_decide({ ...request, ...requestPatch }, { ...response, ...patch }))
  return [
    ['substrates-valid-unicode-error', bind({}), 'ok'],
    ['substrates-surrogate-description', bind({ description: '\ud800' }), 'malformed'],
    ['substrates-surrogate-echo', bind({ id: '\ud800' }, { id: '\ud800' }), 'id-mismatch'],
  ]
}
