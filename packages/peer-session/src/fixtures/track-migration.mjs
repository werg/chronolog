import { get, put } from 'chronolog:cas'

export default {
  derive({ inputs, params }) {
    const { bytesHex } = JSON.parse(get(inputs.state))
    const before = JSON.parse(String.fromCharCode(...bytesHex.match(/../gu).map(x => parseInt(x, 16))))
    return { output: put(JSON.stringify({ passed: params.fromSchemaVersion === '1' && params.toSchemaVersion === '2', state: before + 2 }), []) }
  },
}
