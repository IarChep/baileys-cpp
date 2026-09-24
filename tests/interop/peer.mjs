// Live interop peer for tests/test_signal_interop.cpp: one JSON request per
// stdin line, one JSON response per stdout line. Plays one Signal identity
// using the reference JS stack (libsignal-node + Baileys' group cipher).
import readline from 'node:readline'
import { libsignal, Group, SenderKeyRecord, b64, unb64, makeIdentity, makeStore, bundleOf } from './common.mjs'

const me = makeIdentity()
const store = makeStore(me)
const addrOf = s => libsignal.ProtocolAddress.from(s)
const nameOf = (group, sender) => new Group.SenderKeyName(group, addrOf(sender))

const handlers = {
  bundle: () => ({
    registrationId: me.registrationId, identityKey: b64(me.identity.pubKey),
    signedPreKey: { keyId: me.signedPreKey.keyId, publicKey: b64(me.signedPreKey.keyPair.pubKey), signature: b64(me.signedPreKey.signature) },
    preKey: { keyId: me.preKey.keyId, publicKey: b64(me.preKey.keyPair.pubKey) },
  }),
  initOutgoing: async ({ addr, bundle }) => {
    const b = {
      registrationId: bundle.registrationId, identityKey: unb64(bundle.identityKey),
      signedPreKey: { keyId: bundle.signedPreKey.keyId, publicKey: unb64(bundle.signedPreKey.publicKey), signature: unb64(bundle.signedPreKey.signature) },
    }
    if (bundle.preKey) b.preKey = { keyId: bundle.preKey.keyId, publicKey: unb64(bundle.preKey.publicKey) }
    await new libsignal.SessionBuilder(store, addrOf(addr)).initOutgoing(b)
    return {}
  },
  encrypt: async ({ addr, plaintext }) => {
    const r = await new libsignal.SessionCipher(store, addrOf(addr)).encrypt(unb64(plaintext))
    return { type: r.type, body: b64(r.body) }
  },
  decrypt: async ({ addr, type, body }) => {
    const c = new libsignal.SessionCipher(store, addrOf(addr))
    const pt = type === 3 ? await c.decryptPreKeyWhisperMessage(unb64(body)) : await c.decryptWhisperMessage(unb64(body))
    return { plaintext: b64(pt) }
  },
  // JS parses a C++-written session record and writes it back its own way.
  roundtripSession: ({ json }) => ({ json: JSON.stringify(libsignal.SessionRecord.deserialize(JSON.parse(json)).serialize()) }),
  roundtripSenderKey: ({ json }) => ({ json: JSON.stringify(SenderKeyRecord.deserialize(Buffer.from(json, 'utf-8')).serialize()) }),
  groupCreate: async ({ group, sender }) => ({ skdm: b64((await new Group.GroupSessionBuilder(store).create(nameOf(group, sender))).serialize()) }),
  groupProcess: async ({ group, sender, skdm }) => {
    await new Group.GroupSessionBuilder(store).process(nameOf(group, sender),
      new Group.SenderKeyDistributionMessage(null, null, null, null, unb64(skdm)))
    return {}
  },
  groupEncrypt: async ({ group, sender, plaintext }) => ({ ciphertext: b64(await new Group.GroupCipher(store, nameOf(group, sender)).encrypt(unb64(plaintext))) }),
  groupDecrypt: async ({ group, sender, ciphertext }) => ({ plaintext: b64(await new Group.GroupCipher(store, nameOf(group, sender)).decrypt(unb64(ciphertext))) }),
}

// libsignal-node logs session changes with console.*; keep stdout for protocol.
for (const k of ['log', 'info', 'warn', 'error']) console[k] = (...a) => process.stderr.write(a.join(' ') + '\n')

const rl = readline.createInterface({ input: process.stdin })
for await (const line of rl) {
  if (!line.trim()) continue
  const req = JSON.parse(line)
  let res
  try {
    res = { ok: true, ...(await handlers[req.cmd](req)) }
  } catch (e) {
    res = { ok: false, error: String(e?.message || e) }
  }
  process.stdout.write(JSON.stringify(res) + '\n')
}
