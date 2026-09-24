// Shared helpers: in-memory stores shaped exactly like Baileys' signalStorage.
import { createRequire } from 'node:module'
const require = createRequire(import.meta.url)
export const libsignal = require('libsignal')
export const curveJs = require('curve25519-js')
export const Group = await import('baileys/lib/Signal/Group/index.js')
export const { SenderKeyRecord } = await import('baileys/lib/Signal/Group/sender-key-record.js')

export const b64 = b => Buffer.from(b).toString('base64')
export const unb64 = s => Buffer.from(s, 'base64')

export function makeIdentity(regId) {
  const identity = libsignal.keyhelper.generateIdentityKeyPair()
  const registrationId = regId ?? libsignal.keyhelper.generateRegistrationId()
  const signedPreKey = libsignal.keyhelper.generateSignedPreKey(identity, 1)
  const preKey = libsignal.keyhelper.generatePreKey(31)
  return { identity, registrationId, signedPreKey, preKey }
}

export function makeStore(id) {
  const sessions = new Map()
  const preKeys = new Map([[id.preKey.keyId, id.preKey.keyPair]])
  const senderKeys = new Map()
  return {
    sessions, preKeys, senderKeys,
    getOurIdentity: () => id.identity,
    getOurRegistrationId: () => id.registrationId,
    isTrustedIdentity: () => true,
    loadSession: async addr => sessions.has(addr) ? libsignal.SessionRecord.deserialize(JSON.parse(sessions.get(addr))) : undefined,
    storeSession: async (addr, rec) => { sessions.set(addr, JSON.stringify(rec.serialize())) },
    loadPreKey: async keyId => preKeys.get(keyId),
    removePreKey: async keyId => { preKeys.delete(keyId) },
    loadSignedPreKey: async () => id.signedPreKey.keyPair,
    // Baileys: storeSenderKey writes JSON.stringify(record.serialize())
    loadSenderKey: async name => senderKeys.has(name.toString())
      ? SenderKeyRecord.deserialize(Buffer.from(senderKeys.get(name.toString()), 'utf-8'))
      : new SenderKeyRecord(),
    storeSenderKey: async (name, rec) => { senderKeys.set(name.toString(), JSON.stringify(rec.serialize())) },
  }
}

export function bundleOf(id) {
  return {
    registrationId: id.registrationId,
    identityKey: id.identity.pubKey,
    signedPreKey: { keyId: id.signedPreKey.keyId, publicKey: id.signedPreKey.keyPair.pubKey, signature: id.signedPreKey.signature },
    preKey: { keyId: id.preKey.keyId, publicKey: id.preKey.keyPair.pubKey },
  }
}

export function identityJson(id) {
  return {
    identity: { pub: b64(id.identity.pubKey), priv: b64(id.identity.privKey) },
    registrationId: id.registrationId,
    signedPreKey: { keyId: id.signedPreKey.keyId, pub: b64(id.signedPreKey.keyPair.pubKey), priv: b64(id.signedPreKey.keyPair.privKey), sig: b64(id.signedPreKey.signature) },
    preKey: { keyId: id.preKey.keyId, pub: b64(id.preKey.keyPair.pubKey), priv: b64(id.preKey.keyPair.privKey) },
  }
}
