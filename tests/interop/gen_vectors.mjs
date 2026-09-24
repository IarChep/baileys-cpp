// Regenerates vectors.json from the reference JS implementations Baileys uses:
//   libsignal@6.0.0 (sessions, curve) and baileys@7.0.0-rc14 (group cipher).
// Usage: (cd tests/interop && npm ci && node gen_vectors.mjs > vectors.json)
import crypto from 'node:crypto'
import { libsignal, curveJs, Group, b64, makeIdentity, makeStore, bundleOf, identityJson } from './common.mjs'

const out = { generator: 'libsignal@6.0.0 + baileys@7.0.0-rc14', curve: [], nodeKeys: [] }

// --- curve: deterministic XEdDSA + X25519 (curve25519-js keys from fixed seeds)
for (let i = 0; i < 8; i++) {
  const seed = crypto.createHash('sha256').update(`seed-${i}`).digest()
  const kp = curveJs.generateKeyPair(seed)
  const peer = curveJs.generateKeyPair(crypto.createHash('sha256').update(`peer-${i}`).digest())
  const priv = Buffer.from(kp.private)
  const msg = crypto.createHash('sha512').update(`msg-${i}`).digest().subarray(0, i * 9)
  out.curve.push({
    seed: b64(seed), priv: b64(priv), pub: b64(kp.public),
    msg: b64(msg), sig: b64(libsignal.curve.calculateSignature(priv, msg)),
    peerPub: b64(peer.public),
    shared: b64(libsignal.curve.calculateAgreement(Buffer.concat([Buffer.from([5]), Buffer.from(peer.public)]), priv)),
  })
}
// --- keys as Baileys actually creates them (node x25519: private NOT clamped)
for (let i = 0; i < 4; i++) {
  const kp = libsignal.curve.generateKeyPair()
  const msg = crypto.randomBytes(40)
  out.nodeKeys.push({ priv: b64(kp.privKey), pub: b64(kp.pubKey), msg: b64(msg), sig: b64(libsignal.curve.calculateSignature(kp.privKey, msg)) })
}

// --- 1:1 session: Alice (JS) -> Bob
const alice = makeIdentity(), bob = makeIdentity()
const aliceStore = makeStore(alice), bobStore = makeStore(bob)
const bobAddr = new libsignal.ProtocolAddress('bob', 1), aliceAddr = new libsignal.ProtocolAddress('alice', 7)
await new libsignal.SessionBuilder(aliceStore, bobAddr).initOutgoing(bundleOf(bob))
const aliceCipher = new libsignal.SessionCipher(aliceStore, bobAddr)
const bobCipher = new libsignal.SessionCipher(bobStore, aliceAddr)

const first = []
for (let i = 0; i < 4; i++) {
  const pt = Buffer.from(`hello bob #${i} `.repeat(i + 1))
  const ct = await aliceCipher.encrypt(pt)
  first.push({ type: ct.type, body: b64(ct.body), plaintext: b64(pt) })
}
for (const m of first) {  // JS Bob consumes them too, then replies
  const pt = await bobCipher.decryptPreKeyWhisperMessage(Buffer.from(m.body, 'base64'))
  if (b64(pt) !== m.plaintext) throw new Error('JS self-check failed')
}
const reply = await bobCipher.encrypt(Buffer.from('hi alice'))
await aliceCipher.decryptWhisperMessage(reply.body)
const bobRecordSnapshot = bobStore.sessions.get(aliceAddr.toString())
const later = []
for (let i = 0; i < 3; i++) {
  const pt = Buffer.from(`after the ratchet step ${i}`)
  const ct = await aliceCipher.encrypt(pt)
  later.push({ type: ct.type, body: b64(ct.body), plaintext: b64(pt) })
}
out.session = {
  alice: identityJson(alice), bob: identityJson(bob),
  aliceAddress: aliceAddr.toString(), bobAddress: bobAddr.toString(),
  first, reply: { type: reply.type, body: b64(reply.body) },
  bobRecordSnapshot, later,
}

// --- group (sender keys)
const senderName = new Group.SenderKeyName('120363000000000000@g.us', new libsignal.ProtocolAddress('alice', 7))
const skdm = await new Group.GroupSessionBuilder(aliceStore).create(senderName)
const gcipher = new Group.GroupCipher(aliceStore, senderName)
const gmsgs = []
for (let i = 0; i < 5; i++) {
  const pt = Buffer.from(`group message ${i}`)
  gmsgs.push({ ciphertext: b64(await gcipher.encrypt(pt)), plaintext: b64(pt) })
}
const senderRecordBefore = aliceStore.senderKeys.get(senderName.toString())
const nextPt = Buffer.from('deterministic next group message')
const nextCt = await gcipher.encrypt(nextPt)
out.group = {
  groupId: senderName.getGroupId(), sender: 'alice.7', skdm: b64(skdm.serialize()),
  messages: gmsgs, senderRecordBefore, next: { plaintext: b64(nextPt), ciphertext: b64(nextCt) },
  senderRecordAfter: aliceStore.senderKeys.get(senderName.toString()),
}
process.stdout.write(JSON.stringify(out, null, 1) + '\n')
