// Vectors for app-state sync and history (M4), produced by baileys@7.0.0-rc14
// (+ whatsapp-rust-bridge for LTHash / key expansion).
// Usage: (cd tests/interop && node gen_appstate.mjs > appstate_vectors.json)
import crypto from 'node:crypto'
import zlib from 'node:zlib'
import { b64 } from './common.mjs'

const { expandAppStateKeys } = await import('whatsapp-rust-bridge')
const { LT_HASH_ANTI_TAMPERING: LT } = await import('baileys/lib/Utils/lt-hash.js')
const CU = await import('baileys/lib/Utils/chat-utils.js')
const { processHistoryMessage } = await import('baileys/lib/Utils/history.js')
const { proto } = await import('baileys/WAProto/index.js')
const { BufferJSON } = await import('baileys/lib/Utils/generics.js')

const out = { ltHash: [], keys: [], mods: [], collections: {}, snapshot: null, syncActions: [], history: null }
const rnd = n => crypto.randomBytes(n)
const J = x => JSON.parse(JSON.stringify(x, BufferJSON.replacer))

// ---- LTHash
for (let i = 0; i < 5; i++) {
  const base = i === 0 ? Buffer.alloc(128) : rnd(128)
  const sub = Array.from({ length: i % 3 }, () => rnd(32)), add = Array.from({ length: (i + 1) % 4 }, () => rnd(32))
  out.ltHash.push({ base: b64(base), sub: sub.map(b64), add: add.map(b64), result: b64(LT.subtractThenAdd(base, sub, add)) })
}
// ---- mutation keys
for (let i = 0; i < 3; i++) {
  const kd = rnd(32), k = expandAppStateKeys(kd)
  out.keys.push({ keyData: b64(kd), indexKey: b64(k.indexKey), valueEncryptionKey: b64(k.valueEncryptionKey),
    valueMacKey: b64(k.valueMacKey), snapshotMacKey: b64(k.snapshotMacKey), patchMacKey: b64(k.patchMacKey) })
}

// ---- chat modifications -> patches
const jid = '15551234567@s.whatsapp.net', group = '120363000000000000@g.us'
const last = [{ key: { remoteJid: jid, fromMe: false, id: 'L2' }, messageTimestamp: 1700000200 },
  { key: { remoteJid: jid, fromMe: true, id: 'L1' }, messageTimestamp: 1700000100 }]
const mods = {
  mute: [{ mute: 1700086400000 }, jid], unmute: [{ mute: null }, jid],
  archive: [{ archive: true, lastMessages: last }, jid], markRead: [{ markRead: false, lastMessages: last }, jid],
  deleteForMe: [{ deleteForMe: { key: { remoteJid: jid, fromMe: true, id: 'D1' }, timestamp: 1700000300, deleteMedia: true } }, jid],
  clear: [{ clear: true, lastMessages: last }, jid], pin: [{ pin: true }, jid],
  contact: [{ contact: { fullName: 'Bob Smith', firstName: 'Bob', lidJid: '88880002222@lid' } }, jid],
  removeContact: [{ contact: null }, jid],
  disableLinkPreviews: [{ disableLinkPreviews: { isPreviewsDisabled: true } }, ''],
  star: [{ star: { messages: [{ id: 'S1', fromMe: true }], star: true } }, jid],
  delete: [{ delete: true, lastMessages: last }, jid], pushName: [{ pushNameSetting: 'My Name' }, ''],
  quickReply: [{ quickReply: { timestamp: '1700000000', shortcut: 'hi', message: 'Hello!' } }, ''],
  addLabel: [{ addLabel: { id: '5', name: 'VIP', color: 3, deleted: false } }, jid],
  addChatLabel: [{ addChatLabel: { labelId: '5' } }, group], removeChatLabel: [{ removeChatLabel: { labelId: '5' } }, group],
  addMessageLabel: [{ addMessageLabel: { messageId: 'M9', labelId: '5' } }, jid],
}
const patchCreates = {}
for (const [name, [mod, j]] of Object.entries(mods)) {
  const p = CU.chatModificationToAppPatch(structuredClone(mod), j)
  patchCreates[name] = p
  const action = proto.SyncActionValue.fromObject(p.syncAction)
  action.timestamp = undefined  // Date.now()
  out.mods.push({ name, index: p.index, type: p.type, apiVersion: p.apiVersion, operation: p.operation,
    syncAction: b64(proto.SyncActionValue.encode(action).finish()) })
}

// ---- encode every patch in order, per collection, then check C++ decodes them
const keyData = rnd(32), keyId = b64(rnd(6))
const getKey = async id => (id === keyId ? { keyData, fingerprint: { rawId: 1 }, timestamp: 1 } : undefined)
out.appStateKey = { keyId, keyData: b64(keyData) }
const states = {}
for (const name of Object.keys(mods)) {
  const create = patchCreates[name]
  const type = create.type
  const coll = (out.collections[type] ||= { initial: J(CU.newLTHashState()), patches: [] })
  const state = states[type] || CU.newLTHashState()
  const { patch, state: next } = await CU.encodeSyncdPatch(create, keyId, state, getKey)
  states[type] = next
  const withVersion = { ...patch, version: { version: next.version } }
  coll.patches.push({ name, bytes: b64(proto.SyncdPatch.encode(withVersion).finish()) })
  coll.final = { version: next.version, hash: b64(next.hash),
    indexValueMap: Object.fromEntries(Object.entries(next.indexValueMap).map(([k, v]) => [k, b64(v.valueMac)])) }
}
// Baileys decodes them too (sanity) and its mutations become expected sync actions
const me = { id: '15550001111:7@s.whatsapp.net', name: 'Old Name' }
for (const [type, coll] of Object.entries(out.collections)) {
  const patches = coll.patches.map(p => proto.SyncdPatch.decode(Buffer.from(p.bytes, 'base64')))
  const { state, mutationMap } = await CU.decodePatches(type, patches, CU.newLTHashState(), getKey, {}, undefined, undefined, true)
  if (b64(state.hash) !== coll.final.hash) throw new Error('JS self-check failed for ' + type)
  // what a receiver ends up with (encodeSyncdPatch keeps REMOVEd entries in its own map)
  coll.final.indexValueMap = Object.fromEntries(Object.entries(state.indexValueMap).map(([k, v]) => [k, b64(v.valueMac)]))
  coll.mutationIndexes = Object.keys(mutationMap)
  for (const m of Object.values(mutationMap)) {
    for (const initial of [false, true]) {
      const events = []
      const ev = { emit: (name, data) => events.push({ name, data: J(data) }) }
      CU.processSyncAction(m, ev, me, initial ? { accountSettings: { unarchiveChats: false } } : undefined)
      out.syncActions.push({ index: m.index, initial, events: events.map(e => {
        if (Array.isArray(e.data)) e.data.forEach(d => delete d.conditional)
        return e
      }) })
    }
  }
}

// ---- snapshot of regular_low (all its records, as SETs), mac by hand
{
  const type = 'regular_low'
  const records = []
  for (const p of out.collections[type].patches) {
    const patch = proto.SyncdPatch.decode(Buffer.from(p.bytes, 'base64'))
    for (const m of patch.mutations) if (m.operation === 0) records.push(m.record)
  }
  const version = 42
  const snap = { version: { version }, records, keyId: { id: Buffer.from(keyId, 'base64') } }
  const { state } = await CU.decodeSyncdSnapshot(type, snap, getKey, undefined, false)
  const keys = expandAppStateKeys(keyData)
  const ver = Buffer.alloc(8); ver.writeUint32BE(version, 4)
  snap.mac = crypto.createHmac('sha256', keys.snapshotMacKey).update(Buffer.concat([state.hash, ver, Buffer.from(type)])).digest()
  const bytes = proto.SyncdSnapshot.encode(snap).finish()
  const check = await CU.decodeSyncdSnapshot(type, proto.SyncdSnapshot.decode(bytes), getKey, undefined, true)
  out.snapshot = { name: type, bytes: b64(bytes), hash: b64(check.state.hash), version,
    mutationIndexes: Object.keys(check.mutationMap) }
}

// ---- history sync
{
  const lidChat = '99990003333@lid'
  const hs = proto.HistorySync.fromObject({
    syncType: proto.HistorySync.HistorySyncType.INITIAL_BOOTSTRAP, progress: 50, chunkOrder: 1,
    phoneNumberToLidMappings: [{ pnJid: '15550004444@s.whatsapp.net', lidJid: '99990004444@lid' }],
    conversations: [
      { id: jid, name: 'Bob', lidJid: '88880002222@lid', unreadCount: 2, messages: [
        { msgOrderId: 2, message: { key: { remoteJid: jid, fromMe: false, id: 'H2' }, messageTimestamp: 1700000200, message: { conversation: 'second' } } },
        { msgOrderId: 1, message: { key: { remoteJid: jid, fromMe: true, id: 'H1' }, messageTimestamp: 1700000100, message: { conversation: 'first' } } }] },
      { id: lidChat, displayName: 'Carol', messages: [
        { msgOrderId: 1, message: { key: { remoteJid: lidChat, fromMe: true, id: 'H3' }, messageTimestamp: 1700000300,
          userReceipt: [{ userJid: '15550003333@s.whatsapp.net', readTimestamp: 1700000301 }], message: { conversation: 'hey' } } },
        { msgOrderId: 0, message: { key: { remoteJid: lidChat, fromMe: false, id: 'H4' }, messageTimestamp: 1700000250,
          messageStubType: proto.WebMessageInfo.StubType.BIZ_PRIVACY_MODE_TO_BSP, messageStubParameters: ['Carol Shop'] } }] },
      { id: group, name: 'The Group', messages: [] },
    ],
    pastParticipants: [{ groupJid: group, pastParticipants: [{ userJid: jid, leaveReason: 0, leaveTs: 1690000000 }] }],
  })
  const raw = proto.HistorySync.encode(hs).finish()
  const r = processHistoryMessage(proto.HistorySync.decode(raw))
  out.history = { compressed: b64(zlib.deflateSync(raw)), result: J(r) }
}

console.log(JSON.stringify(out, null, 1))
