// Vectors for the message pipeline (M2c), produced by baileys@7.0.0-rc14:
// decodeMessageNode, buildAckStanza, poll/event decryption, extractGroupMetadata,
// processMessage events, cleanMessage, protobufjs JSON of stored protos.
// Usage: (cd tests/interop && node gen_messages.mjs > messages_vectors.json)
import crypto from 'node:crypto'
import { b64 } from './common.mjs'

const Utils = await import('baileys/lib/Utils/index.js')
const { proto } = await import('baileys/WAProto/index.js')
const { extractGroupMetadata } = await import('baileys/lib/Socket/groups.js')
const processMessage = (await import('baileys/lib/Utils/process-message.js')).default

const meId = '15550001111:7@s.whatsapp.net'
const meLid = '99990001111:7@lid'
const out = { decode: [], ack: [], poll: [], event: [], group: null, process: [], clean: [], appStateKeyJson: null,
  contentType: [] }

// ---------------------------------------------------------------- decode
const stanzas = [
  { tag: 'message', attrs: { id: 'A1', from: '15551234567@s.whatsapp.net', t: '1700000000', type: 'text', notify: 'Peer' } },
  { tag: 'message', attrs: { id: 'A2', from: '15550001111:3@s.whatsapp.net', recipient: '15551234567@s.whatsapp.net', t: '1700000001' } },
  { tag: 'message', attrs: { id: 'A3', from: '120363000000000000@g.us', participant: '15551234567:2@s.whatsapp.net', participant_lid: '88880002222:2@lid', t: '1700000002', addressing_mode: 'pn' } },
  { tag: 'message', attrs: { id: 'A4', from: '120363000000000000@g.us', participant: '99990001111@lid', participant_pn: '15550001111@s.whatsapp.net', t: '1700000003', addressing_mode: 'lid' } },
  { tag: 'message', attrs: { id: 'A5', from: 'status@broadcast', participant: '15551234567@s.whatsapp.net', t: '1700000004' } },
  { tag: 'message', attrs: { id: 'A6', from: '1234567890@broadcast', participant: '15550001111@s.whatsapp.net', t: '1700000005' } },
  { tag: 'message', attrs: { id: 'A7', from: '120363111111111111@newsletter', server_id: '321', t: '1700000006' } },
  { tag: 'message', attrs: { id: 'A8', from: '88880002222@lid', sender_pn: '15551234567@s.whatsapp.net', t: '1700000007', peer_recipient_username: 'bob' } },
  { tag: 'message', attrs: { id: 'A9', from: '15550001111@s.whatsapp.net', t: '1700000008', category: 'peer' } },
  { tag: 'message', attrs: { id: 'E1', from: '15551234567@s.whatsapp.net', recipient: '15559999999@s.whatsapp.net', t: '1' } },
  { tag: 'message', attrs: { id: 'E2', from: '120363000000000000@g.us', t: '1' } },
  { tag: 'message', attrs: { id: 'E3', from: 'server@call', t: '1' } },
]
for (const stanza of stanzas) {
  try {
    const { fullMessage, author, sender } = Utils.decodeMessageNode(stanza, meId, meLid)
    out.decode.push({ stanza, result: JSON.parse(JSON.stringify({ fullMessage, author, sender })) })
  } catch (e) {
    out.decode.push({ stanza, error: e.message })
  }
}

// ---------------------------------------------------------------- ack
const ackNodes = [
  [{ tag: 'message', attrs: { id: 'M1', from: '15551234567@s.whatsapp.net', type: 'text', participant: '', recipient: 'x@s.whatsapp.net' } }, undefined],
  [{ tag: 'message', attrs: { id: 'M2', from: '120363000000000000@g.us', participant: '15551234567@s.whatsapp.net' } }, 487],
  [{ tag: 'receipt', attrs: { id: 'R1', from: '15551234567@s.whatsapp.net', type: 'read' } }, undefined],
  [{ tag: 'notification', attrs: { id: 'N1', from: '@s.whatsapp.net', type: 'encrypt' } }, undefined],
  [{ tag: 'call', attrs: { id: 'C1', from: '15551234567@s.whatsapp.net' } }, 500],
]
for (const [node, code] of ackNodes) out.ack.push({ node, code: code ?? 0, result: Utils.buildAckStanza(node, code, meId) })

// ---------------------------------------------------------------- poll / event (encrypt like WA, check with Baileys)
function encryptAddOn(msgId, creatorJid, actorJid, label, encKey, plain) {
  const sign = Buffer.concat([Buffer.from(msgId), Buffer.from(creatorJid), Buffer.from(actorJid), Buffer.from(label), Buffer.from([1])])
  const key0 = Utils.hmacSign(encKey, new Uint8Array(32), 'sha256')
  const decKey = Utils.hmacSign(sign, key0, 'sha256')
  const iv = crypto.randomBytes(12)
  const aad = Buffer.from(`${msgId}\u0000${actorJid}`)
  return { encPayload: Utils.aesEncryptGCM(plain, decKey, iv, aad), encIv: iv }
}
for (let i = 0; i < 3; i++) {
  const pollEncKey = crypto.randomBytes(32)
  const ctx = { pollCreatorJid: '15550001111@s.whatsapp.net', pollMsgId: `POLL${i}`, pollEncKey, voterJid: `1555123456${i}@s.whatsapp.net` }
  const vote = proto.Message.PollVoteMessage.encode({ selectedOptions: [crypto.createHash('sha256').update(`opt${i}`).digest()] }).finish()
  const enc = encryptAddOn(ctx.pollMsgId, ctx.pollCreatorJid, ctx.voterJid, 'Poll Vote', pollEncKey, vote)
  const dec = Utils.decryptPollVote(enc, ctx)
  out.poll.push({ ...ctx, pollEncKey: b64(pollEncKey), encPayload: b64(enc.encPayload), encIv: b64(enc.encIv),
    selectedOptions: dec.selectedOptions.map(b64) })

  const eventEncKey = crypto.randomBytes(32)
  const ectx = { eventCreatorJid: '15550001111@s.whatsapp.net', eventMsgId: `EVT${i}`, eventEncKey, responderJid: `1555123456${i}@s.whatsapp.net` }
  const resp = proto.Message.EventResponseMessage.encode({ response: 1 + (i % 3), timestampMs: 1700000000000 + i }).finish()
  const eenc = encryptAddOn(ectx.eventMsgId, ectx.eventCreatorJid, ectx.responderJid, 'Event Response', eventEncKey, resp)
  const edec = Utils.decryptEventResponse(eenc, ectx)
  out.event.push({ ...ectx, eventEncKey: b64(eventEncKey), encPayload: b64(eenc.encPayload), encIv: b64(eenc.encIv),
    response: edec.response, timestampMs: Number(edec.timestampMs) })
}

// ---------------------------------------------------------------- group metadata
const groupNode = { tag: 'iq', attrs: {}, content: [{ tag: 'group', attrs: {
  id: '120363000000000000', subject: 'Test group', s_o: '15551234567@s.whatsapp.net', s_t: '1700000000', creation: '1690000000',
  creator: '15551234567@s.whatsapp.net', creator_country_code: '1', addressing_mode: 'lid', size: '3' }, content: [
  { tag: 'description', attrs: { id: 'D1', participant: '15551234567:3@s.whatsapp.net', t: '1700000100' }, content: [{ tag: 'body', attrs: {}, content: Buffer.from('hello desc') }] },
  { tag: 'participant', attrs: { jid: '88880002222@lid', phone_number: '15551234567@s.whatsapp.net', type: 'superadmin' } },
  { tag: 'participant', attrs: { jid: '15550001111@s.whatsapp.net', lid: '99990001111@lid', username: 'me' } },
  { tag: 'participant', attrs: { jid: '15550003333@s.whatsapp.net', type: 'admin' } },
  { tag: 'announcement', attrs: {} }, { tag: 'membership_approval_mode', attrs: {} },
  { tag: 'member_add_mode', attrs: {}, content: Buffer.from('all_member_add') },
  { tag: 'ephemeral', attrs: { expiration: '86400' } },
] }] }
const md = extractGroupMetadata(groupNode)
out.group = { node: groupNode, metadata: JSON.parse(JSON.stringify(md)), participantsJson: md.participants.map(p => JSON.stringify(p)) }

// ---------------------------------------------------------------- processMessage events
const creds = { me: { id: meId, lid: meLid, name: 'Me' }, accountSettings: { unarchiveChats: false } }
async function runProcess(message) {
  const events = []
  const ev = { emit: (name, data) => { events.push({ name, data: JSON.parse(JSON.stringify(data, Utils.BufferJSON.replacer)) }) } }
  await processMessage(message, { shouldProcessHistoryMsg: false, ev, creds, keyStore: null, logger: undefined,
    options: {}, signalRepository: null, getMessage: async () => undefined })
  return events
}
const peer = '15551234567@s.whatsapp.net'
const processCases = [
  { key: { remoteJid: peer, fromMe: false, id: 'P1' }, messageTimestamp: 1700000000, message: { conversation: 'hello' } },
  { key: { remoteJid: peer, fromMe: false, id: 'P2' }, messageTimestamp: 1700000001,
    message: { reactionMessage: { key: { remoteJid: peer, fromMe: true, id: 'P1' }, text: '👍', senderTimestampMs: 1700000001000 } } },
  { key: { remoteJid: peer, fromMe: false, id: 'P3' }, messageTimestamp: 1700000002,
    message: { protocolMessage: { type: 0, key: { remoteJid: peer, fromMe: false, id: 'P1' } } } },
  { key: { remoteJid: peer, fromMe: false, id: 'P4' }, messageTimestamp: 1700000003,
    message: { protocolMessage: { type: 14, key: { remoteJid: peer, fromMe: false, id: 'P1' }, editedMessage: { conversation: 'edited' }, timestampMs: 1700000003500 } } },
  { key: { remoteJid: peer, fromMe: false, id: 'P5' }, messageTimestamp: 1700000004,
    message: { protocolMessage: { type: 3, ephemeralExpiration: 604800 } } },
  { key: { remoteJid: '120363000000000000@g.us', fromMe: false, id: 'P6', participant: '88880002222@lid', participantAlt: peer },
    messageTimestamp: 1700000005, messageStubType: 27, messageStubParameters: [JSON.stringify({ id: '99990001111@lid', phoneNumber: '15550001111@s.whatsapp.net', admin: null })] },
  { key: { remoteJid: '120363000000000000@g.us', fromMe: false, id: 'P7', participant: '88880002222@lid' },
    messageTimestamp: 1700000006, messageStubType: 21, messageStubParameters: ['New subject'] },
  { key: { remoteJid: '120363000000000000@g.us', fromMe: false, id: 'P8', participant: '88880002222@lid' },
    messageTimestamp: 1700000007, messageStubType: 25, messageStubParameters: ['on'] },
  { key: { remoteJid: peer, fromMe: true, id: 'P9' }, messageTimestamp: 1700000008,
    message: { protocolMessage: { type: 5, historySyncNotification: { syncType: 1 } } } },
  { key: { remoteJid: peer, fromMe: false, id: 'P10' }, messageTimestamp: 1700000009,
    message: { protocolMessage: { type: 6, appStateSyncKeyShare: { keys: [] } } } },
]
for (const m of processCases) {
  const msg = { ...m, message: m.message ? proto.Message.fromObject(m.message) : undefined }
  out.process.push({ input: JSON.parse(JSON.stringify(m)), events: await runProcess(msg) })
}

// ---------------------------------------------------------------- cleanMessage
const cleanCases = [
  { key: { remoteJid: '15551234567:4@s.whatsapp.net', fromMe: false, id: 'C1', participant: undefined },
    message: { reactionMessage: { key: { remoteJid: '15550001111@s.whatsapp.net', fromMe: false, id: 'X' }, text: '❤' } } },
  { key: { remoteJid: '120363000000000000@g.us', fromMe: false, id: 'C2', participant: '88880002222:5@lid' },
    message: { reactionMessage: { key: { remoteJid: '120363000000000000@g.us', fromMe: true, id: 'X', participant: '15551234567@s.whatsapp.net' }, text: '❤' } } },
  { key: { remoteJid: '15551234567@hosted', fromMe: false, id: 'C3', participant: '88880002222:99@hosted.lid' }, message: { conversation: 'x' } },
]
for (const c of cleanCases) {
  const msg = { key: { ...c.key }, message: proto.Message.fromObject(c.message) }
  Utils.cleanMessage(msg, meId, meLid)
  out.clean.push({ input: c, key: msg.key, innerKey: msg.message.reactionMessage ? msg.message.reactionMessage.key.toJSON() : null })
}

// ---------------------------------------------------------------- stored proto JSON (useMultiFileAuthState)
const keyData = proto.Message.AppStateSyncKeyData.decode(proto.Message.AppStateSyncKeyData.encode({
  keyData: crypto.randomBytes(32), fingerprint: { rawId: 12345, currentIndex: 2, deviceIndexes: [0, 3] }, timestamp: 1700000000123 }).finish())
out.appStateKeyJson = { bytes: b64(proto.Message.AppStateSyncKeyData.encode(keyData).finish()),
  json: JSON.stringify(keyData, Utils.BufferJSON.replacer) }

// ---------------------------------------------------------------- content type
for (const m of [{ conversation: 'a' }, { imageMessage: { caption: 'x' } },
  { senderKeyDistributionMessage: { groupId: 'g' }, extendedTextMessage: { text: 'y' } },
  { ephemeralMessage: { message: { viewOnceMessage: { message: { videoMessage: {} } } } } },
  { messageContextInfo: {}, reactionMessage: { text: 'z' } }]) {
  const msg = proto.Message.decode(proto.Message.encode(proto.Message.fromObject(m)).finish())
  out.contentType.push({ bytes: b64(proto.Message.encode(msg).finish()), type: Utils.getContentType(Utils.normalizeMessageContent(msg)) ?? '' })
}

// ---------------------------------------------------------------- M2d: content generation
const scrub = m => {
  const msg = proto.Message.decode(proto.Message.encode(m).finish())
  if (msg.messageContextInfo) { msg.messageContextInfo.messageSecret = undefined }
  if (msg.pinInChatMessage) msg.pinInChatMessage.senderTimestampMs = undefined
  if (msg.protocolMessage) {
    msg.protocolMessage.timestampMs = undefined
    if (msg.protocolMessage.limitSharing) msg.protocolMessage.limitSharing.limitSharingSettingTimestamp = undefined
  }
  return b64(proto.Message.encode(msg).finish())
}
const secret = Buffer.alloc(32, 7)
const target = { remoteJid: peer, fromMe: false, id: 'TARGET1' }
const contentCases = {
  text: { text: 'hello world' },
  textMentions: { text: 'hi @1555', mentions: ['15551234567@s.whatsapp.net'] },
  contact: { contacts: { contacts: [{ displayName: 'Bob', vcard: 'BEGIN:VCARD\nEND:VCARD' }] } },
  contacts: { contacts: { displayName: '2 contacts', contacts: [{ displayName: 'A', vcard: 'a' }, { displayName: 'B', vcard: 'b' }] } },
  location: { location: { degreesLatitude: 55.75, degreesLongitude: 37.61, name: 'Moscow' } },
  react: { react: { key: target, text: '👍', senderTimestampMs: 1700000000000 } },
  delete: { delete: target },
  disappearing: { disappearingMessagesInChat: 86400 },
  groupInvite: { groupInvite: { inviteCode: 'CODE', inviteExpiration: 1700001000, text: 'join', jid: '120363000000000000@g.us', subject: 'G' } },
  pin: { pin: target, type: 1, time: 604800 },
  buttonReply: { buttonReply: { displayText: 'Yes', id: 'y', index: 0 }, type: 'plain' },
  templateReply: { buttonReply: { displayText: 'No', id: 'n', index: 1 }, type: 'template' },
  pollMulti: { poll: { name: 'Q?', values: ['a', 'b', 'c'], selectableCount: 2, messageSecret: secret } },
  pollSingle: { poll: { name: 'One?', values: ['x', 'y'], selectableCount: 1, messageSecret: secret } },
  pollAnnounce: { poll: { name: 'Ann', values: ['x', 'y'], toAnnouncementGroup: true, messageSecret: secret } },
  event: { event: { name: 'Party', description: 'fun', startDate: new Date(1700000000000), endDate: new Date(1700003600000), messageSecret: secret, extraGuestsAllowed: true } },
  viewOnceText: { text: 'secret', viewOnce: true },
  editText: { text: 'fixed', edit: target },
  sharePhone: { sharePhoneNumber: true },
  requestPhone: { requestPhoneNumber: true },
  limitSharing: { limitSharing: true },
  album: { album: { expectedImageCount: 2, expectedVideoCount: 1 } },
}
out.content = {}
for (const [name, c] of Object.entries(contentCases)) {
  const m = await Utils.generateWAMessageContent(c, {})
  out.content[name] = { bytes: scrub(m), hasSecret: !!m.messageContextInfo?.messageSecret?.length,
    messageType: null }
}
// forward + quoted + ephemeral (generateWAMessageFromContent)
const fwdSource = { key: { remoteJid: peer, fromMe: false, id: 'F1' }, message: proto.Message.fromObject({ conversation: 'fwd me' }) }
out.content.forward = { bytes: scrub(Utils.generateForwardMessageContent(fwdSource, false)) }
const fwdSource2 = { key: { remoteJid: peer, fromMe: true, id: 'F2' },
  message: proto.Message.fromObject({ extendedTextMessage: { text: 'x', contextInfo: { forwardingScore: 3, isForwarded: true } } }) }
out.content.forwardMine = { bytes: scrub(Utils.generateForwardMessageContent(fwdSource2, false)) }
const quoted = { key: { remoteJid: '120363000000000000@g.us', fromMe: false, id: 'Q1', participant: '88880002222@lid' },
  message: proto.Message.fromObject({ extendedTextMessage: { text: 'original', contextInfo: { stanzaId: 'zzz' } } }) }
const fromContent = Utils.generateWAMessageFromContent(peer,
  proto.Message.fromObject({ extendedTextMessage: { text: 'reply' } }),
  { quoted, userJid: meId, ephemeralExpiration: 604800, messageId: 'MID1', timestamp: new Date(1700000000000) })
out.fromContent = { bytes: b64(proto.WebMessageInfo.encode(fromContent).finish()) }

// message types
out.messageTypes = []
for (const m of [{ conversation: 'a' }, { reactionMessage: { text: 'x' } }, { pollCreationMessageV3: { name: 'p' } },
  { eventMessage: { name: 'e' } }, { imageMessage: {} }, { videoMessage: { gifPlayback: true } }, { audioMessage: { ptt: true } },
  { contactMessage: {} }, { groupInviteMessage: {} }, { ephemeralMessage: { message: { documentMessage: {} } } }]) {
  const msg = proto.Message.fromObject(m)
  const n = Utils.normalizeMessageContent(msg)
  let type = 'text'
  if (n.reactionMessage) type = 'reaction'
  else if (n.pollCreationMessageV3) type = 'poll'
  else if (n.eventMessage) type = 'event'
  else if (n.imageMessage || n.videoMessage || n.audioMessage || n.contactMessage || n.groupInviteMessage || n.documentMessage) type = 'media'
  out.messageTypes.push({ bytes: b64(proto.Message.encode(msg).finish()), type })
}

// participant hash + reporting token
out.participantHash = []
for (const list of [['a@s.whatsapp.net'], ['15551234567:1@s.whatsapp.net', '15550001111@s.whatsapp.net', '88880002222:3@lid']]) {
  out.participantHash.push({ list, hash: Utils.generateParticipantHashV2([...list]) })
}
const { getMessageReportingToken } = await import('baileys/lib/Utils/reporting-utils.js')
out.reporting = []
for (const [i, m] of [{ extendedTextMessage: { text: 'hello', contextInfo: { mentionedJid: ['a@s.whatsapp.net'] } } },
  { conversation: 'plain text' },
  { pollCreationMessage: { name: 'Q', options: [{ optionName: 'a' }], selectableOptionsCount: 1 } },
  { locationMessage: { degreesLatitude: 1.5, degreesLongitude: 2.5, name: 'x' } }].entries()) {
  const msg = proto.Message.fromObject({ ...m, messageContextInfo: { messageSecret: Buffer.alloc(32, i + 1) } })
  const bytes = Buffer.concat([proto.Message.encode(msg).finish(), Buffer.alloc(i % 2 ? 3 : 0, 3)])
  const key = { id: `REP${i}`, fromMe: true, remoteJid: peer }
  const node = await getMessageReportingToken(bytes, msg, key)
  out.reporting.push({ bytes: b64(bytes), id: key.id, remoteJid: peer, token: node ? b64(node.content[0].content) : null })
}

// ---------------------------------------------------------------- M3: media
const { readFile, unlink } = await import('node:fs/promises')
out.media = { keys: [], encrypted: [], uploadToken: [], retryRequest: null, retryData: null }
const mediaKeySeed = crypto.createHash('sha256').update('media-key').digest()
for (const type of ['image', 'video', 'audio', 'document', 'sticker', 'ptt', 'gif', 'ptv', 'thumbnail-link', 'md-msg-hist', 'md-app-state', 'product-catalog-image']) {
  const k = await Utils.getMediaKeys(mediaKeySeed, type)
  out.media.keys.push({ type, mediaKey: b64(mediaKeySeed), iv: b64(k.iv), cipherKey: b64(k.cipherKey), macKey: b64(k.macKey) })
}
// deterministic plaintexts, encrypted by Baileys' own encryptedStream
const plainOf = (n, seed) => {
  const chunks = []
  for (let i = 0; chunks.length * 32 < n; i++) chunks.push(crypto.createHash('sha256').update(`${seed}-${i}`).digest())
  return Buffer.concat(chunks).subarray(0, n)
}
for (const [type, n] of [['image', 1], ['video', 16], ['audio', 1000], ['document', 70001], ['sticker', 0]]) {
  const plain = plainOf(n, type)
  const r = await Utils.encryptedStream(plain, type)
  const enc = await readFile(r.encFilePath)
  await unlink(r.encFilePath)
  out.media.encrypted.push({ type, length: n, seed: type, mediaKey: b64(r.mediaKey), encrypted: b64(enc),
    fileSha256: b64(r.fileSha256), fileEncSha256: b64(r.fileEncSha256), mac: b64(r.mac), fileLength: r.fileLength })
}
for (const t of ['a+b/c==', 'AAAA', '+/+/+/8=']) out.media.uploadToken.push({ b64: t, token: Utils.encodeBase64EncodedStringForUpload(t) })
const retryKey = { remoteJid: peer, fromMe: true, id: 'MEDIA1', participant: undefined }
const reqNode = Utils.encryptMediaRetryRequest(retryKey, mediaKeySeed, meId)
out.media.retryRequest = { mediaKey: b64(mediaKeySeed), id: 'MEDIA1', node: JSON.parse(JSON.stringify(reqNode)) }
{
  const retryK = Utils.hkdf(mediaKeySeed, 32, { info: 'WhatsApp Media Retry Notification' })
  const iv = crypto.randomBytes(12)
  const notif = proto.MediaRetryNotification.encode({ stanzaId: 'MEDIA1', directPath: '/v/t62.7118-24/new-path', result: 1 }).finish()
  const ciphertext = Utils.aesEncryptGCM(notif, retryK, iv, Buffer.from('MEDIA1'))
  const back = Utils.decryptMediaRetryData({ ciphertext, iv }, mediaKeySeed, 'MEDIA1')  // Baileys agrees
  out.media.retryData = { mediaKey: b64(mediaKeySeed), id: 'MEDIA1', ciphertext: b64(ciphertext), iv: b64(iv),
    directPath: back.directPath, result: back.result }
}

console.log(JSON.stringify(out, null, 1))
