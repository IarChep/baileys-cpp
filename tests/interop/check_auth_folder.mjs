// Loads an auth folder with Baileys' own useMultiFileAuthState and prints what
// it sees, so the C++ side can check its files are readable by Baileys.
// Usage: node check_auth_folder.mjs <folder>
const baileys = await import('baileys')
const dir = process.argv[2]
const { state } = await baileys.useMultiFileAuthState(dir)
const c = state.creds
const b64 = b => b ? Buffer.from(b).toString('base64') : null
const keys = await state.keys.get('pre-key', ['1'])
const lid = await state.keys.get('lid-mapping', ['15551234567'])
const devices = await state.keys.get('device-list', ['15551234567'])
const sessions = await state.keys.get('session', ['bob.1'])
const record = sessions['bob.1'] ? (await import('libsignal')).default.SessionRecord.deserialize(sessions['bob.1']) : null
console.log(JSON.stringify({
  me: c.me, registered: c.registered, platform: c.platform, nextPreKeyId: c.nextPreKeyId,
  noisePub: b64(c.noiseKey.public), identityPub: b64(c.signedIdentityKey.public),
  signedPreKeySig: b64(c.signedPreKey.signature), routingInfo: b64(c.routingInfo),
  accountDetails: c.account ? b64(baileys.proto.ADVSignedDeviceIdentity.fromObject(c.account).details) : null,
  signalIdentity: c.signalIdentities?.[0] ? { name: c.signalIdentities[0].identifier.name, key: b64(c.signalIdentities[0].identifierKey) } : null,
  preKey1Pub: b64(keys['1']?.public), lid: lid['15551234567'] ?? null, devices: devices['15551234567'] ?? null,
  sessionOpen: record ? record.haveOpenSession() : null,
}))
