import { describe, expect, it } from 'vitest'
import { MSG_TYPES, TEXT_UDP_LIMIT, type EncPayload, type Envelope, type MsgPayload } from '../../shared/protocol'
import { decode, makeEnvelope } from './codec'
import { openEnvelope, profileEncryption, sealEnvelope, PeerCrypto } from './enc'
import { deriveSessionKey, generateIdentityKeys, keyFingerprint, seal } from './crypto'

const keysA = generateIdentityKeys()
const keysB = generateIdentityKeys()
const keyAB = deriveSessionKey(keysA, keysB.publicKey, 'node-a', 'node-b')
const keyOther = deriveSessionKey(generateIdentityKeys(), generateIdentityKeys().publicKey, 'x', 'y')

function inner(): Envelope<MsgPayload> {
  return makeEnvelope(MSG_TYPES.msg, 'node-a', { text: '你好', kind: 'text' } as MsgPayload)
}

describe('enc 信封', () => {
  it('外层复用内层头，密文不含明文片段', () => {
    const env = inner()
    const sealed = sealEnvelope(env, keyAB)
    expect(sealed.type).toBe(MSG_TYPES.enc)
    expect(sealed.id).toBe(env.id)
    expect(sealed.from).toBe(env.from)
    expect(sealed.ts).toBe(env.ts)
    expect(sealed.v).toBe(env.v)
    expect(JSON.stringify(sealed)).not.toContain('你好')
  })

  it('两端用各自的密钥材料解开同一信封', () => {
    const sealed = sealEnvelope(inner(), keyAB)
    const keyBA = deriveSessionKey(keysB, keysA.publicKey, 'node-b', 'node-a')
    const opened = openEnvelope(sealed, keyBA, TEXT_UDP_LIMIT)
    expect(opened.ok).toBe(true)
    if (opened.ok) {
      expect(opened.env.type).toBe(MSG_TYPES.msg)
      expect((opened.env.payload as Extract<MsgPayload, { kind: 'text' }>).text).toBe('你好')
    }
  })

  it('错密钥、改密文、改外层头都判失败', () => {
    const sealed = sealEnvelope(inner(), keyAB)
    expect(openEnvelope(sealed, keyOther, TEXT_UDP_LIMIT)).toEqual({ ok: false, reason: 'enc-auth' })

    const touchedCt: Envelope<EncPayload> = {
      ...sealed,
      payload: { ...sealed.payload, ct: Buffer.from(Buffer.from(sealed.payload.ct, 'base64').map((b) => b ^ 1)).toString('base64') }
    }
    expect(openEnvelope(touchedCt, keyAB, TEXT_UDP_LIMIT).ok).toBe(false)

    const touchedHeader: Envelope<EncPayload> = { ...sealed, id: 'other-id' }
    expect(openEnvelope(touchedHeader, keyAB, TEXT_UDP_LIMIT)).toEqual({ ok: false, reason: 'enc-auth' })

    const borrowed = sealEnvelope(inner(), keyAB)
    const stolen: Envelope<EncPayload> = { ...sealed, payload: borrowed.payload }
    expect(openEnvelope(stolen, keyAB, TEXT_UDP_LIMIT)).toEqual({ ok: false, reason: 'enc-auth' })
  })

  it('内层伪装成别的来源或再次嵌套 enc 都被拒绝', () => {
    // AAD 已绑定外层头，能同时通过鉴权又对不上头，只能是实现走偏；此处直接构造该形态验证兜底闸
    const env = inner()
    const aad = `enc1|${env.from}|${env.id}|${env.ts}`
    const forged = seal(keyAB, Buffer.from(JSON.stringify({ ...env, from: 'node-evil' }), 'utf8'), aad)
    const outer: Envelope<EncPayload> = {
      v: env.v,
      type: MSG_TYPES.enc,
      id: env.id,
      from: env.from,
      ts: env.ts,
      payload: { nonce: forged.nonce.toString('base64'), ct: forged.ct.toString('base64') }
    }
    expect(openEnvelope(outer, keyAB, TEXT_UDP_LIMIT)).toEqual({ ok: false, reason: 'enc-mismatch' })

    const nested = sealEnvelope(sealEnvelope(env, keyAB) as unknown as Envelope, keyAB)
    expect(openEnvelope(nested, keyAB, TEXT_UDP_LIMIT)).toEqual({ ok: false, reason: 'enc-nested' })
  })

  it('内层超过文本上限时按 textLimit 拒绝', () => {
    const fat = makeEnvelope(MSG_TYPES.msg, 'node-a', {
      text: 'x'.repeat(TEXT_UDP_LIMIT + 1),
      kind: 'text'
    } as MsgPayload)
    const sealed = sealEnvelope(fat, keyAB)
    expect(openEnvelope(sealed, keyAB, TEXT_UDP_LIMIT)).toEqual({ ok: false, reason: 'enc-bad-inner' })
    expect(openEnvelope(sealed, keyAB, 64 * 1024).ok).toBe(true)
  })

  it('外壳进入通用解码通道：形状非法直接丢包', () => {
    const sealed = sealEnvelope(inner(), keyAB)
    expect(decode(Buffer.from(JSON.stringify(sealed)))).toMatchObject({ ok: true, known: true })

    const badNonce = { ...sealed, payload: { nonce: Buffer.alloc(11).toString('base64'), ct: sealed.payload.ct } }
    expect(decode(Buffer.from(JSON.stringify(badNonce)))).toMatchObject({ ok: false, reason: 'bad-payload:enc' })

    const badBase64 = { ...sealed, payload: { nonce: '!!!!', ct: sealed.payload.ct } }
    expect(decode(Buffer.from(JSON.stringify(badBase64)))).toMatchObject({ ok: false, reason: 'bad-payload:enc' })

    const shortCt = { ...sealed, payload: { nonce: sealed.payload.nonce, ct: Buffer.alloc(15).toString('base64') } }
    expect(decode(Buffer.from(JSON.stringify(shortCt)))).toMatchObject({ ok: false, reason: 'bad-payload:enc' })
  })
})

describe('PeerCrypto 会话密钥缓存', () => {
  it('同密钥命中缓存，对端换公钥后立即重算', () => {
    const crypto = new PeerCrypto('node-a', keysA)
    const first = crypto.keyFor('node-b', keysB.publicKey)
    expect(first).not.toBeNull()
    expect(crypto.keyFor('node-b', keysB.publicKey)?.equals(first!)).toBe(true)

    const rotated = generateIdentityKeys()
    const second = crypto.keyFor('node-b', rotated.publicKey)
    expect(second).not.toBeNull()
    expect(second!.equals(first!)).toBe(false)
  })

  it('非法公钥返回 null，forget 后重新派生', () => {
    const crypto = new PeerCrypto('node-a', keysA)
    expect(crypto.keyFor('node-b', 'not-a-key')).toBeNull()
    const cached = crypto.keyFor('node-b', keysB.publicKey)
    crypto.forget('node-b')
    expect(crypto.keyFor('node-b', keysB.publicKey)?.equals(cached!)).toBe(true)
  })
})

describe('profileEncryption 视图判定', () => {
  const base = {
    nodeId: 'node-b',
    nick: 'b',
    company: '',
    dept: '',
    team: '',
    avatar: -1,
    profileRev: 1,
    host: 'b-host',
    platform: 'linux' as const,
    tcpPort: 17879,
    ver: '0.0.0-test'
  }

  it('只有同时声明 enc1 且公钥合法才算加密', () => {
    expect(profileEncryption({ ...base, caps: ['enc1'], pubkey: keysB.publicKey }).encrypted).toBe(true)
    expect(profileEncryption({ ...base, caps: [], pubkey: keysB.publicKey }).encrypted).toBe(false)
    expect(profileEncryption({ ...base, caps: ['enc1'] }).encrypted).toBe(false)
    expect(profileEncryption({ ...base, caps: ['enc1'], pubkey: 'broken' }).encrypted).toBe(false)
  })

  it('公钥合法即可展示指纹，缺省时为空串', () => {
    expect(profileEncryption({ ...base, caps: [], pubkey: keysB.publicKey }).fingerprint).toBe(keyFingerprint(keysB.publicKey))
    expect(profileEncryption({ ...base, caps: [] }).fingerprint).toBe('')
  })
})
