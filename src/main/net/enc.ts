import { CAPS, MSG_TYPES, type EncPayload, type Envelope, type Profile } from '../../shared/protocol'
import { decodeEnvelopeObject, type DecodeResult } from './codec'
import { deriveSessionKey, isValidPublicKey, keyFingerprint, open, seal, type IdentityKeyPair } from './crypto'

// enc1 报文层：把可靠控制报文整体封进 enc 信封。
// 外层复用内层 id/from/ts，ACK 与去重锚点不变；AAD 绑定外层头，防止跨信封搬运密文。

/** 加密能力逐对端判定：未声明 enc1 或没有合法公钥的对端一律明文。 */
export interface EncContext {
  /** 该对端是否具备加密条件 */
  canEncrypt(peerId: string): boolean
  /** 取与对端的会话密钥；不可用返回 null */
  sessionKey(peerId: string): Buffer | null
}

/** 资料层面的加密判定与指纹，供联系人视图投影复用。 */
export function profileEncryption(profile: Profile): { encrypted: boolean; fingerprint: string } {
  const usable = isValidPublicKey(profile.pubkey)
  const caps = Array.isArray(profile.caps) ? profile.caps : []
  return {
    encrypted: usable && caps.includes(CAPS.enc1),
    fingerprint: usable ? keyFingerprint(profile.pubkey) : ''
  }
}

function envelopeAad(from: string, id: string, ts: number): string {
  return `enc1|${from}|${id}|${ts}`
}

export function sealEnvelope(inner: Envelope, key: Buffer): Envelope<EncPayload> {
  const { nonce, ct } = seal(
    key,
    Buffer.from(JSON.stringify(inner), 'utf8'),
    envelopeAad(inner.from, inner.id, inner.ts)
  )
  return {
    v: inner.v,
    type: MSG_TYPES.enc,
    id: inner.id,
    from: inner.from,
    ts: inner.ts,
    payload: { nonce: nonce.toString('base64'), ct: ct.toString('base64') }
  }
}

/** 解开 enc 信封并按内层类型重新走一遍入站校验；任何不一致都判失败。 */
export function openEnvelope(outer: Envelope<EncPayload>, key: Buffer, textLimit: number): DecodeResult {
  const plain = open(
    key,
    Buffer.from(outer.payload.nonce, 'base64'),
    Buffer.from(outer.payload.ct, 'base64'),
    envelopeAad(outer.from, outer.id, outer.ts)
  )
  if (!plain) return { ok: false, reason: 'enc-auth' }

  let raw: unknown
  try {
    raw = JSON.parse(plain.toString('utf8'))
  } catch {
    return { ok: false, reason: 'enc-bad-json' }
  }
  const result = decodeEnvelopeObject(raw, textLimit)
  if (!result.ok || !result.known) return { ok: false, reason: 'enc-bad-inner' }
  const inner = result.env
  if (inner.type === MSG_TYPES.enc) return { ok: false, reason: 'enc-nested' }
  if (inner.from !== outer.from || inner.id !== outer.id || inner.ts !== outer.ts) {
    return { ok: false, reason: 'enc-mismatch' }
  }
  return result
}

const MAX_CACHED_SESSIONS = 4096

/** 会话密钥缓存：按 (peerId, 对端公钥) 缓存，对端换公钥即重算。 */
export class PeerCrypto {
  private readonly cache = new Map<string, { pubkey: string; key: Buffer }>()

  constructor(private readonly selfId: string, private readonly keys: IdentityKeyPair) {}

  keyFor(peerId: string, peerPublicKey: string): Buffer | null {
    if (!isValidPublicKey(peerPublicKey)) return null
    const hit = this.cache.get(peerId)
    if (hit && hit.pubkey === peerPublicKey) return hit.key
    let key: Buffer
    try {
      key = deriveSessionKey(this.keys, peerPublicKey, this.selfId, peerId)
    } catch {
      return null
    }
    if (this.cache.size >= MAX_CACHED_SESSIONS) this.cache.clear()
    this.cache.set(peerId, { pubkey: peerPublicKey, key })
    return key
  }

  forget(peerId: string): void {
    this.cache.delete(peerId)
  }
}
