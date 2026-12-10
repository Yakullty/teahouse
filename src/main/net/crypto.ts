import {
  createCipheriv,
  createDecipheriv,
  createHash,
  createPrivateKey,
  createPublicKey,
  diffieHellman,
  generateKeyPairSync,
  hkdfSync,
  randomBytes
} from 'node:crypto'

// enc1 密码学原语：长期 X25519 身份密钥 + 静态 ECDH 派生会话密钥 + AES-256-GCM。
// 零 Electron 依赖，main 与测试共用。不做握手：双方各自用长期密钥派生同一把会话密钥，
// 因此单向 UDP 报文也能直接加密，代价是没有前向保密（identity.json 泄露即可解密历史流量）。

export interface IdentityKeyPair {
  /** base64 DER（SPKI），随 profile 明文广播 */
  publicKey: string
  /** base64 DER（PKCS8），只落 identity.json，永不出网 */
  privateKey: string
}

const NONCE_BYTES = 12
const TAG_BYTES = 16
const KEY_BYTES = 32
const KDF_SALT = Buffer.from('teahouse-enc1', 'utf8')

export function generateIdentityKeys(): IdentityKeyPair {
  const { publicKey, privateKey } = generateKeyPairSync('x25519')
  return {
    publicKey: publicKey.export({ type: 'spki', format: 'der' }).toString('base64'),
    privateKey: privateKey.export({ type: 'pkcs8', format: 'der' }).toString('base64')
  }
}

function isBase64(value: string): boolean {
  return value.length > 0 && value.length % 4 === 0 && /^[A-Za-z0-9+/]+={0,2}$/.test(value)
}

export function isValidPublicKey(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 128 || !isBase64(value)) return false
  try {
    return createPublicKey({ key: Buffer.from(value, 'base64'), format: 'der', type: 'spki' })
      .asymmetricKeyType === 'x25519'
  } catch {
    return false
  }
}

export function isValidPrivateKey(value: unknown): value is string {
  if (typeof value !== 'string' || value.length > 256 || !isBase64(value)) return false
  try {
    return createPrivateKey({ key: Buffer.from(value, 'base64'), format: 'der', type: 'pkcs8' })
      .asymmetricKeyType === 'x25519'
  } catch {
    return false
  }
}

/** 供人工核对的短指纹：SHA-256 前 16 个十六进制字符，四段一组；无公钥时为空串。 */
export function keyFingerprint(publicKey: string | undefined): string {
  if (!publicKey) return ''
  const digest = createHash('sha256').update(Buffer.from(publicKey, 'base64')).digest('hex').toUpperCase()
  return `${digest.slice(0, 4)}-${digest.slice(4, 8)}-${digest.slice(8, 12)}-${digest.slice(12, 16)}`
}

/**
 * 静态 ECDH + HKDF 派生与对端的会话密钥。
 * 双方 nodeId 排序后写入 info，保证两端派生结果一致且不可跨对端复用。
 */
export function deriveSessionKey(
  own: IdentityKeyPair,
  peerPublicKey: string,
  selfId: string,
  peerId: string
): Buffer {
  const privateKey = createPrivateKey({ key: Buffer.from(own.privateKey, 'base64'), format: 'der', type: 'pkcs8' })
  const publicKey = createPublicKey({ key: Buffer.from(peerPublicKey, 'base64'), format: 'der', type: 'spki' })
  const shared = diffieHellman({ privateKey, publicKey })
  const [first, second] = selfId < peerId ? [selfId, peerId] : [peerId, selfId]
  const info = Buffer.from(`teahouse-enc1|${first}|${second}`, 'utf8')
  return Buffer.from(hkdfSync('sha256', shared, KDF_SALT, info, KEY_BYTES))
}

/** AES-256-GCM 封装：返回 nonce 与「密文 + tag」。连接级记录须传入派生 nonce。 */
export function seal(key: Buffer, plaintext: Buffer, aad: string, nonce?: Buffer): { nonce: Buffer; ct: Buffer } {
  const iv = nonce ?? randomBytes(NONCE_BYTES)
  const cipher = createCipheriv('aes-256-gcm', key, iv)
  cipher.setAAD(Buffer.from(aad, 'utf8'))
  const ct = Buffer.concat([cipher.update(plaintext), cipher.final(), cipher.getAuthTag()])
  return { nonce: iv, ct }
}

/** AES-256-GCM 解封；任何篡改、错密钥或错 AAD 都返回 null，不抛异常。 */
export function open(key: Buffer, nonce: Buffer, ct: Buffer, aad: string): Buffer | null {
  if (nonce.length !== NONCE_BYTES || ct.length < TAG_BYTES) return null
  try {
    const decipher = createDecipheriv('aes-256-gcm', key, nonce)
    decipher.setAAD(Buffer.from(aad, 'utf8'))
    decipher.setAuthTag(ct.subarray(ct.length - TAG_BYTES))
    return Buffer.concat([decipher.update(ct.subarray(0, ct.length - TAG_BYTES)), decipher.final()])
  } catch {
    return null
  }
}

export function newSalt(): Buffer {
  return randomBytes(16)
}

export const ENC_NONCE_BYTES = NONCE_BYTES
export const ENC_TAG_BYTES = TAG_BYTES
