import { describe, expect, it } from 'vitest'
import {
  deriveSessionKey,
  generateIdentityKeys,
  isValidPrivateKey,
  isValidPublicKey,
  keyFingerprint,
  newSalt,
  open,
  seal
} from './crypto'

describe('enc1 身份密钥', () => {
  it('生成的密钥对互验通过且私钥不出现在公钥里', () => {
    const keys = generateIdentityKeys()
    expect(isValidPublicKey(keys.publicKey)).toBe(true)
    expect(isValidPrivateKey(keys.privateKey)).toBe(true)
    expect(keys.publicKey).not.toBe(keys.privateKey)
  })

  it('拒绝伪造、截断与错算法的密钥材料', () => {
    expect(isValidPublicKey(undefined)).toBe(false)
    expect(isValidPublicKey('')).toBe(false)
    expect(isValidPublicKey('!!!not-base64!!!')).toBe(false)
    expect(isValidPublicKey(Buffer.from('x'.repeat(32)).toString('base64'))).toBe(false)
    expect(isValidPrivateKey(generateIdentityKeys().publicKey)).toBe(false)
  })

  it('双方各自派生出同一把会话密钥，且与第三方组合不同', () => {
    const a = generateIdentityKeys()
    const b = generateIdentityKeys()
    const c = generateIdentityKeys()
    const ab = deriveSessionKey(a, b.publicKey, 'node-a', 'node-b')
    const ba = deriveSessionKey(b, a.publicKey, 'node-b', 'node-a')
    expect(ab.equals(ba)).toBe(true)
    expect(ab.length).toBe(32)
    const ac = deriveSessionKey(a, c.publicKey, 'node-a', 'node-c')
    expect(ac.equals(ab)).toBe(false)
  })

  it('节点 id 顺序不影响派生结果', () => {
    const a = generateIdentityKeys()
    const b = generateIdentityKeys()
    const forward = deriveSessionKey(a, b.publicKey, 'node-a', 'node-b')
    const reversed = deriveSessionKey(a, b.publicKey, 'node-b', 'node-a')
    expect(forward.equals(reversed)).toBe(true)
  })

  it('指纹是四段十六进制且随公钥变化', () => {
    const a = generateIdentityKeys()
    const b = generateIdentityKeys()
    expect(keyFingerprint(a.publicKey)).toMatch(/^[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}$/)
    expect(keyFingerprint(a.publicKey)).toBe(keyFingerprint(a.publicKey))
    expect(keyFingerprint(b.publicKey)).not.toBe(keyFingerprint(a.publicKey))
    expect(keyFingerprint(undefined)).toBe('')
  })

  it('salt 每次不同且长度固定', () => {
    expect(newSalt().length).toBe(16)
    expect(newSalt().equals(newSalt())).toBe(false)
  })
})

describe('AES-256-GCM 封装', () => {
  const key = deriveSessionKey(generateIdentityKeys(), generateIdentityKeys().publicKey, 'a', 'b')

  it('加解密往返一致，nonce 随包携带', () => {
    const plaintext = Buffer.from('茶话间', 'utf8')
    const sealed = seal(key, plaintext, 'aad-1')
    expect(sealed.nonce.length).toBe(12)
    expect(sealed.ct.equals(plaintext)).toBe(false)
    expect(open(key, sealed.nonce, sealed.ct, 'aad-1')?.equals(plaintext)).toBe(true)
  })

  it('同一密钥两次封装得到不同 nonce', () => {
    const first = seal(key, Buffer.from('same'), 'aad')
    const second = seal(key, Buffer.from('same'), 'aad')
    expect(first.nonce.equals(second.nonce)).toBe(false)
  })

  it('篡改密文、换密钥或换 AAD 都解不开', () => {
    const sealed = seal(key, Buffer.from('payload'), 'aad')
    const tampered = Buffer.from(sealed.ct)
    tampered[0] ^= 0xff
    expect(open(key, sealed.nonce, tampered, 'aad')).toBeNull()
    expect(open(key, sealed.nonce, sealed.ct, 'other-aad')).toBeNull()
    expect(open(deriveSessionKey(generateIdentityKeys(), generateIdentityKeys().publicKey, 'x', 'y'), sealed.nonce, sealed.ct, 'aad')).toBeNull()
  })

  it('过短的 nonce 或密文直接拒绝，不抛异常', () => {
    expect(open(key, Buffer.alloc(11), Buffer.alloc(16), 'aad')).toBeNull()
    expect(open(key, Buffer.alloc(12), Buffer.alloc(15), 'aad')).toBeNull()
  })
})
