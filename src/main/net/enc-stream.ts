import { createHash } from 'node:crypto'
import { ENC_MAX_RECORD } from '../../shared/protocol'
import { ENC_NONCE_BYTES, ENC_TAG_BYTES, open, seal } from './crypto'

// enc1 连接级加密：TCP 上的每条记录 = 4 字节大端密文长度 + AES-256-GCM 密文。
// 加解密发生在帧解析之下，因此控制帧与 pull-ok 之后的裸流都无需改格式。
// nonce 由 (连接 salt, 方向, 计数器) 派生，salt 每次连接随机，避免同密钥跨连接复用 nonce。

export type EncDirection = 'c2s' | 's2c'

export interface EncSession {
  /** 写一条明文记录；返回值与 socket.write 一致，用于背压 */
  write(plain: Buffer, cb?: (error?: Error | null) => void): boolean
  /** 喂入密文字节，返回按序解出的明文块 */
  feed(chunk: Buffer): Buffer[]
  readonly failed: boolean
}

export interface EncSessionOptions {
  write: (buf: Buffer, cb?: (error?: Error | null) => void) => boolean
  key: Buffer
  /** enc-hello 携带的随机 salt（原始字节） */
  salt: Buffer
  /** 发起 enc-hello 的一方 */
  from: string
  /** 接受 enc-hello 的一方 */
  to: string
  /** 本端入站记录的方向：客户端收 s2c，服务端收 c2s */
  inbound: EncDirection
  onError?: (reason: string) => void
}

function nonceFor(salt: Buffer, direction: EncDirection, counter: number): Buffer {
  return createHash('sha256')
    .update(salt)
    .update(`|${direction}|`)
    .update(String(counter))
    .digest()
    .subarray(0, ENC_NONCE_BYTES)
}

function aadFor(from: string, to: string, direction: EncDirection, counter: number, plainLength: number): string {
  return `encs1|${from}|${to}|${direction}|${counter}|${plainLength}`
}

export function createEncSession(opts: EncSessionOptions): EncSession {
  const outbound: EncDirection = opts.inbound === 'c2s' ? 's2c' : 'c2s'
  let buf: Buffer = Buffer.alloc(0)
  let outCounter = 0
  let inCounter = 0
  let failed = false

  const fail = (reason: string): void => {
    if (failed) return
    failed = true
    buf = Buffer.alloc(0)
    opts.onError?.(reason)
  }

  return {
    get failed() {
      return failed
    },
    write(plain: Buffer, cb?: (error?: Error | null) => void): boolean {
      if (failed) return false
      const counter = outCounter
      outCounter += 1
      const { ct } = seal(
        opts.key,
        plain,
        aadFor(opts.from, opts.to, outbound, counter, plain.length),
        nonceFor(opts.salt, outbound, counter)
      )
      const head = Buffer.alloc(4)
      head.writeUInt32BE(ct.length)
      return opts.write(Buffer.concat([head, ct]), cb)
    },
    feed(chunk: Buffer): Buffer[] {
      if (failed) return []
      buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk])
      const out: Buffer[] = []
      for (;;) {
        if (buf.length < 4) break
        const len = buf.readUInt32BE(0)
        if (len < ENC_TAG_BYTES || len > ENC_MAX_RECORD + ENC_TAG_BYTES) {
          fail('enc-record-length')
          break
        }
        if (buf.length < 4 + len) break
        const ct = buf.subarray(4, 4 + len)
        buf = buf.subarray(4 + len)
        const counter = inCounter
        const plain = open(
          opts.key,
          nonceFor(opts.salt, opts.inbound, counter),
          ct,
          aadFor(opts.from, opts.to, opts.inbound, counter, len - ENC_TAG_BYTES)
        )
        if (!plain) {
          fail('enc-record-auth')
          break
        }
        inCounter += 1
        out.push(plain)
      }
      return out
    }
  }
}
