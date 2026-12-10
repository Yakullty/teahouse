import { describe, expect, it } from 'vitest'
import { deriveSessionKey, generateIdentityKeys, newSalt, seal } from './crypto'
import { createEncSession, type EncSession } from './enc-stream'

const keysA = generateIdentityKeys()
const keysB = generateIdentityKeys()
const key = deriveSessionKey(keysA, keysB.publicKey, 'node-a', 'node-b')
const salt = newSalt()

/** 建立一对收发方向对称的会话：client 发起（c2s 出站），server 接收（c2s 入站）。 */
function pair(): { client: EncSession; server: EncSession; wire: { client: Buffer[]; server: Buffer[] } } {
  const wire = { client: [] as Buffer[], server: [] as Buffer[] }
  const client = createEncSession({
    write: (buf) => { wire.client.push(buf); return true },
    key,
    salt,
    from: 'node-a',
    to: 'node-b',
    inbound: 's2c'
  })
  const server = createEncSession({
    write: (buf) => { wire.server.push(buf); return true },
    key,
    salt,
    from: 'node-a',
    to: 'node-b',
    inbound: 'c2s'
  })
  return { client, server, wire }
}

function pump(from: Buffer[], to: EncSession): Buffer[] {
  const out: Buffer[] = []
  while (from.length > 0) out.push(...to.feed(from.shift()!))
  return out
}

describe('enc1 连接级记录层', () => {
  it('双向记录按序解出，且线路上看不到明文', () => {
    const { client, server, wire } = pair()
    client.write(Buffer.from('pull 帧'))
    client.write(Buffer.from('第二帧'))
    server.write(Buffer.from('pull-ok'))

    expect(Buffer.concat(wire.client).includes(Buffer.from('pull 帧'))).toBe(false)
    expect(pump(wire.client, server).map((b) => b.toString('utf8'))).toEqual(['pull 帧', '第二帧'])
    expect(pump(wire.server, client).map((b) => b.toString('utf8'))).toEqual(['pull-ok'])
  })

  it('字节乱序到达（逐字节投喂）也能拼回完整记录', () => {
    const { client, server, wire } = pair()
    const payload = Buffer.alloc(5000, 0x5a)
    client.write(payload)
    const stream = Buffer.concat(wire.client)
    const pieces: Buffer[] = []
    for (let i = 0; i < stream.length; i += 7) pieces.push(stream.subarray(i, i + 7))
    const got = Buffer.concat(pump(pieces, server))
    expect(got.equals(payload)).toBe(true)
  })

  it('空载荷与大数据都能往返', () => {
    const { client, server, wire } = pair()
    client.write(Buffer.alloc(0))
    client.write(Buffer.alloc(1024 * 1024, 7))
    const out = pump(wire.client, server)
    expect(out[0].length).toBe(0)
    expect(out[1].length).toBe(1024 * 1024)
    expect(out[1].every((b) => b === 7)).toBe(true)
  })

  it('篡改记录导致鉴权失败并回调一次', () => {
    const { client, server, wire } = pair()
    const reasons: string[] = []
    const guarded = createEncSession({
      write: () => true,
      key,
      salt,
      from: 'node-a',
      to: 'node-b',
      inbound: 'c2s',
      onError: (reason) => reasons.push(reason)
    })
    client.write(Buffer.from('original'))
    const tampered = Buffer.from(wire.client[0])
    tampered[tampered.length - 1] ^= 0x01
    expect(guarded.feed(tampered)).toEqual([])
    expect(guarded.failed).toBe(true)
    expect(reasons).toEqual(['enc-record-auth'])
    // 失败后不再产出任何明文
    client.write(Buffer.from('next'))
    expect(guarded.feed(wire.client[1])).toEqual([])
    expect(guarded.write(Buffer.from('x'))).toBe(false)
    expect(server.feed(Buffer.alloc(0))).toEqual([])
    void server
  })

  it('记录长度越界立即断流', () => {
    const reasons: string[] = []
    const receiver = createEncSession({
      write: () => true,
      key,
      salt,
      from: 'node-a',
      to: 'node-b',
      inbound: 'c2s',
      onError: (reason) => reasons.push(reason)
    })
    const head = Buffer.alloc(4)
    head.writeUInt32BE(9)
    expect(receiver.feed(Buffer.concat([head, Buffer.alloc(9)]))).toEqual([])
    expect(reasons).toEqual(['enc-record-length'])

    const huge = Buffer.alloc(4)
    huge.writeUInt32BE(64 * 1024 * 1024)
    expect(receiver.feed(huge)).toEqual([])
    expect(reasons.length).toBe(1)
  })

  it('方向标签参与 AAD：把出站记录当入站喂会失败', () => {
    const { client, server, wire } = pair()
    client.write(Buffer.from('c2s'))
    expect(server.feed(Buffer.alloc(0))).toEqual([])
    const wrong = createEncSession({
      write: () => true,
      key,
      salt,
      from: 'node-a',
      to: 'node-b',
      inbound: 'c2s'
    })
    // 同方向的第二条流复用同一段计数器，但 from/to 顺序不同即解不开
    const mirrored = seal(key, Buffer.from('x'), 'encs1|node-b|node-a|c2s|0|1')
    const head = Buffer.alloc(4)
    head.writeUInt32BE(mirrored.ct.length)
    expect(wrong.feed(Buffer.concat([head, mirrored.ct]))).toEqual([])
    expect(wrong.failed).toBe(true)
    pump(wire.client, server)
  })
})
