import { randomBytes, randomUUID } from 'node:crypto'
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { createConnection, type Socket } from 'node:net'
import { afterEach, describe, expect, it, vi } from 'vitest'
import {
  CAPS,
  MSG_TYPES,
  UDP_MAX_PAYLOAD,
  type EncHelloFrame,
  type Envelope,
  type MsgPayload,
  type Profile,
  type Timings
} from '../../shared/protocol'
import { makeEnvelope } from './codec'
import { UdpChannel } from './udp'
import { PeerRegistry } from './peer-registry'
import { Messenger, type DedupStore, type QueueStore } from './messenger'
import { PeerCrypto, profileEncryption, sealEnvelope, type EncContext } from './enc'
import { deriveSessionKey, generateIdentityKeys, type IdentityKeyPair } from './crypto'
import { TransferServer, pullTransfer } from './transfer'
import { createScreenSender, ScreenReceiver, type ScreenSender } from './screen-stream'
import { encodeFrame } from './frame'

// enc1 通路集成：两套完整栈在 127.0.0.1 对发，验证「能力协商 → 密文传输 → 明文回退」。
// 与 messenger.test 一样使用内存存储，不碰 native 模块。

const FAST: Partial<Timings> = {
  presenceInterval: 100,
  offlineAfter: 400,
  sweepInterval: 50,
  entryReplyJitterBase: 1,
  entryReplyJitterMax: 1,
  ackRetrySchedule: [60, 120, 180]
}

class MemQueue implements QueueStore {
  items: Array<{ msgId: string; peerId: string; envelopeJson: string; created: number }> = []
  enqueue(msgId: string, peerId: string, envelopeJson: string, created: number): void {
    this.items = this.items.filter((i) => i.msgId !== msgId)
    this.items.push({ msgId, peerId, envelopeJson, created })
  }
  listByPeer(peerId: string): Array<{ msgId: string; envelopeJson: string }> {
    return this.items.filter((i) => i.peerId === peerId).map((i) => ({ msgId: i.msgId, envelopeJson: i.envelopeJson }))
  }
  remove(msgId: string, peerId: string): void {
    this.items = this.items.filter((i) => !(i.msgId === msgId && i.peerId === peerId))
  }
  prune(): Array<{ msgId: string; peerId: string }> {
    return []
  }
}

class MemDedup implements DedupStore {
  private readonly seen = new Map<string, number>()
  has(msgId: string): boolean {
    return this.seen.has(msgId)
  }
  add(msgId: string, recvTs: number): void {
    this.seen.set(msgId, recvTs)
  }
  prune(): void {}
}

interface Node {
  name: string
  profile: Profile
  keys: IdentityKeyPair
  crypto: PeerCrypto
  udp: UdpChannel
  registry: PeerRegistry
  messenger: Messenger
  queue: MemQueue
  dedup: MemDedup
  /** 本机实际发出去的 UDP 报文，用于断言线路上看不到明文 */
  wire: Buffer[]
  incoming: Envelope[]
}

const nodes: Node[] = []
const servers: TransferServer[] = []
const sockets: Socket[] = []
const receivers: ScreenReceiver[] = []
const senders: ScreenSender[] = []
const dirs: string[] = []

async function connect(port: number): Promise<Socket> {
  const socket = createConnection({ host: '127.0.0.1', port })
  sockets.push(socket)
  await new Promise<void>((resolve, reject) => {
    socket.once('connect', resolve)
    socket.once('error', reject)
  })
  return socket
}

function makeProfile(name: string, keys: IdentityKeyPair, caps: string[]): Profile {
  return {
    nodeId: `node-${name}`,
    nick: name,
    company: '',
    dept: '',
    team: '',
    avatar: -1,
    profileRev: 1,
    host: `${name}-host`,
    platform: 'linux',
    tcpPort: 1,
    ver: '0.0.0-test',
    caps,
    pubkey: keys.publicKey
  }
}

async function makeNode(name: string, caps: string[] = [CAPS.enc1], withPubkey = true): Promise<Node> {
  const keys = generateIdentityKeys()
  const profile = makeProfile(name, keys, caps)
  if (!withPubkey) delete profile.pubkey
  const udp = new UdpChannel({ port: 0, bindAddress: '127.0.0.1', broadcastTargets: [] })
  const registry = new PeerRegistry(profile.nodeId)
  const crypto = new PeerCrypto(profile.nodeId, keys)
  const queue = new MemQueue()
  const dedup = new MemDedup()
  const node: Node = {
    name, profile, keys, crypto, udp, registry, queue, dedup,
    messenger: null as unknown as Messenger,
    wire: [],
    incoming: []
  }
  const enc: EncContext = {
    canEncrypt: (peerId) => {
      const record = registry.get(peerId)
      return record ? profileEncryption(record.profile).encrypted : false
    },
    sessionKey: (peerId) => {
      const pubkey = registry.get(peerId)?.profile.pubkey
      return pubkey ? crypto.keyFor(peerId, pubkey) : null
    }
  }
  node.messenger = new Messenger({ udp, registry, selfId: profile.nodeId, queue, dedup, timings: FAST, enc })
  node.messenger.on('incoming', (env: Envelope) => node.incoming.push(env))
  const sendBuffer = udp.sendBuffer.bind(udp)
  udp.sendBuffer = (buf: Buffer, address: string, port: number): void => {
    node.wire.push(Buffer.from(buf))
    sendBuffer(buf, address, port)
  }
  await udp.start()
  profile.tcpPort = udp.port
  nodes.push(node)
  return node
}

/** 不经发现层，直接把对端资料写进 registry（等价于收到 entry）。 */
function link(a: Node, b: Node): void {
  a.registry.touch(b.profile.nodeId, '127.0.0.1', b.udp.port, b.profile)
  b.registry.touch(a.profile.nodeId, '127.0.0.1', a.udp.port, a.profile)
}

function sharedKey(a: Node, b: Node): Buffer {
  return deriveSessionKey(a.keys, b.profile.pubkey!, a.profile.nodeId, b.profile.nodeId)
}

/** 明文载荷只在 kind:'text' 分支上有 text 字段 */
function textOf(env: Envelope): string {
  return (env.payload as Extract<MsgPayload, { kind: 'text' }>).text
}

function resendOf(env: Envelope): boolean | undefined {
  return (env.payload as Extract<MsgPayload, { kind: 'text' }>).resend
}

function wireText(node: Node): string {
  return node.wire.map((buf) => buf.toString('utf8')).join('\n')
}

async function startServer(lookup: ConstructorParameters<typeof TransferServer>[1]): Promise<number> {
  const server = new TransferServer(0, lookup, '127.0.0.1')
  servers.push(server)
  await server.start()
  return server.port
}

function makeTmp(): string {
  const dir = mkdtempSync(join(tmpdir(), 'pantry-enc-'))
  dirs.push(dir)
  return dir
}

const SECRET = '只应该在两端可见的机密内容'

afterEach(async () => {
  receivers.splice(0).forEach((receiver) => receiver.stop())
  senders.splice(0).forEach((sender) => sender.stop())
  sockets.splice(0).forEach((socket) => socket.destroy())
  await Promise.all(servers.splice(0).map((server) => server.stop()))
  for (const node of nodes.splice(0)) await node.udp.stop()
  dirs.splice(0).forEach((dir) => rmSync(dir, { recursive: true, force: true }))
})

describe('可靠控制报文的加密通路', () => {
  it('双方都声明 enc1 时线路只见密文，接收侧拿到原文', async () => {
    const a = await makeNode('a')
    const b = await makeNode('b')
    link(a, b)

    const env = makeEnvelope(MSG_TYPES.msg, a.profile.nodeId, { text: SECRET, kind: 'text' } satisfies MsgPayload)
    await expect(a.messenger.sendUserMessage(b.profile.nodeId, env)).resolves.toBe('sent')

    expect(b.incoming).toHaveLength(1)
    expect(textOf(b.incoming[0])).toBe(SECRET)
    expect(b.incoming[0].id).toBe(env.id)
    expect(wireText(a)).not.toContain(SECRET)
    expect(wireText(a)).toContain(`"type":"${MSG_TYPES.enc}"`)
    // ACK 仍按外层 id 明文往返，旧端也能应
    expect(wireText(b)).toContain('"type":"ack"')
  })

  it('对端没有 enc1 能力时保持明文（混网兼容）', async () => {
    const a = await makeNode('a')
    const b = await makeNode('b', [CAPS.fileDirect])
    link(a, b)

    const env = makeEnvelope(MSG_TYPES.msg, a.profile.nodeId, { text: SECRET, kind: 'text' } satisfies MsgPayload)
    await expect(a.messenger.sendUserMessage(b.profile.nodeId, env)).resolves.toBe('sent')

    expect(wireText(a)).toContain(SECRET)
    expect(b.incoming).toHaveLength(1)
  })

  it('声明了 enc1 却缺公钥时回退明文，不中断投递', async () => {
    const a = await makeNode('a')
    const b = await makeNode('b', [CAPS.enc1], false)
    link(a, b)

    const env = makeEnvelope(MSG_TYPES.msg, a.profile.nodeId, { text: SECRET, kind: 'text' } satisfies MsgPayload)
    await expect(a.messenger.sendUserMessage(b.profile.nodeId, env)).resolves.toBe('sent')
    expect(wireText(a)).toContain(SECRET)
    expect(b.incoming).toHaveLength(1)
  })

  it('密文被篡改时整包丢弃，绝不降级按明文处理', async () => {
    const a = await makeNode('a')
    const b = await makeNode('b')
    link(a, b)

    const env = makeEnvelope(MSG_TYPES.msg, a.profile.nodeId, { text: SECRET, kind: 'text' } satisfies MsgPayload)
    const wrongKey = deriveSessionKey(generateIdentityKeys(), generateIdentityKeys().publicKey, 'x', 'y')
    expect(b.messenger.acceptTcpEnvelope(sealEnvelope(env, wrongKey))).toBe(false)
    expect(b.incoming).toHaveLength(0)

    // 明文信封仍按原路径受理
    expect(b.messenger.acceptTcpEnvelope(env)).toBe(true)
    expect(b.incoming).toHaveLength(1)
  })

  it('超长文本走 TCP 兜底时信封同样加密', async () => {
    const a = await makeNode('a')
    const b = await makeNode('b')
    link(a, b)
    const seen: string[] = []
    const port = await startServer({
      resolve: () => null,
      receiveMessage: (env, ip) => {
        seen.push(env.type)
        return b.messenger.acceptTcpEnvelope(env, ip)
      }
    })
    // 发端按对端资料里的 tcpPort 兜底，所以要把服务端端口写回 b 的资料
    b.profile.tcpPort = port
    a.registry.touch(b.profile.nodeId, '127.0.0.1', b.udp.port, b.profile)
    const text = 'x'.repeat(UDP_MAX_PAYLOAD * 3)
    const env = makeEnvelope(MSG_TYPES.msg, a.profile.nodeId, { text, kind: 'text' } satisfies MsgPayload)
    await expect(a.messenger.sendReliable(b.profile.nodeId, env)).resolves.toBe(true)

    expect(seen).toEqual([MSG_TYPES.enc])
    await vi.waitUntil(() => b.incoming.length > 0, { timeout: 2000, interval: 20 })
    expect(textOf(b.incoming[0])).toBe(text)
  })

  it('补发队列重发同一信封时不会重用 nonce', async () => {
    const a = await makeNode('a')
    const b = await makeNode('b')
    link(a, b)
    const env = makeEnvelope(MSG_TYPES.msg, a.profile.nodeId, { text: SECRET, kind: 'text' } satisfies MsgPayload)
    const json = JSON.stringify(env)

    a.queue.enqueue(env.id, b.profile.nodeId, json, Date.now())
    await a.messenger.flushQueue(b.profile.nodeId)
    a.queue.enqueue(env.id, b.profile.nodeId, json, Date.now() + 1)
    await a.messenger.flushQueue(b.profile.nodeId)

    const sealed = a.wire
      .map((buf) => JSON.parse(buf.toString('utf8')) as Envelope<{ nonce: string; ct: string }>)
      .filter((e) => e.type === MSG_TYPES.enc)
    expect(sealed).toHaveLength(2)
    expect(sealed[0].payload.nonce).not.toBe(sealed[1].payload.nonce)
    expect(sealed[0].payload.ct).not.toBe(sealed[1].payload.ct)
    // 内层 resend 标记改了载荷但仍能解开（第一条已 ack，第二条被去重）
    expect(resendOf(b.incoming[0])).toBe(true)
  })
})

describe('文件数据面的连接级加密', () => {
  it('enc-hello 协商成功后整条连接走加密记录层', async () => {
    const sender = await makeNode('sender')
    const receiver = await makeNode('receiver')
    link(sender, receiver)

    const dir = makeTmp()
    const payload = randomBytes(300 * 1024)
    const src = join(dir, 'source.bin')
    writeFileSync(src, payload)
    const hellos: EncHelloFrame[] = []
    const key = sharedKey(sender, receiver)
    const port = await startServer({
      resolve: (transferId, fileId) =>
        transferId === 't-enc' && fileId === 'f1' ? { fileId: 'f1', absPath: src, size: payload.length } : null,
      openEncrypted: (hello) => {
        hellos.push(hello)
        return { key, peerId: hello.from }
      }
    })

    const dst = makeTmp()
    await pullTransfer({
      host: '127.0.0.1',
      port,
      selfId: receiver.profile.nodeId,
      transferId: 't-enc',
      files: [{ fileId: 'f1', relPath: 'copy.bin', size: payload.length }],
      saveDir: dst,
      cancelRef: { canceled: false, socket: null },
      onProgress: () => undefined,
      enc: { key, peerId: sender.profile.nodeId }
    })

    expect(readFileSync(join(dst, 'copy.bin')).equals(payload)).toBe(true)
    expect(hellos).toHaveLength(1)
    expect(hellos[0].from).toBe(receiver.profile.nodeId)
    expect(hellos[0].to).toBe(sender.profile.nodeId)
    expect(Buffer.from(hellos[0].salt, 'base64').length).toBe(16)
  })

  it('服务端拒绝协商时连接被关闭，传输失败而不是退回明文', async () => {
    const sender = await makeNode('sender')
    const receiver = await makeNode('receiver')
    const dir = makeTmp()
    const src = join(dir, 'source.bin')
    writeFileSync(src, 'x'.repeat(1024))
    const key = sharedKey(sender, receiver)
    const port = await startServer({
      resolve: () => ({ fileId: 'f1', absPath: src, size: 1024 }),
      openEncrypted: () => null
    })

    await expect(
      pullTransfer({
        host: '127.0.0.1',
        port,
        selfId: receiver.profile.nodeId,
        transferId: 't-refused',
        files: [{ fileId: 'f1', relPath: 'copy.bin', size: 1024 }],
        saveDir: makeTmp(),
        cancelRef: { canceled: false, socket: null },
        onProgress: () => undefined,
        enc: { key, peerId: sender.profile.nodeId }
      })
    ).rejects.toThrow()
  })

  it('协商完成后夹带明文记录会被服务端断流', async () => {
    const dir = makeTmp()
    const src = join(dir, 'source.bin')
    writeFileSync(src, 'x'.repeat(4096))
    const key = randomBytes(32)
    const port = await startServer({
      resolve: () => ({ fileId: 'f1', absPath: src, size: 4096 }),
      openEncrypted: (hello) => ({ key, peerId: hello.from })
    })

    const socket = await connect(port)
    socket.write(encodeFrame({ type: 'enc-hello', from: 'node-x', to: 'node-y', salt: randomBytes(16).toString('base64') }))
    // 握手后的字节必须是加密记录；直接补一条明文帧只会解不开而断链
    socket.write(encodeFrame({ type: 'pull', from: 'node-x', transferId: 't', fileId: 'f1', offset: 0 }))
    await vi.waitUntil(() => socket.destroyed || !socket.readable, { timeout: 2000, interval: 20 })
    expect(socket.destroyed || !socket.readable).toBe(true)
  })

  it('enc-hello 形状非法（salt 长度不对）时不建立会话即断链', async () => {
    const port = await startServer({
      resolve: () => null,
      openEncrypted: () => {
        throw new Error('不应被调用')
      }
    })
    const socket = await connect(port)
    const spy = vi.spyOn(console, 'error').mockImplementation(() => undefined)
    socket.write(encodeFrame({ type: 'enc-hello', from: 'node-x', to: 'node-y', salt: 'short' }))
    await vi.waitUntil(() => socket.destroyed || !socket.readable, { timeout: 2000, interval: 20 })
    expect(socket.destroyed || !socket.readable).toBe(true)
    spy.mockRestore()
  })
})

describe('屏幕流的连接级加密', () => {
  it('加密屏幕会话可以正常出帧', async () => {
    const sharer = await makeNode('sharer')
    const viewer = await makeNode('viewer')
    link(sharer, viewer)
    const jpeg = Buffer.from([255, 216, 255, 192, 0, 11, 8, 0, 2, 0, 3, 1, 1, 17, 0, 255, 217])
    const sessionId = randomUUID()
    const token = 'ab'.repeat(16)
    const key = sharedKey(sharer, viewer)
    let samples = 0
    let opens = 0
    let senderEnd = ''
    const port = await startServer({
      resolve: () => null,
      openEncrypted: (hello) => ({ key, peerId: hello.from }),
      openScreen: (io, open) => {
        opens++
        expect(open.sessionId).toBe(sessionId)
        const sender = createScreenSender(io, sessionId, async () => {
          samples += 1
          return jpeg
        }, (reason) => { senderEnd = reason })
        senders.push(sender)
        return sender.handle
      }
    })

    let displays = 0
    let ended = ''
    const receiver = new ScreenReceiver({
      host: '127.0.0.1',
      port,
      selfId: viewer.profile.nodeId,
      sessionId,
      token,
      enc: { key, peerId: sharer.profile.nodeId },
      display: async () => { displays += 1 },
      onReady: () => undefined,
      onTarget: () => undefined,
      onEnd: (reason) => { ended = reason }
    })
    receivers.push(receiver)
    await vi.waitUntil(() => displays >= 2, { timeout: 3000, interval: 20 })
    expect(ended).toBe('')
    expect(senderEnd).toBe('')
    expect(opens).toBe(1)
    expect(samples).toBeGreaterThanOrEqual(2)
  })
})
