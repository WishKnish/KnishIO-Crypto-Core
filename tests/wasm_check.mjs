// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 WishKnish Corp.
// wasm_check.mjs <kcore.wasm> [<differential.json>]
//
// Instantiates the wasm32-wasip1 reactor the way a JS binding does and checks: the module imports
// exactly one function, wasi_snapshot_preview1.random_get, which this script supplies from
// crypto.getRandomValues (no other WASI import, no node:wasi); the export set (the forty
// kcore_* functions plus malloc/free), kcore_abi_version() == 1, kcore_fips_mode() == 0
// with no indicator and a module description, SHAKE256("") -> 32 bytes
// against the canonical vector, ML-KEM-1024 and ML-KEM-768 keypair/encaps/decaps round trips, and an
// ML-DSA-87 keypair/sign/verify round trip; since 0.5.0 kcore_random (two draws differ, refusals),
// AES-256-GCM and ML-KEM sealed-message round trips with tampered inputs refused (-1, output
// untouched), and ML-DSA-87 generate/sign_hedged/verify; since 0.6.0 SHA-256("abc"), the ML-KEM key
// checks of generated keys, and P-384 refused (this build has no P-384). With the selftest vectors
// (tests/gen_vectors.py output) it also runs every canonical.mlkem case (the public key from the
// case's seed must equal the byte-frozen cross-SDK key), the two frozen SDK envelopes as open known
// answers, every acvp case (NIST ACVP sample vectors, including ML-DSA-87 keygen, signing and
// verification, and NIST CAVP AES-256-GCM), every wycheproof case (P-384 ECDH cases: -1) and every
// lms case, with the same expectations as tests/kcore_selftest.c. Prints "WASMCHECK ok" (exit 0)
// or "WASMCHECK FAIL <step>" (exit 1).
import { readFileSync } from 'node:fs'
import { webcrypto } from 'node:crypto'

const NAMES = [
  'kcore_abi_version', 'kcore_aes256gcm_open', 'kcore_aes256gcm_seal', 'kcore_chains_hex', 'kcore_fips_mode',
  'kcore_hkdf_sha384', 'kcore_hmac_sha384', 'kcore_last_indicator', 'kcore_lms_verify',
  'kcore_mldsa87_generate', 'kcore_mldsa87_keypair', 'kcore_mldsa87_sign',
  'kcore_mldsa87_sign_hedged', 'kcore_mldsa87_verify', 'kcore_mlkem1024_check_pk', 'kcore_mlkem1024_check_sk',
  'kcore_mlkem1024_decaps', 'kcore_mlkem1024_encaps',
  'kcore_mlkem1024_generate', 'kcore_mlkem1024_keypair', 'kcore_mlkem1024_open', 'kcore_mlkem1024_seal',
  'kcore_mlkem768_check_pk', 'kcore_mlkem768_check_sk',
  'kcore_mlkem768_decaps', 'kcore_mlkem768_encaps', 'kcore_mlkem768_generate', 'kcore_mlkem768_keypair',
  'kcore_mlkem768_open', 'kcore_mlkem768_seal', 'kcore_module_info', 'kcore_p384_check_pk', 'kcore_p384_ecdh',
  'kcore_p384_generate', 'kcore_pbkdf2_hmac_sha256', 'kcore_random', 'kcore_sha256', 'kcore_sha384', 'kcore_shake256',
  'kcore_wots_address', 'kcore_wots_address_v2', 'malloc', 'free'
]
// Entry points and key/ciphertext lengths per parameter set; a case without "set" is ML-KEM-1024.
const SETS = {
  1024: { pk: 1568, sk: 3168, ct: 1568, over: 1596, keypair: 'kcore_mlkem1024_keypair', encaps: 'kcore_mlkem1024_encaps', decaps: 'kcore_mlkem1024_decaps', generate: 'kcore_mlkem1024_generate', seal: 'kcore_mlkem1024_seal', open: 'kcore_mlkem1024_open' },
  768: { pk: 1184, sk: 2400, ct: 1088, over: 1116, keypair: 'kcore_mlkem768_keypair', encaps: 'kcore_mlkem768_encaps', decaps: 'kcore_mlkem768_decaps', generate: 'kcore_mlkem768_generate', seal: 'kcore_mlkem768_seal', open: 'kcore_mlkem768_open' }
}
const DSA = { pk: 2592, sk: 4896, sig: 4627 }
const EMPTY_32 = '46b9dd2b0ba88d13233b3feb743eeb243fcd52ea62b81b82b50c27646ed5762f'

function fail (step) {
  console.log(`WASMCHECK FAIL ${step}`)
  process.exit(1)
}

if (process.argv.length !== 3 && process.argv.length !== 4) {
  console.error('usage: node wasm_check.mjs <kcore.wasm> [<differential.json>]')
  process.exit(2)
}

let instance
let randomCalls = 0
{
  const module = await WebAssembly.compile(readFileSync(process.argv[2]))
  const imports = WebAssembly.Module.imports(module)
  const want = 'function wasi_snapshot_preview1.random_get'
  const got = imports.map((i) => `${i.kind} ${i.module}.${i.name}`)
  if (got.length !== 1 || got[0] !== want) fail(`imports [${got.join(', ')}], expected [${want}]`)
  // WASI random_get(buf, len) -> errno; crypto.getRandomValues fills at most 65536 bytes per call.
  const randomGet = (buf, len) => {
    randomCalls++
    for (let off = 0; off < len; off += 65536) {
      webcrypto.getRandomValues(new Uint8Array(instance.exports.memory.buffer, buf + off, Math.min(65536, len - off)))
    }
    return 0
  }
  try {
    instance = await WebAssembly.instantiate(module, { wasi_snapshot_preview1: { random_get: randomGet } })
    if (typeof instance.exports._initialize === 'function') instance.exports._initialize()
  } catch (e) {
    console.error(e)
    fail('instantiate')
  }
}
const ex = instance.exports

for (const name of NAMES) {
  if (typeof ex[name] !== 'function') fail(`export ${name}`)
}
if (ex.kcore_abi_version() !== 1) fail('abi')

const alloc = (n) => {
  const p = ex.malloc(Math.max(n, 1))
  if (!p) fail('malloc')
  return p
}
const read = (p, n) => Buffer.from(ex.memory.buffer.slice(p, p + n))

const out = alloc(32)
if (ex.kcore_shake256(0, 0, out, 32) !== 0) fail('shake256')
if (read(out, 32).toString('hex') !== EMPTY_32) fail('shake256-kat')

if (ex.kcore_fips_mode() !== 0) fail('fips_mode')
if (ex.kcore_last_indicator() !== -1) fail('last_indicator')
{
  const info = alloc(256)
  if (ex.kcore_module_info(info, 256) !== 0) fail('module_info')
  const bytes = read(info, 256)
  const end = bytes.indexOf(0)
  if (end < 1 || !bytes.subarray(0, end).toString().startsWith('kcore wasm: mlkem-native ')) fail('module_info text')
  if (ex.kcore_module_info(info, end) !== -1) fail('module_info cap')
  ex.free(info)
}

const seed = alloc(64)
const coins = alloc(32)
new Uint8Array(ex.memory.buffer, seed, 64).fill(0)
new Uint8Array(ex.memory.buffer, coins, 32).fill(0)
const pk = alloc(1568)
const sk = alloc(3168)
const ct = alloc(1568)
const ss = alloc(32)
const dss = alloc(32)
// The 1024 buffers are large enough for ML-KEM-768 too.
for (const [name, s] of Object.entries(SETS)) {
  if (ex[s.keypair](seed, pk, sk) !== 0) fail(`keypair${name}`)
  if (ex[s.encaps](pk, coins, ct, ss) !== 0) fail(`encaps${name}`)
  if (ex[s.decaps](ct, sk, dss) !== 0) fail(`decaps${name}`)
  if (!read(ss, 32).equals(read(dss, 32))) fail(`roundtrip${name}`)
}

const write = (p, hex) => new Uint8Array(ex.memory.buffer, p, hex.length / 2).set(Buffer.from(hex, 'hex'))
const fill = (p, n, byte) => new Uint8Array(ex.memory.buffer, p, n).fill(byte)
const hexAt = (p, n) => read(p, n).toString('hex')

// ML-DSA-87 buffers; messages and contexts get a region of their own per call.
const dseed = alloc(32)
const drnd = alloc(32)
const dpk = alloc(DSA.pk)
const dsk = alloc(DSA.sk)
const dsig = alloc(DSA.sig)
/** Copies hex into a fresh region (at least 1 byte) and returns [ptr, length]. */
const region = (hex) => {
  const n = hex.length / 2
  const p = alloc(Math.max(n, 1))
  write(p, hex)
  return [p, n]
}
fill(dseed, 32, 0)
fill(drnd, 32, 0)
{
  const [m, mlen] = region('616263')
  if (ex.kcore_mldsa87_keypair(dseed, dpk, dsk) !== 0) fail('mldsa87 keypair')
  if (ex.kcore_mldsa87_sign(dsk, m, mlen, 0, 0, drnd, dsig) !== 0) fail('mldsa87 sign')
  if (ex.kcore_mldsa87_verify(dpk, m, mlen, 0, 0, dsig) !== 0) fail('mldsa87 verify')
  write(m, '616264')
  if (ex.kcore_mldsa87_verify(dpk, m, mlen, 0, 0, dsig) !== -1) fail('mldsa87 reject')
  ex.free(m)
}

// Key-check cases: 0 for a valid key; for an invalid key -1 with the 0xA5-filled outputs untouched.
function refusal (c, rc, outputs) {
  if (c.valid === 1) return rc === 0
  if (rc !== -1) return false
  return outputs.every(([p, n]) => read(p, 1)[0] === 0xa5 && read(p + n - 1, 1)[0] === 0xa5)
}

if (process.argv[3]) {
  const doc = JSON.parse(readFileSync(process.argv[3], 'utf8'))
  const cases = doc.canonical.mlkem
  if (!cases || cases.length === 0) fail('canonical.mlkem missing')
  for (const c of cases) {
    const s = SETS[c.set || 1024]
    if (!s) fail(`${c.id} set`)
    write(seed, c.seed)
    if (ex[s.keypair](seed, pk, sk) !== 0) fail(`${c.id} keypair`)
    if (hexAt(pk, s.pk) !== c.expect) fail(`${c.id} pubkey`)
  }

  const acvp = doc.acvp
  if (!acvp) fail('acvp missing')
  for (const c of acvp.keygen) {
    const s = SETS[c.set || 1024]
    write(seed, c.seed)
    if (ex[s.keypair](seed, pk, sk) !== 0) fail(`${c.id} keypair`)
    if (hexAt(pk, s.pk) !== c.expect) fail(`${c.id} pubkey`)
    if (hexAt(sk, s.sk) !== c.expect_sk) fail(`${c.id} seckey`)
  }
  for (const c of acvp.encaps) {
    const s = SETS[c.set || 1024]
    write(pk, c.ek)
    write(coins, c.coins)
    if (ex[s.encaps](pk, coins, ct, ss) !== 0) fail(`${c.id} encaps`)
    if (hexAt(ct, s.ct) !== c.ct || hexAt(ss, 32) !== c.ss) fail(`${c.id} output`)
  }
  for (const c of acvp.decaps) {
    const s = SETS[c.set || 1024]
    write(sk, c.dk)
    write(ct, c.ct)
    if (ex[s.decaps](ct, sk, ss) !== 0) fail(`${c.id} decaps`)
    if (hexAt(ss, 32) !== c.ss) fail(`${c.id} output`)
  }
  for (const c of acvp.ekcheck) {
    const s = SETS[c.set || 1024]
    write(pk, c.ek)
    fill(coins, 32, 0)
    fill(ct, s.ct, 0xa5)
    fill(ss, 32, 0xa5)
    if (!refusal(c, ex[s.encaps](pk, coins, ct, ss), [[ct, s.ct], [ss, 32]])) fail(`${c.id} check`)
  }
  for (const c of acvp.dkcheck) {
    const s = SETS[c.set || 1024]
    write(sk, c.dk)
    fill(ct, s.ct, 0)
    fill(ss, 32, 0xa5)
    if (!refusal(c, ex[s.decaps](ct, sk, ss), [[ss, 32]])) fail(`${c.id} check`)
  }
  for (const c of acvp.shake) {
    const n = c.in.length / 2
    const pin = alloc(n)
    const pout = alloc(c.outlen)
    write(pin, c.in)
    if (ex.kcore_shake256(n === 0 ? 0 : pin, n, pout, c.outlen) !== 0) fail(`${c.id} shake256`)
    if (hexAt(pout, c.outlen) !== c.expect) fail(`${c.id} output`)
    ex.free(pin)
    ex.free(pout)
  }
  for (const c of acvp.dkeygen) {
    write(dseed, c.dseed)
    if (ex.kcore_mldsa87_keypair(dseed, dpk, dsk) !== 0) fail(`${c.id} keypair`)
    if (hexAt(dpk, DSA.pk) !== c.expect) fail(`${c.id} pubkey`)
    if (hexAt(dsk, DSA.sk) !== c.expect_sk) fail(`${c.id} seckey`)
  }
  for (const c of acvp.dsign) {
    const [m, mlen] = region(c.msg)
    const [x, xlen] = region(c.ctx)
    write(dsk, c.dsk)
    write(drnd, c.rnd)
    if (ex.kcore_mldsa87_sign(dsk, m, mlen, x, xlen, drnd, dsig) !== 0) fail(`${c.id} sign`)
    if (hexAt(dsig, DSA.sig) !== c.expect) fail(`${c.id} signature`)
    ex.free(m)
    ex.free(x)
  }
  for (const c of acvp.dverify) {
    if (c.dpk.length !== 2 * DSA.pk || c.sig.length !== 2 * DSA.sig) {
      if (c.valid !== 0) fail(`${c.id} size`)
      continue
    }
    const [m, mlen] = region(c.msg)
    const [x, xlen] = region(c.ctx)
    write(dpk, c.dpk)
    write(dsig, c.sig)
    const ok = ex.kcore_mldsa87_verify(dpk, m, mlen, x, xlen, dsig) === 0
    if (ok !== (c.valid === 1)) fail(`${c.id} verify`)
    ex.free(m)
    ex.free(x)
  }
  // 0.5.0: NIST CAVP and Wycheproof AES-256-GCM: open gives pt (or -1, pt untouched, on a tag
  // failure), and a valid case round-trips through seal.
  const wy = doc.wycheproof
  if (!wy) fail('wycheproof missing')
  for (const c of [...acvp.aesgcm, ...wy.aesgcm]) {
    const [key] = region(c.gkey)
    const [aad, aadlen] = region(c.aad)
    const [box, boxlen] = region(c.iv + c.ct + c.tag)
    const ptlen = c.ct.length / 2
    const pt = alloc(ptlen + 16)
    fill(pt, ptlen + 16, 0xa5)
    const rc = ex.kcore_aes256gcm_open(key, aad, aadlen, box, boxlen, pt)
    if (c.valid === 0) {
      if (rc !== -1 || !read(pt, ptlen + 16).equals(Buffer.alloc(ptlen + 16, 0xa5))) fail(`${c.id} refuse`)
    } else {
      if (rc !== 0 || hexAt(pt, ptlen) !== c.pt) fail(`${c.id} open`)
      if (ex.kcore_aes256gcm_seal(key, aad, aadlen, pt, ptlen, box) !== 0) fail(`${c.id} seal`)
      if (ex.kcore_aes256gcm_open(key, aad, aadlen, box, boxlen, pt) !== 0 || hexAt(pt, ptlen) !== c.pt) fail(`${c.id} roundtrip`)
    }
    for (const p of [key, aad, box, pt]) ex.free(p)
  }
  for (const c of doc.canonical.envelope) {
    const s = SETS[c.set || 1024]
    write(seed, c.eseed)
    if (ex[s.keypair](seed, pk, sk) !== 0) fail(`${c.id} keypair`)
    const [box, boxlen] = region(c.sealed)
    const pt = alloc(boxlen)
    if (ex[s.open](sk, 0, 0, box, boxlen, pt) !== 0 || hexAt(pt, boxlen - s.over) !== c.pt) fail(`${c.id} open`)
    ex.free(box)
    ex.free(pt)
  }
  for (const c of wy.mlkem) {
    const s = SETS[c.set || 1024]
    write(seed, c.seed)
    if (ex[s.keypair](seed, pk, sk) !== 0 || hexAt(pk, s.pk) !== c.expect) fail(`${c.id} keypair`)
    write(ct, c.dct)
    if (ex[s.decaps](ct, sk, ss) !== 0 || hexAt(ss, 32) !== c.dss) fail(`${c.id} decaps`)
  }
  for (const c of wy.dverify) {
    if (c.dpk.length !== 2 * DSA.pk || c.sig.length !== 2 * DSA.sig) {
      if (c.valid !== 0) fail(`${c.id} size`)
      continue
    }
    const [m, mlen] = region(c.msg)
    const [x, xlen] = region(c.ctx)
    write(dpk, c.dpk)
    write(dsig, c.sig)
    const ok = ex.kcore_mldsa87_verify(dpk, m, mlen, x, xlen, dsig) === 0
    if (ok !== (c.valid === 1)) fail(`${c.id} verify`)
    ex.free(m)
    ex.free(x)
  }
  // 0.6.0: Wycheproof HMAC-SHA-384 and HKDF-SHA-384, P-384 ECDH (refused: no P-384 in this build),
  // and the LMS vectors.
  for (const c of wy.hmac384) {
    const [key, keylen] = region(c.hmac384)
    const [m] = region(c.msg)
    const tag = alloc(48)
    if (ex.kcore_hmac_sha384(key, keylen, m, c.msg.length / 2, tag) !== 0) fail(`${c.id} hmac`)
    const match = c.tag.length === 2 * c.tlen && hexAt(tag, c.tlen) === c.tag
    if (match !== (c.valid === 1)) fail(`${c.id} tag`)
    for (const p of [key, m, tag]) ex.free(p)
  }
  for (const c of wy.hkdf384) {
    const [ikm] = region(c.hkdf384)
    const [salt] = region(c.salt)
    const [info] = region(c.info)
    const okm = alloc(c.size)
    fill(okm, c.size, 0xa5)
    const rc = ex.kcore_hkdf_sha384(salt, c.salt.length / 2, ikm, c.hkdf384.length / 2, info, c.info.length / 2, okm, c.size)
    if (c.valid === 0) {
      if (rc !== -1 || !read(okm, c.size).equals(Buffer.alloc(c.size, 0xa5))) fail(`${c.id} refuse`)
    } else if (rc !== 0 || hexAt(okm, c.size) !== c.okm) {
      fail(`${c.id} okm`)
    }
    for (const p of [ikm, salt, info, okm]) ex.free(p)
  }
  for (const c of wy.ecdh384) {
    const [skp] = region(c.ecdh384)
    const [pub] = region(c.pub)
    const ssp = alloc(48)
    fill(ssp, 48, 0xa5)
    if (ex.kcore_p384_check_pk(pub) !== -1 || ex.kcore_p384_ecdh(skp, pub, ssp) !== -1) fail(`${c.id} p384`)
    if (!read(ssp, 48).equals(Buffer.alloc(48, 0xa5))) fail(`${c.id} untouched`)
    for (const p of [skp, pub, ssp]) ex.free(p)
  }
  if (!doc.lms || doc.lms.length === 0) fail('lms missing')
  for (const c of doc.lms) {
    const [lpk, lpklen] = region(c.lms)
    const [m] = region(c.msg)
    const [s, slen] = region(c.sig)
    const ok = ex.kcore_lms_verify(lpk, lpklen, m, c.msg.length / 2, s, slen) === 0
    if (ok !== (c.valid === 1)) fail(`${c.id} lms`)
    for (const p of [lpk, m, s]) ex.free(p)
  }
}

// 0.5.0 calls on their own: random, sealed messages with tampering and truncation, hedged signing.
{
  const r1 = alloc(32)
  const r2 = alloc(32)
  fill(r1, 32, 0xa5)
  if (ex.kcore_random(r1, 0) !== -1 || ex.kcore_random(0, 1) !== -1 || ex.kcore_random(r1, 1048577) !== -1) fail('random refusal')
  if (!read(r1, 32).equals(Buffer.alloc(32, 0xa5))) fail('random refusal untouched')
  if (ex.kcore_random(r1, 32) !== 0 || ex.kcore_random(r2, 32) !== 0 || read(r1, 32).equals(read(r2, 32))) fail('random')
  if (randomCalls < 2) fail('random_get not called')
  ex.free(r1)
  ex.free(r2)
  const [msg, msglen] = region('6b636f7265207761736d')
  const [aad, aadlen] = region('616164')
  for (const [name, s] of Object.entries(SETS)) {
    if (ex[s.generate](pk, sk) !== 0) fail(`generate${name}`)
    const n = s.over + msglen
    const box = alloc(n)
    const pt = alloc(msglen)
    if (ex[s.seal](pk, aad, aadlen, msg, msglen, box) !== 0) fail(`seal${name}`)
    if (ex[s.open](sk, aad, aadlen, box, n, pt) !== 0 || !read(pt, msglen).equals(read(msg, msglen))) fail(`open${name}`)
    fill(pt, msglen, 0xa5)
    for (const i of [0, s.ct - 1, s.ct, s.ct + 11, s.ct + 12, n - 17, n - 16, n - 1]) {
      const b = new Uint8Array(ex.memory.buffer, box + i, 1)
      b[0] ^= 1
      if (ex[s.open](sk, aad, aadlen, box, n, pt) !== -1) fail(`open${name} tamper ${i}`)
      b[0] ^= 1
    }
    for (let len = 0; len < n; len++) {
      if (ex[s.open](sk, aad, aadlen, box, len, pt) !== -1) fail(`open${name} truncated ${len}`)
    }
    if (ex[s.open](sk, 0, 0, box, n, pt) !== -1) fail(`open${name} aad`)
    if (!read(pt, msglen).equals(Buffer.alloc(msglen, 0xa5))) fail(`open${name} untouched`)
    ex.free(box)
    ex.free(pt)
  }
  if (ex.kcore_mldsa87_generate(dpk, dsk) !== 0) fail('mldsa87 generate')
  if (ex.kcore_mldsa87_sign_hedged(dsk, msg, msglen, 0, 0, dsig) !== 0) fail('mldsa87 sign_hedged')
  if (ex.kcore_mldsa87_verify(dpk, msg, msglen, 0, 0, dsig) !== 0) fail('mldsa87 verify hedged')
  ex.free(msg)
  ex.free(aad)
}
// 0.6.0 calls on their own: SHA-256("abc"), ML-KEM key checks, P-384 refused.
{
  const [abc, abclen] = region('616263')
  const h = alloc(32)
  if (ex.kcore_sha256(abc, abclen, h) !== 0) fail('sha256')
  if (hexAt(h, 32) !== 'ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad') fail('sha256-kat')
  for (const [name, s] of Object.entries(SETS)) {
    if (ex[s.generate](pk, sk) !== 0) fail(`generate${name}`)
    if (ex[`kcore_mlkem${name}_check_pk`](pk) !== 0 || ex[`kcore_mlkem${name}_check_sk`](sk) !== 0) fail(`check${name}`)
    const b1 = new Uint8Array(ex.memory.buffer, pk, 2)
    b1[0] = 0x01
    b1[1] = (b1[1] & 0xf0) | 0x0d
    if (ex[`kcore_mlkem${name}_check_pk`](pk) !== -1) fail(`check${name} modulus`)
  }
  const ppk = alloc(97)
  const psk = alloc(48)
  fill(ppk, 97, 0xa5)
  if (ex.kcore_p384_generate(ppk, psk) !== -1) fail('p384_generate')
  if (!read(ppk, 97).equals(Buffer.alloc(97, 0xa5))) fail('p384_generate untouched')
  const [pw, pwlen] = region(Buffer.from('correct horse battery staple').toString('hex'))
  const [slt, sltlen] = region(Buffer.from('0123456789abcdef').toString('hex'))
  const dk = alloc(32)
  if (ex.kcore_pbkdf2_hmac_sha256(pw, pwlen, slt, sltlen, 1000, dk, 32) !== 0) fail('pbkdf2')
  if (hexAt(dk, 32) !== 'caa4aad92ca0635b01e04707f5fd851b42533044bec2a2ec393e589a2441a652') fail('pbkdf2-kat')
  for (const p of [abc, h, ppk, psk, pw, slt, dk]) ex.free(p)
}
for (const p of [out, seed, coins, pk, sk, ct, ss, dss, dseed, drnd, dpk, dsk, dsig]) ex.free(p)

console.log('WASMCHECK ok')
