# brittle

Toy cryptographic hashes, each one secure until the next section. **None of
these are secure. Use [BLAKE3](https://github.com/BLAKE3-team/BLAKE3).**

brittle is a ladder. Each version confidently fixes whatever broke the last one,
and each comes with the attack that breaks it on a laptop, until the last one,
which comes with a proof, an asterisk and a list of challenges. Every version
uses real AES (AES-128, or AES-256 for brittle5, checked against FIPS-197) as
its only primitive, so the cipher is never the problem. The problem is always
the part somebody designed.

| version  | construction                                       | broken by                       | lasted |
|----------|----------------------------------------------------|---------------------------------|--------|
| brittle1 | Merkle–Damgård, Davies–Meyer, SHA-2 padding        | length extension                | one signed request |
| brittle2 | per-block values bound to position, XORed, finalized | Gaussian elimination over GF(2) | 0.1 s  |
| brittle3 | same, summed mod 2^128                             | Wagner's generalized birthday   | 2 s    |
| brittle4 | sequential Davies–Meyer, block counter, one-way finalization | nothing clever; generic rho | 31 s at 64 bits, ~5,500 laptop-years at 128 |
| brittle5 | Hirose double-length on AES-256, 256-bit state | [open challenges](#challenges) | 2^124 proven, assuming something false |

```
make check    # known answers, then every attack end to end
```

## brittle1: Merkle–Damgård

```
h = IV;  for each 16-byte block m:  h = AES_m(h) ^ h;  digest = h
```

The textbook construction. MD5, SHA-1 and SHA-256 are all this shape, which is
a reassuring list until you remember what happened to the first two. Each
message block is used as an AES key to encrypt the chaining value, and the input
is XORed back in (Davies–Meyer). Without that feed-forward you could decrypt
backwards; with it the compression function is one-way. Padding is SHA-256's:
`0x80`, zeros, then the bit length.

**Break: length extension.** The digest *is* the internal state. If a server
authenticates requests as `brittle1(secret || request)`, anyone holding one valid
tag can resume hashing from it and append what they like. They don't need the
secret, and they don't even need its length, because the server answers guesses.

```
$ ./extend1
signed:  to=bob&amount=10
tag:     18dd5e6335207e1657c4661212e36384
forged:  to=bob&amount=10\x80\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x10&to=mallory&amount=1000000
tag:     fe5778871d89d11a1b2a86ca1534e4ba
server accepts it (secret length 18, found in 19 guesses);
a query parser that keeps the last value pays mallory 1000000.
```

SHA-256 has exactly this property. It's why HMAC exists, and why HMAC looks the
way it does.

## brittle2: parallel, position-bound, finalized

```
F(i, m) = AES_m(ctr_i) ^ ctr_i         ctr_i = i || "brittle2"
acc     = F(0, m_0) ^ F(1, m_1) ^ ...
digest  = DM(K_fin, acc ^ len)
```

The fix for brittle1, written by someone who also wanted to use all the cores.
Every block is
hashed independently, so this runs on all cores. The block index goes into each
value, so reordering blocks changes the hash. The digest goes through a one-way
finalization that includes the length, so it no longer reveals any state to
extend.

**Break: Gaussian elimination.** XOR is addition over GF(2), so `acc` is a linear
function of which version of each block you choose. `gauss2` appends 144 lines of
boilerplate to both files, each ending in a space or a tab. Swapping one line's
space for a tab flips `acc` by a fixed 128-bit vector. 144 vectors almost surely
span all of GF(2)^128, so elimination picks the set of tabs that cancels the
difference between the two files' contents.

```
$ printf 'I owe you $10.\n' > a.txt; printf 'I owe you $10,000.\n' > b.txt
$ ./gauss2 a.txt b.txt
brittle2 = 3a81d82f27e8711624a93156e1c57339 for both (rank 128, 75 of 144 lines end in a tab in b.txt)
$ head -4 b.txt
I owe you $10,000.

term 000 holds
term 001 holds
```

All 144 terms hold. 75 of them hold with a tab.

Bellare and Micciancio proposed XHASH and broke it this way in the same paper
(1997), which saves everyone time.

## brittle3: summed instead of XORed

```
acc = F(0, m_0) + F(1, m_1) + ...  (mod 2^128)
```

The fix for brittle2: carries make addition nonlinear over GF(2), so there's no
matrix to invert. That part is true.

**Break: Wagner's generalized birthday attack** (CRYPTO 2002). Finding one value
from each of k lists that sums to a target costs about `k · 2^(n/(1+lg k))`, not
2^n. `wagner3` appends 256 lines that are pure whitespace, 15 spaces or tabs
and a newline each, which gives 2^15 invisible choices per line. It then merges
the 256 lists pairwise. Each of the first 7 rounds keeps only the pairs whose
sums are zero in another 15 low bits, and the 8th matches the last 23. That
takes 8.4 million block values and 100 MB, against 2^64 for a plain birthday
search.

```
$ ./wagner3 a.txt b.txt
brittle3 = e72e42fdc1d0d95ac16f353ee22658aa for both (8388608 block values, 1.8 s)
```

Both files still look like a one-line IOU followed by 4 KB of blank lines, and
nobody has ever scrolled down to read the blank lines.

## brittle4: sequential, with a counter

```
h = IV;  for block i:  x = h ^ ctr_i;  h = AES_m(x) ^ x
digest = DM(K_fin, h ^ len)
```

Everything learned so far, applied at once:

- **Chaining** means blocks can't be combined algebraically.
- **The one-way finalization** with the length means no length extension.
- **A counter in every block**, as in HAIFA and BLAKE, means Davies–Meyer fixed
  points can't be repeated to build expandable messages.

**We couldn't break it.** That's a statement about us, not about brittle4. So
`rho4` runs the attack that works on every hash: Pollard
rho with distinguished points on every core, against the digest truncated to
BITS bits. It takes about 1.25 · 2^(BITS/2) hashes and almost no memory.

```
$ ./rho4 64
brittle4 truncated to 64 bits: collision after 4.18e+09 hashes (2^32.0), 31.4 s on 12 threads
  "msg 32ShpZZeT6B"  27e6147a9576692927422ba66693cdb0
  "msg QXB-9ZFeuSL"  27e6147a95766929c2eb41ba9ece1281
1.33e+08 hashes/s; full 128 bits needs about 1.25 * 2^64 hashes: 5494 years on this machine
```

5,500 laptop-years sounds like plenty. The Bitcoin network computes 2^64 SHA-256
hashes in under a second, which is why real hashes output 256 bits.

**And "we couldn't break it" doesn't mean it's secure.**

- **Attacker-chosen keys.** Every message block is an AES key the attacker
  chooses. AES was designed for secret keys, and the chosen-key setting is where
  it has published distinguishers. AES-256 has related-key attacks on the full
  cipher.
- **Slow.** One full key schedule per 16 bytes, so brittle4 is slower than
  SHA-256 as well as less trustworthy.
- **Unreviewed.** Its only cryptanalyst is its author, who has a conflict of
  interest. Years of other people failing to break a design is the only
  security evidence that counts.

## brittle5: twice the width, a proof, and an asterisk

```
state (g, h), 16 bytes each.  For block i:
    x = g ^ ctr_i,   K = h || m                 (a 256-bit AES key)
    g = AES-256_K(x) ^ x
    h = AES-256_K(x ^ c) ^ x ^ c
final block: m = length, and "brittle5 finale!" instead of ctr_i
digest = g || h                                 (32 bytes)
```

brittle4's ceiling was its 128-bit state, and 2^64 work doesn't buy much.
brittle5 is Hirose's double-block-length compression function (FSE 2006): a
256-bit state, two AES-256 calls per block under one key, plus brittle4's
counter and a domain-separated finalization. Hirose proved that if AES-256
were an ideal cipher, a collision would take about 2^124 queries.

That's a proof, which is more than brittle1–4 ever had. It also rests on a false
premise: AES-256 is not an ideal cipher. In 2009 Biryukov, Khovratovich and
Nikolić built a chosen-key distinguisher and differential multicollisions for
the full AES-256, and Biryukov and Khovratovich's related-key attack recovers a
full AES-256 key with 2^99.5 work. All of that happens in the setting brittle5
hands its attacker, who chooses every key. Whether any of it reaches a brittle5
collision is, as far as we know, an open question.

So brittle5 doesn't claim "unbreakable". It claims a number, and publishes
weakened versions so the number can be checked.

### Challenges

Find two different files whose brittle5 digests agree on the first N bits
(tier tN), or that collide completely under brittle5 with AES-256 cut to R
rounds (tier rR). `verify5` checks a claim in a millisecond:

```
./verify5 a.txt b.txt          # truncation tiers
./verify5 -r 2 a.txt b.txt     # round tiers
```

| tier  | target                       | generic cost   | status |
|-------|------------------------------|----------------|--------|
| r1    | full collision, 1 round      | —              | solved by inspection ([`challenges/r1`](challenges/r1)) |
| r2–r13 | full collision, R rounds    | 2^128          | open; r2 is probably the easy one |
| t64   | first 64 bits                | 1.25 · 2^32    | solved by `rho5`, 15 s ([`challenges/t64`](challenges/t64)) |
| t72   | first 72 bits                | 1.25 · 2^36    | solved by `rho5`, 12 min ([`challenges/t72`](challenges/t72)) |
| t80   | first 80 bits                | 1.25 · 2^40    | open: about 5 hours of this laptop |
| t96   | first 96 bits                | 1.25 · 2^48    | open: about 2 laptop-months |
| t128  | first 128 bits               | 1.25 · 2^64    | open: about 9,600 laptop-years |
| full  | all 256 bits                 | 2^124, if AES-256 were ideal | open |

**r1, solved by inspection.** One round of AES-256 is AddRoundKey(h), SubBytes,
ShiftRows, AddRoundKey(m): the message block *is* the second round key, untouched
by the key schedule. So it enters both halves of the state linearly, `g ^ h`
comes out constant, and after two blocks the state depends only on `m1 ^ m2`.
Flip the same bit in both blocks:

```
$ cat challenges/r1/a.txt challenges/r1/b.txt
I owe you $10.
From: Tim Ball
I owe you $90.
From: Tim Bill
$ ./verify5 -r 1 challenges/r1/a.txt challenges/r1/b.txt
  0544795122445558545b352c600325b49cd87df8bfaebf78a07d31cc68efcfc0  challenges/r1/a.txt
  0544795122445558545b352c600325b49cd87df8bfaebf78a07d31cc68efcfc0  challenges/r1/b.txt
brittle5 (reduced rounds): the digests agree on their first 256 bits; solves r1
```

At one round, Tim Ball owing $10 and Tim Bill owing $90 are the same document.
With a second round, the message block goes through an S-box and the trick is
gone. Whether r2 falls to a slightly better one is the first open challenge.

**The truncation tiers** are generic: `rho5` is `rho4` pointed at brittle5, at
7.6 × 10^7 hashes a second on this laptop. They measure brute force, not
cleverness, so beating the table's times means more hardware or a faster AES,
not a weakness. A t128 solution without 10,000 years of compute would mean one.

## Build

| target            | what                                                         |
|-------------------|--------------------------------------------------------------|
| `make check`      | known answers, streaming/CLI/I/O tests, every attack, every challenge solution |
| `make check-x86`  | the same on x86_64 Linux in Docker (portable AES)            |
| `make check-linux`| the same on arm64 Linux in Docker                            |
| `./bsum -N FILE`  | brittleN digest of files, like `sha256sum` (no FILE: stdin)  |
| `./rho4 BITS`, `./rho5 BITS [A B]` | generic collision on the digest truncated to BITS (16–96), optionally saved |
| `./verify5 [-r R] A B` | check a brittle5 challenge claim                        |

`gauss2` and `wagner3` rewrite both files in place. brittle is portable C11
plus `unsigned __int128`, little-endian only. The rho tools use the ARMv8 AES
instructions when available.

Sibling project: [zing](https://github.com/vineyardbovines/zing), a fast
non-cryptographic hash that knows what it is. Its `zing-forge` is brittle0: a
hash built from invertible steps can be run backwards.

## License

MIT
