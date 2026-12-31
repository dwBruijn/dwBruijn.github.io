---
layout: blog
type: blog
title: "The crash that couldn't happen, even if you wanted it to"
description: "Built with GCC 12 or newer, musl's free() quietly skips its heap-overflow checks on aarch64, RISC-V, MIPS and nine other architectures. The source never changed. The compiler removed them, and it was allowed to."
keywords: "musl, mallocng, free(), heap exploitation, heap overflow, heap hardening, GCC, undefined behaviour, null pointer dereference, a_crash, dead code elimination, pure functions, aarch64, RISC-V, MIPS, Alpine Linux, heap exploitation"
author: "dwbruijn"
image: "/img/musl-free-checks/banner.png"
date: 2026-12-24
published: true
labels:
  - Vulnerability Research
  - Linux
  - musl
  - mallocng
---

![The Crash That Couldn't Happen Banner](../img/musl-free-checks/banner.png)

> **TL;DR:** Built with GCC 12 or newer, musl's `free()` quietly skips its heap-overflow checks on aarch64, RISC-V, MIPS and nine other architectures. The checks/mitigations are in the code, but they were being compiled out without anyone noticing. It's been the case in every Alpine Linux release for aarch64 since November 2022.

## How I ran into it

During the past few months, I've been researching novel exploitation techniques against musl's **mallocng** allocator ([Blog](https://charbelfarhat.com/blogs/parent-slot-reclamation.html)). At one point I wanted to try implementing a mitigation idea to actually see what it would take to mitigate one the exploitation techniques I was developing. So I added an extra check inside `free()` and rebuilt. I was expecting that this check would catch my exploitation attempt and crash the process, but to my surpirse nothing happend. That wasn't because the check was wrong, it was because the check itself wasn't in the binary at all. Neither were some of the other checks musl already had. 

This post is about those checks: what they're for, where they went, what that means for security, and how it's being fixed.

## What free() is supposed to check

mallocng hands out memory in fixed-size slots, with a small header in front of each allocation. Most allocations don't fill their slot exactly, so there are a few spare bytes at the end. When you call `malloc(n)`, musl writes a zero just past your *n* bytes. The next allocation's header also starts with a null byte. When you free the chunk, `free()` checks that both bytes are still null. If a program writes even one byte out of bound, one of those null bytes changes and the overflow is caught when the chunk is freed, thus crashing the process.

*One chunk in its slot. Writing past your n bytes hits the first marked byte; writing past the slot hits the second. If a request fills its slot exactly, the two are the same byte.*

![A chunk in its slot: a header, the n bytes you asked for, a null byte at p plus n, more spare bytes, then the next chunk's header, whose first byte is also zero. free() checks both null bytes.](../img/musl-free-checks/slot.png)

The check against the null bytes is done by a small helper, `get_nominal_size()`, which `free()` calls on every chunk it frees:

*src/malloc/mallocng/free.c*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code>	<span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">start</span> <span class="o">=</span> <span class="n">g</span><span class="o">-&gt;</span><span class="n">mem</span><span class="o">-&gt;</span><span class="n">storage</span> <span class="o">+</span> <span class="n">stride</span><span class="o">*</span><span class="n">idx</span><span class="p">;</span>
	<span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">end</span> <span class="o">=</span> <span class="n">start</span> <span class="o">+</span> <span class="n">stride</span> <span class="o">-</span> <span class="n">IB</span><span class="p">;</span>
	<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)"><span class="n">get_nominal_size</span><span class="p">(</span><span class="n">p</span><span class="p">,</span> <span class="n">end</span><span class="p">)</span><span class="p">;</span></mark>
</code></pre></div></div>

*src/malloc/mallocng/meta.h*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code><span class="k">static</span> <span class="k">inline</span> <span class="kt">size_t</span> <span class="nf">get_nominal_size</span><span class="p">(</span><span class="k">const</span> <span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">p</span><span class="p">,</span> <span class="k">const</span> <span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">end</span><span class="p">)</span>
<span class="p">{</span>
	<span class="kt">size_t</span> <span class="n">reserved</span> <span class="o">=</span> <span class="n">p</span><span class="p">[</span><span class="o">-</span><span class="mi">3</span><span class="p">]</span> <span class="o">&gt;&gt;</span> <span class="mi">5</span><span class="p">;</span>
	<span class="k">if</span> <span class="p">(</span><span class="n">reserved</span> <span class="o">&gt;=</span> <span class="mi">5</span><span class="p">)</span> <span class="p">{</span>
		<span class="n">assert</span><span class="p">(</span><span class="n">reserved</span> <span class="o">==</span> <span class="mi">5</span><span class="p">)</span><span class="p">;</span>
		<span class="n">reserved</span> <span class="o">=</span> <span class="o">*</span><span class="p">(</span><span class="k">const</span> <span class="kt">uint32_t</span> <span class="o">*</span><span class="p">)</span><span class="p">(</span><span class="n">end</span><span class="o">-</span><span class="mi">4</span><span class="p">)</span><span class="p">;</span>
		<span class="n">assert</span><span class="p">(</span><span class="n">reserved</span> <span class="o">&gt;=</span> <span class="mi">5</span><span class="p">)</span><span class="p">;</span>
		<span class="n">assert</span><span class="p">(</span><span class="o">!</span><span class="n">end</span><span class="p">[</span><span class="o">-</span><span class="mi">5</span><span class="p">]</span><span class="p">)</span><span class="p">;</span>
	<span class="p">}</span>
	<span class="n">assert</span><span class="p">(</span><span class="n">reserved</span> <span class="o">&lt;=</span> <span class="n">end</span><span class="o">-</span><span class="n">p</span><span class="p">)</span><span class="p">;</span>
	<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)"><span class="n">assert</span><span class="p">(</span><span class="o">!</span><span class="o">*</span><span class="p">(</span><span class="n">end</span><span class="o">-</span><span class="n">reserved</span><span class="p">)</span><span class="p">)</span><span class="p">;</span></mark>
	<span class="c1">// also check the slot's overflow byte</span>
	<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)"><span class="n">assert</span><span class="p">(</span><span class="o">!</span><span class="o">*</span><span class="n">end</span><span class="p">)</span><span class="p">;</span></mark>
	<span class="k">return</span> <span class="n">end</span><span class="o">-</span><span class="n">reserved</span><span class="o">-</span><span class="n">p</span><span class="p">;</span>
<span class="p">}</span>
</code></pre></div></div>

`reserved` is the number of spare bytes. The two highlighted asserts are the two null bytes from the picture.

## Where the checks went

musl's `assert()` doesn't print anything. It calls `a_crash()`, which on most architectures is simply this:

*src/internal/atomic.h*

```c
/* used unless the architecture defines its own */
static inline void a_crash()
{
	*(volatile char *)0=0;
}
```

`a_crash()` writes to address 0, which typically causes the CPU to fault, thus killing the process. At least that's the intent. But in C, writing through a null pointer is undefined behaviour, and a compiler is allowed to assume that a correct program never does it. Starting with GCC 12, that assumption causes the compiler to remove the checks completely, in four steps:

1. **GCC looks at `a_crash()`.** Its only action is a write to address 0, which can't happen in a correct program. So as far as GCC is concerned, `a_crash()` does nothing.
2. **GCC looks at `get_nominal_size()`.** It reads memory, compares bytes, and on failure calls `a_crash()`, which does nothing. So the function has no side effects at all. In GCC's terms it's called a *pure* function: it only computes a number.
3. **`free()` calls it and ignores the number it returns.**
4. **GCC deletes the call.** A call with no side effects whose result is ignored is dead code in GCC's eyes. Every check implemented inside of `get_nominal_size()` never runs, it's simply dropped by the compiler.

GCC says as much in its own debug dumps for `free.c`, built with musl's release flags:

*gcc 14.2, aarch64: -fdump-tree-local-pure-const1 -fdump-tree-cddce1-details*

```
 local analysis of a_crash/21
   NULL memory access; terminating BB
Function found to be const: a_crash/21
...
Function found to be pure: get_nominal_size/47
...
Deleting : get_nominal_size (p_51(D), end_60);
```

Each step is allowed by the C standard, so this isn't a GCC bug. The issue here is that a crash routine that depends on undefined behaviour (writing to address 0) met a compiler that got better at reasoning about it. Clang on the other hand, doesn't make this inference and keeps the checks. `realloc()` and `malloc_usable_size()` call the same helper but use its result, so the checks survive there too. The idiom isn't special to musl either: in any C code built with GCC 12 or newer, a helper made only of checks like these, whose result is ignored, gets compiled away.

## What it means for security

On its own, deleting the checks won't introduce a vulnerability in the allocator, but those checks are there to detect some exploitation techniques. Without them, an attacker would still need a memory-safety bug in the program. What changes is how much a heap vulnerability can get away with and how easier exploitation becomes for the attacker on an affected build.

- **Heap overflows aren't caught at free().** On x86_64, writing past the end of a chunk and then freeing it kills the program. On aarch64 (and other affected archs), the program keeps going. These checks were never that good anyway: they only fire when the overflowing chunk is freed, and an attacker who can write arbitrary bytes can put the null bytes back. But they did stop the most common case, a string copied a few bytes too long.
- **One allocator rule stops being enforced.** The same helper is what makes `free()` refuse memory that musl marks as never freeable. Without it, freeing the wrong pointer, which used to stop the program, can release memory that's still in use.
- **New checks written the same way vanish too.** That's how I managed to find this issue. The check I added to test my mitigation idea was a helper made of asserts, and GCC deleted it the same way it was deleting musl's own checks.

The checks that protect the allocator's own bookkeeping are unaffected, including the secret that guards its metadata and the double-free check. They sit in code whose result `free()` uses.

## Unnoticed for four years

mallocng became musl's default allocator in musl 1.2.1, in August 2020. I ran the same test against the musl that Alpine Linux ships for aarch64, one release at a time to see how far back this goes:

| Alpine (aarch64) | musl | Built with | Overflow caught at free() |
|---|---|---|---|
| 3.13 | 1.2.2 | GCC 10.2 | caught |
| 3.15 | 1.2.2 | GCC 10.3 | caught |
| 3.16 | 1.2.3 | GCC 11.2 | caught |
| 3.17 | 1.2.3 | GCC 12.2 | missed |
| 3.19 | 1.2.4 | GCC 13.2 | missed |
| 3.21 | 1.2.5 | GCC 14.2 | missed |
| 3.23 | 1.2.5 | GCC 15.2 | missed |
| 3.25 | 1.2.6 | GCC 15.2 | missed |

Alpine 3.16 and 3.17 ship the same musl version, 1.2.3. What changed is the compiler that built it, GCC 11 to GCC 12. Building today's `free.c` with each compiler shows the same split: GCC 10 and 11 keep the call, GCC 12 deletes it. Every Alpine release for aarch64 since 3.17, released in November 2022, has shipped a `free()` without these checks.

It went unnoticed because nothing looked wrong:

- Correct programs behave exactly the same. The checks only matter once the heap has already been corrupted.
- The source never changed so no one had a reason to look at the code twice. The checks are missing only from the compiled code, and GCC gives no warning.
- x86_64, where most testing happens, has its own `a_crash()` and isn't affected. Neither are builds made with clang.

## Which architectures are affected

Any musl built with GCC 12 or newer, at `-O1` or above, for an architecture that uses the generic `a_crash()`:

`aarch64`, `loongarch64`, `m68k`, `microblaze`, `mips`, `mips64`, `mipsn32`, `or1k`, `powerpc`, `riscv32`, `riscv64`, `sh`.

These architectures define their own `a_crash()` in assembly, which GCC can't see inside, so their checks stay:

`arm`, `i386`, `powerpc64`, `s390x`, `x32`, `x86_64`.

## The patch

The fix is already in place thanks to Rich Felker's prompt response 🙂

The idea is to stop the compiler from proving that the crash can't happen.

*src/internal/atomic.h (by Rich Felker)*

```diff
 static inline void a_crash()
 {
-	*(volatile char *)0=0;
+	volatile char *p = 0;
+	__asm__("" : "+r"(p) : : "memory");
+	*p=0;
 }
```

Asm barriers for the win!

The empty `asm` statement takes the pointer and hands it back. It emits no instructions, but GCC has to assume it might have changed the pointer or touched memory. So GCC can no longer prove that the write goes to address 0, or that `a_crash()` does nothing. Its dump now says `memory asm clobber is not const/pure`, so both functions are now **impure**, and the checks stay where they are.

## Lesson of the day

**Test the allocator the way an attacker would.**

A hardening check is code that should never run in a correct program. Its only job is to fire once the heap is already corrupt, and that makes it invisible to ordinary testing. A test suite of correct programs passes whether the check is there or not, and so does every application that never corrupts its heap.

The only way to know a check works is to break the heap on purpose and make sure the program dies: overflow a chunk by one byte, free it twice, scribble on a header. That has to happen against the binary that ships, not the source. Here the source was right the whole time. The compiler, the optimisation level and the architecture decided whether the check existed.

Adversarial testing done on each architecture after each compiler upgrade, would have flagged the problem the first time musl was built with GCC 12, back in 2022.

Compilers and their shenanigans, am I right? 😅