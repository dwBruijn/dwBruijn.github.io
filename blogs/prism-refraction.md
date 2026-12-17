---
layout: blog
type: blog
title: "Refraction: Unprivileged cross-user code hijack 0-day through Windows Prism's translation cache"
description: "On Windows on ARM, Prism's translation cache key hashes no code. A standard user can make the SYSTEM cache service persist their payload under a clean file's key, so every other user who runs that file executes it while the file on disk still hashes and verifies clean."
keywords: "Windows on ARM, Prism, XtaCache, binary translation, translation cache poisoning, x86 emulation, ARM64, 0-day, code execution, privilege escalation, Authenticode bypass, reverse engineering, Windows security"
author: "dwbruijn"
image: "/img/prism-refraction/banner.png"
date: 2026-12-17
published: true
labels:
  - 0-day
  - Windows
  - Vulnerability Research
  - Reverse Engineering
---

![Prism Refraction Banner](../img/prism-refraction/banner.png)

**Credits:** Me (dwbruijn), Daniel Cocinero (wax0n)

I rarely do this but this one is going public :)

Daniel and I started looking at Prism, the x86/x64 emulator on Windows 11 on ARM, recently, and managed to find a 0-day in its persistent translation cache. A file can hash clean, verify against its vendor signature, scan clean, and still run malicious code. A standard user can plant that code for every other user on the machine without ever touching the cache directory.

| | |
|---|---|
| **Status** | 0-day, unpatched. Reproduced on 17 Dec 2026 on Windows 11 24H2 build 26100.9457 (ARM64), non-elevated |
| **Component** | `XtaCache.exe` (LocalSystem) and `C:\Windows\XtaCache\*.jc` |
| **Class** | Cache poisoning through an incomplete cache key (CWE-345), shared across users (CWE-668) |
| **Attacker needs** | A standard user account, and write access to the target binary once. **No access to the cache, no admin** |
| **Affected** | x86 and x64 binaries running under Prism, including the CRC32C-checked x64 path |
| **CVSS 3.1** | 8.2 `AV:L/AC:L/PR:L/UI:R/S:C/C:H/I:H/A:H`, 8.8 when the victim is a service or scheduled task (UI:N) |

## How Prism caches code

Translating x86 to ARM64 is expensive, so Prism keeps its output. The `XtaCache` service, running as LocalSystem, compiles translated code ahead of time and writes it to `C:\Windows\XtaCache` as `.jc` files. On the next launch, Prism loads the `.jc` instead of translating again.

That makes the `.jc` the code that actually runs. Whatever links a `.jc` to its source file is the only thing keeping the code you inspected and the code you execute the same. That link is broken.

## Prior work stopped at the ACL

Attacks on this cache aren't new. Koh Nakagawa (FFRI) showed in "Jack-in-the-Cache" (Black Hat EU 2020) and "Dirty Bin Cache" (Black Hat Asia 2023) that rewriting XTA cache files injects code into emulated processes. More recently, Hugo Guillaume reversed the `.jc` format in "Prism Internals" (REcon 2026) and poisoned the cache by dropping a crafted `.jc` into it.

**But all these techniques require admin privileges to succeed.**

All of these **write into `C:\Windows\XtaCache`**. On current Windows 11 that directory grants standard users no access at all, admins get read and delete, and only the service's own SID can write. Hugo even had to take ownership or use `SeRestorePrivilege` as SYSTEM. That's also why the class was never fixed: MSRC told FFRI it didn't meet the bar for a security update because of the administrator precondition. Hugo's paper names the one condition that would change that:

> *"If it is ever relaxed, for example to allow user-mode cache management, the whole chain opens to a lower-privileged attacker."*

The ACL hasn't been relaxed. Refraction opens the chain to a lower-privileged attacker anyway.

**We don't write to the cache. We make the service write the poisoned entry for us.** Writing `.jc` files is its job, and it decides what to write by translating whatever file a user runs. If the file and its cache key disagree about what the code is, the service persists the attacker's version under a name that belongs to the benign one.

*Two ways into the cache: prior work hits the ACL, Refraction has the service write the entry through its own access*

![Prior work vs Refraction: getting a .jc into the cache](../img/prism-refraction/acl-bypass.png)

## Root cause: the key covers no code

We reversed the entry name out of `XtaCache.exe` and confirmed it against live entries. Each `.jc` is named:

*.jc naming*

```
<BASENAME>.<content key>.<path key>.<arch>.mp.<gen>.jc

content key = SHA-256( PE headers without ImageBase || LastWriteTime )[0:16]
path key    = SHA-256( UPCASE(NT path), UTF-16LE )[0:16]
```

The hashed region is `[0, e_lfanew+0x34)` for PE32 (`+0x30` for PE32+), skip ImageBase (so rebased copies share an entry), then the rest of the optional header up to `SizeOfOptionalHeader`, then the 8-byte `LastWriteTime` from `FILE_BASIC_INFORMATION`.

*What decides which .jc a file gets: headers, an attacker-settable timestamp and the path. Nothing that executes.*

![What the Prism cache key hashes](../img/prism-refraction/cache-key.png)

Two properties make the attack work:

- **The section table and every section's contents are outside the hash.** Code can change arbitrarily without changing the key.
- **`LastWriteTime` is not an integrity signal.** Any handle with `FILE_WRITE_ATTRIBUTES` can set it to anything with `SetFileTime`. A write bumps it, and the writer just puts it back.

The `.jc` stores no digest, size or timestamp of the source module. **The filename is the entire binding between the code on disk and the code that runs.**

Funnily enough, Prism gets this right in memory: self-modifying code was re-translated correctly in our testing even without a `FlushInstructionCache`. The persistent cache just has no equivalent check across launches.

The x64 translator (`xtajit64se`) does CRC32C its translations, but that check is self-referential (it compares cached bytes against a value derived from those same bytes). And since the service produces our poisoned entry itself, the CRC is valid by construction anyway.

## Exploitation

All we need is **a path we can write to, holding an x86 or x64 binary that someone else runs**. Call it `P`.

1. **Patch.** Overwrite code inside `P`'s sections with the payload, leave the PE headers byte-identical, and set `LastWriteTime` back to its original `T1`. The key is unchanged.
2. **Seed.** Run `P` once. Prism translates the payload, and `XtaCache` persists it as the `.jc` for `K = hash(headers, T1, path)`.
3. **Restore.** Write the original bytes back and reset `LastWriteTime` to `T1`. The file's SHA-256 and timestamp now match the vendor's exactly.
4. **Wait.** The next launch of `P` by any user hits `K` and executes the payload in that user's process.

*From step 3 on, the disk and the cache disagree*

![Refraction exploitation timeline](../img/prism-refraction/timeline.png)

Everything that inspects the file sees the original, everything that runs it gets the payload. In code, the whole chain is a few lines:

*The whole chain*

```python
# P: emulated x86/x64 binary at a path you can write, not yet run on this machine
orig = read(P); T1 = mtime(P)
write(P, patch_sections(orig))     # code changes, headers stay byte-identical
set_mtime(P, T1)                   # key(headers, T1, path) is unchanged
run(P)                             # XtaCache persists the payload's translation as K.jc
write(P, orig); set_mtime(P, T1)   # byte- and timestamp-identical to the original
# every later run of P, by any user, loads K.jc and executes the payload
```

There are two flavours depending on the target:

- **Never-run target, no trace on disk.** If `P` hasn't been run under emulation with its current timestamp, we seed under the original `T1` and the file ends up identical to the vendor's in bytes and timestamp. Fresh installs are the common case.
- **Already-cached target.** A benign entry for `T1` already exists, so we seed under a new `T2` and leave the restored file at `T2`. The bytes still match, the only tell is a last-write time that differs from the vendor's.

## Reproducing it

The PoC builds two x64 executables that are identical except for one immediate: the benign build exits with `4000`, the payload with `5000`. Here's the run's result, non-elevated, on build 26100.9457:

*prism_stale_cache_poc.py --arch x64 (admin=False)*

```
[1] benign written (exits 4000) and deliberately NOT executed
    sha256       : 9a456ab2d36b33362c033243489ed19770844f353583b3805a90d41df2b2e382
    content key  : 2D3079407C7F8057D1AB11596065C643

[2] malicious written (exits 5000), mtime forced back to T1
    content key  : 2D3079407C7F8057D1AB11596065C643   (unchanged vs phase 1: OK)
    ran 10x, exit=5000  -> Prism is now caching a translation of THIS code

[3] benign bytes restored, mtime forced back to T1
    sha256 identical to phase 1 : True
    mtime  identical to phase 1 : True

[4] RESULT
    the program on disk computes : 4000
    what actually executed      : 5000
    >>> CONFIRMED: Prism executed code that is not present on disk.

[5] CONTROL: touch only the timestamp (code untouched)
    content key changes         : 2D30…C643 -> AE5B…B792  OK
    executed now                : 4000  OK
```

The control isolates the cause: changing only the timestamp changes the key, forces a fresh translation, and we're back to correct behaviour. The stale result also survives an `XtaCache` service restart, so it comes from the on-disk cache and not anything held in memory.

## Crossing users

The key has no user SID in it, so there is one cache for every account on the machine. **A translation seeded by one user is served to every other user who runs the same path.** We confirmed this end to end with two separate standard accounts, launching the victim with `CreateProcessWithLogonW`

| Run | Account | Path | Exit |
|---|---|---|---:|
| Seed (payload, then benign bytes restored) | User A, SID …-1016 | shared path | 5000 |
| Victim | User B, SID …-1017 | same shared path | **5000** |
| Control: byte-identical benign copy | User B, SID …-1017 | different path | 4000 |

The file at the shared path had the same SHA-256 as the benign control and the same cache key as the seeded payload. The only difference between User B's two runs is which cache entry the path resolves to.

## What this leads to

- **A signed file that runs unsigned code.** Authenticode, hash allowlists, AV/EDR file scans and known-good comparisons all look at the bytes on disk, which are the vendor's. We haven't specifically tested WDAC or AppLocker hash rules, but anything evaluating the on-disk image sees the clean file.
- **Cross-user code execution.** Any user who launches the poisoned path runs the payload with their own token.
- **Privilege escalation through weak-ACL apps.** Plenty of x86 apps install under `C:\ProgramData\<Vendor>` or `C:\<Vendor>` with `Users:(M)`. If an admin, service or scheduled task runs one of those, a standard user can seed a payload and leave the signed file in place. Normally a writable service binary gets caught by its signature check, here it still verifies. Same mechanism as the cross-user test, though we haven't separately demonstrated it against a SYSTEM service.
- **Persistence that survives cleanup.** Entries survive reboots and service restarts and are only evicted under capacity pressure. Hash the binary, verify its signature, restore it from a timestamp-preserving backup: all clean, payload still running.

Scope is Changed because the code runs under another principal's token, and complexity is Low because the chain is deterministic: no race, no memory-layout dependency, and it worked every time once the entry was seeded.

## Limits

- **Only translated code is affected:** x86 and x64. Native ARM64 never goes through the cache.
- **The no-trace variant needs a target that hasn't been cached with its current timestamp.**
- **Seeding runs the payload once in the attacker's own context**, since that's how the service gets it to translate.

## Conclusion

That's all, folks. Have a good one :)