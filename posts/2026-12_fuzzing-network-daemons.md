# Fuzzing network daemons: state, time and oracles

*Sakari Lukkari – December 2026*

I work with networks for a living, and in my own time I fuzz the open-source daemons that home, small-office and embedded networks run on: DHCP and DHCPv6 clients and servers, pppd, miniupnpd, a PTP implementation and libcsp (the CubeSat Space Protocol library). They have a lot in common. They are written in C, they are fed by whatever happens to be on the link, and they are poor targets for a "bytes in, parse, return" fuzzer.

This post covers what has worked for me and what has not. It is about technique, not results. A few of the resulting fixes are already public and I link to them at the end. Anything still in coordinated disclosure is left out.

The setup is deliberately simple: AFL++ and libFuzzer in network-less Docker containers, ASan/UBSan builds, a few commodity machines and a small Python orchestrator. I use an AI assistant (Claude) to help write harnesses and to do a first read of crash reports. Everything that leaves my machine I have reproduced and checked myself.

## 1. A daemon is a state machine, not a parser

The first harness most people write for a DHCP client is "take bytes, call the packet parser". That finds bugs in the option parser and very little else, because the interesting code only runs in specific states. An ACK is processed differently in REQUESTING, BOUND and REBINDING. A RECONFIGURE only matters after a lease exists. PPP authentication code only runs once LCP has reached the right phase.

So my harnesses take a **sequence of records**, not a single packet. For dhcpcd the input looks roughly like this:

```
byte 0     : configuration selector (index into a small table of option sets)
records    : [kind][dt][len_hi][len_lo][payload...]   (up to 64)
  dt       : seconds to advance the clock before this record; due timers fire
  kind & 7 : 0 DHCPv4  1 raw Ethernet  2 DHCPv6  3 Router Advertisement
             4 ARP  5 time only  6 jump to the next timer  7 link event
  kind & 0x80 : "fix-ups" – patch in our xid, chaddr, DUID, magic cookie
```

Two details made a big difference.

**Fix-up bits.** A random reply almost never has the right transaction ID and is dropped at the first check. One bit tells the harness to patch in the current xid, hardware address and cookie, so the fuzzer can choose between "valid enough to be processed" and "completely wrong". The same goes for DHCPv6 xids and DUIDs, and for pppd, where the harness computes correct CHAP/EAP responses so authentication can actually succeed.

**Mirror the real receive guards.** dhcpcd only reads its BPF socket while it has DHCP state for the interface. My first harness delivered packets regardless and "found" NULL-pointer crashes that cannot happen in the real program. If the daemon can't receive a packet in some state, the harness must not deliver it either.

## 2. Time and timers

Network daemons are mostly timers: retransmissions, lease renewals, T1/T2, announce intervals. With the real clock, most timer code is never reached, runs are not reproducible, and AFL's stability drops.

I wrap every time source at link time (`-Wl,--wrap=clock_gettime,--wrap=time,--wrap=gettimeofday`) and drive a fake clock from the input:

```c
static time_t fz_sec = 1000;

int __wrap_clock_gettime(clockid_t id, struct timespec *ts)
{
	ts->tv_sec = (id == CLOCK_REALTIME ? 1700000000 : 0) + fz_sec;
	ts->tv_nsec = 0;
	return 0;
}
```

For daemons built around an event loop, I compile the real `eloop.c` into the harness and add two small helpers: one fires every timer that is due at the fake time, the other reports how long until the next one. No `ppoll()` is involved.

```c
/* fire all timers that are due at the (fake) current time */
int fz_eloop_fire(struct eloop *e, int max)
{
	struct eloop_timeout *t;
	int n = 0;
	while (n < max && (t = TAILQ_FIRST(&e->timeouts)) != NULL) {
		eloop_reduce_timers(e);
		t = TAILQ_FIRST(&e->timeouts);
		if (t == NULL || t->seconds || t->nseconds)
			break;
		TAILQ_REMOVE(&e->timeouts, t, next);
		t->callback(t->arg);
		TAILQ_INSERT_TAIL(&e->free_timeouts, t, next);
		n++;
	}
	return n;
}
```

The record type "jump to the next timer" just adds `fz_eloop_next()` to the clock and fires. With that one record type the fuzzer can reach lease expiry, rebinding and retransmit exhaustion within a few records, without having to guess a `dt` of exactly the right size.

On the PTP target, stability sat around 80 % until I found `CLOCK_MONOTONIC` reads I had missed; wrapping those took it to 99 %. Also wrap `getpid()` (it ends up in script environments), `arc4random*` and process spawning. One trap: `--wrap=waitpid` also wraps the AFL++ forkserver linked into the same binary. My fake returned immediately for every pid, AFL read the coverage map while the child was still running, and stability fell to almost zero. The wrapper now fakes only the harness's own script pid.

## 3. Resetting state: persistent mode, snapshots or fork

Persistent mode is fast, but only works if every iteration starts from the same state. Daemons keep state in globals, static locals and long-lived heap structures. I have used three approaches:

- **Fork per input** (`AFL_FUZZER_LOOPCOUNT=1` or plain forkserver) when the harness runs something close to the real `main()`. One persistent harness that did this ran at 15 execs/s, leaked gigabytes and had 62 % stability; one process per input gave ~370 execs/s and 100 %.
- **Explicit reset functions** that clear the lists the daemon builds up (peers, timers, statistics). You are done when stability stops improving.
- **Snapshots of all writable globals.** For libcsp a forced include puts every writable global and static of the library into named sections:

```c
/* fz_csp.h, -include'd into every library translation unit */
#pragma clang section bss="fz.csp.bss" data="fz.csp.data"
```

Marker objects linked first and last give the boundaries; the harness copies the sections after init and restores them before every input (dots in the names keep ASan's redzones). `__noinit` is redefined to nothing so the buffer pool and connection table are included. The whole stack resets in microseconds. Whatever the method, run the full corpus through the reproducer afterwards: a reset bug shows up as a crash only on the second input.

## 4. Logic oracles

ASan finds memory errors, but many network daemon bugs that matter are not memory errors. They are cases where the daemon accepts something it should reject. Fuzzers find these easily. They just don't report them, because nothing crashes.

So each harness has a few **oracles**: invariants checked after every record, which call `abort()` when they break. The helper is small:

```c
static inline void fz_oracle(const char *name)
{
	fprintf(stderr, "ORACLE: %s\n", name);   /* triage keys on this line */
	if (!getenv("FZ_ORACLE_NO_ABORT"))
		abort();
}
static inline void fz_oracle_reached(const char *name)
{
	if (getenv("FZ_ORACLE_STATS"))
		fprintf(stderr, "ORACLE-REACH: %s\n", name);
}
```

`fz_oracle_reached` matters more than it looks. An oracle that never fires might mean the code is correct, or it might mean the fuzzer never reached the precondition. Before I trust a zero, I run the corpus with stats enabled and count how many inputs met the precondition.

Some of the oracles I use, with the rule each one is based on:

| Target | Invariant (abort if violated) | Source |
|---|---|---|
| DHCPv4 client | a reply with the wrong xid changes the lease | RFC 2131 §4.4.1 |
| pppd | the link reaches the network phase with `auth` required but no successful PAP/CHAP/EAP | pppd's own auth logic |
| pppd | IP traffic opens while MPPE is required but CCP has not negotiated it | `require-mppe` semantics |
| UPnP eventing | a NOTIFY callback connects to an address other than the subscriber's | CallStranger (CVE-2020-12695) |
| SSDP | a reply is sent to a source outside the LAN | daemon's own LAN check |
| CSP router | one packet keeps the router busy for more than N work iterations | loop oracle |

A **loop oracle** beats a timeout for "this never terminates": after the input, the harness runs the router until its queues are empty and aborts after 4096 iterations, giving a clean, minimisable crash instead of a timing-dependent hang.

Rules: every oracle cites an RFC section or documented behaviour; the harness sets the configuration the invariant depends on (`auth`, `require-mppe`); already-reported issues are masked behind a flag; and a firing oracle is only a hypothesis until reproduced against a normal build in a real network namespace.

## 5. CMPLOG and coverage-guided harness work

Protocols are full of magic values: DHCP's magic cookie, option codes, PPP protocol numbers, TLV types, HMAC flags. I build a separate CMPLOG binary (`AFL_LLVM_CMPLOG=1`, without sanitizers) for one instance in each campaign. I also keep a dictionary per protocol, generated from the headers. Seeds are written with the project's own encoders where possible: for libcsp a tiny program uses the library's send functions to produce valid frames.

The bigger gains have come from reading coverage reports (`llvm-cov` over the queue) and fixing the harness, not from more CPU. Two examples from the miniupnpd harnesses (now in [miniupnp#974]):

- The permission-rule code was at 1.5 % coverage because the default configuration had no rules. Adding a few allow and deny rules in the harness's init raised it to 37 %.
- A broad `deny 0-65535` rule then made the PCP harness about 140 times slower, because a denied MAP request scans the whole port range. I checked whether that was a vulnerability: it is a bounded in-memory comparison, so no. Rules are now enabled by one input bit, so most executions stay fast.

My orchestrator watches for plateaus: a campaign whose instances have found no new paths for a set number of hours gets stopped, and the next queued target takes its cores. When a target plateaus, I usually do another coverage pass before moving on.

## 6. Triage: real bugs, slow inputs and harness bugs

Most crashes from a new harness are harness bugs. My pipeline:

1. Re-run the input with the ASan/UBSan reproducer in a container with no network and all capabilities dropped.
2. Build a signature from the error type and the top three frames, and drop duplicates.
3. Minimise with `afl-tmin` (`-H` for hangs), within a time budget per run.
4. Write up: is it reachable from the network in a default or common configuration, or does it depend on something only the harness does?

**Hangs need their own handling.** An AFL hang only means "slower than the timeout". I re-run each one under `timeout -s ABRT 10`: if it finishes, it was just slow; if it aborts, the stack shows where it is stuck. A public example is [dhcpcd#772], where releasing a DHCPv6 lease with several addresses never finishes because the walk appends copies to the list it is walking.

The usual harness artifacts, all of which I have hit:

- delivering packets in states where the real daemon has no socket open (section 1);
- debug-only `assert()`s. Build like the release does: dhcpcd's configure adds `-DNDEBUG`;
- stubs that return values the real OS never would;
- reset bugs (crashes only on the second input);
- crashes that require configuration a user cannot set, or can only set as root.

I once sent a patch for undefined behaviour reachable only by an administrator writing an out-of-range value over a local management socket. It was declined, reasonably: that is not a security boundary. Now I only report what can be triggered from outside: a packet on the link, a LAN client, a peer.

## 7. A hypothesis lab: code review claims as experiments

Fuzzing is not the only input. I also read code, and an AI assistant reviews one target per night. Most review "findings" are wrong: they misread a guard, miss a configuration dependency, or describe behaviour the RFC allows.

So I treat every review claim as a **hypothesis** that has to pass an experiment before anyone spends more time on it:

- Each claim becomes a `koe.sh` ("koe" is Finnish for experiment) that builds the real program, sets up network namespaces with veth pairs, sends raw packets from a short Python script, and checks the result. Optionally it comes with a `fix.patch` and the expected outcome.
- The script follows a fixed contract: `koe.sh orig|fixed` exits 0 if the claimed behaviour happened, 10 if it did not, and anything else if the experiment itself failed.
- It runs in an isolated container: no network, all capabilities dropped except what netns setup needs, `no-new-privileges`, source mounted read-only, with memory, CPU and time limits.
- The unmodified source runs three times, and the patched source three times if there is a patch.
- **Confirmed** = original 3/3 and fixed 0/3. **Refuted** = original 0/3 with a working experiment. Anything else is **unclear** and needs a person.

The assistant may write the experiment but never runs it; the orchestrator does. If the patch doesn't change the result, the experiment is probably measuring something else. Most hypotheses come back refuted or unclear, and those never reach a maintainer.

## 8. Reporting

What I try to do every time:

- **Check the project's policy first:** SECURITY.md, CONTRIBUTING, the patch guide. Some want security reports privately, mailing-list projects want inline `git send-email` patches, many require a human `Signed-off-by`, and some have explicit rules on AI-written reports and comments, which apply even if you verify everything yourself.
- **Send a fix with the report**, a reproducer that runs in a minute (often one packet in hex), and the configuration needed. Say what you didn't test.
- **Keep it short.** Maintainers are drowning in automated reports; three paragraphs and a patch get read.
- **Don't send what you haven't reproduced outside the harness.**

Public items so far (all still open for review as I write this, 2 December 2026):

- miniupnpd: fuzz targets for HTTP/SOAP and PCP/NAT-PMP – [miniupnp#974]
- odhcp6c: memory leak when promoting a server candidate – [odhcp6c#183]
- dhcpcd: undefined behaviour in option concatenation and DHCPv6 retransmission jitter – [dhcpcd#771]; release loop with multiple DHCPv6 addresses – [dhcpcd#772]
- pppd: NULL EAP type name in the packet printer – [ppp#670]; CBCP option walking – [ppp#671]; runtime testing of another contributor's compile-tested fixes – [ppp#664]
- libcsp: packets with the loopback address from another interface loop forever – [libcsp#1055], fix in [libcsp#1056]

In short: write oracles with the harness, wrap time on day one, treat stability under 95 % as a harness bug, and trust nothing you haven't seen happen against a normal build.

[miniupnp#974]: https://github.com/miniupnp/miniupnp/pull/974
[odhcp6c#183]: https://github.com/openwrt/odhcp6c/pull/183
[dhcpcd#771]: https://github.com/NetworkConfiguration/dhcpcd/pull/771
[dhcpcd#772]: https://github.com/NetworkConfiguration/dhcpcd/pull/772
[ppp#670]: https://github.com/ppp-project/ppp/pull/670
[ppp#671]: https://github.com/ppp-project/ppp/pull/671
[ppp#664]: https://github.com/ppp-project/ppp/pull/664
[libcsp#1055]: https://github.com/libcsp/libcsp/issues/1055
[libcsp#1056]: https://github.com/libcsp/libcsp/pull/1056
