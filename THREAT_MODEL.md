# lantern-kernel — Threat Model

Inherits the [system threat model](https://github.com/lantern-os/lantern-docs/blob/main/wiki/Threat-Model.md). The kernel is the
**core of the TCB**: any flaw here is, by definition, maximum severity, because every other
guarantee in LanternOS rests on the kernel being correct.

## Assets (kernel-specific)
- Integrity of kernel objects (CNodes, endpoints, untyped, page tables, TCBs).
- Integrity of the capability check on every syscall.
- Isolation between address spaces.
- Correctness of IPC (no message confusion, no leakage across endpoints).
- **A `Frame` deliberately shared between exactly two VSpaces**
  ([ADR-0022](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0022-confined-service-model-and-call-transport.md) Part 2,
  `MAX_FRAME_MAPPINGS == 2`) — the one designed exception to "isolation between address
  spaces" above. Its contents are no more sensitive than the arguments already crossing
  that one `(runtime, service)` boundary; the kernel's job is only to enforce the *count*
  (never a third VSpace), not the content discipline on top of it (that's each service's
  own copy-in-before-validate rule, [RFC-0019](https://github.com/lantern-os/lantern-rfcs/blob/main/rfcs/0019-confined-service-call-protocol.md)).

## Adversaries
- Any confined user-space component (service, app, or agent) issuing crafted syscalls.
- A compromised driver attempting privilege escalation into the kernel.
- (Hardware/physical adversaries are handled at the [system level](https://github.com/lantern-os/lantern-docs/blob/main/wiki/Threat-Model.md).)

## Threats and mitigations
| # | Threat | Mitigation |
| --- | --- | --- |
| K1 | Capability forgery / amplification | Caps live only in kernel-managed CSpaces; rights checked every op; `mint` is monotone (attenuation only). Machine-checked, within bounds ([RFC-0037](https://github.com/lantern-os/lantern-rfcs/blob/main/rfcs/0037-formal-verification-first-properties.md)/[ADR-0042](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0042-kani-proofs-of-the-kernel.md)): no system call amplifies or forges a capability, a capability moves over IPC only with `GRANT` and exactly as sent, and a lookup reads only the caller's own CSpace. |
| K2 | Confused-deputy via syscall | Designation = authority; the kernel acts only on caps the caller holds. |
| K3 | Memory corruption in the kernel | Safe Rust; `unsafe` isolated, justified, reviewed. Machine-checked, within bounds (RFC-0037): no system call or trap panics, overflows or indexes out of bounds, and every one keeps the kernel's well-formedness invariant, which debug builds also check at run time. A kernel stack overflow is caught: `lantern-hal`'s trap stack has a canary checked after every trap ([ADR-0036](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0036-storage-a-block-driver-and-the-store-on-disk.md)), since safe Rust can't prevent one. |
| K4 | Kernel memory exhaustion | No post-boot kernel heap; all object memory from accounted user untyped. |
| K5 | IPC message confusion / leakage | Typed message transfer; badged endpoints; shared mutable state is a deliberate, capped exception (K9), not the default. |
| K6 | DMA bypass of isolation by a driver | IOMMU confinement, programmed once by boot, outside the kernel ([RFC-0040](https://github.com/lantern-os/lantern-rfcs/blob/main/rfcs/0040-iommu-confined-drivers.md)/[ADR-0045](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0045-iommu-confined-drivers.md)): on the K3, and QEMU with an IOMMU, the disk reaches only its driver's DMA memory. **Not mitigated on QEMU `virt` without an IOMMU, or for devices no IOMMU covers** ([ADR-0036](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0036-storage-a-block-driver-and-the-store-on-disk.md)): the block driver is trusted with all memory. Only a Frame from a DMA `Untyped`, which boot gives a driver alone, reveals its physical address, so no other program can aim a device. On RFC-0023's checklist. |
| K7 | Interrupt-path escalation | IRQs delivered only to holders of the IRQ capability, as notifications ([ADR-0031](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0031-interrupt-delivery-timer-and-idle.md)). Only boot code creates an `IrqHandler`; it isn't retypable from memory. Interrupts are taken only from U-mode, never while the kernel runs. |
| K8 | Timing/covert channels between components | Acknowledged; partial mitigation via scheduling isolation; not fully solved (see non-goals). |
| K9 | A shared `Frame`'s two mappers racing/corrupting each other's view of it (ADR-0022 Part 2) | `MAX_FRAME_MAPPINGS == 2` caps this to exactly the designed `(runtime, service)` pair, never a third party; the kernel enforces only that cap — content-level races are each service's own responsibility (copy-in before `check_access`/before operating, RFC-0019's mitigation, not a kernel one). |
| K10 | An interrupt storm from a device | The line stays claimed from delivery until the driver's `Ack`, so a storm costs one delivery per acknowledgement, and at most 8 claims are handled per trap (ADR-0031). |
| K11 | A program that spins, or a driver that never acknowledges | A 10 ms slice preempts every thread, so a spin slows the system instead of stopping it. A driver that never acks silences only its own line (ADR-0031). |
| K12 | A clock as the raw material of timing side channels | Time is a capability: only a holder of a `Deadline` can read it, and `scounteren` stays clear so U-mode can't `rdtime` ([ADR-0033](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0033-deadlines-and-a-capability-clock.md)). Holders can still time their own operations. |
| K13 | A faulting program stopping the system | A U-mode fault suspends only that thread, records it, and signals its fault notification; a trap from S-mode still parks, since that's a kernel bug ([RFC-0030](https://github.com/lantern-os/lantern-rfcs/blob/main/rfcs/0030-process-lifecycle-faults-and-reclamation.md)/[ADR-0034](https://github.com/lantern-os/lantern-rfcs/blob/main/adr/0034-process-lifecycle-faults-and-reclamation.md)). |
| K14 | A program seeing memory or objects another left behind | The kernel zeroes every RAM Frame on retype; `Reset` nulls every capability to what it destroys, in every CNode, and unwinds every queue and binding. The holder of an `Untyped` can destroy everything made from it, including a Frame mapped into another program, so a service's shared Frames never come from an app's memory. |
| K15 | A stale TLB entry outliving an unmap | `Map`, `Unmap` and `Reset` flush when they change the running table; every other table is flushed when it's activated. |

## TCB posture
The kernel commits to staying minimal: each addition is an RFC-level decision carrying a
verification cost. `unsafe` density is a tracked metric.

## Non-goals (kernel level)
- Microarchitectural side channels (Spectre-class) are tracked, not claimed defeated.
- Hardware below the kernel (firmware/silicon implants) — see the system threat model.

## Verification intent
The capability-check and IPC fast-path are the highest-priority candidates for machine-checked
proof (Roadmap Phase 3+).
