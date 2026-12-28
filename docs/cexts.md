# CEXT V1

The boot module contains a version 2 index of V1 packages. The packer in
scripts/mmake/pack-cext-v1.py checks the dependency order. The loader in
src/cext/provider.rs validates the index, the ELF entry and all callback
addresses before starting an extension. Loaded extensions are trusted code
in the System domain. They cannot protect plaintext from that domain.

Before initial process creation mnu binds each channel to one published
boot interface or a platform exchange function. Conflicts fail closed.
The V1 host table retains its original prefix. Extensions check the size
before accessing synchronous frame loans, monotonic time and pinned pages.
A loan lasts only until submit returns. Pinned pages are reserved until reset,
including after a timeout. Each connection has a dedicated worker, generation and
bounded request frame. Only the initial process inherits the boot connection.
Additional platform devices have separate transferable endpoints. A driver
receives a send-only endpoint after the manager has checked its v2 declaration
and one-time launch values. Readiness requires a reply for the same instance
and generation. Ordinary v1 drivers receive no Domain connection.

The boot provider owns the System and Data sessions. A manager restart
replaces the management registration without remounting either volume.
The native x86 boot index requires virtqueue.cext. Its independent PIE
handles PCI discovery, queue notifications and DMA. The core service
interprets block configuration and commands in userspace. The provider
selects a unique boot ESP before enabling writes. Firmware without an ESP
identity is supported only on a single legacy disk. Observations of other
native disks cannot be used as writable session identifiers.

Partition management uses the explicit storage::management request. The
session manager checks the installer identity, prompts for the precise
operation, then forwards the approved request on the authenticated driver
control channel. Only an eligible non-boot mDriver device can accept such a
request. A consent-only portal query never submits an operation.
