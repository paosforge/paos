;; MODULE dev/net/rtl8126
;; LAYER 3
;; EXPORTS rtl8126_link_rearm_counts, rtl8126_link_live, rtl8126_witness, e5000b_hw_bringup, e5000b_recover, e5000b_dev, e5000b_mac, e5000b_devid, e5000b_hw_ok, e5000b_mac_ok, e5000b_rings_ok, e5000b_iso_ok, e5000b_link_up, e5000b_link_speed, e5000b_rx_frames, e5000b_tx_frames, e5000b_matches, rtl8126_frame_stats, rtl8126_attach_snapshot, rtl8126_carrier_ready, rtl8126_carrier_read, rtl8126_carrier_write, rtl8126_carrier_link, rtl8126_carrier_advertise, rtl8126_terminal_quiesce
;; IMPORTS boot/native_driver_gate, net/netdev, bus/pci, bus/hal, core/dma, core/time, boot/serial, dev/net/e1000e, bus/pci_claim, hv/nic_assignment, hv/pci_assign
;; CAPS mmio dma
;; OWNER saga:net
%include "boot/native_driver_gate.inc"
%include "dev/net/realtek_link_rearm.inc"
; ============================================================================
; dev/net/rtl8126.asm — Realtek RTL8126 / Killer E5000B (5 GbE)
; native backend behind the netdev_ops class seam.
;
; RCQ-31 clean-room chip protocol, independently implemented from pinned ISC
; OpenBSD rge sources and the contract in
; gauntlet_v2/docs/CLEANROOM_RTL8126_SPEC.md. Section 5 binds every chip fact,
; source hash, initialization facts and host control. R16 replaces inherited
; state with the pinned MAC_R26 complete attach/PHY/MAC sequence. R9 programs
; the bounded BSD single-queue MAC setup on every arm/recovery instead of
; inheriting another OS's RSS/queue/config state.
; Kept glue: PCI discovery (exactly one 10ec:5000 or 10ec:8126 on
; any bus), memory/bus-master enable, BAR2, the DMA rings and buffers, netdev
; registration at PRIO_NATIVE+1 with NETDEV_F_ADDR_MSI, the recovery rung, the
; bounded link wait, frame statistics, the diag line and the markers. Absent
; (QEMU / no supported chip) the path is unchanged: [netdev.rtl8126.absent], nothing
; registers. Host controls are preflight; the native path still needs MSI proof.
;
; BSD source notices retained for the pinned OpenBSD protocol reference:
; if_rge.c: Copyright (c) 2019, 2020, 2023-2025 Kevin Lo <kevlo@openbsd.org>
; if_rgereg.h: Copyright (c) 2019, 2020, 2025 Kevin Lo <kevlo@openbsd.org>
;
; Permission to use, copy, modify, and distribute this software for any
; purpose with or without fee is hereby granted, provided that the above
; copyright notice and this permission notice appear in all copies.
;
; THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
; WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
; MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR
; ANY SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
; WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN
; ACTION OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF
; OR IN CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
; ============================================================================

%include "core/abi/pci_claim.inc"
%include "core/abi/rtl8126_attach.inc"

; All externally reachable hardware producers use one nonblocking admission.
; Terminal owns it forever after latching; ordinary returns release only theirs.
%macro R26_TERMINAL_PRODUCER 1
    cmp byte [rel rtl8126_gone],0
    jne %%bad
    cmp byte [rel rtl8126_terminal_latched], 0
    jne %%bad
    mov al, 1
    xchg al, [rel rtl8126_terminal_gate]
    test al, al
    jnz %%bad
    lea rsp, [rsp-8]                ; preserve active return flags/CF
    call %1
    lea rsp, [rsp+8]
    mov byte [rel rtl8126_terminal_gate], 0
    ret
%%bad:
    mov rax, -1
    ret
%endmacro
%macro R26_TERMINAL_CLOSED 0
    cmp byte [rel rtl8126_gone],0
    jne %%bad
    cmp byte [rel rtl8126_terminal_latched], 0
    je %%open
%%bad:
    mov rax, -1
    ret
%%open:
%endmacro


; --- Killer E5000B / RTL8126 PCI identity ---------------------------------------
E5B_VENDOR        equ 0x10EC          ; Realtek
E5B_DEVID         equ 0x5000          ; Killer E5000B (RTL8126 5GbE)
E5B_VENDEV        equ 0x500010EC      ; pci_scan callback ECX form: vendor low16 | device high16
R26_VENDEV        equ 0x812610EC      ; plain Realtek RTL8126; same MAC-version sequence

; ==== CLEANROOM CONSTANTS (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R0 ====
; [OH] if_rgereg.h at e574c2d36cbcacf2556088879be336775e80154b.
; Offsets L23-64, bits L84-172, layout L212-286, config L399/L403.
E5B_DESC_SIZE     equ 32
R26_MAC0         equ 0x00
R26_MAC4         equ 0x04
R26_TX_BASE_LO   equ 0x20
R26_TX_BASE_HI   equ 0x24
R26_CMD_DWORD    equ 0x34            ; command byte at +3
R26_IMR         equ 0x38
R26_ISR         equ 0x3C
R26_TXCFG       equ 0x40
R26_RXCFG       equ 0x44
R26_EECMD       equ 0x50            ; low byte
R26_PHYSTAT     equ 0x6C            ; low word, read only
R26_TXSTART     equ 0x90            ; low word
R26_MACOCP      equ 0xB0
R26_RXMAX_DWORD equ 0xD8            ; RXMAXSIZE word at +2
R26_RX_BASE_LO  equ 0xE4
R26_RX_BASE_HI  equ 0xE8
R26_PPSW_DWORD  equ 0xF0            ; PPSW byte at +2
R26_RSS_CTRL    equ 0x4500          ; low byte
R26_RXQUEUE     equ 0x4800          ; low word
R26_RX_ACCEPT   equ 0x3F
R26_RX_GATE     equ 0x00080000
R26_RESET       equ 0x10000000
R26_ENABLE      equ 0x0C000000
R26_CFG_UNLOCK  equ 0xC0
R26_TX_CONFIG   equ 0x03000700
R26_RX_CONFIG   equ 0x41200D00
R26_RX_FILTER   equ 0x0A            ; individual + broadcast, no multicast
R26_RX_MAX      equ 1522            ; single buffer, VLAN frame including FCS
R26_OWN         equ 0x80000000
R26_EOR         equ 0x40000000
R26_TX_SOF_EOF  equ 0x30000000
R26_RX_SOF_EOF  equ 0x03000000
R26_RX_ERROR    equ 0x00100000
R26_RX_LENGTH   equ 0x3FFF
R26_RX_OVERFLOW equ 0x50            ; descriptor unavailable / FIFO overflow
R26_RX_ADDR     equ 16
R26_RX_EXT      equ 24
R26_RX_CMD      equ 28
R26_LINK        equ 0x0002
R26_SPEED_10    equ 0x0004
R26_SPEED_100   equ 0x0008
R26_SPEED_1000  equ 0x0010
R26_SPEED_2500  equ 0x0400
R26_SPEED_5000  equ 0x1000
R26_SPEED_10000 equ 0x4000
; ==== END CLEANROOM CONSTANTS ====

; routine result codes (kept glue <-> CLEANROOM ROUTINES)
E5B_TX_SENT       equ 0               ; e5000b_tx_frame: the chip completed the frame
E5B_TX_BUSY       equ 1               ;   slot still chip-owned: nothing copied, nothing written
E5B_TX_TIMEOUT    equ 2               ;   posted, not completed within the bound
E5B_RX_BAD        equ -1              ; e5000b_rx_desc: completed but refused (error / multi-desc / length)
E5B_RX_EMPTY      equ -2              ;   the chip still owns the slot
; ring geometry (PaOS choices)
E5B_NUM_TX        equ 32
; RX is enabled before xHCI, display and console bring-up complete, so the ring
; must hold the LAN traffic that arrives before the resident poll loop starts
; (metal first replies already showed RX > 32 with a 32-entry ring).
E5B_NUM_RX        equ 256
E5B_RX_BUF        equ 2048
E5B_TX_BUF        equ 2048
E5B_FRAME_MIN     equ 14
E5B_FRAME_MAX     equ 1518
E5B_LINK_WAIT_MS  equ 4000            ; bounded autoneg wait (ms), bring-up and recovery

; --- HAL-gated MMIO helpers (dword only; never a raw `mov [mmio]`) ---------------
; e5b_rd(RSI=BAR2 offset) -> EAX. clobbers RAX,RDI.
e5b_rd:
    lea  rdi, [rel e5000b_region]
    jmp hal_mmio_read32              ; tail call preserves SysV entry and HAL CF
; e5b_wr(RSI=BAR2 offset, EDX=value). clobbers RAX,R9,RDI.
e5b_wr:
    lea  rdi, [rel e5000b_region]
    jmp hal_mmio_write32             ; tail call preserves SysV entry and HAL CF
; e5b_or(RSI=offset, EDX=bits): dword read-modify-write OR. clobbers RAX,RDI,R9,RDX.
e5b_or:
    push rsi
    push rdx
    call e5b_rd
    pop  rdx
    pop  rsi
    or   edx, eax
    jmp  e5b_wr
; e5b_andn(RSI=offset, EDX=bits to clear). clobbers RAX,RDI,R9,RDX.
e5b_andn:
    push rsi
    push rdx
    call e5b_rd
    pop  rdx
    pop  rsi
    not  edx
    and  edx, eax
    jmp  e5b_wr

; R9 MAC-OCP port encoding from pinned ISC OpenBSD if_rge.c:3527-3547.
; ESI=even MAC register, EDX=16-bit value for write; read returns EAX low16.
; Fixed pinned R26 registers and firmware data only; no arbitrary external scripts.
e5b_mac_read:
    shl  esi, 15                     ; (register / 2) << 16
    mov  edx, esi
    mov  esi, R26_MACOCP
    call e5b_wr
    mov  esi, R26_MACOCP
    call e5b_rd
    and  eax, 0xFFFF
    ret
e5b_mac_write:
    shl  esi, 15
    and  edx, 0xFFFF
    or   edx, esi
    or   edx, 0x80000000
    mov  esi, R26_MACOCP
    jmp  e5b_wr

; R9: one installed RX ring must use the BSD one-queue configuration.
; Pinned ISC OpenBSD if_rge.c:740-777; BSD FreeBSD if_rge.c:1171-1208.
; Called with EECMD unlocked and RX/TX disabled, on initial arm and recovery.
; Keep undocumented MAC field meanings unnamed; use the cited R26 sequence.
e5000b_single_queue_setup:
    mov  esi, R26_RSS_CTRL
    mov  edx, 0xFF
    call e5b_andn                    ; RSS disabled, preserve adjacent bytes
    mov  esi, R26_RXQUEUE
    mov  edx, 0x001C
    call e5b_andn                    ; (fls(1) - 1) << 2 = 0
    ; The 32-byte TX ring requires the new descriptor format. RXCFG selects
    ; RX's format separately; neither that nor queue count selects TX stride.
    ; Pinned ISC OpenBSD if_rge.c:750; BSD FreeBSD if_rge.c:1181.
    mov  esi, 0xEB58
    call e5b_mac_read
    mov  edx, eax
    or   edx, 0x0001
    mov  esi, 0xEB58
    call e5b_mac_write
    mov  esi, R26_RXMAX_DWORD
    mov  edx, 0x00000002
    call e5b_andn                    ; BSD R26 byte d8 bit1 clear
    mov  esi, 0xE614
    call e5b_mac_read
    and  eax, 0xF8FF
    mov  edx, eax
    or   edx, 0x0300                 ; BSD MAC_R26 configuration
    mov  esi, 0xE614
    call e5b_mac_write
    mov  esi, 0xE63E
    call e5b_mac_read
    and  eax, 0xF3FF
    mov  edx, eax                    ; one queue: clear bits 11:10
    mov  esi, 0xE63E
    call e5b_mac_write
    mov  esi, 0xE63E
    call e5b_mac_read
    and  eax, 0xFFCF
    mov  edx, eax
    or   edx, 0x0020                 ; separate BSD config RMW
    mov  esi, 0xE63E
    jmp  e5b_mac_write

; e5000b_dma_range_ok(RDI=iova, RSI=bytes) -> EAX=1 only when the complete
; interval is present in the DMA allocator's live map, does not wrap, and fits
; below 4 GiB (the ring base high dwords are programmed from a 32-bit base).
e5000b_dma_range_ok:
    test rdi, rdi
    jz   .bad
    test rsi, rsi
    jz   .bad
    mov  rax, rdi
    add  rax, rsi
    jc   .bad
    shr  rax, 32
    jnz  .bad
    push rsi                        ; align nested lookup and retain byte length
    call dma_iommu_lookup
    pop  rsi
    cmp  rax, rsi
    jb   .bad
    mov  eax, 1
    ret
.bad:
    xor  eax, eax
    ret

; e5000b_create() -> RAX = assigned slot index / -1. Builds the ops vtable at
;   runtime (lea -> mov), fills the uniform struct dev header at PRIO_NATIVE, and
;   registers with the class core. Called ONLY from e5000b_hw_bringup AFTER the real
;   10ec:5000 chip is found + armed, so it registers as a healthy SECONDARY native;
;   egress-select keeps the first-seen native (the Intel CT at slot 0) primary.
e5000b_create:
    NATIVE_DRIVER_REFUSE 6
    lea  rdi, [rel e5000b_ops]
    lea  rax, [rel e5000b_init]
    mov  [rdi + netdev_ops.init], rax
    lea  rax, [rel e5000b_start]
    mov  [rdi + netdev_ops.start], rax
    lea  rax, [rel e5000b_stop]
    mov  [rdi + netdev_ops.stop], rax
    lea  rax, [rel e5000b_tx]
    mov  [rdi + netdev_ops.tx], rax
    lea  rax, [rel e5000b_rx_poll]
    mov  [rdi + netdev_ops.rx_poll], rax
    lea  rax, [rel e5000b_link_status]
    mov  [rdi + netdev_ops.link_status], rax
    lea  rax, [rel e5000b_get_mac]
    mov  [rdi + netdev_ops.get_mac], rax
    lea  rax, [rel e5000b_recover]
    mov  [rdi + netdev_ops.recover], rax
    lea  rdi, [rel e5000b_dev]
    lea  rax, [rel e5000b_ops]
    mov  [rdi + dev.ops], rax
    lea  rax, [rel str_rtl8126_name]
    mov  [rel e5000b_info + netdev_info.name], rax   ; runtime address (abs_ptr_check)
    lea  rax, [rel e5000b_info]
    mov  [rdi + dev.info], rax
    mov  qword [rdi + dev.priv], 0
    ; Task3480: on this machine the Killer E5000B is the board's OWN 5GbE port
    ; and the Intel CT is an add-in 1GbE card, so the onboard adapter outranks
    ; it in netdev_egress_select. One step above PRIO_NATIVE, never a new class:
    ; every other target has no 10ec:5000 and is untouched.
    mov  dword [rdi + dev.prio], PRIO_NATIVE + 1
    mov  dword [rdi + dev.health], HEALTH_OK
    mov  dword [rdi + dev.class], CLASS_NET
    ; Unified payload: runtime identity for the MSI static address; the UDP
    ; projection grants .100 only to the Killer's exact MAC.
    mov  dword [rdi + dev.flags], NETDEV_F_ADDR_MSI
    lea  rax, [rel str_e5000b_name]
    mov  [rdi + dev.name], rax
    call netdev_register
    mov  [rel e5000b_slot], rax
    ret

e5000b_init:
    R26_TERMINAL_CLOSED
    NATIVE_DRIVER_REFUSE 6
    xor  eax, eax
    ret
e5000b_start:
    R26_TERMINAL_CLOSED
    xor  eax, eax
    ret
e5000b_stop:
    R26_TERMINAL_CLOSED
    xor  eax, eax
    ret

; tx(self, RSI=frame, RDX=len) -> RAX 0 ok / -1 refused (NON-BLOCKING except the
;   bounded completion wait inside e5000b_tx_frame). One DMA-owned bounce buffer;
;   a slot the chip still owns is an owner mismatch, never overwritten.
; BEGIN FRAME STATS -- pure selected-device software readout.
; RDI=self; EAX=0, RDX=RX, RCX=TX, or -1. Aligned qword observations pair
; with LOCK increments; no transactional cross-counter or hardware-read claim.
rtl8126_frame_stats:
    lea  rax, [rel e5000b_dev]
    cmp  rdi, rax
    jne  .unavailable
    lea  rax, [rel e5000b_ops]
    cmp  [rdi + dev.ops], rax
    jne  .unavailable
    mov  rdx, [rel e5000b_rx_frames]
    mov  rcx, [rel e5000b_tx_frames]
    xor  eax, eax
    ret
.unavailable:
    mov  rdx, -1
    mov  rcx, -1
    mov  eax, -1
    ret
; END FRAME STATS

; RTL-DELTA-5: one nonblocking atomic admission for the single TX domain
; covers the head and OWN checks, bounce copy, publication, doorbell and
; completion wait. A second producer refuses at once; admission is released
; on every later path, while a timed-out descriptor keeps OWN and its bytes.
e5000b_tx:
    R26_TERMINAL_PRODUCER e5000b_tx_active
e5000b_tx_active:
    push rbx
    push r12
    push r13
    push r14
    mov  al, 1
    xchg al, [rel e5000b_tx_busy]         ; XCHG with memory is implicitly locked
    test al, al
    jnz  .busy
    cmp  byte [rel e5000b_rings_ok], 1
    jne  .degrade
    call r26_lr_tick
    test eax, eax
    jnz .degrade
    mov  r13, [rel e5000b_tx_buffer]
    test r13, r13
    jz   .degrade
    mov  r14, rdx
    cmp  r14, E5B_FRAME_MIN
    jb   .degrade
    cmp  r14, E5B_FRAME_MAX
    ja   .degrade
    ; A powered-down PHY must not receive a new chip-owned descriptor. A
    ; timeout retains OWN; it is not a queue that software may overwrite.
    ; Fresh checked status, not the last link observation. Preserve frame RSI.
    mov  r12, rsi
    mov  esi, 0x6c
    call e5b_rd
    mov  rsi, r12
    jc   .degrade
    cmp  eax, -1
    je   .degrade
    test eax, 2
    jz   .degrade
    mov  ebx, [rel e5000b_tx_head]
    cmp  ebx, E5B_NUM_TX
    jae  .owner_bad
    cmp  qword [rel e5000b_tx_ring], 0
    je   .degrade
    call e5000b_tx_frame                          ; EBX slot, RSI frame, R13 bounce, R14 len
    cmp  eax, E5B_TX_SENT
    je   .sent
    cmp  eax, E5B_TX_BUSY
    je   .owner_bad                               ; chip still owns this slot
    lock inc qword [rel e5000b_tx_timeouts]
    lock inc qword [rel e5000b_tx_drops]
    mov  rax, -1
    jmp  .release
.sent:
    lea  eax, [rbx + 1]
    cmp  eax, E5B_NUM_TX
    jb   .no_wrap
    xor  eax, eax
    lock inc qword [rel e5000b_tx_wraps]
.no_wrap:
    mov  [rel e5000b_tx_head], eax
    lock inc qword [rel e5000b_tx_frames]
    xor  eax, eax
    jmp  .release
.owner_bad:
    lock inc qword [rel e5000b_owner_mismatches]
.degrade:
    lock inc qword [rel e5000b_tx_drops]
    mov  rax, -1
.release:
    mov  byte [rel e5000b_tx_busy], 0     ; software admission only, never OWN
    jmp  .tx_out
.busy:
    lock inc qword [rel e5000b_tx_drops]  ; another producer holds the domain
    mov  rax, -1
.tx_out:
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; rx_poll(self, RSI=buf, RDX=cap) -> RAX = len (0 none / -1 err). Asks
;   e5000b_rx_desc about the slot at the SW cursor; a completed frame that fits
;   the caller's buffer is copied, then the slot is handed back with
;   e5000b_rx_repost and the cursor advances. Bounded, never blocks.
; e5000b_rx_ack_status — after the slot is handed back, acknowledge latched
;   receive status (e5000b_isr_ack) and count overflow observations. Poll mode:
;   nothing else consumes the status.
e5000b_rx_ack_status:
    R26_TERMINAL_CLOSED
    cmp  byte [rel e5000b_hw_ok], 1
    jne  .out
    cmp  byte [rel e5000b_rings_ok], 1
    jne  .out
    call e5000b_isr_ack
    test eax, eax
    jz   .out
    lock inc qword [rel e5000b_rx_du_acks]
.out:
    ret

e5000b_rx_poll:
    R26_TERMINAL_PRODUCER e5000b_rx_poll_active
e5000b_rx_poll_active:
    push rbx
    push r12
    push r13
    push r14
    push r15
    cmp  byte [rel e5000b_rings_ok], 1
    jne  .rx_none
    cmp  qword [rel e5000b_rx_ring], 0
    je   .rx_none
    call r26_lr_tick
    test eax, eax
    jnz .rx_none
    inc qword [rel e5000b_rx_poll_calls]
    mov  ebx, [rel e5000b_rx_cursor]
    cmp  ebx, E5B_NUM_RX
    jae  .rx_owner_bad
    mov  r12, rsi                                 ; caller buffer
    mov  r13, rdx                                 ; caller capacity
    call e5000b_rx_desc                           ; EBX slot -> RAX len / E5B_RX_BAD / E5B_RX_EMPTY
    cmp  rax, E5B_RX_EMPTY
    je   .rx_none                                 ; chip still owns it: empty
    cmp  rax, E5B_RX_BAD
    je   .rx_malformed
    mov  r14, rax                                 ; frame length, CRC excluded
    cmp  r14, E5B_FRAME_MIN
    jb   .rx_malformed
    cmp  r14, E5B_FRAME_MAX
    ja   .rx_malformed
    cmp  r14, r13
    ja   .rx_malformed                            ; never expose a truncated frame
    mov  rax, [rel e5000b_rx_buffers]
    test rax, rax
    jz   .rx_malformed
    imul r15, rbx, E5B_RX_BUF
    add  r15, rax
    mov  rcx, r14
    mov  rdi, r12
    mov  rsi, r15
    cld
    rep  movsb
    jmp  .rx_repost
.rx_malformed:
    lock inc qword [rel e5000b_rx_drops]
    xor  r14d, r14d
.rx_repost:
    call e5000b_rx_repost                         ; EBX slot: back to the chip
    lea  eax, [rbx + 1]
    cmp  eax, E5B_NUM_RX
    jb   .rx_adv
    xor  eax, eax
    lock inc qword [rel e5000b_rx_wraps]
.rx_adv:
    mov  [rel e5000b_rx_cursor], eax
    test r14, r14
    jz   .rx_none
    lock inc qword [rel e5000b_rx_frames]
    mov  rax, r14
    jmp  .rx_out
.rx_owner_bad:
    lock inc qword [rel e5000b_owner_mismatches]
    mov  dword [rel e5000b_rx_cursor], 0
    mov  rax, -1
    jmp  .rx_out
.rx_none:
    xor  eax, eax
.rx_out:
    ; Acknowledge status after .rx_repost made a slot available. The empty and
    ; owner-bad paths also clear a stale latch.
    push rax
    call e5000b_rx_ack_status
    pop  rax
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; e5000b_link_refresh: live PHY status read -> e5000b_link_up / e5000b_link_speed.
; e5000b_wait_link: up to E5B_LINK_WAIT_MS 1 ms polls until PHY status reports link
;   (returns at once when it does). Bounded: a port with no cable costs the budget
;   once and stays DEGRADED, as before. Preserves RBX.
e5000b_wait_link:
    push rbx
    mov  ebx, E5B_LINK_WAIT_MS
.poll:
    call e5000b_link_refresh
    cmp  byte [rel e5000b_link_up], 1
    je   .out
    mov  edi, 1000                                ; 1 ms
    call tsc_delay_us
    dec  ebx
    jnz  .poll
.out:
    pop  rbx
    ret

e5000b_link_refresh:
    mov  byte [rel e5000b_link_up], 0
    mov  dword [rel e5000b_link_speed], 0
    cmp  byte [rel e5000b_hw_ok], 1
    jne  .out
    call e5000b_phy_status                        ; EAX up, ECX Mb/s
    test eax, eax
    jz   .out
    mov  byte [rel e5000b_link_up], 1
    mov  [rel e5000b_link_speed], ecx
.out:
    ret

; link_status(self) -> RAX bit0=up | speed<<8, from a live PHY status read.
e5000b_link_status:
    R26_TERMINAL_PRODUCER e5000b_link_status_active
e5000b_link_status_active:
    call r26_lr_tick
    test eax, eax
    jnz .unavailable
    call e5000b_link_refresh
    xor  eax, eax
    cmp  byte [rel e5000b_link_up], 1
    jne  .down
    mov  eax, [rel e5000b_link_speed]
    shl  eax, 8
    or   eax, 1
.down:
    ret

.unavailable:
    mov rax, -1
    ret

; get_mac(self, RSI=out6) -> RAX 0. The live station address read at bring-up.
e5000b_get_mac:
    lea  r9, [rel e5000b_mac]
    xor  ecx, ecx
.copy:
    mov  al, [r9 + rcx]
    mov  [rsi + rcx], al
    inc  ecx
    cmp  ecx, 6
    jb   .copy
    xor  eax, eax
    ret

; e5000b_discover_cb(EDI=bus,ESI=dev,EDX=fn,ECX=vendev) — pci_scan_with_filter
;   callback: record the first supported RTL8126 BDF and its actual device ID.
;   Count both PCI IDs together; a second chip is ambiguous, never guessed.
e5000b_discover_cb:
    cmp  ecx, E5B_VENDEV
    je   .match
    cmp  ecx, R26_VENDEV
    jne  .ret
.match:
    A1_NATIVE_NIC_SKIP rdi,rsi,rdx,.ret
    inc  dword [rel e5000b_matches]
    cmp  qword [rel e5000b_bdf], -1
    jne  .ret
    mov  r8d, edi
    shl  r8d, 16
    mov  r9d, esi
    shl  r9d, 8
    or   r8d, r9d
    or   r8d, edx
    mov  [rel e5000b_bdf], r8
    mov  eax, ecx
    shr  eax, 16
    mov  [rel e5000b_devid], eax
.ret:
    ret

; ==== CLEANROOM ROUTINE e5000b_soft_reset (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R1 ====
; e5000b_soft_reset -> EAX 0 reset completed / -1 bounded timeout.
e5000b_soft_reset:
    R26_TERMINAL_CLOSED
    push rbx
    mov  esi, R26_RXCFG
    mov  edx, R26_RX_ACCEPT
    call e5b_andn
    mov  esi, R26_PPSW_DWORD
    mov  edx, R26_RX_GATE
    call e5b_or
    mov  esi, R26_IMR
    xor  edx, edx
    call e5b_wr
    call e5000b_isr_ack
    ; Replace only CMD byte 37; preserve the three neighboring byte lanes.
    mov  esi, R26_CMD_DWORD
    call e5b_rd
    and  eax, 0x00FFFFFF
    mov  edx, eax
    or   edx, R26_RESET
    call e5b_wr
    mov  ebx, 100
.poll:
    mov  edi, 100
    call tsc_delay_us
    mov  esi, R26_CMD_DWORD
    call e5b_rd
    test eax, R26_RESET
    jz   .done
    dec  ebx
    jnz  .poll
    mov  rax, -1
    pop  rbx
    ret
.done:
    xor  eax, eax
    pop  rbx
    ret

; Retained R11 checked helpers below serve historical controls. R16 full reset
; uses the observed, best-effort table engine in rtl8126_attach_impl.inc.
; Only command-reset failure is fatal inside that sequence. Identity, MAC,
; DMA interval and ownership checks in the surrounding glue still apply.

; ESI=MAC register, EDX=expected low16. Preserve the register/value across HAL.
e5b_mac_write_checked:
    push rbx
    push r12
    push r13
    mov  ebx, esi
    movzx r12d, dx
    call e5b_mac_write
    mov  r13d, 100
.poll:
    mov  esi, ebx
    call e5b_mac_read
    cmp  eax, r12d
    je   .ok
    mov  edi, 10
    call tsc_delay_us
    dec  r13d
    jnz  .poll
    mov  rax, -1
    jmp  .out
.ok:
    xor  eax, eax
.out:
    pop  r13
    pop  r12
    pop  rbx
    ret

; ESI=MAC register, EDX=bits to clear. Neighboring bits must read back intact.
e5b_mac_clear_checked:
    push rbx
    push r12
    mov  ebx, esi
    mov  r12d, edx
    call e5b_mac_read
    not  r12d
    and  eax, r12d
    mov  edx, eax
    mov  esi, ebx
    call e5b_mac_write_checked
    pop  r12
    pop  rbx
    ret

; ESI=aligned MMIO register, EDX=bits to clear. Bound posted readback to 1ms.
e5b_clear_checked:
    push rbx
    push r12
    push r13
    mov  ebx, esi
    mov  r12d, edx
    call e5b_andn
    mov  r13d, 100
.poll:
    mov  esi, ebx
    call e5b_rd
    test eax, r12d
    jz   .ok
    mov  edi, 10
    call tsc_delay_us
    dec  r13d
    jnz  .poll
    mov  rax, -1
    jmp  .out
.ok:
    xor  eax, eax
.out:
    pop  r13
    pop  r12
    pop  rbx
    ret

; ESI=even PHY-OCP register, EDX=data for write. Bit31 has opposite completion
; polarity for read/write (OB:3636-3668); never treat an uncompleted read as data.

; Trusted BSP observation: RDI exact selected handle, RSI 20-qword output.
; EAX=0 complete, -1 unavailable (output may be partial; caller keeps validity
; separate). Existing terminal/policy admission; no waits, PHY/OCP transactions,
; MMIO writes, interrupt clears, DMA ownership writes or readiness decisions.
; Schema: family, software TX cursor, tail(-1 unavailable), active TX slots,
; OWN bitmap, RX cursor, current RX status, live PHY, ISR, IMR, TX/RX frames,
; RX/TX status-ACK class counts (poll mode, NOT delivered IRQs), command,
; service-derived new ISR bits, ACK ISR OR, TX timeouts, owner mismatches, RX polls.
rtl8126_witness:
    R26_TERMINAL_PRODUCER rtl8126_witness_active
rtl8126_witness_active:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r13, rsi
    call rtl8126_carrier_ready
    cmp eax, 1
    jne .bad
    mov r12, [rel e5000b_tx_ring]
    test r12, r12
    jz .bad
    mov r14, [rel e5000b_rx_ring]
    test r14, r14
    jz .bad
    mov eax, [rel e5000b_tx_head]
    cmp eax, 32
    jae .bad
    mov [r13 + 8], rax
    mov eax, [rel e5000b_rx_cursor]
    cmp eax, E5B_NUM_RX
    jae .bad
    mov [r13 + 40], rax
    shl rax, 5
    add r14, rax
    clflush [r14]
    mfence
    mov eax, [r14 + 28]
    mov [r13 + 48], rax
    xor r15d, r15d
    xor ecx, ecx
.own:
    clflush [r12]
    mfence
    mov eax, [r12]
    test eax, 0x80000000
    jz .next
    bts r15, rcx
.next:
    add r12, 32
    inc ecx
    cmp ecx, 32
    jb .own
    mov [r13 + 32], r15
    mov qword [r13 + 16], -1
    mov qword [r13 + 24], 32
    mov esi, 108
    call e5b_rd
    jc .bad
    and eax, 0xffff
    mov [r13 + 56], rax
    mov esi, 60
    call e5b_rd
    jc .bad
    mov [r13 + 64], rax
    mov esi, 56
    call e5b_rd
    jc .bad
    mov [r13 + 72], rax
    mov esi, 52
    call e5b_rd
    jc .bad
    shr eax, 24
    mov [r13 + 112], rax
    mov rax, [rel e5000b_tx_frames]
    mov [r13 + 80], rax
    mov rax, [rel e5000b_rx_frames]
    mov [r13 + 88], rax
    mov rax, [rel e5000b_rx_status_acks]
    mov [r13 + 96], rax
    mov rax, [rel e5000b_tx_status_acks]
    mov [r13 + 104], rax
    mov qword [r13 + 120], -1          ; service derives 8168 new ISR bits
    mov rax, [rel e5000b_isr_seen]
    mov [r13 + 128], rax
    mov rax, [rel e5000b_tx_timeouts]
    mov [r13 + 136], rax
    mov rax, [rel e5000b_owner_mismatches]
    mov [r13 + 144], rax
    mov rax, [rel e5000b_rx_poll_calls]
    mov [r13 + 152], rax
    mov qword [r13], 8126
    xor eax, eax
    jmp .out
.bad:
    mov rax, -1
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; BEGIN CARRIER_DRILL_LEAVES
; Trusted exact-handle leaves. Fixed BMCR via checked HAL-gated OCP; unlike
; the legacy generic helpers, any issue/poll refusal is propagated, not data.
rtl8126_carrier_ready:
    call rtl8126_carrier_sample_ready
    cmp eax, 1
    jne .bad
    cmp byte [rel e5000b_rings_ok], 1
    jne .bad
    cmp byte [rel e5000b_recover_busy], 0
    jne .bad
    mov eax, 1
    ret
.bad:
    xor eax, eax
    ret
; PHYSTAT is independent of descriptor-ring reconstruction. Keep exact-handle,
; policy, terminal, live MAC and HAL mapping checks for this read-only sample;
; PHY transactions above still require idle, usable rings.
rtl8126_carrier_sample_ready:
    cmp byte [rel rtl8126_gone],0
    jne .bad
    cmp byte [rel rtl8126_terminal_latched], 0
    jne .bad
    NATIVE_DRIVER_REFUSE 6
    lea rax, [rel e5000b_dev]
    cmp rdi, rax
    jne .bad
    cmp byte [rel e5000b_hw_ok], 1
    jne .bad
    cmp byte [rel e5000b_mac_ok], 1
    jne .bad
    cmp qword [rel e5000b_region + HAL_R_BAR_BASE], 0
    je .bad
    mov eax, 1
    ret
.bad:
    xor eax, eax
    ret
rtl8126_carrier_read:
    R26_TERMINAL_PRODUCER rtl8126_carrier_read_active
rtl8126_carrier_read_active:
    call rtl8126_carrier_ready
    cmp eax, 1
    jne rtl8126_carrier_bad
    mov edx, (0xa400 << 15)
    xor eax, eax
    jmp rtl8126_carrier_ocp
rtl8126_carrier_write:
    R26_TERMINAL_PRODUCER rtl8126_carrier_write_active
rtl8126_carrier_write_active:
    call rtl8126_carrier_ready
    cmp eax, 1
    jne rtl8126_carrier_bad
    test esi, 0xffff0000
    jnz rtl8126_carrier_bad
    mov edx, esi
    or edx, (0xa400 << 15) | 0x80000000
    mov eax, 1
rtl8126_carrier_ocp:
    push r12
    push r13
    mov r12d, eax
    mov esi, 0xb8
    call e5b_wr
    jc .bad
    mov r13d, 20000
.poll:
    mov edi, 1
    call tsc_delay_us
    mov esi, 0xb8
    call e5b_rd
    jc .bad
    cmp eax, -1
    je .bad
    test eax, 0x80000000
    jz .clear
    test r12d, r12d
    jz .read
    jmp .wait
.clear:
    test r12d, r12d
    jnz .write
.wait:
    dec r13d
    jnz .poll
.bad:
    mov rax, -1
    jmp .out
.read:
    and eax, 0xffff
    jmp .out
.write:
    xor eax, eax
.out:
    pop r13
    pop r12
    ret
rtl8126_carrier_link:
    R26_TERMINAL_PRODUCER rtl8126_carrier_link_active
rtl8126_carrier_link_active:
    call rtl8126_carrier_sample_ready
    cmp eax, 1
    jne .bad
    mov esi, 0x6c
    call e5b_rd
    jc .bad
    cmp eax, -1
    je .bad
    mov edx, eax
    shr eax, 1
    and eax, 1
    ret
.bad:
    mov rdx, -1
rtl8126_carrier_bad:
    mov rax, -1
    ret
; The PHY-powered outage (rc-root 21:08:36 (2), td-row5 11-21). After BMCR
; PDOWN this PHY retrained for 12-15 s (MSI a26fc8c2), past the drill's 10 s
; bound. The coordinator therefore withholds every advertised ability and
; restarts autonegotiation: the PHY stays powered, no common mode exists, so
; the link drops. Restore writes the saved words back before the one restart.
; RDI exact handle, RSI three saved words (ANAR, GBCR, 2.5G/5G), EDX 0 save
; them (reads only), 1 write each with its ability bits cleared, 2 write each
; saved word back. Each write is read back on its ability bits. RAX 0 / -1.
rtl8126_carrier_advertise:
    R26_TERMINAL_PRODUCER rtl8126_carrier_advertise_active
rtl8126_carrier_advertise_active:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12, rsi
    mov r13d, edx
    cmp r13d, 2
    ja .bad
    call rtl8126_carrier_ready
    cmp eax, 1
    jne .bad
    xor ebx, ebx
.next:
    lea rax, [rel r26_adv_regs]
    mov r14, [rax + rbx*8]           ; low dword OCP address, high dword ability mask
    mov edx, r14d
    shl edx, 15
    xor eax, eax
    call rtl8126_carrier_ocp
    cmp rax, 0xffff
    jae .bad
    test r13d, r13d
    jnz .write
    mov [r12 + rbx*8], rax
    jmp .step
.write:
    mov r15, [r12 + rbx*8]
    cmp r15, 0xffff
    ja .bad
    cmp r13d, 1
    jne .put
    mov rax, r14
    shr rax, 32
    not eax
    and r15d, eax                    ; withhold: ability bits cleared, the rest kept
.put:
    mov edx, r14d
    shl edx, 15
    or edx, r15d
    or edx, 0x80000000
    mov eax, 1
    call rtl8126_carrier_ocp
    test rax, rax
    jnz .bad
    mov edx, r14d
    shl edx, 15
    xor eax, eax
    call rtl8126_carrier_ocp
    cmp rax, 0xffff
    jae .bad
    xor eax, r15d
    mov rdx, r14
    shr rdx, 32
    test eax, edx
    jnz .bad
.step:
    inc ebx
    cmp ebx, 3
    jb .next
    xor eax, eax
    jmp .out
.bad:
    mov rax, -1
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret
align 8
r26_adv_regs:
    dd 0xa408, 0x0de0                ; ANAR: 10/100 abilities and pause (r26_media 0x0de1)
    dd 0xa412, 0x0300                ; GBCR: 1000BASE-T full and half (r26_media 0x0300)
    dd 0xa5d4, 0x0180                ; 2.5G/5G advertisement (r26_media 0x0180)
; END CARRIER_DRILL_LEAVES

e5b_phy_read:
    push rbx
    shl  esi, 15
    mov  edx, esi
    mov  esi, 0xB8
    call e5b_wr
    mov  ebx, 20000
.poll:
    mov  edi, 1
    call tsc_delay_us
    mov  esi, 0xB8
    call e5b_rd
    test eax, 0x80000000
    jnz  .ok
    dec  ebx
    jnz  .poll
    mov  rax, -1
    jmp  .out
.ok:
    and  eax, 0xFFFF
.out:
    pop  rbx
    ret

e5b_phy_write:
    push rbx
    shl  esi, 15
    and  edx, 0xFFFF
    or   edx, esi
    or   edx, 0x80000000
    mov  esi, 0xB8
    call e5b_wr
    mov  ebx, 20000
.poll:
    mov  edi, 1
    call tsc_delay_us
    mov  esi, 0xB8
    call e5b_rd
    test eax, 0x80000000
    jz   .ok
    dec  ebx
    jnz  .poll
    mov  rax, -1
    jmp  .out
.ok:
    xor  eax, eax
.out:
    pop  rbx
    ret

e5b_phy_clear_checked:
    push rbx
    push r12
    mov  ebx, esi
    mov  r12d, edx
    call e5b_phy_read
    test eax, eax
    js   .bad
    not  r12d
    and  r12d, eax
    mov  edx, r12d
    mov  esi, ebx
    call e5b_phy_write
    test eax, eax
    jnz  .bad
    mov  esi, ebx
    call e5b_phy_read
    cmp  eax, r12d
    jne  .bad
    xor  eax, eax
    jmp  .out
.bad:
    mov  rax, -1
.out:
    pop  r12
    pop  rbx
    ret

; The OOB handshake must be observed on both sides of the fixed MAC sequence.
e5b_twi_ready:
    push rbx
    mov  ebx, 10
.poll:
    mov  edi, 100
    call tsc_delay_us
    mov  esi, 0xD0                   ; TWICMD word d2, bit9 -> dword bit25
    call e5b_rd
    test eax, 0x02000000
    jnz  .ok
    dec  ebx
    jnz  .poll
    mov  rax, -1
    jmp  .out
.ok:
    xor  eax, eax
.out:
    pop  rbx
    ret

; Standard MII BMCR at PHY-OCP A400. Bit11 power-down survives some warm
; handoffs; MAC reset/UPS exit alone does not clear it. Preserve other control
; bits, enable/restart autoneg, and verify power-up/enable with bounded PHY IO.
; ANRESTART (bit9) self-clears: its absence on readback is not an error.
; Cached observation validity: bit7 attempted, bits0/1/2 before/after/state,
; bit6 wake readbacks passed. No link/Ready claim. Reset at each full-reset entry.
e5000b_phy_wake:
    push rbx
    or   byte [rel e5000b_bmcr_valid], 0x80
    mov  esi, 0xA400
    call e5b_phy_read
    test eax, eax
    js   .bad
    cmp  eax, 0xFFFF
    je   .bad
    mov  [rel e5000b_bmcr_before], ax
    or   byte [rel e5000b_bmcr_valid], 1
    mov  ebx, eax
    test ebx, 0x0800
    jz   .restart
    and  ebx, ~0x0800
    mov  esi, 0xA400
    mov  edx, ebx
    call e5b_phy_write
    test eax, eax
    jnz  .bad
    call .read_after
    test eax, eax
    js   .bad
    test eax, 0x0800
    jnz  .bad
    mov  ebx, eax
.restart:
    and  ebx, ~0x0800
    or   ebx, 0x1200                ; ANENABLE | ANRESTART
    mov  esi, 0xA400
    mov  edx, ebx
    call e5b_phy_write
    test eax, eax
    jnz  .bad
    call .read_after
    test eax, eax
    js   .bad
    and  eax, 0x1800                ; PDOWN must clear, ANENABLE must remain
    cmp  eax, 0x1000
    jne  .bad
    mov  esi, 0xA420
    call e5b_phy_read
    test eax, eax
    js   .bad
    cmp  eax, 0xFFFF
    je   .bad
    mov  [rel e5000b_phy_state], ax
    or   byte [rel e5000b_bmcr_valid], 0x44
    xor  eax, eax
    pop  rbx
    ret
.read_after:
    mov  esi, 0xA400
    call e5b_phy_read
    test eax, eax
    js   .read_out
    cmp  eax, 0xFFFF
    je   .read_bad
    mov  [rel e5000b_bmcr_after], ax
    or   byte [rel e5000b_bmcr_valid], 2
.read_out:
    ret
.read_bad:
    mov  rax, -1
    ret
.bad:
    mov  rax, -1
    pop  rbx
    ret

rtl8126_attach_snapshot:
    jmp r26_attach_snapshot_impl

%include "dev/net/rtl8126_attach_impl.inc"

; ==== CLEANROOM ROUTINE e5000b_read_mac (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R2 ====
; e5000b_read_mac -> EAX = station address bytes 0..3, EDX low 16 = bytes 4..5.
e5000b_read_mac:
    mov  esi, R26_MAC0
    call e5b_rd
    push rax
    mov  esi, R26_MAC4
    call e5b_rd
    movzx edx, ax
    pop  rax
    ret

; ==== CLEANROOM ROUTINE e5000b_arm_rings (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R3 ====
; e5000b_arm_rings -> EAX 0 armed (TX and RX live) / -1 refused.
e5000b_arm_rings:
    R26_TERMINAL_CLOSED
    push r12
    xor  r12d, r12d
    jmp  e5000b_arm_rings_common
; Carrier recovery owns an already restored PHY. Reuse the same MAC/ring
; programming without another PHY reset or autonegotiation restart.
e5000b_arm_rings_preserve_phy:
    R26_TERMINAL_CLOSED
    push r12
    mov  r12d, 1
e5000b_arm_rings_common:
    push rbx
    sub  rsp, 8                      ; preserve call alignment with saved R12
    mov  esi, R26_IMR
    xor  edx, edx
    call e5b_wr
    call e5000b_isr_ack
    mov  rdi, [rel e5000b_tx_ring]
    mov  ecx, E5B_NUM_TX * E5B_DESC_SIZE / 8
    xor  eax, eax
    cld
    rep  stosq
    mov  r8, [rel e5000b_tx_ring]
    mov  dword [r8 + (E5B_NUM_TX - 1) * E5B_DESC_SIZE], R26_EOR
    mov  dword [rel e5000b_tx_head], 0
    xor  ebx, ebx
.rx_slot:
    call e5000b_rx_repost
    inc  ebx
    cmp  ebx, E5B_NUM_RX
    jb   .rx_slot
    mov  dword [rel e5000b_rx_cursor], 0
    mov  esi, R26_EECMD
    mov  edx, R26_CFG_UNLOCK
    call e5b_or
    mov  esi, R26_RX_BASE_LO
    mov  edx, [rel e5000b_rx_ring]
    call e5b_wr
    mov  esi, R26_RX_BASE_HI
    xor  edx, edx
    call e5b_wr
    mov  esi, R26_TX_BASE_LO
    mov  edx, [rel e5000b_tx_ring]
    call e5b_wr
    mov  esi, R26_TX_BASE_HI
    xor  edx, edx
    call e5b_wr
    mov  esi, R26_RXCFG
    mov  edx, R26_RX_CONFIG | R26_RX_FILTER
    call e5b_wr
    mov  esi, R26_TXCFG
    mov  edx, R26_TX_CONFIG
    call e5b_wr
    call r26_mac_config
    mov  esi, R26_RXMAX_DWORD
    call e5b_rd
    and  eax, 0x0000FFFF
    mov  edx, eax
    or   edx, R26_RX_MAX << 16
    call e5b_wr
    mov  esi, R26_PPSW_DWORD
    mov  edx, R26_RX_GATE
    call e5b_andn
    mov  edi, 2000
    call tsc_delay_us
    mov  esi, R26_EECMD
    mov  edx, R26_CFG_UNLOCK
    call e5b_andn
    mov  edi, 10
    call tsc_delay_us
    test r12d, r12d
    jnz  .phy_preserved
    call r26_media_config
.phy_preserved:
    ; Enable only after the rings, filters, RX bound and gate are ready.
    mov  esi, R26_CMD_DWORD
    call e5b_rd
    and  eax, 0x00FFFFFF
    mov  edx, eax
    or   edx, R26_ENABLE
    call e5b_wr
    call r26_dump_registers
    xor  eax, eax
    add  rsp, 8
    pop  rbx
    pop  r12
    ret

; ==== CLEANROOM ROUTINE e5000b_tx_frame (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R4 ====
; e5000b_tx_frame(EBX=slot, RSI=frame, R13=bounce buffer, R14=len) -> EAX E5B_TX_*.
e5000b_tx_frame:
    R26_TERMINAL_CLOSED
    push r12
    push r15
    imul r12, rbx, E5B_DESC_SIZE
    add  r12, [rel e5000b_tx_ring]
    mov  eax, [r12]
    test eax, R26_OWN
    jnz  .busy
    mov  rdi, r13
    mov  rcx, r14
    cld
    rep  movsb
    mov  dword [r12 + 4], 0
    mov  [r12 + 8], r13
    mov  qword [r12 + 16], 0
    mov  qword [r12 + 24], 0
    mov  eax, r14d
    or   eax, R26_TX_SOF_EOF | R26_OWN
    cmp  ebx, E5B_NUM_TX - 1
    jne  .post
    or   eax, R26_EOR
.post:
    sfence
    mov  [r12], eax
    sfence
    mov  esi, R26_TXSTART
    call e5b_rd
    and  eax, 0xFFFF0000
    mov  edx, eax
    or   edx, 1
    call e5b_wr
    mov  r15d, 200
.completion:
    mov  edi, 100
    call tsc_delay_us
    mov  eax, [r12]
    test eax, R26_OWN
    jz   .sent
    dec  r15d
    jnz  .completion
    mov  eax, E5B_TX_TIMEOUT
    jmp  .out
.busy:
    mov  eax, E5B_TX_BUSY
    jmp  .out
.sent:
    mov  eax, E5B_TX_SENT
.out:
    pop  r15
    pop  r12
    ret

; ==== CLEANROOM ROUTINE e5000b_rx_desc (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R5 ====
; e5000b_rx_desc(EBX=slot) -> RAX frame length (CRC excluded) / E5B_RX_BAD / E5B_RX_EMPTY.
e5000b_rx_desc:
    imul r8, rbx, E5B_DESC_SIZE
    add  r8, [rel e5000b_rx_ring]
    mov  eax, [r8 + R26_RX_CMD]           ; one observation of chip-owned status
    test eax, R26_OWN
    jnz  .empty
    test eax, R26_RX_ERROR
    jnz  .bad
    mov  edx, eax
    and  edx, R26_RX_SOF_EOF
    cmp  edx, R26_RX_SOF_EOF
    jne  .bad
    and  eax, R26_RX_LENGTH
    cmp  eax, 4
    jbe  .bad
    sub  eax, 4
    ret
.bad:
    mov  rax, E5B_RX_BAD
    ret
.empty:
    mov  rax, E5B_RX_EMPTY
    ret

; ==== CLEANROOM ROUTINE e5000b_rx_repost (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R6 ====
; e5000b_rx_repost(EBX=slot): hand the slot's 2 KiB buffer back to the chip.
e5000b_rx_repost:
    R26_TERMINAL_CLOSED
    imul r8, rbx, E5B_DESC_SIZE
    add  r8, [rel e5000b_rx_ring]
    imul rax, rbx, E5B_RX_BUF
    add  rax, [rel e5000b_rx_buffers]
    mov  qword [r8], 0
    mov  qword [r8 + 8], 0
    mov  [r8 + R26_RX_ADDR], rax
    mov  dword [r8 + R26_RX_EXT], 0
    mov  eax, E5B_RX_BUF | R26_OWN
    cmp  ebx, E5B_NUM_RX - 1
    jne  .post
    or   eax, R26_EOR
.post:
    sfence
    mov  [r8 + R26_RX_CMD], eax
    sfence
    ret

; ==== CLEANROOM ROUTINE e5000b_isr_ack (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R7 ====
; e5000b_isr_ack -> EAX 1 when a receive-overflow class status was acknowledged, else 0.
e5000b_isr_ack:
    R26_TERMINAL_CLOSED
    mov  esi, R26_ISR
    call e5b_rd
    cmp  eax, -1                        ; all-ones: device unavailable, nothing observed
    jne  .isr_live
    xor  eax, eax                       ; no OR, no count, no W1C, result 0
.isr_live:
    mov  r8d, eax
    or [rel e5000b_isr_seen], rax
    test eax, eax
    jz   .result
    test eax, 3
    jz .no_rx_count
    inc qword [rel e5000b_rx_status_acks]
.no_rx_count:
    test eax, 12
    jz .no_tx_count
    inc qword [rel e5000b_tx_status_acks]
.no_tx_count:
    mov  edx, eax
    call e5b_wr                         ; W1C: exactly the single observation
.result:
    xor  eax, eax
    test r8d, R26_RX_OVERFLOW
    setnz al
    ret

; ==== CLEANROOM ROUTINE e5000b_phy_status (RCQ-31 clean-room rewrite): contract in CLEANROOM_RTL8126_SPEC.md section R8 ====
; e5000b_phy_status -> EAX 1 link up / 0, ECX = speed in Mb/s (0 when down or unknown).
e5000b_phy_status:
    mov  esi, R26_PHYSTAT
    call e5b_rd
    xor  ecx, ecx
    test eax, R26_LINK
    jz   .down
    mov  ecx, 10
    test eax, R26_SPEED_10
    jnz  .up
    mov  ecx, 100
    test eax, R26_SPEED_100
    jnz  .up
    mov  ecx, 1000
    test eax, R26_SPEED_1000
    jnz  .up
    mov  ecx, 2500
    test eax, R26_SPEED_2500
    jnz  .up
    mov  ecx, 5000
    test eax, R26_SPEED_5000
    jnz  .up
    mov  ecx, 10000
    test eax, R26_SPEED_10000
    jnz  .up
    xor  ecx, ecx
.up:
    mov  eax, 1
    ret
.down:
    xor  eax, eax
    ret

; ==== CLEANROOM DATA (RCQ-31): implementer state, if any, goes here ====

; recover(self) -> RAX 0 recovered / -1 dead. The RTL8126 SOFTWARE DEVICE reset
;   rung (Task3477 sustained_recovery): soft reset (bounded), exact identity,
;   re-arm both rings and the chip, then a LIVE link read. The proof of recovery is a
;   post-reset challenged reply observed by the GPU, never this return value alone.
e5000b_recover:
    R26_TERMINAL_PRODUCER e5000b_recover_active
e5000b_recover_active:
    NATIVE_DRIVER_REFUSE 6
    push r12
    xor  r12d, r12d
    jmp  e5000b_recover_common
; A physical-up carrier edge may have lost TE/RE or retained a descriptor.
; Reset that MAC before ring reuse, preserving the negotiated PHY instead of
; repeating boot-time PHY firmware upload/reset and two negotiations. The
; transition's live post-reset CMD and PHY checks still decide readiness.
e5000b_carrier_recover_active:
    NATIVE_DRIVER_REFUSE 6
    push r12
    mov  r12d, 1
e5000b_recover_common:
    push rbx
    sub  rsp, 8                      ; preserve call alignment with saved R12
    cmp  byte [rel e5000b_recover_busy], 0
    jne  .busy
    mov  byte [rel e5000b_recover_busy], 1
    lock inc qword [rel e5000b_recover_attempts]
    cmp  byte [rel e5000b_hw_ok], 1
    jne  .dead
    cmp  byte [rel e5000b_mac_ok], 1
    jne  .dead
    test r12d, r12d
    jnz  .carrier_reset
    call e5000b_full_reset
    jmp  .reset_checked
.carrier_reset:
    call e5000b_soft_reset
.reset_checked:
    test eax, eax
    jz   .reset_done
    lock inc qword [rel e5000b_recover_timeouts]
    jmp  .dead
.reset_done:
    ; Full chipinit reloads the station registers from the factory address.
    ; The PHY-preserving reset skips that write, so retain its identity refusal
    ; explicitly as well as the ordinary live station-address check below.
    test r12d, r12d
    jz   .station_identity
    mov  esi, 0x19E0
    call e5b_rd
    cmp  eax, [rel e5000b_mac]
    jne  .dead
    mov  esi, 0x19E4
    call e5b_rd
    cmp  ax, [rel e5000b_mac + 4]
    jne  .dead
.station_identity:
    ; the exact identity must survive the reset (a different device can never
    ; earn the recovery)
    call e5000b_read_mac
    cmp  eax, [rel e5000b_mac]
    jne  .dead
    cmp  dx, [rel e5000b_mac + 4]
    jne  .dead
    test r12d, r12d
    jnz  .carrier_arm
    call e5000b_arm_rings
    jmp  .arm_checked
.carrier_arm:
    call e5000b_arm_rings_preserve_phy
.arm_checked:
    test eax, eax
    jnz  .arm_fail
    mov  byte [rel e5000b_rings_ok], 1
    test r12d, r12d
    jnz  .link_back
    ; Bounded wait for the PHY to finish re-negotiating (multi-gig autoneg takes
    ; seconds) so this reset's OWN reply can still egress. The proof of recovery
    ; is the post-reset challenged reply the GPU observes, never this bit alone:
    ; a still-dark link after the wait is recorded, not fatal.
    mov  ebx, E5B_LINK_WAIT_MS
.link_wait:
    call e5000b_link_refresh
    cmp  byte [rel e5000b_link_up], 1
    je   .link_back
    mov  edi, 1000                                ; 1 ms
    call tsc_delay_us
    dec  ebx
    jnz  .link_wait
.link_back:
    mov qword [rel rtl8126_link_rearm_state], 0 ; retain counts, fresh edge after explicit recovery
    lock inc qword [rel e5000b_recover_successes]
    mov  byte [rel e5000b_recover_busy], 0
    xor  eax, eax
    add  rsp, 8
    pop  rbx
    pop  r12
    ret
.arm_fail:
.dead:
    ; A failed reset or identity check invalidates the old software rings too.
    ; Keep them closed until a later successful arm; never deliver stale RX or
    ; publish TX after this recovery has failed. Busy rejection skips this path.
    mov  byte [rel e5000b_rings_ok], 0
    lock inc qword [rel e5000b_recover_failures]
    mov  byte [rel e5000b_recover_busy], 0
.busy:
    mov  rax, -1
    add  rsp, 8
    pop  rbx
    pop  r12
    ret

; Final reporting is independent of the chip/native-acceptance marker.
; Exactly one match receives one final record, including early "absent" exits.
; Preserves every general-purpose register; the PCI reporting ABI does too.
r26_record_claim:
    push rdi
    push rcx
    push r8
    cmp  dword [rel e5000b_matches], 1
    jne  .out
    mov  edi, [rel e5000b_bdf]
    mov  ecx, PCI_DRV_RTL8126
    mov  r8d, PCI_CLAIM_FAILED
    cmp  byte [rel e5000b_registered], 1
    jne  .record
    mov  r8d, PCI_CLAIM_BOUND
.record:
    call pci_claim_packed16
.out:
    pop  r8
    pop  rcx
    pop  rdi
    ret

; ============================================================================
; e5000b_hw_bringup — the REAL RTL8126 init on the MSI signed trial. Emits the ONE
;   registered hw-only marker [msi.network.killer_e5000b.native] ONLY when every
;   earned condition holds (exactly one chip found + reset done + valid live MAC + rings
;   armed + registered + Intel-CT isolation preserved + live link). Bounded
;   everywhere; an absent RTL8126 degrades cleanly (no marker, no register, no hang).
; ============================================================================
e5000b_hw_bringup:
    R26_TERMINAL_PRODUCER e5000b_hw_bringup_active
e5000b_hw_bringup_active:
    A1_NATIVE_SOLE_REFUSE
    NATIVE_DRIVER_REFUSE 6
    PCIA_NATIVE_COLD_REFUSE                        ; before instance clearing or discovery
    push rbx
    push r12
    push r13
    mov  byte [rel e5000b_registered], 0
    mov  byte [rel e5000b_hw_ok], 0
    mov  byte [rel e5000b_link_up], 0
    mov  byte [rel e5000b_rings_ok], 0
    mov  byte [rel e5000b_mac_ok], 0
    mov  byte [rel e5000b_iso_ok], 0
    ; Observations never begin with the compiled expected identity, including
    ; a repeated bring-up that fails before reaching the live MAC read.
    mov  dword [rel e5000b_mac], 0
    mov  word [rel e5000b_mac + 4], 0
    mov  dword [rel e5000b_matches], 0
    mov  dword [rel e5000b_devid], 0
    ; --- 1. locate either RTL8126 PCI ID across ALL bus/dev/fn ---
    mov  qword [rel e5000b_bdf], -1
    lea  rdi, [rel e5000b_discover_cb]
    call pci_scan_with_filter
    cmp  qword [rel e5000b_bdf], -1
    je   .absent
    cmp  dword [rel e5000b_matches], 1
    jne  .absent                                  ; ambiguous: refuse, never guess
    mov  rax, [rel e5000b_bdf]
    mov  r12, rax
    shr  r12, 16
    and  r12d, 0xFF                               ; bus
    mov  r13, rax
    shr  r13, 8
    and  r13d, 0xFF                               ; dev
    and  eax, 0xFF                                ; fn
    mov  [rel e5000b_pci_bus], r12d
    mov  [rel e5000b_pci_dev], r13d
    mov  [rel e5000b_pci_fn], eax
    ; --- 2. PCI Command |= Memory Space + Bus Master (this exact function only) ---
    mov  edi, r12d
    mov  esi, r13d
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x04
    call pci_cfg_read32
    and  eax, 0xFFFF                              ; Status half is W1C, not Command
    or   eax, 0x06
    mov  r8d, eax
    mov  edi, r12d
    mov  esi, r13d
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x04
    call pci_cfg_write32
    ; --- 3. BAR2 (0x18) = RTL MMIO; honour a 64-bit BAR, require base < 4 GiB ---
    mov  edi, r12d
    mov  esi, r13d
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x18
    call pci_cfg_read32
    mov  ebx, eax
    test al, 0x01
    jnz  .absent                                  ; I/O BAR: not the MMIO window
    test al, 0x04
    jz   .bar32
    mov  edi, r12d
    mov  esi, r13d
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x1C
    call pci_cfg_read32
    mov  ecx, eax
    and  ebx, 0xFFFFFFF0
    mov  eax, ebx
    shl  rcx, 32
    or   rax, rcx
    jmp  .bar_have
.bar32:
    and  ebx, 0xFFFFFFF0
    mov  eax, ebx
.bar_have:
    test rax, rax
    jz   .absent
    mov  rcx, rax
    shr  rcx, 32
    jnz  .absent
    mov  [rel e5000b_bar], rax
    mov  [rel e5000b_region + HAL_R_BAR_BASE], rax
    mov  qword [rel e5000b_region + HAL_R_BAR_SIZE], 0x10000
    ; --- 4. full chip/OOB/power handoff reset (bounded and read back) ---
    call e5000b_full_reset
    test eax, eax
    jz   .reset_ok
    lock inc qword [rel e5000b_recover_timeouts]
    ; R1 failure containment: this function cannot retain bus-master authority.
    mov  edi, r12d
    mov  esi, r13d
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x04
    call pci_cfg_read32
    and  eax, 0xFFFB                              ; low Command only, BME clear
    mov  r8d, eax
    mov  edi, r12d
    mov  esi, r13d
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x04
    call pci_cfg_write32
    jmp  .diag_norings
.reset_ok:
    ; --- 5. capture this device's live unicast MAC; never a lab identity ---
    call e5000b_read_mac
    mov  [rel e5000b_mac + 0], eax
    mov  [rel e5000b_mac + 4], dx
    mov  eax, [rel e5000b_mac]
    test al, 1                                    ; multicast and broadcast are invalid
    jnz  .mac_checked
    movzx edx, word [rel e5000b_mac + 4]
    or   eax, edx                                 ; reject all six bytes zero
    jz   .mac_checked
    mov  byte [rel e5000b_mac_ok], 1
.mac_checked:
    ; --- 6. rings + buffers: DMA-backed, range-checked (own pool, never the CT's) ---
    mov  edi, E5B_NUM_TX * E5B_DESC_SIZE
    call dma_alloc
    test rax, rax
    jz   .diag_norings
    mov  [rel e5000b_tx_ring], rax
    mov  rdi, rax
    mov  esi, E5B_NUM_TX * E5B_DESC_SIZE
    call e5000b_dma_range_ok
    test eax, eax
    jz   .diag_norings
    mov  edi, E5B_NUM_RX * E5B_DESC_SIZE
    call dma_alloc
    test rax, rax
    jz   .diag_norings
    mov  [rel e5000b_rx_ring], rax
    mov  rdi, rax
    mov  esi, E5B_NUM_RX * E5B_DESC_SIZE
    call e5000b_dma_range_ok
    test eax, eax
    jz   .diag_norings
    mov  edi, E5B_TX_BUF
    call dma_alloc
    test rax, rax
    jz   .diag_norings
    mov  [rel e5000b_tx_buffer], rax
    mov  rdi, rax
    mov  esi, E5B_TX_BUF
    call e5000b_dma_range_ok
    test eax, eax
    jz   .diag_norings
    mov  edi, E5B_NUM_RX * E5B_RX_BUF
    call dma_alloc
    test rax, rax
    jz   .diag_norings
    mov  [rel e5000b_rx_buffers], rax
    mov  rdi, rax
    mov  esi, E5B_NUM_RX * E5B_RX_BUF
    call e5000b_dma_range_ok
    test eax, eax
    jz   .diag_norings
    ; --- 7. arm rings + chip, TX and RX live ---
    call e5000b_arm_rings
    test eax, eax
    jnz  .diag_norings
    mov  byte [rel e5000b_rings_ok], 1
    mov  byte [rel e5000b_hw_ok], 1
    ; --- 8. register as the SECONDARY native member ---
    call e5000b_create
    test rax, rax
    js   .register_refused
    mov  byte [rel e5000b_registered], 1
    ; --- 9. isolation diagnostic: does the Intel CT still own slot 0, HEALTH_OK?
    ;     paos_msi Task3477 gated acceptance on this while the CT was primary. In
    ;     the unified payload the Killer must not depend on an unrelated add-in
    ;     card being present, so it is recorded (e5000b_iso_ok), never gating.
    lea  r12, [rel netdev_table]
    mov  rax, [r12]
    lea  rdi, [rel e1000e_dev]
    cmp  rax, rdi
    jne  .iso_done
    cmp  dword [rdi + dev.health], HEALTH_OK
    jne  .iso_done
    mov  byte [rel e5000b_iso_ok], 1
.iso_done:
    ; --- 10. live link read. RCQ-14: a bounded autoneg wait for the exact Killer.
    ;     A 5GbE link still negotiating at ONE read left the port DEGRADED for the
    ;     whole boot: command_udp_init (right after this bring-up) never bound it
    ;     and nothing re-probes a DEGRADED member, so the MSI never answered
    ;     natively (r4.2: exact BootReady, 0 replies). Same budget and 1 ms poll
    ;     as e5000b_recover's post-reset wait. ---
    cmp  byte [rel e5000b_mac_ok], 1
    jne  .link_once                               ; not our exact port: one read, no wait
    call e5000b_wait_link
    jmp  .link_read
.link_once:
    call e5000b_link_refresh
.link_read:
    ; --- 11. EARN the marker iff valid live MAC + rings + live link ---
    cmp  byte [rel e5000b_mac_ok], 1
    jne  .no_marker
    cmp  byte [rel e5000b_link_up], 1
    jne  .link_late
    mov  dword [rel e5000b_dev + dev.health], HEALTH_OK
    lea  rdi, [rel str_e5000b_native]
    call serial_string
    jmp  .diag
.link_late:
    ; RCQ-10: the exact Killer, rings armed, link still down after the wait: DEGRADED
    ; for link only, so netdev_link_reprobe promotes it when the link comes up.
    or   dword [rel e5000b_dev + dev.flags], NETDEV_F_LINK_WAIT
.no_marker:
    mov  dword [rel e5000b_dev + dev.health], HEALTH_DEGRADED
    jmp  .diag
.register_refused:
    ; Rings and RE/TE are live but no netdev entry owns the device: nothing would
    ; poll, recover or quiesce it. Contain it as the reset-failure exit does
    ; (this function cannot retain bus-master authority) and drop readiness.
    mov  byte [rel e5000b_hw_ok], 0
    mov  byte [rel e5000b_rings_ok], 0
    mov  edi, [rel e5000b_pci_bus]
    mov  esi, [rel e5000b_pci_dev]
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x04
    call pci_cfg_read32
    and  eax, 0xFFFB                              ; low Command only, BME clear
    mov  r8d, eax
    mov  edi, [rel e5000b_pci_bus]
    mov  esi, [rel e5000b_pci_dev]
    mov  edx, [rel e5000b_pci_fn]
    mov  ecx, 0x04
    call pci_cfg_write32
    jmp  .no_marker
.diag_norings:
    mov  byte [rel e5000b_rings_ok], 0
    jmp  .diag
.absent:
    lea  rdi, [rel str_e5000b_absent]
    call serial_string
    jmp  .done
.diag:
    lea  rdi, [rel str_e5000b_diag]
    call serial_string
    mov  edi, [rel e5000b_pci_bus]
    call serial_hex64
    lea  rdi, [rel str_e5000b_diag_df]
    call serial_string
    mov  edi, [rel e5000b_pci_dev]
    call serial_hex64
    mov  edi, [rel e5000b_pci_fn]
    call serial_hex64
    lea  rdi, [rel str_e5000b_diag_bar]
    call serial_string
    mov  rdi, [rel e5000b_region + HAL_R_BAR_BASE]
    call serial_hex64
    lea  rdi, [rel str_e5000b_diag_mac]
    call serial_string
    mov  edi, [rel e5000b_mac]
    call serial_hex64
    lea  rdi, [rel str_e5000b_diag_st]
    call serial_string
    movzx edi, byte [rel e5000b_mac_ok]
    call serial_hex64
    movzx edi, byte [rel e5000b_rings_ok]
    call serial_hex64
    movzx edi, byte [rel e5000b_iso_ok]
    call serial_hex64
    movzx edi, byte [rel e5000b_link_up]
    call serial_hex64
    mov  edi, [rel e5000b_link_speed]
    call serial_hex64
    call serial_newline
.done:
    call r26_record_claim
    pop  r13
    pop  r12
    pop  rbx
    ret

rtl8126_terminal_quiesce:
%include "dev/net/rtl8126_terminal.inc"

; --- e5000b data (in-image writable) --------------------------------------------
e5000b_dev:        times dev_size db 0
e5000b_ops:        times netdev_ops_size db 0
e5000b_region:     times 16 db 0                  ; HAL region: .bar_base (dq) + .bar_size (dq)
e5000b_slot:       dq 0
e5000b_bmcr_valid: db 0
e5000b_reset_phase: db 0
e5000b_drain_expired: db 0
e5000b_bmcr_before: dw 0
e5000b_bmcr_after: dw 0
e5000b_phy_state: dw 0
align 8
e5000b_bdf:        dq -1
e5000b_bar:        dq 0
e5000b_tx_ring:    dq 0
e5000b_rx_ring:    dq 0
e5000b_tx_buffer:  dq 0
e5000b_rx_buffers: dq 0
e5000b_isr_seen: dq 0                  ; OR of actual existing ACK observations
e5000b_rx_poll_calls: dq 0
e5000b_rx_status_acks: dq 0             ; latched ISR classes observed at existing W1C
e5000b_tx_status_acks: dq 0             ; not hardware delivered interrupt counts
e5000b_tx_frames:  dq 0
e5000b_rx_frames:  dq 0
e5000b_tx_drops:   dq 0
e5000b_rx_drops:   dq 0
e5000b_tx_timeouts: dq 0
e5000b_tx_wraps:   dq 0
e5000b_rx_wraps:   dq 0
e5000b_owner_mismatches: dq 0
e5000b_recover_attempts: dq 0
e5000b_recover_successes: dq 0
e5000b_recover_failures: dq 0
e5000b_recover_timeouts: dq 0
e5000b_rx_du_acks: dq 0                           ; latched RDU/FIFO status acknowledged
e5000b_devid:      dd 0                ; actual first matched device ID, zero before discovery
e5000b_matches:    dd 0
e5000b_pci_bus:    dd 0
e5000b_pci_dev:    dd 0
e5000b_pci_fn:     dd 0
e5000b_tx_head:    dd 0
e5000b_rx_cursor:  dd 0
e5000b_link_speed: dd 0
e5000b_registered: db 0             ; current bring-up registration outcome only
e5000b_hw_ok:      db 0
e5000b_link_up:    db 0
e5000b_rings_ok:   db 0
e5000b_mac_ok:     db 0
e5000b_iso_ok:     db 0
e5000b_recover_busy: db 0
; Observed station address, unavailable until the live e5000b_read_mac.
e5000b_mac:        times 6 db 0
e5000b_tx_busy:    db 0             ; TX producer admission (XCHG only)
align 8
e5000b_info:
    dq 0                                   ; .name: set at register time (org 0 image: no static pointers)
    dd 1500
    db 64
    dd 0
    dd 0
str_e5000b_name:   db "e5000b", 0
str_rtl8126_gone: db "[PAOS64] rtl8126 unavailable: software quarantine, DMA custody retained",13,10,0
; The backend family token of the COMPAT HW nic member (the interface keeps
; dev.name e5000b), the same token as this chip's PCI claim (PCI_DRV_RTL8126).
str_rtl8126_name:  db "rtl8126", 0
; The ONE registered marker for Task3477 (hw-only; never fires in QEMU). EXACT bytes.
str_e5000b_native: db "[PAOS64] MSI Killer E5000B physical native acceptance [msi.network.killer_e5000b.native]", 13, 10, 0
str_e5000b_absent: db "[PAOS64] L2 netdev: RTL8126 Killer E5000B (10ec:5000) not present -> not registered [netdev.rtl8126.absent]", 13, 10, 0
str_e5000b_diag:       db "[PAOS64] L2 netdev: e5000b.diag bus=", 0
str_e5000b_diag_df:    db " devfn=", 0
str_e5000b_diag_bar:   db " bar=", 0
str_e5000b_diag_mac:   db " mac0_3=", 0
str_e5000b_diag_st:    db " [macok rings iso link speed]=", 0

%include "dev/net/rtl8126_bsd_facts.inc"

; Boot-local terminal state is never cleared by attach/recovery.
rtl8126_gone: db 0                   ; sticky software withdrawal, custody retained
rtl8126_gone_streak: db 0            ; consecutive unavailable samples + absent identity
rtl8126_terminal_gate: db 0
rtl8126_terminal_latched: db 0

; All calls are inside R26_TERMINAL_PRODUCER; never reacquire that gate.
r26_lr_tick:
    NATIVE_DRIVER_REFUSE 6
    lea rax, [rel rtl8126_link_rearm_state]
    REALTEK_LINK_REARM_BODY r26
r26_lr_sample:
    cmp byte [rel rtl8126_gone],0
    jne .unknown
    cmp byte [rel e5000b_rings_ok], 1
    jne .bad
    cmp qword [rel e5000b_tx_ring], 0
    je .bad
    mov esi, R26_PHYSTAT
    call e5b_rd
    jc .bad
    movzx eax, ax
    mov edx, eax
    cmp eax, 0xffff
    je .unavailable
    mov byte [rel rtl8126_gone_streak],0
    shr eax, 1
    and eax, 1
    ret
.bad:
    mov byte [rel rtl8126_gone_streak],0
.unknown:
    mov edx, REALTEK_LR_UNREAD
    mov rax, -1
    ret
.unavailable:
    call r26_gone_observe
    jmp .unknown

; Software withdrawal only. Retain all native resources and ownership flags.
r26_gone_observe:
    cmp byte [rel e5000b_registered],1
    jne .reset
    cmp byte [rel e5000b_rings_ok],1
    jne .reset
    xor ecx,ecx
    call r26_terminal_cfg
    cmp eax,-1
    jne .reset
    inc byte [rel rtl8126_gone_streak]
    cmp byte [rel rtl8126_gone_streak],3
    jb .out
    mov byte [rel rtl8126_gone],1
    mov dword [rel e5000b_dev+dev.health],HEALTH_DEAD
    mov byte [rel e5000b_link_up],0
    mov dword [rel e5000b_link_speed],0
    lea rdi,[rel str_rtl8126_gone]
    call serial_string
.out:
    ret
.reset:
    mov byte [rel rtl8126_gone_streak],0
    ret

r26_lr_cmd:
    mov esi, R26_CMD_DWORD         ; command byte at +3
    call e5b_rd
    jc .bad
    shr eax, 24
    ret
.bad:
    mov eax, REALTEK_LR_UNREAD
    ret
r26_lr_own:
    mov r8, [rel e5000b_tx_ring]
    xor eax, eax
    xor ecx, ecx
.loop:
    clflush [r8]
    mfence
    test dword [r8], R26_OWN
    jz .next
    bts eax, ecx
.next:
    add r8, E5B_DESC_SIZE
    inc ecx
    cmp ecx, E5B_NUM_TX
    jb .loop
    ret
r26_lr_wake:
    ; A carrier owner may already have restored BMCR and restarted autoneg. When
    ; that negotiation has completed at this physical up edge, restarting it
    ; again needlessly drops carrier for a second training interval. This is
    ; especially visible on the 5G PHY. Read both words through the checked
    ; OCP transport while the producer gate is held; an unavailable read is
    ; a failure, never evidence that the PHY is ready. A sleeping or unfinished
    ; PHY retains the existing checked wake path. DMA recovery below is unchanged.
    mov edx, (0xa400 << 15)
    xor eax, eax
    call rtl8126_carrier_ocp
    cmp rax, 0xffff
    jae .bad
    and eax, 0xde00                ; reset, loopback, AN, PDOWN, isolate, restart
    cmp eax, 0x1000                ; awake, AN enabled, no restart outstanding
    jne .wake
    mov edx, (0xa402 << 15)
    xor eax, eax
    call rtl8126_carrier_ocp
    cmp rax, 0xffff
    jae .bad
    test eax, 0x20                 ; current autonegotiation complete
    jz .wake
    xor eax, eax
    ret
.wake:
    jmp e5000b_phy_wake
.bad:
    mov rax, -1
    ret
r26_lr_phy_read:
    mov esi, edi
    jmp e5b_phy_read
r26_lr_ready:
    REALTEK_PHY_READY_BODY r26
r26_lr_reset:
    jmp e5000b_carrier_recover_active
; Live command-NIC link for NIC_LINK and netcheck link= (td-row5 11-21, the
; rtl8168_link_live rule of ROOT120117): memory only, no hardware read, so every
; reply may call it. 1 iff the terminal latch is clear, the NIC is up with open
; rings, the transition machine is up (phase 1) and its latest raw PHYSTAT
; sample, taken by r26_lr_tick on every TX and RX poll, has the link bit. A
; down, settling, recovering, failed or closed NIC is 0.
rtl8126_link_live:
    xor eax, eax
    cmp byte [rel rtl8126_gone],0
    jne .out
    cmp byte [rel rtl8126_terminal_latched], 0
    jne .out
    cmp byte [rel e5000b_hw_ok], 1
    jne .out
    cmp byte [rel e5000b_rings_ok], 1
    jne .out
    cmp qword [rel rtl8126_link_rearm_state], 1
    jne .out
    mov rdx, [rel rtl8126_link_rearm_state+REALTEK_LR_PHYS]
    cmp rdx, 0xffff
    jae .out
    shr edx, 1
    and edx, 1
    mov eax, edx
.out:
    ret
r26_lr_close:
    mov byte [rel e5000b_rings_ok], 0
    mov byte [rel e5000b_link_up], 0
    ret
; Five counts; once the tick has run, ten more: phase, saved OWN, live OWN,
; PHY status, BMCR, BMSR, CMD, TX timeouts, rx_poll calls, ticks. EAX = 5/15.
rtl8126_link_rearm_counts:
    lea r8, [rel rtl8126_link_rearm_state+16]
    xor ecx, ecx
.copy:
    mov rax, [r8+rcx*8]
    mov [rdi+rcx*8], rax
    inc ecx
    cmp ecx, 5
    jb .copy
    mov eax, 5
    lea r8, [rel rtl8126_link_rearm_state]
    cmp qword [r8+REALTEK_LR_TICKS], 0
    je .out                          ; never driven: the legacy five-count tuple
    lea r9, [rdi+40]
    REALTEK_LR_RECORD
    mov rax, [rel e5000b_tx_timeouts]
    mov [r9+56], rax
    mov rax, [rel e5000b_rx_poll_calls]
    mov [r9+64], rax
    mov eax, 15
.out:
    ret
align 8
rtl8126_link_rearm_state: times REALTEK_LR_SIZE db 0
