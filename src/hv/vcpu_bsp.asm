;; MODULE hv/vcpu_bsp
;; LAYER 5
;; EXPORTS vcb_go, vcb_dispatch, vcb_armed_waits, vcb_armed_timeouts, vcb_armed_wait_tsc, vcb_start_refuse_site, vcb_start_refuse_why, vcb_handoff_active, vcb_entry_stop, vcb_guestcpu, vcb_fail_stop, vcb_owner_vmcs, vcb_stop_detail, vcb_entry_stop_detail, vcb_fail_stop_detail
;; IMPORTS hv/vcpu_svm_run, hv/vcpu_status, hv/vcpu_bsp_dispatch, hv/vcpu_bsp_lifecycle, hv/vmx, hv/vcpu_ap, hv/vcpu_ap_run, hv/vcpu_ap_vmx, core/smp, core/idt
;; CAPS
;; OWNER saga:hv
;; CONTEXT: bsp_only
; Creator: Codex / rc-vm-claude. START publishes READY only after preparation
; and complete retained-input verification. Dispatch requires both cores root.
%include "hv/vcpu_bsp.inc"
%include "hv/vcpu_ap_xstate.inc"
VCB_STOP equ 0x305

; BSP RDI retained boundary frame, IF0, AFTER own entry executor and last
; preparation helper, BEFORE FINAL. No executor call after publishing GO.
vcb_go:
    cmp  qword [rel vca_ready], 0
    je   .single
    cmp  qword [rel vca_ready], 1
    jne  vcb_pred_00070014
    cmp  dword [rel vcb_handoff_active], 0
    jne  vcb_pred_00070016
    test dword [rel vcg_abort], VCG_ABORT_BIT
    jnz  vcg_bsp_abort_seen
    cmp  rdi, [rel hv_vmx_boundary_frame]
    jne  vcb_pred_0007001a
    cmp  qword [rdi + HVB_ACTIVE], 1
    jne  vcb_pred_0007001c
    cmp  qword [rdi + HVB_FRONTIER], 1
    jne  vcb_pred_0007001e
    cmp  dword [rdi + HVB_SVM], 2
    jne  vcb_pred_00070020
    cmp  dword [rdi + HVB_CUSTODY_KIND], 3
    jne  vcb_pred_00070022
    mov  rax, [rdi + HVB_LEASE]
    test rax, rax
    jz  vcb_pred_00070025
    cmp  rax, -1
    je  vcb_pred_00070027
    cmp  byte [rel vcg_root], 1
    jne  vcb_pred_00070029
    cmp  byte [rel vcg_root + 1], 1
    jne  vcb_pred_0007002b
    cmp  qword [rel vca_vmx + VAP_CURRENT], 0
    jne  vcb_pred_0007002d
    cmp  qword [rel vca_xstate + VAX_SAVED], 0
    jne  vcb_pred_0007002f
    cmp  qword [rel vca_go_desc], 1
    jne  vcb_pred_00070031
    mov  rdx, [rel vca_reset]
    test rdx, rdx
    jz  vcb_pred_00070034
    cmp  [rel vca_go_desc + 8], rdx
    jne  vcb_pred_00070036
    mov  rdx, [rel vca_vmx + VAP_CS]
    cmp  [rel vca_go_desc + 32], rdx
    jne  vcb_pred_00070039
    mov  ecx, [rel vcg_go]
    cmp  ecx, [rel vcg_ack]
    jne  vcb_pred_0007003c
    inc  ecx
    jz  vcb_pred_0007003e                       ; no generation reuse on wrap
    mov  [rel vca_go_desc + 16], rax
    mov  [rel vca_go_desc + 24], rcx
    mov  rdi, rax
    call vcg_gang_go                    ; last ordinary CALL: GO published
    ; S7 rendezvous (rc-root 11-21 17:35): vCPU0 enters only once vCPU1 has
    ; armed for this GO (AP at its final pre-entry check) or closed it (idle,
    ; refused, canceled, lost), so vCPU1 runs for the whole of vCPU0's run
    ; instead of racing its preamble against vCPU0's first exit. Loads, PAUSE
    ; and this core's own counters only; no executor, VMCS or shared write.
    ; Bounded by VCG_WAIT_MS: a timeout is counted and entry goes on exactly as
    ; before. ABORT is the same stop as at this function's head.
    mov  r10d, [rel vcg_go]
    rdtsc
    shl  rdx, 32
    or   rax, rdx
    mov  r11, rax                       ; wait start
    VCG_DEADLINE r9                     ; clobbers RAX, RCX, RDX
.armed_wait:
    cmp  r10d, [rel vca_armed]
    je   .armed
    test dword [rel vcg_abort], VCG_ABORT_BIT
    jnz  vcg_bsp_abort_seen
    pause
    rdtsc
    shl  rdx, 32
    or   rax, rdx
    cmp  rax, r9
    jb   .armed_wait
    inc  qword [rel vcb_armed_timeouts]
    jmp  .armed_end
.armed:
    inc  qword [rel vcb_armed_waits]
.armed_end:
    rdtsc
    shl  rdx, 32
    or   rax, rdx
    sub  rax, r11
    add  [rel vcb_armed_wait_tsc], rax
    ret
.single:
    ret

; Both cores root, AP has closed executor/cleared its VMCS and ACKed this GO.
; Called before vCPU0's ordinary dispatch, with the BSP's own pair closed.
; ->EAX1 continue,0 clean guest stop/refusal, or nonresuming poison.
vcb_dispatch:
    cmp  qword [rel vca_ready], 0
    je   .single
    cmp  qword [rel vca_ready], 1
    jne  vcb_pred_0007004d
    cmp  dword [rel vcb_handoff_active], 0
    jne  vcb_pred_0007004f
    test dword [rel vcg_abort], VCG_ABORT_BIT
    jnz  vcg_bsp_abort_seen
    cmp  byte [rel vcg_root], 1
    jne  vcb_pred_00070053
    cmp  byte [rel vcg_root + 1], 1
    jne  vcb_pred_00070055
    mov  eax, [rel vcg_go]
    test eax, eax
    jz  vcb_pred_00070058
    cmp  eax, [rel vcg_ack]
    jne  vcb_pred_0007005a
    cmp  qword [rel vca_vmx + VAP_CURRENT], 0
    jne  vcb_pred_0007005c
    cmp  qword [rel vca_xstate + VAX_SAVED], 0
    jne  vcb_pred_0007005e
    mov  rdx, [rel hv_vmx_boundary_frame]
    test rdx, rdx
    jz  vcb_pred_00070061
    cmp  qword [rdx + HVB_ACTIVE], 0
    jne  vcb_pred_00070063
    cmp  qword [rdx + HVB_FRONTIER], 0
    jne  vcb_pred_00070065
    cmp  dword [rel vca_status], 3
    je   .refused
    cmp  dword [rel vca_status], 2
    ja  vcb_pred_00070069
    jne  .idle_cycle
    cmp  eax, [rel vca_deferred]
    jne  vcb_pred_0007006c
    jmp  .bound_cycle
.idle_cycle:
    cmp  dword [rel vca_deferred], 0
    jne  vcb_pred_00070070
.bound_cycle:
    cmp  rax, [rel vca_go_desc + 24]
    jne  vcb_pred_00070073
    mov  rax, [rel vca_reset]
    test rax, rax
    jz  vcb_pred_00070076
    cmp  [rel vca_go_desc + 8], rax
    jne  vcb_pred_00070078
    mov  rax, [rel vcg_token]
    cmp  [rel vca_go_desc + 16], rax
    jne  vcb_pred_0007007b
    push rbx
    sub  rsp, 16
    vmptrst [rsp]
    jc  vcb_pred_0007007f
    jz  vcb_pred_00070080
    mov  rax, [rsp]
    cmp  rax, [rel hv_launch_vmcs_pa]
    jne  vcb_pred_00070083
    cmp  rax, [rel vca_vmx + VAP_CS]
    je  vcb_pred_00070085
    mov  [rel vcb_owner_vmcs], rax
    call vcd_ops_check                   ; validate finite accessors BEFORE load1
    sidt [rel vcb_dispatch_idtr]
    mov  dword [rel vcb_handoff_active], 1 ; BEFORE making AP VMCS current
    lidt [rel vcg_idtr_bsp]               ; own fault path retires the AP VMCS
    vmptrld [rel vca_vmx + VAP_CS]
    jc   .load_fail
    jz   .load_fail
    call vcb_swap
    call vcl_service                    ; reset/SIPI only with both cores root
    test eax, eax
    jnz  .poll                          ; reset invalidates any deferred exit
    cmp  dword [rel vca_status], 2
    jne  .poll                          ; idle/timer cycles have no exit to replay
    call vcd_dispatch
    mov  ebx, eax
    test eax, eax
    jz   .dispatched
    call vcl_wake                       ; HLT wakes only on a queued legal event
    jmp  .dispatched
.poll:
    call vcl_poll                        ; local timer/IPI service, no stale exit
    mov  ebx, eax
.dispatched:
    call vcb_swap                        ; retain AP updates; restore all BSP records
    call vcb_retire
    call vst_status_cycle
    mov  dword [rel vca_deferred], 0     ; consume exactly once, after VMCS restore
    mov  dword [rel vca_status], 0
    mov  eax, ebx
    add  rsp, 16
    pop  rbx
    ret
.load_fail:
    call vcb_retire                     ; restore even on failed acquisition
    jmp  vcb_pred_000700a9
.refused:
    sub  rsp, 8
    call vst_status_cycle
    add  rsp, 8
    xor  eax, eax
    ret
.single:
    mov  eax, 1
    ret

; Involutive swap, only while both cores root and AP cannot receive another GO.
; The table is fixed. Shared devices stay shared; per-vCPU registers/counters
; and XCR0 never alias vCPU0 during the selected dispatcher's call.
%macro VCB_SWAP_BYTES 3
    lea  rdi, [rel %1]
    lea  rsi, [rel %2]
    mov  ecx, %3
%%byte:
    mov  al, [rdi]
    mov  dl, [rsi]
    mov  [rdi], dl
    mov  [rsi], al
    inc  rdi
    inc  rsi
    dec  ecx
    jnz  %%byte
%endmacro
; RIP-relative addresses remain correct across initialized WDATA and the
; zero-fill tail. A stored A-B offset cannot span those placement domains.
vcb_swap:
    VCB_SWAP_BYTES hv_linux_gpr, vca_gpr, 120
    VCB_SWAP_BYTES hv_exit_reason, vcb_exit_reason, 4
    VCB_SWAP_BYTES hv_guestcpu_run_tsc_accum, vcb_guestcpu, 8
    VCB_SWAP_BYTES hv_guestcpu_last_progress_tsc, vcb_guestcpu+8, 8
    VCB_SWAP_BYTES hv_guestcpu_interrupts, vcb_guestcpu+16, 8
    VCB_SWAP_BYTES hv_guestcpu_halt_wakes, vcb_guestcpu+24, 8
    VCB_SWAP_BYTES hv_guestcpu_faults, vcb_guestcpu+32, 8
    VCB_SWAP_BYTES hv_linux_guest_xcr0, vca_xstate+VAX_VALUE, 8
    ret

; On all returning paths: VMCLEAR vCPU1 then load the exact saved vCPU0 identity.
; Attempt both even when CLEAR fails; retain the handoff flag on any failure.
vcb_retire:
    xor  r10d, r10d
    vmclear [rel vca_vmx + VAP_CS]
    setc r10b
    setz r11b
    or   r10b, r11b
    vmptrld [rel vcb_owner_vmcs]
    jc  vcb_pred_000700db
    jz  vcb_pred_000700dc
    test r10d, r10d
    jnz  vcb_pred_000700de
    mov  dword [rel vcb_handoff_active], 0
    lidt [rel vcb_dispatch_idtr]
    ret

; Entry guard is also reachable after guest restore/FINAL: no CALL or RET
; before unconditional stop floor. Restore VMCS ownership before fatal output.
; Direct internal failures from the selected-vCPU handlers share retirement.
vcb_fail_stop:
    xor esi, esi
vcb_fail_stop_detail:
    cmp qword [rel vsr_enabled], 1
    je vsr_stop
    cmp  dword [rel vcb_handoff_active], 0
    je   vcb_stop_detail
    jmp  vcb_entry_stop_detail
vcb_entry_stop:
    xor esi, esi
vcb_entry_stop_detail:
    vmclear [rel vca_vmx + VAP_CS]
    vmptrld [rel vcb_owner_vmcs]
    jmp  vcb_stop_detail
vcb_stop:
    xor esi, esi
vcb_stop_detail:
    mov  byte [rel vcg_root], 1
    mov  dword [rel smp_core_custody_gate], 4
    VCG_STOP_FLOOR
    mov  edi, VCB_STOP
    jmp  cpu_boundary_fail_stop_detail

%macro WDATA_hv_vcpu_bsp 0
align 8, db 0
vcb_dispatch_idtr: times 10 db 0
align 8, db 0
vcb_owner_vmcs: dq 0
vcb_handoff_active: dd 0
vcb_exit_reason: dd 0
vcb_guestcpu: times 5 dq 0
vcb_armed_waits: dq 0                 ;S7 rendezvous since boot: AP armed/closed in time
vcb_armed_timeouts: dq 0              ;waits that reached VCG_WAIT_MS (entered anyway)
vcb_armed_wait_tsc: dq 0              ;TSC the BSP spent in those waits
vcb_start_refuse_site: dq 0           ;this START's launch-time S7 refusal: 1 vst_select, 2 vst_activate
vcb_start_refuse_why: dq 0            ;site 1: vst_admit's EDX reason (1-22); site 2: 0
%endmacro
WDATA_DEFER WDATA_hv_vcpu_bsp

; Failure-only public branch-site literals. No load, helper or normal-path write.
vcb_pred_00070014:
    mov esi, 0x00070014
    jmp vcb_stop_detail
vcb_pred_00070016:
    mov esi, 0x00070016
    jmp vcb_entry_stop_detail
vcb_pred_0007001a:
    mov esi, 0x0007001A
    jmp vcb_stop_detail
vcb_pred_0007001c:
    mov esi, 0x0007001C
    jmp vcb_stop_detail
vcb_pred_0007001e:
    mov esi, 0x0007001E
    jmp vcb_stop_detail
vcb_pred_00070020:
    mov esi, 0x00070020
    jmp vcb_stop_detail
vcb_pred_00070022:
    mov esi, 0x00070022
    jmp vcb_stop_detail
vcb_pred_00070025:
    mov esi, 0x00070025
    jmp vcb_stop_detail
vcb_pred_00070027:
    mov esi, 0x00070027
    jmp vcb_stop_detail
vcb_pred_00070029:
    mov esi, 0x00070029
    jmp vcb_stop_detail
vcb_pred_0007002b:
    mov esi, 0x0007002B
    jmp vcb_stop_detail
vcb_pred_0007002d:
    mov esi, 0x0007002D
    jmp vcb_stop_detail
vcb_pred_0007002f:
    mov esi, 0x0007002F
    jmp vcb_stop_detail
vcb_pred_00070031:
    mov esi, 0x00070031
    jmp vcb_stop_detail
vcb_pred_00070034:
    mov esi, 0x00070034
    jmp vcb_stop_detail
vcb_pred_00070036:
    mov esi, 0x00070036
    jmp vcb_stop_detail
vcb_pred_00070039:
    mov esi, 0x00070039
    jmp vcb_stop_detail
vcb_pred_0007003c:
    mov esi, 0x0007003C
    jmp vcb_stop_detail
vcb_pred_0007003e:
    mov esi, 0x0007003E
    jmp vcb_stop_detail
vcb_pred_0007004d:
    mov esi, 0x0007004D
    jmp vcb_stop_detail
vcb_pred_0007004f:
    mov esi, 0x0007004F
    jmp vcb_entry_stop_detail
vcb_pred_00070053:
    mov esi, 0x00070053
    jmp vcb_stop_detail
vcb_pred_00070055:
    mov esi, 0x00070055
    jmp vcb_stop_detail
vcb_pred_00070058:
    mov esi, 0x00070058
    jmp vcb_stop_detail
vcb_pred_0007005a:
    mov esi, 0x0007005A
    jmp vcb_stop_detail
vcb_pred_0007005c:
    mov esi, 0x0007005C
    jmp vcb_stop_detail
vcb_pred_0007005e:
    mov esi, 0x0007005E
    jmp vcb_stop_detail
vcb_pred_00070061:
    mov esi, 0x00070061
    jmp vcb_stop_detail
vcb_pred_00070063:
    mov esi, 0x00070063
    jmp vcb_stop_detail
vcb_pred_00070065:
    mov esi, 0x00070065
    jmp vcb_stop_detail
vcb_pred_00070069:
    mov esi, 0x00070069
    jmp vcb_stop_detail
vcb_pred_0007006c:
    mov esi, 0x0007006C
    jmp vcb_stop_detail
vcb_pred_00070070:
    mov esi, 0x00070070
    jmp vcb_stop_detail
vcb_pred_00070073:
    mov esi, 0x00070073
    jmp vcb_stop_detail
vcb_pred_00070076:
    mov esi, 0x00070076
    jmp vcb_stop_detail
vcb_pred_00070078:
    mov esi, 0x00070078
    jmp vcb_stop_detail
vcb_pred_0007007b:
    mov esi, 0x0007007B
    jmp vcb_stop_detail
vcb_pred_0007007f:
    mov esi, 0x0007007F
    jmp vcb_stop_detail
vcb_pred_00070080:
    mov esi, 0x00070080
    jmp vcb_stop_detail
vcb_pred_00070083:
    mov esi, 0x00070083
    jmp vcb_stop_detail
vcb_pred_00070085:
    mov esi, 0x00070085
    jmp vcb_stop_detail
vcb_pred_000700a9:
    mov esi, 0x000700A9
    jmp vcb_stop_detail
vcb_pred_000700db:
    mov esi, 0x000700DB
    jmp vcb_stop_detail
vcb_pred_000700dc:
    mov esi, 0x000700DC
    jmp vcb_stop_detail
vcb_pred_000700de:
    mov esi, 0x000700DE
    jmp vcb_stop_detail
