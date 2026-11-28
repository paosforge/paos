;; MODULE hv/vcpu_bsp_state
;; LAYER 5
;; EXPORTS vcb_dr, vcb_debug, vcb_cr, vcb_msr, vcb_xsetbv, vcb_lapic_msr, vcb_lapic_pick, vcb_cpuid, vcb_guest_msrs, vcb_efer_mask, vcb_entry_ctls, vcb_xcr0_allowed
;; IMPORTS hv/vcpu_svm_run, hv/vcpu_svm_dispatch, hv/vcpu_bsp, hv/vcpu_ap, hv/vcpu_ap_run, hv/vcpu_ap_mode, hv/vcpu_ap_efer, hv/vmx, hv/guest_lapic, hv/vcpu_cpuid
;; CAPS
;; OWNER saga:hv
;; CONTEXT: bsp_only
; Creator: Codex / rc-vm-claude. Called only with READY1, both cores root,
; closed executors, IF0, and the selected vCPU's VMCS current on the BSP.
; START must freeze the three vCPU0 policy words, CPUID (48-bit linear
; addresses, no LA57), MSR list IDs/addresses and PAT/EFER swap controls.
; There is no READY publisher here. No host MSR or XCR0 instruction occurs.
%include "hv/vcpu_ap_xstate.inc"

; MOV-DR exit qualification from the current selected VMCS. EAX1 done,
;2 #GP,3 #UD,4 GD #DB (no RIP advance). No physical debug instruction here.
; START hides RTM/bus-lock/debug extensions and fixes the 48-bit guest model.
; DR0..3 accept every64-bit value on Intel, including noncanonical addresses.
; VMCS saves/loads DR7; the entry engine switches private DR0..3 and DR6.
vcb_dr:
    cmp qword [rel vsr_enabled], 1
    je vsr_stop
    push rbx
    push r12
    push r13
    push r14
    push r15
    cmp  qword [rel vca_ready], 1
    jne  vcb_pred_000c001f
    cmp  dword [rel vcb_handoff_active], 1
    ja  vcb_pred_000c0021
    test rdi, ~0xF17
    jnz  vcb_pred_000c0023
    mov  r12d, edi
    mov  ebx, edi
    and  ebx, 7
    cmp  ebx, 4
    jb   .cpl
    cmp  ebx, 5
    ja   .cpl
    mov  edi, 0x6804
    vmread rax, rdi
    jc  vcb_pred_000c002d
    jz  vcb_pred_000c002e
    test eax, 8                       ; DR4/5 #UD precedes CPL and GD
    jnz  .ud
    add  ebx, 2                       ; legacy aliases of DR6/7
.cpl:
    mov  edi, 0x4818
    vmread rax, rdi
    jc  vcb_pred_000c0035
    jz  vcb_pred_000c0036
    test eax, 0x60
    jnz  .gp
    lea  r14, [rel vcb_debug]
    cmp  dword [rel vcb_handoff_active], 0
    je   .selected
    lea  r14, [rel vca_debug]
.selected:
    mov  edi, 0x681A
    vmread r15, rdi
    jc  vcb_pred_000c0040
    jz  vcb_pred_000c0041
    test r15, 1 << 13
    jnz  .gd
    mov  edi, 0x4816
    vmread rax, rdi
    jc  vcb_pred_000c0046
    jz  vcb_pred_000c0047
    mov  r13d, eax                    ; actual CS.L selects operand width
    mov  eax, r12d
    shr  eax, 8
    and  eax, 0xF
    lea  rdx, [rel hv_linux_cr_gpr_map]
    movzx r15d, byte [rdx + rax]
    test r12d, 0x10
    jnz  .read
    cmp  r15d, 0xFF
    je   .source_rsp
    lea  rax, [rel hv_linux_gpr]
    mov  rsi, [rax + r15]
    jmp  .source
.source_rsp:
    mov  edi, 0x681C
    vmread rsi, rdi
    jc  vcb_pred_000c0058
    jz  vcb_pred_000c0059
.source:
    test r13d, 1 << 13
    jnz  .width
    mov  esi, esi                     ; all non64 modes use32-bit operands
.width:
    cmp  ebx, 6
    jb   .address_write
    mov  rax, rsi
    shr  rax, 32
    jnz  .gp                         ; DR6/7 bits63:32 are reserved
    cmp  ebx, 6
    jne  .dr7_write
    and  esi, 0xE00F
    or   esi, 0xFFFF0FF0              ; reserved/reset bits, no RTM/bus-lock
    mov  [r14 + 32], rsi
    jmp  .done
.dr7_write:
    and  esi, 0xFFFF23FF              ; hide RTM; bits12/14/15 read zero
    or   esi, 0x400                   ; bit10 reads one
    mov  edi, 0x681A
    vmwrite rdi, rsi
    jc  vcb_pred_000c006f
    jz  vcb_pred_000c0070
    jmp  .done
.address_write:
    mov  [r14 + rbx*8], rsi
    jmp  .done
.read:
    cmp  ebx, 7
    je   .dr7_read
    cmp  ebx, 6
    je   .dr6_read
    mov  rdx, [r14 + rbx*8]
    jmp  .dest
.dr6_read:
    mov  rdx, [r14 + 32]
    jmp  .dest
.dr7_read:
    mov  edi, 0x681A
    vmread rdx, rdi
    jc  vcb_pred_000c0082
    jz  vcb_pred_000c0083
.dest:
    test r13d, 1 << 13
    jnz  .dest_width
    mov  edx, edx
.dest_width:
    cmp  r15d, 0xFF
    je   .dest_rsp
    lea  rax, [rel hv_linux_gpr]
    mov  [rax + r15], rdx
    jmp  .done
.dest_rsp:
    mov  edi, 0x681C
    mov  rsi, rdx
    vmwrite rdi, rsi
    jc  vcb_pred_000c0092
    jz  vcb_pred_000c0093
    jmp  .done
.gd:
    mov  rsi, r15
    and  rsi, ~(1 << 13)
    mov  edi, 0x681A
    vmwrite rdi, rsi
    jc  vcb_pred_000c009a
    jz  vcb_pred_000c009b
    or   qword [r14 + 32], 1 << 13     ; private DR6.BD, never host DR6
    mov  eax, 4
    jmp  .out
.done:
    mov  eax, 1
    jmp  .out
.gp:
    mov  eax, 2
    jmp  .out
.ud:
    mov  eax, 3
.out:
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; S7 CR exits: START keeps CR0 mask zero, CR3 load/store exiting off,
; and CR4 mask exactly these unadvertised features, with read shadow zero.
; Ordinary CR0/PAE changes run in hardware; VMX_MISC[5] saves LMA/entry bit9.
; No mutable CR shadow or additional frozen-control exception is introduced.
; START must hide LA57, VMX, KL, PKE and CET in the frozen guest CPUID.
VCB_CR4_DENIED equ (1 << 12) | (1 << 13) | (1 << 19) | (1 << 22) | (1 << 23)

; EDI actual exit qualification -> EAX1 emulated /2 #GP /3 #UD.
; Faults never advance RIP. Unexpected CR exits are internal failures.
; Both cores are root; the selected GPR image and VMCS are already installed.
vcb_cr:
    cmp qword [rel vsr_enabled], 1
    je vsm_cr
    push rbx
    push r12
    push r13
    cmp  qword [rel vca_ready], 1
    jne  vcb_pred_000c00c0
    cmp  dword [rel vcb_handoff_active], 1
    ja  vcb_pred_000c00c2
    test rdi, ~0xF3F                  ; only MOV type/GPR/CR bits are admitted
    jnz  vcb_pred_000c00c4
    mov  r12d, edi
    mov  ebx, edi
    and  ebx, 0xF
    cmp  ebx, 8
    je   .cr8_mode
    cmp  ebx, 4
    jne  vcb_pred_000c00cd
    test r12d, 0x30                  ; CR4 read never traps with this mask
    jnz  vcb_pred_000c00cf
    jmp  .cpl
.cr8_mode:
    test r12d, 0x20                  ; no CLTS/LMSW for CR8
    jnz  vcb_pred_000c00d9
    mov  edi, 0x4816
    vmread rax, rdi
    jc  vcb_pred_000c00dc
    jz  vcb_pred_000c00dd
    test eax, 1 << 13                ; CR8 exists only in 64-bit mode
    jz   .ud
.cpl:
    mov  edi, 0x4818
    vmread rax, rdi
    jc  vcb_pred_000c00e3
    jz  vcb_pred_000c00e4
    test eax, 0x60
    jnz  .gp
    mov  eax, r12d
    shr  eax, 8
    and  eax, 0xF
    lea  rdx, [rel hv_linux_cr_gpr_map]
    movzx r13d, byte [rdx + rax]       ; RSP sentinel0xFF, all15 other GPRs
    test r12d, 0x10
    jnz  .cr8_read
    cmp  r13d, 0xFF
    je   .source_rsp
    lea  rax, [rel hv_linux_gpr]
    mov  rsi, [rax + r13]
    jmp  .source
.source_rsp:
    mov  edi, 0x681C
    vmread rsi, rdi
    jc  vcb_pred_000c00f6
    jz  vcb_pred_000c00f7
.source:
    cmp  ebx, 4
    je   .cr4
    test rsi, ~0xF
    jnz  .gp
    shl  esi, 4                      ; MOV CR8 clears TPR subpriority bits
    mov  edi, 0x808
    mov  edx, 1
    xor  ecx, ecx                    ; TPR has no timestamp input
    call vcb_lapic_msr
    cmp  eax, 1
    jne  vcb_pred_000c0103
    jmp  .done
.cr8_read:
    mov  edi, 0x808
    xor  edx, edx
    xor  ecx, ecx
    call vcb_lapic_msr
    cmp  eax, 1
    jne  vcb_pred_000c010b
    shr  edx, 4
    and  edx, 0xF
    cmp  r13d, 0xFF
    je   .dest_rsp
    lea  rax, [rel hv_linux_gpr]
    mov  [rax + r13], rdx
    jmp  .done
.dest_rsp:
    mov  edi, 0x681C
    mov  rsi, rdx
    vmwrite rdi, rsi
    jc  vcb_pred_000c0117
    jz  vcb_pred_000c0118
    jmp  .done
.cr4:
    mov  r12, rsi
    mov  edi, 0x6002
    vmread rax, rdi
    jc  vcb_pred_000c011e
    jz  vcb_pred_000c011f
    cmp  rax, VCB_CR4_DENIED
    jne  vcb_pred_000c0121
    mov  edi, 0x6006
    vmread rax, rdi
    jc  vcb_pred_000c0124
    jz  vcb_pred_000c0125
    test rax, rax
    jnz  vcb_pred_000c0127
    test r12, VCB_CR4_DENIED
    jnz  .gp                         ; an unadvertised feature was requested
    jmp  vcb_pred_000c012a               ; no denied bit -> impossible with this mask
.done:
    mov  eax, 1
    jmp  .out
.gp:
    mov  eax, 2
    jmp  .out
.ud:
    mov  eax, 3
.out:
    pop  r13
    pop  r12
    pop  rbx
    ret

; EDI MSR, EDX 0 read /1 write, RSI write value -> EAX1 done /2 guest #GP;
; RDX read value. Internal failure is nonresuming, after VMCS retirement.
; The S7 model is closed: unimplemented MSRs fault instead of host passthrough.
vcb_msr:
    cmp qword [rel vsr_enabled], 1
    je vsm_msr
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub  rsp, 80                       ; mode tuple64, candidate8, write flag8
    mov  r12d, edi
    mov  r13, rsi
    mov  [rsp + 72], rdx
    cmp  edx, 1
    ja  vcb_pred_000c01ee
    cmp  qword [rel vca_ready], 1
    jne  vcb_pred_000c01f0
    cmp  dword [rel vcb_handoff_active], 1
    ja  vcb_pred_000c01f2
    cmp  edi, 0xC0000080
    je   .efer
    cmp  edi, 0x277
    je   .pat
    cmp  edi, 0x1A0
    je   .misc_enable
    xor  ebx, ebx
.find:
    lea  rax, [rel vcb_msr_ids]
    cmp  edi, [rax + rbx*4]
    je   .found
    inc  ebx
    cmp  ebx, 6
    jb   .find
    xor  ebx, ebx
.find_vmcs:
    lea  rax, [rel vcb_vmcs_msrs]
    cmp  r12d, [rax + rbx*8]
    je   .vmcs
    inc  ebx
    cmp  ebx, 5
    jb   .find_vmcs
    jmp  .gp
.vmcs:
    mov  r15d, [rax + rbx*8 + 4]
    cmp  qword [rsp + 72], 0
    je   .read_vmcs
    test ebx, ebx
    jz   .vmcs_width32
    mov  rax, r13
    shl  rax, 16
    sar  rax, 16
    cmp  rax, r13
    jne  .gp
    jmp  .write_vmcs
.vmcs_width32:
    mov  rax, r13
    shr  rax, 16
    jnz  .gp
.write_vmcs:
    mov  rdi, r15
    mov  rsi, r13
    vmwrite rdi, rsi
    jc  vcb_pred_000c021c
    jz  vcb_pred_000c021d
.read_vmcs:
    mov  rdi, r15
    vmread rdx, rdi
    jc  vcb_pred_000c0221
    jz  vcb_pred_000c0222
    jmp  .done
.found:
    lea  r14, [rel vcb_guest_msrs]
    cmp  dword [rel vcb_handoff_active], 0
    je   .list
    lea  r14, [rel vca_guest_msrs]
.list:
    shl  ebx, 4
    add  r14, rbx
    mov  eax, r12d
    cmp  [r14], rax                    ; ID32 and reserved32 must be exact
    jne  vcb_pred_000c022e
    cmp  qword [rsp + 72], 0
    je   .read_list
    cmp  r12d, 0xC0000084              ; FMASK has only low32 flag bits
    je   .width32
    cmp  r12d, 0xC0000103              ; TSC_AUX is32 bits
    je   .width32
    cmp  r12d, 0xC0000081              ; STAR low32 reserved on Intel
    je   .star
    mov  rax, r13                     ; LSTAR/CSTAR/KERNEL_GS_BASE canonical48
    shl  rax, 16
    sar  rax, 16
    cmp  rax, r13
    jne  .gp
    jmp  .store_list
.star:
    test r13d, r13d
    jnz  .gp
    jmp  .store_list
.width32:
    mov  rax, r13
    shr  rax, 32
    jnz  .gp
.store_list:
    mov  [r14 + 8], r13                ; commit only after all guest checks
.read_list:
    mov  rdx, [r14 + 8]
    jmp  .done
.misc_enable:
    ; Intel S7's private MISC_ENABLE: fast strings enabled, XD_DISABLE clear.
    ; Linux verify_cpu reads this before its normal exception handlers exist.
    ; No host MSR access or writable shared state. Both vCPUs see the same model.
    mov  edi, 0x4818                    ; actual current guest SS access/CPL
    vmread rax, rdi
    jc   vcb_fail_stop
    jz   vcb_fail_stop
    test eax, 0x60
    jnz  .gp
    cmp  qword [rsp + 72], 0
    je   .read_misc_enable
    mov  rax, r13
    btr  rax, 34                        ; accept/ignore requested XD_DISABLE
    cmp  rax, 1                         ; every other bit must match our fixed model
    jne  .gp
.read_misc_enable:
    mov  edx, 1                        ; fast strings; NX cannot be disabled
    jmp  .done

.pat:
    cmp  qword [rsp + 72], 0
    je   .read_pat
    mov  rax, r13
    mov  ecx, 8
.pat_byte:
    test al, 0xF8
    jnz  .gp
    cmp  al, 2
    je   .gp
    cmp  al, 3
    je   .gp
    shr  rax, 8
    loop .pat_byte
    mov  edi, 0x2804
    mov  rsi, r13
    vmwrite rdi, rsi
    jc  vcb_pred_000c025b
    jz  vcb_pred_000c025c
.read_pat:
    mov  edi, 0x2804
    vmread rdx, rdi
    jc  vcb_pred_000c0260
    jz  vcb_pred_000c0261
    jmp  .done
.efer:
    ; Re-read actual state, including hardware-saved LMA, before every write.
    mov  qword [rsp], 1
    mov  rax, [rel vcg_token]
    mov  [rsp + 8], rax
    mov  eax, [rel vcg_go]
    mov  [rsp + 16], rax
    xor  r15d, r15d
.mode:
    lea  rax, [rel vcb_mode_fields]
    mov  edi, [rax + r15*4]
    vmread rax, rdi
    jc  vcb_pred_000c026f
    jz  vcb_pred_000c0270
    mov  [rsp + r15*8 + 24], rax
    inc  r15d
    cmp  r15d, 5
    jb   .mode
    mov  ecx, [rel vcb_entry_ctls]
    mov  r14, [rel vcb_efer_mask]
    cmp  dword [rel vcb_handoff_active], 0
    je   .check_mode
    mov  rax, [rel vca_go_desc + 48]
    test rax, rax
    jz  vcb_pred_000c027b
    mov  ecx, [rax + 9*8]
    mov  r14, [rel vca_go_desc + 40]
.check_mode:
    mov  rdi, rsp
    mov  rsi, [rsp + 8]
    mov  rdx, [rsp + 16]
    mov  r8, r14
    call vcpu_ap_mode_check
    cmp  eax, 1
    jne  vcb_pred_000c0285
    cmp  qword [rsp + 72], 0
    je   .read_efer
    mov  rdi, rsp
    mov  rsi, r13
    lea  rdx, [rsp + 64]
    mov  rcx, r14
    call vcpu_ap_efer_write_check
    test eax, eax
    jz   .gp
    cmp  eax, 1
    jne  vcb_pred_000c0290
    mov  edi, 0x2806
    mov  rsi, [rsp + 64]
    vmwrite rdi, rsi
    jc  vcb_pred_000c0294
    jz  vcb_pred_000c0295
    mov  [rsp + 40], rsi
.read_efer:
    mov  rdx, [rsp + 40]
.done:
    mov  eax, 1
    jmp  .out
.gp:
    mov  eax, 2
    xor  edx, edx
.out:
    add  rsp, 80
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; EDI guest XCR index, RSI value -> EAX0 accepted /1..8 #GP reason /9 #UD.
; EAX9 means #UD (guest OSXSAVE=0); CPL>0 faults with #GP.
; Only the private value changes; own entry/exit xstate machinery switches it.
vcb_xsetbv:
    cmp qword [rel vsr_enabled], 1
    je vsm_xsetbv
    cmp  qword [rel vca_ready], 1
    jne  vcb_pred_000c02af
    cmp  dword [rel vcb_handoff_active], 1
    ja  vcb_pred_000c02b1
    mov  r10d, edi
    mov  r11, rsi
    mov  edi, 0x6804                    ; actual guest CR4
    vmread rax, rdi
    jc  vcb_pred_000c02b6
    jz  vcb_pred_000c02b7
    test eax, 1 << 18
    jz   .ud
    mov  edi, 0x4818                    ; guest SS access rights: current CPL
    vmread rax, rdi
    jc  vcb_pred_000c02bc
    jz  vcb_pred_000c02bd
    test eax, 0x60
    jnz  .gp
    mov  edi, r10d
    mov  rsi, r11
    mov  rdx, [rel vcb_xcr0_allowed]
    cmp  dword [rel vcb_handoff_active], 0
    je   .mask
    mov  rdx, [rel vca_xstate + VAX_ALLOWED]
.mask:
    test rdx, 1
    jz  vcb_pred_000c02c8
    bt   rdx, 9
    jc  vcb_pred_000c02ca                 ; PKRU is never admitted
    push rsi
    call hv_linux_xcr0_check
    pop  rsi
    test eax, eax
    jnz  .out
    mov  [rel hv_linux_guest_xcr0], rsi ; AP VALUE is swapped here for handoff
.out:
    ret
.ud:
    mov  eax, 9
    ret
.gp:
    mov  eax, 1
    ret

; These wrappers select the actual current vCPU's LAPIC, preserving arguments
; around glapic_instance. They never borrow vCPU0's record for a vCPU1 exit.
vcb_lapic_msr:
    push rdi
    push rsi
    push rdx
    push rcx
    sub  rsp, 8
    mov  edi, [rel vcb_handoff_active]
    cmp  edi, 1
    ja  vcb_pred_000c02e4
    call glapic_instance
    test rax, rax
    jz  vcb_pred_000c02e7
    mov  r8, rax
    add  rsp, 8
    pop  rcx
    pop  rdx
    pop  rsi
    pop  rdi
    jmp  glv_msr
vcb_lapic_pick:
    push rdi
    push rsi
    sub  rsp, 8
    mov  edi, [rel vcb_handoff_active]
    cmp  edi, 1
    ja  vcb_pred_000c02f5
    call glapic_instance
    test rax, rax
    jz  vcb_pred_000c02f8
    mov  r8, rax
    add  rsp, 8
    pop  rsi
    pop  rdi
    jmp  glv_inject_pick
vcb_cpuid:
    cmp qword [rel vsr_enabled], 1
    je vsm_cpuid
    cmp  qword [rel vca_ready], 1
    jne  vcb_pred_000c0302
    mov  r8d, [rel vcb_handoff_active]
    cmp  r8d, 1
    ja  vcb_pred_000c0305
    mov  eax, 0x6804                       ; actual selected guest CR4
    vmread rcx, rax
    jc  vcb_pred_000c0308
    jz  vcb_pred_000c0309
    mov  rdx, [rel hv_linux_guest_xcr0]     ; selected by private handoff
    lea  r9, [rel vcb_cpuid_table]
    jmp  vcpuid_query

%macro WDATA_hv_vcpu_bsp_state 0
align 16, db 0
vcb_debug: dq 0,0,0,0,0xFFFF0FF0
align 16, db 0
vcb_guest_msrs:
    dq 0xC0000081, 0
    dq 0xC0000082, 0
    dq 0xC0000083, 0
    dq 0xC0000084, 0
    dq 0xC0000102, 0
    dq 0xC0000103, 0
vcb_efer_mask: dq 0
vcb_entry_ctls: dq 0
vcb_xcr0_allowed: dq 0
%endmacro
WDATA_DEFER WDATA_hv_vcpu_bsp_state
align 4
vcb_msr_ids: dd 0xC0000081,0xC0000082,0xC0000083,0xC0000084,0xC0000102,0xC0000103
vcb_mode_fields: dd 0x6800,0x6804,0x2806,0x4816,0x4012

vcb_vmcs_msrs: dd 0x174,0x482A,0x175,0x6824,0x176,0x6826,0xC0000100,0x680E,0xC0000101,0x6810

; Failure-only public branch-site literals. No load, helper or normal-path write.
vcb_pred_000c001f:
    mov esi, 0x000C001F
    jmp vcb_fail_stop_detail
vcb_pred_000c0021:
    mov esi, 0x000C0021
    jmp vcb_fail_stop_detail
vcb_pred_000c0023:
    mov esi, 0x000C0023
    jmp vcb_fail_stop_detail
vcb_pred_000c002d:
    mov esi, 0x000C002D
    jmp vcb_fail_stop_detail
vcb_pred_000c002e:
    mov esi, 0x000C002E
    jmp vcb_fail_stop_detail
vcb_pred_000c0035:
    mov esi, 0x000C0035
    jmp vcb_fail_stop_detail
vcb_pred_000c0036:
    mov esi, 0x000C0036
    jmp vcb_fail_stop_detail
vcb_pred_000c0040:
    mov esi, 0x000C0040
    jmp vcb_fail_stop_detail
vcb_pred_000c0041:
    mov esi, 0x000C0041
    jmp vcb_fail_stop_detail
vcb_pred_000c0046:
    mov esi, 0x000C0046
    jmp vcb_fail_stop_detail
vcb_pred_000c0047:
    mov esi, 0x000C0047
    jmp vcb_fail_stop_detail
vcb_pred_000c0058:
    mov esi, 0x000C0058
    jmp vcb_fail_stop_detail
vcb_pred_000c0059:
    mov esi, 0x000C0059
    jmp vcb_fail_stop_detail
vcb_pred_000c006f:
    mov esi, 0x000C006F
    jmp vcb_fail_stop_detail
vcb_pred_000c0070:
    mov esi, 0x000C0070
    jmp vcb_fail_stop_detail
vcb_pred_000c0082:
    mov esi, 0x000C0082
    jmp vcb_fail_stop_detail
vcb_pred_000c0083:
    mov esi, 0x000C0083
    jmp vcb_fail_stop_detail
vcb_pred_000c0092:
    mov esi, 0x000C0092
    jmp vcb_fail_stop_detail
vcb_pred_000c0093:
    mov esi, 0x000C0093
    jmp vcb_fail_stop_detail
vcb_pred_000c009a:
    mov esi, 0x000C009A
    jmp vcb_fail_stop_detail
vcb_pred_000c009b:
    mov esi, 0x000C009B
    jmp vcb_fail_stop_detail
vcb_pred_000c00c0:
    mov esi, 0x000C00C0
    jmp vcb_fail_stop_detail
vcb_pred_000c00c2:
    mov esi, 0x000C00C2
    jmp vcb_fail_stop_detail
vcb_pred_000c00c4:
    mov esi, 0x000C00C4
    jmp vcb_fail_stop_detail
vcb_pred_000c00cd:
    mov esi, 0x000C00CD
    jmp vcb_fail_stop_detail
vcb_pred_000c00cf:
    mov esi, 0x000C00CF
    jmp vcb_fail_stop_detail
vcb_pred_000c00d5:
    mov esi, 0x000C00D5
    jmp vcb_fail_stop_detail
vcb_pred_000c00d9:
    mov esi, 0x000C00D9
    jmp vcb_fail_stop_detail
vcb_pred_000c00dc:
    mov esi, 0x000C00DC
    jmp vcb_fail_stop_detail
vcb_pred_000c00dd:
    mov esi, 0x000C00DD
    jmp vcb_fail_stop_detail
vcb_pred_000c00e3:
    mov esi, 0x000C00E3
    jmp vcb_fail_stop_detail
vcb_pred_000c00e4:
    mov esi, 0x000C00E4
    jmp vcb_fail_stop_detail
vcb_pred_000c00f6:
    mov esi, 0x000C00F6
    jmp vcb_fail_stop_detail
vcb_pred_000c00f7:
    mov esi, 0x000C00F7
    jmp vcb_fail_stop_detail
vcb_pred_000c0103:
    mov esi, 0x000C0103
    jmp vcb_fail_stop_detail
vcb_pred_000c010b:
    mov esi, 0x000C010B
    jmp vcb_fail_stop_detail
vcb_pred_000c0117:
    mov esi, 0x000C0117
    jmp vcb_fail_stop_detail
vcb_pred_000c0118:
    mov esi, 0x000C0118
    jmp vcb_fail_stop_detail
vcb_pred_000c011e:
    mov esi, 0x000C011E
    jmp vcb_fail_stop_detail
vcb_pred_000c011f:
    mov esi, 0x000C011F
    jmp vcb_fail_stop_detail
vcb_pred_000c0121:
    mov esi, 0x000C0121
    jmp vcb_fail_stop_detail
vcb_pred_000c0124:
    mov esi, 0x000C0124
    jmp vcb_fail_stop_detail
vcb_pred_000c0125:
    mov esi, 0x000C0125
    jmp vcb_fail_stop_detail
vcb_pred_000c0127:
    mov esi, 0x000C0127
    jmp vcb_fail_stop_detail
vcb_pred_000c012a:
    mov esi, 0x000C012A
    jmp vcb_fail_stop_detail
vcb_pred_000c01ee:
    mov esi, 0x000C01EE
    jmp vcb_fail_stop_detail
vcb_pred_000c01f0:
    mov esi, 0x000C01F0
    jmp vcb_fail_stop_detail
vcb_pred_000c01f2:
    mov esi, 0x000C01F2
    jmp vcb_fail_stop_detail
vcb_pred_000c021c:
    mov esi, 0x000C021C
    jmp vcb_fail_stop_detail
vcb_pred_000c021d:
    mov esi, 0x000C021D
    jmp vcb_fail_stop_detail
vcb_pred_000c0221:
    mov esi, 0x000C0221
    jmp vcb_fail_stop_detail
vcb_pred_000c0222:
    mov esi, 0x000C0222
    jmp vcb_fail_stop_detail
vcb_pred_000c022e:
    mov esi, 0x000C022E
    jmp vcb_fail_stop_detail
vcb_pred_000c025b:
    mov esi, 0x000C025B
    jmp vcb_fail_stop_detail
vcb_pred_000c025c:
    mov esi, 0x000C025C
    jmp vcb_fail_stop_detail
vcb_pred_000c0260:
    mov esi, 0x000C0260
    jmp vcb_fail_stop_detail
vcb_pred_000c0261:
    mov esi, 0x000C0261
    jmp vcb_fail_stop_detail
vcb_pred_000c026f:
    mov esi, 0x000C026F
    jmp vcb_fail_stop_detail
vcb_pred_000c0270:
    mov esi, 0x000C0270
    jmp vcb_fail_stop_detail
vcb_pred_000c027b:
    mov esi, 0x000C027B
    jmp vcb_fail_stop_detail
vcb_pred_000c0285:
    mov esi, 0x000C0285
    jmp vcb_fail_stop_detail
vcb_pred_000c0290:
    mov esi, 0x000C0290
    jmp vcb_fail_stop_detail
vcb_pred_000c0294:
    mov esi, 0x000C0294
    jmp vcb_fail_stop_detail
vcb_pred_000c0295:
    mov esi, 0x000C0295
    jmp vcb_fail_stop_detail
vcb_pred_000c02af:
    mov esi, 0x000C02AF
    jmp vcb_fail_stop_detail
vcb_pred_000c02b1:
    mov esi, 0x000C02B1
    jmp vcb_fail_stop_detail
vcb_pred_000c02b6:
    mov esi, 0x000C02B6
    jmp vcb_fail_stop_detail
vcb_pred_000c02b7:
    mov esi, 0x000C02B7
    jmp vcb_fail_stop_detail
vcb_pred_000c02bc:
    mov esi, 0x000C02BC
    jmp vcb_fail_stop_detail
vcb_pred_000c02bd:
    mov esi, 0x000C02BD
    jmp vcb_fail_stop_detail
vcb_pred_000c02c8:
    mov esi, 0x000C02C8
    jmp vcb_fail_stop_detail
vcb_pred_000c02ca:
    mov esi, 0x000C02CA
    jmp vcb_fail_stop_detail
vcb_pred_000c02e4:
    mov esi, 0x000C02E4
    jmp vcb_fail_stop_detail
vcb_pred_000c02e7:
    mov esi, 0x000C02E7
    jmp vcb_fail_stop_detail
vcb_pred_000c02f5:
    mov esi, 0x000C02F5
    jmp vcb_fail_stop_detail
vcb_pred_000c02f8:
    mov esi, 0x000C02F8
    jmp vcb_fail_stop_detail
vcb_pred_000c0302:
    mov esi, 0x000C0302
    jmp vcb_fail_stop_detail
vcb_pred_000c0305:
    mov esi, 0x000C0305
    jmp vcb_fail_stop_detail
vcb_pred_000c0308:
    mov esi, 0x000C0308
    jmp vcb_fail_stop_detail
vcb_pred_000c0309:
    mov esi, 0x000C0309
    jmp vcb_fail_stop_detail
