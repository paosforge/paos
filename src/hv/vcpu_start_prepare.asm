;; MODULE hv/vcpu_start_prepare
;; LAYER 5
;; EXPORTS vst_prepare
;; IMPORTS hv/vcpu_start_resources, hv/vcpu_start_vmcs, hv/vcpu_start_seal, hv/vcpu_start_close, hv/vcpu_cpuid_sample, hv/vcpu_ap, hv/vcpu_ap_run, hv/vcpu_bsp, hv/vmx, hv/boundary, core/sched
;; CAPS
;; OWNER saga:hv
;; CONTEXT: bsp_only
; Creator: Codex / rc-vm-claude. One START preparation transaction, no READY
; or guest entry grant. Caller selected the private native path BEFORE any
; legacy vector/MSR save or scrub, set vst_native_restore=1, armed the guard,
; and initialized its own VMCS0. IF0/DF0, no custody or previous gang live.
; Return1: both VMCS images and common model prepared under retained custody.
; Return0: completed refusal, EDX=0x101..0x117 failed predicate; caller MUST
; take ordinary teardown/vst_close,
; even if no AP request was published. Uncertain AP completion never returns.
%include "hv/vcpu_start.inc"
%include "hv/vcpu_ap_xstate.inc"

vst_prepare:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rdi
    cmp  qword [rel vca_ready], 0
    jne  vcb_pred_00100018
    cmp  qword [rel vst_native_restore], 1
    jne  .refuse_01
    cmp  qword [rel vst_base], 0
    jne  vcb_pred_0010001c
    cmp  qword [rel vst_initialized], 0
    jne  vcb_pred_0010001e
    cmp  dword [rel vcg_ap], -1
    jne  vcb_pred_00100020
    cmp  qword [rel vcg_token], 0
    jne  vcb_pred_00100022
    cmp  dword [rel vcb_handoff_active], 0
    jne  vcb_pred_00100024
    cmp  qword [rel vcb_context_loaded], 0
    jne  vcb_pred_00100026
    cmp  qword [rel vcb_xstate + VAX_SAVED], 0
    jne  vcb_pred_00100028
    cmp  qword [rel vca_xstate + VAX_SAVED], 0
    jne  vcb_pred_0010002a
    test rbx, rbx
    jz   .refuse_02
    cmp  rbx, [rel hv_vmx_boundary_frame]
    jne  .refuse_03
    cmp  qword [rbx + HVB_ACTIVE], 0
    jne  vcb_pred_00100030
    cmp  qword [rbx + HVB_FRONTIER], 0
    jne  vcb_pred_00100032
    cmp  qword [rbx + HVB_LEASE], 0
    jne  vcb_pred_00100034
    cmp  qword [rbx + HVB_GUARD], 0
    je   .refuse_04
    cmp  byte [rel hv_linux_vmx_live], 1
    jne  .refuse_05
    cmp  byte [rel gsn_resume_live], 0
    jne  .refuse_06
    cmp  byte [rel gsn_capture_req], 0
    jne  .refuse_07
    cmp  byte [rel sched_xsave_mode], 1
    jne  .refuse_08
    mov  eax, [rel sched_xsave_mask_lo]
    and  eax, 3
    cmp  eax, 3
    jne  .refuse_09
    ; Prove the current owner before any private reservation write.
    vmptrst [rsp]
    jc   .refuse_10
    jz   .refuse_11
    mov  rax, [rsp]
    cmp  rax, [rel hv_launch_vmcs_pa]
    jne  .refuse_12
    mov  rdx, [rel hv_linux_region]
    test rdx, rdx
    jz   .refuse_13
    test edx, 0x1FFFFF
    jnz  .refuse_14
    cmp  qword [rel hv_linux_mb_token], 0
    je   .refuse_15
    lea  rdx, [rdx + 0x1000]
    cmp  rax, rdx
    jne  .refuse_16
    call vcpu_ap_pick
    cmp  eax, -1
    je   .refuse_17
    mov  r12d, eax
    mov  rdi, [rel hv_linux_region]
    mov  rsi, [rel hv_linux_region_capacity]
    mov  rdx, [rel hv_linux_eptp]
    mov  ecx, [rdi]                    ; own VMXON revision, checked by VMXON
    call vst_resources_init
    cmp  eax, 1
    jne  .refuse_18
    mov  edi, r12d
    mov  rsi, [rel vst_base]
    lea  rdx, [rsi + VST_IDT1]
    add  rsi, VST_IDT0
    call vcpu_ap_gang_open
    cmp  eax, 1
    jne  .refuse_19
    mov  rdi, rbx
    call hv_boundary_intel_acquire
    test eax, eax
    jnz  .refuse_20
    cmp  dword [rbx + HVB_CUSTODY_KIND], 3
    jne  vcb_pred_0010006b
    mov  rdi, rbx
    mov  esi, 3                        ; this carve's x87/SSE-only policy
    call vcs_collect                  ; own-core samples, exact epoch ACK
    cmp  rax, 3
    jne  .refuse_21
    mov  rdi, rbx
    call vst_vmcs_init                 ; clears private VMCS1 back to VMCS0
    cmp  eax, 1
    jne  .refuse_22
    ; Neither a successful helper nor its return value publishes READY.
    cmp  qword [rel vca_ready], 0
    jne  vcb_pred_00100077
    cmp  qword [rel vst_initialized], 1
    jne  vcb_pred_00100079
    cmp  dword [rel vcb_handoff_active], 0
    jne  vcb_pred_0010007b
    mov  rax, [rbx + HVB_LEASE]
    test rax, rax
    jz  vcb_pred_0010007e
    cmp  rax, -1
    je  vcb_pred_00100080
    cmp  rax, [rel vcg_token]
    jne  vcb_pred_00100082
    cmp  rax, [rel vcs_epoch]
    jne  vcb_pred_00100084
    cmp  rax, [rel vst_manifest]
    jne  vcb_pred_00100086
    mov  rdi, rbx
    call hv_boundary_intel_held
    mov  rdi, rbx
    call vst_seal                       ; exact EPT/IDT/input closure, no READY
    cmp  eax, 1
    jne  .refuse_23
    mov  eax, 1
    jmp  .out
; Completed-refusal ABI: EDX identifies the failed preparation predicate.
; Only these failure tails write EDX; every original predicate and cleanup stays.
.refuse_01:
    mov  edx, 0x101
    jmp  .bad
.refuse_02:
    mov  edx, 0x102
    jmp  .bad
.refuse_03:
    mov  edx, 0x103
    jmp  .bad
.refuse_04:
    mov  edx, 0x104
    jmp  .bad
.refuse_05:
    mov  edx, 0x105
    jmp  .bad
.refuse_06:
    mov  edx, 0x106
    jmp  .bad
.refuse_07:
    mov  edx, 0x107
    jmp  .bad
.refuse_08:
    mov  edx, 0x108
    jmp  .bad
.refuse_09:
    mov  edx, 0x109
    jmp  .bad
.refuse_10:
    mov  edx, 0x10a
    jmp  .bad
.refuse_11:
    mov  edx, 0x10b
    jmp  .bad
.refuse_12:
    mov  edx, 0x10c
    jmp  .bad
.refuse_13:
    mov  edx, 0x10d
    jmp  .bad
.refuse_14:
    mov  edx, 0x10e
    jmp  .bad
.refuse_15:
    mov  edx, 0x10f
    jmp  .bad
.refuse_16:
    mov  edx, 0x110
    jmp  .bad
.refuse_17:
    mov  edx, 0x111
    jmp  .bad
.refuse_18:
    mov  edx, 0x112
    jmp  .bad
.refuse_19:
    mov  edx, 0x113
    jmp  .bad
.refuse_20:
    mov  edx, 0x114
    jmp  .bad
.refuse_21:
    mov  edx, 0x115
    jmp  .bad
.refuse_22:
    mov  edx, 0x116
    jmp  .bad
.refuse_23:
    mov  edx, 0x117
    jmp  .bad
.bad:
    xor  eax, eax
.out:
    add  rsp, 8
    pop  r12
    pop  rbx
    ret

; Failure-only public branch-site literals. No load, helper or normal-path write.
vcb_pred_00100018:
    mov esi, 0x00100018
    jmp vcb_fail_stop_detail
vcb_pred_0010001c:
    mov esi, 0x0010001C
    jmp vcb_fail_stop_detail
vcb_pred_0010001e:
    mov esi, 0x0010001E
    jmp vcb_fail_stop_detail
vcb_pred_00100020:
    mov esi, 0x00100020
    jmp vcb_fail_stop_detail
vcb_pred_00100022:
    mov esi, 0x00100022
    jmp vcb_fail_stop_detail
vcb_pred_00100024:
    mov esi, 0x00100024
    jmp vcb_fail_stop_detail
vcb_pred_00100026:
    mov esi, 0x00100026
    jmp vcb_fail_stop_detail
vcb_pred_00100028:
    mov esi, 0x00100028
    jmp vcb_fail_stop_detail
vcb_pred_0010002a:
    mov esi, 0x0010002A
    jmp vcb_fail_stop_detail
vcb_pred_00100030:
    mov esi, 0x00100030
    jmp vcb_fail_stop_detail
vcb_pred_00100032:
    mov esi, 0x00100032
    jmp vcb_fail_stop_detail
vcb_pred_00100034:
    mov esi, 0x00100034
    jmp vcb_fail_stop_detail
vcb_pred_0010006b:
    mov esi, 0x0010006B
    jmp vcb_fail_stop_detail
vcb_pred_00100077:
    mov esi, 0x00100077
    jmp vcb_fail_stop_detail
vcb_pred_00100079:
    mov esi, 0x00100079
    jmp vcb_fail_stop_detail
vcb_pred_0010007b:
    mov esi, 0x0010007B
    jmp vcb_fail_stop_detail
vcb_pred_0010007e:
    mov esi, 0x0010007E
    jmp vcb_fail_stop_detail
vcb_pred_00100080:
    mov esi, 0x00100080
    jmp vcb_fail_stop_detail
vcb_pred_00100082:
    mov esi, 0x00100082
    jmp vcb_fail_stop_detail
vcb_pred_00100084:
    mov esi, 0x00100084
    jmp vcb_fail_stop_detail
vcb_pred_00100086:
    mov esi, 0x00100086
    jmp vcb_fail_stop_detail
