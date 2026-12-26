; LAB-only passive copies of the operands already supplied to power exporters.
; Local actions do not own a private SHUTDOWN return plan. Never manufacture
; one, change its state, or label these observations authenticated/human/local.
; POWEROBS1 has boot identity and a sample counter, not action authority or an
; execution sequence. A consumer must independently bind the original action.
; No MMIO, extra readiness/flush calls, waits, admission, retries or power I/O.
; All original registers, flags (including DF), source memory and plan state
; survive. Unknown and unavailable observations remain explicit.
%ifdef PAOS_LAB_CHANNEL

%macro PO_TEXT 1
    lea rdi,[rel %1]
    mov rsi,rbp
    call fmt_str
    add rbp,rax
%endmacro
%macro PO_HEX 0
    mov rsi,rbp
    mov edx,16
    call fmt_hex
    add rbp,rax
%endmacro

%macro PO_ENTRY 1
    pushfq
    push rax
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push rbx
    push r12
    push r13
    push r14
    push r15
    push rbp
    mov rbp,rsp
    sub rsp,2400
    and rsp,-16
    mov [rsp+2384],rbp
    mov qword [rsp+2320],%1
    xor ebx,ebx
    xor r11d,r11d
    xor r12d,r12d
    xor r13d,r13d
    xor r14d,r14d
    xor r15d,r15d
    cld
%endmacro

; source1: original trace(stage, first result, second result, nvme/result).
; Stage13's returned end is full-width: retain it, not an invented u32.
po_trace:
    PO_ENTRY 1
    mov r12d,edi
    mov r13d,esi
    mov r14,rdx
    mov r15d,ecx
    ; Stage3 also supplies its actual aggregate in R8D. Retain both operands
    ; in data rather than overwriting NVMe with the aggregate.
    mov [rsp+2048],r8d
    mov qword [rsp+2328],1
    jmp po_emit

; source2: original VFS busy, storage-binding busy and explicit observed mask.
po_work:
    PO_ENTRY 2
    mov r12d,edi
    mov r13d,esi
    mov r14d,edx
    jmp po_copy

; source3: original per-port AHCI flush snapshot, actual logical slot.
po_ahci:
    PO_ENTRY 3
    mov r12d,esi
    cmp esi,8
    jae po_out
    cmp dword [rdi],1
    jne po_out
    mov rbx,rdi
    mov r11d,16
    jmp po_copy

; source4: actual NVMe terminal u32 result and original 34-qword observation.
; Present0 is an inactive snapshot, never evidence of physical absence.
po_nvme:
    PO_ENTRY 4
    mov r12d,esi
    cmp qword [rdi],1
    ja po_out
    mov rbx,rdi
    mov r11d,68
    jmp po_copy

; source5: existing family, actual terminal u32 and actual aggregate u32.
; Sizes are the original exporter schema's sizes, not inferred device state.
po_native:
    PO_ENTRY 5
    mov r12d,edx
    mov r13d,esi
    mov r14d,ecx
    cmp edx,1
    jb po_out
    cmp edx,16
    ja po_out
    lea rax,[rel po_family_words]
    movzx r11d,byte [rax+rdx-1]
    mov rbx,rdi
    jmp po_copy

; source6: actual USB result and sample availability. Busy2 (another active
; owner), unsupported result or malformed header must not read stale payload.
; Only the same pointer-free scalar fields as POWERUSB1 are copied. The
; whitelist is part of this source schema; omitted fields are unobserved.
po_usb:
    PO_ENTRY 6
    mov r12d,esi
    cmp esi,2
    je po_copy
    cmp esi,6                      ; removed-retired is sampled, never called flushed
    ja po_copy
    cmp dword [rdi],1
    jne po_copy
    cmp dword [rdi+4],144
    jne po_copy
    cmp [rdi+8],esi
    jne po_copy
    mov r13d,1
    lea rbx,[rel po_usb_offsets]
    xor ecx,ecx
.copy:
    movzx eax,byte [rbx+rcx]
    mov edx,[rdi+rax]
    mov [rsp+2048+rcx*4],edx
    inc ecx
    cmp ecx,16
    jb .copy
    mov qword [rsp+2328],16
    jmp po_emit

; source7: original guest result/blocker plus PCI snapshot only if reached.
po_pci:
    PO_ENTRY 7
    mov r12d,eax
    mov r13d,edx
    test edx,edx
    jz .reached
    cmp edx,15
    jb .absent
.reached:
    cmp dword [rdi],1
    jne .absent
    mov rbx,rdi
    mov r11d,8
.absent:
    jmp po_copy

; source8/9: actual NVMe result and original lifetime/completion RAM.
po_lifetime:
    PO_ENTRY 8
    mov r12d,esi
    mov rbx,rdi
    mov r11d,10
    jmp po_copy
po_completion:
    PO_ENTRY 9
    mov r12d,esi
    mov rbx,rdi
    mov r11d,16
    jmp po_copy

; source10/11: unchanged AHCI readiness result plus the original read-only
; preflight buffer. b=0 keeps the legacy scalar when no same-call snapshot is
; available; b=1 is the 40-u32 header; b=2 is its current failing port, c=port+1.
; This is NOT ahci_terminal_observations or evidence that any engine was stopped.
; No extra device access/readiness call, and no interpretation in admission.
%macro PO_PREFLIGHT 4
%1:
    call %3
    jmp %4
%3:
    PO_ENTRY %2
    mov r12d,eax
    lea rbx,[rel ahci_terminal_preflight_observations]
    cmp dword [rbx],1
    jne .scalar
    cmp [rbx+12],r12d
    jne .scalar
    cmp dword [rbx+112],32
    ja .scalar
    mov r13d,1
    mov r11d,40
.scalar:
    jmp po_copy
%4:
    PO_ENTRY %2
    mov r12d,eax
    lea rbx,[rel ahci_terminal_preflight_observations]
    cmp dword [rbx],1
    jne po_out
    cmp [rbx+12],r12d
    jne po_out
    mov r14d,[rbx+112]
    cmp r14d,1
    jb po_out
    cmp r14d,32
    ja po_out
    lea eax,[r14-1]
    imul edx,r14d,160
    add rbx,rdx
    cmp dword [rbx],1
    jne po_out
    cmp [rbx+8],eax
    jne po_out
    cmp [rbx+12],r12d
    jne po_out
    mov r13d,2
    mov r11d,40
    jmp po_copy
%endmacro
PO_PREFLIGHT command_power_observe_restart_preflight,10,command_power_observe_restart_preflight_header,command_power_observe_restart_preflight_port
PO_PREFLIGHT command_power_observe_terminal_preflight,11,command_power_observe_terminal_preflight_header,command_power_observe_terminal_preflight_port
%unmacro PO_PREFLIGHT 4

; Only Start's synchronous BSP frame supplies this observation descriptor.
; Record112: previous pointer, invocation, receipt, kind, origin, principal,
; transport, mask, window, generation, question widget/birth, confirm widget,
; private BSP stack lower bound. A receipt is not authority; no power/admission
; code reads it. Bounds are core/percpu_stack's existing permanent BSP64KiB.
command_power_observe_begin:
    PO_ENTRY 0
    mov r13,rdi
    mov qword [r13+8],0
    mov qword [r13+104],0
    mov rax,[rel percpu_stack_base]
    test rax,rax
    jz .unknown
    add rax,0x111000                ; PERCPU_STACK_BSP_LOW, existing stack owner
    jc .unknown
    mov rdx,[rsp+2384]             ; original native entry stack, not scratch
    cmp rdx,rax
    jb .unknown
    sub rdx,rax
    cmp rdx,0x10000                ; PERCPU_STACK_BSP_TOP - BSP_LOW
    jae .unknown
    mov [r13+104],rax
    mov rax,[rel po_active_context]
    mov [r13],rax
    xor eax,eax
    cmp qword [rel po_invocation_sequence],-1
    je .sequence
    inc qword [rel po_invocation_sequence]
    mov rax,[rel po_invocation_sequence]
.sequence:
    mov [r13+8],rax
    mov qword [rel po_active_context],0
    test rax,rax
    jz .begun
    mov [rel po_active_context],r13
.begun:
.unknown:
    mov r12d,1
    jmp po_action_emit

command_power_observe_end:
    PO_ENTRY 0
    mov r13,rdi
    mov rax,[r13+104]
    test rax,rax
    jz .foreign
    mov rdx,[rsp+2384]
    sub rdx,rax
    cmp rdx,0x10000
    jae .foreign
    mov rax,[rel po_active_context]
    cmp rax,r13
    je .restore
    test rax,rax
    jnz .mismatch
    cmp qword [r13+8],0
    jne .mismatch
.restore:
    mov rax,[r13]
    mov [rel po_active_context],rax
    jmp .ended
.mismatch:
    ; Unknown observer nesting must not attach a later sample to old storage.
    mov qword [rel po_active_context],0
    mov qword [r13+8],0
.ended:
    mov r12d,2
    jmp po_action_emit
.foreign:
    mov qword [r13+8],0            ; cannot unlink another stack's descriptor
    jmp .ended

po_identity:
    PO_TEXT paos_build_hex
    PO_TEXT pr_s_boot_id
    PO_TEXT pr_s_hex
    mov rdi,[rel boot_tsc_start]
    PO_HEX
    PO_TEXT pr_s_boot_nonce
    PO_TEXT pr_s_hex
    mov edi,[rel boot_nonce]
    PO_HEX
    ret

po_action_emit:
    call boot_ms_now
    mov [rsp+2344],rax
    mov rbp,rsp
    PO_TEXT po_action_head
    call po_identity
    PO_TEXT po_event
    mov rdi,r12
    PO_HEX
    xor r14d,r14d
    lea r15,[rel po_action_labels]
.field:
    movsxd rdi,dword [r15+r14*4]
    add rdi,r15                    ; signed rel32 from the relocated table anchor
    mov rsi,rbp
    call fmt_str
    add rbp,rax
    mov rdi,[r13+r14*8+8]
    PO_HEX
    inc r14d
    cmp r14d,12
    jb .field
    jmp po_line_finish

; POWERLINK1 explicitly binds the already emitted POWEROBS1 sample to this
; actual live invocation, never by proximity, auth counters or a private plan.
po_link_emit:
    ; Reject another CPU before dereferencing any BSP stack descriptor. Only
    ; the BSP can publish/unlink it, so AP/IST observers cannot race its return.
    mov rax,[rel percpu_stack_base]
    test rax,rax
    jz po_out
    add rax,0x111000
    jc po_out
    mov rdx,[rsp+2384]
    sub rdx,rax
    cmp rdx,0x10000
    jae po_out
    mov r13,[rel po_active_context]
    test r13,r13
    jz po_out
    cmp rax,[r13+104]
    jne po_out
    mov rbp,rsp
    PO_TEXT po_link_head
    call po_identity
    PO_TEXT po_sample
    mov rdi,[rsp+2336]
    PO_HEX
    PO_TEXT po_invoke
    mov rdi,[r13+8]
    PO_HEX
    PO_TEXT po_receipt
    mov rdi,[r13+16]
    PO_HEX
    PO_TEXT po_kind
    mov rdi,[r13+24]
    PO_HEX
po_line_finish:
    PO_TEXT pr_s_ms
    PO_TEXT pr_s_hex
    mov rdi,[rsp+2344]
    PO_HEX
    PO_TEXT sd_s_crlf
    mov rdi,rsp
    call serial_string
    jmp po_out

po_copy:
    mov [rsp+2328],r11
    mov ecx,r11d
    mov rsi,rbx
    lea rdi,[rsp+2048]
    rep movsd                          ; at most68 dwords, original RAM only
po_emit:
    mov eax,1
    lock xadd [rel po_sample_sequence],rax
    inc rax
    jz po_out                          ; wrapped counter cannot bind a sample
    mov [rsp+2336],rax
    call boot_ms_now
    mov [rsp+2344],rax
    mov rbp,rsp
    PO_TEXT po_head
    PO_TEXT paos_build_hex
    PO_TEXT pr_s_boot_id
    PO_TEXT pr_s_hex
    mov rdi,[rel boot_tsc_start]
    PO_HEX
    PO_TEXT pr_s_boot_nonce
    PO_TEXT pr_s_hex
    mov edi,[rel boot_nonce]
    PO_HEX
    PO_TEXT po_sample
    mov rdi,[rsp+2336]
    PO_HEX
    PO_TEXT po_source
    mov rdi,[rsp+2320]
    PO_HEX
    PO_TEXT po_a
    mov rdi,r12
    PO_HEX
    PO_TEXT po_b
    mov rdi,r13
    PO_HEX
    PO_TEXT po_c
    mov rdi,r14
    PO_HEX
    PO_TEXT po_d
    mov rdi,r15
    PO_HEX
    PO_TEXT po_words
    mov rdi,[rsp+2328]
    PO_HEX
    PO_TEXT po_data
    xor ebx,ebx
    cmp qword [rsp+2328],0
    jne .word
    PO_TEXT po_none
    jmp .time
.word:
    PO_TEXT pr_s_hex
    mov edi,[rsp+2048+rbx*4]
    PO_HEX
    inc ebx
    cmp rbx,[rsp+2328]
    jae .time
    PO_TEXT po_slash
    jmp .word
.time:
    PO_TEXT pr_s_ms
    PO_TEXT pr_s_hex
    mov rdi,[rsp+2344]
    PO_HEX
    PO_TEXT sd_s_crlf
    mov rdi,rsp
    call serial_string                 ; one original bounded UART write
    jmp po_link_emit
po_out:
    mov rsp,[rsp+2384]
    pop rbp
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rax
    popfq
    ret

po_action_head: db '[PAOS64] POWERACT1 build=',0
po_link_head: db '[PAOS64] POWERLINK1 build=',0
po_event: db ' event=0x',0
po_invoke: db ' invoke=0x',0
po_receipt: db ' receipt=0x',0
po_kind: db ' kind=0x',0
po_origin: db ' origin=0x',0
po_principal: db ' principal=0x',0
po_transport: db ' transport=0x',0
po_mask: db ' mask=0x',0
po_window: db ' window=0x',0
po_generation: db ' generation=0x',0
po_widget: db ' widget=0x',0
po_birth: db ' birth=0x',0
po_confirm: db ' confirm=0x',0
; Image is org 0 and moved at runtime: each entry is a signed delta, never
; an absolute image offset. The use site lea supplies the relocated anchor.
align 4, db 0
po_action_labels:
    dd po_invoke - po_action_labels
    dd po_receipt - po_action_labels
    dd po_kind - po_action_labels
    dd po_origin - po_action_labels
    dd po_principal - po_action_labels
    dd po_transport - po_action_labels
    dd po_mask - po_action_labels
    dd po_window - po_action_labels
    dd po_generation - po_action_labels
    dd po_widget - po_action_labels
    dd po_birth - po_action_labels
    dd po_confirm - po_action_labels
po_head: db '[PAOS64] POWEROBS1 build=',0
po_sample: db ' sample=0x',0
po_source: db ' source=0x',0
po_a: db ' a=0x',0
po_b: db ' b=0x',0
po_c: db ' c=0x',0
po_d: db ' d=0x',0
po_words: db ' words=0x',0
po_data: db ' data=',0
po_none: db '-',0
po_slash: db '/',0
po_family_words: db 16,40,32,32,40,24,16,16,16,40,40,40,40,64,40,40
po_usb_offsets: db 0,4,8,12,24,28,40,44,48,52,56,80,84,128,132,136

; This storage is observation-only and is never consulted by power admission.
%macro WDATA_svc_command_power_observe_0 0
alignb 8
po_sample_sequence: resq 1
po_invocation_sequence: resq 1
po_active_context: resq 1
%endmacro
WDATA_BSS_DEFER WDATA_svc_command_power_observe_0
%unmacro PO_ENTRY 1
%unmacro PO_TEXT 1
%unmacro PO_HEX 0
%endif
