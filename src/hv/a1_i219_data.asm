;; MODULE hv/a1_i219_data
;; LAYER 5
;; EXPORTS a1_i219_data_init, a1_i219_data_access, a1_i219_data_access_heads, a1_i219_data_abort, a1_i219_data_state
;; IMPORTS
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Private native MAC data POLICY ONLY, no physical accessor or guest ABI.
; init(RDI original A1VI/256, RSI exact256) ->0/2.
; access(RDI same plan, ESI offset, EDX1read/2write, ECX dword) ->1 candidate/2
; sticky terminal. A write updates only native shadows BEFORE the caller's
; physical effect; any subsequent native/physical uncertainty MUST abort.
; Successful READ additionally returns EDX1/ECX shadow dword, or EDX0/ECX
; descriptor count for the only physical reads: a bounded configured head.
; Old physical ring/control contents are never returned as guest defaults.
; abort() ->2 sticky terminal. No reset/reuse entry, DMA/IRQ grant, CPU
; completion, descriptor scan or hardware-state proof is provided here.
; Every actual access still owes actual exit/Intel/IRQ/config/BAR guards.
; Offsets/known fields from kept dev/net/e1000e.asm and its cleanroom spec5.
; Ring len128..65536 multiple128 is this bounded product policy, not a silicon
; maximum. Exactly one RX/TX queue, 16-byte descriptors, guest GPA32 only:
; held Intel plan supports at most4GiB. No physical CTRL/STATUS/MDIC/reset.

A1D_QEN equ 1<<25
A1D_RCTL equ 0x0401801a
A1D_TCTL equ 0x113ffffa
A1D_TXQ equ 0x0341011f

%macro A1D_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov r12,rdi
%endmacro
%macro A1D_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_i219_data_init:
    A1D_ENTER
    cmp dword [rel a1_i219_data_state],0
    jne .bad
    cmp rsi,256
    jne .bad
    call a1d_if0_pointer
    test eax,eax
    jnz .bad
    cmp dword [r12],0x49563141
    jne .bad
    cmp dword [r12+4],0x01000001
    jne .bad
    mov ecx,8
.ids:
    cmp qword [r12+rcx],0
    je .bad
    add ecx,8
    cmp ecx,40
    jb .ids
    cmp dword [r12+40],0xfe
    jne .bad
    cmp dword [r12+44],1
    jne .bad
    mov rax,[r12+48]
    test rax,rax
    jz .bad
    test rax,0x1fffff
    jnz .bad
    mov rdx,[r12+56]
    test rdx,rdx
    jz .bad
    test rdx,0x1fffff
    jnz .bad
    mov rcx,0x100000000
    cmp rdx,rcx
    ja .bad
    add rax,rdx
    jc .bad
    dec rax
    shr rax,47
    jnz .bad
    cmp qword [r12+72],100000
    jb .bad
    cmp qword [r12+72],10000000
    ja .bad
    mov rax,[r12+88]
    or rax,[r12+96]
    or rax,[r12+104]
    or rax,[r12+112]
    jz .bad
    mov ecx,120
.reserved:
    cmp qword [r12+rcx],0
    jne .bad
    add ecx,8
    cmp ecx,256
    jb .reserved
    lea rdi,[rel a1d_plan]
    mov rsi,r12
    mov ecx,256/8
    cld
    rep movsq
    lea rdi,[rel a1d_rx]
    xor eax,eax
    mov ecx,(64+16)/8
    rep stosq
    mov dword [rel a1_i219_data_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_i219_data_abort
.out:
    A1D_LEAVE

a1_i219_data_access:
    xor eax,eax
    jmp a1d_access_enter

; Separate native entry for initial head-zero compatibility. The native
; executor must independently establish BOTH real heads zero after its actual
; inbound reset, with queues disabled. No guest reset supplies that witness.
; Writes: RDH=0 is shadow-only (EDX1), TDH=0 a physical candidate (EDX0).
; Both refuse after the corresponding queue has EVER been enabled, even if
; disabled again. All other registers retain the original narrow policy.
a1_i219_data_access_heads:
    mov eax,1
a1d_access_enter:
    A1D_ENTER
    mov [rsp],eax
    mov r13d,esi
    mov r14d,edx
    mov r15d,ecx
    cmp dword [rel a1_i219_data_state],1
    jne .bad
    call a1d_if0_pointer
    test eax,eax
    jnz .bad
    mov rdi,r12
    lea rsi,[rel a1d_plan]
    mov ecx,256/8
    cld
    repe cmpsq
    jne .bad
    cmp r14d,1
    je .classify
    cmp r14d,2
    jne .bad
.classify:
    cmp r13d,0x100
    je .rctl
    cmp r13d,0x400
    je .tctl
    cmp r13d,0x410
    je .tipg
    cmp r13d,0x3928
    je .q1
    lea rbp,[rel a1d_rx]
    mov ebx,r13d
    sub ebx,0x2800
    cmp ebx,0x28
    jbe .ring
    lea rbp,[rel a1d_tx]
    mov ebx,r13d
    sub ebx,0x3800
    cmp ebx,0x28
    ja .bad
.ring:
    cmp ebx,0
    je .base
    cmp ebx,4
    je .high
    cmp ebx,8
    je .length
    cmp ebx,0x10
    je .head
    cmp ebx,0x18
    je .tail
    cmp ebx,0x28
    je .queue
    jmp .bad
.base:
    cmp r14d,1
    je .ok
    call a1d_disabled
    test eax,eax
    jnz .bad
    test r15d,127
    jnz .bad
    mov eax,r15d
    cmp rax,[rel a1d_plan+56]
    jae .bad
    mov [rbp],rax
    or dword [rbp+24],1
    jmp .range
.high:
    cmp r14d,1
    je .ok
    call a1d_disabled
    test eax,eax
    jnz .bad
    test r15d,r15d
    jnz .bad
    or dword [rbp+24],2
    jmp .range
.length:
    cmp r14d,1
    je .ok
    call a1d_disabled
    test eax,eax
    jnz .bad
    cmp r15d,128
    jb .bad
    cmp r15d,65536
    ja .bad
    test r15d,127
    jnz .bad
    mov [rbp+8],r15d
    or dword [rbp+24],4
    jmp .range
.tail:
    cmp r14d,1
    je .ok
    cmp r15d,4096
    jae .bad
    mov [rbp+12],r15d
    or dword [rbp+24],8
    jmp .range
.head:
    cmp r14d,1
    je .ok
    cmp dword [rsp],1
    jne .bad
    test r15d,r15d
    jnz .bad
    cmp dword [rbp+28],0            ; no virtual rewind of a formerly live queue
    jne .bad
    call a1d_disabled
    test eax,eax
    jnz .bad
    xor edx,edx
    cmp r13d,0x2810                ; real I219 RDH is read-only
    sete dl
    xor ecx,ecx
    jmp .handled
.queue:
    cmp r14d,1
    je .ok
    mov eax,A1D_QEN
    cmp r13d,0x2828
    je .queue_mask
    mov eax,A1D_TXQ
.queue_mask:
    not eax
    test r15d,eax
    jnz .bad
    test r15d,A1D_QEN
    jz .queue_store
    call a1d_complete
    test eax,eax
    jnz .bad
.queue_store:
    mov [rbp+16],r15d
    test r15d,A1D_QEN
    jz .ok
    mov dword [rbp+28],1           ; historical use survives later disable
    jmp .ok
.rctl:
    lea rbp,[rel a1d_rx]
    mov eax,A1D_RCTL
    jmp .engine
.tctl:
    lea rbp,[rel a1d_tx]
    mov eax,A1D_TCTL
.engine:
    cmp r14d,1
    je .ok
    not eax
    test r15d,eax
    jnz .bad
    test r15d,2
    jz .engine_store
    test dword [rbp+16],A1D_QEN
    jz .bad
    call a1d_complete
    test eax,eax
    jnz .bad
.engine_store:
    mov [rbp+20],r15d
    jmp .ok
.tipg:
    cmp r14d,1
    je .ok
    test r15d,0xc0000000
    jnz .bad
    mov [rel a1d_tipg],r15d
    jmp .ok
.q1:
    cmp r14d,1
    je .ok
    test r15d,~(A1D_TXQ & ~A1D_QEN)
    jnz .bad
    mov [rel a1d_q1],r15d
    jmp .ok
.range:
    call a1d_range
    test eax,eax
    jnz .bad
.ok:
    cmp r14d,1
    je .read_dispatch
    cmp dword [rsp],1              ; only the new entry defines write routing
    jne .handled
    xor edx,edx                    ; every other admitted write is physical
    xor ecx,ecx
    jmp .handled
.read_dispatch:
    cmp r13d,0x410
    je .read_tipg
    cmp r13d,0x3928
    je .read_q1
    cmp r13d,0x100
    je .read_engine
    cmp r13d,0x400
    je .read_engine
    cmp ebx,0
    je .read_base
    cmp ebx,4
    je .read_zero
    cmp ebx,8
    je .read_length
    cmp ebx,0x18
    je .read_tail
    cmp ebx,0x28
    je .read_queue
    ; Only hardware head reads are physical; before guest length exists even
    ; a retained old host head is private. The executor bounds actual result.
    test dword [rbp+24],4
    jz .read_zero
    mov ecx,[rbp+8]
    shr ecx,4
    xor edx,edx
    jmp .handled
.read_tipg:
    mov ecx,[rel a1d_tipg]
    jmp .shadow
.read_q1:
    mov ecx,[rel a1d_q1]
    jmp .shadow
.read_engine:
    mov ecx,[rbp+20]
    jmp .shadow
.read_base:
    mov ecx,[rbp]
    jmp .shadow
.read_length:
    mov ecx,[rbp+8]
    jmp .shadow
.read_tail:
    mov ecx,[rbp+12]
    jmp .shadow
.read_queue:
    mov ecx,[rbp+16]
    jmp .shadow
.read_zero:
    xor ecx,ecx
.shadow:
    mov edx,1
.handled:
    mov eax,1
    jmp .out
.bad:
    call a1_i219_data_abort
.out:
    A1D_LEAVE

; RBP is the selected private bank: GPAq0,lenD8,tailD12,qctlD16,
; engineD20, explicit fieldsD24,ever-enabledD28. No old ring is authority.
a1d_disabled:
    test dword [rbp+16],A1D_QEN
    jnz .bad
    test dword [rbp+20],2
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1d_complete:
    cmp dword [rbp+24],15
    jne .bad
    jmp a1d_range
.bad:
    mov eax,2
    ret

a1d_range:
    test dword [rbp+24],4
    jz .ok
    mov rax,[rbp]
    mov edx,[rbp+8]
    add rax,rdx
    jc .bad
    cmp rax,[rel a1d_plan+56]
    ja .bad
    test dword [rbp+24],8
    jz .ok
    shr edx,4
    cmp [rbp+12],edx
    jae .bad
.ok:
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1d_if0_pointer:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    test r12,r12
    jz .bad
    test r12,7
    jnz .bad
    mov rax,r12
    add rax,255
    jc .bad
    shr rax,47
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_i219_data_abort:
    mov dword [rel a1_i219_data_state],3
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_i219_data 0
alignb 16
a1d_plan: resb 256
a1d_rx: resb 32
a1d_tx: resb 32
a1d_tipg: resd 1
a1d_q1: resd 1
a1d_reserved: resq 1
a1_i219_data_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_i219_data
