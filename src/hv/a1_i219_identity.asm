;; MODULE hv/a1_i219_identity
;; LAYER 5
;; EXPORTS a1_i219_identity_init, a1_i219_identity_access, a1_i219_identity_mark_data, a1_i219_identity_abort, a1_i219_identity_state
;; IMPORTS
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Private single-MAC virtual identity, NO physical accessor or management write.
; init(RDI original A1VI256, RSI256, RDX native RAL0, RCX native RAH0) ->0/2.
; access(RDI same plan, ESI offset, EDX1read/2write, ECX value) ->EAX1/2,
; EDX read dword (zero on write). RAL/RAH staging is pristine-only; mark_data
; requires the complete original valid MAC before first physical MAC effect.
; mark_data(RDI same plan) ->0/2. Repeated idempotent use keeps frozen state.
; CTRL_EXT has only private writable software flags, never physical effects.
; Native original guarded MAC reads and per-effect custody remain caller work.

A1ID_EXT_FLAGS equ 0x10520000   ; DRV_LOAD, ICH bit22, PHYPDEN, RO_DIS
A1ID_RAH_MASK equ 0x8000ffff

%macro A1ID_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov r12,rdi
    mov r13,rsi
    mov r14,rdx
    mov r15,rcx
%endmacro
%macro A1ID_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_i219_identity_init:
    A1ID_ENTER
    cmp dword [rel a1_i219_identity_state],0
    jne .bad
    call a1id_context
    test eax,eax
    jnz .bad
    cmp r13,256
    jne .bad
    cmp dword [r12],0x49563141
    jne .bad
    cmp dword [r12+4],0x01000001
    jne .bad
    cmp dword [r12+40],0xfe
    jne .bad
    cmp dword [r12+44],1
    jne .bad
    mov ecx,8
.ids:
    cmp qword [r12+rcx],0
    je .bad
    add ecx,8
    cmp ecx,40
    jb .ids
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
    mov rax,r14
    shr rax,32
    jnz .bad
    mov eax,A1ID_RAH_MASK
    not rax
    test r15,rax
    jnz .bad
    bt r15d,31
    jnc .bad
    test r14b,1                    ; a native multicast MAC is not a station
    jnz .bad
    mov eax,r15d
    and eax,0xffff
    or eax,r14d
    jz .bad
    lea rdi,[rel a1id_plan]
    mov rsi,r12
    mov ecx,32
    cld
    rep movsq
    mov [rel a1id_original_ral],r14d
    mov [rel a1id_original_rah],r15d
    mov [rel a1id_ral],r14d
    mov [rel a1id_rah],r15d
    mov dword [rel a1id_ext],0
    mov dword [rel a1_i219_identity_state],1
    xor eax,eax
    xor edx,edx
    jmp .out
.bad:
    call a1_i219_identity_abort
.out:
    A1ID_LEAVE

a1_i219_identity_access:
    A1ID_ENTER
    call a1id_owner
    test eax,eax
    jnz .bad
    cmp r13d,0x18
    je .ext
    cmp r13d,0x5400
    je .ral
    cmp r13d,0x5404
    jne .bad
    lea rbx,[rel a1id_rah]
    lea rbp,[rel a1id_original_rah]
    mov eax,A1ID_RAH_MASK
    jmp .mac
.ral:
    lea rbx,[rel a1id_ral]
    lea rbp,[rel a1id_original_ral]
    mov eax,0xffffffff
.mac:
    cmp r14d,1
    je .read
    cmp r14d,2
    jne .bad
    not eax
    test r15d,eax
    jnz .bad
    cmp dword [rel a1_i219_identity_state],1
    je .write
    cmp r15d,[rbp]                 ; after data, only original idempotent MAC
    jne .bad
    jmp .write
.ext:
    lea rbx,[rel a1id_ext]
    cmp r14d,1
    je .read
    cmp r14d,2
    jne .bad
    test r15d,~A1ID_EXT_FLAGS
    jnz .bad
.write:
    mov [rbx],r15d                 ; private shadow, never physical MMIO
    xor edx,edx
    mov eax,1
    jmp .out
.read:
    mov edx,[rbx]
    mov eax,1
    jmp .out
.bad:
    call a1_i219_identity_abort
.out:
    A1ID_LEAVE

a1_i219_identity_mark_data:
    A1ID_ENTER
    call a1id_owner
    test eax,eax
    jnz .bad
    mov eax,[rel a1id_ral]
    cmp eax,[rel a1id_original_ral]
    jne .bad
    mov eax,[rel a1id_rah]
    cmp eax,[rel a1id_original_rah]
    jne .bad
    mov dword [rel a1_i219_identity_state],2
    xor eax,eax
    xor edx,edx
    jmp .out
.bad:
    call a1_i219_identity_abort
.out:
    A1ID_LEAVE

a1id_owner:
    mov eax,[rel a1_i219_identity_state]
    dec eax
    cmp eax,1
    ja .bad
    call a1id_context
    test eax,eax
    jnz .bad
    mov rdi,r12
    lea rsi,[rel a1id_plan]
    mov ecx,32
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1id_context:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    test r12,r12
    jz .bad
    test r12,7
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_i219_identity_abort:
    mov dword [rel a1_i219_identity_state],3
    mov dword [rel a1id_ext],0
    mov dword [rel a1id_ral],0
    mov dword [rel a1id_rah],0
    xor edx,edx
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_i219_identity 0
alignb 8
a1_i219_identity_state: resd 1     ;0unused/1pristine/2data/3terminal
a1id_ext: resd 1
a1id_original_ral: resd 1
a1id_original_rah: resd 1
a1id_ral: resd 1
a1id_rah: resd 1
a1id_plan: resb 256
%endmacro
WDATA_BSS_DEFER WDATA_i219_identity
