;; MODULE hv/a1_i219_virtual
;; LAYER 5
;; EXPORTS a1_i219_virtual_init, a1_i219_virtual_access, a1_i219_virtual_mark_data, a1_i219_virtual_state
;; IMPORTS
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Private native virtual-control component. NO physical accessors/imports.
; init(RDI=A1VI256, RSI=A1VF128, RDX=128) -> 0/2.
; access(RDI=original plan, RSI=fresh facts, EDX=offset, ECX=1read/2write,
;        R8D=value) -> EAX1 handled /2 terminal; EDX read value (0 on write).
; mark_data(RDI=original plan) ->0/2, before first physical MAC data write.
; Native serialization, protected storage and actual observation capture are
; caller obligations; these interfaces are NEVER guest ABIs or receipts.
; Exact semantics/provenance: gauntlet_v2/docs/a1_dell_virtual_control.md.

%macro A1VC_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov r12,rdi
    mov r13,rsi
%endmacro
%macro A1VC_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_i219_virtual_init:
    A1VC_ENTER
    cmp dword [rel a1_i219_virtual_state],0
    jne .bad
    cmp rdx,128
    jne .bad
    test r12,r12
    jz .bad
    test r12,7
    jnz .bad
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
    mov ecx,120
.zero:
    cmp byte [r12+rcx],0
    jne .bad
    inc ecx
    cmp ecx,256
    jb .zero
    call a1vc_sample_check
    test eax,eax
    jnz .bad
    cmp dword [r13+60],1
    jne .bad
    lea rdi,[rel a1vc_plan]
    mov rsi,r12
    mov ecx,32
    cld
    rep movsq
    lea rdi,[rel a1vc_defaults]
    lea rsi,[r13+64]
    mov ecx,8
    rep movsq
    call a1vc_sample_copy
    call a1vc_shadow_reset
    mov dword [rel a1_i219_virtual_state],1
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    A1VC_LEAVE

a1_i219_virtual_mark_data:
    A1VC_ENTER
    call a1vc_owner_check
    test eax,eax
    jnz .bad
    mov dword [rel a1_i219_virtual_state],2
    xor eax,eax
    jmp .out
.bad:
    mov dword [rel a1_i219_virtual_state],3
    mov eax,2
.out:
    A1VC_LEAVE

a1_i219_virtual_access:
    A1VC_ENTER
    mov r14d,edx
    mov r15d,ecx
    mov ebp,r8d
    call a1vc_owner_check
    test eax,eax
    jnz .bad
    call a1vc_sample_check
    test eax,eax
    jnz .bad
    call a1vc_sample_copy
    cmp r15d,1
    je .read
    cmp r15d,2
    jne .bad
    cmp r14d,0
    je .ctrl_write
    cmp r14d,0x20
    jne .bad
    call a1vc_mdic_write
    jmp .written
.ctrl_write:
    test ebp,~0x04001b61
    jnz .bad
    test ebp,1<<26
    jz .ctrl_shadow
    cmp dword [rel a1_i219_virtual_state],1
    jne .bad
    cmp dword [rel a1vc_reset_used],0
    jne .bad
    call a1vc_shadow_reset
    mov dword [rel a1vc_reset_used],1
    jmp .written
.ctrl_shadow:
    mov [rel a1vc_ctrl],ebp
.written:
    xor edx,edx
    mov eax,1
    jmp .out
.read:
    cmp r14d,0
    je .ctrl_read
    cmp r14d,8
    je .status_read
    cmp r14d,0x20
    jne .bad
    mov edx,[rel a1vc_mdic]
    jmp .handled
.ctrl_read:
    mov edx,[rel a1vc_ctrl]
    jmp .handled
.status_read:
    xor edx,edx
    cmp dword [rel a1vc_facts+60],1
    jne .handled
    mov edx,[rel a1vc_facts+48]
    and edx,0xc3
    test word [rel a1vc_facts+66],4
    jnz .handled
    and edx,~2
.handled:
    mov eax,1
    jmp .out
.bad:
    mov dword [rel a1_i219_virtual_state],3
    xor edx,edx
    mov eax,2
.out:
    A1VC_LEAVE

; Full original plan remains immutable, including every reserved/hash byte.
a1vc_owner_check:
    mov eax,[rel a1_i219_virtual_state]
    dec eax
    cmp eax,1
    ja .bad
    test r12,r12
    jz .bad
    test r12,7
    jnz .bad
    mov rdi,r12
    lea rsi,[rel a1vc_plan]
    mov ecx,32
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1vc_sample_check:
    test r13,r13
    jz .bad
    test r13,7
    jnz .bad
    cmp dword [r13],0x46563141       ; A1VF
    jne .bad
    cmp dword [r13+4],0x00800001
    jne .bad
    mov ecx,8
.tuple:
    mov rax,[r13+rcx]
    cmp rax,[r12+rcx]
    jne .bad
    add ecx,8
    cmp ecx,40
    jb .tuple
    mov rax,[r13+40]
    cmp rax,[rel a1vc_sequence]
    jbe .bad
    cmp dword [r13+60],1
    je .valid
    cmp dword [r13+60],0
    jne .bad
    ; Failure is explicit, without a hidden usable identity/link snapshot.
    mov ecx,48
.failed_zero:
    cmp byte [r13+rcx],0
    jne .bad
    inc ecx
    cmp ecx,128
    jb .failed_zero
    xor eax,eax
    ret
.valid:
    cmp dword [r13+52],2
    jne .bad
    cmp dword [r13+56],0x867f
    jne .bad
    test word [r13+64],0xcc00       ; reset, loopback, power, isolate
    jnz .bad
    movzx eax,word [r13+68]
    test eax,eax
    jz .bad
    cmp eax,0xffff
    je .bad
    movzx eax,word [r13+70]
    test eax,eax
    jz .bad
    cmp eax,0xffff
    je .bad
    cmp dword [rel a1_i219_virtual_state],0
    je .ok
    mov eax,[r13+68]
    cmp eax,[rel a1vc_defaults+4]    ; real identity cannot drift into shadow
    jne .bad
.ok:
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1vc_sample_copy:
    mov rax,[r13+40]
    mov [rel a1vc_sequence],rax
    lea rdi,[rel a1vc_facts]
    mov rsi,r13
    mov ecx,16
    cld
    rep movsq
    cmp dword [r13+60],1
    jne .down
    test dword [r13+48],2
    jz .down
    test word [r13+66],4
    jnz .out
.down:
    mov dword [rel a1vc_link_latch],1
.out:
    ret

a1vc_shadow_reset:
    mov dword [rel a1vc_ctrl],0
    mov dword [rel a1vc_mdic],0
    mov dword [rel a1vc_page],0
    lea rdi,[rel a1vc_shadow]
    lea rsi,[rel a1vc_defaults]
    mov ecx,8
    cld
    rep movsq
    and word [rel a1vc_shadow],~0x8200
    ret

; EBP is the guest command. Only this module's storage is writable here.
a1vc_mdic_write:
    mov ebx,ebp
    and ebx,0x0fff0000
    or ebx,1<<28
    test ebp,0xf0000000
    jnz .error
    mov eax,ebp
    and eax,0x0c000000
    cmp eax,1<<26
    je .opcode_ok
    cmp eax,2<<26
    jne .error
.opcode_ok:
    mov r9d,ebp
    shr r9d,16
    and r9d,31                    ; register
    mov eax,ebp
    shr eax,21
    and eax,31                    ; PHY address
    cmp eax,1
    je .selector
    cmp eax,2
    jne .error
    cmp dword [rel a1vc_page],0
    jne .error
    bt dword [rel a1vc_supported],r9d
    jnc .error
    cmp dword [rel a1vc_facts+60],1
    jne .error
    test ebp,1<<26
    jnz .write
    cmp r9d,0
    je .shadow_read
    cmp r9d,4
    je .shadow_read
    cmp r9d,9
    je .shadow_read
    lea rax,[rel a1vc_facts+64]
    movzx edx,word [rax+r9*2]
    cmp r9d,1
    jne .value
    test dword [rel a1vc_facts+48],2
    jnz .latch
    and edx,~4
.latch:
    cmp dword [rel a1vc_link_latch],0
    je .value
    and edx,~4
    mov dword [rel a1vc_link_latch],0
    jmp .value
.shadow_read:
    lea rax,[rel a1vc_shadow]
    movzx edx,word [rax+r9*2]
    jmp .value
.write:
    movzx edx,bp
    cmp r9d,0
    je .bmcr
    cmp r9d,4
    je .advert
    cmp r9d,9
    jne .error
    test edx,~0x0300
    jnz .error
    jmp .store
.advert:
    test edx,~0x0fe1
    jnz .error
    jmp .store
.bmcr:
    test edx,~0xb340
    jnz .error
    test edx,0x8000
    jz .bmcr_store
    cmp dword [rel a1_i219_virtual_state],1
    jne .error
    call a1vc_shadow_reset
    ; Reset helpers clear the pending MDIC, but this command completes below.
    movzx edx,bp
    jmp .value
.bmcr_store:
    and edx,~0x8200
.store:
    lea rax,[rel a1vc_shadow]
    mov [rax+r9*2],dx
    movzx edx,bp
    jmp .value
.selector:
    cmp r9d,31
    jne .error
    test ebp,1<<26
    jz .selector_read
    movzx edx,bp
    test edx,31
    jnz .error
    mov [rel a1vc_page],edx
    test edx,edx
    jnz .error
    jmp .value
.selector_read:
    mov edx,[rel a1vc_page]
    jmp .value
.error:
    or ebx,1<<30
    movzx edx,bp
    test ebp,1<<26
    jnz .value
    mov edx,0xffff
.value:
    or ebx,edx
    mov [rel a1vc_mdic],ebx
    ret

align 4
a1vc_supported: dd 0x867f

%include "core/abi/wdata.inc"
%macro WDATA_i219_virtual 0
alignb 8
a1_i219_virtual_state: resd 1       ; 0unused /1pristine /2data /3terminal
a1vc_reset_used: resd 1
a1vc_sequence: resq 1
a1vc_ctrl: resd 1
a1vc_mdic: resd 1
a1vc_page: resd 1
a1vc_link_latch: resd 1
alignb 8
a1vc_plan: resb 256
a1vc_facts: resb 128
a1vc_defaults: resb 64
a1vc_shadow: resb 64
%endmacro
WDATA_BSS_DEFER WDATA_i219_virtual
