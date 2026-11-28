;; MODULE hv/a1_dell_fetch
;; LAYER 5
;; EXPORTS a1_dell_fetch_byte
;; IMPORTS
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Pure bounded instruction-byte fetch, not owner/VMCS authority or an EPT
; permission. RDI original protected A1VI, RSI256, RDX captured CR3, RCX GVA.
; EAX1/EDXbyte or EAX0. The native capture owes actual VMX long-mode/CPL0,
; original live owner/RAM checks before AND after this leaf. No guest pointer
; becomes a native address: every table entry and final byte must lie wholly
; in original RAM. No callback/MMIO/write except own stack, no advisory ILEN.
; 4-level supervisor, present, no XD/reserved high bits. 4K/2M/1G leaves;
; malformed large-page alignment and PML4.PS refuse. PCID bits ignored.

a1_dell_fetch_byte:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    cmp esi,256
    jne .bad
    cmp dword [rdi],0x49563141
    jne .bad
    cmp dword [rdi+4],0x01000001
    jne .bad
    cmp dword [rdi+40],0xfe
    jne .bad
    cmp dword [rdi+44],1
    jne .bad
    mov r12,[rdi+48]
    mov r13,[rdi+56]
    test r12,r12
    jz .bad
    test r12,0x1fffff
    jnz .bad
    test r13,r13
    jz .bad
    test r13,0x1fffff
    jnz .bad
    mov rax,0x100000000
    cmp r13,rax
    ja .bad
    mov rax,r12
    add rax,r13
    jc .bad
    shr rax,47                    ; native original RAM is lower canonical
    jnz .bad
    mov r14,rcx
    mov rax,rcx
    shl rax,16
    sar rax,16
    cmp rax,rcx
    jne .bad
    mov r15,0x000ffffffffff000
    mov rax,rdx
    shr rax,52
    jnz .bad                      ; CR3 no reserved/no-flush high bits
    and rdx,r15
    mov ebp,39
.walk:
    mov rax,r14
    mov ecx,ebp
    shr rax,cl
    and eax,511
    lea rax,[rdx+rax*8]
    cmp rax,r13
    jae .bad
    mov rbx,r13
    sub rbx,rax
    cmp rbx,8
    jb .bad
    mov rbx,[r12+rax]
    mov rax,rbx
    shr rax,52                    ; includes NX and protection keys: unsupported
    jnz .bad
    test bl,1
    jz .bad
    test bl,4                     ; supervisor-only fetch
    jnz .bad
    cmp ebp,12
    je .page4k
    test bl,0x80
    jnz .large
    mov rdx,rbx
    and rdx,r15
    sub ebp,9
    jmp .walk
.large:
    cmp ebp,30
    je .page1g
    cmp ebp,21
    jne .bad                      ; PML4.PS is not a huge-page shortcut
    test ebx,0x001fe000            ; bit12 PAT allowed; bits20:13 reserved
    jnz .bad
    mov eax,0x1fffff
    jmp .offset
.page1g:
    test ebx,0x3fffe000            ; bit12 PAT allowed; bits29:13 reserved
    jnz .bad
    mov eax,0x3fffffff
    jmp .offset
.page4k:
    mov eax,4095
.offset:
    mov rdx,rbx
    and rdx,r15
    mov rcx,rax
    not rcx
    and rdx,rcx                   ; remove PAT/offset bits for large leaves
    and rax,r14
    add rdx,rax
    jc .bad
    cmp rdx,r13
    jae .bad
    movzx edx,byte [r12+rdx]
    mov eax,1
    jmp .out
.bad:
    xor eax,eax
    xor edx,edx
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
