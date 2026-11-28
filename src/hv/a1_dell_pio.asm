;; MODULE hv/a1_dell_pio
;; LAYER 5
;; EXPORTS a1_dell_pio, a1_dell_pio_state
;; IMPORTS hv/vmx, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/a1_dell_io_guard, hv/a1_dell_bar, hv/a1_dell_route, hv/a1_dell_pci, hv/a1_dell_virtual_full, hv/a1_i219_pic
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; No input arguments: actual VMCS reason30/scalar qualification/ILEN and saved
; CPU sources only. EAX0 unowned,1 completed,2 terminal. State0 idle,4 busy,
; 2 consumed before CPU effect,3 terminal. Serialized BSP/IF0 throughout.
; Native virtual PCI and byte PIC/ELCR only: no physical PIC/config write,
; interrupt injection or IRQ/BME grant.
; Owned uncertainty stops the guest and closes every route; never fallback.

a1_dell_pio:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    cmp dword [rel a1_dell_bar_state],0
    je .unowned
    cmp dword [rel a1_dell_bar_state],1
    jne .bad
    mov edi,0x6400
    call a1dpio_read
    jc .bad
    mov rbx,rax
    shr rax,16
    movzx eax,ax
    cmp eax,0x20
    je .owned
    cmp eax,0x21
    je .owned
    cmp eax,0xa0
    je .owned
    cmp eax,0xa1
    je .owned
    cmp eax,0x4d0
    je .owned
    cmp eax,0x4d1
    je .owned
    cmp eax,0xcf8
    je .owned
    cmp eax,0xcfc
    jb .unowned
    cmp eax,0xcff
    ja .unowned
.owned:
    cmp dword [rel a1_dell_pio_state],0
    jne .bad
    cmp dword [rel a1_dell_route_state],1
    jne .bad
    cmp dword [rel a1_dell_pci_state],1
    jne .bad
    call a1dpio_if0
    test eax,eax
    jnz .bad
    cmp dword [rel hv_exit_reason],30
    jne .bad
    mov dword [rel a1_dell_pio_state],4
    mov [rel a1dpio_qual],rbx
    lea rdi,[rel a1dpio_gprs]
    lea rsi,[rel hv_linux_gpr]
    mov ecx,15
    cld
    rep movsq
    call nd_dell_owner_open_pio
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dpio_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[rel a1dpio_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    lea rdi,[rel a1dpio_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    rep movsq
    mov eax,[rel hv_linux_exits]
    mov [rel a1dpio_ordinal],eax
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1dpio_base],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1dpio_bytes],rax
    call a1_dell_io_guard_pio
    test eax,eax
    jnz .bad
    lea r12,[rel a1dpio_fields]
    lea r13,[rel a1dpio_vmcs]
    xor ebx,ebx
.capture:
    movzx edi,word [r12+rbx*2]
    call a1dpio_read
    jc .bad
    mov [r13+rbx*8],rax
    inc ebx
    cmp ebx,13
    jb .capture
    cmp qword [r13],30
    jne .bad
    mov rax,[r13+8]
    cmp rax,[rel a1dpio_qual]
    jne .bad
    mov rdx,rax
    shr rdx,32
    jnz .bad
    test eax,0xffb0                  ; scalar, no REP/string/reserved bits
    jnz .bad
    mov ecx,eax
    and ecx,7
    cmp ecx,0
    je .width
    cmp ecx,1
    je .width
    cmp ecx,3
    jne .bad
.width:
    mov rax,[r13+16]                 ; defined length for actual I/O exit
    test rax,rax
    jz .bad
    cmp rax,15
    ja .bad
    mov rdx,[r13+24]
    mov rcx,rdx
    shl rcx,16
    sar rcx,16
    cmp rcx,rdx
    jne .bad
    add rax,rdx
    jc .bad
    mov rcx,rax
    shl rcx,16
    sar rcx,16
    cmp rcx,rax
    jne .bad
    mov [rel a1dpio_next_rip],rax
    test qword [r13+32],(1<<8)|(1<<17) ; no TF or virtual-8086 completion
    jnz .bad
    test qword [r13+32],2
    jz .bad
    mov eax,[r13+40]
    and eax,0x160f8                  ; usable present CPL0 64bit code, DB0
    cmp eax,0x2098
    jne .bad
    test qword [r13+48],3
    jnz .bad
    test qword [r13+56],1<<10
    jz .bad
    mov eax,[r13+64]
    and eax,0x80000001
    cmp eax,0x80000001
    jne .bad
    mov eax,[r13+72]
    and eax,(1<<5)|(1<<12)
    cmp eax,1<<5
    jne .bad
    test dword [r13+80],0x80000000
    jnz .bad
    call a1dpio_guard_same
    test eax,eax
    jnz .bad
    mov rdi,[rel a1dpio_qual]
    mov rax,rdi
    shr rax,16
    movzx esi,ax
    cmp esi,0xcf8
    jae .pci
    test edi,7                      ; PIC/ELCR only scalar byte accesses
    jnz .bad
    mov edx,1
    test edi,8
    jnz .pic
    inc edx
.pic:
    movzx ecx,byte [rel a1dpio_gprs]
    lea rdi,[rel a1dpio_binding]
    call a1_i219_pic_access
    jmp .policy_done
.pci:
    mov esi,[rel a1dpio_gprs]
    call a1_dell_pci_access
.policy_done:
    cmp eax,1
    jne .bad
    mov [rel a1dpio_result],edx
    call a1dpio_guard_same
    test eax,eax
    jnz .bad
    ; No imported callback between final source comparisons and completion.
    mov dword [rel a1_dell_pio_state],2
    mov edi,0x681e
    mov rax,[rel a1dpio_next_rip]
    vmwrite rdi,rax
    jc .bad
    jz .bad
    mov rdx,[rel a1dpio_qual]
    test edx,8
    jz .close
    and edx,7
    mov eax,[rel a1dpio_result]
    cmp edx,3
    je .rax
    mov rcx,[rel a1dpio_gprs]
    cmp edx,1
    je .word
    and rcx,-256
    and eax,0xff
    or rax,rcx
    jmp .rax
.word:
    mov rcx,[rel a1dpio_gprs]
    and rcx,-65536
    and eax,0xffff
    or rax,rcx
.rax:
    mov [rel hv_linux_gpr],rax
.close:
    call nd_dell_owner_close_exit
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_pio_state],0
    mov eax,1
    jmp .out
.unowned:
    xor eax,eax
    jmp .out
.bad:
    mov dword [rel a1_dell_pio_state],3
    call a1_dell_route_abort
    call nd_dell_owner_close_exit
    mov eax,2
.out:
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

; Real guard, then repeat all actual VMCS and original raw custody. VMREAD
; does not execute imported code in product. No virtual policy callback here.
a1dpio_guard_same:
    push rbx
    push r12
    push r13
    call a1_dell_full_check_pio
    test eax,eax
    jnz .no
    lea r12,[rel a1dpio_fields]
    lea r13,[rel a1dpio_vmcs]
    xor ebx,ebx
.vmcs:
    movzx edi,word [r12+rbx*2]
    call a1dpio_read
    jc .no
    cmp rax,[r13+rbx*8]
    jne .no
    inc ebx
    cmp ebx,13
    jb .vmcs
    call a1dpio_if0
    test eax,eax
    jnz .no
    cmp dword [rel a1_dell_pio_state],4
    jne .no
    cmp dword [rel a1_dell_route_state],1
    jne .no
    cmp dword [rel a1_dell_pci_state],1
    jne .no
    cmp dword [rel a1_dell_bar_state],1
    jne .no
    cmp dword [rel hv_exit_reason],30
    jne .no
    mov eax,[rel hv_linux_exits]
    cmp eax,[rel a1dpio_ordinal]
    jne .no
    mov rax,[rel a1_dell_bar_base]
    cmp rax,[rel a1dpio_base]
    jne .no
    mov rax,[rel a1_dell_bar_bytes]
    cmp rax,[rel a1dpio_bytes]
    jne .no
    lea rdi,[rel a1dpio_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .no
    lea rdi,[rel a1dpio_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .no
    lea rdi,[rel a1dpio_binding]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .no
    lea rdi,[rel a1dpio_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .no
    lea rdi,[rel a1dpio_gprs]
    lea rsi,[rel hv_linux_gpr]
    mov ecx,15
    repe cmpsq
    jne .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    pop r13
    pop r12
    pop rbx
    ret

a1dpio_if0:
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1dpio_read:
    vmread rax,rdi
    jna .no
    clc
    ret
.no:
    stc
    ret

a1dpio_fields:
    dw 0x4402,0x6400,0x440c,0x681e,0x6820,0x4816,0x0802
    dw 0x2806,0x6800,0x6804,0x4408,0x6802,0x681c

%include "core/abi/wdata.inc"
%macro WDATA_dell_pio 0
alignb 16
a1_dell_pio_state: resd 1
a1dpio_ordinal: resd 1
a1dpio_result: resd 1
alignb 8
a1dpio_qual: resq 1
a1dpio_base: resq 1
a1dpio_bytes: resq 1
a1dpio_next_rip: resq 1
a1dpio_vmcs: resq 13
a1dpio_gprs: resq 15
a1dpio_window: resq 3
a1dpio_binding: resb 2312
a1dpio_config: resb 608
%endmacro
WDATA_BSS_DEFER WDATA_dell_pio
