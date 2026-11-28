;; MODULE hv/a1_dell_pci
;; LAYER 5
;; EXPORTS a1_dell_pci_init, a1_dell_pci_access, a1_dell_pci_abort, a1_dell_pci_state
;; IMPORTS hv/driver_domain_dell_prepare, hv/a1_dell_bar, hv/a1_dell_route, hv/a1_dell_io_guard
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Pure virtual config policy, NOT an actual PIO/guest entry or physical grant.
; init() ->0/2 freezes original prepared config under two parked checks.
; access(RDI=actual qualification, ESI=guest OUT value) -> EAX0foreign/1handled/
; 2sticky failure, EDX=IN value/0OUT. A future native PIO controller MUST supply
; a checked actual VMCS capture and complete CPU state; no caller yet.
; NO physical PCI accessor, BME/IRQ enable, reset, mapping or DMA operation.
; State0unused/4busy/1ready/3terminal. All command/BAR writes are private.

%macro A1DPCI_ENTER 0
    push rbx
    push rbp
    push r12
%endmacro
%macro A1DPCI_LEAVE 0
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_pci_init:
    A1DPCI_ENTER
    cmp dword [rel a1_dell_pci_state],0
    jne .bad
    mov dword [rel a1_dell_pci_state],4
    call a1dpci_parked
    test eax,eax
    jnz .bad
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    call a1dpci_parked
    test eax,eax
    jnz .bad
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1dpci_base],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1dpci_bytes],rax
    lea rsi,[rel nd_dell_prepare_config+64]
    lea rdi,[rel a1dpci_cfg]
    mov ecx,32
    cld
    rep movsq
    cmp dword [rel a1dpci_cfg],0x15d78086
    jne .bad
    mov eax,[rel a1dpci_cfg+8]
    and eax,0xffffff00
    cmp eax,0x02000000
    jne .bad
    test dword [rel a1dpci_cfg+0xc],0x007f0000
    jnz .bad
    mov eax,[rel a1dpci_cfg+0x10]
    cmp rax,[rel a1dpci_base]
    jne .bad
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    call a1dpci_parked
    test eax,eax
    jnz .bad
    mov rax,[rel a1_dell_bar_base]
    cmp rax,[rel a1dpci_base]
    jne .bad
    mov rax,[rel a1_dell_bar_bytes]
    cmp rax,[rel a1dpci_bytes]
    jne .bad
    lea rsi,[rel nd_dell_prepare_config+64]
    lea rdi,[rel a1dpci_cfg]
    mov ecx,32
    cld
    repe cmpsq
    jne .bad
    cmp dword [rel a1_dell_pci_state],4
    jne .bad
    mov dword [rel a1_dell_pci_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1dpci_terminal
.out:
    A1DPCI_LEAVE

a1dpci_parked:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp dword [rel nd_dell_prepare_state],1
    jne .bad
    cmp dword [rel a1_dell_route_state],4
    jne .bad
    cmp dword [rel a1_dell_bar_state],1
    jne .bad
    mov rax,[rel a1_dell_bar_base]
    test rax,rax
    jz .bad
    mov rdx,rax
    shr rdx,32
    jnz .bad
    mov rdx,[rel a1_dell_bar_bytes]
    cmp rdx,0x4000
    jb .bad
    cmp rdx,0x200000
    ja .bad
    lea rcx,[rdx-1]
    test rdx,rcx
    jnz .bad
    test rax,rcx
    jnz .bad
    add rax,rcx
    jc .bad
    shr rax,32
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_dell_pci_access:
    A1DPCI_ENTER
    mov rbx,rdi
    mov ebp,esi
    mov rdx,rbx
    shr rdx,16
    and edx,0xffff
    cmp edx,0xcf8
    je .owned
    cmp edx,0xcfc
    jb .foreign
    cmp edx,0xcff
    ja .foreign
.owned:
    cmp dword [rel a1_dell_pci_state],1
    jne .bad
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    mov rax,rbx
    shr rax,32
    jnz .bad
    test ebx,0xffb0                 ; reserved7..15, string and REP
    jnz .bad                       ; bit6 DX/immediate encoding is permitted
    mov r9d,ebx
    and r9d,7
    cmp r9d,2
    je .bad
    cmp r9d,3
    ja .bad
    cmp edx,0xcf8
    jne .data
    cmp r9d,3                     ; full CONFIG_ADDRESS scalar only
    jne .bad
    test bl,8
    jz .address_out
    mov edx,[rel a1dpci_addr]
    jmp .served
.address_out:
    mov [rel a1dpci_addr],ebp
    jmp .written
.data:
    mov ecx,edx
    sub ecx,0xcfc
    add ecx,r9d
    cmp ecx,3
    ja .bad
    call a1dpci_target
    mov r12d,eax
    test bl,8
    jz .write
    test eax,eax
    js .ones
    mov esi,eax
    and esi,0xfc
    test eax,0x100
    jnz .bridge
    call a1dpci_dword
    jmp .read_lane
.bridge:
    xor eax,eax
    test esi,esi
    jnz .bridge_class
    mov eax,0x71908086
    jmp .read_lane
.bridge_class:
    cmp esi,8
    jne .read_lane
    mov eax,0x06000000
.read_lane:
    mov ecx,r12d
    and ecx,3
    shl ecx,3
    shr eax,cl
    jmp .read_mask
.ones:
    mov eax,-1
.read_mask:
    cmp r9d,3
    je .read_result
    and eax,0xffff
    cmp r9d,1
    je .read_result
    and eax,0xff
.read_result:
    mov edx,eax
    jmp .served
.write:
    test eax,eax
    js .written
    test eax,0x100                 ; synthetic host bridge is immutable
    jnz .written
    cmp r12d,0x10
    jb .low
    cmp r12d,0x27
    ja .written
    cmp r9d,3
    jne .bad                      ; no partial BAR writes in supported profile
    test r12d,3
    jnz .bad
    cmp r12d,0x10
    jne .written                  ; every other BAR remains absent
    xor eax,eax
    cmp ebp,-1
    sete al
    mov [rel a1dpci_probe],eax
    jmp .written                  ; no relocation or physical decode write
.low:
    cmp r12d,4
    je .cmd_low
    cmp r12d,5
    jne .written
    movzx eax,byte [rel a1dpci_command]
    mov ecx,ebp
    and ecx,0xff
    shl ecx,8
    or eax,ecx
    jmp .cmd_store
.cmd_low:
    mov eax,ebp
    test r9d,r9d
    jnz .cmd_store
    and eax,0xff
    movzx ecx,byte [rel a1dpci_command+1]
    shl ecx,8
    or eax,ecx
.cmd_store:
    and eax,0x546                 ; MEM/BME/PARITY/SERR/INTx-disable SHADOW only
    mov [rel a1dpci_command],eax
.written:
    xor edx,edx
.served:
    mov eax,1
    jmp .out
.foreign:
    xor eax,eax
    xor edx,edx
    jmp .out
.bad:
    call a1dpci_terminal
.out:
    A1DPCI_LEAVE

; EDX data port. No native/host BDF aliases are accepted.
a1dpci_target:
    mov eax,[rel a1dpci_addr]
    test eax,0x80000000
    jz .bad
    test eax,0x7fff0703
    jnz .bad
    mov ecx,eax
    shr ecx,11
    and ecx,31
    cmp ecx,1
    ja .bad
    and eax,0xfc
    lea eax,[rax+rdx-0xcfc]
    test ecx,ecx
    jnz .out
    or eax,0x100
.out:
    ret
.bad:
    mov eax,-1
    ret

; ESI aligned offset. Expose immutable identity, one trapped BAR and private
; command only. Physical status/IRQ/capability/power/management state is hidden.
a1dpci_dword:
    cmp esi,4
    je .command
    cmp esi,0x10
    je .bar
    cmp esi,0x3c
    je .irq
    test esi,esi
    jz .identity
    cmp esi,8
    je .identity
    cmp esi,0x2c
    je .identity
    xor eax,eax
    ret
.identity:
    lea rax,[rel a1dpci_cfg]
    mov eax,[rax+rsi]
    ret
.command:
    mov eax,[rel a1dpci_command]
    ret
.bar:
    mov eax,[rel a1dpci_base]
    cmp dword [rel a1dpci_probe],0
    je .out
    mov eax,[rel a1dpci_bytes]
    neg eax
.out:
    ret
.irq:
    mov eax,0x106                   ; synthetic PIC6/INTA, NOT physical IRQ6
    ret

a1_dell_pci_abort:
a1dpci_terminal:
    mov dword [rel a1_dell_pci_state],3
    xor edx,edx
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_pci 0
alignb 16
a1_dell_pci_state: resd 1
a1dpci_addr: resd 1
a1dpci_command: resd 1
a1dpci_probe: resd 1
a1dpci_base: resq 1
a1dpci_bytes: resq 1
a1dpci_cfg: resb 256
%endmacro
WDATA_BSS_DEFER WDATA_dell_pci
