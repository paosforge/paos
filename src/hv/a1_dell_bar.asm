;; MODULE hv/a1_dell_bar
;; LAYER 5
;; EXPORTS a1_dell_bar_hold, a1_dell_bar_owns, a1_dell_bar_state, a1_dell_bar_base, a1_dell_bar_bytes
;; IMPORTS hv/driver_domain_dell_owner, hv/a1_dell_irq, hv/a1_intel_held, bus/pci_bdf, boot/paging, core/time
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Native parked-owner BAR0 proof, NOT assignment/ready or a guest page grant.
; hold() ->0 measured/restored,2 inert refusal,3 uncertain with custody held.
; Uses only the ACTUAL original loader binding, not a caller receipt/flag.
; Native caller already fenced physical IRQs and holds blocked Intel context.
; BME stays off. IO/MEM decode is disabled only for sizing, then restored.
; No MMIO or guest EPT write. Original full owner/plan/map remain immutable.
; owns(RDI=full64 GPA) ->0notowned /1owned /2terminal-uncertain. A terminal
; result must NEVER enter legacy physical-page service or another device path.

a1_dell_bar_hold:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    cmp dword [rel a1_dell_bar_state],0
    jne .no
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    lea rdi,[rel a1db_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,32
    cld
    rep movsq
    lea rdi,[rel a1db_map]
    lea rsi,[rel nd_dell_owner_binding+2192]
    mov ecx,8
    rep movsq
    cmp dword [rel a1db_plan],0x49563141
    jne .no
    cmp dword [rel a1db_plan+4],0x01000001
    jne .no
    cmp dword [rel a1db_plan+40],0xfe
    jne .no
    cmp dword [rel a1db_plan+44],1
    jne .no
    cmp dword [rel a1db_map],0x504d3141
    jne .no
    cmp dword [rel a1db_map+4],0x00400001
    jne .no
    cmp qword [rel a1db_map+24],0x4000 ; original probe is never enlarged
    jne .no
    cmp dword [rel a1db_map+32],0
    jne .no
    cmp dword [rel a1db_map+36],1
    jne .no
    cmp qword [rel a1db_map+48],0xfe
    jne .no
    cmp qword [rel a1db_map+56],0
    jne .no
    mov rax,[rel a1db_plan+8]
    cmp rax,[rel a1db_map+40]
    jne .no
    mov rax,[rel a1db_plan+16]
    cmp rax,[rel a1db_map+8]
    jne .no
    mov r12,[rel a1db_map+16]
    test r12,r12
    jz .no
    test r12,0x3fff
    jnz .no
    mov rax,r12
    shr rax,32
    jnz .no
    call a1db_full_guard
    test eax,eax
    jnz .no
    call a1db_identity
    jc .no
    mov esi,0x10
    call a1db_read
    jc .no
    cmp rax,r12                    ; supported original32bit non-prefetch BAR
    jne .no
    mov esi,4
    call a1db_read
    jc .no
    movzx eax,ax
    mov [rel a1db_command],eax
    mov [rel a1db_current_command],eax
    mov edx,eax
    and edx,0x407
    cmp edx,0x402                  ; BME/IO off, MEM on, INTx disabled
    jne .no
    ; Existing resource and actual UC identity mapping for the whole possible
    ; supported leaf; never infer BAR size from a firmware resource size.
    mov r14,r12
    and r14,-0x200000
    mov rdi,r14
    call pci_mmio_resource_page
    test eax,eax
    jz .no
    mov rdi,r14
    call paging_pd_entry_ptr
    test rax,rax
    jz .no
    mov rdx,[rax]
    mov rcx,0x7ff0000000000000
    test rdx,rcx
    jnz .no
    test edx,0x001fe000            ; reserved in a 2MiB PDE
    jnz .no
    mov eax,edx
    and eax,0x109f                 ; supervisor UC large identity, PAT0
    cmp eax,0x9b
    jne .no
    mov rax,0x000fffffffe00000
    and rdx,rax
    cmp rdx,r14
    jne .no
    call a1db_full_guard
    test eax,eax
    jnz .no
    mov dword [rel a1_dell_bar_state],3 ; sticky BEFORE the first effect
    mov esi,4
    mov edx,[rel a1db_command]
    and edx,~3
    call a1db_store
    jc .uncertain
    mov eax,[rel a1db_command]
    and eax,~3
    mov [rel a1db_current_command],eax
    call a1db_command_check
    jc .uncertain
    mov esi,0x10
    mov edx,0xffffffff
    call a1db_store
    jc .uncertain
    mov esi,0x10
    call a1db_read
    jc .uncertain
    mov r15d,eax                   ; raw hardware size mask, not map extent
    mov esi,0x10
    mov edx,r12d
    call a1db_store
    jc .uncertain
    mov esi,0x10
    call a1db_read
    jc .uncertain
    cmp rax,r12
    jne .uncertain
    mov esi,4
    mov edx,[rel a1db_command]
    call a1db_store
    jc .uncertain
    mov eax,[rel a1db_command]
    mov [rel a1db_current_command],eax
    call a1db_command_check
    jc .uncertain
    call a1db_full_guard
    test eax,eax
    jnz .uncertain
    call a1db_identity
    jc .uncertain
    mov esi,0x10
    call a1db_read
    jc .uncertain
    cmp rax,r12
    jne .uncertain
    test r15d,15                   ; exact original BAR attributes
    jnz .uncertain
    mov eax,r15d
    not eax
    inc eax
    cmp eax,0x4000
    jb .uncertain
    cmp eax,0x200000
    ja .uncertain
    lea edx,[eax-1]
    test eax,edx                   ; contiguous power-of-two mask
    jnz .uncertain
    test r12,rdx                   ; original base aligned to measured extent
    jnz .uncertain
    mov rdx,r12
    add rdx,rax
    jc .uncertain
    dec rdx
    shr rdx,32
    jnz .uncertain
    mov [rel a1_dell_bar_base],r12
    mov [rel a1_dell_bar_bytes],rax
    mov dword [rel a1_dell_bar_state],1
    xor eax,eax
    jmp .out
.uncertain:
    mov eax,3                     ; no retry, restore guess or resource release
    jmp .out
.no:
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

a1_dell_bar_owns:
    mov eax,[rel a1_dell_bar_state]
    cmp eax,3
    je .terminal                  ; any uncertain guest exit is terminal
    cmp eax,1
    jne .no
    mov rax,rdi
    sub rax,[rel a1_dell_bar_base]
    jc .no
    cmp rax,[rel a1_dell_bar_bytes]
    jae .no
    mov eax,1
    ret
.terminal:
    mov eax,2
    ret
.no:
    xor eax,eax
    ret

a1db_full_guard:
    sub rsp,8
    call a1db_mid_guard
    test eax,eax
    jnz .out
    lea rdi,[rel a1db_plan]
    mov esi,256
    call a1_dell_irq_check
.out:
    add rsp,8
    ret

; IRQ expected Command still includes MEM; only the explicitly bracketed
; sizing interval changes MEM. Its raw command is checked before each store,
; and full IRQ readback is required again after restoration. No IRQ bits or
; capabilities are changed by this module. Held Intel/RAM custody never lapses.
a1db_mid_guard:
    sub rsp,8
    pushfq
    pop rax
    test eax,1<<9               ; original serialized BSP cannot admit IF=1
    jnz .bad
    call nd_dell_owner_check_custody
    test eax,eax
    jnz .out
    lea rdi,[rel a1db_plan]
    mov esi,256
    call a1_intel_check
    test eax,eax
    jnz .out
    lea rdi,[rel a1db_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,32
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1db_map]
    lea rsi,[rel nd_dell_owner_binding+2192]
    mov ecx,8
    repe cmpsq
    jne .bad
    call a1db_budget
    jc .bad
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1db_budget:
    sub rsp,8
    call tsc_now
    mov rdx,[rel a1db_plan+64]
    sub rdx,rax
    jc .bad
    cmp rdx,[rel a1db_plan+80]
    jbe .bad
    mov rax,[rel a1db_plan+72]
    cmp rax,100000
    jb .bad
    cmp rax,10000000
    ja .bad
    imul rax,4000
    cmp rdx,rax
    ja .bad
    add rsp,8
    clc
    ret
.bad:
    add rsp,8
    stc
    ret

a1db_read:
    push rbx
    mov ebx,esi
    call a1db_budget
    jc .out
    mov edi,0xfe
    mov esi,ebx
    call pci_bdf_read
    mov eax,eax                    ; raw config ABI is a dword
    clc
.out:
    pop rbx
    ret

a1db_identity:
    sub rsp,8
    xor esi,esi
    call a1db_read
    jc .out
    cmp eax,0x15d78086
    jne .bad
    mov esi,8
    call a1db_read
    jc .out
    cmp eax,0x02000021
    jne .bad
    mov esi,0xc
    call a1db_read
    jc .out
    test eax,0x007f0000
    jnz .bad
    mov esi,0x2c
    call a1db_read
    jc .out
    cmp eax,0x08161028
    jne .bad
    clc
    jmp .out
.bad:
    stc
.out:
    lea rsp,[rsp+8]                ; preserve carry
    ret

a1db_command_check:
    sub rsp,8
    mov esi,4
    call a1db_read
    jc .out
    movzx eax,ax
    cmp eax,[rel a1db_current_command]
    jne .bad
    clc
    jmp .out
.bad:
    stc
.out:
    lea rsp,[rsp+8]
    ret

a1db_store:
    push rbx
    push r13
    sub rsp,8
    mov ebx,esi
    mov r13d,edx
    call a1db_mid_guard
    test eax,eax
    jnz .bad
    call a1db_identity
    jc .bad
    call a1db_command_check
    jc .bad
    mov edi,0xfe
    mov esi,ebx
    mov edx,r13d
    call pci_bdf_write
    clc
    jmp .out
.bad:
    stc
.out:
    lea rsp,[rsp+8]
    pop r13
    pop rbx
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_bar 0
alignb 8
a1_dell_bar_state: resd 1
a1db_command: resd 1
a1db_current_command: resd 1
alignb 8
a1_dell_bar_base: resq 1
a1_dell_bar_bytes: resq 1
a1db_plan: resb 256
a1db_map: resb 64
%endmacro
WDATA_BSS_DEFER WDATA_dell_bar
