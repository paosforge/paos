;; MODULE hv/a1_dell_io_guard
;; LAYER 5
;; EXPORTS a1_dell_io_guard_returned, a1_dell_io_guard_activated, a1_dell_io_guard_parked, a1_dell_io_guard_timer, a1_dell_io_guard_exit, a1_dell_io_guard_pio
;; IMPORTS hv/driver_domain_dell_context_return, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/a1_dell_bar, hv/a1_intel_held, hv/a1_dell_irq, hv/a1_nic_selection, bus/pci_bdf, boot/paging, hv/vmx
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Six no-argument native checks, EAX0 exact/2 terminal refusal. No MMIO,
; config write, permission grant, allocator operation or window opening.
; Future observer/executor brackets EVERY physical primitive with these.
; Complete original prepared custody/config and live ordinal/window freeze
; before callbacks; a later independently valid window is no substitute.

; Returned requires the actual completed outward reset/context return and
; SAME frozen stopped-owner cleanup window. BME stays OFF, Intel state5.
; No new window, native bind, DMA, ring or ready authority is created here.
a1_dell_io_guard_returned:
    mov eax,5
    jmp a1dio_enter

; Activated is parked CPU custody with exact BME-on readback, still charged
; to the original attach deadline. It grants no exit window or live readiness.
a1_dell_io_guard_activated:
    mov eax,4
    jmp a1dio_enter
a1_dell_io_guard_parked:
    xor eax,eax
    jmp a1dio_enter
a1_dell_io_guard_timer:
    mov eax,1
    jmp a1dio_enter
a1_dell_io_guard_exit:
    mov eax,2
    jmp a1dio_enter
a1_dell_io_guard_pio:
    mov eax,3
a1dio_enter:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,3592
    mov ebx,eax
    mov r12,rsp
    lea r13,[rsp+2312]            ; original prepared expected config608
    lea r14,[rsp+2920]            ; actual fresh config608
    mov rdi,r12
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    cld
    rep movsq
    mov rdi,r13
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    lea rdi,[rsp+3528]
    lea rsi,[rel nd_dell_exit_window]
    cmp ebx,5
    jne .copy_window
    lea rsi,[rel nd_dell_context_return_window]
.copy_window:
    mov ecx,3
    rep movsq
    mov eax,[rel hv_linux_exits]
    mov [rsp+3552],eax
    mov eax,[rel hv_exit_reason]
    mov [rsp+3556],eax
    mov r15,[rel a1_dell_bar_base]
    mov [rsp+3560],r15
    mov rax,[rel a1_dell_bar_bytes]
    mov [rsp+3568],rax
    test r15,r15
    jz .bad
    mov rdx,r15
    shr rdx,32
    jnz .bad
    cmp rax,0x4000
    jb .bad
    cmp rax,0x200000
    ja .bad
    lea rdx,[rax-1]
    test rax,rdx
    jnz .bad
    test r15,rdx
    jnz .bad
    add rax,r15
    jc .bad
    dec rax
    shr rax,32
    jnz .bad
    mov eax,[r13+64+0x10]
    cmp rax,r15                    ; original32bit non-prefetch BAR attributes
    jne .bad
    movzx eax,word [r13+20]
    cmp ax,[r13+68]
    jne .bad
    and eax,0x407
    cmp eax,0x402                  ; prepared expectation has BME OFF
    jne .bad
    call a1dio_custody
    test eax,eax
    jnz .bad
    call a1dio_snapshot
    test eax,eax
    jnz .bad
    mov rbp,r15
    and rbp,-0x200000
    mov rdi,rbp
    call pci_mmio_resource_page
    test eax,eax
    jz .bad
    mov rdi,rbp
    call paging_pd_entry_ptr
    test rax,rax
    jz .bad
    mov [r12+3576],rax
    call a1dio_mapping
    test eax,eax
    jnz .bad
    call a1dio_custody             ; independent sources may change in callbacks
    test eax,eax
    jnz .bad
    call a1dio_snapshot            ; repeat actual config AFTER those callbacks
    test eax,eax
    jnz .bad
    call a1dio_owner               ; charge the final actual snapshot cost
    test eax,eax
    jnz .bad
    call a1dio_same
    test eax,eax
    jnz .bad
    call a1dio_mapping             ; direct final PDE read, no imported callback
    test eax,eax
    jnz .bad
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,3592
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

a1dio_snapshot:
    sub rsp,8
    mov rdi,[r12+256]              ; actual original selected profile
    mov esi,0xfe
    mov rdx,r14
    mov ecx,608
    call a1_nic_snapshot
    test eax,eax
    jnz .no
    test ebx,ebx
    jz .snapshot
    cmp ebx,5
    je .snapshot
    ; Live BME is the ONLY extra transition, proved present in both raw joins.
    test word [r14+20],4
    jz .no
    test word [r14+68],4
    jz .no
    and word [r14+20],~4
    and word [r14+68],~4
.snapshot:
    mov rdi,r13
    mov rsi,r14
    mov ecx,608/8
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1dio_mapping:
    mov rax,[r12+3576]
    mov rdx,[rax]
    mov rcx,0x7ff0000000000000
    test rdx,rcx
    jnz .no
    test edx,0x001fe000            ; 2MiB PDE address bits20:13 are reserved
    jnz .no
    mov eax,edx
    and eax,0x109f                 ; present RW supervisor UC large, no PAT12
    cmp eax,0x9b
    jne .no
    mov rax,0x000fffffffe00000
    and rdx,rax
    cmp rdx,rbp                    ; actual identity mapping covers full BAR
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1dio_custody:
    sub rsp,8
    call a1dio_same
    test eax,eax
    jnz .out
    call a1dio_owner
    test eax,eax
    jnz .bad
    ; Actual context-return checker already joins stopped native owner,
    ; original cleanup budget, completed reset, returned Intel and IRQ fence.
    ; Never ask a state2/live checker to authorize state5 restoration.
    cmp ebx,5
    je .returned_done
    mov rdi,r12
    mov esi,256
    lea rdx,[rel nd_dell_exit_window]
    cmp ebx,4
    je .activated_intel
    test ebx,ebx
    jz .parked_intel
    call a1_intel_check_window
    jmp .intel_done
.activated_intel:
    call a1_intel_check_activated
    jmp .intel_done
.parked_intel:
    call a1_intel_check
.intel_done:
    test eax,eax
    jnz .bad
    mov rdi,r12
    mov esi,256
    lea rdx,[rel nd_dell_exit_window]
    cmp ebx,4
    je .activated_irq
    test ebx,ebx
    jz .parked_irq
    call a1_dell_irq_check_window
    jmp .irq_done
.activated_irq:
    call a1_dell_irq_check_activated
    jmp .irq_done
.parked_irq:
    call a1_dell_irq_check
.irq_done:
    test eax,eax
    jnz .bad
    call a1dio_owner
    test eax,eax
    jnz .bad
.returned_done:
    call a1dio_same
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dio_owner:
    cmp ebx,5
    je .returned
    cmp ebx,4
    je .parked
    test ebx,ebx
    jz .parked
    cmp ebx,1
    je .timer
    cmp ebx,3
    je .pio
    jmp nd_dell_owner_check_exit
.pio:
    jmp nd_dell_owner_check_pio
.timer:
    jmp nd_dell_owner_check_timer
.parked:
    jmp nd_dell_owner_check_custody
.returned:
    jmp nd_dell_context_return_check

a1dio_same:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    cmp dword [rel nd_dell_owner_state],1
    jne .bad
    cmp dword [rel nd_dell_prepare_state],1
    jne .bad
    cmp dword [rel a1_dell_bar_state],1
    jne .bad
    mov eax,2
    cmp ebx,5
    jne .intel_state
    mov eax,5
    cmp dword [rel nd_dell_context_return_state],1
    jne .bad
.intel_state:
    cmp [rel a1_intel_held_state],eax
    jne .bad
    mov rax,[r12+3560]
    cmp rax,[rel a1_dell_bar_base]
    jne .bad
    mov rax,[r12+3568]
    cmp rax,[rel a1_dell_bar_bytes]
    jne .bad
    cmp ebx,5
    je .returned
    cmp ebx,4
    je .binding
    test ebx,ebx
    jz .binding
    mov eax,[r12+3552]
    cmp eax,[rel hv_linux_exits]
    jne .bad
    mov eax,[r12+3556]
    cmp eax,[rel hv_exit_reason]
    jne .bad
    cmp ebx,1
    jne .ept
    cmp eax,52
    jne .bad
    jmp .window
.ept:
    cmp ebx,3
    je .pio
    cmp eax,48
    jne .bad
    jmp .window
.pio:
    cmp eax,30
    jne .bad
.window:
    lea rdi,[r12+3528]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .bad
    jmp .binding
.returned:
    lea rdi,[r12+3528]
    lea rsi,[rel nd_dell_context_return_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .bad
    lea rdi,[r12+3528]
    lea rsi,[rel nd_dell_return_window]
    mov ecx,3
    repe cmpsq
    jne .bad
    mov rdi,r12
    lea rsi,[rel nd_dell_context_return_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    mov rdi,r13
    lea rsi,[rel nd_dell_context_return_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
.binding:
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    mov rdi,r12
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    mov rdi,r13
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret
