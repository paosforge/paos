;; MODULE hv/a1_dell_capture
;; LAYER 5
;; EXPORTS a1_dell_capture, a1_dell_capture_record, a1_dell_capture_check, a1_dell_capture_close
;; IMPORTS hv/vmx, hv/driver_domain_dell_owner, hv/driver_domain_dell_prepare, hv/a1_dell_bar, hv/a1_dell_irq, hv/a1_intel_held, hv/a1_dell_fetch
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Native VMX capture, currently unwired. No input arguments or guest record.
; EAX1: private A1TW384 v2 published under an OPEN original exit window. Its
; native executor owes per-register policy, fresh guards and close_exit.
; EAX2: terminal refusal, valid=0 and window closed. No physical BAR access,
; EPT grant, VMWRITE, GPR completion, RIP advance or release occurs here.
; Serialized BSP/IF0 is mandatory. Actual VMREAD CF/ZF failures refuse;
; advisory EPT exit instruction length is never read. Only original RAM
; supplies eight instruction bytes, each through the independent walker.

a1_dell_capture:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov dword [rel a1dc_active],0
    lea rdi,[rel a1_dell_capture_record]
    xor eax,eax
    mov ecx,384/8
    cld
    rep stosq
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
    call nd_dell_owner_open_exit
    test eax,eax
    jnz .bad
    mov eax,[rel hv_linux_exits]
    mov [rel a1dc_exit_ordinal],eax
    lea rdi,[rel a1dc_exit_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    rep movsq
    lea rdi,[rel a1dc_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,256/8
    cld
    rep movsq
    call a1dc_guard
    test eax,eax
    jnz .bad
    xor ebx,ebx
    lea r12,[rel a1dc_fields]
    lea r13,[rel a1dc_vmcs]
.capture:
    movzx edi,word [r12+rbx*2]
    call a1dc_read
    jc .bad
    mov [r13+rbx*8],rax
    inc ebx
    cmp ebx,15
    jb .capture
    cmp qword [r13],48
    jne .bad
    mov rdi,[r13+8]
    call a1_dell_bar_owns
    cmp eax,1
    jne .bad
    ; These are actual VMREAD controls, not guest or caller policy flags.
    ; NMI-exit1/virtualNMI0 and MBEC0 bound undefined qualification bits12/6.
    mov eax,[r13+104]
    and eax,0x69
    cmp eax,0x49
    jne .bad
    mov eax,[r13+112]
    and eax,0x400002
    cmp eax,2
    jne .bad
    mov rax,[r13+16]
    and rax,~0x1e40                 ; local copy only, keep raw VMCS qualification
    cmp rax,0x181
    je .direction
    cmp rax,0x182
    jne .bad
.direction:
    test qword [r13+32],1<<8
    jnz .bad
    mov eax,[r13+40]
    and eax,(1<<16)|(1<<14)|(1<<13)|(1<<7)
    cmp eax,(1<<13)|(1<<7)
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
    lea rdi,[rel a1dc_gprs]
    lea rsi,[rel hv_linux_gpr]
    mov ecx,15
    cld
    rep movsq
    xor ebx,ebx
.fetch:
    lea rdi,[rel a1dc_plan]
    mov esi,256
    mov rdx,[r13+88]                 ; actual captured CR3, not a guest ABI
    mov rcx,[r13+24]
    add rcx,rbx
    jc .bad
    call a1_dell_fetch_byte
    cmp eax,1
    jne .bad
    lea rax,[rel a1_dell_capture_record]
    mov [rax+120+rbx],dl
    inc ebx
    cmp ebx,8
    jb .fetch
    call a1dc_guard                  ; owner + physical checks AFTER fetch
    test eax,eax
    jnz .bad
    ; VMCS and saved GPR sources cannot change across the guarded capture.
    ; No imported callback follows these final comparisons.
    xor ebx,ebx
.same_vmcs:
    movzx edi,word [r12+rbx*2]
    call a1dc_read
    jc .bad
    cmp rax,[r13+rbx*8]
    jne .bad
    inc ebx
    cmp ebx,15
    jb .same_vmcs
    lea rdi,[rel a1dc_gprs]
    lea rsi,[rel hv_linux_gpr]
    mov ecx,15
    cld
    repe cmpsq
    jne .bad
    lea r14,[rel a1_dell_capture_record]
    mov dword [r14],'A1TW'
    mov dword [r14+4],(384<<16)|2
    mov dword [r14+12],48
    lea rsi,[rel a1dc_plan+8]
    lea rdi,[r14+16]
    mov ecx,4
    rep movsq
    ; The first five natural-width VMCS values map directly to GPA..RFLAGS.
    lea rsi,[r13+8]
    lea rdi,[r14+48]
    mov ecx,5
    rep movsq
    mov eax,[r13+40]
    mov [r14+80],eax
    mov eax,[r13+48]
    and eax,3
    mov [r14+84],eax
    lea rsi,[r13+56]
    lea rdi,[r14+88]
    mov ecx,3
    rep movsq
    mov eax,[r13+80]
    mov [r14+112],eax
    mov dword [r14+116],8
    mov eax,[r13+104]
    mov [r14+288],eax
    mov eax,[r13+112]
    mov [r14+292],eax
    xor ebx,ebx
    lea r12,[rel a1dc_gpr_order]
    lea r15,[rel a1dc_gprs]
.gpr:
    movzx eax,byte [r12+rbx]
    cmp eax,15
    je .rsp
    mov rax,[r15+rax*8]
    jmp .gpr_store
.rsp:
    mov rax,[r13+96]                 ; RSP is VMCS state, not saved GPR index4
.gpr_store:
    mov [r14+136+rbx*8],rax
    inc ebx
    cmp ebx,16
    jb .gpr
    mov dword [r14+8],1              ; publish LAST, no completion/effects
    lea rsi,[rel a1_dell_capture_record]
    lea rdi,[rel a1dc_original_record]
    mov ecx,384/8
    cld
    rep movsq
    mov dword [rel a1dc_active],1
    mov eax,1
    jmp .out
.bad:
    call a1_dell_capture_close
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

; Post-decode custody, no arguments. Only valid consumption and the 24-byte
; decoder output may differ from the genuine capture. The executor still
; validates output policy itself; this check grants no completion by itself.
a1_dell_capture_check:
    push rbx
    push r12
    push r13
    cmp dword [rel a1dc_active],1
    jne .bad
    call a1dc_guard
    test eax,eax
    jnz .bad
    lea rdi,[rel a1_dell_capture_record]
    lea rsi,[rel a1dc_original_record]
    mov rax,[rdi]
    cmp rax,[rsi]
    jne .bad
    cmp dword [rdi+8],1
    ja .bad
    mov eax,[rdi+12]
    cmp eax,[rsi+12]
    jne .bad
    add rdi,16
    add rsi,16
    mov ecx,(264-16)/8
    cld
    repe cmpsq
    jne .bad
    add rdi,24
    add rsi,24
    mov ecx,(384-288)/8
    repe cmpsq
    jne .bad
    lea r12,[rel a1dc_fields]
    lea r13,[rel a1dc_vmcs]
    xor ebx,ebx
.vmcs:
    movzx edi,word [r12+rbx*2]
    call a1dc_read
    jc .bad
    cmp rax,[r13+rbx*8]
    jne .bad
    inc ebx
    cmp ebx,15
    jb .vmcs
    lea rdi,[rel a1dc_gprs]
    lea rsi,[rel hv_linux_gpr]
    mov ecx,15
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    jmp .out
.bad:
    call a1_dell_capture_close
    mov eax,2
.out:
    pop r13
    pop r12
    pop rbx
    ret

a1_dell_capture_close:
    sub rsp,8
    mov dword [rel a1dc_active],0
    mov dword [rel a1_dell_capture_record+8],0
    call nd_dell_owner_close_exit
    xor eax,eax
    add rsp,8
    ret

a1dc_guard:
    sub rsp,8
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    cmp dword [rel nd_dell_prepare_state],1
    jne .no
    cmp dword [rel a1_dell_bar_state],1
    jne .no
    call a1dc_exit_same
    test eax,eax
    jnz .no
    call nd_dell_owner_check_exit
    test eax,eax
    jnz .no
    call a1dc_exit_same
    test eax,eax
    jnz .no
    lea rdi,[rel a1dc_plan]
    mov esi,256
    lea rdx,[rel nd_dell_exit_window]
    call a1_intel_check_window
    test eax,eax
    jnz .no
    lea rdi,[rel a1dc_plan]
    mov esi,256
    lea rdx,[rel nd_dell_exit_window]
    call a1_dell_irq_check_window
    test eax,eax
    jnz .no
    call nd_dell_owner_check_exit
    test eax,eax
    jnz .no
    call a1dc_exit_same
    test eax,eax
    jnz .no
    lea rdi,[rel a1dc_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,256/8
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

; A current valid owner window is not a replacement for this capture's
; original native EPT ordinal and complete frozen operation window.
a1dc_exit_same:
    mov eax,[rel hv_linux_exits]
    cmp eax,[rel a1dc_exit_ordinal]
    jne .no
    lea rdi,[rel a1dc_exit_window]
    lea rsi,[rel nd_dell_exit_window]
    mov ecx,3
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; Checked native instruction, not the generic accessor which returns a zero
; value on failure. VMfailInvalid CF or VMfailValid ZF both refuse.
a1dc_read:
    vmread rax,rdi
    jna .no
    clc
    ret
.no:
    stc
    ret

a1dc_fields:
    dw 0x4402,0x2400,0x6400,0x681e,0x6820,0x4816,0x0802
    dw 0x2806,0x6800,0x6804,0x4408,0x6802,0x681c,0x4000,0x401e
a1dc_gpr_order:
    db 0,2,3,1,15,6,4,5,7,8,9,10,11,12,13,14

%include "core/abi/wdata.inc"
%macro WDATA_dell_capture 0
alignb 16
a1_dell_capture_record: resb 384
a1dc_plan: resb 256
a1dc_vmcs: resq 15
a1dc_gprs: resq 15
a1dc_original_record: resb 384
a1dc_active: resd 1
a1dc_exit_ordinal: resd 1
alignb 8
a1dc_exit_window: resb 24
%endmacro
WDATA_BSS_DEFER WDATA_dell_capture
