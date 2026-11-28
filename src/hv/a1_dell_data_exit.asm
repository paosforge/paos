;; MODULE hv/a1_dell_data_exit
;; LAYER 5
;; EXPORTS a1_dell_data_init, a1_dell_data_exit, a1_dell_data_abort, a1_dell_data_exit_state
;; IMPORTS hv/a1_dell_virtual_exit, hv/a1_dell_capture, hv/a1_dell_completion, hv/a1_dell_io_guard, hv/a1_dell_facts, hv/a1_i219_data, hv/a1_i219_virtual, hv/a1_i219_identity, hv/driver_domain_dell_prepare, bus/hal
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Unwired no-argument MAC data executor. init parked0success/2terminal;
; exit1serviced/2terminal. No dispatch, launch/resume, BME/IRQ/EPT permission,
; lifecycle reset, allocation or retirement right. State0unused,4busy,1ready,
; 3terminal. All actual source/Intel/IRQ/config/BAR guards remain mandatory.
; A physical write may occur before later failure; never retry or roll back.

%macro A1DD_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
%endmacro
%macro A1DD_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_data_init:
    A1DD_ENTER
    cmp dword [rel a1_dell_data_exit_state],0
    jne .bad
    mov dword [rel a1_dell_data_exit_state],4
    mov dword [rel a1dd_kind],0
    call a1dd_if0
    test eax,eax
    jnz .bad
    cmp dword [rel a1_dell_virtual_exit_state],1
    jne .bad
    call a1_dell_io_guard_parked
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dd_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    rep movsq
    lea rdi,[rel a1dd_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    rep movsq
    lea rdi,[rel a1dd_reset]
    lea rsi,[rel nd_dell_prepare_reset_in]
    mov ecx,256/8
    rep movsq
    mov rax,[rel a1_dell_bar_base]
    mov [rel a1dd_region],rax
    mov rax,[rel a1_dell_bar_bytes]
    mov [rel a1dd_region+8],rax
    call a1dd_reset_witness
    test eax,eax
    jnz .bad
    xor r13d,r13d
.disabled:
    lea rdx,[rel a1dd_disabled_offsets]
    mov edi,[rdx+r13*4]
    call a1dd_read
    jc .bad
    mov edx,2
    cmp r13d,2
    jb .mask
    mov edx,1<<25
.mask:
    test eax,edx
    jnz .bad
    inc r13d
    cmp r13d,5
    jb .disabled
    ; Actual heads after the real inbound reset, not a virtual CTRL reset.
    mov edi,0x2810
    call a1dd_read
    jc .bad
    test eax,eax
    jnz .bad
    mov edi,0x3810
    call a1dd_read
    jc .bad
    test eax,eax
    jnz .bad
    mov edi,0x5400
    call a1dd_read
    jc .bad
    mov r14d,eax
    mov edi,0x5404
    call a1dd_read
    jc .bad
    mov ecx,eax
    mov edx,r14d
    lea rdi,[rel a1dd_plan]
    mov esi,256
    call a1_i219_identity_init
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dd_plan]
    mov esi,256
    call a1_i219_data_init
    test eax,eax
    jnz .bad
    call a1dd_check
    test eax,eax
    jnz .bad
    mov dword [rel a1_dell_data_exit_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1dd_terminal
.out:
    A1DD_LEAVE

a1_dell_data_exit:
    A1DD_ENTER
    cmp dword [rel a1_dell_data_exit_state],1
    jne .bad
    mov dword [rel a1_dell_data_exit_state],4
    mov dword [rel a1dd_kind],1
    call a1dd_if0
    test eax,eax
    jnz .bad
    call a1dd_same
    test eax,eax
    jnz .bad
    call a1_dell_capture
    cmp eax,1
    jne .bad
    call a1_dell_completion_decode_data_heads
    cmp eax,1
    jne .bad
    lea rdi,[rel a1dd_record]
    lea rsi,[rel a1_dell_capture_record]
    mov ecx,384/8
    cld
    rep movsq
    call a1dd_check
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dd_plan]
    mov esi,[rel a1dd_record+264]
    mov edx,[rel a1dd_record+268]
    mov ecx,[rel a1dd_record+280]
    call a1_i219_data_access_heads
    cmp eax,1
    jne .bad
    mov r13d,edx                    ; native read routing, never guest claim
    mov r14d,ecx                    ; private shadow or bounded head count
    call a1dd_check
    test eax,eax
    jnz .bad
    cmp dword [rel a1dd_record+268],2
    je .write
    cmp r13d,1
    je .shadow
    test r13d,r13d
    jnz .bad
    mov edi,[rel a1dd_record+264]
    call a1dd_read
    jc .bad
    cmp eax,r14d
    jae .bad
    mov ebx,eax
    jmp .complete
.shadow:
    mov ebx,r14d
    jmp .complete
.write:
    cmp r13d,1                     ; only pristine RDH=0 is private here
    je .shadow
    test r13d,r13d
    jnz .bad
    lea rdi,[rel a1dd_plan]
    call a1_i219_identity_mark_data
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dd_plan]
    call a1_i219_virtual_mark_data
    test eax,eax
    jnz .bad
    call a1dd_check
    test eax,eax
    jnz .bad
    call a1dd_tx_link
    test eax,eax
    jnz .bad
    call a1dd_check
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dd_region]
    mov esi,[rel a1dd_record+264]
    mov edx,[rel a1dd_record+280]
    call hal_mmio_write32
    jc .bad
    call a1dd_check
    test eax,eax
    jnz .bad
    mov edi,[rel a1dd_record+264]
    call a1dd_read
    jc .bad
    cmp eax,[rel a1dd_record+280]
    jne .bad
    xor ebx,ebx
.complete:
    call a1dd_check
    test eax,eax
    jnz .bad
    mov edi,ebx
    call a1_dell_completion_apply
    cmp eax,1
    jne .bad
    mov dword [rel a1_dell_data_exit_state],1
    mov eax,1
    jmp .out
.bad:
    call a1dd_terminal
.out:
    A1DD_LEAVE

; Current independent MAC/MII facts before TCTL or TXDCTL activation, or a
; tail publication while the physical transmitter is enabled. No guest MDIO.
a1dd_tx_link:
    sub rsp,8
    cmp dword [rel a1dd_record+264],0x400
    jne .tail
    test dword [rel a1dd_record+280],2
    jnz .facts
    jmp .ok
.tail:
    cmp dword [rel a1dd_record+264],0x3828
    jne .publication
    test dword [rel a1dd_record+280],1<<25
    jnz .facts
    jmp .ok
.publication:
    cmp dword [rel a1dd_record+264],0x3818
    jne .ok
    mov edi,0x400
    call a1dd_read
    jc .bad
    test eax,2
    jz .ok
.facts:
    call a1dd_check
    test eax,eax
    jnz .bad
    call a1_dell_facts_access
    test eax,eax
    jnz .bad
    call a1dd_check
    test eax,eax
    jnz .bad
    cmp dword [rel a1_dell_facts_access_record+60],1
    jne .bad
    test dword [rel a1_dell_facts_access_record+48],2
    jz .bad
    test word [rel a1_dell_facts_access_record+66],4
    jz .bad
.ok:
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

; EDI offset, EAX value/CF failure; guard both sides of every HAL read.
a1dd_read:
    push rbx
    sub rsp,16
    mov [rsp],edi
    call a1dd_check
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dd_region]
    mov esi,[rsp]
    call hal_mmio_read32
    jc .bad
    cmp eax,-1
    je .bad
    mov ebx,eax
    call a1dd_check
    test eax,eax
    jnz .bad
    mov eax,ebx
    clc
    jmp .out
.bad:
    mov eax,2
    stc
.out:
    lea rsp,[rsp+16]                 ; preserve CF
    pop rbx
    ret

a1dd_check:
    sub rsp,8
    call a1dd_if0
    test eax,eax
    jnz .bad
    cmp dword [rel a1dd_kind],0
    jne .live
    call a1_dell_io_guard_parked
    jmp .guarded
.live:
    call a1_dell_io_guard_exit
.guarded:
    test eax,eax
    jnz .bad
    call a1dd_same
    test eax,eax
    jnz .bad
    cmp dword [rel a1dd_kind],0
    je .ok
    call a1_dell_capture_check
    test eax,eax
    jnz .bad
    lea rdi,[rel a1dd_record]
    lea rsi,[rel a1_dell_capture_record]
    mov ecx,384/8
    cld
    repe cmpsq
    jne .bad
.ok:
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret

a1dd_same:
    cmp dword [rel a1_dell_data_exit_state],4
    jne .bad
    cmp dword [rel a1_dell_virtual_exit_state],1
    jne .bad
    mov rax,[rel a1_dell_bar_base]
    cmp rax,[rel a1dd_region]
    jne .bad
    mov rax,[rel a1_dell_bar_bytes]
    cmp rax,[rel a1dd_region+8]
    jne .bad
    lea rdi,[rel a1dd_plan]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,2312/8
    cld
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dd_plan]
    lea rsi,[rel nd_dell_prepare_binding]
    mov ecx,2312/8
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dd_config]
    lea rsi,[rel nd_dell_prepare_config]
    mov ecx,608/8
    repe cmpsq
    jne .bad
    lea rdi,[rel a1dd_reset]
    lea rsi,[rel nd_dell_prepare_reset_in]
    mov ecx,256/8
    repe cmpsq
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1dd_if0:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

a1_dell_data_abort:
a1dd_terminal:
    sub rsp,8
    mov dword [rel a1_dell_data_exit_state],3
    call a1_i219_data_abort
    call a1_i219_identity_abort
    call a1_dell_virtual_abort
    mov eax,2
    add rsp,8
    ret

a1dd_disabled_offsets: dd 0x100,0x400,0x2828,0x3828,0x3928

; The actual preparation leaf already verifies the complete hardware witness.
; Recheck its original raw identity/phase and essential reset observations
; before any station read. The full256 bytes remain frozen for all callbacks.
a1dd_reset_witness:
    lea rbx,[rel a1dd_reset]
    cmp dword [rbx],0x53523141
    jne .bad
    cmp dword [rbx+4],0x01000002
    jne .bad
    cmp dword [rbx+8],0x20001
    jne .bad
    cmp dword [rbx+12],3
    jne .bad
    cmp dword [rbx+16],0
    jne .bad
    cmp dword [rbx+20],4
    jne .bad
    cmp dword [rbx+24],7
    jne .bad
    cmp dword [rbx+28],0
    jne .bad
    cmp dword [rbx+32],0xfe
    jne .bad
%macro A1DD_RESET_ID 2
    mov rax,[rel a1dd_plan+%2]
    cmp [rbx+%1],rax
    jne .bad
%endmacro
    A1DD_RESET_ID 40,8
    A1DD_RESET_ID 48,16
    A1DD_RESET_ID 56,32
    A1DD_RESET_ID 64,24
    cmp dword [rbx+224],0x3243414d
    jne .bad
    cmp dword [rbx+228],31
    jne .bad
    test dword [rbx+232],1<<9
    jnz .bad
    test dword [rbx+236],32
    jnz .bad
    cmp dword [rbx+192],0x10000008
    jne .bad
    test dword [rbx+196],1<<9
    jz .bad
    mov rax,[rbx+240]
    test rax,rax
    jz .bad
    mov rdx,[rbx+248]
    sub rdx,rax
    jc .bad
    mov rax,[rel a1dd_plan+72]
    test rax,rax
    jz .bad
    mov ecx,20
    mul rcx
    test rdx,rdx
    jnz .bad
    mov rdx,[rbx+248]
    sub rdx,[rbx+240]
    cmp rdx,rax
    jb .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_data_exit 0
alignb 16
a1dd_plan: resb 2312
a1dd_config: resb 608
a1dd_reset: resb 256
a1dd_record: resb 384
a1dd_region: resq 2
a1dd_kind: resd 1
a1_dell_data_exit_state: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_dell_data_exit
