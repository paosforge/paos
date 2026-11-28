;; MODULE hv/a1_i219_pic
;; LAYER 5
;; EXPORTS a1_i219_pic_init, a1_i219_pic_access, a1_i219_pic_request, a1_i219_pic_can, a1_i219_pic_commit, a1_i219_pic_abort, a1_i219_pic_state
;; IMPORTS
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Inert private fixed-priority 8259 policy. No VMCS, physical PIC or injection.
; Every entry takes the same original A1VI256 in RDI, under serialized IF0.
; init(RSI256)->0/2. access(ESIport,EDX1read/2write,ECXbyte)->1/2,EDXvalue.
; request(ESIline0..7,EDXlevel0/1)->0/2. IRQ6 producers must be ORed by native
; caller before this request: one shared line cannot acknowledge another user.
; can(ESIline)->0blocked/1eligible/2terminal,EDXvector. No state consumption.
; commit(ESIline,EDXexpected-vector)->0/2 consumes IRR and sets ISR ONCE.
; Native checked VM-entry, source/time/custody joins and EOI PIO remain owed.

%macro A1PIC_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov r12,rdi
    mov r13d,esi
    mov r14d,edx
    mov r15d,ecx
%endmacro
%macro A1PIC_LEAVE 0
    add rsp,8
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_i219_pic_init:
    A1PIC_ENTER
    cmp dword [rel a1_i219_pic_state],0
    jne .bad
    cmp r13d,256
    jne .bad
    call a1pic_pointer
    test eax,eax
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
    mov rax,[r12+88]
    or rax,[r12+96]
    or rax,[r12+104]
    or rax,[r12+112]
    jz .bad
    mov ecx,120
.zero:
    cmp qword [r12+rcx],0
    jne .bad
    add ecx,8
    cmp ecx,256
    jb .zero
    lea rdi,[rel a1pic_plan]
    mov rsi,r12
    mov ecx,32
    cld
    rep movsq
    mov dword [rel a1pic_mask],0xff
    mov dword [rel a1pic_slave_mask],0xff
    mov dword [rel a1_i219_pic_state],1
    xor eax,eax
    jmp .out
.bad:
    call a1_i219_pic_abort
.out:
    A1PIC_LEAVE

a1_i219_pic_request:
    A1PIC_ENTER
    call a1pic_owner
    test eax,eax
    jnz .bad
    cmp r13d,7
    ja .bad
    cmp r14d,1
    ja .bad
    mov eax,[rel a1pic_inputs]
    test r14d,r14d
    jz .low
    bts dword [rel a1pic_inputs],r13d
    cmp dword [rel a1pic_ready],1
    jne .ok                         ; ICW sequence is not an IRQ delivery mode
    cmp dword [rel a1pic_phase],0
    jne .ok
    bt dword [rel a1pic_elcr],r13d
    jc .assert
    bt eax,r13d
    jc .ok                          ; no repeated edge while input stays high
.assert:
    bts dword [rel a1pic_irr],r13d
    jmp .ok
.low:
    btr dword [rel a1pic_inputs],r13d
    bt dword [rel a1pic_elcr],r13d
    jnc .ok
    btr dword [rel a1pic_irr],r13d    ; level deassertion does not clear ISR
.ok:
    xor eax,eax
    jmp .out
.bad:
    call a1_i219_pic_abort
.out:
    A1PIC_LEAVE

a1_i219_pic_can:
    A1PIC_ENTER
    call a1pic_eligible
    cmp eax,2
    jne .out
    call a1_i219_pic_abort
.out:
    A1PIC_LEAVE

a1_i219_pic_commit:
    A1PIC_ENTER
    call a1pic_eligible
    cmp eax,1
    jne .bad
    cmp edx,r14d
    jne .bad
    btr dword [rel a1pic_irr],r13d
    bts dword [rel a1pic_isr],r13d
    xor eax,eax
    jmp .out
.bad:
    call a1_i219_pic_abort
.out:
    A1PIC_LEAVE

a1pic_eligible:
    sub rsp,8
    call a1pic_owner
    test eax,eax
    jnz .bad
    cmp r13d,7
    ja .bad
    cmp dword [rel a1pic_ready],1
    jne .blocked
    cmp dword [rel a1pic_phase],0
    jne .blocked
    bt dword [rel a1pic_mask],r13d
    jc .blocked
    mov eax,[rel a1pic_mask]
    not eax
    and eax,[rel a1pic_irr]
    test eax,eax
    jz .blocked
    bsf eax,eax
    cmp eax,r13d
    jne .blocked                    ; highest pending unmasked line goes first
    mov eax,[rel a1pic_isr]
    test eax,eax
    jz .yes
    bsf eax,eax
    cmp r13d,eax
    jae .blocked                    ; nested higher priority only
.yes:
    mov edx,[rel a1pic_base]
    add edx,r13d
    mov eax,1
    jmp .out
.blocked:
    xor eax,eax
    xor edx,edx
    jmp .out
.bad:
    mov eax,2
    xor edx,edx
.out:
    add rsp,8
    ret

a1_i219_pic_access:
    A1PIC_ENTER
    call a1pic_owner
    test eax,eax
    jnz .bad
    cmp r14d,1
    je .read
    cmp r14d,2
    jne .bad
    cmp r15d,255
    ja .bad
    cmp r13d,0x20
    je .master_cmd
    cmp r13d,0x21
    je .master_data
    cmp r13d,0xa0
    je .slave_cmd
    cmp r13d,0xa1
    je .slave_data
    cmp r13d,0x4d0
    je .elcr
    cmp r13d,0x4d1
    jne .bad
    test r15d,r15d
    jnz .bad                        ; no slave sources in this closed profile
    jmp .written
.elcr:
    test r15d,~0xf8
    jnz .bad                        ; IRQ0/1/2 are fixed edge inputs
    mov [rel a1pic_elcr],r15d
    mov eax,[rel a1pic_inputs]
    and eax,r15d
    or [rel a1pic_irr],eax
    jmp .written
.master_cmd:
    lea rbp,[rel a1pic_phase]
    lea rbx,[rel a1pic_read_isr]
    xor r11d,r11d
    jmp .command
.slave_cmd:
    lea rbp,[rel a1pic_slave_phase]
    lea rbx,[rel a1pic_slave_read_isr]
    mov r11d,1
.command:
    cmp r15d,0x11
    jne .ocw
    mov dword [rbp],1
    mov dword [rbx],0
    test r11d,r11d
    jz .master_init
    mov dword [rel a1pic_slave_mask],0
    jmp .written                    ; slave ICW1 never acknowledges the master
.master_init:
    mov dword [rel a1pic_ready],0
    mov dword [rel a1pic_mask],0
    mov dword [rel a1pic_irr],0
    mov dword [rel a1pic_isr],0
    ; Preserve actual input levels. Existing edge inputs need a new low/high;
    ; level requests are reasserted only when the ICW sequence completes.
    jmp .written
.ocw:
    cmp dword [rbp],0
    jne .bad
    cmp r15d,0x0a
    je .read_irr
    cmp r15d,0x0b
    je .read_isr
    test r15d,r15d
    jz .written                     ; disable rotate-in-auto-EOI, already off
    cmp r15d,0x20
    je .nonspecific
    mov eax,r15d
    and eax,0xf8
    cmp eax,0x60
    jne .bad                        ; no rotation, polling or special masking
    test r11d,r11d
    jnz .written                    ; slave has no in-service sources
    mov ecx,r15d
    and ecx,7
    btr dword [rel a1pic_isr],ecx
    jmp .reassert
.nonspecific:
    test r11d,r11d
    jnz .written
    mov eax,[rel a1pic_isr]
    test eax,eax
    jz .written
    bsf ecx,eax
    btr dword [rel a1pic_isr],ecx   ; clear highest priority ISR, never any IRQ6
.reassert:
    mov eax,[rel a1pic_inputs]
    and eax,[rel a1pic_elcr]
    or [rel a1pic_irr],eax         ; still-high level is eligible after EOI only
    jmp .written
.read_irr:
    mov dword [rbx],0
    jmp .written
.read_isr:
    mov dword [rbx],1
    jmp .written
.master_data:
    lea rbp,[rel a1pic_phase]
    lea rbx,[rel a1pic_mask]
    xor r11d,r11d
    jmp .data
.slave_data:
    lea rbp,[rel a1pic_slave_phase]
    lea rbx,[rel a1pic_slave_mask]
    mov r11d,1
.data:
    mov eax,[rbp]
    test eax,eax
    jz .mask
    cmp eax,1
    je .base
    cmp eax,2
    je .cascade
    cmp eax,3
    jne .bad
    cmp r15d,1
    jne .bad                        ; 8086, explicit EOI, no AEOI or SFNM
    mov dword [rbp],0
    test r11d,r11d
    jnz .written
    mov dword [rel a1pic_ready],1
    mov eax,[rel a1pic_inputs]
    and eax,[rel a1pic_elcr]
    mov [rel a1pic_irr],eax
    jmp .written
.base:
    cmp r15d,0x20
    jb .bad
    cmp r15d,0xf0
    ja .bad
    test r15d,7
    jnz .bad
    test r11d,r11d
    jnz .next
    mov [rel a1pic_base],r15d
.next:
    inc dword [rbp]
    jmp .written
.cascade:
    mov eax,4
    test r11d,r11d
    jz .cascade_value
    mov eax,2
.cascade_value:
    cmp r15d,eax
    jne .bad
    inc dword [rbp]
    jmp .written
.mask:
    mov [rbx],r15d
.written:
    xor edx,edx
    mov eax,1
    jmp .out
.read:
    xor edx,edx
    cmp r13d,0x20
    je .master_read
    cmp r13d,0x21
    je .master_mask_read
    cmp r13d,0xa0
    je .read_done
    cmp r13d,0xa1
    je .slave_mask_read
    cmp r13d,0x4d0
    je .elcr_read
    cmp r13d,0x4d1
    jne .bad
    jmp .read_done
.master_read:
    mov edx,[rel a1pic_irr]
    cmp dword [rel a1pic_read_isr],0
    je .read_done
    mov edx,[rel a1pic_isr]
    jmp .read_done
.master_mask_read:
    mov edx,[rel a1pic_mask]
    jmp .read_done
.slave_mask_read:
    mov edx,[rel a1pic_slave_mask]
    jmp .read_done
.elcr_read:
    mov edx,[rel a1pic_elcr]
.read_done:
    mov eax,1
    jmp .out
.bad:
    call a1_i219_pic_abort
    xor edx,edx
.out:
    A1PIC_LEAVE

a1pic_owner:
    sub rsp,8
    call a1pic_pointer
    test eax,eax
    jnz .bad
    cmp dword [rel a1_i219_pic_state],1
    jne .bad
    mov rdi,r12
    lea rsi,[rel a1pic_plan]
    mov ecx,32
    cld
    repe cmpsq
    jne .bad
    xor eax,eax
    jmp .out
.bad:
    mov eax,2
.out:
    add rsp,8
    ret
a1pic_pointer:
    pushfq
    pop rax
    test eax,1<<9
    jnz .bad
    test r12,r12
    jz .bad
    mov rax,r12
    add rax,255
    jc .bad
    mov rcx,rax
    shl rcx,16
    sar rcx,16
    cmp rcx,rax
    jne .bad
    mov rax,r12
    shl rax,16
    sar rax,16
    cmp rax,r12
    jne .bad
    xor eax,eax
    ret
.bad:
    mov eax,2
    ret
a1_i219_pic_abort:
    mov dword [rel a1_i219_pic_state],3
    mov dword [rel a1pic_irr],0
    mov dword [rel a1pic_isr],0
    mov dword [rel a1pic_inputs],0
    mov dword [rel a1pic_mask],0xff
    mov eax,2
    ret

%include "core/abi/wdata.inc"
%macro WDATA_i219_pic 0
alignb 16
a1pic_plan: resb 256
a1_i219_pic_state: resd 1
a1pic_mask: resd 1
a1pic_slave_mask: resd 1
a1pic_irr: resd 1
a1pic_isr: resd 1
a1pic_inputs: resd 1
a1pic_elcr: resd 1
a1pic_base: resd 1
a1pic_ready: resd 1
a1pic_phase: resd 1
a1pic_slave_phase: resd 1
a1pic_read_isr: resd 1
a1pic_slave_read_isr: resd 1
%endmacro
WDATA_BSS_DEFER WDATA_i219_pic
