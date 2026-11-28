;; MODULE hv/a1_i219_trap
;; LAYER 5
;; EXPORTS a1_i219_trap_decode, a1_i219_trap_decode_virtual, a1_i219_trap_decode_virtual_full, a1_i219_trap_decode_data_heads
;; IMPORTS
;; CAPS
;; OWNER saga:hv
;; CONTEXT: bsp_only
; Native-only PREPARATION, not a physical access or authorization receipt.
; RDI original A1VI/256 plan, RSI exact size, RDX private A1TW/384 captured
; exit, RCX admitted guest BAR base (32-bit, 16KiB aligned). EAX1 decoded MAC
; data candidate /2 terminal. Every recognized record is consumed once.
; No caller callback, allocation, MMIO/config/EPT write or guest completion.
; The future native controller owes the original owner/held DMA/IRQ joins,
; actual VMX exit capture, own-RAM instruction fetch and per-register policy.
; This classifier cannot be used to grant a physical page or physical reset.
;
; A1TW offsets: magic/version/bytes0, one-shot valid8, reason12, original
; START16/gen24/attempt32/nonce40, hardware GPA48/qualification56, RIP64,
; RFLAGS72, CS_AR80/CPL84, EFER88/CR096/CR4104, vectoring112, copied byte
; count116, instruction16@120 (zero beyond count), architectural-order
; GPRs16q@136 (RSP index4 captured from VMCS), output24@264,
; original VMCS pin controls32@288/secondary controls32@292, zero88@296.
; A1TW version2 requires these controls; v1 cannot authorize an access.
; Output {offset32,direction32 (1read/2write),reg32,length32,value64}.
; Dword MOV89/8B with optional REX(noW), memory ModRM/SIB/disp8/disp32;
; no RIP-relative or legacy prefixes. Bound8 bytes; no advisory exit length.
; The native capture must copy these bytes through the ORIGINAL owner RAM
; join, not through guest-provided pointers. A1TW is never a guest ABI.

a1_i219_trap_decode:
    xor eax,eax
    jmp a1t_decode_enter

; Separate native entry for virtual CTRL/STATUS/MDIC only. Decoding grants
; no physical permission; the executor must call the private virtual model.
; The original physical-data classifier above retains its exact old policy.
a1_i219_trap_decode_virtual:
    mov eax,1
    jmp a1t_decode_enter

; Separate full virtual-register entry. R8 is the ORIGINAL native measured
; BAR byte extent, not a guest BAR/probe value. The caller must freeze and
; recheck that custody with the original owner before guest completion.
; Only private emulation may consume this candidate; no physical access.
a1_i219_trap_decode_virtual_full:
    mov eax,2
    jmp a1t_decode_enter

; Measured native BAR, narrow data policy plus head-write candidates only.
; The native executor MUST apply pristine zero-head policy; decode supplies
; no physical authority. Original entries retain their existing policies.
a1_i219_trap_decode_data_heads:
    mov eax,3
a1t_decode_enter:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,8
    mov [rsp],eax                  ; private native entry mode, never record input
    mov r12,rdx
    test r12,r12
    jz .early_bad
    test r12,7
    jnz .early_bad
    ; Output never survives even a failed or replayed attempt. Preserve a
    ; dirty-output flag so it cannot be laundered into a fresh record.
    mov r10,[r12+264]
    or r10,[r12+272]
    or r10,[r12+280]
    xor eax,eax
    mov [r12+264],rax
    mov [r12+272],rax
    mov [r12+280],rax
    mov ebx,[r12+8]
    mov dword [r12+8],0
    cmp ebx,1
    jne .bad
    test r10,r10
    jnz .bad
    cmp dword [r12],0x57543141       ; A1TW
    jne .bad
    cmp dword [r12+4],0x01800002
    jne .bad
    cmp dword [r12+12],48            ; actual Intel EPT violation
    jne .bad
    test rdi,rdi
    jz .bad
    test rdi,7
    jnz .bad
    cmp rsi,256
    jne .bad
    cmp dword [rdi],0x49563141       ; A1VI
    jne .bad
    cmp dword [rdi+4],0x01000001
    jne .bad
    cmp dword [rdi+40],0xfe
    jne .bad
    cmp dword [rdi+44],1
    jne .bad
    mov rax,[rdi+8]
    test rax,rax
    jz .bad
    cmp rax,[r12+16]
    jne .bad
    mov rax,[rdi+16]
    test rax,rax
    jz .bad
    cmp rax,[r12+24]
    jne .bad
    mov rax,[rdi+24]
    test rax,rax
    jz .bad
    cmp rax,[r12+32]
    jne .bad
    mov rax,[rdi+32]
    test rax,rax
    jz .bad
    cmp rax,[r12+40]
    jne .bad
    mov eax,120
.plan_zero:
    cmp byte [rdi+rax],0
    jne .bad
    inc eax
    cmp eax,256
    jb .plan_zero
    test rcx,rcx
    jz .bad
    mov rax,rcx
    shr rax,32
    jnz .bad
    test ecx,0x3fff
    jnz .bad
    cmp rcx,0xffffc000
    ja .bad
    mov r15,[r12+48]
    sub r15,rcx                     ; hardware GPA, never decoded address
    cmp dword [rsp],2
    jae .measured_extent
    cmp r15,0x3ffc
    ja .bad
    jmp .bounded
.measured_extent:
    cmp r8,0x4000
    jb .bad
    cmp r8,0x200000
    ja .bad
    lea rax,[r8-1]
    test r8,rax                     ; power-of-two measured BAR
    jnz .bad
    test rcx,rax                    ; entire BAR aligned, not just low 16KiB
    jnz .bad
    lea r9,[rcx+r8]
    mov rax,0x100000000
    cmp r9,rax                     ; exclusive end may equal 4GiB
    ja .bad
    lea rax,[r8-4]
    cmp r15,rax                    ; complete dword in full-width GPA range
    ja .bad
.bounded:
    test r15d,3
    jnz .bad
    ; Native capture must retain these actual VMREADs with the raw exit.
    ; NMI-exit1/virtualNMI0 makes qualification bit12 undefined, not an
    ; unhandled virtual-NMI obligation. MBEC0 likewise makes bit6 undefined.
    ; Never infer these controls from the qualification or guest input.
    mov eax,[r12+288]
    and eax,0x69                    ; IRQ/NMI/timer required, virtual NMIs off
    cmp eax,0x49
    jne .bad
    mov eax,[r12+292]
    and eax,0x400002                ; EPT required, mode-based execute off
    cmp eax,2
    jne .bad
    mov rbx,[r12+56]                ; preserve raw record, mask local only
    and rbx,~0x1e40                 ; metadata9..11, undefined6/12 in this policy
    cmp rbx,0x181                   ; read, linear valid, final translation
    je .direction_ok
    cmp rbx,0x182                   ; write only; never read+write/fetch
    jne .bad
.direction_ok:
    and ebx,3
    test dword [r12+72],1<<8         ; TF owes a debug exception, cannot skip
    jnz .bad
    mov eax,[r12+80]
    and eax,(1<<16)|(1<<14)|(1<<13)|(1<<7)
    cmp eax,(1<<13)|(1<<7)
    jne .bad
    cmp dword [r12+84],0
    jne .bad
    test dword [r12+88],1<<10
    jz .bad
    mov eax,[r12+96]
    and eax,0x80000001
    cmp eax,0x80000001
    jne .bad
    mov eax,[r12+104]
    and eax,(1<<5)|(1<<12)
    cmp eax,1<<5
    jne .bad
    test dword [r12+112],0x80000000
    jnz .bad
    mov r14d,[r12+116]
    cmp r14d,2
    jb .bad
    cmp r14d,16
    ja .bad
    mov rax,[r12+64]
    mov rdx,rax
    shl rdx,16
    sar rdx,16
    cmp rax,rdx
    jne .bad
    mov edx,r14d
    dec edx
    add rax,rdx
    jc .bad
    mov rdx,rax
    shl rdx,16
    sar rdx,16
    cmp rax,rdx
    jne .bad
    ; No hidden instruction tail or output padding.
    mov eax,r14d
.tail_zero:
    cmp eax,16
    jae .padding
    cmp byte [r12+rax+120],0
    jne .bad
    inc eax
    jmp .tail_zero
.padding:
    mov eax,296
.padding_zero:
    cmp byte [r12+rax],0
    jne .bad
    inc eax
    cmp eax,384
    jb .padding_zero
    ; R13 byte index, EBP REX, R14 available count. No unbounded fetch.
    xor r13d,r13d
    xor ebp,ebp
    call a1t_fetch
    mov edx,eax
    and edx,0xf0
    cmp edx,0x40
    jne .opcode
    test eax,8
    jnz .bad
    mov ebp,eax
    call a1t_fetch
.opcode:
    cmp eax,0x8b
    je .load
    cmp eax,0x89
    jne .bad
    cmp ebx,2
    jne .bad
    jmp .modrm
.load:
    cmp ebx,1
    jne .bad
.modrm:
    call a1t_fetch
    cmp eax,-1
    je .bad
    mov r11d,eax
    mov edi,eax
    shr edi,3
    and edi,7
    mov edx,ebp
    and edx,4
    lea edi,[rdi+rdx*2]             ; architectural register incl RSP=4
    mov esi,eax
    shr esi,6
    cmp esi,3
    je .bad
    and eax,7
    xor r8d,r8d
    cmp esi,1
    jne .disp32
    mov r8d,1
.disp32:
    cmp esi,2
    jne .rm
    mov r8d,4
.rm:
    cmp eax,4
    je .sib
    test esi,esi
    jnz .disp
    cmp eax,5
    je .bad                         ; RIP-relative is unsupported
    jmp .disp
.sib:
    call a1t_fetch
    cmp eax,-1
    je .bad
    and eax,7
    cmp eax,5
    jne .disp
    test esi,esi
    jnz .disp
    mov r8d,4
.disp:
    test r8d,r8d
    jz .policy
    call a1t_fetch
    cmp eax,-1
    je .bad
    dec r8d
    jmp .disp
.policy:
    cmp dword [rsp],2
    je .full_virtual_policy
    cmp dword [rsp],1
    je .virtual_policy
    ; This is a deliberately narrow DATA classifier, never PHY/reset policy.
    ; Fact provenance: kept register offsets and cleanroom spec section5.
    ; Reads: CTRL, STATUS, RX/TX ring base/len/head/tail/control.
    ; Writes: RX/TX ring base/len/tail/control, RCTL/TCTL/TIPG only. A future
    ; executor still owes held RAM translation and IRQ checks for EACH access.
    ; Unknown registers, ALL CTRL writes, MDIC/Kumeran/ME/ULP and SWFLAG deny.
    cmp r15d,0
    je .read_only
    cmp r15d,8
    je .read_only
    cmp r15d,0x2810
    je .head_policy
    cmp r15d,0x3810
    je .head_policy
    cmp r15d,0x100
    je .candidate
    cmp r15d,0x400
    je .candidate
    cmp r15d,0x410
    je .candidate
    cmp r15d,0x2800
    je .candidate
    cmp r15d,0x2804
    je .candidate
    cmp r15d,0x2808
    je .candidate
    cmp r15d,0x2818
    je .candidate
    cmp r15d,0x2828
    je .candidate
    cmp r15d,0x3800
    je .candidate
    cmp r15d,0x3804
    je .candidate
    cmp r15d,0x3808
    je .candidate
    cmp r15d,0x3818
    je .candidate
    cmp r15d,0x3828
    je .candidate
    cmp r15d,0x3928
    jne .bad
    jmp .candidate
.head_policy:
    cmp dword [rsp],3
    je .candidate
    jmp .read_only
.full_virtual_policy:
    cmp r15d,0x18                   ; CTRL_EXT: private model only
    je .candidate
    cmp r15d,0xc0                   ; ICR
    je .candidate
    cmp r15d,0xc8                   ; ICS
    je .candidate
    cmp r15d,0xd0                   ; IMS
    je .candidate
    cmp r15d,0xd8                   ; IMC
    je .candidate
    cmp r15d,0x5400                 ; RAL0
    je .candidate
    cmp r15d,0x5404                 ; RAH0
    je .candidate
.virtual_policy:
    cmp r15d,0
    je .candidate
    cmp r15d,0x20
    je .candidate
    cmp r15d,8
    jne .bad
.read_only:
    cmp ebx,1
    jne .bad
.candidate:
    mov [r12+264],r15d
    mov [r12+268],ebx
    mov [r12+272],edi
    mov [r12+276],r13d
    cmp ebx,2
    jne .success
    mov eax,[r12+rdi*8+136]          ; source low dword, never sign extended
    mov [r12+280],rax
.success:
    mov eax,1
    jmp .out
.bad:
    mov eax,2
    jmp .out
.early_bad:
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

; Private bounded byte fetch. Does not clobber ModRM/register/displacement
; bookkeeping, never reads a byte beyond the original copied count.
a1t_fetch:
    cmp r13d,8
    jae .bad
    cmp r13d,r14d
    jae .bad
    movzx eax,byte [r12+r13+120]
    inc r13d
    ret
.bad:
    mov eax,-1
    ret
