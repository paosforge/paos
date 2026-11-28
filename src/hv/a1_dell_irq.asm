;; MODULE hv/a1_dell_irq
;; LAYER 5
;; EXPORTS a1_dell_irq_check_activated, a1_dell_irq_fence, a1_dell_irq_check, a1_dell_irq_check_window
;; IMPORTS bus/pci_bdf, core/time
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Serialized native Dell fence, not interrupt assignment or a pending-IRQ
; drain receipt. RDI=resident immutable A1VI/256, RSI=256; same complete plan
; as a1_intel_held. Its original owner authenticates admission/START and holds
; CPUs, RAM and producers. No guest entry, physical IRQ enable or free API.
; Return0 observed fenced,2 inert refusal,3 uncertain with custody retained.
; State0 unused,1 fenced,3 sticky uncertain. Full plan copied before callbacks.
; Only own Command (BME off/INTx disabled), MSI.Enable and MSI-X.Enable/MaskAll
; are written. No Status RW1C bits, PM/AF/bridge/PHY or sibling writes.
; Complete conventional capability chain is bounded and retained. Unknown
; capabilities contribute their immutable ID/next only, never opaque controls.

%macro A1IRQ_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,312
    mov r12,rsp
    mov qword [r12+264],0
%endmacro
%macro A1IRQ_LEAVE 0
    add rsp,312
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_dell_irq_fence:
    A1IRQ_ENTER
    cmp dword [rel a1irq_state],0
    jne .no
    call a1irq_copy
    jc .no
    call a1irq_identity
    jc .no
    call a1irq_collect
    jc .no
    ; Observe the whole captured chain again before any effect. A new
    ; capability cannot be silently treated as an absent interrupt source.
    call a1irq_observe
    jc .no
    lea rdi,[rel a1irq_plan]
    mov rsi,r12
    mov ecx,32
    cld
    rep movsq
    mov dword [rel a1irq_state],3
    mov edx,[rel a1irq_command]
    and edx,0xffff-4
    or edx,0x400
    mov [rel a1irq_command],edx
    mov esi,4
    call a1irq_write
    jc .uncertain
    call a1irq_observe
    jc .uncertain
    xor ebp,ebp
.cap:
    cmp ebp,[rel a1irq_count]
    jae .complete
    mov eax,ebp
    shl eax,4
    lea rbx,[rel a1irq_caps]
    add rbx,rax
    mov edx,[rbx+8]
    cmp dl,5
    je .msi
    cmp dl,0x11
    jne .next
    and edx,0x7fffffff
    or edx,0x40000000
    jmp .write
.msi:
    and edx,0xfffeffff
.write:
    mov [rbx+8],edx
    mov esi,[rbx]
    call a1irq_write
    jc .uncertain
    call a1irq_observe
    jc .uncertain
.next:
    inc ebp
    jmp .cap
.complete:
    mov dword [rel a1irq_state],1
    xor eax,eax
    jmp .out
.uncertain:
    mov eax,3
    jmp .out
.no:
    mov eax,2
.out:
    A1IRQ_LEAVE

; Read-only parked activation observation; retains the ORIGINAL attach
; deadline/reserve and immutable original fence. BME is checked by the held
; Intel/complete config guards, never inferred by this IRQ-only observation.
a1_dell_irq_check_activated:
    A1IRQ_ENTER
    mov qword [r12+264],2
    jmp a1irq_check_bound

a1_dell_irq_check:
    A1IRQ_ENTER
a1irq_check_bound:
    cmp dword [rel a1irq_state],1
    jne .no
    call a1irq_copy
    jc .no
    mov rdi,r12
    lea rsi,[rel a1irq_plan]
    mov ecx,32
    cld
    repe cmpsq
    jne .no
    call a1irq_observe
    jc .uncertain
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel a1irq_state],3
    mov eax,3
    jmp .out
.no:
    mov eax,2
.out:
    A1IRQ_LEAVE

; Native current/teardown observation after an original guest outlives attach.
; RDX=resident {operation_start,deadline,reserve},24 bytes, captured by its
; authenticated native owner. Copy before callbacks; <=4000ms on original
; clock, no helper renewal. Full original256 binding is retained. This check
; ignores ONLY Command.BME, owned separately by the checked DMA lifecycle;
; INTx/MSI/MSI-X still must be disabled. It never writes or claims DMA stopped.
a1_dell_irq_check_window:
    A1IRQ_ENTER
    cmp dword [rel a1irq_state],1
    jne .no
    test rdx,rdx
    jz .no
    test rdx,7
    jnz .no
    mov rax,rdx
    add rax,23
    jc .no
    shr rax,47
    jnz .no
    mov rax,[rdx]
    mov [r12+272],rax
    test rax,rax
    jz .no
    mov rax,[rdx+8]
    mov [r12+280],rax
    cmp rax,[r12+272]
    jbe .no
    mov rax,[rdx+16]
    mov [r12+288],rax
    test rax,rax
    jz .no
    mov qword [r12+264],1
    call a1irq_copy
    jc .no
    mov rdi,r12
    lea rsi,[rel a1irq_plan]
    mov ecx,32
    cld
    repe cmpsq
    jne .no
    call a1irq_observe
    jc .uncertain
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel a1irq_state],3
    mov eax,3
    jmp .out
.no:
    mov eax,2
.out:
    A1IRQ_LEAVE

; These are scalar checks on a resident owner allocation, not a guest pointer
; validator. The serialized owner supplies immutable native storage.
a1irq_copy:
    cmp rsi,256
    jne .no
    test rdi,rdi
    jz .no
    test rdi,7
    jnz .no
    mov rax,rdi
    add rax,255
    jc .no
    mov rdx,rdi
    shl rdx,16
    sar rdx,16
    cmp rdi,rdx
    jne .no
    mov rdx,rax
    shl rdx,16
    sar rdx,16
    cmp rax,rdx
    jne .no
    mov rsi,rdi
    mov rdi,r12
    mov ecx,32
    cld
    rep movsq
    cmp dword [r12],'A1VI'
    jne .no
    cmp dword [r12+4],(256<<16)|1
    jne .no
    cmp qword [r12+8],0
    je .no
    cmp qword [r12+16],0
    je .no
    cmp qword [r12+24],0
    je .no
    cmp qword [r12+32],0
    je .no
    cmp dword [r12+40],0xfe
    jne .no
    cmp dword [r12+44],1
    jne .no
    cmp qword [r12+72],100000
    jb .no
    cmp qword [r12+72],10000000
    ja .no
    cmp qword [r12+80],0
    je .no
    cmp qword [r12+64],0
    je .no
    lea rsi,[r12+120]
    mov ecx,17
.zero:
    cmp qword [rsi],0
    jne .no
    add rsi,8
    loop .zero
    jmp a1irq_budget
.no:
    stc
    ret

; All imported calls obey SysV and may clobber every caller-saved register.
a1irq_budget:
    sub rsp,8
    call tsc_now
    lea rsp,[rsp+8]
    cmp qword [r12+264],2
    je .attach
    cmp qword [r12+264],0
    jne .window
.attach:
    mov rdx,[r12+64]
    sub rdx,[r12+80]
    jc .no
    cmp rax,rdx
    jae .no
    clc
    ret
.window:
    cmp rax,[r12+272]
    jb .no
    mov rdx,[r12+280]
    sub rdx,[r12+272]
    jc .no
    mov rcx,[r12+72]
    imul rcx,4000
    cmp rdx,rcx
    ja .no
    cmp rdx,[r12+288]
    jbe .no
    mov rdx,[r12+280]
    sub rdx,rax
    jc .no
    cmp rdx,[r12+288]
    jbe .no
    clc
    ret
.no:
    stc
    ret

a1irq_read:
    push rsi
    call a1irq_budget
    pop rsi
    jc .out
    sub rsp,8
    mov edi,0xfe
    call pci_bdf_read
    lea rsp,[rsp+8]
    clc
.out:
    ret

a1irq_write:
    push rdx
    push rsi
    sub rsp,8
    call a1irq_budget
    lea rsp,[rsp+8]
    pop rsi
    pop rdx
    jc .out
    sub rsp,8
    mov edi,0xfe
    call pci_bdf_write
    lea rsp,[rsp+8]
    clc                            ; completion is the following raw readback
.out:
    ret

a1irq_identity:
    sub rsp,8
    xor esi,esi
    call a1irq_read
    jc .no
    cmp eax,0x15d78086
    jne .no
    mov esi,8
    call a1irq_read
    jc .no
    cmp eax,0x02000021
    jne .no
    mov esi,0x2c
    call a1irq_read
    jc .no
    cmp eax,0x08161028
    jne .no
    mov esi,0xc
    call a1irq_read
    jc .no
    test eax,0x007f0000             ; type0; multifunction never implies isolation
    jnz .no
    clc
    jmp .out
.no:
    stc
.out:
    lea rsp,[rsp+8]
    ret

a1irq_collect:
    sub rsp,8
    mov dword [rel a1irq_count],0
    mov qword [rel a1irq_visited],0
    xor r14d,r14d                  ; duplicate MSI/MSI-X are malformed
    mov esi,4
    call a1irq_read
    jc .no
    movzx edx,ax
    mov [rel a1irq_command],edx
    and eax,1<<20
    mov [rel a1irq_capable],eax
    mov esi,0x34
    call a1irq_read
    jc .no
    movzx r13d,al
    mov [rel a1irq_head],r13d
    cmp dword [rel a1irq_capable],0
    jne .cap
    test r13d,r13d
    jnz .no
    jmp .yes
.cap:
    test r13d,r13d
    jz .yes
    cmp r13d,0x40
    jb .no
    test r13d,3
    jnz .no
    cmp dword [rel a1irq_count],48
    jae .no
    mov eax,r13d
    shr eax,2
    bts qword [rel a1irq_visited],rax
    jc .no
    mov esi,r13d
    call a1irq_read
    jc .no
    test al,al
    jz .no
    cmp al,0xff
    je .no
    cmp al,5
    jne .msix
    bts r14d,0
    jc .no
    jmp .save
.msix:
    cmp al,0x11
    jne .save
    bts r14d,1
    jc .no
.save:
    mov ecx,[rel a1irq_count]
    shl ecx,4
    lea rbx,[rel a1irq_caps]
    add rbx,rcx
    mov [rbx],r13d
    mov [rbx+4],eax
    mov [rbx+8],eax
    mov dword [rbx+12],0
    shr eax,8
    movzx r13d,al
    inc dword [rel a1irq_count]
    jmp .cap
.yes:
    clc
    jmp .out
.no:
    stc
.out:
    lea rsp,[rsp+8]
    ret

; Independent fresh complete chain and exact command observation. Does not
; update its baseline to accept a compatible-but-different capability chain.
a1irq_observe:
    push rbp
    call a1irq_identity
    jc .no
    mov esi,4
    call a1irq_read
    jc .no
    movzx edx,ax
    cmp qword [r12+264],0
    je .command
    and edx,0xfffffffb             ; IRQ-only window: never a DMA-stop receipt
.command:
    cmp edx,[rel a1irq_command]
    jne .no
    and eax,1<<20
    cmp eax,[rel a1irq_capable]
    jne .no
    mov esi,0x34
    call a1irq_read
    jc .no
    movzx r15d,al
    cmp r15d,[rel a1irq_head]
    jne .no
    xor ebp,ebp
.cap:
    cmp ebp,[rel a1irq_count]
    jae .end
    mov eax,ebp
    shl eax,4
    lea rbx,[rel a1irq_caps]
    add rbx,rax
    cmp r15d,[rbx]
    jne .no
    mov esi,r15d
    call a1irq_read
    jc .no
    mov edx,[rbx+8]
    cmp dl,5
    je .full
    cmp dl,0x11
    je .full
    xor edx,eax
    test edx,0xffff
    jnz .no
    jmp .next
.full:
    cmp eax,edx
    jne .no
.next:
    shr eax,8
    movzx r15d,al
    inc ebp
    jmp .cap
.end:
    test r15d,r15d
    jnz .no
    clc
    jmp .out
.no:
    stc
.out:
    pop rbp
    ret

%include "core/abi/wdata.inc"
%macro WDATA_a1_dell_irq 0
alignb 8
a1irq_state: resq 1
a1irq_plan: resb 256
a1irq_command: resd 1
a1irq_capable: resd 1
a1irq_head: resd 1
a1irq_count: resd 1
a1irq_visited: resq 1
a1irq_caps: resb 48*16
%endmacro
WDATA_BSS_DEFER WDATA_a1_dell_irq
