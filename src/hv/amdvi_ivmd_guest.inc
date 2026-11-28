; Firmware IVMD exception for a physical RTL8125 network guest. This is not
; HDA admission. The original alias predicate and all caller-owned claims,
; reset, group and interrupt protections remain required.
;
; The first bounded implementation admits at most eight 4KiB pages, all in
; one low-RAM 2MiB window. One additional private PT splits that window. No
; physical firmware address is ever inserted into the guest CPU SLAT.

; EDI requester -> EAX1/0; RDX is zero without an exception, else its 2MiB
; window; ECX is the number of firmware pages. Read-only PCI eligibility.
amdvi_nic_scope:
    sub rsp,24
    mov [rsp+16],edi
    call amdvi_ivmd_scope
    test eax,eax
    jz .out
    test rdx,rdx
    jz .out
    mov [rsp],rdx
    mov [rsp+8],ecx
    mov edi,[rsp+16]
    xor esi,esi
    call pci_bdf_read
    cmp eax,0x812510ec
    jne .no
    mov edi,[rsp+16]
    mov esi,8
    call pci_bdf_read
    shr eax,16
    cmp ax,0x0200
    jne .no
    mov rdx,[rsp]
    mov ecx,[rsp+8]
    mov eax,1
    jmp .out
.no:
    xor eax,eax
    xor edx,edx
    xor ecx,ecx
.out:
    add rsp,24
    ret

; Same parsed-table plan, without device access, for the contained census.
amdvi_ivmd_scope:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12d,edi
    cmp edi,65535
    ja .no
    cmp dword [rel amdvi_alias_n],AMDVI_ALIAS_MAX
    ja .no
    cmp dword [rel amdvi_ivmd_n],AMDVI_IVMD_MAX
    ja .no
    call amdvi_hda_scope
    test eax,eax
    jnz .ordinary
    cmp r9d,3                         ; an alias is never a unity exception
    jne .no
    xor ebx,ebx
    xor r14d,r14d
    xor r15d,r15d
.entry:
    cmp ebx,[rel amdvi_ivmd_n]
    jae .device
    imul eax,ebx,24
    lea r13,[rel amdvi_ivmd]
    add r13,rax
    inc ebx
    cmp r12w,[r13]
    jb .entry
    cmp r12w,[r13+2]
    ja .entry
    mov eax,[r13+4]
    test eax,~15
    jnz .no
    test al,9                         ; unity or normalized exclusion
    jz .no
    test al,6                         ; preserve firmware's read/write mask
    jz .no
    test al,8
    jz .range
    and eax,6
    cmp eax,6                         ; exclusion was normalized to IR+IW
    jne .no
.range:
    mov rax,[r13+8]
    cmp rax,0x200000                  ; never boot low memory or device MMIO
    jb .no
    test rax,4095
    jnz .no
    mov rdx,[r13+16]
    test rdx,rdx
    jz .no
    test rdx,4095
    jnz .no
    add rdx,rax
    jc .no
    mov ecx,0xc0000000
    cmp rdx,rcx
    ja .no
    mov rcx,rax
    and rcx,-0x200000
    test r14,r14
    jnz .same_window
    mov r14,rcx
.same_window:
    cmp r14,rcx
    jne .no
    lea rcx,[r14+0x200000]
    cmp rdx,rcx
    ja .no
    mov rcx,[r13+16]
    shr rcx,12
    add r15,rcx
    cmp r15,8
    ja .no
    ; Ambiguous overlapping declarations do not get merged or widened.
    xor r10d,r10d
.previous:
    lea ecx,[rbx-1]
    cmp r10d,ecx
    jae .entry
    imul ecx,r10d,24
    lea r11,[rel amdvi_ivmd]
    add r11,rcx
    inc r10d
    cmp r12w,[r11]
    jb .previous
    cmp r12w,[r11+2]
    ja .previous
    mov rcx,[r11+8]
    cmp rcx,rdx
    jae .previous
    add rcx,[r11+16]
    jc .no
    cmp rcx,rax
    ja .no
    jmp .previous
.device:
    test r15,r15
    jz .no
    mov rdx,r14
    mov ecx,r15d
    mov eax,1
    jmp .out
.ordinary:
    xor edx,edx
    xor ecx,ecx
    mov eax,1
    jmp .out
.no:
    xor eax,eax
    xor edx,edx
    xor ecx,ecx
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; Loader before physical attach: EDI requester, RSI original boot_params,
; RDX exclusive end of occupied boot payloads, RCX consumed START. Return
; EAX1/0. The reserved e820 range prevents Linux allocating a normal DMA IOVA
; where firmware requires identity DMA. CPU mappings retain guest-owned RAM.
; No DTE, IOPT, reset, claim or physical firmware-memory access occurs here.
amdvi_guest_ivmd_reserve:
    push rbx
    push r12
    push r13
    push r14
    sub rsp,8
    mov ebx,edi
    mov r12,rsi
    mov r13,rdx
    mov r14,rcx
    cmp byte [rel amdvi_guest_state],AMDVI_GUEST_LIVE
    je .no
    cmp byte [rel amdvi_guest_state],AMDVI_GUEST_POISON
    je .no
    call amdvg_held
    test eax,eax
    jnz .no
    mov edi,ebx
    call amdvi_nic_scope
    test eax,eax
    jz .no
    test rdx,rdx
    jz .yes
    test r14,r14
    jz .no
    cmp rdx,r13                       ; never hide loaded kernel/initrd bytes
    jb .no
    movzx eax,byte [r12+0x1e8]
    cmp eax,127
    jae .no
    imul eax,eax,20
    lea rax,[r12+rax+0x2d0]
    mov [rax],rdx
    mov qword [rax+8],0x200000
    mov dword [rax+16],2              ; Linux sanitizes RESERVED over RAM
    inc byte [r12+0x1e8]
    lea rcx,[r12+0x1e8]
    mov [rel amdvi_guest_ivmd_ready_count_ptr],rcx
    mov cl,[rcx]
    mov [rel amdvi_guest_ivmd_ready_count],cl
    mov [rel amdvi_guest_ivmd_ready_entry],rax
    mov [rel amdvi_guest_ivmd_ready_window],rdx
    mov [rel amdvi_guest_ivmd_ready_gen],r14
    mov [rel amdvi_guest_ivmd_ready_bdf],ebx
.yes:
    mov eax,1
    jmp .out
.no:
    xor eax,eax
.out:
    add rsp,8
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; Index ECX >=3072 is the private split PT. Caller bounds all parsed tables
; first. The only identity leaves are the exact requester's IVMD pages.
amdvi_guest_ivmd_expected:
    mov edx,ecx
    sub edx,3072
    shl rdx,12
    add rdx,[rel amdvi_guest_ivmd_window]
    xor eax,eax
    cmp qword [rel amdvi_guest_ivmd_window],0
    je .out
    xor r8d,r8d
.entry:
    cmp r8d,[rel amdvi_ivmd_n]
    jae .ram
    imul r9d,r8d,24
    lea r10,[rel amdvi_ivmd]
    add r10,r9
    inc r8d
    mov r9d,[rel amdvi_guest_bdf]
    cmp r9w,[r10]
    jb .entry
    cmp r9w,[r10+2]
    ja .entry
    cmp rdx,[r10+8]
    jb .entry
    mov r11,[r10+8]
    add r11,[r10+16]
    cmp rdx,r11
    jae .entry
    mov eax,[r10+4]
    and eax,6
    shl rax,60                        ; IVMD IR bit1 -> PTE IR61; IW2 -> IW62
    or rax,rdx
    bts rax,60                        ; FC, same as ordinary PaOS DMA leaves
    or rax,1                          ; present, next level zero (4KiB)
    ret
.ram:
    cmp rdx,[rel amdvi_guest_size]
    jae .out
    mov rax,[rel amdvi_guest_host]
    add rax,rdx
    mov rdx,AMDVI_PTE_LEAF
    or rax,rdx
.out:
    ret
