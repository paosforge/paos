;; MODULE hv/a1_route_census
;; LAYER 5
;; EXPORTS a1_route_census
;; IMPORTS bus/pci, bus/pci_bdf
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Read-only Ethernet census for the signed runtime route selector. This does
; not select policy, reserve a requester, transfer a claim or authorize START.
; Two complete iterator sweeps must contain the same sorted exact PCI tuples.
; Zero, malformed, duplicate, overflowing or changing inventories refuse.
; EAX=1 multiple Ethernet functions, EAX=2 exactly one, EAX=0 unobserved.
; On success ECX=count, RDX=private sorted rows (32 bytes each); on refusal
; both are zero. A row contains BDF, vendor/device, class/revision, header,
; subsystem and three zero dwords. No row is an ownership or reset receipt.
; Private count/BDF/tuples are observations only, never assignment authority.

A1RC_MAX equ 32

a1_route_census:
    push rbx
    push r12
    sub rsp,8
    mov dword [rel a1rc_valid],0
    mov dword [rel a1rc_bad],0
    mov dword [rel a1rc_count],0
    lea rdi,[rel a1rc_pci_cb]
    call pci_scan_with_filter
    cmp dword [rel a1rc_bad],0
    jne .bad
    mov ebx,[rel a1rc_count]
    test ebx,ebx
    jz .bad
    lea rsi,[rel a1rc_rows]
    lea rdi,[rel a1rc_before]
    mov ecx,ebx
    shl ecx,3
    cld
    rep movsd
    mov dword [rel a1rc_count],0
    lea rdi,[rel a1rc_pci_cb]
    call pci_scan_with_filter
    cmp dword [rel a1rc_bad],0
    jne .bad
    cmp ebx,[rel a1rc_count]
    jne .bad
    lea rsi,[rel a1rc_rows]
    lea rdi,[rel a1rc_before]
    mov ecx,ebx
    shl ecx,3
    cld
    repe cmpsd
    jne .bad
    mov dword [rel a1rc_valid],1
    mov ecx,ebx
    lea rdx,[rel a1rc_rows]
    mov eax,1
    cmp ebx,1
    jne .out
    mov eax,2
    jmp .out
.bad:
    xor eax,eax
    xor ecx,ecx
    xor edx,edx
.out:
    add rsp,8
    pop r12
    pop rbx
    ret

; Existing iterator ABI. All facts are read twice; no config writes.
a1rc_pci_cb:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    cmp edi,255
    ja .bad
    cmp esi,31
    ja .bad
    cmp edx,7
    ja .bad
    mov ebx,edi
    shl ebx,8
    shl esi,3
    or ebx,esi
    or ebx,edx
    mov r12d,ecx
    test cx,cx
    jz .bad
    cmp cx,0xffff
    je .bad
    mov edi,ebx
    xor esi,esi
    call pci_bdf_read
    cmp eax,r12d
    jne .bad
    mov edi,ebx
    mov esi,8
    call pci_bdf_read
    mov ebp,eax
    shr eax,8
    cmp eax,0x020000
    jne .out
    mov edi,ebx
    mov esi,12
    call pci_bdf_read
    mov r13d,eax
    test eax,0x007f0000             ; exact type0; multifunction stays observable
    jnz .bad
    mov edi,ebx
    mov esi,0x2c
    call pci_bdf_read
    mov r14d,eax
    mov edi,ebx
    xor esi,esi
    call pci_bdf_read
    cmp eax,r12d
    jne .bad
    mov edi,ebx
    mov esi,8
    call pci_bdf_read
    cmp eax,ebp
    jne .bad
    mov edi,ebx
    mov esi,12
    call pci_bdf_read
    cmp eax,r13d
    jne .bad
    mov edi,ebx
    mov esi,0x2c
    call pci_bdf_read
    cmp eax,r14d
    jne .bad
    mov ecx,[rel a1rc_count]
    cmp ecx,A1RC_MAX
    jae .bad
    lea rdx,[rel a1rc_rows]
    xor eax,eax
.duplicate:
    cmp eax,ecx
    jae .insert
    mov esi,eax
    shl esi,5
    cmp ebx,[rdx+rsi]
    je .bad
    inc eax
    jmp .duplicate
.insert:
    test ecx,ecx
    jz .store
    mov esi,ecx
    dec esi
    shl esi,5
    cmp ebx,[rdx+rsi]
    ja .store
    mov rax,[rdx+rsi]
    mov [rdx+rsi+32],rax
    mov rax,[rdx+rsi+8]
    mov [rdx+rsi+40],rax
    mov rax,[rdx+rsi+16]
    mov [rdx+rsi+48],rax
    mov rax,[rdx+rsi+24]
    mov [rdx+rsi+56],rax
    dec ecx
    jmp .insert
.store:
    shl ecx,5
    mov [rdx+rcx],ebx
    mov [rdx+rcx+4],r12d
    mov [rdx+rcx+8],ebp
    mov [rdx+rcx+12],r13d
    mov [rdx+rcx+16],r14d
    mov dword [rdx+rcx+20],0
    mov qword [rdx+rcx+24],0
    inc dword [rel a1rc_count]
    jmp .out
.bad:
    mov dword [rel a1rc_bad],1
.out:
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

%include "core/abi/wdata.inc"
%macro WDATA_a1_route_census 0
align 16
a1rc_count: dd 0
a1rc_valid: dd 0
a1rc_bad: dd 0
align 16
a1rc_rows: times A1RC_MAX*32 db 0
a1rc_before: times A1RC_MAX*32 db 0
%endmacro
WDATA_DEFER WDATA_a1_route_census
