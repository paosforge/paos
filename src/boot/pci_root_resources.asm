;; MODULE boot/pci_root_resources
;; LAYER 0
;; EXPORTS boot_pci_root_snapshot, boot_pci_root_contains
;; IMPORTS boot/header
;; CAPS
;; OWNER saga:boot
;; CONTEXT: bsp_only
; Pre-EBS, read-only EFI_PCI_ROOT_BRIDGE_IO_PROTOCOL.Configuration snapshot.
; QWORD address descriptors are CPU-view resources (UEFI 2.7+). Configuration
; storage belongs to firmware: copy values, never retain/free its pointer.
; Only segment0 identity-translated apertures are usable by today's NIC path.
; No PCI configuration write, allocation of BARs, or memory-map inference.
%include "core/abi/wdata.inc"

boot_pci_root_snapshot:
    push rbp
    mov rbp, rsp
    push rbx
    push r12
    push r13
    and rsp, -16
    sub rsp, 48
    mov dword [rel bpr_count], 0
    mov qword [rel bpr_handles], 0
    mov qword [rel bpr_nhandles], 0
    mov rbx, [rel boot_services]
    test rbx, rbx
    jz .out
    mov ecx, 2                         ; ByProtocol
    lea rdx, [rel bpr_guid]
    xor r8d, r8d
    lea r9, [rel bpr_nhandles]
    lea rax, [rel bpr_handles]
    mov [rsp+32], rax
    call [rbx+0x138]                   ; LocateHandleBuffer
    test rax, rax
    jnz .free
    cmp qword [rel bpr_nhandles], 32
    ja .free
    cmp qword [rel bpr_handles], 0
    je .out
    xor r12d, r12d
.next:
    cmp r12, [rel bpr_nhandles]
    jae .free
    mov rax, [rel bpr_handles]
    mov rcx, [rax+r12*8]
    inc r12
    lea rdx, [rel bpr_guid]
    lea r8, [rel bpr_protocol]
    call [rbx+0x98]                    ; HandleProtocol
    test rax, rax
    jnz .next
    mov r13, [rel bpr_protocol]
    test r13, r13
    jz .next
    cmp dword [r13+0x90], 0            ; SegmentNumber
    jne .next
    mov qword [rel bpr_resources], 0
    mov rcx, r13
    lea rdx, [rel bpr_resources]
    call [r13+0x88]                    ; Configuration(This, **Resources)
    test rax, rax
    jnz .next
    mov rdi, [rel bpr_resources]
    call bpr_parse
    jmp .next
.free:
    mov rcx, [rel bpr_handles]
    test rcx, rcx
    jz .out
    call [rbx+0x48]                    ; FreePool(handle buffer only)
    mov qword [rel bpr_handles], 0
.out:
    lea rsp, [rbp-24]
    pop r13
    pop r12
    pop rbx
    pop rbp
    ret

; RDI firmware QWORD descriptor list. A malformed/unterminated/translated
; root contributes nothing, including descriptors parsed before the fault.
; At most64 descriptors/root and64 memory apertures overall. One bus range
; identifies the root bus; it may appear after the memory descriptors.
bpr_parse:
    push rbx
    push r12
    push r13
    push r14
    mov ebx, [rel bpr_count]             ; rollback point
    mov r12d, ebx
    mov r13d, -1                       ; no bus range yet
    mov r14d, 64
    test rdi, rdi
    jz .bad
.row:
    cmp byte [rdi], 0x79               ; EndTag + checksum byte
    je .end
    dec r14d
    js .bad
    cmp byte [rdi], 0x8a               ; QWORD address space only
    jne .bad
    cmp word [rdi+1], 43
    jne .bad
    test byte [rdi+4], 1               ; consumer is not a host aperture
    jnz .bad
    cmp qword [rdi+30], 0              ; no CPU/bus translation in current path
    jne .bad
    mov rax, [rdi+14]                  ; minimum, inclusive
    mov rdx, [rdi+22]                  ; maximum, inclusive
    cmp rdx, rax
    jb .bad
    mov rcx, rdx
    sub rcx, rax
    add rcx, 1
    jc .bad
    cmp rcx, [rdi+38]                  ; exact configured extent
    jne .bad
    cmp byte [rdi+3], 2                ; bus numbers
    je .bus
    cmp byte [rdi+3], 1                ; IO does not admit memory
    je .advance
    cmp byte [rdi+3], 0
    jne .bad
    cmp r12d, 64
    jae .bad
    inc rdx                           ; exclusive end
    jz .bad
    mov ecx, r12d
    shl ecx, 5
    lea r8, [rel bpr_windows]
    add r8, rcx
    mov [r8+8], rax
    mov [r8+16], rdx
    inc r12d
    jmp .advance
.bus:
    cmp r13d, -1
    jne .bad
    cmp rdx, 255
    ja .bad
    mov r13d, eax                     ; NIC without upstream bridge is on this root bus
.advance:
    add rdi, 46
    jmp .row
.end:
    cmp r13d, -1
    je .bad
    mov ecx, ebx
.commit:
    cmp ecx, r12d
    jae .done
    mov eax, ecx
    shl eax, 5
    lea r8, [rel bpr_windows]
    mov [r8+rax], r13d
    inc ecx
    jmp .commit
.done:
    mov [rel bpr_count], r12d
    mov eax, 1
    jmp .out
.bad:
    xor eax, eax                      ; previous roots remain valid, tentative rows unpublished
.out:
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; RDI BAR start, RSI size, EDX segment0 BDF -> EAX1 only if the whole BAR
; lies in that root bus's firmware aperture. RAM/runtime/platform exclusion
; is independently mandatory in nica_size_bars after this routing proof.
boot_pci_root_contains:
    test rsi, rsi
    jz .no
    mov r9, rdi
    add r9, rsi
    jc .no
    shr edx, 8
    cmp edx, 255
    ja .no
    mov ecx, [rel bpr_count]
    cmp ecx, 64
    ja .no
    lea r8, [rel bpr_windows]
.scan:
    test ecx, ecx
    jz .no
    cmp [r8], edx
    jne .next
    cmp rdi, [r8+8]
    jb .next
    cmp r9, [r8+16]
    jbe .yes
.next:
    add r8, 32
    dec ecx
    jmp .scan
.yes:
    mov eax, 1
    ret
.no:
    xor eax, eax
    ret

bpr_guid: dd 0x2f707ebb,0x11d44a1a,0x9000389a,0x4dc13f27
%macro WDATA_boot_pci_root_resources 0
align 8
bpr_handles: dq 0
bpr_nhandles: dq 0
bpr_protocol: dq 0
bpr_resources: dq 0
bpr_count: dd 0
align 8
bpr_windows: times 64*32 db 0
%endmacro
WDATA_DEFER WDATA_boot_pci_root_resources
