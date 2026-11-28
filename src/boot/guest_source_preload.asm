;; MODULE boot/guest_source_preload
;; LAYER 0
;; EXPORTS boot_guest_source_preload, boot_guest_source_copy
;; IMPORTS boot/header, boot/boot_v2_handoff
;; CAPS
;; OWNER saga:boot
;; CONTEXT: bsp_only
; Read-only location hint from the exact LoadedImage.DeviceHandle before EBS.
; Native USB storage may be unavailable later; the hinted GPT source is opened
; through the existing unnamed read-only native source API. No lab identities,
; allocation, enumeration, firmware writes or guest-content authority here.
; Signed VM profile sizes and whole-file hashes remain mandatory at START.

boot_guest_source_preload:
    push rbp
    mov rbp,rsp
    push rbx
    push r12
    and rsp,-16
    sub rsp,80                      ; MS shadow, fifth arg and local handles
    mov byte [rel bgs_state],0       ; 0 absent, 1 retained64, 2 refused
    lea rdi,[rel bgs_record]
    xor eax,eax
    mov ecx,8
    cld
    rep stosq
    mov qword [rsp+40],0             ; root
    mov qword [rsp+48],0             ; file
    mov qword [rsp+56],0             ; read position
    mov qword [rsp+72],0             ; provisional state, published after close
    cmp byte [rel pbm_manager_launch],1
    jne .out
    mov rax,[rel pbm_payload_sha]
    or rax,[rel pbm_payload_sha+8]
    or rax,[rel pbm_payload_sha+16]
    or rax,[rel pbm_payload_sha+24]
    jz .out
    ; Exact payload namespace, UTF16, no configurable path or device lookup.
    lea rsi,[rel bgs_prefix]
    lea rdi,[rel bgs_path]
.prefix:
    lodsb
    test al,al
    jz .digest
    movzx eax,al
    stosw
    jmp .prefix
.digest:
    lea rsi,[rel pbm_payload_sha]
    lea r8,[rel bgs_hex]
    mov ecx,32
.hex:
    lodsb
    movzx edx,al
    shr edx,4
    movzx edx,byte [r8+rdx]
    mov [rdi],dx
    movzx edx,al
    and edx,15
    movzx edx,byte [r8+rdx]
    mov [rdi+2],dx
    add rdi,4
    loop .hex
    lea rsi,[rel bgs_suffix]
.suffix:
    lodsb
    movzx eax,al
    stosw
    test al,al
    jnz .suffix
    mov rbx,[rel boot_services]
    test rbx,rbx
    jz .out
    mov qword [rsp+64],0
    mov rcx,[rel image_handle]
    lea rdx,[rel bgs_loaded_guid]
    lea r8,[rsp+64]
    call [rbx+0x98]
    test rax,rax
    jnz .out
    mov rax,[rsp+64]
    test rax,rax
    jz .out
    mov rcx,[rax+24]                 ; exact boot volume, never LocateHandle
    test rcx,rcx
    jz .out
    mov qword [rsp+64],0
    lea rdx,[rel bgs_fs_guid]
    lea r8,[rsp+64]
    call [rbx+0x98]
    test rax,rax
    jnz .out
    mov rcx,[rsp+64]
    test rcx,rcx
    jz .out
    lea rdx,[rsp+40]
    call [rcx+8]                    ; OpenVolume
    test rax,rax
    jnz .close_root
    mov rcx,[rsp+40]
    test rcx,rcx
    jz .out
    lea rdx,[rsp+48]
    lea r8,[rel bgs_path]
    mov r9d,1                       ; EFI_FILE_MODE_READ only
    mov qword [rsp+32],0
    call [rcx+8]
    mov rdx,0x800000000000000e       ; proven absence only
    cmp rax,rdx
    je .close_root
    mov qword [rsp+72],2
    test rax,rax
    jnz .close_file
    cmp qword [rsp+48],0
    je .close_root
.read:
    mov rax,64
    sub rax,[rsp+56]
    mov [rel bgs_read_size],rax
    mov rcx,[rsp+48]
    lea rdx,[rel bgs_read_size]
    lea r8,[rel bgs_record]
    add r8,[rsp+56]
    call [rcx+32]                   ; Read; bounded short reads may complete
    test rax,rax
    jnz .close_file
    mov rax,[rel bgs_read_size]
    test rax,rax
    jz .close_file                  ; early EOF
    add rax,[rsp+56]
    jc .close_file
    cmp rax,64
    ja .close_file
    mov [rsp+56],rax
    jb .read
    mov qword [rel bgs_read_size],1
    mov rcx,[rsp+48]
    lea rdx,[rel bgs_read_size]
    lea r8,[rel bgs_eof]
    call [rcx+32]
    test rax,rax
    jnz .close_file
    cmp qword [rel bgs_read_size],0
    jne .close_file                 ; no extension, short record or read fault
    mov rax,'PGSRC001'
    cmp [rel bgs_record],rax
    jne .close_file
    cmp dword [rel bgs_record+8],1
    jne .close_file
    cmp dword [rel bgs_record+12],64
    jne .close_file
    lea rsi,[rel bgs_record+16]
    lea rdi,[rel pbm_payload_sha]
    mov ecx,32
    cld
    repe cmpsb
    jne .close_file
    mov rax,[rel bgs_record+48]
    or rax,[rel bgs_record+56]
    jz .close_file
    mov qword [rsp+72],1
.close_file:
    mov rcx,[rsp+48]
    test rcx,rcx
    jz .close_root
    call [rcx+16]
    test rax,rax
    jz .close_root
    mov qword [rsp+72],2
.close_root:
    mov rcx,[rsp+40]
    test rcx,rcx
    jz .publish
    call [rcx+16]
    test rax,rax
    jz .publish
    mov qword [rsp+72],2
.publish:
    mov rax,[rsp+72]
    mov [rel bgs_state],al
.out:
    lea rsp,[rbp-16]
    pop r12
    pop rbx
    pop rbp
    ret

; RDI=trusted64B output -> EAX0 copied,1 absent,-1 refused. Native START
; revalidates the record and always verifies the signed whole-file pair.
boot_guest_source_copy:
    movzx eax,byte [rel bgs_state]
    test eax,eax
    jz .absent
    cmp eax,1
    jne .bad
    lea rsi,[rel bgs_record]
    mov ecx,8
    cld
    rep movsq
    xor eax,eax
    ret
.absent:
    mov eax,1
    ret
.bad:
    mov eax,-1
    ret

bgs_prefix: db '\EFI\PaOS\guest\',0
bgs_suffix: db '\SOURCE.BIN',0
bgs_hex: db '0123456789abcdef'
bgs_loaded_guid: dd 0x5b1b31a1
    dw 0x9562,0x11d2
    db 0x8e,0x3f,0,0xa0,0xc9,0x69,0x72,0x3b
bgs_fs_guid: dd 0x964e5b22
    dw 0x6459,0x11d2
    db 0x8e,0x39,0,0xa0,0xc9,0x69,0x72,0x3b

%macro WDATA_BSS_boot_guest_source_preload 0
alignb 8
bgs_record: resb 64
bgs_read_size: resq 1
bgs_path: resw 96
bgs_state: resb 1
bgs_eof: resb 1
%endmacro
WDATA_BSS_DEFER WDATA_BSS_boot_guest_source_preload
