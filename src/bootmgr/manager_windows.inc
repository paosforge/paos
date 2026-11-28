; Windows menu transfer through firmware's live Windows Boot Manager option.
; rc-root 2026-11-22 11:02:18: no loader digest pin. No BootOrder/CMOS writes.
; The manifest authorizes Windows as an entry; the shared bounded resolver
; establishes exactly one active vendor-owned GPT/path option on this boot.
CL_LINUX_BOOTORDER_MAX equ 128
CL_LINUX_LOADOPT_MAX   equ 768
CL_LINUX_DP_MAX        equ 512
CL_LINUX_PATH_BYTES    equ 48         ; 23 UCS-2 chars + NUL
CL_LINUX_FILE_NODE_LEN equ (4 + CL_LINUX_PATH_BYTES)
CL_WINDOWS_DESC_BYTES  equ 42         ; L"Windows Boot Manager" + NUL
CL_WINDOWS_PATH_BYTES  equ 66         ; L"\EFI\Microsoft\Boot\bootmgfw.efi" + NUL
CL_WINDOWS_FILE_NODE_LEN equ (4 + CL_WINDOWS_PATH_BYTES)
%include "boot/firmware_boot_option.inc"
FIRMWARE_BOOT_OPTION_RESOLVER

manager_windows_firmware_launch:
    ; launch_entry tail-jumps here only after finding the signed Windows row.
    ; A failed firmware reset returns through the existing finite refusal path.
    cmp byte [rel try_media_boot], 1
    je .fail
    cmp qword [rel runtime_services], 0
    je .fail
    call manager_windows_bootnext_absent
    test eax, eax
    jnz .fail
    mov byte [rel cl_linux_target_mode], 1
    call chainload_linux_volume_resolve
    mov byte [rel cl_linux_target_mode], 0
    test eax, eax
    jnz .fail
%ifdef PBM_FEATURE_MUTABLE
    ; Preserve the ordinary external nonce/Pending journal and keep PaOS BIP
    ; clear. A firmware handoff is never a PaOS success or a Trial promotion.
    call arm_selected_attempt
    test eax, eax
    jnz .fail
%endif
    ; Re-read immediately before our sole write; never replace a foreign
    ; BootNext, and never delete an unreadable or mismatched post-write value.
    call manager_windows_bootnext_absent
    test eax, eax
    jnz .fail
    call manager_windows_bootnext_set
    test eax, eax
    jnz .fail
    lea rdi, [rel str_windows_firmware_bootnext]
    call serial_string
    mov ecx, PBM_WATCHDOG_CHILD_SECONDS
    call manager_watchdog_set
    test rax, rax
    jnz .fail
    xor ecx, ecx                     ; EfiResetCold; firmware consumes BootNext
    xor edx, edx                     ; EFI_SUCCESS
    xor r8d, r8d
    xor r9d, r9d
    mov rax, [rel runtime_services]
    PBM_FW_ENTER 32
    call [rax + 0x68]                ; no direct port reset or stale image fallback
    PBM_FW_LEAVE 32
.fail:
    mov eax, 1
    ret

manager_windows_bootnext_absent:
    mov qword [rel windows_var_size], 2
    lea rcx, [rel cl_linux_bootnext_name]
    lea rdx, [rel cl_efi_global_guid]
    lea r8, [rel windows_var_attrs]
    lea r9, [rel windows_var_size]
    PBM_FW_ENTER 48
    lea r10, [rel windows_bootnext_readback]
    mov [rsp + 32], r10
    mov rax, [rel runtime_services]
    call [rax + 0x48]
    PBM_FW_LEAVE 48
    mov rdx, 0x800000000000000E      ; EFI_NOT_FOUND only
    cmp rax, rdx
    sete al
    movzx eax, al
    xor eax, 1
    ret

manager_windows_bootnext_set:
    lea rcx, [rel cl_linux_bootnext_name]
    lea rdx, [rel cl_efi_global_guid]
    mov r8d, 7                       ; NV | BOOTSERVICE | RUNTIME
    mov r9d, 2
    PBM_FW_ENTER 48
    lea r10, [rel cl_linux_selected_boot]
    mov [rsp + 32], r10
    mov rax, [rel runtime_services]
    call [rax + 0x58]
    PBM_FW_LEAVE 48
    test rax, rax
    jnz .fail
    mov qword [rel windows_var_size], 2
    mov dword [rel windows_var_attrs], 0
    mov word [rel windows_bootnext_readback], 0xFFFF
    lea rcx, [rel cl_linux_bootnext_name]
    lea rdx, [rel cl_efi_global_guid]
    lea r8, [rel windows_var_attrs]
    lea r9, [rel windows_var_size]
    PBM_FW_ENTER 48
    lea r10, [rel windows_bootnext_readback]
    mov [rsp + 32], r10
    mov rax, [rel runtime_services]
    call [rax + 0x48]
    PBM_FW_LEAVE 48
    test rax, rax
    jnz .fail
    cmp qword [rel windows_var_size], 2
    jne .fail
    cmp dword [rel windows_var_attrs], 7
    jne .fail
    mov ax, [rel windows_bootnext_readback]
    cmp ax, [rel cl_linux_selected_boot]
    jne .fail
    xor eax, eax
    ret
.fail:
    mov eax, 1
    ret

align 8
windows_var_size: dq 0
windows_var_attrs: dd 0
windows_bootnext_readback: dw 0
cl_linux_var_size: dq 0
cl_linux_var_attrs: dd 0
cl_linux_target_mode: db 0
cl_linux_shim_count: db 0
cl_linux_grub_count: db 0
cl_linux_invalid_count: db 0
cl_linux_fail_rc: db 0
cl_linux_selected_kind: db 0
cl_linux_bootnext_armed: db 0
cl_linux_live_attempted: db 0
cl_linux_selected_boot: dw 0
cl_linux_shim_boot: dw 0
cl_linux_grub_boot: dw 0
cl_linux_dp_len: dd 0
cl_linux_shim_len: dd 0
cl_linux_grub_len: dd 0
cl_linux_shim_hd_off: dd 0
cl_linux_grub_hd_off: dd 0
cl_efi_global_guid:
    dd 0x8BE4DF61
    dw 0x93CA, 0x11D2
    db 0xAA,0x0D,0x00,0xE0,0x98,0x03,0x2B,0x8C
cl_linux_bootorder_name:
    dw 'B','o','o','t','O','r','d','e','r',0
cl_linux_boot_name:
    dw 'B','o','o','t',0,0,0,0,0
cl_linux_bootnext_name:
    dw 'B','o','o','t','N','e','x','t',0
align 8
cl_linux_bootorder_buf: times CL_LINUX_BOOTORDER_MAX db 0
cl_linux_loadopt_buf:   times CL_LINUX_LOADOPT_MAX db 0
cl_linux_shim_dp:       times CL_LINUX_DP_MAX db 0
cl_linux_grub_dp:       times CL_LINUX_DP_MAX db 0
cl_linux_selected_dp:   times CL_LINUX_DP_MAX db 0

cl_ucs2_shim_path:
    dw '\','E','F','I','\','u','b','u','n','t','u','\','s','h','i','m','x','6','4','.','e','f','i', 0
cl_ucs2_grub_path:
    dw '\','E','F','I','\','u','b','u','n','t','u','\','g','r','u','b','x','6','4','.','e','f','i', 0
cl_ucs2_windows_description:
    dw 'W','i','n','d','o','w','s',' ','B','o','o','t',' ','M','a','n','a','g','e','r',0
cl_ucs2_windows_path:
    dw '\','E','F','I','\','M','i','c','r','o','s','o','f','t','\','B','o','o','t','\','b','o','o','t','m','g','f','w','.','e','f','i',0

str_windows_firmware_bootnext: db "[PBM] Windows Boot Manager live option armed [boot.v2.windows.firmware]",13,10,0
