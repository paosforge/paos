; Shared bounded live BootOrder / Boot#### resolver, extracted from chainload.asm.
; Labels and data are private to each binary; caller supplies CL_* geometry and cl_* storage.
%macro FBO_FW_ENTER 1
%ifmacro PBM_FW_ENTER 1
    PBM_FW_ENTER %1
%else
    sub rsp, %1
%endif
%endmacro
%macro FBO_FW_LEAVE 1
%ifmacro PBM_FW_LEAVE 1
    PBM_FW_LEAVE %1
%else
    add rsp, %1
%endif
%endmacro
%macro FIRMWARE_BOOT_OPTION_RESOLVER 0
; ---------------------------------------------------------------------------
; chainload_linux_volume_resolve — bounded dynamic Boot#### resolver.
;
; Every candidate must be ACTIVE, have the exact case-insensitive vendor label
; "ubuntu" (Linux mode), or "Windows Boot Manager" (Windows mode), then
; contain one valid GPT HardDrive media node followed by one exact final
; FilePath node for \EFI\ubuntu\{shimx64,grubx64}.efi, and end in END_ENTIRE.
; The COMPLETE FilePathList is retained. Multiple entries of either kind are
; ambiguous. A normal shim+grub pair is allowed only when both carry the exact
; same HardDrive node; shim is then selected, preserving the established signed
; path preference. RAX=0 success, nonzero fail-open. Callee-saved preserved.
; ---------------------------------------------------------------------------
chainload_linux_volume_resolve:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub  rsp, 32

    call chainload_linux_candidates_reset
    mov  byte [rel cl_linux_live_attempted], 1
    mov  rax, [rel runtime_services]
    test rax, rax
    jz   .variable_fail

    mov  qword [rel cl_linux_var_size], CL_LINUX_BOOTORDER_MAX
    lea  rcx, [rel cl_linux_bootorder_name]
    lea  rdx, [rel cl_efi_global_guid]
    lea  r8,  [rel cl_linux_var_attrs]
    lea  r9,  [rel cl_linux_var_size]
    FBO_FW_ENTER 48
    lea  rbx, [rel cl_linux_bootorder_buf]
    mov  [rsp + 32], rbx
    mov  rax, [rel runtime_services]
    call [rax + 0x48]                 ; EFI_RUNTIME_SERVICES.GetVariable
    FBO_FW_LEAVE 48
    test rax, rax
    jnz  .variable_fail

    mov  r12, [rel cl_linux_var_size]
    test r12, r12
    jz   .no_match
    cmp  r12, CL_LINUX_BOOTORDER_MAX
    ja   .variable_fail
    test r12b, 1                     ; UINT16 array must be even-sized
    jnz  .variable_fail
    shr  r12, 1
    xor  r13d, r13d
.entry_loop:
    cmp  r13, r12
    jae  .finish
    lea  rax, [rel cl_linux_bootorder_buf]
    mov  rcx, r13
    add  rcx, rcx
    add  rax, rcx
    movzx r14d, word [rax]

    ; Build L"BootXXXX" from the live option number (M13: never remembered).
    lea  rbx, [rel cl_linux_boot_name + 8]
    mov  eax, r14d
    shr  eax, 12
    call cl_linux_hex_ucs2
    mov  [rbx], ax
    mov  eax, r14d
    shr  eax, 8
    call cl_linux_hex_ucs2
    mov  [rbx + 2], ax
    mov  eax, r14d
    shr  eax, 4
    call cl_linux_hex_ucs2
    mov  [rbx + 4], ax
    mov  eax, r14d
    call cl_linux_hex_ucs2
    mov  [rbx + 6], ax

    mov  qword [rel cl_linux_var_size], CL_LINUX_LOADOPT_MAX
    lea  rcx, [rel cl_linux_boot_name]
    lea  rdx, [rel cl_efi_global_guid]
    lea  r8,  [rel cl_linux_var_attrs]
    lea  r9,  [rel cl_linux_var_size]
    FBO_FW_ENTER 48
    lea  rbx, [rel cl_linux_loadopt_buf]
    mov  [rsp + 32], rbx
    mov  rax, [rel runtime_services]
    call [rax + 0x48]
    FBO_FW_LEAVE 48
    test rax, rax
    ; A listed option that cannot be read (including BUFFER_TOO_SMALL) is
    ; unknown authority, not permission to choose a different volume. Refuse
    ; the transition instead of silently hiding a malformed/oversized peer.
    jnz  .variable_fail
    mov  rsi, [rel cl_linux_var_size]
    lea  rdi, [rel cl_linux_loadopt_buf]
    mov  edx, r14d
    call chainload_linux_consider_loadopt
.next_entry:
    inc  r13
    jmp  .entry_loop
.finish:
    call chainload_linux_candidates_finish
    jmp  .out
.no_match:
    mov  byte [rel cl_linux_fail_rc], 2
    mov  eax, 1
    jmp  .out
.variable_fail:
    mov  byte [rel cl_linux_fail_rc], 1
    mov  eax, 1
.out:
    add  rsp, 32
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; AL=nibble -> AX=uppercase UCS-2 hex character.
cl_linux_hex_ucs2:
    and  eax, 0x0F
    cmp  al, 10
    jb   .digit
    add  al, 'A' - 10
    movzx eax, al
    ret
.digit:
    add  al, '0'
    movzx eax, al
    ret

chainload_linux_candidates_reset:
    mov  byte [rel cl_linux_shim_count], 0
    mov  byte [rel cl_linux_grub_count], 0
    mov  byte [rel cl_linux_invalid_count], 0
    mov  byte [rel cl_linux_fail_rc], 0
    mov  byte [rel cl_linux_selected_kind], 0
    mov  word [rel cl_linux_selected_boot], 0
    mov  dword [rel cl_linux_dp_len], 0
    mov  byte [rel cl_linux_bootnext_armed], 0
    ret

; RDI=EFI_LOAD_OPTION, RSI=returned bytes, EDX=live Boot####.
; EAX=0 reject/ignore, 1 shim, 2 grub. The first candidate of each kind is
; copied whole; later candidates increment the count so finalize must refuse.
chainload_linux_consider_loadopt:
    push rbx
    push r12
    push r13
    push r14
    push r15
    sub  rsp, 32
    mov  r12, rdi                    ; blob base
    mov  r13, rdi
    add  r13, rsi                    ; blob end
    mov  ebx, edx                    ; dynamic Boot####
    xor  eax, eax

    cmp  byte [rel cl_linux_target_mode], 1
    je   .windows_description
    cmp  rsi, 20                    ; header + exact L"ubuntu" + NUL
    jb   .ignore
    test dword [r12], 1             ; LOAD_OPTION_ACTIVE
    jz   .ignore
    movzx eax, word [r12 + 6]
    or   al, 0x20
    cmp  ax, 'u'
    jne  .ignore
    movzx eax, word [r12 + 8]
    or   al, 0x20
    cmp  ax, 'b'
    jne  .ignore
    movzx eax, word [r12 + 10]
    or   al, 0x20
    cmp  ax, 'u'
    jne  .ignore
    movzx eax, word [r12 + 12]
    or   al, 0x20
    cmp  ax, 'n'
    jne  .ignore
    movzx eax, word [r12 + 14]
    or   al, 0x20
    cmp  ax, 't'
    jne  .ignore
    movzx eax, word [r12 + 16]
    or   al, 0x20
    cmp  ax, 'u'
    jne  .ignore
    cmp  word [r12 + 18], 0
    jne  .ignore
    lea  r14, [r12 + 20]
    jmp  .description_ready
.windows_description:
    cmp  rsi, 6 + CL_WINDOWS_DESC_BYTES
    jb   .ignore
    test dword [r12], 1
    jz   .ignore
    lea  rdi, [r12 + 6]
    lea  rsi, [rel cl_ucs2_windows_description]
    mov  ecx, CL_WINDOWS_DESC_BYTES / 2
    cld
    repe cmpsw
    jne  .ignore
    lea  r14, [r12 + 6 + CL_WINDOWS_DESC_BYTES]
.description_ready:
    movzx ecx, word [r12 + 4]       ; FilePathListLength
    test ecx, ecx
    jz   .reject
    cmp  ecx, CL_LINUX_DP_MAX
    ja   .reject
    mov  r15, r14
    add  r15, rcx
    cmp  r15, r13
    ja   .reject

    xor  r8d, r8d                   ; HardDrive offset + 1
    xor  r9d, r9d                   ; exact path kind
    mov  rdi, r14
.node_loop:
    lea  rax, [rdi + 4]
    cmp  rax, r15
    ja   .reject
    movzx ecx, word [rdi + 2]
    cmp  ecx, 4
    jb   .reject
    mov  rax, rdi
    add  rax, rcx
    cmp  rax, r15
    ja   .reject
    movzx edx, byte [rdi]
    cmp  dl, 0x7F
    je   .end_node
    test r9d, r9d
    jnz  .reject                     ; filename must be final non-END node
    cmp  dl, 0x04
    jne  .next_node
    cmp  byte [rdi + 1], 0x01
    je   .harddrive_node
    cmp  byte [rdi + 1], 0x04
    je   .filepath_node
    jmp  .next_node
.harddrive_node:
    cmp  ecx, 42                    ; UEFI HARDDRIVE_DEVICE_PATH
    jne  .reject
    test r8d, r8d
    jnz  .reject
    cmp  byte [rel cl_linux_target_mode], 1
    jne  .hd_offset
    cmp  dword [rdi + 4], 0         ; nonzero partition number
    je   .reject
    cmp  byte [rdi + 40], 2         ; GPT partition signature
    jne  .reject
    cmp  byte [rdi + 41], 2         ; GUID signature type
    jne  .reject
.hd_offset:
    mov  r8, rdi
    sub  r8, r14
    inc  r8d
    jmp  .next_node
.filepath_node:
    test r8d, r8d
    jz   .reject
    cmp  byte [rel cl_linux_target_mode], 1
    je   .windows_filepath
    cmp  ecx, CL_LINUX_FILE_NODE_LEN
    jne  .reject
    mov  r11, rdi
    lea  rdi, [rdi + 4]
    call cl_linux_exact_path_kind
    mov  rdi, r11
    test eax, eax
    jz   .reject
    mov  r9d, eax
    jmp  .next_node
.windows_filepath:
    cmp  ecx, CL_WINDOWS_FILE_NODE_LEN
    jne  .reject
    mov  r11, rdi
    lea  rdi, [rdi + 4]
    call cl_windows_exact_path
    mov  rdi, r11
    test eax, eax
    jz   .reject
    mov  r9d, 1                     ; reuse the unique selected-path slot
.next_node:
    movzx ecx, word [rdi + 2]
    add  rdi, rcx
    jmp  .node_loop
.end_node:
    cmp  byte [rdi + 1], 0xFF
    jne  .reject
    cmp  ecx, 4
    jne  .reject
    add  rdi, 4
    cmp  rdi, r15
    jne  .reject
    test r8d, r8d
    jz   .reject
    test r9d, r9d
    jz   .reject

    mov  ecx, r15d
    sub  ecx, r14d
    cmp  r9d, 1
    je   .capture_shim
    inc  byte [rel cl_linux_grub_count]
    cmp  byte [rel cl_linux_grub_count], 1
    jne  .accepted
    mov  [rel cl_linux_grub_len], ecx
    mov  eax, r8d
    dec  eax
    mov  [rel cl_linux_grub_hd_off], eax
    mov  [rel cl_linux_grub_boot], bx
    mov  rsi, r14
    lea  rdi, [rel cl_linux_grub_dp]
    cld                              ; pre-EBS DF is not an authority
    rep  movsb
    jmp  .accepted
.capture_shim:
    inc  byte [rel cl_linux_shim_count]
    cmp  byte [rel cl_linux_shim_count], 1
    jne  .accepted
    mov  [rel cl_linux_shim_len], ecx
    mov  eax, r8d
    dec  eax
    mov  [rel cl_linux_shim_hd_off], eax
    mov  [rel cl_linux_shim_boot], bx
    mov  rsi, r14
    lea  rdi, [rel cl_linux_shim_dp]
    cld
    rep  movsb
.accepted:
    mov  eax, r9d
    jmp  .out
.reject:
    ; Once an active option has asserted the exact OS vendor authority,
    ; malformed/unknown device-path data must poison the whole selection. It
    ; cannot be silently skipped in favor of a more convenient peer.
    inc  byte [rel cl_linux_invalid_count]
.ignore:
    xor  eax, eax
.out:
    add  rsp, 32
    pop  r15
    pop  r14
    pop  r13
    pop  r12
    pop  rbx
    ret

; RDI -> exact 48-byte UCS-2 payload. EAX=1 shim, 2 grub, 0 no match.
cl_linux_exact_path_kind:
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    mov  r8, rdi
    lea  rsi, [rel cl_ucs2_shim_path]
    mov  ecx, CL_LINUX_PATH_BYTES / 2
.shim_loop:
    movzx eax, word [rdi]
    movzx edx, word [rsi]
    cmp  ax, 'A'
    jb   .shim_a_folded
    cmp  ax, 'Z'
    ja   .shim_a_folded
    add  ax, 0x20
.shim_a_folded:
    cmp  dx, 'A'
    jb   .shim_b_folded
    cmp  dx, 'Z'
    ja   .shim_b_folded
    add  dx, 0x20
.shim_b_folded:
    cmp  ax, dx
    jne  .try_grub
    add  rdi, 2
    add  rsi, 2
    dec  ecx
    jnz  .shim_loop
    mov  eax, 1
    jmp  .done
.try_grub:
    mov  rdi, r8
    lea  rsi, [rel cl_ucs2_grub_path]
    mov  ecx, CL_LINUX_PATH_BYTES / 2
.grub_loop:
    movzx eax, word [rdi]
    movzx edx, word [rsi]
    cmp  ax, 'A'
    jb   .grub_a_folded
    cmp  ax, 'Z'
    ja   .grub_a_folded
    add  ax, 0x20
.grub_a_folded:
    cmp  dx, 'A'
    jb   .grub_b_folded
    cmp  dx, 'Z'
    ja   .grub_b_folded
    add  dx, 0x20
.grub_b_folded:
    cmp  ax, dx
    jne  .no
    add  rdi, 2
    add  rsi, 2
    dec  ecx
    jnz  .grub_loop
    mov  eax, 2
    jmp  .done
.no:
    xor  eax, eax
.done:
    pop  r8
    pop  rdi
    pop  rsi
    pop  rdx
    pop  rcx
    pop  rbx
    ret

; RDI -> exact Windows-owned FilePath payload, including UCS-2 NUL.
; The same bounded BootOrder/Boot#### parser owns identity and ambiguity for both
; Linux and Windows; this comparison never accepts a PaOS slot as Windows.
cl_windows_exact_path:
    push rcx
    push rdx
    push rsi
    push rdi
    lea  rsi, [rel cl_ucs2_windows_path]
    mov  ecx, CL_WINDOWS_PATH_BYTES / 2
.loop:
    movzx eax, word [rdi]
    movzx edx, word [rsi]
    cmp  ax, 'A'
    jb   .a_folded
    cmp  ax, 'Z'
    ja   .a_folded
    add  ax, 0x20
.a_folded:
    cmp  dx, 'A'
    jb   .b_folded
    cmp  dx, 'Z'
    ja   .b_folded
    add  dx, 0x20
.b_folded:
    cmp  ax, dx
    jne  .no
    add  rdi, 2
    add  rsi, 2
    dec  ecx
    jnz  .loop
    mov  eax, 1
    jmp  .done
.no:
    xor  eax, eax
.done:
    pop  rdi
    pop  rsi
    pop  rdx
    pop  rcx
    ret

; Refuse duplicates, bind a shim+grub pair to one exact HD node, prefer shim,
; and copy the complete selected FilePathList to a stable buffer.
chainload_linux_candidates_finish:
    cmp  byte [rel cl_linux_invalid_count], 0
    jne  .malformed
    cmp  byte [rel cl_linux_shim_count], 1
    ja   .ambiguous
    cmp  byte [rel cl_linux_grub_count], 1
    ja   .ambiguous
    cmp  byte [rel cl_linux_shim_count], 1
    jne  .grub_only
    cmp  byte [rel cl_linux_grub_count], 1
    jne  .source_shim
    lea  rsi, [rel cl_linux_shim_dp]
    mov  eax, [rel cl_linux_shim_hd_off]
    add  rsi, rax
    lea  rdi, [rel cl_linux_grub_dp]
    mov  eax, [rel cl_linux_grub_hd_off]
    add  rdi, rax
    mov  ecx, 42
    cld
    repe cmpsb
    jne  .ambiguous
.source_shim:
    lea  rsi, [rel cl_linux_shim_dp]
    mov  ecx, [rel cl_linux_shim_len]
    movzx r11d, word [rel cl_linux_shim_boot]
    mov  byte [rel cl_linux_selected_kind], 1
    jmp  .select
.grub_only:
    cmp  byte [rel cl_linux_grub_count], 1
    jne  .missing
    lea  rsi, [rel cl_linux_grub_dp]
    mov  ecx, [rel cl_linux_grub_len]
    movzx r11d, word [rel cl_linux_grub_boot]
    mov  byte [rel cl_linux_selected_kind], 2
.select:
    mov  [rel cl_linux_dp_len], ecx
    mov  [rel cl_linux_selected_boot], r11w
    lea  rdi, [rel cl_linux_selected_dp]
    cld
    rep  movsb
    mov  byte [rel cl_linux_fail_rc], 0
    xor  eax, eax
    ret
.ambiguous:
    mov  byte [rel cl_linux_fail_rc], 3
    mov  eax, 1
    ret
.malformed:
    mov  byte [rel cl_linux_fail_rc], 6
    mov  eax, 1
    ret
.missing:
    mov  byte [rel cl_linux_fail_rc], 2
    mov  eax, 1
    ret

%endmacro
