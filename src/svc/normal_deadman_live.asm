%include "core/abi/runtime_progress.inc"
;; MODULE svc/normal_deadman_live
;; LAYER 5
;; EXPORTS boot_d4_deadman_live, boot_d4_command_stall_control, boot_d4_arm_declare
;; IMPORTS core/normal_deadman, core/time, core/smp, core/idt, svc/command, svc/command_auth, boot/boot_v2_handoff, boot/boot_v2_health, boot/chainload, boot/smbios, boot/header, boot/serial, fs/storage_access, svc/command_bootmenu
;; CAPS
;; OWNER saga:boot
;; The D4 runtime arm (rc-root 2026-11-21 13:02 (d), 13:24 (1) option b): the
;; lab profile alone (PAOS_LAB_CHANNEL) compiles every line below; a shipped
;; build assembles it to the three-byte stub at the end. No build-time budget
;; remains: a remote owner "D4ARM <ms>" (AUTH2 or LAB1) sets this boot's budget
;; and one pending stall, both in RAM only. Ordinary lab boots never send it,
;; so their budget stays 0: no lease, no stall.
%ifdef PAOS_LAB_CHANNEL
NORMAL_DEADMAN_BUDGET_MAX_MS equ 600000
D4ARM_RC_OWNER    equ 1                ; not an admitted remote UDP owner ticket (AUTH2 or LAB1)
D4ARM_RC_BUDGET   equ 2                ; budget outside 1..600000 ms
D4ARM_RC_ONCE     equ 3                ; already armed this boot, or a lease is live
D4ARM_RC_ELIGIBLE equ 4                ; not an eligible mutable Manager Normal attempt
D4ARM_RC_IDENTITY equ 5                ; SMBIOS unresolved or the MSI board (MS-7E19)
; No new reset policy. Its one firmware write, the D4 stall BootNext arm below,
; runs inside the owner ticket's existing grant. A chosen budget must cover
; every admitted legitimate command for the rest of this boot.
boot_d4_deadman_live:
    mov esi,[rel normal_deadman_budget_ms]
    test esi,esi
    jz .out                            ; no D4ARM this boot: nothing runs
    call boot_d4_deadman_eligible
    test eax,eax
    jz .out
    call tsc_now
    mov rdi,rax
    cmp byte [rel normal_deadman_state],0
    jne .heartbeat
    mov rax,[rel tsc_khz]               ; calibrated cycles per millisecond
    mov esi,[rel normal_deadman_budget_ms]
    mul rsi
    test rdx,rdx
    jnz .out
    test rax,rax
    jle .out                           ; zero / bit63 set cannot arm
    mov rsi,rax
    jmp normal_deadman_arm
.heartbeat:
    jmp normal_deadman_heartbeat
.out:
    xor eax,eax
    ret

; D4ARM <budget_ms> (RDI=req, RSI=resp). Registered on lab builds only, cap
; MUTATE + destructive, so the remote gate needs an exact owner ticket with
; its cap, sequence and replay floor (AUTH2), or a LAB1 one (no LAB_DENY_CAPS
; word). This handler also requires that ticket to be a remote UDP owner one
; in VALID or CONSUMED state: console, injected, SSH and non-owner callers
; cannot arm (rc-root 11-21 13:24 (1) option b). Refusals (RSP_VAL = rc):
; one arm per boot, budget 1..600000, an eligible attempt (as the lease's own
; first arm requires) and a resolved non-MSI identity (as the BootNext arm).
; Sets the RAM budget, then the one pending stall; the next idle sweep arms
; the lease. Nothing is written to firmware or disk here.
boot_d4_arm_declare:
    lea rdi,[rel str_d4arm_verb]
    lea rsi,[rel cmd_verb_d4arm]
    mov rdx,CMD_AUTH_CAP_MUTATE
    mov ecx,ARGT_U64
    xor r8,r8
    mov r9d,1                          ; destructive: never on the public floor
    call command_register_verb
    ret

cmd_verb_d4arm:
    call cmd_handler_prologue
    push rbx
    push r12
    push r13
    mov r12,rdi
    mov r13,rsi
    mov ebx,D4ARM_RC_OWNER
    cmp byte [rel command_auth_remote_active],1
    jne .refuse
    cmp qword [r12+REQ_SOURCE],CMD_SOURCE_UDP
    jne .refuse
    mov rdi,r12
    call command_auth_ticket_owner
    cmp eax,1
    jne .refuse
    mov rax,[rel command_auth_remote_ticket]
    test rax,rax
    jz .refuse
    cmp qword [rax+AUTH_T_STATE],AUTH_TS_VALID
    je .owner_ok
    cmp qword [rax+AUTH_T_STATE],AUTH_TS_CONSUMED
    jne .refuse                        ; SSH, injected and every other state
.owner_ok:
    mov ebx,D4ARM_RC_BUDGET
    mov rax,[r12+REQ_ARG]
    test rax,rax
    jz .refuse
    cmp rax,NORMAL_DEADMAN_BUDGET_MAX_MS
    ja .refuse
    mov ebx,D4ARM_RC_ONCE
    cmp byte [rel d4_arm_used],0
    jne .refuse
    cmp byte [rel normal_deadman_state],0
    jne .refuse
    mov ebx,D4ARM_RC_IDENTITY
    cmp byte [rel smbios_identity_resolved],1
    jne .refuse
    cmp dword [rel smbios_identity_state],SMB_ST_OK
    jne .refuse
    lea rdi,[rel smbios_sys_product]
    call d4_bn_msi_text
    test eax,eax
    jnz .refuse
    lea rdi,[rel smbios_board_product]
    call d4_bn_msi_text
    test eax,eax
    jnz .refuse
    mov ebx,D4ARM_RC_ELIGIBLE
    call boot_d4_deadman_eligible
    test eax,eax
    jz .refuse
    mov rax,[r12+REQ_ARG]
    mov byte [rel d4_arm_used],1       ; one D4ARM per boot, armed or not after this
    mov [rel normal_deadman_budget_ms],eax
    mov byte [rel d4_arm_pending],1    ; after the budget: the stall needs both
    mov [r13+RSP_VAL],rax
    mov qword [r13+RSP_CODE],CMDE_OK
    lea rdi,[rel str_d4arm_armed]
    call serial_string
    mov rdi,[r13+RSP_VAL]
    call serial_hex64
    lea rdi,[rel str_d4arm_armed_marker]
    call serial_string
    jmp .out
.refuse:
    mov [r13+RSP_VAL],rbx
    mov qword [r13+RSP_CODE],CMDE_BUSY
    lea rdi,[rel str_d4arm_refused]
    call serial_string
    mov edi,ebx
    call serial_hex64
    lea rdi,[rel str_d4arm_refused_marker]
    call serial_string
.out:
    pop r13
    pop r12
    pop rbx
    ret

; First arm requires actual successful strong-health SetVariable publication,
; a full Manager-owned Normal identity and the existing metal-only reset gate.
; HOST stand-ins can exercise branches, not EFI durability or actual reset.
boot_d4_deadman_eligible:
    cmp byte [rel pbm_manager_launch],1
    jne .no
    test byte [rel pbm_flags],PBM_HF_MUTABLE_ATTEMPT
    jz .no
    cmp byte [rel pbm_profile],PBM_PROFILE_NORMAL
    jne .no
    movzx eax,byte [rel pbm_entry]
    cmp eax,PBM_ENTRY_PAOS_A
    je .slot
    cmp eax,PBM_ENTRY_PAOS_B
    jne .no
.slot:
    cmp byte [rel pbm_strong_health_published],1
    jne .no
    cmp qword [rel pbm_manager_sequence],0
    je .no
    cmp qword [rel pbm_attempt_nonce],0
    je .no
    mov rax,[rel pbm_payload_sha]
    or rax,[rel pbm_payload_sha+8]
    or rax,[rel pbm_payload_sha+16]
    or rax,[rel pbm_payload_sha+24]
    jz .no
    cmp byte [rel fault_warmreset_armed],1
    jne .no
    cmp qword [rel fault_demote_hook],0
    je .no
    cmp qword [rel tsc_khz],0
    je .no
    pushfq
    pop rax
    test eax,(1 << 9)
    jz .no
    call smp_current_logical
    test eax,eax
    jnz .no
    mov eax,1
    ret
.no:
    xor eax,eax
    ret

; Dispatcher selects only the exact remote OWNER-authenticated startup C7HEALTH
; AFTER registry authorization/admission, before its real handler. Preliminary
; public discovery/security/auth-floor reads never enter this fixture.
; The actual command stops making progress with IF still on. IRQ owns expiry;
; no synthetic health, recovery, fault record or tick/heartbeat is fabricated.
boot_d4_command_stall_control:
    call boot_d4_deadman_eligible
    test eax,eax
    jz .out
    cmp byte [rel normal_deadman_state],1
    jne .out
    cmp byte [rel d4_arm_pending],1    ; one stall per D4ARM
    jne .out
    mov byte [rel d4_arm_pending],0    ; consumed before the arm, whatever follows
    call boot_d4_stall_bootnext_arm    ; deadman reset re-enters this route, not Windows
    test eax,eax
    jnz .out                           ; refused: no stall. A lease that lapsed inside the arm's
                                       ; interrupts-off window still resets when they return, with
                                       ; no BootNext (the outcome before the arm existed)
.stall:
    pause
    jmp .stall
.out:
    ret

; D4 evidence path (b'', rc-root 2026-11-21 03:21). The deadman's warm reset
; must reach a native PaOS boot before any OS, or the CRID RAM record it
; projects is lost. So, immediately before the stall and only here, arm the
; one-shot firmware BootNext = BootCurrent (the route this boot came in on).
; The fatal path stays EFI-free; firmware consumes BootNext on that reset.
;   - Compiled only in the lab profile, run only after a D4ARM; the call site above is the
;     only caller. bm_bootnext_gate's check is made directly, under this
;     caller's own audit tag (d4_stall_bootnext) and with no BOOT-verb grant:
;     C7HEALTH's request intent is SPECIAL only for a verified OWNER ticket,
;     and a granted EFI_GLOBAL BootNext write is audited [storage.nvram.special].
;   - Refused, with no write, on the MSI board (SMBIOS MS-7E19) and when the
;     SMBIOS identity is unresolved.
;   - BootCurrent's own Boot#### FilePathList must contain \EFI\PaOS\.
;   - BootNext must be absent first. If the write or its readback fails,
;     this routine deletes BootNext (absent was proven just above on the BSP)
;     and does not stall. This deliberately differs from
;     chainload_manager_set_bootnext_verified, which leaves a mismatched
;     readback alone as foreign (see boot_maintenance_sources.md). So every exit that does not stall leaves BootNext
;     as it found it, or reports rc=7 when the delete cannot be confirmed.
;   - IF is off across the runtime calls so the deadman IRQ cannot take its
;     CF9 inside a firmware variable write; the stall itself runs IF-on.
; -> EAX 0 armed and read back / 1 refused (d4_bn_rc names the step).
; Preserves every register except RAX.
D4_BN_OPT_MAX     equ 2048
D4_BN_DIR_BYTES   equ 20                ; UCS-2 "\EFI\PaOS\" without the NUL
boot_d4_stall_bootnext_arm:
    push rbp
    mov rbp,rsp
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    pushfq
    and rsp,-16                        ; the MS-ABI calls need 16 bytes whatever the caller had
    mov byte [rel d4_bn_rc],1
    cmp byte [rel smbios_identity_resolved],1
    jne .refused
    cmp dword [rel smbios_identity_state],SMB_ST_OK
    jne .refused
    lea rdi,[rel smbios_sys_product]
    call d4_bn_msi_text
    test eax,eax
    jnz .refused
    lea rdi,[rel smbios_board_product]
    call d4_bn_msi_text
    test eax,eax
    jnz .refused
    mov byte [rel d4_bn_rc],2
    cmp byte [rel pbm_try_media],1
    je .refused
    cmp byte [rel pbm_runtime_code_mapped],1
    jne .refused
    cmp qword [rel runtime_services],0
    je .refused
    mov byte [rel d4_bn_rc],3
    call storage_access_request_intent
    mov edx,eax
    lea rdi,[rel cl_efi_global_guid]   ; bm_bootnext_gate's own check, under this caller's audit tag;
    lea rsi,[rel cl_linux_bootnext_name] ; no BOOT-verb grant is recorded (RCX/RSI/RDI saved above)
    lea rcx,[rel str_d4_bn_nvg_tag]
    call storage_access_nvram_require
    test rax,rax
    jnz .refused
    cli
    mov byte [rel d4_bn_rc],4
    call chainload_manager_require_bootnext_absent
    test eax,eax
    jnz .refused
    mov byte [rel d4_bn_rc],5
    call d4_bn_current_paos_option
    test eax,eax
    jnz .refused
    mov byte [rel d4_bn_rc],6
    mov ax,[rel d4_bn_current]
    mov [rel cl_manager_selected_boot],ax
    call chainload_manager_set_bootnext_verified
    test eax,eax
    jnz .undo
    mov byte [rel d4_bn_rc],0
    mov byte [rel d4_bn_armed],1
    lea rdi,[rel str_d4_bn_armed]
    call serial_string
    movzx edi,word [rel d4_bn_current]
    call serial_hex64
    lea rdi,[rel str_d4_bn_armed_marker]
    call serial_string
    xor eax,eax
    jmp .out
.undo:
    call chainload_linux_clear_bootnext
    call chainload_manager_require_bootnext_absent
    test eax,eax
    jz .refused
    mov byte [rel d4_bn_rc],7          ; delete not confirmed: reported, never stalled
.refused:
    lea rdi,[rel str_d4_bn_refused]
    call serial_string
    movzx edi,byte [rel d4_bn_rc]
    call serial_hex64
    lea rdi,[rel str_d4_bn_refused_marker]
    call serial_string
    mov eax,1
.out:
    lea rsp,[rbp-96]                   ; 11 saved registers + flags below rbp
    popfq                              ; restores the caller's IF
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rbp
    ret

; d4_bn_msi_text(RDI=NUL-terminated SMBIOS copy) -> EAX 1 when it contains MS-7E19.
d4_bn_msi_text:
    push rbx
    push rdi
    mov rbx,rdi
.scan:
    cmp byte [rbx],0
    je .absent
    lea rdi,[rbx]
    lea rsi,[rel str_d4_bn_msi_board]
    xor ecx,ecx                        ; prefix match at this position
    call smbios_text_match
    test eax,eax
    jnz .done
    inc rbx
    mov rax,rbx
    sub rax,[rsp]
    cmp rax,SMB_STR_MAX
    jb .scan
.absent:
    xor eax,eax
.done:
    pop rdi
    pop rbx
    ret

; d4_bn_current_paos_option -> EAX 0: d4_bn_current = BootCurrent and its
; Boot#### FilePathList contains \EFI\PaOS\ / 1 otherwise. Caller is aligned.
d4_bn_current_paos_option:
    push rbx
    push r12
    push r13
    sub rsp,48
    mov qword [rel d4_bn_size],2
    lea rcx,[rel d4_bn_bootcurrent_name]
    lea rdx,[rel cl_efi_global_guid]
    lea r8,[rel d4_bn_attrs]
    lea r9,[rel d4_bn_size]
    lea rax,[rel d4_bn_current]
    mov [rsp+32],rax
    mov rax,[rel runtime_services]
    RUNTIME_PROGRESS 102, 3 ; EFI before; scalar site only
    call [rax+0x48]                    ; GetVariable(BootCurrent)
    RUNTIME_PROGRESS 102, 4 ; EFI after; original status preserved
    test rax,rax
    jnz .no
    cmp qword [rel d4_bn_size],2
    jne .no
    movzx eax,word [rel d4_bn_current]
    lea rdi,[rel d4_bn_option_name+14] ; last of the four UCS-2 hex digits
    mov ecx,4
.hex:
    mov edx,eax
    and edx,15
    add edx,'0'
    cmp edx,'9'
    jbe .digit
    add edx,'A'-'9'-1                  ; Boot#### digits are upper-case hex
.digit:
    mov [rdi],dx
    sub rdi,2
    shr eax,4
    dec ecx
    jnz .hex
    mov qword [rel d4_bn_size],D4_BN_OPT_MAX
    lea rcx,[rel d4_bn_option_name]
    lea rdx,[rel cl_efi_global_guid]
    lea r8,[rel d4_bn_attrs]
    lea r9,[rel d4_bn_size]
    lea rax,[rel d4_bn_option]
    mov [rsp+32],rax
    mov rax,[rel runtime_services]
    RUNTIME_PROGRESS 103, 3 ; EFI before; scalar site only
    call [rax+0x48]                    ; GetVariable(Boot####)
    RUNTIME_PROGRESS 103, 4 ; EFI after; original status preserved
    test rax,rax
    jnz .no
    mov r12,[rel d4_bn_size]           ; EFI_LOAD_OPTION bytes
    cmp r12,D4_BN_OPT_MAX
    ja .no
    lea rsi,[rel d4_bn_option]
    mov ebx,6                          ; Attributes(4) + FilePathListLength(2)
.desc:
    lea rax,[rbx+2]
    cmp rax,r12
    ja .no
    movzx eax,word [rsi+rbx]
    add ebx,2
    test eax,eax
    jnz .desc
    movzx eax,word [rsi+4]
    lea r13,[rbx+rax]                  ; end of FilePathList
    cmp r13,r12
    ja .no
.path:
    lea rax,[rbx+D4_BN_DIR_BYTES]
    cmp rax,r13
    ja .no
    lea rdi,[rsi+rbx]
    lea rdx,[rel d4_bn_paos_dir]
    xor ecx,ecx
.cmp:
    mov al,[rdi+rcx]
    cmp al,[rdx+rcx]
    jne .next
    inc ecx
    cmp ecx,D4_BN_DIR_BYTES
    jb .cmp
    xor eax,eax
    jmp .out
.next:
    add ebx,2
    jmp .path
.no:
    mov eax,1
.out:
    add rsp,48
    pop r13
    pop r12
    pop rbx
    ret

align 2                                ; CHAR16 names handed to GetVariable (char16_align_check)
d4_bn_bootcurrent_name: dw 'B','o','o','t','C','u','r','r','e','n','t',0
d4_bn_option_name:      dw 'B','o','o','t','0','0','0','0',0
d4_bn_paos_dir:         dw '\','E','F','I','\','P','a','O','S','\'
str_d4_bn_msi_board:    db 'MS-7E19',0
str_d4_bn_armed:        db "[PAOS64] d4: stall BootNext armed boot=", 0
str_d4_bn_armed_marker: db " [d4.stall.bootnext.armed]", 13, 10, 0
str_d4_bn_refused:      db "[PAOS64] d4: stall BootNext refused, no stall rc=", 0
str_d4_bn_refused_marker: db " [d4.stall.bootnext.refused]", 13, 10, 0
str_d4_bn_nvg_tag:      db "d4_stall_bootnext", 0
align 8
d4_bn_size:    dq 0
d4_bn_attrs:   dq 0
d4_bn_current: dw 0
d4_bn_rc:      db 0                    ; 1 identity 2 runtime 3 gate 4 present 5 route 6 write 7 undo
d4_bn_armed:   db 0
align 8
d4_bn_option:  times D4_BN_OPT_MAX db 0
str_d4arm_verb:           db "D4ARM",0
str_d4arm_armed:          db "[PAOS64] d4: D4ARM budget_ms=",0
str_d4arm_armed_marker:   db " [d4.arm.pending]",13,10,0
str_d4arm_refused:        db "[PAOS64] d4: D4ARM refused rc=",0
str_d4arm_refused_marker: db " [d4.arm.refused]",13,10,0
normal_deadman_budget_ms: dd 0         ; 0 = off; set once by D4ARM, RAM only
d4_arm_used:    db 0
d4_arm_pending: db 0
%else
; Shipped profile: the same three-byte stub the compile-time default left, so a
; shipped image is byte-identical to the one before the runtime arm. No caller.
boot_d4_deadman_live:
    xor eax,eax
    ret
%endif
