;; MODULE fs/data_config_authority
;; LAYER 4
;; EXPORTS data_config_write_session_guarded, data_config_bind_provisioned, data_config_acquire_provisioned, data_config_write_learned, data_config_write_local_guarded, data_config_write_app_guarded, data_config_write_documents, data_config_write_updates_guarded, data_config_write_daily_guarded, data_config_write_terminal_network_guarded, data_config_node_identity_snapshot, data_config_read_node_identity_fresh, data_config_create_node_identity_guarded
;; IMPORTS fs/data_config_provider, fs/fat32_disk, fs/vol_owner_data, fs/storage_access, fs/blockdev, fs/vfs, sec/node_identity_reserved, core/lib/mem
;; CAPS
;; OWNER saga:fs_wave
;; CONTEXT: bsp_only
; Included by the sole DATA provider. No serialized or caller request grant.

; Read binding from the current sealed role, never a compiled descriptor.
; Reuse a live sealed binding without retiring unrelated config/app tokens.
; Only an already unusable binding may enter the existing full sealed probe.
data_config_acquire_provisioned:          ; RDI=out112 ->0/-1/-2
    push r12
    mov r12,rdi
    test r12,r12
    jz .no
    lea rdi,[rel fd_data_binding]
    call data_config_current
    test rax,rax
    jnz .bind
    call fd_data_role_current
    test rax,rax
    jnz .no
    mov rdi,r12
    lea rsi,[rel fd_data_binding]
    mov edx,FD_DATA_TOKEN
    call memcpy
    xor eax,eax
    jmp .out
.bind:
    mov rdi,r12
    call data_config_bind_provisioned
    jmp .out
.no:
    mov rax,-1
.out:
    pop r12
    ret

data_config_bind_provisioned:             ; RDI=out112
    push rbx
    push r12
    push r13
    sub rsp, 128
    mov r12, rdi
    test r12, r12
    jz .no
    mov rdi, rsp
    call vol_owner_data_identity
    test eax, eax
    jnz .no
    mov rdi, rsp
    call fd_data_select_sealed
    test rax, rax
    js .out
    mov r13, [rel vfs_disk_handle]
    mov edi, r13d
    call vol_owner_data_bind
    test rax, rax
    jz .no
    mov rbx, rax
    ; Role may have changed while probing. Compare the complete sealed identity.
    lea rdi, [rsp + 64]
    call vol_owner_data_identity
    test eax, eax
    jnz .no
    mov rdi, rsp
    lea rsi, [rsp + 64]
    mov edx, 64
    call memcmp
    test rax, rax
    jnz .no
    lea rdi, [rel fd_selected_ctx + FD_DISK_GUID]
    mov rsi, rsp
    mov edx, 32
    call memcmp
    test rax, rax
    jnz .no
    mov eax, [rel fd_selected_ctx + FD_VOLUME_ID]
    cmp eax, [rsp + 48]
    jne .no
    ; Construct descriptor56 from the verified selected BPB and sealed identity.
    lea rdi, [rsp + 64]
    mov rsi, rsp
    mov edx, 32
    call memcpy
    mov rax, [rsp + 40]
    mov [rsp + 96], rax
    mov eax, [rel fd_selected_ctx + FD_CLUSTER_COUNT]
    mov edx, [rel fd_selected_ctx + FD_SPC]
    imul rax, rdx
    mov [rsp + 104], rax
    mov eax, [rsp + 48]
    mov [rsp + 112], eax
    mov dword [rsp + 116], 0
    mov edi, r13d
    lea rsi, [rsp + 64]
    mov rdx, r12
    call fd_data_bind_common
    test rax, rax
    jnz .out
    mov [rel fd_data_owned_token], rbx
    call fd_data_role_current
    test rax, rax
    jz .out
    mov dword [rel fd_data_ctx + FD_MOUNTED], 0
.no:
    mov rax, -1
.out:
    add rsp, 128
    pop r13
    pop r12
    pop rbx
    ret

; Private selector entrance. Its arguments are obtained AGAIN from the sealed
; role in this call, then enter the same complete clone/GPT/BPB selector body.
fd_data_select_sealed:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp, 56
    sub rsp, 64
    mov rdi, rsp
    call vol_owner_data_identity
    test eax, eax
    jnz .no
    mov r14, [rsp + 32]
    mov r15, [rsp + 40]
    ; Copy the GUID into stable private storage for the common selector.
    lea rdi, [rel fd_data_select_guid]
    lea rsi, [rsp + 16]
    mov edx, 16
    call memcpy
    add rsp, 64
    call fd_ro_diag_reset
    lea r12, [rel fd_data_select_guid]
    mov [rsp + 32], r12
    mov r13d, -1                         ; no compiled maximum assertion
    jmp fat32_disk_select_ro_exact.authorized
.no:
    add rsp, 64
    jmp fat32_disk_select_ro_exact.auth

 ; Read-only exact sealed-role/journal snapshot. RDI=token112 ->0,RDX=namespace.
; No grant, recovery, namespace mutation or caller-selected name.
data_config_node_identity_snapshot:
    sub rsp,8
    cmp byte [rel fd_data_active],0
    jne .no
    cmp dword [rel fd_data_ctx+FD_TX_BUSY],0
    jne .no
    cmp dword [rel fd_cp_phase],FD_CP_IDLE
    jne .no
    call data_config_current
    test rax,rax
    jnz .out
    call fd_data_role_current
    test rax,rax
    jnz .out
    lea rdi,[rel fd_data_ctx]
    call fd_read_cache_drop
    call fd_data_clean_root
    test rax,rax
    jnz .out
    mov rdx,[rel fd_data_ctx+FD_NAMESPACE_GEN]
    jmp .out
.no:
    mov rax,-1
.out:
    add rsp,8
    ret

 ; Fixed fresh read; no cache equality masquerading as independent media views.
; RDI=token112,RDX=out288 ->length/-4/-1. All pending journals still refuse.
data_config_read_node_identity_fresh:
    push r12
    push r13
    sub rsp,8
    mov r12,rdi
    mov r13,rdx
    call data_config_node_identity_snapshot
    test rax,rax
    jnz .out
    lea rdi,[rel fd_data_ctx]
    call fd_read_cache_drop
    mov rdi,r12
    lea rsi,[rel fd_data_node]
    mov rdx,r13
    mov ecx,FD_DATA_NODE_MAX
    call data_config_read
.out:
    add rsp,8
    pop r13
    pop r12
    ret

; No caller name, checker, PID or authority tuple can widen this entry.
data_config_create_node_identity_guarded:
    lea rdi,[rel nis_data_token]
    lea rdx,[rel nis_data_record]
    mov ecx,FD_DATA_NODE_MAX
    lea rsi,[rel fd_data_node]
    xor r8d,r8d
    xor r9d,r9d
    xor r11d,r11d
    mov r10d,9
    jmp fd_data_write_common

data_config_write_learned:
    mov r10d, 1
    jmp fd_data_write_common

; Only sec/data_config_local's fixed live checker may call this internal ABI.
; R11=immutable checker; no pointer/authority is stored beyond this operation.
data_config_write_local_guarded:
    mov r10d, 2
    jmp fd_data_write_common

; Only sec/data_config_local's fixed Updates checker enters mode5. Its unique
; policy class cannot be written by request/local/app/learned/documents modes.
data_config_write_updates_guarded:
    mov r10d, 5
    jmp fd_data_write_common

; Sole fixed daily-consent wrapper. Mode6 is confined to UPDAILY.CFG,
; independent of the old UPDATE.CFG writer and every public/request mode.
data_config_write_daily_guarded:
    mov r10d, 6
    jmp fd_data_write_common

; Private fixed session manifest purpose. Its native caller supplies its fixed
; owner/epoch checker; no public/request/local mode can write these filenames.
data_config_write_session_guarded:
    mov r10d,8
    jmp fd_data_write_common

; Private native entry for the dedicated provider-policy writer. R11 is its
; fixed synchronous checker, never a guest/request-supplied callback. No current
; product caller: actual Settings Save/store composition is a separate unit.
data_config_write_terminal_network_guarded:
    mov r10d, 7
    jmp fd_data_write_common

; Only sec/app_store_authority supplies the fixed checker. R8=intent, R9=op.
data_config_write_app_guarded:
    mov r10d, 3
    jmp fd_data_write_common

; Fixed native creator checker, never an arbitrary supplied callback. R8/R9
; are the creator's frozen request tuple; mode4 cannot write any other store.
data_config_write_documents:
    lea r11,[rel public_documents_write_check]
    mov r10d,4
    jmp fd_data_write_common

; R10 mode, RDI=name, R8/R9=captured local tuple, R11=live checker.
; Preserve the operation's arguments and mode until the common body saves them.
fd_data_authorize_start:
    push r8
    push r9
    push r10
    push r11
    test r10d, r10d
    jz .request
    test rdi, rdi
    jz .no
    push rdi
    call fd_data_policy
    pop rdi
    mov r10, [rsp + 8]
    cmp r10d, 1
    jne .local
    cmp eax, FD_DATA_MAX
    jne .no
    jmp .role
.local:
    cmp r10d,9
    je .node
    cmp r10d,8
    je .session
    cmp r10d, 7
    je .terminal
    cmp r10d, 6
    je .daily
    cmp r10d, 5
    je .updates
    cmp r10d, 4
    je .docs
    cmp r10d, 3
    je .app
    cmp r10d, 2
    jne .no
    cmp eax, 1024
    jne .no
    jmp .checked
.node:
    cmp eax,FD_DATA_NODE_CLASS
    jne .no
    call node_identity_store_first_create_current
    test rax,rax
    jnz .out
    mov rax,[rel nis_data_namespace]
    cmp rax,[rel fd_data_ctx+FD_NAMESPACE_GEN]
    jne .no
    jmp .role
.session:
    cmp eax,FD_DATA_SESSION_CLASS
    jne .no
    jmp .checked
.terminal:
    cmp eax, FD_DATA_TERMINAL_CLASS
    jne .no
    jmp .checked
.daily:
    cmp eax, FD_DATA_DAILY_CLASS
    jne .no
    jmp .checked
.updates:
    cmp eax, FD_DATA_UPDATES_MAX
    jne .no
    jmp .checked
.app:
    cmp eax, FD_DATA_APP_MAX
    jne .no
    ; Role precedes the app checker; repeat after it before admission.
    call fd_data_role_current
    test rax, rax
    jnz .out
    lea rdx, [rel fd_data_binding]
    jmp .checked
.docs:
    cmp eax,FD_DATA_DOC_MAX
    jne .no
    call fd_data_role_current
    test rax,rax
    jnz .out
.checked:
    mov r11, [rsp]
    mov r9, [rsp + 16]
    mov r8, [rsp + 24]
    test r11, r11
    jz .no
    call r11
    test rax, rax
    jnz .out
.role:
    call fd_data_role_current
    jmp .out
.request:
    ; App records require their fixed physical-intent route, even for requests.
    test rdi, rdi
    jz .no
    call fd_data_policy
    cmp eax,FD_DATA_NODE_CLASS
    je .no
    cmp eax,FD_DATA_SESSION_CLASS
    je .no
    cmp eax, FD_DATA_TERMINAL_CLASS
    je .no
    cmp eax, FD_DATA_DAILY_CLASS
    je .no
    cmp eax, FD_DATA_UPDATES_MAX
    je .no
    cmp eax, FD_DATA_DOC_MAX
    je .no
    cmp eax, FD_DATA_APP_MAX
    je .no
    call fd_scratch_owner
    jmp .out
.no:
    mov rax, -1
.out:
    pop r11
    pop r10
    pop r9
    pop r8
    ret

fd_data_role_current:
    mov rdi, [rel fd_data_ctx + FD_DEV]
    mov rsi, [rel fd_data_ctx + FD_PART_LBA]
    mov rdx, [rel fd_data_ctx + FD_PART_SECTORS]
    mov rcx, [rel fd_data_owned_token]
    test rcx, rcx
    jz .no
    call vol_owner_data_check
    test eax, eax
    jnz .no
    xor eax, eax
    ret
.no:
    mov rax, -1
    ret

fd_data_authorize_effect:
    cmp dword [rel fd_data_mode],9
    je .node
    cmp dword [rel fd_data_mode],8
    je .checked
    cmp dword [rel fd_data_mode], 7
    je .checked
    cmp dword [rel fd_data_mode], 6
    je .checked
    cmp dword [rel fd_data_mode], 5
    je .checked
    cmp dword [rel fd_data_mode], 0
    je fd_scratch_owner
    cmp dword [rel fd_data_mode], 1
    je fd_data_role_current
    cmp dword [rel fd_data_mode], 4
    je .checked
    cmp dword [rel fd_data_mode], 3
    je .app
    cmp dword [rel fd_data_mode], 2
    jne .no
    jmp .checked
.node:
    ; First enrollment has no recovery authority. An uncertain physical result
    ; ends this operation, including the copy engine's best-effort cleanup.
    cmp byte [rel fd_data_io_failed],0
    jne .no
    cmp byte [rel fd_data_node_invalid],0
    jne .no
    mov rax,[rel fd_data_node_namespace]
    cmp rax,[rel fd_data_ctx+FD_NAMESPACE_GEN]
    jne .no
    call node_identity_store_first_create_current
    test rax,rax
    jnz .no
    jmp fd_data_role_current
.app:
    call fd_data_role_current
    test rax, rax
    jnz .no
    lea rdx, [rel fd_data_binding]
.checked:
    mov r8, [rel fd_data_local_pid]
    mov r9, [rel fd_data_local_authority]
    mov rax, [rel fd_data_local_check]
    test rax, rax
    jz .no
    call rax
    test rax, rax
    jnz .no
    jmp fd_data_role_current
.no:
    mov rax, -1
    ret

fd_data_owned_begin:
    call fd_data_authorize_effect
    test rax, rax
    jnz .no
    mov rdi, [rel fd_data_ctx + FD_DEV]
    mov rsi, [rel fd_data_ctx + FD_PART_LBA]
    mov rdx, [rel fd_data_ctx + FD_PART_SECTORS]
    mov rcx, [rel fd_data_owned_token]
    call storage_access_owned_op_begin
    test rax, rax
    jz .no
    mov [rel fd_data_owned_op], rax
    xor eax, eax
    ret
.no:
    mov rax, -1
    ret

fd_data_authority_end:
    mov rdi, [rel fd_data_owned_op]
    call storage_access_owned_op_end
    mov qword [rel fd_data_owned_op], 0
    mov dword [rel fd_data_mode], 0
    mov qword [rel fd_data_local_pid], 0
    mov qword [rel fd_data_local_authority], 0
    mov qword [rel fd_data_local_check], 0
    mov qword [rel fd_data_node_namespace],0
    mov byte [rel fd_data_node_invalid],0
    ret

; Called only at the central physical write, after its per-effect gate.
; R12=context, IO arguments preserved on generic return; R11D=owned offer.
fd_data_owned_write:
    push rdi
    mov rdi, r12
    call fd_data_context
    pop rdi
    test eax, eax
    jz .generic
    cmp byte [rel fd_data_active], 1
    jne .generic
    cmp dword [rel fd_data_mode], 0
    je .generic
    mov r8, [rel fd_data_owned_op]
    call blk_write_owned
    mov r11d, 1                          ; even failure: never generic fallback
    ret
.generic:
    xor r11d, r11d
    ret

 ; Called only by fd_invalidate_caches, immediately BEFORE its actual increment.
; Preserve every register/flag. It grants nothing; unexpected generation or an
; unrelated context makes the fixed identity operation refuse at its next gate.
fd_data_node_namespace_advance:
    pushfq
    push rax
    cmp byte [rel fd_data_active],1
    jne .out
    cmp dword [rel fd_data_mode],9
    jne .out
    lea rax,[rel fd_data_ctx]
    cmp rdi,rax
    je .match
    lea rax,[rel fd_dir_ctx]
    cmp rdi,rax
    jne .out
    lea rax,[rel fd_data_ctx]
    cmp [rel fd_dir_owner],rax
    jne .bad
    ; The locked directory view has its own cache counter. Only the actual
    ; DATA root counter is the captured transaction namespace.
    jmp .out
.match:
    mov rax,[rel fd_data_node_namespace]
    cmp rax,[rdi+FD_NAMESPACE_GEN]
    jne .bad
    cmp rax,-1
    je .bad
    inc qword [rel fd_data_node_namespace]
    jmp .out
.bad:
    mov byte [rel fd_data_node_invalid],1
.out:
    pop rax
    popfq
    ret

; Read-only scan before narrow authority enters any recovery. No journal of
; any kind is sufficient proof of narrow filename scope, so all remain pending.
; Bounded scan follows the complete live root chain, refusing malformed/cyclic
; or oversized directories. This does not mark sweep complete or mutate media.
fd_data_clean_root:
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    lea r12, [rel fd_data_ctx]
    mov r13d, [r12 + FD_ROOT_CLUSTER]
    xor r15d, r15d
.cluster:
    cmp r15d, FD_DIR_MAX_CLUSTERS
    jae .no
    xor ecx, ecx
.seen:
    cmp ecx, r15d
    jae .remember
    lea rdx, [rel fd_data_seen]
    cmp [rdx + rcx * 4], r13d
    je .no
    inc ecx
    jmp .seen
.remember:
    lea rdx, [rel fd_data_seen]
    mov [rdx + r15 * 4], r13d
    inc r15d
    mov rdi, r12
    mov esi, r13d
    call fd_cluster_lba
    cmp rax, -1
    je .no
    mov r14, rax
    xor ebp, ebp
.sector:
    mov rdi, r12
    lea rsi, [r14 + rbp]
    mov edx, 1
    lea rcx, [rel fd_data_scan]
    call fd_read_sectors
    test rax, rax
    jnz .no
    xor ebx, ebx
.entry:
    lea rdx, [rel fd_data_scan]
    add rdx, rbx
    cmp byte [rdx], 0
    je .ok
    cmp byte [rdx], 0xE5
    je .next
    cmp byte [rdx + 11], 0x0F
    je .next
    cmp word [rdx + 12], FD_TX_MAGIC
    je .no
    cmp word [rdx + 12], FD_DG_MAGIC
    je .no
    cmp word [rdx + 12], FD_CP_MAGIC
    je .no
.next:
    add ebx, 32
    cmp ebx, 512
    jb .entry
    inc ebp
    cmp ebp, [r12 + FD_SPC]
    jb .sector
    mov rdi, r12
    mov esi, r13d
    call fd_next_cluster
    mov r13d, eax
    mov esi, eax
    mov rdi, r12
    call fd_classify_next
    cmp eax, 1
    je .ok
    test eax, eax
    jz .cluster
.no:
    mov rax, -1
    jmp .out
.ok:
    xor eax, eax
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret

%macro WDATA_BSS_fs_data_authority 0
alignb 8
fd_data_owned_token: resq 1
fd_data_owned_op: resq 1
fd_data_mode: resd 1
alignb 8
fd_data_local_pid: resq 1
fd_data_local_authority: resq 1
fd_data_local_check: resq 1
fd_data_select_guid: resb 16
fd_data_scan: resb 512
fd_data_seen: resd FD_DIR_MAX_CLUSTERS
%endmacro
WDATA_BSS_DEFER WDATA_BSS_fs_data_authority
