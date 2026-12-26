;; MODULE sec/node_identity_reserved
;; LAYER 6
;; EXPORTS node_identity_store_custody_preebs, node_identity_store_bootstrap, node_identity_store_first_create_current, node_identity_store_runtime_current
;; IMPORTS sec/node_identity_store, sec/node_identity, sec/system_secret, sec/owner_store, boot/smbios, boot/header, boot/boot_v2_handoff, svc/command, svc/command_auth, fs/data_config_authority, core/smp, core/lib/hmac_sha256, core/lib/hkdf_sha256, core/lib/mem, core/reset_wipe
;; CAPS
;; OWNER saga:sec
;; CONTEXT: bsp_only
; First creation ONLY. No lifecycle writer, firmware write, migration, repair,
; caller-selected seed/path/checker, owner-session grant or HUMAN bypass.
; No independent rollback floor: replay under unchanged custody can resurrect
; an old active identity; erasing BOTH stores/journals can cause a new identity.

NDS_BYTES equ 288
NDS_ACTIVE equ 1
NDS_RETIRED equ 2

; Same pre-EBS position as the legacy scan, before principal takes SYSTEM Y.
; Only derived purpose keys and a sealed-owner binding survive this function.
node_identity_store_custody_preebs:
    push rbx
    cmp byte [rel nis_data_custody],0
    jne .out
    mov byte [rel nis_data_custody],1       ; unavailable, never silently retry
    cmp byte [rel reset_wipe_done],0
    jne .wipe
    cmp byte [rel nis_legacy_state],2
    je .owner
    cmp byte [rel nis_legacy_state],NIS_READY
    jne .wipe
.owner:
    cmp byte [rel ows_state],1
    jne .wipe
    cmp byte [rel ows_zbound],1
    jne .wipe
    cmp byte [rel ows_pw_ready],1
    jne .wipe
    cmp dword [rel ows_pw_handoff],0
    je .wipe
    mov rax,[rel ows_generation]
    test rax,rax
    jz .wipe
    cmp rax,-1
    je .wipe
    mov [rel nis_data_owner_generation],rax
    mov [rel nis_owner_input+52],rax
    lea rdi,[rel nis_owner_input]
    lea rsi,[rel ows_pw_handoff]
    mov edx,52
    call memcpy
    lea rdi,[rel nis_data_info]
    lea rsi,[rel nis_data_owner_domain]
    mov edx,nis_data_owner_domain_end-nis_data_owner_domain
    call memcpy
    lea rdi,[rel nis_data_info]
    mov esi,nis_data_owner_domain_end-nis_data_owner_domain
    lea rdx,[rel nis_owner_key]
    call system_secret_hkdf
    cmp eax,1
    jne .wipe
    lea rdi,[rel nis_data_owner_binding]
    lea rsi,[rel nis_owner_key]
    mov edx,32
    lea rcx,[rel nis_owner_input]
    mov r8d,60
    call hmac_sha256
    test eax,eax
    jnz .wipe
    ; Each purpose has the same exact fixed-width node/owner-generation/binding
    ; suffix. The owner-binding HMAC itself uses its own SYSTEM purpose.
    lea rbx,[rel nis_data_mac_domain]
    lea rdx,[rel nis_data_mac_key]
    call nis_data_derive_preebs
    cmp eax,1
    jne .wipe
    lea rbx,[rel nis_data_root_domain]
    lea rdx,[rel nis_data_wrap_root]
    call nis_data_derive_preebs
    cmp eax,1
    jne .wipe
    cmp byte [rel reset_wipe_done],0
    jne .wipe
    mov byte [rel nis_data_custody],2       ; usable, publish last
.wipe:
    lea rdi,[rel nis_owner_input]
    xor esi,esi
    mov edx,nis_custody_scratch_end-nis_owner_input
    call memset
    cmp byte [rel nis_data_custody],2
    je .out
    lea rdi,[rel nis_data_mac_key]
    xor esi,esi
    mov edx,nis_data_custody_keys_end-nis_data_mac_key
    call memset
.out:
    pop rbx
    ret

; RBX=one of two EXACT32-byte domains, RDX=out32; SYSTEM HKDF ABI ->1/0.
nis_data_derive_preebs:
    push r12
    mov r12,rdx
    lea rdi,[rel nis_data_info]
    mov rsi,rbx
    mov edx,32
    call memcpy
    lea rdi,[rel nis_data_info+32]
    lea rsi,[rel nis_node]
    mov edx,16
    call memcpy
    mov rax,[rel nis_data_owner_generation]
    mov [rel nis_data_info+48],rax
    lea rdi,[rel nis_data_info+56]
    lea rsi,[rel nis_data_owner_binding]
    mov edx,32
    call memcpy
    lea rdi,[rel nis_data_info]
    mov esi,88
    mov rdx,r12
    call system_secret_hkdf
    pop r12
    ret

; Native durable composition only. Standalone primitive KATs have no durable
; store. Preserve all API arguments; a changed committed owner permanently
; retires signing for this boot instead of retaining an old-custody identity.
node_identity_store_runtime_current:
    push rdi
    push rsi
    push rdx
    push rcx
    push r8
    push r9
    push r10
    push r11
    sub rsp,8
    cmp byte [rel nis_production_latched],0
    je .ok
    cmp byte [rel node_identity_store_state],NIS_ACTIVE
    jne .no
    cmp byte [rel reset_wipe_done],0
    jne .expire
    cmp byte [rel ows_state],1
    jne .expire
    cmp byte [rel ows_zbound],1
    jne .expire
    mov rax,[rel ows_generation]
    cmp rax,[rel nis_runtime_owner_generation]
    jne .expire
.ok:
    xor eax,eax
    jmp .out
.expire:
    call node_identity_store_retire
.no:
    mov eax,-1
.out:
    add rsp,8
    pop r11
    pop r10
    pop r9
    pop r8
    pop rcx
    pop rdx
    pop rsi
    pop rdi
    ret

nis_reserved_retire:
    sub rsp,8
    lea rdi,[rel nis_data_private]
    xor esi,esi
    mov edx,nis_data_private_end-nis_data_private
    call memset
    mov byte [rel nis_production_latched],1
    add rsp,8
    ret

; Common current native boot/custody check. No session owner is fabricated.
; OWS generation/state are the committed live owner, not the consumed handoff.
nis_data_current:
    sub rsp,8
    mov byte [rel nis_current_why],NIR_CONTEXT ; observation only: which check group refused
    cmp byte [rel reset_wipe_done],0
    jne .no
    cmp byte [rel nis_data_boot_window],1
    jne .no
    cmp byte [rel nis_data_busy],1
    jne .no
    cmp byte [rel nis_data_once],1
    jne .no
    mov byte [rel nis_current_why],NIR_KAT
    cmp byte [rel nis_boot_checks],63
    jne .no
    mov byte [rel nis_current_why],NIR_CUSTODY
    cmp byte [rel nis_data_custody],2
    jne .no
    mov byte [rel nis_current_why],NIR_CONTEXT
    cmp byte [rel node_identity_store_state],NIS_RETIRED
    je .no
    cmp byte [rel pbm_try_media],0
    jne .no
    cmp dword [rel cmd_dispatch_depth],0
    jne .no
    cmp byte [rel command_auth_remote_active],0
    jne .no
    mov byte [rel nis_current_why],NIR_OWNER
    cmp byte [rel ows_state],1
    jne .no
    cmp byte [rel ows_zbound],1
    jne .no
    mov rax,[rel ows_generation]
    cmp rax,[rel nis_data_owner_generation]
    jne .no
    mov byte [rel nis_current_why],NIR_CONTEXT
    call smp_lapic_read_id
    cmp eax,[rel smp_bsp_apic]
    jne .no
    mov byte [rel nis_current_why],NIR_NODE
    cmp dword [rel smbios_identity_state],0
    jne .no
    lea rdi,[rel nis_live_node]
    xor esi,esi
    cmp byte [rel smbios_sys_uuid_present],1
    jne .node
    lea rsi,[rel smbios_sys_uuid]
.node:
    lea rdx,[rel smbios_sys_serial]
    xor ecx,ecx
    call command_auth_node_id_derive
    cmp eax,1
    jne .no
    lea rdi,[rel nis_live_node]
    lea rsi,[rel nis_node]
    mov edx,16
    call memcmp
    test eax,eax
    jnz .no
    mov byte [rel nis_current_why],NIR_ENTROPY
    call nid_fresh_health
    test eax,eax
    jnz .no
    mov byte [rel nis_current_why],NIR_DATA_UNBOUND ; DATA binding no longer current
    lea rdi,[rel nis_data_token]
    call data_config_current
    test rax,rax
    jnz .no
    xor eax,eax
    jmp .out
.no:
    mov rax,-1
.out:
    add rsp,8
    ret

; Fixed checker used AGAIN at every provider reservation/write/flush effect.
; The provider separately checks its captured directory generation under its
; single writer lock, then tracks only that operation's cache invalidations.
node_identity_store_first_create_current:
    sub rsp,8
    cmp byte [rel nis_data_creating],1
    jne .no
    cmp byte [rel nis_legacy_state],2
    jne .no
    cmp byte [rel nis_data_class],2
    jne .no
    call nis_data_current
    jmp .out
.no:
    mov rax,-1
.out:
    add rsp,8
    ret

; Once, from the shared GUI/CLI boot path after the actual six prerequisite
; KAT returns. No command or GUI caller. Any attempted generation/IO failure
; is terminal this boot. Unavailable DATA never formats or chooses another disk.
node_identity_store_bootstrap:
%ifdef PAOS_NODE_IDENTITY_TEST_ACTIVE_FIXTURE
    mov eax,-1                        ; preserve the explicit negative fixture
    ret
%endif
    push rbx
    mov ebx,-1
    cmp byte [rel nis_data_boot_window],1
    jne .out
    cmp byte [rel nis_data_once],0
    jne .out
    mov byte [rel nis_data_once],1
    mov byte [rel nis_data_busy],1
    ; Observation only (rc-root 12-19 12:07:09): each terminal branch below
    ; leaves nid_bootstrap_reason naming itself for AUTHSTAT. Nothing reads it
    ; for a decision; every branch, refusal and effect is otherwise unchanged.
    mov byte [rel nid_bootstrap_reason],NIR_RETIRED
    cmp byte [rel node_identity_store_state],NIS_RETIRED
    je .done
    mov byte [rel nid_bootstrap_reason],NIR_LEGACY
    cmp byte [rel nis_legacy_state],2
    je .acquire
    cmp byte [rel nis_legacy_state],NIS_READY
    jne .done
.acquire:
    mov byte [rel nid_bootstrap_reason],NIR_DATA_UNBOUND
    lea rdi,[rel nis_data_token]
    call data_config_acquire_provisioned
    test rax,rax
    jnz .done
    call nis_data_current
    test eax,eax
    jnz .current_refused
    mov byte [rel nid_bootstrap_reason],NIR_JOURNAL
    ; Root journal scan is bounded/read-only and refuses ANY pending journal.
    lea rdi,[rel nis_data_token]
    call data_config_node_identity_snapshot
    test rax,rax
    jnz .done
    mov [rel nis_data_namespace],rdx
    mov byte [rel nid_bootstrap_reason],NIR_DATA_REFUSED
    call nis_data_classify
    test eax,eax
    jnz .data_refused
    cmp byte [rel nis_data_class],2
    jne .existing_data
    cmp byte [rel nis_legacy_state],NIS_READY
    je .legacy
    ; Two absent views in BOTH stores; repeat the fixed DATA view immediately
    ; before generation. The provider repeats absence under its writer lock.
    call nis_data_classify
    test eax,eax
    jnz .data_refused
    mov byte [rel nid_bootstrap_reason],NIR_ABSENCE_CHANGED
    cmp byte [rel nis_data_class],2
    jne .done
    call nis_data_current
    test eax,eax
    jnz .current_refused
    mov byte [rel nid_bootstrap_reason],NIR_CREATE_FAILED
    mov byte [rel nis_data_creating],1
    lea rdi,[rel nis_data_record]
    xor esi,esi
    mov edx,NDS_BYTES
    call memset
    mov rax,'PNID0001'
    mov [rel nis_data_record],rax
    mov dword [rel nis_data_record+8],1
    mov dword [rel nis_data_record+12],NDS_BYTES
    lea rdi,[rel nis_data_record+16]
    lea rsi,[rel nis_node]
    mov edx,16
    call memcpy
    mov rax,[rel nis_data_owner_generation]
    mov [rel nis_data_record+32],rax
    mov qword [rel nis_data_record+40],1
    mov dword [rel nis_data_record+48],NDS_ACTIVE
    lea rdi,[rel nis_data_record+56]
    lea rsi,[rel nis_data_owner_binding]
    mov edx,32
    call memcpy
    lea rdi,[rel nis_data_record+88]
    lea rsi,[rel nis_data_token+56]
    mov edx,56
    call memcpy
    call nis_data_wrap_derive
    test eax,eax
    jnz .done
    call node_identity_store_first_create_current
    test eax,eax
    jnz .current_refused
    mov byte [rel nid_bootstrap_reason],NIR_ENTROPY
    lea rdi,[rel nis_data_wrap_key]
    mov esi,32
    call nid_create                   ; real healthy CSPRNG seed32 + nonce12
    test eax,eax
    jnz .done
    mov byte [rel nid_bootstrap_reason],NIR_CREATE_FAILED
    lea rdi,[rel nis_data_record+144]
    mov esi,112
    call node_identity_envelope_export
    mov ebx,eax
    call node_identity_clear_runtime   ; RAM candidate never becomes ACTIVE
    test ebx,ebx
    jnz .failure
    lea rdi,[rel nis_data_record]
    call nis_data_mac
    test eax,eax
    jnz .failure
    lea rdi,[rel nis_data_record+256]
    lea rsi,[rel nis_data_mac_out]
    mov edx,32
    call memcpy
    lea rdi,[rel nis_data_candidate]
    lea rsi,[rel nis_data_record]
    mov edx,NDS_BYTES
    call memcpy
    call data_config_create_node_identity_guarded
    test rax,rax
    jnz .failure                     ; never retry uncertain creation
    mov byte [rel nis_data_creating],0
    call nis_data_classify            ; two NEW exact authenticated equal reads
    test eax,eax
    jnz .data_refused
    cmp byte [rel nis_data_class],NIS_READY
    jne .failure
    lea rdi,[rel nis_data_candidate]
    lea rsi,[rel nis_data_record]
    mov edx,NDS_BYTES
    call memcmp
    test eax,eax
    jnz .failure
    jmp .data
.existing_data:
    mov byte [rel nid_bootstrap_reason],NIR_DUAL_PRESENT
    cmp byte [rel nis_legacy_state],2
    jne .failure                     ; any dual-present state is a conflict
    mov byte [rel nid_bootstrap_reason],NIR_DATA_REFUSED
    cmp byte [rel nis_data_class],NIS_READY
    jne .data_refused                ; retired/corrupt/error never create
.data:
    mov byte [rel nid_bootstrap_reason],NIR_ACTIVATE_FAILED
    call nis_data_wrap_derive
    test eax,eax
    jnz .failure
    ; Reuse the existing import + public KAT denylist and ACTIVE-last seam.
    lea rdi,[rel nis_record+48]
    lea rsi,[rel nis_data_record+144]
    mov edx,112
    call memcpy
    lea rdi,[rel nis_wrap_key]
    lea rsi,[rel nis_data_wrap_key]
    mov edx,32
    call memcpy
    mov qword [rel node_identity_store_generation],1
    mov byte [rel node_identity_store_state],NIS_READY
.legacy:
    mov byte [rel nid_bootstrap_reason],NIR_ACTIVATE_FAILED
    call nis_data_current
    test eax,eax
    jnz .failure
    mov byte [rel nis_activation_allowed],1
    call node_identity_store_activate
    mov ebx,eax
    mov byte [rel nis_activation_allowed],0
    test ebx,ebx
    jnz .failure
    call nis_data_current
    test eax,eax
    jnz .failure
    mov rax,[rel nis_data_owner_generation]
    mov [rel nis_runtime_owner_generation],rax
    mov byte [rel nis_production_latched],1
    mov byte [rel nid_bootstrap_reason],NIR_ACTIVE
    xor ebx,ebx
    jmp .done
.current_refused:
    ; Latch the check group nis_data_current refused on in this same call.
    movzx eax,byte [rel nis_current_why]
    mov [rel nid_bootstrap_reason],al
    jmp .done
.data_refused:
    mov al,[rel nis_data_class]
    cmp al,3
    je .data_state
    cmp al,4
    je .data_state
    cmp al,NIS_RETIRED
    jne .failure
.data_state:
    mov [rel node_identity_store_state],al
.failure:
    mov ebx,-1
.done:
    test ebx,ebx
    jz .wipe
    call node_identity_clear_runtime
    cmp byte [rel node_identity_store_state],NIS_RETIRED
    je .wipe
    cmp byte [rel node_identity_store_state],3
    je .wipe
    cmp byte [rel node_identity_store_state],4
    je .wipe
    mov byte [rel node_identity_store_state],1
.wipe:
    call nis_pending_wipe
    lea rdi,[rel nis_data_mac_key]
    xor esi,esi
    mov edx,nis_data_custody_keys_end-nis_data_mac_key
    call memset
    lea rdi,[rel nis_data_record]
    xor esi,esi
    mov edx,nis_data_scratch_end-nis_data_record
    call memset
    mov byte [rel nis_data_busy],0
    mov byte [rel nis_data_creating],0
    mov byte [rel nis_activation_allowed],0
    mov byte [rel nis_data_boot_window],0
.out:
    mov eax,ebx
    pop rbx
    ret

; Two independent provider reads, strict exact size/MAC/bindings, byte equality.
; -4 is the provider's confirmed ANY-entry absence; no short/error alias.
nis_data_classify:
    push rbx
    mov byte [rel nis_data_class],4
    call nis_data_current
    test eax,eax
    jnz .no
    lea rdx,[rel nis_data_record]
    call nis_data_read
    cmp rax,-4
    je .absent
    cmp rax,NDS_BYTES
    jne .no
    lea rdi,[rel nis_data_record]
    call nis_data_authenticate
    test eax,eax
    jnz .corrupt
    lea rdx,[rel nis_data_readback]
    call nis_data_read
    cmp rax,NDS_BYTES
    jne .no
    lea rdi,[rel nis_data_readback]
    call nis_data_authenticate
    test eax,eax
    jnz .corrupt
    lea rdi,[rel nis_data_record]
    lea rsi,[rel nis_data_readback]
    mov edx,NDS_BYTES
    call memcmp
    test eax,eax
    jnz .no
    mov bl,NIS_READY
    cmp dword [rel nis_data_record+48],NDS_RETIRED
    jne .publish
    mov bl,NIS_RETIRED
    jmp .publish
.absent:
    lea rdx,[rel nis_data_readback]
    call nis_data_read
    cmp rax,-4
    jne .no
    mov bl,2
.publish:
    call nis_data_current
    test eax,eax
    jnz .no
    mov [rel nis_data_class],bl
    xor eax,eax
    jmp .out
.corrupt:
    mov byte [rel nis_data_class],3
.no:
    mov eax,-1
.out:
    pop rbx
    ret

nis_data_read:                         ; RDX=out288
    lea rdi,[rel nis_data_token]
    jmp data_config_read_node_identity_fresh

nis_data_mac:                          ; RDI=record288 -> MAC in private32
    mov rcx,rdi
    lea rdi,[rel nis_data_mac_out]
    lea rsi,[rel nis_data_mac_key]
    mov edx,32
    mov r8d,256
    jmp hmac_sha256

nis_data_authenticate:
    push rbx
    mov rbx,rdi
    mov rax,'PNID0001'
    cmp [rbx],rax
    jne .no
    cmp dword [rbx+8],1
    jne .no
    cmp dword [rbx+12],NDS_BYTES
    jne .no
    cmp dword [rbx+52],0
    jne .no
    cmp qword [rbx+40],1
    jne .no
    mov rax,[rel nis_data_owner_generation]
    cmp [rbx+32],rax
    jne .no
    lea rdi,[rbx+16]
    lea rsi,[rel nis_node]
    mov edx,16
    call memcmp
    test eax,eax
    jnz .no
    lea rdi,[rbx+56]
    lea rsi,[rel nis_data_owner_binding]
    mov edx,32
    call memcmp
    test eax,eax
    jnz .no
    lea rdi,[rbx+88]
    lea rsi,[rel nis_data_token+56]
    mov edx,56
    call memcmp
    test eax,eax
    jnz .no
    cmp dword [rbx+48],NDS_ACTIVE
    je .mac
    cmp dword [rbx+48],NDS_RETIRED
    jne .no
    xor eax,eax
    lea rdi,[rbx+144]
    mov ecx,112
.tomb:
    or al,[rdi]
    inc rdi
    loop .tomb
    test al,al
    jnz .no
.mac:
    mov rdi,rbx
    call nis_data_mac
    test eax,eax
    jnz .no
    xor eax,eax
    xor ecx,ecx
.compare:
    lea rdx,[rel nis_data_mac_out]
    mov dl,[rdx+rcx]
    xor dl,[rbx+256+rcx]
    or al,dl
    inc ecx
    cmp ecx,32
    jb .compare
    test al,al
    jnz .no
    xor eax,eax
    pop rbx
    ret
.no:
    mov eax,-1
    pop rbx
    ret

; HKDF-expand with its own domain and the ENTIRE binding header (including
; epoch/state, owner and volume), not a token pointer or compiled descriptor.
nis_data_wrap_derive:
    sub rsp,8
    lea rdi,[rel nis_data_wrap_info]
    lea rsi,[rel nis_data_wrap_domain]
    mov edx,32
    call memcpy
    lea rdi,[rel nis_data_wrap_info+32]
    lea rsi,[rel nis_data_record+16]
    mov edx,128
    call memcpy
    lea rdi,[rel nis_data_wrap_root]
    mov esi,32
    lea rdx,[rel nis_data_wrap_info]
    mov ecx,160
    lea r8,[rel nis_data_wrap_key]
    mov r9d,32
    call hkdf_sha256_expand_one
    add rsp,8
    ret

nis_data_owner_domain: db 'PaOS/node/DATA/owner/v1',0
nis_data_owner_domain_end:
nis_data_mac_domain: db 'PaOS/node/DATA/mac/v1',0
    times 32-($-nis_data_mac_domain) db 0
nis_data_root_domain: db 'PaOS/node/DATA/root/v1',0
    times 32-($-nis_data_root_domain) db 0
nis_data_wrap_domain: db 'PaOS/node/DATA/wrap/v1',0
    times 32-($-nis_data_wrap_domain) db 0

%include "core/abi/wdata.inc"
%macro WDATA_sec_node_identity_reserved 0
nis_current_why: db 0                ; observation only, outside the wiped private range
align 8
nis_data_private:
nis_production_latched: db 0
align 8
nis_runtime_owner_generation: dq 0
nis_data_custody: db 0
nis_data_once: db 0
nis_data_busy: db 0
nis_data_boot_window: db 0
nis_boot_checks: db 0
nis_data_creating: db 0
nis_data_class: db 0
align 8
nis_data_namespace: dq 0
nis_data_mac_key: times 32 db 0
nis_data_wrap_root: times 32 db 0
nis_data_owner_binding: times 32 db 0
nis_data_owner_generation: dq 0
nis_data_custody_keys_end:
nis_owner_input: times 60 db 0
nis_owner_key: times 32 db 0
nis_data_info: times 88 db 0
nis_custody_scratch_end:
nis_data_record: times NDS_BYTES db 0
nis_data_readback: times NDS_BYTES db 0
nis_data_candidate: times NDS_BYTES db 0
nis_data_token: times 112 db 0
nis_data_wrap_key: times 32 db 0
nis_data_wrap_info: times 160 db 0
nis_data_mac_out: times 32 db 0
nis_live_node: times 16 db 0
nis_data_scratch_end:
nis_data_private_end:
%endmacro
WDATA_DEFER WDATA_sec_node_identity_reserved
