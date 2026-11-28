;; MODULE hv/a1_sole_selection
;; LAYER 5
;; EXPORTS a1_sole_select, a1_sole_match
;; IMPORTS hv/a1_service_selection, hv/a1_policy, hv/vm_profile, boot/smbios, svc/command_auth, bus/pci_bdf, bus/pci_claim, core/lib/sha256
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Separate signed Dell sole-NIC reservation, never an A1S1 equal-BDF bypass.
; Included only by a1_service_selection with PAOS_A1_SOLE_SELECTION_INC.
; A1S2/128: header8(version2),mode4=2,risk4=1,node16,guest_tuple16,
; profileSHA32,policySHA32,bootpolicy4=1,MACmethod4=0x20001,zero8.
; There is NO host-control tuple. Immutable boot_only and the complete claim
; census prevent native binding, including failed claims. This is reservation
; only: no reset, DMA, IRQ, START or fallback authority is granted.

a1_sole_select:
    push rbx
    push r12
    push r13
    cmp dword [rel a1_service_state],0
    jne .done
    mov dword [rel a1_service_state],2
    call a1_sole_validate
    test eax,eax
    jnz .done
    mov dword [rel a1_service_control],-1 ; explicit absent, never a valid BDF
    mov dword [rel a1_service_guest],0xfe
    mov dword [rel a1_service_state],1
.done:
    mov eax,[rel a1_service_state]
    pop r13
    pop r12
    pop rbx
    ret

a1_sole_match:
    xor eax,eax
    cmp dword [rel a1_service_state],1
    jne .out
    lea rax,[rel vp_driver_domain]
    cmp rdi,rax
    jne .bad
    cmp rsi,0xfe                    ; full width, exact Dell, no truncation
    jne .bad
    cmp dword [rel a1_service_guest],0xfe
    jne .bad
    cmp dword [rel a1_service_control],-1
    jne .bad
    sub rsp,8
    call a1_sole_validate
    add rsp,8
    test eax,eax
    setz al
    movzx eax,al
    ret
.bad:
    xor eax,eax
.out:
    ret

; Fresh read-only validation of every signed field and current authority.
; R12 is used only by the maintained twice-read PCI identity helper.
a1_sole_validate:
    push rbx
    push r12
    push r13
    cmp qword [rel native_driver_selected_policy],1
    jne .no
    lea rbx,[rel a1_service_policy]
    cmp dword [rbx],'A1S2'
    jne .no
    cmp dword [rbx+4],(128<<16)|2
    jne .no
    cmp dword [rbx+8],2
    jne .no
    cmp dword [rbx+12],1
    jne .no
    cmp dword [rbx+32],0xfe
    jne .no
    cmp dword [rbx+36],0x15d78086
    jne .no
    cmp dword [rbx+40],0x02000021
    jne .no
    cmp dword [rbx+44],0x08161028
    jne .no
    cmp dword [rbx+112],1
    jne .no
    cmp dword [rbx+116],0x20001
    jne .no
    cmp qword [rbx+120],0
    jne .no
    cmp dword [rel smbios_identity_state],0
    jne .no
    cmp byte [rel smbios_identity_resolved],1
    jne .no
    lea rdi,[rel a1_service_node]
    xor esi,esi
    cmp byte [rel smbios_sys_uuid_present],1
    jne .node
    lea rsi,[rel smbios_sys_uuid]
.node:
    lea rdx,[rel smbios_sys_serial]
    xor ecx,ecx                    ; no MAC/IP identity fallback
    call command_auth_node_id_derive
    cmp eax,1
    jne .no
    lea rdi,[rel a1_service_node]
    lea rsi,[rbx+16]
    mov ecx,16
    cld
    repe cmpsb
    jne .no
    lea rdi,[rel a1_policy_network]
    mov esi,312
    lea rdx,[rel vp_driver_domain]
    mov ecx,280
    call a1_policy_check
    test eax,eax
    jnz .no
    lea rdi,[rel a1_service_hash]
    lea rsi,[rel vp_driver_domain]
    mov edx,280
    call sha256_hash
    test eax,eax
    jnz .no
    lea rdi,[rel a1_service_hash]
    lea rsi,[rbx+48]
    mov ecx,32
    repe cmpsb
    jne .no
    lea rdi,[rel a1_service_hash]
    lea rsi,[rel a1_policy_network]
    mov edx,312
    call sha256_hash
    test eax,eax
    jnz .no
    lea rdi,[rel a1_service_hash]
    lea rsi,[rbx+80]
    mov ecx,32
    repe cmpsb
    jne .no
    lea r12,[rbx+32]
    call a1_service_pci_identity
    test eax,eax
    jnz .no
    lea rdi,[rel a1_service_claims]
    call pci_claim_snapshot
    test edx,edx
    jnz .no
    cmp eax,32
    ja .no
    mov ecx,eax
    lea rsi,[rel a1_service_claims]
.claim:
    test ecx,ecx
    jz .yes
    cmp dword [rsi],0xfe
    je .no                         ; any recorded attempt, regardless of state
    add rsi,16
    dec ecx
    jmp .claim
.yes:
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    pop r13
    pop r12
    pop rbx
    ret
