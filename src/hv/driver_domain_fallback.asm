;; MODULE hv/driver_domain_fallback
;; LAYER 5
;; EXPORTS nd_cold_retired_ok, nd_cold_native_member_admit, nd_cold_fallback_poll
;; IMPORTS hv/driver_domain, hv/driver_domain_boot, hv/a1_service_selection, hv/vtd, hv/nic_assignment, hv/pci_assign, hv/vtd_guest, net/netdev, bus/pci_claim, bus/pci_bdf, dev/net/e1000e, dev/net/rtl8168, dev/net/rtl8126
;; CAPS extension
;; OWNER saga:hv
;; CONTEXT: bsp_only

; Normal cold reservation, never a native-to-guest handover. Keep
; first-attach/group/reset gates. Native is restored either before ANY guest
; custody, or after the exact START was fully retired: CPU off, terminal,
; released through a performed reset with a complete IOMMU detach receipt,
; and its VT-d context blocked (nd_cold_retired_ok). Never from a live,
; stopping, quarantined or quiesce-only (no reset) domain.
; First supplier is the live VT-d native domain. Unsupported/uncertain cases
; retain the reservation and the existing verified-default timed OS return.
; No firmware write, new watchdog, reset primitive or live transfer lifecycle;
; the stop is the existing 120 s ND_BOOT_MS bound (nd_clock).
nd_cold_fallback_poll:
%ifdef PAOS_DRIVER_DOMAIN_EVERYBOOT
%ifndef PAOS_A1_SERVICE_SELECTION_INC
%ifndef PAOS_A1_SOLE_SELECTION_INC
    push rbx
    push r12
    sub rsp,520                     ; complete bounded claim snapshot
    cmp byte [rel nd_cold_fallback_state],0
    jne .out
    cmp dword [rel a1_normal_sole],1
    jne .out
    cmp dword [rel a1_service_state],1
    jne .out
    cmp byte [rel nd_boot_attempted],1
    jne .out
    cmp byte [rel nd_custody_started],0
    je .cold_idle
    call nd_cold_retired_ok          ; exact clean retirement, never live
    test eax,eax
    jz .out
    jmp .candidate
.cold_idle:
    ; A queued/armed/attached/stopping/quarantined loader is not cold idle.
    mov eax,[rel nd_state]
    test eax,eax
    jz .candidate
    cmp eax,4
    je .candidate
    cmp eax,5
    jne .out
.candidate:
    ; Native driver dispatch is from the held full PCI tuple, never class
    ; alone. These are the existing native suppliers witnessed by VT-d.
    mov eax,[rel a1_normal_sole_pci+4]
    mov ebx,1
    cmp ax,0x8086
    je .family
    inc ebx
    cmp eax,0x816810ec
    je .family
    inc ebx
    cmp eax,0x500010ec
    je .family
    cmp eax,0x812610ec
    jne .out
.family:
    call a1_route_census             ; fresh two-inventory complete sole NIC
    cmp eax,2
    jne .out
    cmp ecx,1
    jne .out
    mov rax,[rdx]
    cmp rax,[rel a1_normal_sole_pci]
    jne .out
    mov rax,[rdx+8]
    cmp rax,[rel a1_normal_sole_pci+8]
    jne .out
    mov rax,[rdx+16]
    cmp rax,[rel a1_normal_sole_pci+16]
    jne .out
    mov rax,[rdx+24]
    cmp rax,[rel a1_normal_sole_pci+24]
    jne .out                        ; includes header and subsystem, twice read
    mov rdi,rsp
    call pci_claim_snapshot
    test edx,edx
    jnz .out
    cmp eax,32
    ja .out
    mov ecx,eax
    mov rdx,rsp
    mov r12d,[rel a1_service_guest]
.claims:
    test ecx,ecx
    jz .unclaimed
    cmp [rdx],r12d
    je .out                         ; even FAILED/retired claims forbid it
    add rdx,16
    dec ecx
    jmp .claims
.unclaimed:
    call nic_assignment_owned
    test eax,eax
    jnz .out
    cmp byte [rel pcia_state],0
    jne .out
    call pcia_grp_any_held
    test eax,eax
    jnz .out
    call vtdgg_held
    test eax,eax
    jnz .out
    cmp byte [rel vtdg_state],0
    je .vtdg_idle
    call nd_cold_retired_ok          ; RETIRED for exactly the held BDF only
    test eax,eax
    jz .out
.vtdg_idle:
    ; Admission/translation is owned by VT-d, not a public force-native bit.
    ; Seal ALL future nd_begin calls before any PCI or mapping effect.
    call nd_native_fallback_seal
    test eax,eax
    jz .out
    mov byte [rel nd_cold_fallback_state],1 ; one attempt, failure never retried
    mov edi,r12d
    call vtd_cold_native_prepare
    test eax,eax
    jz .failed
    ; Context + invalidations have completed before ordinary cold binding.
    mov dword [rel a1_normal_sole],0
    mov dword [rel a1_service_state],0
    cmp ebx,1
    jne .realtek
    call e1000e_create
    call e1000e_hw_prepare
    call e1000e_hw_bringup
    jmp .bound
.realtek:
    cmp ebx,2
    jne .rtl8126
    call rtl8168_boot_bringup
    jmp .bound
.rtl8126:
    call e5000b_hw_bringup
.bound:
    mov edi,r12d
    call vtd_cold_native_commit
    test eax,eax
    jz .failed
    mov byte [rel nd_cold_fallback_state],2
    ; command_udp_member_tick's existing late bind and the PARKED NIC watch
    ; adopt this actual registered backend. Never re-run command_udp_init.
    jmp .out
.failed:
    mov byte [rel nd_cold_fallback_state],3
    ; No speculative retry, guest restart or artificial healthy publication.
    ; Existing verified-default timed Windows return remains armed.
.out:
    add rsp,520
    pop r12
    pop rbx
%endif
%endif
%endif
    ret

; Registry/egress exception for ONLY the exact cold-reserved native supplier.
; The general late-PCI fence stays set. A prepared live DID2 context plus the
; held full tuple must be current before registration can succeed. No other
; backend gains admission, and a failed fallback loses this exception.
; RDI=dev*, EAX=1/0. Preserve every other GPR for netdev_policy_admit.
nd_cold_native_member_admit:
%ifdef PAOS_DRIVER_DOMAIN_EVERYBOOT
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    cmp byte [rel nd_native_fallback],1
    jne .bad
    cmp byte [rel nd_custody_started],0
    je .admit_cold
    call nd_cold_retired_ok
    test eax,eax
    jz .bad
.admit_cold:
    cmp byte [rel vtd_cold_native_prepared],1
    jne .bad
    movzx eax,byte [rel nd_cold_fallback_state]
    dec eax
    cmp eax,1                       ; in-progress or fully witnessed only
    ja .bad
    mov eax,[rel a1_normal_sole_pci]
    cmp eax,[rel vtd_cold_native_bdf]
    jne .bad
    mov eax,[rel a1_normal_sole_pci+4]
    lea rdx,[rel e1000e_dev]
    lea rsi,[rel e1000e_ops]
    cmp ax,0x8086
    je .supplier
    lea rdx,[rel rtl8168_dev]
    lea rsi,[rel rtl8168_ops]
    cmp eax,0x816810ec
    je .supplier
    lea rdx,[rel e5000b_dev]
    lea rsi,[rel e5000b_ops]
    cmp eax,0x500010ec
    je .supplier
    cmp eax,0x812610ec
    jne .bad
.supplier:
    cmp rdi,rdx
    jne .bad
    cmp [rdi+dev.ops],rsi
    jne .bad
    ; Egress selection runs this for every frame and every poll. Two whole-bus
    ; inventories cost 58-116 ms on one-NIC hosts, which starved the idle loop
    ; until no desktop frame completed. The inventory stays mandatory while the
    ; binding is in progress. Once it is witnessed the late-PCI fence refuses
    ; every other PCI backend, so only this exact function is read again.
    cmp byte [rel nd_cold_fallback_state],2
    je .committed
    call a1_route_census             ; two full live inventories, exact one NIC
    cmp eax,2
    jne .bad
    cmp ecx,1
    jne .bad
    mov rax,[rdx]
    cmp rax,[rel a1_normal_sole_pci]
    jne .bad
    mov rax,[rdx+8]
    cmp rax,[rel a1_normal_sole_pci+8]
    jne .bad
    mov rax,[rdx+16]
    cmp rax,[rel a1_normal_sole_pci+16]
    jne .bad
    mov rax,[rdx+24]
    cmp rax,[rel a1_normal_sole_pci+24]
    jne .bad
    jmp .translation
.committed:
    ; Same held tuple, read live: vendor/device, class/revision, header and
    ; subsystem. An absent or replaced function reads differently and refuses.
    mov ebx,[rel a1_normal_sole_pci]
    mov edi,ebx
    xor esi,esi
    call pci_bdf_read
    cmp eax,[rel a1_normal_sole_pci+4]
    jne .bad
    mov edi,ebx
    mov esi,8
    call pci_bdf_read
    cmp eax,[rel a1_normal_sole_pci+8]
    jne .bad
    mov edi,ebx
    mov esi,12
    call pci_bdf_read
    cmp eax,[rel a1_normal_sole_pci+12]
    jne .bad
    mov edi,ebx
    mov esi,0x2c
    call pci_bdf_read
    cmp eax,[rel a1_normal_sole_pci+16]
    jne .bad
.translation:
    call vtd_cold_native_enforcing
    test eax,eax
    jz .bad
    mov edi,[rel vtd_cold_native_bdf]
    call vtd_native_ctx_ok
    jmp .out
.bad:
    xor eax,eax
.out:
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    ret
%else
    xor eax,eax
    ret
%endif

; EAX 1 only for the exact sole-reserved START retired cleanly: guest custody
; started, CPU/VMCS/VMCB receipts off, terminal, released (nd_state 4) on the
; legacy original release rail; nic_assignment released THIS START through a
; performed reset plus complete IOMMU detach receipt with nothing attached
; since; the VT-d guest record RETIRED for the same BDF. The live context
; entry must still be blocked (all zero) when vtd_cold_native_prepare reads
; it; that check lives there. Read-only; preserves every GPR except RAX.
nd_cold_retired_ok:
%ifdef PAOS_DRIVER_DOMAIN_EVERYBOOT
    push rcx
    push rdx
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    sub rsp,8
    cmp byte [rel nd_custody_started],1
    jne .no
    cmp dword [rel nd_state],4
    jne .no
    cmp dword [rel nd_released],1
    jne .no
    cmp dword [rel nd_terminal],1
    jne .no
    cmp dword [rel nd_attached],1
    jne .no
    cmp dword [rel nd_mode],0
    jne .no
    mov edi,[rel nd_bdf]             ; poll requires the live reservation
    cmp edi,[rel a1_service_guest]
    jne .no
    cmp edi,[rel a1_normal_sole_pci]
    jne .no
    cmp byte [rel hv_linux_running],0
    jne .no
    cmp byte [rel hv_linux_vmx_live],0
    jne .no
    cmp byte [rel hv_linux_start_active],0
    jne .no
    cmp qword [rel hv_svm_cur_vmcb],0
    jne .no
    mov rsi,[rel nd_generation]
    call nic_assignment_release_proven
    test eax,eax
    jz .no
    cmp byte [rel vtdg_state],VTDG_RETIRED
    jne .no
    mov edi,[rel nd_bdf]
    cmp edi,[rel vtdg_bdf]
    jne .no
    mov eax,1
    jmp .out
.no:
    xor eax,eax
.out:
    add rsp,8
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    ret
%else
    xor eax,eax
    ret
%endif

%include "core/abi/wdata.inc"
%macro WDATA_hv_driver_domain_fallback 0
nd_cold_fallback_state: db 0        ; 0 waiting,1 attempted,2 witnessed,3 failed
%endmacro
WDATA_DEFER WDATA_hv_driver_domain_fallback
