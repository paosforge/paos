;; MODULE hv/a1_service_selection
;; LAYER 5
;; EXPORTS a1_service_select, a1_service_match, a1_native_nic_gate
;; IMPORTS hv/a1_policy, hv/vm_profile, boot/header, boot/smbios, svc/command_auth, bus/pci_bdf, bus/pci_claim, core/lib/sha256, hv/a1_route_census, hv/nic_assignment
;; CAPS
;; OWNER saga:hv
;; CONTEXT: bsp_only
; Signed optional selection is part of the PaOS image, never ESP data.
; A1S2 is a separate sole-NIC/boot_only contract in a1_sole_selection.asm.
; The A1S1 contract below continues to require distinct control/guest NICs.
; It binds the AUTH2 SMBIOS-derived node id, exact control and guest PCI facts,
; and the complete built-in profile digest. Normal every-boot images also
; reserve a sole Ethernet endpoint generically, without a lab descriptor.
; This reserves one endpoint from native bind; it grants no DMA/reset authority.
; A failed selection cannot fall back to legacy START. Native networking stays
; normal. The pre-bind reservation lasts for this boot, including after STOP.
;
; A1S1/96: magic4,version2,size2,mode4=1,risk4=1,node16,
; control16,guest16,profile_sha32. Each PCI tuple: packed BDF u32, vendev u32,
; class/revision u32, subsystem u32. Segment zero, Ethernet type-0 only.

%ifdef PAOS_A1_SOLE_SELECTION_INC
%ifdef PAOS_A1_SERVICE_SELECTION_INC
%error "A1S1 and A1S2 selections are mutually exclusive"
%endif
%ifndef PAOS_DRIVER_DOMAIN_PROFILE_INC
%error "signed sole-NIC selection requires its complete built-in profile"
%endif
%ifndef PAOS_NATIVE_DRIVER_DEFAULT
%error "signed sole-NIC selection requires immutable boot_only default"
%elif PAOS_NATIVE_DRIVER_DEFAULT != 1
%error "signed sole-NIC selection requires immutable boot_only default"
%endif
%endif

%ifdef PAOS_A1_SERVICE_SELECTION_INC
%ifndef PAOS_DRIVER_DOMAIN_PROFILE_INC
%error "signed A1 service selection requires its complete built-in profile"
%endif
%endif

a1_service_select:
%ifdef PAOS_A1_SOLE_SELECTION_INC
    jmp a1_sole_select
%endif
    push rbx
    push r12
    push r13
    cmp dword [rel a1_service_state],0
    jne .done                         ; once, before any native bind
%ifdef PAOS_DRIVER_DOMAIN_EVERYBOOT
%ifndef PAOS_A1_SERVICE_SELECTION_INC
%ifndef PAOS_A1_SOLE_SELECTION_INC
    call a1_normal_sole_select
%endif
%endif
%endif
%ifdef PAOS_A1_SERVICE_SELECTION_INC
    mov dword [rel a1_service_state],2 ; configured but refused
%ifdef PAOS_DRIVER_DOMAIN_PROFILE_INC
    cmp qword [rel native_driver_selected_policy],0
    jne .done                         ; not an unsigned override of boot policy
    lea rbx,[rel a1_service_policy]
    cmp dword [rbx], 'A1S1'
    jne .done
    cmp dword [rbx+4],(96<<16)|1
    jne .done
    cmp dword [rbx+8],1             ; mode1
    jne .done
    cmp dword [rbx+12],1            ; explicit shared-peer risk1
    jne .done
    cmp dword [rel smbios_identity_state],0
    jne .done
    cmp byte [rel smbios_identity_resolved],1
    jne .done
    lea rdi,[rel a1_service_node]
    xor esi,esi
    cmp byte [rel smbios_sys_uuid_present],1
    jne .node
    lea rsi,[rel smbios_sys_uuid]
.node:
    lea rdx,[rel smbios_sys_serial]
    xor ecx,ecx                       ; never NIC/IP fallback
    call command_auth_node_id_derive
    cmp eax,1                         ; AUTH_NODE_SRC_SMBIOS
    jne .done
    lea rdi,[rel a1_service_node]
    lea rsi,[rbx+16]
    mov ecx,16
    cld
    repe cmpsb
    jne .done
    lea rdi,[rel a1_policy_network]
    mov esi,312
    lea rdx,[rel vp_driver_domain]
    mov ecx,280
    call a1_policy_check
    test eax,eax
    jnz .done
    lea rdi,[rel a1_service_hash]
    lea rsi,[rel vp_driver_domain]
    mov edx,280
    call sha256_hash
    test eax,eax
    jnz .done
    lea rdi,[rel a1_service_hash]
    lea rsi,[rbx+64]
    mov ecx,32
    repe cmpsb
    jne .done
    mov eax,[rbx+32]
    cmp eax,[rbx+48]
    je .done                          ; the lifeline cannot also be the guest
    lea r12,[rbx+32]
    call a1_service_pci_identity
    test eax,eax
    jnz .done
    lea r12,[rbx+48]
    call a1_service_pci_identity
    test eax,eax
    jnz .done
    ; Complete claim census: neither endpoint has been touched by a native
    ; binder yet. FAILED is a claim too; no prefix/overflow/unknown issues.
    lea rdi,[rel a1_service_claims]
    call pci_claim_snapshot
    test edx,edx
    jnz .done
    cmp eax,32
    ja .done
    mov ecx,eax
    lea rsi,[rel a1_service_claims]
.claim:
    test ecx,ecx
    jz .reserve
    mov eax,[rsi]
    cmp eax,[rbx+32]
    je .done
    cmp eax,[rbx+48]
    je .done
    add rsi,16
    dec ecx
    jmp .claim
.reserve:
    mov eax,[rbx+32]
    mov [rel a1_service_control],eax
    mov eax,[rbx+48]
    mov [rel a1_service_guest],eax
    mov dword [rel a1_service_state],1 ; publication last, no device writes
%endif
%endif
.done:
    mov eax,[rel a1_service_state]
    pop r13
    pop r12
    pop rbx
    ret

; Normal one-NIC reservation, before any native probe. This is not the
; lab A1S2/A1S3 selector: no node, machine tuple or policy override. The existing
; full domain owns the NIC and virtio_domain carries management back. Its
; original selector, reset, IOMMU, START and 120s readiness bounds still apply.
%ifdef PAOS_DRIVER_DOMAIN_EVERYBOOT
%ifndef PAOS_A1_SERVICE_SELECTION_INC
%ifndef PAOS_A1_SOLE_SELECTION_INC
; EAX 1 when this CPU reports VMX (CPUID.1:ECX bit 5), else 0. Clobbers
; ECX/EDX; RBX is saved here.
a1_sole_host_vmx:
    push rbx
    mov eax,1
    xor ecx,ecx
    cpuid
    xor eax,eax
    bt ecx,5
    setc al
    pop rbx
    ret

; EDI = PCI vendor | device<<16. EAX 1 for an Intel PCH-integrated GbE function,
; else 0: the device IDs of Linux 6.6.32 e1000e's board_pchlan, board_pch2lan
; and board_pch_lpt/spt/cnp/tgp/adp/mtp rows (82577/82578, 82579, I217, I218,
; I219; 69 IDs). Touches EAX, ECX and RSI only.
a1_sole_pch_gbe:
    xor eax,eax
    cmp di,0x8086
    jne .done
    mov ecx,edi
    shr ecx,16
    lea rsi,[rel .ids]
.scan:
    cmp word [rsi],0
    je .done
    cmp cx,[rsi]
    je .yes
    add rsi,2
    jmp .scan
.yes:
    mov eax,1
.done:
    ret
align 2,db 0
.ids:
    dw 0x10ea,0x10eb,0x10ef,0x10f0                      ; pchlan 82577/82578
    dw 0x1502,0x1503                                    ; pch2lan 82579
    dw 0x153a,0x153b,0x1559,0x155a,0x15a0,0x15a1,0x15a2,0x15a3 ; lpt I217/I218
    dw 0x0d53,0x0d55,0x156f,0x1570,0x15b7,0x15b8,0x15b9,0x15d6,0x15d7,0x15d8,0x15e3 ; spt I219
    dw 0x0d4c,0x0d4d,0x0d4e,0x0d4f,0x15bb,0x15bc,0x15bd,0x15be,0x15df,0x15e0,0x15e1,0x15e2 ; cnp
    dw 0x15f4,0x15f5,0x15f9,0x15fa,0x15fb,0x15fc        ; tgp
    dw 0x0dc5,0x0dc6,0x0dc7,0x0dc8,0x1a1c,0x1a1d,0x1a1e,0x1a1f ; adp
    dw 0x550a,0x550b,0x550c,0x550d,0x550e,0x550f,0x5510,0x5511 ; mtp
    dw 0x57a0,0x57a1,0x57b3,0x57b4,0x57b5,0x57b6,0x57b7,0x57b8,0x57b9,0x57ba
    dw 0

a1_normal_sole_select:
    push rbx
    push r12
    sub rsp,8
%ifdef PAOS_DRIVER_DOMAIN_PROFILE_INC
    cmp byte [rel pbm_manager_launch],1
    jne .out
    cmp byte [rel pbm_profile],PBM_PROFILE_NORMAL
    jne .out
    cmp byte [rel pbm_try_media],0
    jne .out
    cmp qword [rel native_driver_selected_policy],0
    jne .out
    cmp dword [rel vp_driver_domain+VP_DEVICES],0x8007
    jne .out
    cmp dword [rel vp_driver_domain+VP_VCPUS],1
    jne .out
    ; One-NIC Intel only. The verified return to native (nd_cold_fallback_poll)
    ; is built on the live VT-d native domain, so an SVM/AMD-Vi host keeps its
    ; only NIC native exactly as before. On a VMX host the cold guest goes
    ; first; a START refused before custody, or one retired by the existing
    ; 120 s bound through a performed reset and complete detach, returns the
    ; NIC to native. No live native driver is displaced; no attach/reset check
    ; is bypassed.
    call a1_sole_host_vmx
    test eax,eax
    jz .out
    lea rdi,[rel a1_policy_network]
    mov esi,312
    lea rdx,[rel vp_driver_domain]
    mov ecx,280
    call a1_policy_check
    test eax,eax
    jnz .out
    call a1_route_census             ; two complete identical PCI inventories
    cmp eax,2                       ; exactly one Ethernet function
    jne .out                        ; zero/multi/uncertain stay native
    cmp ecx,1
    jne .out
    ; The MSI's RTL8126 stays native. In every cut469/470 boot of that machine
    ; that answered, the guest had released the card and the native driver used
    ; it; four boots with the same images finished booting and never reached
    ; the network. Its driver domain then finds no unclaimed NIC, as on b63.
    mov eax,[rdx+4]
    cmp eax,0x500010ec
    je .out
    cmp eax,0x812610ec
    je .out
    ; rc-root 12-17 18:32: an Intel PCH-integrated GbE stays native. Its only
    ; reset here is AF FLR (no PCIe capability, no bridge to reset), and two
    ; Dell visits that gave its I219 (00:1f.6) to the domain stopped after P8
    ; with no strong health and no DHCP until a power cut (12-12, 12-17). The
    ; host keeps the NIC as on b63; nd_boot_pci_cb names the reason instead
    ; of the generic native owner (NICS_E_SOLE_AF_FLR_UNPROVEN).
    mov edi,eax
    call a1_sole_pch_gbe            ; preserves RDX
    test eax,eax
    jz .not_pch_gbe
    mov eax,[rdx]
    mov [rel a1_sole_af_flr_bdf],eax
    ; rc-root 12-17 21:10:26 and 21:42:11: the ASUS I219-V (8086:15b8) goes to
    ; the domain through nica_reset's Linux-way AF FLR (D0 first, AF bytes
    ; only). Every other PCH GbE, the Dell 15d7 too, stays native. So does the
    ; ASUS when its AF TP, which is e1000e's FLUSH_DESC_REQUIRED, reads set:
    ; no reset with TP set and no flush done. The card stays with PaOS, whose
    ; e1000e flushes only its own rings (e1000e_i219_queue_quiesce), and the
    ; domain names reason 16. A missing or unreadable AF keeps reason 15.
    cmp dword [rdx+4],0x15b88086
    jne .keep_pch_gbe
    mov r12,rdx
    mov edi,[rdx]
    mov esi,0x13
    call pci_find_cap
    test eax,eax
    jz .keep_pch_gbe
    lea esi,[eax+4]
    mov edi,[r12]
    call pci_bdf_read                ; AF control | status<<8: reads only
    mov [rel a1_sole_af_status],eax
    cmp eax,-1
    je .keep_pch_gbe
    test eax,0x100
    jnz .keep_tp_set
    mov rdx,r12
    jmp .not_pch_gbe
.keep_tp_set:
    mov dword [rel a1_sole_af_tp_kept],1
.keep_pch_gbe:
    mov dword [rel a1_sole_af_flr_kept],1
%ifdef PAOS_LAB_CHANNEL
    push rdi
    mov edi,0x010F                   ; lab mark: kept, reason 15 (+1: TP set)
    add edi,[rel a1_sole_af_tp_kept]
    call nd_phase_mark
    pop rdi
%endif
    jmp .out
.not_pch_gbe:
    mov r12d,[rdx]
    mov rax,[rdx]
    mov [rel a1_normal_sole_pci],rax
    mov rax,[rdx+8]
    mov [rel a1_normal_sole_pci+8],rax
    mov rax,[rdx+16]
    mov [rel a1_normal_sole_pci+16],rax
    mov rax,[rdx+24]
    mov [rel a1_normal_sole_pci+24],rax
    lea rdi,[rel a1_service_claims]
    call pci_claim_snapshot
    test edx,edx
    jnz .out
    cmp eax,32
    ja .out
    mov ecx,eax
    lea rdx,[rel a1_service_claims]
.claim:
    test ecx,ecx
    jz .reserve
    cmp r12d,[rdx]
    je .out                         ; even FAILED is not a cold reservation
    add rdx,16
    dec ecx
    jmp .claim
.reserve:
    mov [rel a1_service_guest],r12d
    mov dword [rel a1_service_control],-1
    mov dword [rel a1_normal_sole],1
    mov dword [rel a1_service_state],1 ; publication last; no physical effect
%ifdef PAOS_LAB_CHANNEL
    push rdi
    mov edi,0x0100                   ; lab mark: sole NIC reserved for the domain
    call nd_phase_mark
    pop rdi
%endif
%endif
.out:
    add rsp,8
    pop r12
    pop rbx
    ret
%include "hv/a1_route_census.asm"
%endif
%endif
%endif

; R12 -> signed tuple16. Read-only, full identity twice, including header.
a1_service_pci_identity:
    push rbx
    push r13
    sub rsp,8
    mov ebx,[r12]
    cmp ebx,0xffff
    ja .bad
    mov r13d,2
.again:
    mov edi,ebx
    xor esi,esi
    call pci_bdf_read
    cmp ax,0xffff
    je .bad
    test ax,ax
    jz .bad
    cmp eax,[r12+4]
    jne .bad
    mov edi,ebx
    mov esi,8
    call pci_bdf_read
    cmp eax,[r12+8]
    jne .bad
    shr eax,8
    cmp eax,0x020000
    jne .bad
    mov edi,ebx
    mov esi,12
    call pci_bdf_read
    test eax,0x007f0000             ; type0; multifunction bit stays observable
    jnz .bad
    mov edi,ebx
    mov esi,0x2c
    call pci_bdf_read
    cmp eax,[r12+12]
    jne .bad
    dec r13d
    jnz .again
    xor eax,eax
    jmp .out
.bad:
    mov eax,-1
.out:
    add rsp,8
    pop r13
    pop rbx
    ret

; Exact selected built-in profile and full-width packed BDF -> EAX1/0.
a1_service_match:
%ifdef PAOS_A1_SOLE_SELECTION_INC
    jmp a1_sole_match
%endif
    xor eax,eax
%ifdef PAOS_A1_SERVICE_SELECTION_INC
%ifdef PAOS_DRIVER_DOMAIN_PROFILE_INC
    cmp dword [rel a1_service_state],1
    jne .out
    cmp qword [rel native_driver_selected_policy],0
    jne .out
    lea rax,[rel vp_driver_domain]
    cmp rdi,rax
    jne .bad
    cmp rsi,0xffff
    ja .bad
    cmp esi,[rel a1_service_guest]
    jne .bad
    push rbx
    push r12
    push r13
    lea rbx,[rel a1_service_policy]
    mov eax,[rel a1_service_control]
    cmp eax,[rbx+32]
    jne .changed
    mov eax,[rel a1_service_guest]
    cmp eax,[rbx+48]
    jne .changed
    lea r12,[rbx+32]
    call a1_service_pci_identity
    test eax,eax
    jnz .changed
    lea r12,[rbx+48]
    call a1_service_pci_identity
    test eax,eax
    jnz .changed
    lea rdi,[rel a1_service_claims]
    call pci_claim_snapshot
    test edx,edx
    jnz .changed
    cmp eax,32
    ja .changed
    mov ecx,eax
    xor r13d,r13d
    lea rsi,[rel a1_service_claims]
.claim:
    test ecx,ecx
    jz .control
    mov eax,[rsi]
    cmp eax,[rbx+48]
    je .changed                      ; even FAILED guest ownership refuses
    cmp eax,[rbx+32]
    jne .next
    inc r13d
    cmp dword [rsi+8],1              ; PCI_CLAIM_BOUND, exact one lifeline
    jne .changed
    mov eax,[rsi+4]                  ; maintained native PCI Ethernet driver
    sub eax,4
    cmp eax,3
    ja .changed
    cmp dword [rsi+12],0             ; real recorder sequence, not an empty row
    je .changed
.next:
    add rsi,16
    dec ecx
    jmp .claim
.control:
    cmp r13d,1
    jne .changed
    mov eax,1
    jmp .matched
.changed:
    xor eax,eax
.matched:
    pop r13
    pop r12
    pop rbx
    ret
.bad:
    xor eax,eax
%endif
%endif
.out:
    ret

; Native candidate gate. EDI/ESI/EDX = bus/dev/fn, CF1 skip, CF0 keep.
; Every GPR survives. Read-only held reservation, even after guest STOP.
a1_native_nic_gate:
    push rax
    cmp dword [rel a1_service_state],1
    jne .allow
    cmp rdi,255
    ja .deny
    cmp rsi,31
    ja .deny
    cmp rdx,7
    ja .deny
    mov eax,edi
    shl eax,8
    push rcx
    mov ecx,esi
    shl ecx,3
    or eax,ecx
    or eax,edx
    pop rcx
    cmp eax,[rel a1_service_guest]
    je .deny
.allow:
    pop rax
    clc
    ret
.deny:
    pop rax
    stc
    ret

%ifdef PAOS_A1_SERVICE_SELECTION_INC
align 8,db 0
a1_service_policy:
%include PAOS_A1_SERVICE_SELECTION_INC
.end:
%if a1_service_policy.end-a1_service_policy != 96
%error "A1 service selector must contain exactly one A1S1/96 descriptor"
%endif
%endif
%ifdef PAOS_A1_SOLE_SELECTION_INC
align 8,db 0
a1_service_policy:
%include PAOS_A1_SOLE_SELECTION_INC
.end:
%if a1_service_policy.end-a1_service_policy != 128
%error "sole-NIC selector must contain exactly one A1S2/128 descriptor"
%endif
%include "hv/a1_sole_selection.asm"
%endif
%include "core/abi/wdata.inc"
%macro WDATA_a1_service_selection 0
align 16
a1_normal_sole: dd 0               ; generic cold one-NIC reservation only
a1_sole_af_flr_kept: dd 0          ; 1: the sole PCH GbE was kept native (AF FLR)
a1_sole_af_flr_bdf: dd 0           ; its BDF, for the domain's named reason
a1_sole_af_tp_kept: dd 0           ; 1: kept because the ASUS I219-V's AF TP read set
a1_sole_af_status: dd 0            ; that AF control/status dword as read (-1 unreadable)
align 16
a1_normal_sole_pci: times 32 db 0   ; full cold census row, not signed tuple16
a1_service_state: dd 0              ; 0 absent/unrun,1 reserved,2 configured refusal
a1_service_control: dd 0
a1_service_guest: dd 0
align 16
a1_service_node: times 16 db 0
a1_service_hash: times 32 db 0
a1_service_claims: times 512 db 0
%endmacro
WDATA_DEFER WDATA_a1_service_selection
