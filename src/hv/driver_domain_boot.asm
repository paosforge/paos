;; MODULE hv/driver_domain_boot
;; LAYER 5
;; EXPORTS nd_boot_start, nd_boot_record_tick
;; IMPORTS boot/paging, hv/driver_domain, hv/nd_isolation, hv/nic_selection, hv/a1_nic_selection, hv/vm_profile, hv/amdvi, hv/vtd, bus/pci, bus/pci_bdf, bus/pci_claim, core/csprng, hv/a1_service_selection, hv/nic_assignment
;; CAPS extension
;; OWNER saga:hv
;; CONTEXT: bsp_only

%ifdef PAOS_A1_SERVICE_SELECTION_INC
%define PAOS_A1_SIGNED_ROUTE 1
%endif
%ifdef PAOS_A1_SOLE_SELECTION_INC
%define PAOS_A1_SIGNED_ROUTE 1
%endif
; Normal verified Manager boots start the full built-in domain once. Hardware
; discovery uses the existing PCI iterator and tries up to eight unclaimed
; exact-class functions in BDF order, linked ports first (nd_link_order). No candidate or overflow is a failure,
; never evidence that passthrough is absent. The selector and nd_begin retain
; their exact reset/isolation/ownership checks; discovery grants no DMA rights.
%include "core/abi/pci_claim.inc"

nd_boot_start:
    push rbx
    push r12
    push r13
    cmp byte [rel nd_boot_attempted],0
    jne .bad
    mov byte [rel nd_boot_attempted],1
    mov dword [rel nd_boot_error],1
    cmp byte [rel pbm_manager_launch],1
    jne .bad
    cmp byte [rel pbm_profile],PBM_PROFILE_NORMAL
    jne .bad
    cmp byte [rel pbm_try_media],0
    jne .bad
    cmp byte [rel boot_hv_foundation_ready],1
    jne .bad
    mov dword [rel nd_boot_error],2
    call nd_clock
    test eax,eax
    jz .bad
    mov r13,[rel nd_clock_ms]
    lea rdi,[rel nd_boot_profile_name]
    call vm_profile_find
    mov dword [rel nd_boot_error],3
    test rax,rax
    jz .bad
    mov r12,rax
    ; The admitted built-in service selects one exact class before discovery.
    ; Full Ethernet stays default; the private-channel shape opts in to Wi-Fi.
    mov edx,0x020000
    cmp dword [r12+VP_DEVICES],0x8007
    je .profile_class
    mov edx,0x028000
    cmp dword [r12+VP_DEVICES],0x18007
    jne .bad
.profile_class:
    mov [rel nd_boot_class],edx
    mov dword [rel nd_boot_mode],0
%ifdef PAOS_A1_SIGNED_ROUTE
    mov rdi,r12
    mov esi,[rel a1_service_guest]
    call a1_service_match
    test eax,eax
    jz .bad
    mov dword [rel nd_boot_mode],1
    jmp .mode_ready
%endif
%ifdef PAOS_DRIVER_DOMAIN_PROFILE_INC
    ; Immutable build policy selects the actual observation schema. nd_begin
    ; independently rechecks the signed policy before original START custody.
    mov rax,[rel native_driver_selected_policy]
    cmp rax,1
    jbe .mode_ready
    cmp rax,2
    jne .bad
    mov dword [rel nd_boot_mode],1
.mode_ready:
%endif
    mov dword [rel nd_boot_count],0
    call nd_boot_claim_snapshot
    test eax,eax
    jz .claims_bad
    lea rdi,[rel nd_boot_pci_cb]
    call pci_scan_with_filter
    mov dword [rel nd_boot_error],4
    cmp dword [rel nd_boot_count],0
    je .bad
    cmp dword [rel nd_boot_count],8
    ja .bad
    call nd_link_order              ; two or more ports: a linked one goes first
    xor ebx,ebx                     ; ordered candidate ordinal
    mov dword [rel nd_boot_first_error],0
.candidate:
    lea rax,[rel nd_boot_candidates]
    mov eax,[rax+rbx*4]
    mov [rel nd_boot_bdf],eax
    call nd_boot_budget
    test eax,eax
    jz .bad
%ifdef PAOS_DRIVER_DOMAIN_PROFILE_INC
    cmp dword [rel nd_boot_mode],1
    jne .legacy_candidate
    ; A1 retains shared host peers. Its pure observation needs no ACS changes
    ; and uses a separate A1NS608 record, never the singleton NICS592 buffer.
    mov rdi,r12
    mov esi,[rel nd_boot_bdf]
    lea rdx,[rel nd_boot_a1_selection]
    mov ecx,608
    call a1_nic_snapshot
    mov [rel nd_boot_select_error],eax
    ; An early policy/firmware refusal may have no fresh ISO facts. Do not
    ; pair it with a previous pcia_iso_record through the legacy NDISO rail.
    jmp .candidate_observed
.legacy_candidate:
%endif
    mov edi,[rel nd_boot_bdf]
    call nd_boot_acs_chain          ; W3: this candidate, before its first group gate
    mov edi,[rel nd_boot_bdf]
    lea rsi,[rel nd_boot_selection]
    mov edx,592
    call nic_select_snapshot
    mov [rel nd_boot_select_error],eax
    ; NDISO1 still captures only original ISO facts, immediately after their
    ; gate. Its write-once record names the first ISO refusal, even if another
    ; NIC later passes. It is never selection or assignment authority.
    ; A1 C1: a CAPTURED selection carrying NICS ISOreason 8 was admitted under
    ; the signed A1P1; the same page records that disclosure, marked admitted.
    mov esi,eax
    test eax,eax
    jnz .iso_reason
    cmp dword [rel nd_boot_selection+28],8 ; ISO_SHARED_DMA
    jne .iso_reason
    mov esi,0x108                  ; NDISO_ADMITTED_8
.iso_reason:
    mov edi,[rel nd_boot_bdf]
    lea rdx,[rel nd_acs_record]
    call ndiso_capture
.candidate_observed:
    call nd_boot_budget            ; charge every failed and successful gate
    test eax,eax
    jz .bad
    mov eax,[rel nd_boot_select_error]
    mov dword [rel nd_boot_error],5
    test eax,eax
    jnz .candidate_refused
    ; A late FAILED bind is still a claim, never assignment permission.
    lea rdx,[rel nd_boot_selection]
    cmp dword [rel nd_boot_mode],1
    jne .claim_record
    lea rdx,[rel nd_boot_a1_selection]
.claim_record:
    cmp dword [rdx+48],0
    je .selected
    mov eax,14
    mov [rel nd_boot_select_error],eax
.candidate_refused:
    test ebx,ebx
    jnz .next_candidate
    mov [rel nd_boot_first_error],eax
.next_candidate:
    inc ebx
    cmp ebx,[rel nd_boot_count]
    jb .candidate
    mov eax,[rel nd_boot_first_error]
    mov [rel nd_boot_select_error],eax
    mov eax,[rel nd_boot_candidates]
    mov [rel nd_boot_bdf],eax       ; same first BDF as the retained code
    jmp .bad
.selected:
    lea rdi,[rel nd_boot_random]
    mov esi,8
    call csprng_generate
    mov dword [rel nd_boot_error],6
    test eax,eax
    jnz .bad
    cmp qword [rel nd_boot_random],0
    je .bad
    lea rsi,[rel nd_boot_random]
    lea rdi,[rel nd_boot_nonce]
    lea rbx,[rel nd_boot_hex]
    mov ecx,8
.hex:
    lodsb
    movzx eax,al
    movzx edx,al
    shr eax,4
    mov al,[rbx+rax]
    stosb
    and edx,15
    mov al,[rbx+rdx]
    stosb
    loop .hex
    mov byte [rdi],0
    lea rdi,[rel nd_boot_nonce]
    call nd_nonce_valid
    test eax,eax
    jz .bad
    call nd_boot_budget
    test eax,eax
    jz .bad
    mov rdi,r12
    mov esi,[rel nd_boot_bdf]
    lea rdx,[rel nd_boot_nonce]
    call nd_begin
    mov dword [rel nd_boot_error],7
    test eax,eax
    jz .bad
    mov ebx,eax
    call nd_boot_budget
    test eax,eax
    jz .late
    mov eax,ebx
    mov [rel hv_linux_boot_gen],eax
    mov byte [rel hv_linux_boot_queued],1
    mov dword [rel nd_boot_error],0
    jmp .out
.claims_bad:
    mov dword [rel nd_boot_error],5
    mov dword [rel nd_boot_select_error],14
    jmp .bad
.late:
    mov edi,ebx
    lea rsi,[rel nd_boot_nonce]
    call nd_stop                  ; exact original START, never a replacement
.bad:
    xor eax,eax
.out:
%ifdef PAOS_LAB_CHANNEL
    push rdi
    mov edi,[rel nd_boot_error]       ; lab mark 0x0480|error: 0x0480 queued
    and edi,0x7F
    or edi,0x0480
    call nd_phase_mark
    pop rdi
%endif
    pop r13
    pop r12
    pop rbx
    ret

; R13=absolute start of discovery; charge the entire callback chain.
nd_boot_budget:
    sub rsp,8
    call nd_clock
    add rsp,8
    test eax,eax
    jz .bad
    mov rax,[rel nd_clock_ms]
    sub rax,r13
    cmp rax,ND_CALL_MS
    jae .bad
    mov eax,1
    ret
.bad:
    mov dword [rel nd_boot_error],2
    xor eax,eax
    ret

; Take one complete native-claim census under the recorder's existing lock.
; Reject malformed or incomplete telemetry globally, not merely at a candidate.
; BOUND and FAILED both exclude a function from automatic discovery.
nd_boot_claim_snapshot:
    sub rsp,8
    lea rdi,[rel nd_boot_claims]
    call pci_claim_snapshot
    add rsp,8
    test edx,edx
    jnz .bad
    cmp eax,32
    ja .bad
    mov [rel nd_boot_claim_n],eax
    lea r8,[rel nd_boot_claims]
    xor ecx,ecx
.next:
    cmp ecx,[rel nd_boot_claim_n]
    jae .ok
    mov r9d,[r8]
    cmp r9d,0xffff
    ja .bad
    cmp dword [r8+4],1
    jb .bad
    cmp dword [r8+4],PCI_DRV_LAST
    ja .bad
    mov edx,[r8+8]
    cmp edx,PCI_CLAIM_BOUND
    je .state_ok
    cmp edx,PCI_CLAIM_FAILED
    jne .bad
.state_ok:
    cmp dword [r8+12],0
    je .bad
    lea r10,[rel nd_boot_claims]
    xor edx,edx
.duplicate:
    cmp edx,ecx
    jae .unique
    cmp r9d,[r10]
    je .bad
    add r10,16
    inc edx
    jmp .duplicate
.unique:
    add r8,16
    inc ecx
    jmp .next
.ok:
    mov eax,1
    ret
.bad:
    xor eax,eax
    ret

; Existing iterator ABI EDI=bus,ESI=device,EDX=function,ECX=vendor/device.
nd_boot_pci_cb:
    push rbx
    shl edi,8
    shl esi,3
    or edi,esi
    or edi,edx
    mov ebx,edi
%ifdef PAOS_DRIVER_DOMAIN_EVERYBOOT
    cmp dword [rel a1_normal_sole],1
    jne .normal_candidate
    cmp ebx,[rel a1_service_guest]
    jne .out                         ; only the exact cold-reserved sole NIC
.normal_candidate:
%endif
%ifdef PAOS_A1_SIGNED_ROUTE
    cmp ebx,[rel a1_service_guest]
    jne .out                         ; no first-spare guess or control fallback
%endif
    mov esi,8
    call pci_bdf_read
    shr eax,8
    cmp eax,[rel nd_boot_class]
    jne .out
    lea rdx,[rel nd_boot_claims]
    mov ecx,[rel nd_boot_claim_n]
.claim:
    test ecx,ecx
    jz .unclaimed
    cmp ebx,[rdx]
    je .claimed
    add rdx,16
    dec ecx
    jmp .claim
.claimed:
%ifdef PAOS_DRIVER_DOMAIN_EVERYBOOT
    ; rc-root 12-17 18:32: the sole PCH GbE was kept native because its only
    ; reset is an unproven AF FLR. Name that on the claimed BDF.
    cmp dword [rel a1_sole_af_flr_kept],1
    jne .out
    cmp ebx,[rel a1_sole_af_flr_bdf]
    jne .out
    mov dword [rel nd_boot_select_error],15 ; NICS_E_SOLE_AF_FLR_UNPROVEN
    cmp dword [rel a1_sole_af_tp_kept],1
    jne .out
    mov dword [rel nd_boot_select_error],16 ; NICS_E_SOLE_AF_TP_SET
%endif
    jmp .out
.unclaimed:
    ; Bounded sorted insertion, independent of iterator order. A duplicate
    ; BDF is an incomplete census, as is overflow; neither can be truncated
    ; into an apparently valid prefix or write beyond the eight slots.
    mov ecx,[rel nd_boot_count]
    cmp ecx,8
    jae .overflow
    lea rdx,[rel nd_boot_candidates]
    xor eax,eax
.duplicate:
    cmp eax,ecx
    jae .insert
    cmp ebx,[rdx+rax*4]
    je .overflow
    inc eax
    jmp .duplicate
.insert:
    test ecx,ecx
    jz .store
    mov eax,[rdx+rcx*4-4]
    cmp eax,ebx
    jb .store
    mov [rdx+rcx*4],eax
    dec ecx
    jmp .insert
.store:
    mov [rdx+rcx*4],ebx
    inc dword [rel nd_boot_count]
    jmp .out
.overflow:
    mov dword [rel nd_boot_count],9
.out:
    pop rbx
    ret

; Peter 12-04: choose by link, not PCI order. With two or more candidates, read
; the link bit of each recognised Intel I226 port and try linked ports first.
; Otherwise the order stays: one candidate, no linked port, or every port linked.
; Reads only: config space and one 32-bit STATUS load per sample. ICR (0xC0) is
; never read, no device or PCI register is written, and nothing is assigned here.
; A port that fails any check is "unknown" and is never touched or excluded.
; If a readable port has no link and none is linked yet, re-read for at most
; ND_LINK_WAIT_MS. R13, the search clock's start, moves by exactly that wait, so
; the discovery gates keep their whole ND_CALL_MS.
ND_LINK_WAIT_MS equ 5000
ND_LINK_POLL_MS equ 50
ND_LINK_STATUS equ 8                ; igc STATUS; bit 1 = link up
ND_LINK_UP equ 1
ND_LINK_DOWN equ 2
ND_LINK_ONES equ 3                  ; all ones: the device did not answer
ND_LINK_E_ID equ 16                 ; the rest are never read
ND_LINK_E_DECODE equ 17
ND_LINK_E_POWER equ 18
ND_LINK_E_BAR equ 19
ND_LINK_E_BRIDGE equ 20
ND_LINK_E_MAP equ 21
nd_link_order:
    push rbx
    push r14
    push r15
    cmp dword [rel nd_boot_count],2
    jb .out
    mov byte [rel nd_link_census],0
    xor ebx,ebx
.admit:
    lea rax,[rel nd_boot_candidates]
    mov edi,[rax+rbx*4]
    call nd_link_admit
    lea rcx,[rel nd_link_state]
    mov [rcx+rbx],al
    lea rcx,[rel nd_link_addr]
    mov [rcx+rbx*8],rdx
    inc ebx
    cmp ebx,[rel nd_boot_count]
    jb .admit
    mov [rel nd_link_n],ebx
    call nd_link_sample
    cmp eax,ND_LINK_DOWN
    jne .sampled                    ; a link already, or nothing readable
    call boot_ms_now
    test rax,rax
    jz .out                         ; no clock, no wait
    cmp rax,ND_BOOT_MS-ND_CALL_MS-ND_LINK_WAIT_MS
    jae .out
    mov r14,rax                     ; wait start
    mov r15,rax                     ; last sample
.wait:
    pause
    call boot_ms_now
    cmp rax,r15
    jb .out                         ; a regressed clock earns no shift
    mov rcx,rax
    sub rcx,r15
    cmp rcx,ND_LINK_POLL_MS
    jb .wait
    mov r15,rax
    call nd_link_sample
    cmp eax,ND_LINK_UP
    je .waited
    mov rax,r15
    sub rax,r14
    cmp rax,ND_LINK_WAIT_MS
    jb .wait
.waited:
    mov rax,r15
    sub rax,r14
    mov [rel nd_link_waited],eax
    add r13,rax
.sampled:
    ; Stable partition: linked ports keep BDF order, then all others keep it.
    xor ecx,ecx
    xor edx,edx
    lea r8,[rel nd_boot_candidates]
    lea r9,[rel nd_link_state]
    lea r10,[rel nd_link_sorted]
.linked:
    cmp byte [r9+rcx],ND_LINK_UP
    jne .linked_next
    mov eax,[r8+rcx*4]
    mov [r10+rdx*4],eax
    inc edx
.linked_next:
    inc ecx
    cmp ecx,[rel nd_boot_count]
    jb .linked
    xor ecx,ecx
.others:
    cmp byte [r9+rcx],ND_LINK_UP
    je .others_next
    mov eax,[r8+rcx*4]
    mov [r10+rdx*4],eax
    inc edx
.others_next:
    inc ecx
    cmp ecx,[rel nd_boot_count]
    jb .others
    xor ecx,ecx
.store:
    mov eax,[r10+rcx*4]
    mov [r8+rcx*4],eax
    inc ecx
    cmp ecx,[rel nd_boot_count]
    jb .store
.out:
    pop r15
    pop r14
    pop rbx
    ret

; One STATUS load per admitted port. EAX=ND_LINK_UP if any port is linked, else
; ND_LINK_DOWN if any answered without a link, else 0. Leaf.
nd_link_sample:
    xor ecx,ecx
    xor eax,eax
    lea r8,[rel nd_link_addr]
    lea r9,[rel nd_link_status]
    lea r10,[rel nd_link_state]
.port:
    mov rdx,[r8+rcx*8]
    test rdx,rdx
    jz .next
    mov edx,[rdx+ND_LINK_STATUS]
    mov [r9+rcx*4],edx
    mov r11d,ND_LINK_ONES
    cmp edx,-1
    je .state
    mov r11d,ND_LINK_UP
    test edx,2
    jnz .up
    mov r11d,ND_LINK_DOWN
    cmp eax,ND_LINK_UP
    je .state
    mov eax,ND_LINK_DOWN
    jmp .state
.up:
    mov eax,ND_LINK_UP
.state:
    mov [r10+rcx],r11b
.next:
    inc ecx
    cmp ecx,[rel nd_link_n]
    jb .port
    ret

; EDI=unclaimed candidate BDF -> EAX=0 with RDX=register base, or EAX=reason
; with RDX=0. Config reads and page-table checks only; no device load.
nd_link_admit:
    push rbx
    push r12
    sub rsp,8
    mov ebx,edi
    xor esi,esi
    call pci_bdf_read
    cmp eax,0x125C8086              ; I226-V
    je .known
    cmp eax,0x125B8086              ; I226-LM
    je .known
    mov eax,ND_LINK_E_ID
    jmp .refused
.known:
    mov edi,ebx
    mov esi,4
    call pci_bdf_read
    test al,2                       ; Command.Memory
    mov eax,ND_LINK_E_DECODE
    jz .refused
    mov edi,ebx
    mov esi,1                       ; power management capability
    call pci_find_cap
    test eax,eax
    jz .power
    lea esi,[rax+4]
    mov edi,ebx
    call pci_bdf_read
    test al,3                       ; D0 only
    jz .bar
.power:
    mov eax,ND_LINK_E_POWER
    jmp .refused
.bar:
    mov edi,ebx
    mov esi,0x10
    call pci_bdf_read
    test al,1
    jnz .bar_bad
    mov r12d,eax
    and r12d,-16
    and eax,6
    jz .base
    cmp eax,4
    jne .bar_bad
    mov edi,ebx
    mov esi,0x14
    call pci_bdf_read
    shl rax,32
    or r12,rax
.base:
    test r12,r12
    jz .bar_bad
    test r12d,0xFFF
    jz .chain
.bar_bad:
    mov eax,ND_LINK_E_BAR
    jmp .refused
.chain:
    mov edi,ebx
    call nd_link_bridges
    test eax,eax
    mov eax,ND_LINK_E_BRIDGE
    jz .refused
    mov rax,r12
    shr rax,34
    jnz .map_bad                    ; the base map covers 16 GiB
    mov rdi,r12
    and rdi,-0x200000
    call pci_mmio_nonram_chunk
    test eax,eax
    jz .map_bad
    call nd_link_leaf
    jz .map_bad
    and eax,0x18
    cmp eax,0x18
    je .ready
    mov rdi,r12
    call mmio_mark_uc               ; our own page-table cache bits, never the device
    test eax,eax
    jz .map_bad
    call nd_link_leaf
    jz .map_bad
    and eax,0x18
    cmp eax,0x18
    jne .map_bad
.ready:
    mov rdx,r12
    xor eax,eax
    jmp .out
.map_bad:
    mov eax,ND_LINK_E_MAP
.refused:
    xor edx,edx
.out:
    add rsp,8
    pop r12
    pop rbx
    ret

; R12=address -> ZF=0 and RAX=its present 2 MiB identity leaf (PAT clear), or ZF=1.
nd_link_leaf:
    mov rdi,r12
    and rdi,-0x200000
    sub rsp,8
    call paging_pd_entry_ptr
    add rsp,8
    test rax,rax
    jz .none
    mov rax,[rax]
    mov ecx,eax
    and ecx,0x1081
    cmp ecx,0x81
    jne .none
    mov rcx,0x000FFFFFFFE00000
    and rcx,rax
    mov rdx,r12
    and rdx,-0x200000
    cmp rcx,rdx
    jne .none
    test rax,rax                    ; present, so never zero
    ret
.none:
    xor eax,eax
    ret

; EDI=BDF -> EAX=1 only when one unambiguous parent chain reaches bus 0 and every
; bridge on it forwards memory. One bridge census per boot serves all ports.
nd_link_bridges:
    push rbx
    push r12
    push r14
    mov ebx,edi
    shr ebx,8
    cmp byte [rel nd_link_census],0
    jne .census
    mov byte [rel nd_link_census],1
    mov dword [rel nd_acs_bridge_n],0
    mov byte [rel nd_acs_overflow],0
    lea rdi,[rel nd_acs_bridge_cb]
    call pci_scan_with_filter
.census:
    cmp byte [rel nd_acs_overflow],0
    jne .bad
    xor r12d,r12d
.up:
    test ebx,ebx
    jz .good
    cmp r12d,ND_ACS_DEPTH
    jae .bad
    inc r12d
    lea r8,[rel nd_acs_bridges]
    mov r14d,-1
    xor ecx,ecx
.find:
    cmp ecx,[rel nd_acs_bridge_n]
    jae .found
    movzx eax,byte [r8+rcx*8+2]     ; secondary bus
    cmp eax,ebx
    jne .find_next
    cmp r14d,-1
    jne .bad                        ; two parents claim this bus
    movzx r14d,word [r8+rcx*8]
.find_next:
    inc ecx
    jmp .find
.found:
    cmp r14d,-1
    je .bad
    mov edi,r14d
    mov esi,4
    call pci_bdf_read
    test al,2
    jz .bad
    mov ebx,r14d
    shr ebx,8                       ; the bridge's own bus
    jmp .up
.good:
    mov eax,1
    jmp .out
.bad:
    xor eax,eax
.out:
    pop r14
    pop r12
    pop rbx
    ret

; W3 (ROOT 109394, SEC 109421 C3/C4): once per boot, before the first group
; gate for the one discovered function and with AMD-Vi or native VT-d owned, turn
; ACS on along its chain: each Root Port (PCIe type 4) and Switch Downstream
; Port (type 6) between it and bus 0, only through pci_ecam_acs_enable.
; VT-d also checks/enables Switch Upstream Ports (5); if they lack the
; required ACS bits, admission refuses. AMD keeps its existing type-4/6 scope.
; PCI bridges and functions off the chain are never written. Parents are
; exact secondary-bus matches from one complete bridge census.
; A missing or duplicate parent, a chain deeper than ND_ACS_DEPTH or
; an overflowing census writes nothing. nd_acs_record keeps count u32, then
; per enabled port: bdf u16, port type u8, status u8, before u32, after u32,
; zero u32. Evidence only: each backend reads ACS fresh at admission.
ND_ACS_BRIDGES equ 32
ND_ACS_DEPTH equ 8
nd_boot_acs_chain:
    push rbx
    push r12
    push r13
    push r14
    push r15
    mov r12d,edi
    mov dword [rel nd_acs_record],0
    cmp byte [rel amdvi_owned],1
    je .owned
    cmp byte [rel vtd_native_ready],1
    jne .out
.owned:
    mov dword [rel nd_acs_bridge_n],0
    mov byte [rel nd_acs_overflow],0
    lea rdi,[rel nd_acs_bridge_cb]
    call pci_scan_with_filter
    cmp byte [rel nd_acs_overflow],0
    jne .out
    xor r13d,r13d                   ; chain length
    mov ebx,r12d
    shr ebx,8                       ; bus whose parent is wanted
.up:
    test ebx,ebx
    jz .write
    cmp r13d,ND_ACS_DEPTH
    jae .out
    lea r8,[rel nd_acs_bridges]
    mov ecx,[rel nd_acs_bridge_n]
    mov r9d,-1
    xor r10d,r10d
.find:
    cmp r10d,ecx
    jae .found
    movzx eax,byte [r8+r10*8+2]     ; secondary bus
    cmp eax,ebx
    jne .find_next
    cmp r9d,-1
    jne .out                        ; two parents: ambiguous, no write
    mov r9d,r10d
.find_next:
    inc r10d
    jmp .find
.found:
    cmp r9d,-1
    je .out                         ; no parent: incomplete, no write
    cmp byte [rel amdvi_owned],1
    je .parent_valid
    ; VT-d: validate every window and port before the first enable store.
    mov eax,r12d
    shr eax,8
    movzx edx,byte [r8+r9*8+2]
    cmp eax,edx
    jb .out
    movzx edx,byte [r8+r9*8+3]
    cmp eax,edx
    ja .out
    cmp byte [r8+r9*8+1],0
    jne .switch_port
    cmp byte [r8+r9*8+4],4
    jne .out
    jmp .parent_valid
.switch_port:
    cmp byte [r8+r9*8+4],5
    je .parent_valid
    cmp byte [r8+r9*8+4],6
    jne .out
.parent_valid:
    lea rax,[rel nd_acs_chain]
    mov [rax+r13],r9b
    inc r13d
    movzx ebx,byte [r8+r9*8+1]      ; the parent's own bus
    jmp .up
.write:
    xor r14d,r14d
.port:
    cmp r14d,r13d
    jae .out
    lea rax,[rel nd_acs_chain]
    movzx r9d,byte [rax+r14]
    lea r15,[rel nd_acs_bridges]
    lea r15,[r15+r9*8]
    movzx eax,byte [r15+4]
    cmp eax,4                       ; Root Port
    je .enable
    cmp eax,6                       ; Switch Downstream Port
    je .enable
    cmp eax,5                       ; VT-d requires the whole chain, including upstream
    jne .next
    cmp byte [rel amdvi_owned],1
    je .next
.enable:
    movzx edi,word [r15]
    call pci_ecam_acs_enable
    mov r10d,[rel nd_acs_record]
    lea r11,[rel nd_acs_record+4]
    shl r10d,4
    add r11,r10
    movzx r8d,word [r15]
    mov [r11],r8w
    mov r8b,[r15+4]
    mov [r11+2],r8b
    mov [r11+3],al
    mov [r11+4],edx
    mov [r11+8],ecx
    mov dword [r11+12],0
    inc dword [rel nd_acs_record]
.next:
    inc r14d
    jmp .port
.out:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbx
    ret

; Existing iterator ABI EDI=bus,ESI=device,EDX=function,ECX=vendor/device.
; Type-1 headers only: bdf, secondary, subordinate and PCIe port type (0xFF
; without a PCIe capability). Read-only; more than ND_ACS_BRIDGES marks overflow.
nd_acs_bridge_cb:
    push rbx
    push r12
    sub rsp,8
    shl edi,8
    shl esi,3
    or edi,esi
    or edi,edx
    mov ebx,edi
    mov esi,0x0C
    call pci_bdf_read
    shr eax,16
    and eax,0x7F
    cmp eax,1
    jne .out
    mov ecx,[rel nd_acs_bridge_n]
    cmp ecx,ND_ACS_BRIDGES
    jb .room
    mov byte [rel nd_acs_overflow],1
    jmp .out
.room:
    lea r12,[rel nd_acs_bridges]
    lea r12,[r12+rcx*8]
    inc dword [rel nd_acs_bridge_n]
    mov qword [r12],0
    mov [r12],bx
    mov byte [r12+4],0xFF
    mov edi,ebx
    mov esi,0x18
    call pci_bdf_read
    shr eax,8
    mov [r12+2],al                  ; secondary
    shr eax,8
    mov [r12+3],al                  ; subordinate
    mov edi,ebx
    mov esi,0x10                    ; PCI Express capability
    call pci_find_cap
    test eax,eax
    jz .out
    mov esi,eax
    mov edi,ebx
    call pci_bdf_read
    shr eax,20
    and eax,0xF
    mov [r12+4],al
.out:
    add rsp,8
    pop r12
    pop rbx
    ret

; Network does not gate public health (spec rev 0.70), so a NIC that cannot
; come up leaves this one record once the domain's own deadline has passed.
; Evidence, never health or policy. A completed scan with no chip writes nothing.
; This is a standing condition and PFRI has one slot: it takes only an empty slot
; or a differing kind 9, so a real failure from the last boot stays readable.
; Lab builds require the network and normally leave no record here. A machine
; that had a port choice is the exception: without a network, this record is the
; only way its link readings reach Windows.
nd_boot_record_tick:
    cmp byte [rel nd_boot_recorded],0
    jne .out
    cmp byte [rel net_required],0
    je .wanted
    cmp dword [rel nd_link_n],0
    je .out
    cmp byte [rel boot_nic_state],NIC_ST_READY
    je .out
.wanted:
    sub rsp,8
    call boot_ms_now
    add rsp,8
    cmp rax,ND_BOOT_MS
    jb .out
    mov byte [rel nd_boot_recorded],1
    cmp dword [rel nd_operational],1
    je .out
    cmp byte [rel nd_boot_attempted],0
    je .never_offered
    mov edx,[rel nd_boot_error]
    test edx,edx
    jz .no_ready
    cmp edx,4
    jne .refused
    cmp dword [rel nd_boot_count],0
    je .out
.refused:
    mov esi,1
    mov ecx,[rel nd_boot_select_error]
    mov r8d,[rel nd_boot_count]
    jmp .save
.no_ready:
    mov esi,2
    mov edx,[rel nd_state]
    mov ecx,[rel nd_fault]
    mov r8d,[rel nd_bdf]
    jmp .save
.never_offered:
    mov esi,3
    xor edx,edx
    xor ecx,ecx
    xor r8d,r8d
.save:
    ; Upper halves are zero unless ports were compared: the first two ports' raw
    ; STATUS in BDF order, then waited ms (16), second state (8), first state (8).
    cmp dword [rel nd_link_n],0
    je .packed
    mov eax,[rel nd_link_status]
    shl rax,32
    or rdx,rax
    mov eax,[rel nd_link_status+4]
    shl rax,32
    or rcx,rax
    movzx eax,word [rel nd_link_waited]
    shl eax,8
    mov al,[rel nd_link_state+1]
    shl eax,8
    mov al,[rel nd_link_state]
    shl rax,32
    or r8,rax
.packed:
    push rsi
    push rdx
    push rcx
    push r8
    call runtime_failure_snapshot
    pop r8
    pop rcx
    pop rdx
    pop rsi
    test eax,eax
    jz .write
    cmp eax,1
    jne .out
    lea r9,[rel runtime_failure_snapshot_bytes]
    cmp word [r9+8],RFR_NIC_BRINGUP
    jne .out
    cmp rsi,[r9+24]
    jne .write
    cmp rdx,[r9+136]
    jne .write
    cmp rcx,[r9+144]
    jne .write
    cmp r8,[r9+152]
    je .out
.write:
    mov edi,RFR_NIC_BRINGUP
    jmp runtime_failure_save
.out:
    ret

nd_boot_profile_name: db 'driver-domain',0
nd_boot_hex: db '0123456789abcdef'
%include "core/abi/wdata.inc"
%macro WDATA_driver_domain_boot 0
align 8
nd_boot_attempted: db 0
nd_boot_recorded: db 0
align 4
nd_boot_error: dd 0
nd_boot_select_error: dd 0
nd_boot_first_error: dd 0
nd_boot_class: dd 0
nd_boot_mode: dd 0
nd_boot_count: dd 0
nd_boot_candidates: times 8 dd 0
nd_boot_bdf: dd 0
nd_boot_claim_n: dd 0
align 8
nd_boot_random: dq 0
nd_boot_nonce: times 17 db 0
align 8
nd_boot_selection: times 592 db 0
nd_boot_a1_selection: times 608 db 0
nd_boot_claims: times 512 db 0
nd_link_addr: times 8 dq 0
nd_link_status: times 8 dd 0            ; last raw STATUS, BDF order
nd_link_sorted: times 8 dd 0
nd_link_state: times 8 db 0             ; BDF order, not the order tried
nd_link_n: dd 0                         ; 0 unless two or more ports were compared
nd_link_waited: dd 0
nd_link_census: db 0
align 4
nd_acs_bridge_n: dd 0
nd_acs_overflow: db 0
align 8
nd_acs_chain: times 8 db 0              ; ND_ACS_DEPTH
nd_acs_bridges: times 256 db 0          ; ND_ACS_BRIDGES*8
nd_acs_record: times 132 db 0           ; 4+ND_ACS_DEPTH*16
%endmacro
WDATA_DEFER WDATA_driver_domain_boot
