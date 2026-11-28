;; MODULE hv/a1_intel_held
;; LAYER 5
;; EXPORTS a1_intel_check_activated, a1_intel_hold, a1_intel_install, a1_intel_block, a1_intel_check, a1_intel_check_window, a1_intel_block_window, a1_intel_check_blocked_window, a1_intel_return_window, a1_intel_check_returned_window, a1_intel_held_state
;; IMPORTS hv/vtd, bus/pci_bdf, core/dma, core/time
;; CAPS CAP_MMIO
;; OWNER td-row6
;; CONTEXT: bsp_only
; Native, serialized held Intel context primitive for Dell G engineering.
; NOT wired into START. No signed admission, reset/IRQ grant, BME enable,
; allocator free or resource-release API is provided. A native return primitive
; restores only the captured compatibility root, after the lifecycle caller
; proves its qualified outward reset and original stopped CPU/producer/IRQ
; custody. A plan pointer/digest is not that authority; no START wiring here.
; The original owner authenticates the full A1 transaction and keeps CPU,
; producers, IRQs and RAM held; a numeric/digest match is not that authority.
;
; RDI resident immutable A1VI/v1/256, RSI exact256. Return0 observed,2 inert
; refusal,3 uncertain with every allocation retained. Full plan copied before
; callbacks and frozen on capture. Fields: START8,generation16,attempt24,
; nonce32 (u64), BDF40(u32),backend44(u32=1),hostRAM48,bytes56,
; original deadline64,TSC_kHz72,return reserve80,A1TX SHA256@88,zero136@120.
; Binding is the complete256 bytes. This leaf's caller owns its provenance.
;
; Eight arena pages: six unpublished translation pages, private context clone,
; immutable peer baseline. The arena is the existing VT-d protected allocation,
; never a relabeled AMD DTE or guest-supplied buffer. DID18 is separate from
; native2, network16 and HDA17. Shared root publication preserves all peers.
; Attach/block uncertainty keeps the private selected context BLOCKED. Return
; uncertainty may include a completed DID1 cache entry: BME/IRQ/RAM stay held,
; the private clone is blocked and no readiness or cache-denial claim is made.

A1V_DID equ 18

%macro A1V_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,312
    mov r12,rsp
    mov qword [r12+264],0          ; default: original attach deadline/BME off
%endmacro
%macro A1V_LEAVE 0
    add rsp,312
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

a1_intel_hold:
    A1V_ENTER
    cmp dword [rel a1v_state],0
    jne .no
    call a1v_copy
    test eax,eax
    jnz .no
    call a1v_preflight
    test eax,eax
    jnz .no
    call a1v_source
    test eax,eax
    jnz .no
    ; No effect before the entire allocation is available and all metadata
    ; and native DMA spans are excluded from guest RAM.
    mov eax,[rel vtd_native_pool_next]
    add eax,8
    jc .no
    cmp eax,VTD_NATIVE_POOL_PAGES
    ja .no
    mov eax,[rel vtd_native_pool_next]
    shl rax,12
    add rax,[rel vtd_native_pool_base]
    mov [rel a1v_expected_pages],rax
    mov rax,[rel vtd_unitb_base]
    mov [rel a1v_held_unit],rax
    mov rax,[rel vtd_cap]
    mov [rel a1v_held_cap],rax
    mov rax,[rel vtd_native_pool_base]
    mov [rel a1v_held_pool],rax
    mov rsi,[rel a1v_source_page]
    lea rdi,[rel a1v_snapshot]
    mov ecx,512
    cld
    rep movsq
    mov rdi,r12
    lea rsi,[rel a1v_plan]
    xchg rdi,rsi
    mov ecx,32
    cld
    rep movsq
    mov dword [rel a1v_state],3       ; sticky custody BEFORE allocator effects
    xor ebx,ebx
.allocate:
    call a1v_budget
    test eax,eax
    jnz .uncertain
    call vtd_native_take_page
    test rax,rax
    jz .uncertain
    test rax,4095
    jnz .uncertain
    test ebx,ebx
    jnz .contiguous
    cmp rax,[rel a1v_expected_pages]
    jne .uncertain
    mov [rel a1v_pages],rax
.contiguous:
    mov edx,ebx
    shl rdx,12
    add rdx,[rel a1v_pages]
    cmp rax,rdx
    jne .uncertain
    inc ebx
    cmp ebx,8
    jb .allocate
    mov rax,[rel a1v_pages]
    lea r14,[rax+6*4096]
    lea r15,[rax+7*4096]
    mov [rel a1v_clone],r14
    mov [rel a1v_baseline],r15
    call a1v_tree_build
    test eax,eax
    jnz .uncertain
    ; Recheck the original root/source, identity and owner facts. A different
    ; compatible context is not permission to silently recapture the census.
    call a1v_preflight
    test eax,eax
    jnz .uncertain
    call a1v_source_unchanged
    test eax,eax
    jnz .uncertain
    lea rsi,[rel a1v_snapshot]
    mov rdi,r15
    mov ecx,512
    rep movsq
    mov rsi,r15
    mov rdi,r14
    mov ecx,512
    rep movsq
    mov qword [r14+0xfe*16],0
    mov qword [r14+0xfe*16+8],0
    mov rdi,r14
    call a1v_flush_page
    ; Source and root must remain the captured bytes before publication.
    mov rsi,[rel a1v_source_page]
    mov rdi,r15
    mov ecx,512
    repe cmpsq
    jne .uncertain
    call a1v_source_unchanged
    test eax,eax
    jnz .uncertain
    call a1v_budget
    test eax,eax
    jnz .uncertain
    mov rax,[rel a1v_root_slot]
    mov rdx,r14
    or rdx,1
    mov [rax],rdx
    clflush [rax]
    mfence
    mov byte [rel a1v_published],1
    mov edi,1                       ; drain old compatibility DID1
    call a1v_invalidate
    test eax,eax
    jz .uncertain
    call a1v_preflight
    test eax,eax
    jnz .uncertain
    call a1v_tree_check
    test eax,eax
    jnz .uncertain
    call a1v_context_blocked
    test eax,eax
    jnz .uncertain
    mov dword [rel a1v_state],1       ; observed blocked, still all resources held
    xor eax,eax
    jmp .out
.no:
    mov eax,2
    jmp .out
.uncertain:
    mov eax,3
.out:
    A1V_LEAVE

; Native installer only. The authenticated original lifecycle still owes its
; current checked inbound MAC reset and IRQ fence before calling this leaf.
; No caller-supplied "reset passed" bit or guest-accessible operation exists.
a1_intel_install:
    A1V_ENTER
    cmp dword [rel a1v_state],1
    jne .no
    call a1v_bound
    test eax,eax
    jnz .no
    mov dword [rel a1v_state],3
    mov rbx,[rel a1v_clone]
    mov qword [rbx+0xfe*16+8],(A1V_DID<<8)|2
    mov rax,[rel a1v_pages]
    or rax,1
    mov [rbx+0xfe*16],rax
    clflush [rbx+0xfe*16]
    mfence
    mov edi,A1V_DID
    call a1v_invalidate
    test eax,eax
    jz .uncertain
    call a1v_preflight
    test eax,eax
    jnz .uncertain
    call a1v_tree_check
    test eax,eax
    jnz .uncertain
    mov dword [rel a1v_state],2
    call a1v_context_blocked
    test eax,eax
    jnz .uncertain
    xor eax,eax
    jmp .out
.no:
    mov eax,2
    jmp .out
.uncertain:
    call a1v_raw_block
    mov dword [rel a1v_state],3
    mov eax,3
.out:
    A1V_LEAVE

; CPU/producers/IRQ must already be fenced and BME observed off. Successful
; block retires only translation ownership, not RAM/IRQ/reset custody. No
; free or DID1 restoration occurs; outward reset is still owed by the owner.
a1_intel_block:
    A1V_ENTER
    cmp dword [rel a1v_state],2
    jne .no
    call a1v_bound
    test eax,eax
    jnz .no
    call a1v_do_block
    jmp .out
.no:
    mov eax,2
.out:
    A1V_LEAVE

; A long-running original guest outlives its attach-call deadline. These
; native-only entries take RDX=resident {operation_start,deadline,reserve},24
; bytes, copied before callbacks. The authenticated owner captures this window
; for the accepted operation, never from guest input. Full original plan stays
; byte-identical. Window <=4000ms, original clock, no callback renewal/retry.
; Active check requires observed BME on and state2; retirement requires BME
; off and retains reset/RAM/IRQ custody. No effect or ready grant is added.
a1_intel_block_window:
    A1V_ENTER
    cmp dword [rel a1v_state],2
    jne .no
    call a1v_window_capture
    test eax,eax
    jnz .no
    mov qword [r12+264],1
    call a1v_bound
    test eax,eax
    jnz .no
    call a1v_do_block
    jmp .out
.no:
    mov eax,2
.out:
    A1V_LEAVE

a1_intel_check_window:
    A1V_ENTER
    cmp dword [rel a1v_state],2
    jne .no
    call a1v_window_capture
    test eax,eax
    jnz .no
    mov qword [r12+264],2
    call a1v_bound
    jmp .out
.no:
    mov eax,2
.out:
    A1V_LEAVE

; Read-only post-retirement containment check under the original owner's
; bounded return window. State1 is initial hold, not completed retirement.
; BME remains off, selected context zero and all pages/custody retained.
a1_intel_check_blocked_window:
    A1V_ENTER
    cmp dword [rel a1v_state],4
    jne .no
    call a1v_window_capture
    test eax,eax
    jnz .no
    mov qword [r12+264],1
    call a1v_bound
    test eax,eax
    jnz .no
    ; Re-observe time after metadata callbacks, then compare original live
    ; sources without another callback or renewal opportunity.
    call a1v_budget
    test eax,eax
    jnz .no
    cmp dword [rel a1v_state],4
    jne .no
    mov rsi,[r12+296]
    lea rdi,[r12+272]
    mov ecx,3
    cld
    repe cmpsq
    jne .no
    mov rsi,[r12+256]
    mov rdi,r12
    mov ecx,32
    repe cmpsq
    jne .no
    call a1v_tree_check
    test eax,eax
    jnz .no
    call a1v_context_blocked
    jmp .out
.no:
    mov eax,2
.out:
    A1V_LEAVE

; Native-only return AFTER the original lifecycle proves outward reset and
; still holds CPU/producers/IRQ/BMEoff/guest RAM. This leaf is not a reset or
; authority API. Restore only the original captured root pointer, never copy
; compatibility words into a live unowned context. All eight pages stay held.
; State5 means cache-completed original root observation, not network-ready.
a1_intel_return_window:
    A1V_ENTER
    cmp dword [rel a1v_state],4
    jne .no
    call a1v_window_capture
    test eax,eax
    jnz .no
    mov qword [r12+264],1
    mov qword [r12+304],0
    call a1v_bound
    test eax,eax
    jnz .no
    call a1v_budget
    test eax,eax
    jnz .no
    call a1v_return_raw
    test eax,eax
    jnz .no
    mov dword [rel a1v_state],3       ; BEFORE root publication
    mov rax,[rel a1v_root_slot]
    mov rdx,[rel a1v_source_page]
    or rdx,1
    mov [rax],rdx
    clflush [rax]
    mfence
    mov qword [r12+304],3
    mov edi,A1V_DID
    call a1v_invalidate
    test eax,eax
    jz .uncertain
    mov edi,1
    call a1v_invalidate
    test eax,eax
    jz .uncertain
    call a1v_return_validate
    test eax,eax
    jnz .uncertain
    mov dword [rel a1v_state],5
    xor eax,eax
    jmp .out
.no:
    mov eax,2
    jmp .out
.uncertain:
    ; Cache completion may be unknown. Re-block our retained clone, and
    ; republish it only if the original owned root is still exactly ours.
    ; Never overwrite a replacement root; BME/IRQ/RAM custody stays held.
    mov dword [rel a1v_state],3
    call a1v_raw_block
    mov rax,[rel a1v_root_slot]
    cmp rax,[rel vtd_root]
    jne .poisoned
    cmp qword [rax+8],0
    jne .poisoned
    mov rcx,[rel a1v_held_unit]
    cmp [rcx+0x20],rax
    jne .poisoned
    mov rdx,[rel a1v_source_page]
    or rdx,1
    cmp [rax],rdx
    jne .poisoned
    mov rdx,[rel a1v_clone]
    or rdx,1
    mov [rax],rdx
    clflush [rax]
    mfence
.poisoned:
    mov eax,3
.out:
    A1V_LEAVE

; Read-only returned-root check, same original window, no root/cache writes.
a1_intel_check_returned_window:
    A1V_ENTER
    cmp dword [rel a1v_state],5
    jne .no
    call a1v_window_capture
    test eax,eax
    jnz .no
    mov qword [r12+264],1
    mov qword [r12+304],5
    call a1v_copy
    test eax,eax
    jnz .no
    call a1v_return_validate
    jmp .out
.no:
    mov eax,2
.out:
    A1V_LEAVE

a1v_return_validate:
    sub rsp,8
    call a1v_preflight
    test eax,eax
    jnz .out
    call a1v_tree_check
    test eax,eax
    jnz .out
    call a1v_budget
    test eax,eax
    jnz .out
    call a1v_return_raw            ; no imported callback after final sources
.out:
    add rsp,8
    ret

; Raw original plan/window/IF/root/source/peer comparisons. The original
; snapshot and private baseline must both agree with the original source;
; callback mutation cannot manufacture a fresh compatible census.
a1v_return_raw:
    sub rsp,8
    ; These live native fields and tree may have drifted during the final
    ; imported clock/metadata observation. No callback follows this census.
    mov eax,4
    cmp qword [r12+304],0
    je .state
    mov eax,[r12+304]
.state:
    cmp eax,[rel a1v_state]
    jne .no
    cmp byte [rel vtd_native_ready],1
    jne .no
    cmp byte [rel vtd_enabled],1
    jne .no
    cmp byte [rel vtd_qi_on],1
    jne .no
    cmp dword [rel vtd_fault_count],0
    jne .no
    mov rax,[rel vtd_cap]
    cmp rax,[rel a1v_held_cap]
    jne .no
    mov rcx,[rel a1v_held_unit]
    cmp rax,[rcx+8]
    jne .no
    mov eax,[rcx+0x1c]
    and eax,0x84000000
    cmp eax,0x84000000
    jne .no
    test dword [rcx+0x34],0xff
    jnz .no
    mov rax,[rel vtd_native_pool_base]
    cmp rax,[rel a1v_held_pool]
    jne .no
    call a1v_tree_check
    test eax,eax
    jnz .no
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    mov rsi,[r12+256]
    mov rdi,r12
    mov ecx,32
    cld
    repe cmpsq
    jne .no
    lea rdi,[rel a1v_plan]
    mov rsi,r12
    mov ecx,32
    repe cmpsq
    jne .no
    mov rsi,[r12+296]
    lea rdi,[r12+272]
    mov ecx,3
    repe cmpsq
    jne .no
    mov rax,[rel a1v_root_slot]
    cmp rax,[rel vtd_root]
    jne .no
    cmp qword [rax+8],0
    jne .no
    mov rcx,[rel a1v_held_unit]
    cmp rcx,[rel vtd_unitb_base]
    jne .no
    cmp [rcx+0x20],rax
    jne .no
    mov rdx,[rel a1v_clone]
    cmp qword [r12+304],0
    je .root
    mov rdx,[rel a1v_source_page]
.root:
    or rdx,1
    cmp [rax],rdx
    jne .no
    lea rdi,[rel a1v_snapshot]
    mov rsi,[rel a1v_source_page]
    mov ecx,512
    repe cmpsq
    jne .no
    lea rdi,[rel a1v_snapshot]
    mov rsi,[rel a1v_baseline]
    mov ecx,512
    repe cmpsq
    jne .no
    ; Clone remains blocked even when the original root is returned.
    mov rdx,[rel a1v_clone]
    call a1v_clone_census
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

; No imported call before all window bytes are in the private stack frame.
a1v_window_capture:
    test rdx,rdx
    jz .no
    test rdx,7
    jnz .no
    mov rax,rdx
    add rax,23
    jc .no
    shr rax,47
    jnz .no
    mov [r12+296],rdx
    mov rax,[rdx]
    mov [r12+272],rax
    test rax,rax
    jz .no
    mov rax,[rdx+8]
    mov [r12+280],rax
    cmp rax,[r12+272]
    jbe .no
    mov rax,[rdx+16]
    mov [r12+288],rax
    test rax,rax
    jz .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1v_do_block:
    sub rsp,8
    mov dword [rel a1v_state],3
    call a1v_raw_block
    mov edi,A1V_DID
    call a1v_invalidate
    test eax,eax
    jz .uncertain
    call a1v_preflight
    test eax,eax
    jnz .uncertain
    call a1v_tree_check
    test eax,eax
    jnz .uncertain
    mov dword [rel a1v_state],4
    call a1v_context_blocked
    test eax,eax
    jnz .uncertain
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel a1v_state],3
    mov eax,3
.out:
    add rsp,8
    ret

; Read-only parked activation readback. No operation window is accepted or
; opened: the ORIGINAL attach deadline and reserve still apply. Only installed
; state2 with actual BME ON is accepted. No table, cache or PCI effect here.
a1_intel_check_activated:
    A1V_ENTER
    cmp dword [rel a1v_state],2
    jne .no
    mov qword [r12+264],3
    call a1v_bound
    jmp .out
.no:
    mov eax,2
.out:
    A1V_LEAVE

a1_intel_check:
    A1V_ENTER
    mov eax,[rel a1v_state]
    cmp eax,1
    je .bound
    cmp eax,2
    je .bound
    cmp eax,4
    jne .no
.bound:
    call a1v_bound
    jmp .out
.no:
    mov eax,2
.out:
    A1V_LEAVE

a1v_bound:
    sub rsp,8
    call a1v_copy
    test eax,eax
    jnz .no
    mov rsi,r12
    lea rdi,[rel a1v_plan]
    mov ecx,32
    cld
    repe cmpsq
    jne .no
    call a1v_preflight
    test eax,eax
    jnz .no
    call a1v_tree_check
    test eax,eax
    jnz .no
    call a1v_context_blocked
    test eax,eax
    jnz .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

; Containment writes target this allocation only, even if the live root has
; drifted. Never write an unowned replacement or restore the broad domain.
a1v_raw_block:
    mov rax,[rel a1v_clone]
    mov qword [rax+0xfe*16],0
    mov qword [rax+0xfe*16+8],0
    clflush [rax+0xfe*16]
    mfence
    ret

; Six pages: PML4, PDPT, four PDs. Exactly GPA[0,bytes) -> held host RAM,
; 2MiB RW leaves; every other entry zero. CAP.SLLPS2M is checked preflight.
a1v_tree_expected:
    xor eax,eax
    test ecx,ecx
    jz .root
    cmp ecx,512
    jb .out
    cmp ecx,1024
    jb .pdpt
    mov edx,ecx
    sub edx,1024
    mov r8,[r12+56]
    shr r8,21
    cmp rdx,r8
    jae .out
    mov rax,rdx
    shl rax,21
    add rax,[r12+48]
    or rax,0x83
    ret
.root:
    mov rax,[rel a1v_pages]
    add rax,4096
    or rax,3
    ret
.pdpt:
    mov edx,ecx
    sub edx,512
    mov r8,[r12+56]
    add r8,0x3fffffff
    shr r8,30
    cmp rdx,r8
    jae .out
    add edx,2
    shl rdx,12
    mov rax,[rel a1v_pages]
    add rax,rdx
    or rax,3
.out:
    ret

a1v_tree_build:
    push rbx
    push rbp
    sub rsp,8
    mov rbp,[rel a1v_pages]
    xor ebx,ebx
.entry:
    mov ecx,ebx
    call a1v_tree_expected
    mov [rbp+rbx*8],rax
    inc ebx
    cmp ebx,3072
    jb .entry
    xor ebx,ebx
.flush:
    mov edi,ebx
    shl rdi,12
    add rdi,rbp
    call a1v_flush_page
    inc ebx
    cmp ebx,6
    jb .flush
    call a1v_budget
    add rsp,8
    pop rbp
    pop rbx
    ret

a1v_tree_check:
    mov r11,[rel a1v_pages]
    xor ecx,ecx
.entry:
    ; expected destroys RDX/R8 only; index and base remain independent.
    sub rsp,8
    call a1v_tree_expected
    add rsp,8
    cmp [r11+rcx*8],rax
    jne .no
    inc ecx
    cmp ecx,3072
    jb .entry
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; Outer scalar check and private copy. A resident immutable native plan is an
; owner obligation; these arithmetic checks are not arbitrary-pointer probes.
a1v_copy:
    cmp rsi,256
    jne .no
    test rdi,rdi
    jz .no
    test rdi,7
    jnz .no
    mov rax,rdi
    add rax,255
    jc .no
    shr rax,47
    jnz .no
    mov [r12+256],rdi             ; private-only source span, not binding data
    mov rsi,rdi
    mov rdi,r12
    mov ecx,32
    cld
    rep movsq
    cmp dword [r12],'A1VI'
    jne .no
    cmp dword [r12+4],(256<<16)|1
    jne .no
    mov ecx,8
.ids:
    cmp qword [r12+rcx],0
    je .no
    add ecx,8
    cmp ecx,40
    jb .ids
    cmp dword [r12+40],0xfe
    jne .no
    cmp dword [r12+44],1
    jne .no
    mov ecx,120
.reserved:
    cmp qword [r12+rcx],0
    jne .no
    add ecx,8
    cmp ecx,256
    jb .reserved
    mov rax,[r12+88]
    or rax,[r12+96]
    or rax,[r12+104]
    or rax,[r12+112]
    jz .no
    cmp qword [r12+72],100000
    jb .no
    cmp qword [r12+72],10000000
    ja .no
    mov r13,[r12+48]
    test r13,r13
    jz .no
    test r13,0x1fffff
    jnz .no
    mov r14,[r12+56]
    test r14,r14
    jz .no
    test r14,0x1fffff
    jnz .no
    mov rax,0x100000000
    cmp r14,rax
    ja .no
    add r14,r13
    jc .no
    lea rax,[r14-1]
    shr rax,47
    jnz .no
    pushfq
    pop rax
    test eax,0x200
    jnz .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1v_budget:
    sub rsp,8
    call tsc_now
    cmp qword [r12+264],3
    je .attach
    cmp qword [r12+264],0
    jne .window
.attach:
    cmp rax,[r12+64]
    jae .no
    mov rdx,[r12+64]
    sub rdx,rax
    cmp rdx,[r12+80]
    jbe .no
    xor eax,eax
    jmp .out
.window:
    cmp rax,[r12+272]
    jb .no                         ; a future/rolled-back owner clock refuses
    mov rdx,[r12+280]
    sub rdx,[r12+272]
    jc .no
    mov rcx,[r12+72]
    imul rcx,4000
    cmp rdx,rcx
    ja .no
    cmp rdx,[r12+288]
    jbe .no
    mov rdx,[r12+280]
    sub rdx,rax
    jc .no
    cmp rdx,[r12+288]
    jbe .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1v_preflight:
    push rbx
    call a1v_budget
    test eax,eax
    jnz .no
    cmp byte [rel vtd_native_ready],1
    jne .no
    cmp byte [rel vtd_enabled],1
    jne .no
    cmp byte [rel vtd_qi_on],1
    jne .no
    cmp dword [rel vtd_fault_count],0
    jne .no
    cmp dword [rel a1v_state],0
    je .current
    mov rax,[rel vtd_unitb_base]
    cmp rax,[rel a1v_held_unit]
    jne .no
    mov rax,[rel vtd_cap]
    cmp rax,[rel a1v_held_cap]
    jne .no
    mov rax,[rel vtd_native_pool_base]
    cmp rax,[rel a1v_held_pool]
    jne .no
.current:
    mov rbx,[rel vtd_unitb_base]
    test rbx,rbx
    jz .no
    test rbx,4095
    jnz .no
    mov rax,rbx
    shr rax,47
    jnz .no
    mov eax,[rbx+0x1c]
    and eax,0x84000000              ; live TE + queued invalidation
    cmp eax,0x84000000
    jne .no
    test dword [rbx+0x34],0xff
    jnz .no
    mov rax,[rel vtd_cap]
    cmp [rbx+8],rax
    jne .no
    mov rcx,rax
    shr rcx,16
    and ecx,63
    inc ecx                       ; CAP.MGAW is width minus one
    cmp ecx,47
    jae .physical
    mov rdx,[r12+48]
    add rdx,[r12+56]
    dec rdx
    shr rdx,cl
    jnz .no
.physical:
    mov rax,[rel vtd_root]
    test rax,rax
    jz .no
    test rax,4095
    jnz .no
    mov rdx,rax
    shr rdx,47
    jnz .no
    cmp [rbx+0x20],rax
    jne .no
    bt qword [rel vtd_cap],10       ; required48-bit guest second level
    jnc .no
    bt qword [rel vtd_cap],34       ; 2MiB leaves, never assume capability
    jnc .no
    mov edi,0xfe
    call vtd_hda_foreign_drhd
    test eax,eax
    jnz .no
    mov edi,0xfe
    call vtd_hda_ats_state
    cmp eax,3
    jae .no                        ; unread2 is TT00, never claimed absent
    mov edi,0xfe
    xor esi,esi
    call pci_bdf_read
    cmp eax,0x15d78086
    jne .no
    mov edi,0xfe
    mov esi,8
    call pci_bdf_read
    cmp eax,0x02000021
    jne .no
    mov edi,0xfe
    mov esi,0x2c
    call pci_bdf_read
    cmp eax,0x08161028
    jne .no
    mov edi,0xfe
    mov esi,4
    call pci_bdf_read
    cmp eax,-1
    je .no
    test eax,4
    jz .bme_off
    cmp qword [r12+264],3           ; parked activation uses original deadline
    je .bme_state
    cmp qword [r12+264],2           ; native live operation window
    jne .no
.bme_state:
    cmp dword [rel a1v_state],2
    jne .no
    jmp .bme_checked
.bme_off:
    cmp qword [r12+264],3
    je .no
    cmp qword [r12+264],2
    je .no
.bme_checked:
    ; No native allocation or VT-d metadata may overlap guest RAM.
    xor ebx,ebx
.record:
    mov edi,ebx
    call dma_iommu_record
    call a1v_disjoint
    test eax,eax
    jnz .no
    inc ebx
    cmp ebx,DMA_IOMMU_SLOTS
    jb .record
    lea rax,[rel a1v_storage_start]
    mov edx,a1v_storage_end-a1v_storage_start
    call a1v_disjoint
    test eax,eax
    jnz .no
    mov rax,[r12+256]
    mov edx,256
    call a1v_disjoint
    test eax,eax
    jnz .no
    cmp qword [r12+264],3
    je .window_disjoint
    cmp qword [r12+264],0
    je .window_disjoint
    mov rax,[r12+296]
    mov edx,24
    call a1v_disjoint
    test eax,eax
    jnz .no
.window_disjoint:
    mov rax,r12
    and rax,-4096
    sub rax,4096
    mov edx,3*4096                ; this leaf's stack, spills and return frame
    call a1v_disjoint
    test eax,eax
    jnz .no
    mov rax,[rel vtd_native_pool_base]
    test rax,rax
    jz .no
    test rax,4095
    jnz .no
    mov rdx,rax
    shr rdx,47
    jnz .no
    mov edx,VTD_NATIVE_POOL_BYTES
    call a1v_disjoint
    test eax,eax
    jnz .no
    mov rax,[rel vtd_root]
    mov edx,4096
    call a1v_disjoint
    test eax,eax
    jnz .no
    mov rax,[rel vtd_unitb_base]
    mov edx,4096
    call a1v_disjoint
    test eax,eax
    jnz .no
    xor eax,eax
    pop rbx
    ret
.no:
    mov eax,2
    pop rbx
    ret

; RAX base,RDX bytes. R12 points only to the private immutable plan copy.
a1v_disjoint:
    test rdx,rdx
    jz .yes
    mov r10,rax
    add r10,rdx
    jc .no
    mov r8,[r12+48]
    mov r9,r8
    add r9,[r12+56]
    cmp rax,r9
    jae .yes
    cmp r10,r8
    jbe .yes
.no:
    mov eax,2
    ret
.yes:
    xor eax,eax
    ret

; Initial source must be the exact live compatibility context. Only root bus0
; is republished, through a new private copy; original source stays untouched.
a1v_source:
    mov rdx,[rel vtd_root]
    mov rax,[rdx]
    mov rcx,rax
    and ecx,4095
    cmp ecx,1
    jne .no
    cmp qword [rdx+8],0
    jne .no
    and rax,-4096
    test rax,rax
    jz .no
    mov rcx,rax
    shr rcx,47
    jnz .no
    push rax
    push rdx
    mov edx,4096
    call a1v_disjoint
    pop rdx
    pop rcx
    test eax,eax
    jnz .no
    mov rax,rcx
    mov rcx,[rel vtd_id_pml4]
    or rcx,1
    cmp [rax+0xfe*16],rcx
    jne .no
    cmp qword [rax+0xfe*16+8],0x102
    jne .no
    mov [rel a1v_source_page],rax
    mov [rel a1v_root_slot],rdx
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; Do not update the captured root or census after external calls begin.
a1v_source_unchanged:
    mov rdx,[rel a1v_root_slot]
    cmp rdx,[rel vtd_root]
    jne .no
    cmp qword [rdx+8],0
    jne .no
    mov rax,[rel a1v_source_page]
    mov rcx,rax
    or rcx,1
    cmp [rdx],rcx
    jne .no
    mov rsi,rax
    lea rdi,[rel a1v_snapshot]
    mov ecx,512
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1v_flush_page:
    mov ecx,64
.line:
    clflush [rdi]
    add rdi,64
    loop .line
    mfence
    ret

; Exact clone census. No peer is owned, reset or mapped into guest space.
a1v_context_blocked:
    mov rax,[rel a1v_root_slot]
    cmp rax,[rel vtd_root]
    jne .no
    cmp qword [rax+8],0
    jne .no
    mov rdx,[rel a1v_clone]
    mov rcx,rdx
    or rcx,1
    cmp [rax],rcx
    jne .no
    jmp a1v_clone_census
.no:
    mov eax,2
    ret

; RDX is our private clone; selected entry follows state2 or remains zero.
a1v_clone_census:
    mov rsi,[rel a1v_baseline]
    xor ecx,ecx
.word:
    xor eax,eax
    cmp ecx,0xfe*2
    je .target_low
    cmp ecx,0xfe*2+1
    je .target_high
    mov rax,[rsi+rcx*8]
    jmp .expected
.target_low:
    cmp dword [rel a1v_state],2
    jne .expected
    mov rax,[rel a1v_pages]
    or rax,1
    jmp .expected
.target_high:
    cmp dword [rel a1v_state],2
    jne .expected
    mov eax,(A1V_DID<<8)|2
.expected:
    cmp [rdx+rcx*8],rax
    jne .no
    inc ecx
    cmp ecx,512
    jb .word
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; Domain EDI. Actual canonical helpers must observe their own completed token.
; Device-selective old-DID, CM-negative0 and drained domain IOTLB; no global
; invalidation and no fresh private deadline. Any partial completion is poison.
a1v_invalidate:
    push rbx
    mov ebx,edi
    call a1v_budget
    test eax,eax
    jnz .no
    mov edi,ebx
    mov esi,0xfe
    call vtd_dev_cc
    test eax,eax
    jz .no
    bt qword [rel vtd_cap],7
    jnc .iotlb
    call a1v_budget
    test eax,eax
    jnz .no
    xor edi,edi
    mov esi,0xfe
    call vtd_dev_cc
    test eax,eax
    jz .no
.iotlb:
    mov esi,1
    call vtd_drain_hint
    push rsi
    sub rsp,8
    call a1v_budget
    add rsp,8
    pop rsi
    test eax,eax
    jnz .no
    mov edi,ebx
    call vtd_native_iotlb_invalidate.domain
    test eax,eax
    jz .no
    call a1v_budget
    test eax,eax
    jnz .no
    mov eax,1
    pop rbx
    ret
.no:
    xor eax,eax
    pop rbx
    ret

%include "core/abi/wdata.inc"
%macro WDATA_a1_intel_held 0
alignb 16
a1v_storage_start:
a1_intel_held_state:
a1v_state: resd 1
a1v_published: resd 1
a1v_pages: resq 1
a1v_clone: resq 1
a1v_baseline: resq 1
a1v_source_page: resq 1
a1v_root_slot: resq 1
a1v_plan: resb 256
a1v_expected_pages: resq 1
a1v_held_unit: resq 1
a1v_held_cap: resq 1
a1v_held_pool: resq 1
a1v_snapshot: resb 4096
a1v_storage_end:
%endmacro
WDATA_BSS_DEFER WDATA_a1_intel_held
