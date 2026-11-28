;; MODULE hv/driver_domain_dell_owner
;; LAYER 5
;; EXPORTS nd_dell_owner_check_resume, nd_dell_owner_capture, nd_dell_owner_check, nd_dell_owner_check_custody, nd_dell_owner_check_stopped_custody, nd_dell_owner_open_exit, nd_dell_owner_check_exit, nd_dell_owner_open_timer, nd_dell_owner_check_timer, nd_dell_owner_open_pio, nd_dell_owner_check_pio, nd_dell_owner_close_exit, nd_dell_owner_open_return, nd_dell_owner_check_return, nd_dell_owner_close_return, nd_dell_return_window, nd_dell_return_state, nd_dell_exit_window, nd_dell_owner_state, nd_dell_owner_binding
;; IMPORTS hv/driver_domain_dell_quiesce, hv/driver_domain, hv/driver_domain_a1probe, hv/a1_transaction, hv/a1_nic_selection, hv/a1_service_selection, hv/hv_ops, hv/vmx, core/memory_budget, core/lib/sha256, core/time
;; CAPS
;; OWNER td-row6
;; CONTEXT: bsp_only
; Read-only original-loader binding, currently unwired. No reset/DMA/IRQ,
; assignment, ready, release or reuse authority follows from capture. No caller
; plan/receipt/permission flag is accepted. The only input is this loader's
; actual SLAT root, which must be its control-region +0x2000.
; Private2312: A1VI256, native tuple128, complete A1TX880, fresh A1NS608,
; original probe request320, map64, exact allocator prefix56.
; Native serialization/resident storage are required; guest cannot call this.

A1DO_BYTES equ 2312
%macro A1DO_ENTER 0
    push rbx
    push rbp
    push r12
    push r13
    push r14
    push r15
    sub rsp,A1DO_BYTES
    mov r12,rsp
    mov r13,rdi
    mov rdi,r12
    xor eax,eax
    mov ecx,A1DO_BYTES/8
    cld
    rep stosq
%endmacro
%macro A1DO_LEAVE 0
    add rsp,A1DO_BYTES
    pop r15
    pop r14
    pop r13
    pop r12
    pop rbp
    pop rbx
    ret
%endmacro

nd_dell_owner_capture:
    A1DO_ENTER
    cmp dword [rel nd_dell_owner_state],0
    jne .no
    call a1do_make
    test eax,eax
    jnz .no
    lea rdi,[rel nd_dell_owner_binding]
    mov rsi,r12
    mov ecx,A1DO_BYTES/8
    cld
    rep movsq
    mov dword [rel nd_dell_owner_state],1
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    A1DO_LEAVE

; Before effects only: the original full config still must match. Subsequent
; lifecycle checks need the separate checked config/IRQ/reset state transition;
; do not weaken this comparison after physically masking interrupts.
nd_dell_owner_check:
    A1DO_ENTER
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    mov r13,[rel nd_dell_owner_binding+256+56]
    call a1do_make
    test eax,eax
    jnz .no
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,A1DO_BYTES/8
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    A1DO_LEAVE

; Prelaunch custody only, after explicit physical transitions. Does NOT
; accept a changed PCI snapshot, qualify a reset or check DMA/IRQ state.
; The native controller must independently compare its exact expected fresh
; topology/config and invoke the held Intel/IRQ/raw reset checks. This keeps
; the original pre-effect check above strict. Still parked, never live/reuse.
nd_dell_owner_check_custody:
    A1DO_ENTER
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    mov r13,[rel nd_dell_owner_binding+256+56]
    call a1do_make_custody
    test eax,eax
    jnz .no
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,A1DO_BYTES/8
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    A1DO_LEAVE

; Original native terminal only, after actual CPU/VMX/VMCB shutdown and before
; RAM release. Reconstructs the same complete immutable binding/allocator key.
; No producer-fence, reset window, physical-state, release or ready authority.
; A faulted/expired boot still retains custody: cleanup needs a separate bounded
; native operation window, never renewal of this START's attach/boot deadline.
nd_dell_owner_check_stopped_custody:
    A1DO_ENTER
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    cmp dword [rel a1do_exit_valid],0
    jne .no
    mov r13,[rel nd_dell_owner_binding+256+56]
    mov r14d,5                     ; original snapshot + actual stopped owner
    call a1do_build
    test eax,eax
    jnz .no
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,A1DO_BYTES/8
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    A1DO_LEAVE

; Original running owner, one actual VMX EPT-exit ordinal. The native entry
; must hold serialized BSP/IF0 throughout open/check/close. No guest record or
; supplied window grants authority. Window is opened once, never by checks.
nd_dell_owner_open_exit:
    mov eax,48
    jmp a1do_open_operation

; Independent native sampling entry. No reason/window is caller-supplied.
; Timer authority cannot be used by the EPT access/check entry points.
nd_dell_owner_open_timer:
    mov eax,52
    jmp a1do_open_operation
; Scalar configuration PIO has its own actual reason30 authority.
nd_dell_owner_open_pio:
    mov eax,30
a1do_open_operation:
    push rbx
    push r12
    push r13
    mov ebx,eax
    cmp dword [rel a1do_exit_valid],0
    jne .no
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    cmp [rel hv_exit_reason],ebx
    jne .no
    mov r12d,[rel hv_linux_exits]
    test r12d,r12d
    jz .no
    cmp r12d,[rel a1do_exit_ordinal]
    jbe .no
    call nd_clock                    ; original absolute boot/restart policy
    test eax,eax
    jz .no
    call tsc_now
    test rax,rax
    jz .no
    cmp rax,[rel a1do_exit_bound]
    jb .no
    mov rcx,[rel nd_dell_owner_binding+72]
    cmp rcx,100000
    jb .no
    cmp rcx,10000000
    ja .no
    mov rdx,rcx
    imul rdx,4000
    add rdx,rax
    jc .no
    imul rcx,100
    mov [rel nd_dell_exit_window],rax
    mov [rel nd_dell_exit_window+8],rdx
    mov [rel nd_dell_exit_window+16],rcx
    mov [rel a1do_exit_bound],rax
    mov [rel a1do_exit_bound+8],rdx
    mov [rel a1do_exit_bound+16],rcx
    mov [rel a1do_exit_ordinal],r12d
    mov [rel a1do_exit_reason],ebx
    mov dword [rel a1do_exit_valid],1
    call a1do_check_operation
    test eax,eax
    jz .out
    mov dword [rel a1do_exit_valid],0
.no:
    mov eax,2
.out:
    pop r13
    pop r12
    pop rbx
    ret

nd_dell_owner_check_exit:
    cmp dword [rel a1do_exit_reason],48
    jne a1do_wrong_operation
    jmp a1do_check_operation
nd_dell_owner_check_timer:
    cmp dword [rel a1do_exit_reason],52
    jne a1do_wrong_operation
    jmp a1do_check_operation
nd_dell_owner_check_pio:
    cmp dword [rel a1do_exit_reason],30
    jne a1do_wrong_operation
    jmp a1do_check_operation
a1do_wrong_operation:
    mov eax,2
    ret
a1do_check_operation:
    A1DO_ENTER
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    call nd_clock                   ; charge actual boot cost BEFORE builder
    test eax,eax
    jz .no
    mov r13,[rel nd_dell_owner_binding+256+56]
    mov r14d,3                      ; original snapshot + actual LIVE owner
    call a1do_build
    test eax,eax
    jnz .no
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,A1DO_BYTES/8
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    A1DO_LEAVE

; Closed-exit, read-only resume custody. No window is opened or renewed;
; this cannot authorize a physical primitive, PIC write or retirement.
nd_dell_owner_check_resume:
    A1DO_ENTER
    call a1do_return_if0
    test eax,eax
    jnz .no
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    call nd_clock
    test eax,eax
    jz .no
    mov r13,[rel nd_dell_owner_binding+256+56]
    mov r14d,0x13                   ; original, live, closed-exit observation
    call a1do_build
    test eax,eax
    jnz .no
    mov rdi,r12
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,A1DO_BYTES/8
    cld
    repe cmpsq
    jne .no
    call nd_clock                   ; the observation cannot renew boot policy
    test eax,eax
    jz .no
    call a1do_return_if0
    test eax,eax
    jnz .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    A1DO_LEAVE

nd_dell_owner_close_exit:
    mov dword [rel a1do_exit_valid],0
    xor eax,eax
    ret

; One native terminal cleanup operation. This grants only an immutable time
; window to separately guarded physical primitives, never release/readiness.
; No guest or caller deadline is accepted; the original boot is not renewed.
; State0 unused,4 opening,1 open,3 closed/uncertain. No second window.
nd_dell_owner_open_return:
    A1DO_ENTER
    mov r15d,4
    cmp dword [rel nd_dell_return_state],0
    jne .no
    call a1do_return_if0
    test eax,eax
    jnz .no
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    lea rdi,[rel a1do_return_binding]
    lea rsi,[rel nd_dell_owner_binding]
    mov ecx,A1DO_BYTES/8
    cld
    rep movsq
    call nd_dell_owner_check_stopped_custody
    test eax,eax
    jnz .no
    call nd_dell_quiesce_check
    test eax,eax
    jnz .no
    call a1do_return_sources
    test eax,eax
    jnz .no
    mov rcx,[rel a1do_return_binding+72]
    cmp rcx,100000
    jb .no
    cmp rcx,10000000
    ja .no
    mov dword [rel nd_dell_return_state],4
    call tsc_now
    test rax,rax
    jz .uncertain
    mov rcx,[rel a1do_return_binding+72]
    mov rdx,rcx
    imul rdx,4000
    add rdx,rax
    jc .uncertain
    imul rcx,100
    mov [rel nd_dell_return_window],rax
    mov [rel nd_dell_return_window+8],rdx
    mov [rel nd_dell_return_window+16],rcx
    mov [rel a1do_return_bound],rax
    mov [rel a1do_return_bound+8],rdx
    mov [rel a1do_return_bound+16],rcx
    mov [rel a1do_return_last],rax
    call a1do_return_check_build
    test eax,eax
    jnz .uncertain
    mov dword [rel nd_dell_return_state],1
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel nd_dell_return_state],3
    mov eax,3
    jmp .out
.no:
    mov eax,2
.out:
    A1DO_LEAVE

nd_dell_owner_check_return:
    A1DO_ENTER
    mov r15d,1
    cmp dword [rel nd_dell_return_state],1
    jne .no
    call nd_dell_quiesce_check
    test eax,eax
    jnz .uncertain
    call a1do_return_check_build
    test eax,eax
    jnz .uncertain
    xor eax,eax
    jmp .out
.uncertain:
    mov dword [rel nd_dell_return_state],3
.no:
    mov eax,2
.out:
    A1DO_LEAVE

nd_dell_owner_close_return:
    cmp dword [rel nd_dell_return_state],1
    jne .no
    mov dword [rel nd_dell_return_state],3
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1do_return_check_build:
    sub rsp,8
    cmp [rel nd_dell_return_state],r15d
    jne .no
    call a1do_return_sources
    test eax,eax
    jnz .no
    mov r13,[rel a1do_return_binding+256+56]
    mov r14d,13                    ; original snapshot, stopped, cleanup clock
    call a1do_build
    test eax,eax
    jnz .no
    mov rdi,r12
    lea rsi,[rel a1do_return_binding]
    mov ecx,A1DO_BYTES/8
    cld
    repe cmpsq
    jne .no
    ; No imported callback after the builder's final clock/native checks.
    ; This local API executes only raw network/binding/ring comparisons.
    call nd_dell_quiesce_check_local
    test eax,eax
    jnz .no
    call a1do_return_sources
    test eax,eax
    jnz .no
    cmp [rel nd_dell_return_state],r15d
    jne .no
    call a1do_return_same_window
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

a1do_return_sources:
    cmp dword [rel nd_dell_owner_state],1
    jne .no
    cmp dword [rel a1do_exit_valid],0
    jne .no
    sub rsp,8
    call a1do_return_if0
    add rsp,8
    test eax,eax
    jnz .no
    lea rdi,[rel nd_dell_owner_binding]
    lea rsi,[rel a1do_return_binding]
    mov ecx,A1DO_BYTES/8
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1do_return_if0:
    pushfq
    pop rax
    test eax,1<<9
    jnz .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1do_return_same_window:
    lea rdi,[rel nd_dell_return_window]
    lea rsi,[rel a1do_return_bound]
    mov ecx,3
    cld
    repe cmpsq
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; Actual final builder clock, before its callback-free native/source/allocator
; predicates. Every check charges this one captured window, never renews it.
a1do_return_budget:
    push rbx
    mov rbx,rax
    cmp [rel nd_dell_return_state],r15d
    jne .no
    call a1do_return_same_window
    test eax,eax
    jnz .no
    cmp rbx,[rel a1do_return_last]
    jb .no
    cmp rbx,[rel a1do_return_bound]
    jb .no
    mov rdx,[rel a1do_return_bound+8]
    sub rdx,rbx
    jc .no
    cmp rdx,[rel a1do_return_bound+16]
    jbe .no
    mov [rel a1do_return_last],rbx
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    pop rbx
    ret

; No callbacks while copying input custody. All callbacks precede the final
; raw source/tuple and allocator comparisons; nothing renews the probe budget.
a1do_make_custody:
    mov r14d,1
    jmp a1do_build
a1do_make:
    xor r14d,r14d
a1do_build:
    sub rsp,8
    call a1do_native
    test eax,eax
    jnz .no
%macro A1DO_COPY 3
    lea rdi,[r12+%1]
    lea rsi,[rel %2]
    mov ecx,%3/8
    cld
    rep movsq
%endmacro
    A1DO_COPY 384,nd_a1_transaction,880
    A1DO_COPY 1872,nd_a1_request,320
    A1DO_COPY 2192,nd_a1_map,64
    call a1do_tuple
    ; Complete signed profile/policy/node/requester and all880 START bytes.
    call nd_a1_transaction_check
    test eax,eax
    jnz .no
    test r14d,r14d
    jnz .held_original
    mov rdi,[rel nd_profile]
    mov esi,[rel nd_bdf]
    lea rdx,[r12+1264]
    call nd_a1_capture
    test eax,eax
    jnz .no
    lea rdi,[r12+1264]
    lea rsi,[rel nd_a1_original]
    mov ecx,76
    cld
    repe cmpsq
    jne .no
    jmp .snapshot_ready
.held_original:
    ; This reconstructs immutable custody, not current PCI/topology. The
    ; controller owes its separate exact post-transition fresh comparison.
    A1DO_COPY 1264,nd_a1_original,608
.snapshot_ready:
    cmp dword [r12+1264+24],1
    jne .no
    call a1do_probe
    test eax,eax
    jnz .no
    call a1do_allocator
    test eax,eax
    jnz .no
    mov dword [r12],'A1VI'
    mov dword [r12+4],(256<<16)|1
    mov rax,[r12+1872+40]
    mov [r12+8],rax
    mov rax,[r12+1872+48]
    mov [r12+16],rax
    mov rax,[r12+1872+296]
    mov [r12+24],rax
    mov rax,[r12+1872+56]
    mov [r12+32],rax
    mov dword [r12+40],0xfe
    mov dword [r12+44],1
    mov rax,[rel hv_linux_ram]
    mov [r12+48],rax
    mov rax,[rel hv_linux_ram_bytes]
    mov [r12+56],rax
    lea rdi,[r12+64]
    lea rsi,[r12+1872+64]
    mov ecx,3
    rep movsq
    lea rdi,[r12+88]
    lea rsi,[r12+384]
    mov edx,880
    call sha256_hash
    test eax,eax
    jnz .no
    call tsc_now
    test r14d,8
    jz .not_return_clock
    call a1do_return_budget
    test eax,eax
    jnz .no
    jmp .budget_ok
.not_return_clock:
    test r14d,4
    jnz .budget_ok                  ; read-only held custody, no time grant
    test r14d,16
    jnz .budget_ok                  ; read-only resume; nd_clock brackets builder
    test r14d,2
    jz .attach_budget
    call a1do_exit_budget            ; frozen original running-exit operation
    test eax,eax
    jnz .no
    jmp .budget_ok
.attach_budget:
    ; The accepted original probe deadline, never a new private deadline.
    mov rdx,[r12+64]
    sub rdx,rax
    jc .no
    cmp rdx,[r12+80]
    jbe .no
    mov rcx,[r12+72]
    imul rcx,4000
    cmp rdx,rcx
    ja .no
.budget_ok:
    ; Last callbacks cannot replace the held native tuple or source bytes.
    call a1do_native
    test eax,eax
    jnz .no
    call a1do_tuple_check
    test eax,eax
    jnz .no
    mov rax,[rel tsc_khz]
    cmp rax,[r12+72]
    jne .no
    cmp qword [rel nd_a1_scope],0xfe
    jne .no
%macro A1DO_SAME 3
    lea rdi,[r12+%1]
    lea rsi,[rel %2]
    mov ecx,%3/8
    cld
    repe cmpsq
    jne .no
%endmacro
    A1DO_SAME 384,nd_a1_transaction,880
    A1DO_SAME 1264,nd_a1_original,608
    A1DO_SAME 1872,nd_a1_request,320
    A1DO_SAME 2192,nd_a1_map,64
    ; Actual allocator lookup has no external callbacks; compare again after
    ; the last clock observation, including its lock and original exact key.
    call a1do_allocator
    test eax,eax
    jnz .no
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,8
    ret

; RAX current native clock. Bound copy is never changed by a check.
a1do_exit_budget:
    mov r8,rax
    lea rdi,[rel nd_dell_exit_window]
    lea rsi,[rel a1do_exit_bound]
    mov ecx,3
    cld
    repe cmpsq
    jne .no
    cmp r8,[rel a1do_exit_bound]
    jb .no
    mov rdx,[rel a1do_exit_bound+8]
    sub rdx,r8
    jc .no
    cmp rdx,[rel a1do_exit_bound+16]
    jbe .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; Actual owner predicates, not caller-supplied grants.
a1do_native:
    sub rsp,8
    call nd_owner
    add rsp,8
    test eax,eax
    jz .no
    test r14d,4
    jnz .stopped_owner
    test r14d,2
    jnz .live_owner
    cmp dword [rel nd_state],1
    jne .no
    cmp dword [rel vm_profile_live_devices],7
    jne .no
    cmp dword [rel nd_attached],0
    jne .no
    cmp byte [rel hv_linux_running],0
    jne .no
    cmp byte [rel hv_linux_vmx_live],0
    jne .no
    jmp .common_owner
.live_owner:
    test r14d,16
    jnz .closed_exit
    cmp dword [rel a1do_exit_valid],1
    jne .no
    jmp .live_state
.closed_exit:
    cmp dword [rel a1do_exit_valid],0
    jne .no
.live_state:
    cmp dword [rel nd_state],2
    jne .no
    cmp dword [rel vm_profile_live_devices],0x8007
    jne .no
    cmp dword [rel nd_attached],1
    jne .no
    cmp byte [rel hv_linux_running],1
    jne .no
    cmp byte [rel hv_linux_vmx_live],1
    jne .no
    test r14d,16
    jnz .common_owner
    mov eax,[rel a1do_exit_reason]
    cmp eax,48
    je .exit_kind
    cmp eax,52
    je .exit_kind
    cmp eax,30
    jne .no
.exit_kind:
    cmp [rel hv_exit_reason],eax
    jne .no
    mov eax,[rel hv_linux_exits]
    cmp eax,[rel a1do_exit_ordinal]
    jne .no
    jmp .common_owner
.stopped_owner:
    cmp dword [rel a1do_exit_valid],0
    jne .no
    cmp dword [rel nd_state],2
    je .stopped_state
    cmp dword [rel nd_state],3
    jne .no
.stopped_state:
    cmp dword [rel nd_terminal],1
    jne .no
    cmp dword [rel nd_attached],1
    jne .no
    cmp dword [rel vm_profile_live_devices],0x8007
    jne .no
    cmp byte [rel hv_linux_running],0
    jne .no
    cmp byte [rel hv_linux_vmx_live],0
    jne .no
    cmp dword [rel nd_fault],1
    ja .no
    cmp byte [rel hv_linux_stop_req],1
    ja .no
.common_owner:
    cmp dword [rel nd_mode],1
    jne .no
    cmp dword [rel nd_bdf],0xfe
    jne .no
    cmp dword [rel nd_devices],0x8007
    jne .no
    cmp dword [rel nd_released],0
    jne .no
    test r14d,4
    jnz .terminal_checked
    cmp dword [rel nd_terminal],0
    jne .no
    cmp dword [rel nd_fault],0
    jne .no
    cmp byte [rel hv_linux_stop_req],0
    jne .no
.terminal_checked:
    cmp byte [rel hv_linux_start_active],1
    jne .no
    cmp byte [rel hv_linux_run_req],0
    jne .no
    cmp qword [rel hv_svm_cur_vmcb],0
    jne .no
    cmp qword [rel native_driver_selected_policy],1
    jne .no
    cmp dword [rel a1_service_state],1
    jne .no
    cmp dword [rel a1_service_guest],0xfe
    jne .no
    cmp dword [rel a1_service_control],-1
    jne .no
    lea rax,[rel hv_ops_vmx]
    cmp [rel hv_ops_active],rax
    jne .no
    mov rax,[rel hv_linux_region]
    test rax,rax
    jz .no
    test rax,0x1fffff
    jnz .no
    lea rdx,[rax+0x2000]
    cmp r13,rdx
    jne .no
    add rax,0x200000
    jc .no
    cmp rax,[rel hv_linux_ram]
    jne .no
    mov rdx,[rel hv_linux_ram_bytes]
    test rdx,rdx
    jz .no
    test rdx,0x1fffff
    jnz .no
    mov rcx,0x100000000
    cmp rdx,rcx
    ja .no
    mov rcx,[rel nd_profile]
    cmp rdx,[rcx+40]               ; exact signed profile RAM amount
    jne .no
    cmp rdx,[rel hv_linux_region_resident]
    jne .no
    add rax,rdx
    jc .no
    mov rcx,[rel hv_linux_region]
    add rcx,[rel hv_linux_region_capacity]
    jc .no
    cmp rax,rcx
    ja .no
    dec rcx
    shr rcx,47
    jnz .no
    cmp qword [rel hv_linux_mb_gen],0
    je .no
    cmp qword [rel hv_linux_mb_token],0
    je .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; The native tuple is compared field-by-field after the final callback.
%macro A1DO_FIELDS 1
    %1 nd_profile,0
    %1 hv_ops_active,8
    %1 hv_linux_region,16
    %1 hv_linux_region_capacity,24
    %1 hv_linux_mb_gen,32
    %1 hv_linux_mb_token,40
    %1 hv_linux_region_resident,48
    %1 nd_generation,88
    %1 nd_attempt,96
%endmacro
%macro A1DO_SAVE 2
    mov rax,[rel %1]
    mov [r12+256+%2],rax
%endmacro
%macro A1DO_COMPARE 2
    mov rax,[rel %1]
    cmp rax,[r12+256+%2]
    jne .no
%endmacro

a1do_tuple:
    A1DO_FIELDS A1DO_SAVE
    mov [r12+256+56],r13
    lea rdi,[r12+256+104]
    lea rsi,[rel nd_nonce]
    mov ecx,17
    cld
    rep movsb
    ret

a1do_tuple_check:
    A1DO_FIELDS A1DO_COMPARE
    mov rax,[rel hv_linux_ram]
    cmp rax,[r12+48]
    jne .no
    mov rax,[rel hv_linux_ram_bytes]
    cmp rax,[r12+56]
    jne .no
    lea rdi,[r12+256+104]
    lea rsi,[rel nd_nonce]
    mov ecx,17
    cld
    repe cmpsb
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

; Validate the original read-only request's actual native sources. All opaque
; pointers are the known resident owner objects, never accepted guest operands.
a1do_probe:
    lea rbx,[r12+1872]
    cmp dword [rbx],'A1RQ'
    jne .no
    cmp dword [rbx+4],(320<<16)|1
    jne .no
    cmp dword [rbx+8],0x20001
    jne .no
    cmp dword [rbx+12],1
    jne .no
    cmp dword [rbx+16],1
    jne .no
    cmp dword [rbx+20],1
    jne .no
    cmp dword [rbx+24],0xfe
    jne .no
    cmp dword [rbx+28],0x15d78086
    jne .no
    cmp dword [rbx+32],0x02000021
    jne .no
    cmp dword [rbx+36],0x08161028
    jne .no
    mov rax,[r12+256+88]
    cmp [rbx+40],rax
    jne .no
    cmp [rbx+48],rax
    jne .no
    cmp [rbx+304],rax
    jne .no
    mov rax,[r12+256+96]
    cmp [rbx+296],rax
    jne .no
    lea rsi,[r12+256+104]
    xor eax,eax
    mov ecx,16
.hex:
    movzx edx,byte [rsi]
    sub edx,'0'
    cmp edx,9
    jbe .digit
    sub edx,'a'-'0'
    cmp edx,5
    ja .no
    add edx,10
.digit:
    shl rax,4
    or rax,rdx
    inc rsi
    dec ecx
    jnz .hex
    cmp rax,[rbx+56]
    jne .no
    mov rax,[rel tsc_khz]
    cmp rax,100000
    jb .no
    cmp rax,10000000
    ja .no
    cmp [rbx+72],rax
    jne .no
    imul rax,1000
    cmp [rbx+80],rax
    jne .no
    lea rax,[rel nd_a1_original]
    cmp [rbx+88],rax
    jne .no
    cmp dword [rbx+96],608
    jne .no
    cmp dword [rbx+100],1
    jne .no
    lea rax,[rel nd_a1_scope]
    cmp [rbx+104],rax
    jne .no
    cmp qword [rel nd_a1_scope],0xfe
    jne .no
    lea rax,[rel nd_a1_map]
    cmp [rbx+112],rax
    jne .no
    cmp dword [rbx+120],64
    jne .no
    cmp dword [rbx+124],1
    jne .no
    mov ecx,128
.zero:
    cmp qword [rbx+rcx],0           ; probe owns no domain or digest grant
    jne .no
    add ecx,8
    cmp ecx,296
    jb .zero
    cmp qword [rbx+312],0
    jne .no
    lea rbx,[r12+2192]
    cmp dword [rbx],'A1MP'
    jne .no
    cmp dword [rbx+4],(64<<16)|1
    jne .no
    mov rax,[r12+256+88]
    cmp [rbx+8],rax
    jne .no
    cmp [rbx+40],rax
    jne .no
    mov eax,[r12+1264+64+0x10]
    test eax,15                    ; first supported Dell BAR0: 32-bit MMIO
    jnz .no
    cmp [rbx+16],rax
    jne .no
    cmp qword [rbx+24],0x4000
    jne .no
    cmp dword [rbx+32],0
    jne .no
    cmp dword [rbx+36],1
    jne .no
    cmp dword [rbx+48],0xfe
    jne .no
    cmp dword [rbx+52],0
    jne .no
    cmp qword [rbx+56],0
    jne .no
    xor eax,eax
    ret
.no:
    mov eax,2
    ret

a1do_allocator:
    sub rsp,72                    ; private fresh56 + alignment
    mov edi,1                     ; MB_OWNER_HV_LINUX
    mov rsi,[r12+256+32]
    mov rdx,[r12+256+40]
    mov rcx,rsp
    mov r8d,56
    call mb_allocation_read
    test eax,eax
    jnz .no
    cmp qword [rsp],1
    jne .no
    mov rax,[r12+256+32]
    cmp [rsp+8],rax
    jne .no
    mov rax,[r12+256+40]
    cmp [rsp+16],rax
    jne .no
    cmp qword [rsp+24],1            ; MB_KIND_GUEST
    jne .no
    mov rax,[r12+256+16]
    cmp [rsp+32],rax
    jne .no
    mov rax,[r12+256+24]
    cmp [rsp+40],rax
    jne .no
    mov rax,[r12+256+48]
    cmp [rsp+48],rax
    jne .no
    mov rsi,rsp
    lea rdi,[r12+2256]
    mov ecx,7
    cld
    rep movsq
    xor eax,eax
    jmp .out
.no:
    mov eax,2
.out:
    add rsp,72
    ret

%include "core/abi/wdata.inc"
%macro WDATA_dell_owner 0
alignb 16
nd_dell_owner_state: resd 1
alignb 16
nd_dell_owner_binding: resb A1DO_BYTES
alignb 8
nd_dell_exit_window: resb 24
a1do_exit_bound: resb 24
a1do_exit_valid: resd 1
a1do_exit_ordinal: resd 1
a1do_exit_reason: resd 1
alignb 8
nd_dell_return_state: resd 1
alignb 8
nd_dell_return_window: resb 24
a1do_return_bound: resb 24
a1do_return_last: resq 1
a1do_return_binding: resb A1DO_BYTES
%endmacro
WDATA_BSS_DEFER WDATA_dell_owner
