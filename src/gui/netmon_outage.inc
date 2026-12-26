; Owner-triggered bounded Ethernet outage and original offline GUI journal.
; Included in gui/netmon_form. No TCP state, disk write or host-driven restore.
; Local records are copies of netmon_observe_widget, never invented widget text.
NMO_RECORDS equ 96
NMO_SLOT equ 3072
NMO_DOWN_MS equ 25000
NMO_START_MS equ 1000
NMO_END_MS equ 45000

; RSI=existing NETMON_STAT token. EDX=0 unchanged token, or EDX=1/RAX=reply.
netmon_outage_command:
    push rbx
    push r12
    push rsi
    mov r12,rsi
    test r12,r12
    jz .ordinary
    lea rdi,[rel nmo_prefix]
    mov ecx,7
    repe cmpsb
    jne .ordinary
    mov r12,rsi
    mov rdi,r12
    lea rsi,[rel nmo_status_token]
    call strcmp
    test eax,eax
    jz .status
    mov rsi,r12
    lea rdi,[rel nmo_arm_token]
    mov ecx,4
    repe cmpsb
    jne .get
    call nmo_number
    jc .deny
    cmp eax,WGT_MAX
    jae .deny
    mov edi,eax
    call netmon_outage_arm
    jmp .reply
.get:
    mov rsi,r12
    lea rdi,[rel nmo_get_token]
    mov ecx,4
    repe cmpsb
    jne .deny
    call nmo_number
    jc .deny
    cmp eax,[rel nmo_count]
    jae .deny
    ; Journal is immutable before the first indexed fetch; never read an
    ; actively copied record. Terminal failed/debt records are retained too.
    cmp qword [rel nmo_phase],5
    je .frozen
    cmp qword [rel nmo_phase],6
    jne .deny
.frozen:
    imul eax,NMO_SLOT
    lea rdx,[rel nmo_records]
    add rax,rdx
    jmp .reply
.status:
    call netmon_outage_status
    jmp .reply
.deny:
    lea rax,[rel nmo_refused]
.reply:
    pop rsi
    mov edx,1
    pop r12
    pop rbx
    ret
.ordinary:
    pop rsi
    xor edx,edx
    pop r12
    pop rbx
    ret

; Strict canonical decimal token, 0..999; carry on any trailing/empty bytes.
nmo_number:
    xor eax,eax
    xor ecx,ecx
    cmp byte [rsi],0
    je .bad
    cmp byte [rsi],'0'
    jne .digit
    cmp byte [rsi+1],0
    jne .bad
.digit:
    movzx edx,byte [rsi]
    test edx,edx
    jz .ok
    sub edx,'0'
    cmp edx,9
    ja .bad
    inc ecx
    cmp ecx,3
    ja .bad
    imul eax,10
    add eax,edx
    inc rsi
    jmp .digit
.ok:
    clc
    ret
.bad:
    stc
    ret

; One episode per boot: duplicate signed requests cannot prolong or rearm it.
netmon_outage_arm:
    push r12
    mov r12d,edi
    cmp qword [rel nmo_phase],0
    jne .refuse
    call nm_observe_current
    test eax,eax
    jz .refuse
    mov [rel nmo_window],r8d
    mov [rel nmo_generation],r9d
    mov [rel nmo_widget],r12d
    call netdev_select_peek
    test rax,rax
    jz .refuse
    mov [rel nmo_handle],rax
    mov rdi,rax
    call nmo_owner_prepare
    cmp rax,-1
    je .refuse
    mov [rel nmo_epoch],rax
    call boot_ms_now
    test rax,rax
    jz .unprepare
    cmp rax,-NMO_END_MS
    jae .unprepare
    mov [rel nmo_armed_ms],rax
    add rax,NMO_START_MS
    mov [rel nmo_down_due],rax
    add rax,NMO_DOWN_MS
    mov [rel nmo_restore_due],rax
    mov [rel nmo_retry_due],rax
    mov rax,[rel form_netmon_refresh_done]
    mov [rel nmo_last_redraw],rax
    mov rdi,[rel nmo_handle]
    mov rsi,[rel nmo_epoch]
    call nmo_owner_poll
    lea rax,[rel netmon_outage_tick]
    mov [rel nmo_timer_fn],rax
    mov qword [rel nmo_phase],1
    call netmon_outage_sample
    call netmon_outage_status
    pop r12
    ret
.unprepare:
    mov rdi,[rel nmo_handle]
    mov rsi,[rel nmo_epoch]
    call nmo_owner_finish
.refuse:
    lea rax,[rel nmo_refused]
    pop r12
    ret

; Runs in the original BSP poll BEFORE RX policy. Restore time never moves.
netmon_outage_tick:
    push rbx
    mov rax,[rel nmo_phase]
    test rax,rax
    jz .out
    cmp rax,5
    jae .out
    call boot_ms_now
    mov rbx,rax
    cmp rbx,[rel nmo_armed_ms]
    jae .clock_valid
    cmp qword [rel nmo_phase],1
    je .untouched
    mov [rel nmo_retry_due],rbx
.clock_valid:
    cmp qword [rel nmo_phase],1
    jne .active
    cmp rbx,[rel nmo_down_due]
    jb .out
    cmp rbx,[rel nmo_restore_due]
    jae .untouched
    ; Do not actuate a different egress after the signed arm.
    call netdev_select_peek
    cmp rax,[rel nmo_handle]
    jne .untouched
    mov qword [rel nmo_phase],2  ; restoration debt BEFORE ambiguous down write
    mov [rel nmo_down_ms],rbx
    mov edx,1
    mov rdi,[rel nmo_handle]
    mov rsi,[rel nmo_epoch]
    call nmo_owner_set
    mov [rel nmo_down_rc],rax
.active:
    cmp qword [rel nmo_phase],2
    jne .sample
    cmp rbx,[rel nmo_retry_due]
    jb .sample
    cmp qword [rel nmo_attempts],3
    jae .sample
    inc qword [rel nmo_attempts]
    lea rax,[rbx+1000]
    mov [rel nmo_retry_due],rax
    xor edx,edx
    mov rdi,[rel nmo_handle]
    mov rsi,[rel nmo_epoch]
    call nmo_owner_set
    mov [rel nmo_restore_rc],rax
    test rax,rax
    jnz .sample
    mov [rel nmo_restored_ms],rbx
    mov qword [rel nmo_phase],3
.sample:
    mov rdi,[rel nmo_handle]
    mov rsi,[rel nmo_epoch]
    call nmo_owner_poll
    mov [rel nmo_link],rax
    cmp qword [rel nmo_phase],3
    jne .closing
    cmp rax,1
    jne .closing
    mov [rel nmo_up_ms],rbx
    mov qword [rel nmo_phase],4
.closing:
    cmp qword [rel nmo_phase],4
    jne .limit
    mov rax,rbx
    sub rax,[rel nmo_up_ms]
    cmp rax,1500                  ; allow real post-recovery cadence observations
    jb .out
    ; Same atomic lock as the original GUI observation and journal copy.
    ; Never wait on another CPU, and never freeze a partially copied record.
    mov al,1
    xchg al,[rel nm_obs_busy]
    test al,al
    jnz .out
    mov rdi,[rel nmo_handle]
    mov rsi,[rel nmo_epoch]
    call nmo_owner_finish
    test rax,rax
    jnz .unlock_limit
    mov qword [rel nmo_phase],5
    mov byte [rel nm_obs_busy],0
    jmp .out
.unlock_limit:
    mov byte [rel nm_obs_busy],0
.limit:
    mov rax,rbx
    sub rax,[rel nmo_armed_ms]
    cmp rax,NMO_END_MS
    jb .out
    mov al,1
    xchg al,[rel nm_obs_busy]
    test al,al
    jnz .out
    mov qword [rel nmo_phase],6   ; retain debt and failed/unknown observations
    mov byte [rel nm_obs_busy],0
    jmp .out
.untouched:
    mov al,1
    xchg al,[rel nm_obs_busy]
    test al,al
    jnz .out
    mov rdi,[rel nmo_handle]
    mov rsi,[rel nmo_epoch]
    call nmo_owner_finish
    mov [rel nmo_restore_rc],rax
    mov qword [rel nmo_phase],6
    mov byte [rel nm_obs_busy],0
.out:
    pop rbx
    ret

; Called AFTER actual form cadence draw completion, also once at arm. This
; never advances cadence or paints. Retain only the same widget/window lifetime.
netmon_outage_sample:
    mov rax,[rel nmo_phase]
    test rax,rax
    jz .out
    cmp rax,5
    jae .out
    mov edi,[rel nmo_widget]
    jmp netmon_observe_widget
.out: ret

; Called while the existing observation lock still owns all original buffers.
; Copy before releasing it, so a concurrent typed getter cannot replace bytes.
netmon_outage_capture:
    test rax,rax
    jz .out
    push rbx
    push r12
    mov r12,rax
    mov byte [rel nmo_capturing],1
    mov rax,[rel nmo_phase]
    test rax,rax
    jz .done
    cmp rax,5
    jae .done
    cmp dword [rel nmo_count],NMO_RECORDS
    jae .full
    mov eax,[rel nm_obs_window]
    cmp eax,[rel nmo_window]
    jne .missing
    mov eax,[rel nm_obs_generation]
    cmp eax,[rel nmo_generation]
    jne .missing
    mov rax,[rel nm_obs_completed_seq]
    cmp rax,[rel nmo_last_redraw]
    jbe .done
.copy:
    mov [rel nmo_last_redraw],rax
    lea rsi,[rel nmo_sample_owner]
    call nmo_owner_observe
    test eax,eax
    jz .missing
    call boot_ms_now
    mov [rel nmo_sample_ms],rax
    sub rax,[rel nmo_sample_native_ms]
    jc .stale
    cmp rax,2000
    jbe .fresh
.stale:
    mov qword [rel nmo_sample_link],-1
.fresh:
    mov eax,[rel nmo_count]
    imul eax,NMO_SLOT
    lea rbx,[rel nmo_records]
    add rbx,rax
    lea rsi,[rel nmo_record_header]
    call nm_cat
%macro NMO_RECORD_FIELD 2
    lea rsi,[rel %1]
    call nm_cat
    mov rax,[rel %2]
    call nm_dec
%endmacro
    NMO_RECORD_FIELD nmo_s_phase,nmo_phase
    NMO_RECORD_FIELD nmo_s_link,nmo_sample_link
    NMO_RECORD_FIELD nmo_s_observed,nmo_sample_ms
    NMO_RECORD_FIELD nmo_s_backend,nmo_sample_guest
    NMO_RECORD_FIELD nmo_s_guest,nmo_sample_guest_ms
    NMO_RECORD_FIELD nmo_s_owner_sample,nmo_sample_native_ms
    NMO_RECORD_FIELD nmo_s_ifindex,nmo_sample_ifindex
    NMO_RECORD_FIELD nmo_s_admin,nmo_sample_admin
    NMO_RECORD_FIELD nmo_s_carrier,nmo_sample_carrier
    NMO_RECORD_FIELD nmo_s_oper,nmo_sample_oper
    NMO_RECORD_FIELD nmo_s_restored_flag,nmo_sample_restored
    NMO_RECORD_FIELD nmo_s_timer_armed,nmo_sample_armed
    NMO_RECORD_FIELD nmo_s_native_valid,nmo_sample_native_valid
    NMO_RECORD_FIELD nmo_s_raw_link,nmo_sample_raw_link
    NMO_RECORD_FIELD nmo_s_outage_kind,nmo_sample_outage_kind
%unmacro NMO_RECORD_FIELD 2
    mov byte [rbx],10
    inc rbx
    mov rdi,rbx
    mov rsi,r12
    mov ecx,NM_OBS_OUT_CAP
    call nm_observe_copy
    test eax,eax
    jz .missing
    inc dword [rel nmo_count]
    jmp .done
.full:
    mov qword [rel nmo_overflow],1
    jmp .done
.missing:
    inc qword [rel nmo_missing]
.done:
    mov byte [rel nmo_capturing],0
    pop r12
    pop rbx
.out: ret

netmon_outage_status:
    push rbx
    lea rbx,[rel nmo_status]
    lea rsi,[rel nmo_header]
    call nm_cat
%macro NMO_FIELD 2
    lea rsi,[rel %1]
    call nm_cat
    mov rax,[rel %2]
    call nm_dec
%endmacro
    NMO_FIELD nmo_s_phase,nmo_phase
    lea rsi,[rel nmo_s_count]
    call nm_cat
    mov eax,[rel nmo_count]
    call nm_dec
    NMO_FIELD nmo_s_armed,nmo_armed_ms
    NMO_FIELD nmo_s_down,nmo_down_ms
    NMO_FIELD nmo_s_due,nmo_restore_due
    NMO_FIELD nmo_s_restored,nmo_restored_ms
    NMO_FIELD nmo_s_up,nmo_up_ms
    NMO_FIELD nmo_s_attempts,nmo_attempts
    NMO_FIELD nmo_s_down_rc,nmo_down_rc
    NMO_FIELD nmo_s_restore_rc,nmo_restore_rc
    NMO_FIELD nmo_s_link,nmo_link
    NMO_FIELD nmo_s_missing,nmo_missing
    NMO_FIELD nmo_s_overflow,nmo_overflow
    mov byte [rbx],0
    lea rax,[rel nmo_status]
    pop rbx
    ret
%unmacro NMO_FIELD 2
nmo_prefix: db 'outage-',0
nmo_arm_token: db 'arm-',0
nmo_get_token: db 'get-',0
nmo_status_token: db 'status',0
nmo_refused: db 'NETMONOUT1 refused',0
nmo_record_header: db 'NETMONOUTREC1 v=1',0
nmo_header: db 'NETMONOUT1 v=1',0
nmo_s_observed: db ' observed_ms=',0
nmo_s_backend: db ' guest=',0
nmo_s_guest: db ' guest_ms=',0
nmo_s_owner_sample: db ' owner_sample_ms=',0
nmo_s_ifindex: db ' ifindex=',0
nmo_s_admin: db ' admin=',0
nmo_s_carrier: db ' carrier=',0
nmo_s_oper: db ' oper=',0
nmo_s_restored_flag: db ' restored=',0
nmo_s_timer_armed: db ' timer_armed=',0
nmo_s_native_valid: db ' native_valid=',0
nmo_s_raw_link: db ' raw_link=',0
nmo_s_outage_kind: db ' outage_kind=',0
nmo_s_phase: db ' phase=',0
nmo_s_count: db ' count=',0
nmo_s_armed: db ' armed_ms=',0
nmo_s_down: db ' down_ms=',0
nmo_s_due: db ' restore_due_ms=',0
nmo_s_restored: db ' restored_ms=',0
nmo_s_up: db ' up_ms=',0
nmo_s_attempts: db ' attempts=',0
nmo_s_down_rc: db ' down_rc=',0
nmo_s_restore_rc: db ' restore_rc=',0
nmo_s_link: db ' link=',0
nmo_s_missing: db ' missing=',0
nmo_s_overflow: db ' overflow=',0
%include "core/abi/wdata.inc"
%macro WDATA_gui_netmon_outage 0
align 8
nmo_capturing: db 0
align 8
nmo_sample_owner:
nmo_sample_link: dq -1
nmo_sample_native_ms: dq 0
nmo_sample_guest: dq 0
nmo_sample_guest_ms: dq 0
nmo_sample_ifindex: dq 0
nmo_sample_admin: dq 2
nmo_sample_carrier: dq 2
nmo_sample_oper: dq 2
nmo_sample_restored: dq 0
nmo_sample_armed: dq 0
nmo_sample_native_valid: dq 0
nmo_sample_raw_link: dq -1
nmo_sample_outage_kind: dq 0
nmo_sample_ms: dq 0
nmo_phase: dq 0
nmo_handle: dq 0
nmo_epoch: dq 0
nmo_armed_ms: dq 0
nmo_down_due: dq 0
nmo_restore_due: dq 0
nmo_retry_due: dq 0
nmo_down_ms: dq 0
nmo_restored_ms: dq 0
nmo_up_ms: dq 0
nmo_attempts: dq 0
nmo_down_rc: dq -1
nmo_restore_rc: dq -1
nmo_link: dq -1
nmo_missing: dq 0
nmo_overflow: dq 0
nmo_last_redraw: dq 0
nmo_window: dd 0
nmo_generation: dd 0
nmo_widget: dd 0
nmo_count: dd 0
nmo_status: times 768 db 0
nmo_records: times NMO_RECORDS*NMO_SLOT db 0
%endmacro
WDATA_DEFER WDATA_gui_netmon_outage
