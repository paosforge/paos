;; MODULE hv/vcpu_start_close
;; LAYER 5
;; EXPORTS vst_close, vst_finish, vst_native_restore
;; IMPORTS hv/vmx, hv/vcpu_ap, hv/vcpu_ap_run, hv/vcpu_ap_frozen, hv/vcpu_bsp, hv/vcpu_bsp_context, hv/vcpu_start_resources, hv/vcpu_start_vmcs, hv/boundary
;; CAPS
;; OWNER saga:hv
;; CONTEXT: bsp_only
; Creator: Codex / rc-vm-claude. Closed-pair START retirement, IF0.
; Preserve the native-restore decision after READY is retired: legacy restore
; would use single-vCPU XSAVE/MSR scratch that this session never owned.
; AP departure includes its own VMXOFF, CR restoration and host-vector repost.
; No resource or writer gate opens until that departure is proven.
%include "hv/vcpu_ap_xstate.inc"

; RDI retained BSP frame. Return1 private restore /0 legacy, idempotent.
; vcb_context_cancel already restored any prepared BSP native context.
vst_close:
    push rbx
    sub  rsp, 16
    mov  rbx, rdi
    cmp  qword [rel vca_ready], 1
    ja  vcb_pred_000f0016
    cmp  qword [rel vst_native_restore], 1
    ja  vcb_pred_000f0018
    cmp  qword [rel vst_initialized], 1
    ja  vcb_pred_000f001a
    cmp  qword [rel vst_base], 0
    jne  .prepared
    cmp  qword [rel vca_ready], 0
    jne  vcb_pred_000f001e
    cmp  qword [rel vst_initialized], 0
    jne  vcb_pred_000f0020
    mov  eax, [rel vst_native_restore]
    jmp  .out
.prepared:
    test rbx, rbx
    jz  vcb_pred_000f0025
    cmp  rbx, [rel hv_vmx_boundary_frame]
    jne  vcb_pred_000f0027
    cmp  qword [rbx + HVB_ACTIVE], 0
    jne  vcb_pred_000f0029
    cmp  qword [rbx + HVB_FRONTIER], 0
    jne  vcb_pred_000f002b
    cmp  dword [rel vcb_handoff_active], 0
    jne  vcb_pred_000f002d
    cmp  qword [rel vcb_context_loaded], 0
    jne  vcb_pred_000f002f
    cmp  qword [rel vcb_xstate + VAX_SAVED], 0
    jne  vcb_pred_000f0031
    cmp  qword [rel vca_xstate + VAX_SAVED], 0
    jne  vcb_pred_000f0033
    cmp  qword [rel vca_vmx + 56], 0
    jne  vcb_pred_000f0035
    cmp  word [rel vcg_root], 0x101
    jne  vcb_pred_000f0037
    cmp  dword [rel vcg_abort], 0
    jne  vcb_pred_000f0039
    mov  eax, [rel vcg_go]
    cmp  eax, [rel vcg_ack]
    jne  vcb_pred_000f003c
    cmp  eax, [rel vcg_down]
    jne  vcb_pred_000f003e
    mov  rax, [rbx + HVB_LEASE]
    test rax, rax
    jz   .already_drained
    cmp  rax, -1
    je  vcb_pred_000f0043
    cmp  dword [rbx + HVB_CUSTODY_KIND], 3
    jne  vcb_pred_000f0045
    cmp  qword [rel vcg_token], 0
    je   .held                          ; completed refusal before AP request
    cmp  rax, [rel vcg_token]
    jne  vcb_pred_000f0049
.held:
    mov  rdi, rbx
    call hv_boundary_intel_held
    jmp  .drain
.already_drained:
    cmp  qword [rel vca_vmx + 48], 0
    jne  vcb_pred_000f0050
.drain:
    mov  qword [rel vst_native_restore], 1
    mov  rdi, rbx
    call hv_boundary_finish             ; waits exact AP departure, or stops
    cmp  qword [rbx + HVB_LEASE], 0
    jne  vcb_pred_000f0056
    cmp  qword [rel vca_vmx + 48], 0
    jne  vcb_pred_000f0058
    cmp  qword [rel vca_vmx + 56], 0
    jne  vcb_pred_000f005a
    cmp  qword [rel vca_xstate + VAX_SAVED], 0
    jne  vcb_pred_000f005c
    ; VMCS1 can be cleared only after AP relinquished it. VMCS0 stays current.
    cmp  byte [rel hv_linux_vmx_live], 1
    je   .clear
    cmp  byte [rel hv_linux_vmx_live], 0
    jne  vcb_pred_000f0061
    cmp  qword [rel vst_initialized], 0
    jne  vcb_pred_000f0063
    jmp  .retire
.clear:
    vmptrst [rsp]
    jc  vcb_pred_000f0067
    jz  vcb_pred_000f0068
    mov  rax, [rsp]
    cmp  rax, [rel hv_launch_vmcs_pa]
    jne  vcb_pred_000f006b
    vmclear [rel vca_vmx + 16]
    jc  vcb_pred_000f006d
    jz  vcb_pred_000f006e
.retire:
    mov  qword [rel vca_ready], 0        ; thaw after AP VMXOFF and VMCS1 clear
    mov  qword [rel vafs_valid], 0       ; shadow dies with the epoch; reseal rebuilds it
    mov  dword [rel vcg_ap], -1
    mov  qword [rel vcg_token], 0
    mov  dword [rel vcg_go], 0
    mov  dword [rel vcg_ack], 0
    mov  dword [rel vcg_down], 0
    mov  qword [rel vst_manifest], 0
    mov  qword [rel vst_sealed], 0
    mov  qword [rel vst_initialized], 0
    mov  qword [rel vst_base], 0         ; allocator carve may be initialized again
    mov  eax, 1
.out:
    add  rsp, 16
    pop  rbx
    ret

; After BSP VMXOFF/native CR restoration and ordinary boundary finish,
; before original RFLAGS. Never erase the AP reset generation.
vst_finish:
    cmp  qword [rel vst_native_restore], 0
    je   .done
    cmp  qword [rel vst_native_restore], 1
    jne  vcb_pred_000f0087
    cmp  qword [rel vca_ready], 0
    jne  vcb_pred_000f0089
    cmp  qword [rel vst_base], 0
    jne  vcb_pred_000f008b
    cmp  qword [rel vst_initialized], 0
    jne  vcb_pred_000f008d
    cmp  byte [rel hv_linux_vmx_live], 0
    jne  vcb_pred_000f008f
    cmp  qword [rel vca_vmx + 48], 0
    jne  vcb_pred_000f0091
    cmp  qword [rel vca_vmx + 56], 0
    jne  vcb_pred_000f0093
    cmp  qword [rel vcb_xstate + VAX_SAVED], 0
    jne  vcb_pred_000f0095
    cmp  qword [rel vcb_context_loaded], 0
    jne  vcb_pred_000f0097
    mov  qword [rel vst_native_restore], 0
.done:
    ret

%macro WDATA_hv_vcpu_start_close 0
align 8, db 0
vst_native_restore: dq 0
%endmacro
WDATA_DEFER WDATA_hv_vcpu_start_close

; Failure-only public branch-site literals. No load, helper or normal-path write.
vcb_pred_000f0016:
    mov esi, 0x000F0016
    jmp vcb_fail_stop_detail
vcb_pred_000f0018:
    mov esi, 0x000F0018
    jmp vcb_fail_stop_detail
vcb_pred_000f001a:
    mov esi, 0x000F001A
    jmp vcb_fail_stop_detail
vcb_pred_000f001e:
    mov esi, 0x000F001E
    jmp vcb_fail_stop_detail
vcb_pred_000f0020:
    mov esi, 0x000F0020
    jmp vcb_fail_stop_detail
vcb_pred_000f0025:
    mov esi, 0x000F0025
    jmp vcb_fail_stop_detail
vcb_pred_000f0027:
    mov esi, 0x000F0027
    jmp vcb_fail_stop_detail
vcb_pred_000f0029:
    mov esi, 0x000F0029
    jmp vcb_fail_stop_detail
vcb_pred_000f002b:
    mov esi, 0x000F002B
    jmp vcb_fail_stop_detail
vcb_pred_000f002d:
    mov esi, 0x000F002D
    jmp vcb_fail_stop_detail
vcb_pred_000f002f:
    mov esi, 0x000F002F
    jmp vcb_fail_stop_detail
vcb_pred_000f0031:
    mov esi, 0x000F0031
    jmp vcb_fail_stop_detail
vcb_pred_000f0033:
    mov esi, 0x000F0033
    jmp vcb_fail_stop_detail
vcb_pred_000f0035:
    mov esi, 0x000F0035
    jmp vcb_fail_stop_detail
vcb_pred_000f0037:
    mov esi, 0x000F0037
    jmp vcb_fail_stop_detail
vcb_pred_000f0039:
    mov esi, 0x000F0039
    jmp vcb_fail_stop_detail
vcb_pred_000f003c:
    mov esi, 0x000F003C
    jmp vcb_fail_stop_detail
vcb_pred_000f003e:
    mov esi, 0x000F003E
    jmp vcb_fail_stop_detail
vcb_pred_000f0043:
    mov esi, 0x000F0043
    jmp vcb_fail_stop_detail
vcb_pred_000f0045:
    mov esi, 0x000F0045
    jmp vcb_fail_stop_detail
vcb_pred_000f0049:
    mov esi, 0x000F0049
    jmp vcb_fail_stop_detail
vcb_pred_000f0050:
    mov esi, 0x000F0050
    jmp vcb_fail_stop_detail
vcb_pred_000f0056:
    mov esi, 0x000F0056
    jmp vcb_fail_stop_detail
vcb_pred_000f0058:
    mov esi, 0x000F0058
    jmp vcb_fail_stop_detail
vcb_pred_000f005a:
    mov esi, 0x000F005A
    jmp vcb_fail_stop_detail
vcb_pred_000f005c:
    mov esi, 0x000F005C
    jmp vcb_fail_stop_detail
vcb_pred_000f0061:
    mov esi, 0x000F0061
    jmp vcb_fail_stop_detail
vcb_pred_000f0063:
    mov esi, 0x000F0063
    jmp vcb_fail_stop_detail
vcb_pred_000f0067:
    mov esi, 0x000F0067
    jmp vcb_fail_stop_detail
vcb_pred_000f0068:
    mov esi, 0x000F0068
    jmp vcb_fail_stop_detail
vcb_pred_000f006b:
    mov esi, 0x000F006B
    jmp vcb_fail_stop_detail
vcb_pred_000f006d:
    mov esi, 0x000F006D
    jmp vcb_fail_stop_detail
vcb_pred_000f006e:
    mov esi, 0x000F006E
    jmp vcb_fail_stop_detail
vcb_pred_000f0087:
    mov esi, 0x000F0087
    jmp vcb_fail_stop_detail
vcb_pred_000f0089:
    mov esi, 0x000F0089
    jmp vcb_fail_stop_detail
vcb_pred_000f008b:
    mov esi, 0x000F008B
    jmp vcb_fail_stop_detail
vcb_pred_000f008d:
    mov esi, 0x000F008D
    jmp vcb_fail_stop_detail
vcb_pred_000f008f:
    mov esi, 0x000F008F
    jmp vcb_fail_stop_detail
vcb_pred_000f0091:
    mov esi, 0x000F0091
    jmp vcb_fail_stop_detail
vcb_pred_000f0093:
    mov esi, 0x000F0093
    jmp vcb_fail_stop_detail
vcb_pred_000f0095:
    mov esi, 0x000F0095
    jmp vcb_fail_stop_detail
vcb_pred_000f0097:
    mov esi, 0x000F0097
    jmp vcb_fail_stop_detail
