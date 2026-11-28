;; MODULE gui/compose_job
;; LAYER 6
;; EXPORTS fb_compose_context_current, fb_compose_serial, fb_compose_request, fb_compose_idle_poll, fb_compose_idle_progress, fb_compose_pending, fb_compose_defer_scene, fb_compose_defer_periodic, fb_compose_live, fb_compose_live_start
;; IMPORTS svc/command_scap, gui/compose_idle, gui/window, gui/present_idle, boot/gop, sec/session, core/reset_wipe, gui/cadence_mark, core/time
;; CAPS
;; OWNER saga:gui
; Idle composition owner. The scene entry is fixed by the native composition
; module; no caller supplies a function, asset, widget or painter-stack pointer.
; The scene must use the clipped raster consumers and unwind completely. The
; only continuation is a logical tile and an operation number inside that tile.
;
; The owner never polls UDP or grants visibility. Complete raster tiles can
; reflect different scene generations while ordinary redraws continue; this
; is progressive output, not an immutable scene snapshot. An incomplete tile
; must restart when its scene changes. At minimum width, an observed deeper
; scene gets a single-pixel transaction budget on its next turn, rather than
; repeatedly losing the same 200-operation prefix. Only a quiet full scene can
; earn a current-generation receipt through the ordinary display gates.

%macro COMPOSE_SAVE 0
    pushfq
    push rax
    push rbx
    push rcx
    push rdx
    push rsi
    push rdi
    push rbp
    push r8
    push r9
    push r10
    push r11
    push r12
    push r13
    push r14
    push r15
%endmacro

fb_compose_live_start:
    pushfq
    push rax
    lea rax,[rel fb_compose_capture_probe]
    mov [rel scap_frame_probe_op],rax
    lea rax,[rel fb_compose_capture_context]
    mov [rel scap_context_probe_op],rax
    pop rax
    ; Accepting commands ends synchronous composition, even while the first
    ; keyboard-live scanout is still held. Otherwise an early owner login can
    ; enter whole-workspace drawing before the input router releases that hold.
    ; This changes only RAM-work ownership: the presenter keeps its independent
    ; boot/input, lock, consent and DPMS gates and awards no visibility here.
    mov byte [rel fb_compose_live],1
    popfq
    ret

; CF=1: a live scene redraw was queued, so the caller must unwind without
; composing it now. Boot/KAT painting, and this owner's own clipped replay,
; continue through the original body. All registers and other flags survive.
; Authority and input reconciliation must precede this presentation-only seam.
fb_compose_defer_scene:
    pushfq
    cmp byte [rel fb_compose_live],0
    je .now
    cmp byte [rel fb_compose_clip_active],0
    jne .now
    call fb_compose_request
    popfq
    stc
    ret
.now:
    popfq
    clc
    ret

; A periodic clock/decoration refresh must not invalidate a frame which is
; still being composed or copied. Its next cadence edge samples the new time
; after that frame is complete. Input changes queue another scene; authority
; and surface changes still invalidate immediately. CF has the same unwind
; contract; this entry is never used for an authentication or input change.
fb_compose_defer_periodic:
    pushfq
    cmp byte [rel fb_compose_live],0
    je .now
    cmp byte [rel fb_compose_clip_active],0
    jne .now
    cmp byte [rel fb_compose_pending],0
    jne .queued
    cmp byte [rel fb_present_pending],0
    jne .queued
    call fb_compose_request
.queued:
    popfq
    stc
    ret
.now:
    popfq
    clc
    ret

%macro COMPOSE_RESTORE 0
    pop r15
    pop r14
    pop r13
    pop r12
    pop r11
    pop r10
    pop r9
    pop r8
    pop rbp
    pop rdi
    pop rsi
    pop rdx
    pop rcx
    pop rbx
    pop rax
    popfq
%endmacro

; Record a changed logical scene. The generation never wraps. Saturation or a
; broken scene contract holds pending indefinitely and cannot earn completion.
fb_compose_request:
    pushfq
    push rax
    cmp qword [rel fb_compose_requested],-1
    je .overflow
    inc qword [rel fb_compose_requested]
    ; Retain the finite active scene/copy cursor for ordinary redraws. The
    ; latest requested generation is owed after that full copy completes.
    ; Identity/authority changes must instead stop publication immediately.
    call fb_compose_context_compatible
    jc .immediate
    ; A scalar prefix belongs to the ordered scene which produced it. Never
    ; replay that prefix against a newly requested live scene. Retain complete
    ; tiles, but redraw the incomplete tile from its background. If a tile
    ; needed multiple turns, shrink it so normal redraw churn can still make
    ; bounded progress. Quiet scenes retain arbitrary-depth continuation.
    cmp byte [rel fb_compose_job_active],0
    je .copy
    cmp qword [rel fb_compose_done],0
    je .copy
    mov qword [rel fb_compose_done],0
    cmp dword [rel fb_compose_job_tile_width],1
    jbe .copy
    shr dword [rel fb_compose_job_tile_width],1
.copy:
    cmp byte [rel fb_compose_pending],0
    jne .out
    cmp byte [rel fb_present_pending],0
    jne .out
.immediate:
    mov byte [rel fb_compose_pending],1
    mov byte [rel fb_present_pending],1
.out:
    pop rax
    popfq
    ret
.overflow:
    mov byte [rel fb_compose_fault],1
    jmp .immediate

; The boot idle loop is the sole caller, between transport turns, with no open
; paint batch. Normal tiles spend 800 units. A width-one transaction may use
; four times the largest depth already observed by a complete scene traversal.
; This explicitly raises the deep-pixel work bound: retaining an incompatible
; prefix or silently discarding an overlay would instead corrupt the pixel.
; Traversal is the same finite native scene (bounded windows/widgets/text),
; not a caller-supplied paint program. No extra scene loop or dispatch occurs.
fb_compose_idle_poll:
    COMPOSE_SAVE
    ; Amortize the complete desktop service loop across several fully
    ; unwound tiles. No command, input or guest dispatch occurs on a painter
    ; stack. Recheck the original context and raster budget inside each tile.
    call time_monotonic_now_us
    mov r12,rax
    mov r13d,256                     ; finite fallback for a stalled clock
    xor r14d,r14d                    ; useful progress across the whole batch
.batch:
    call fb_compose_idle_step
    or r14b,[rel fb_compose_progress]
    cmp byte [rel fb_compose_progress],0
    je .batch_done
    cmp byte [rel fb_compose_pending],0
    je .batch_done
    test r12,r12                     ; unavailable calibration: one tile only
    jz .batch_done
    call time_monotonic_now_us
    cmp rax,r12
    jb .batch_done                   ; regressing clock never extends a turn
    sub rax,r12
    cmp rax,2000
    jae .batch_done
    dec r13d
    jnz .batch
.batch_done:
    mov [rel fb_compose_progress],r14b
    COMPOSE_RESTORE
    ret

; One original raster transaction. It returns with every painter unwound;
; only this entry's scalar job cursor may survive inside the next batch.
fb_compose_idle_step:
    COMPOSE_SAVE
    mov byte [rel fb_compose_progress],0
    cmp byte [rel reset_wipe_done],0
    jne .out
    cmp byte [rel fb_compose_pending],0
    jne .work
    ; A newer scene waits while the previous complete shadow is being copied.
    ; Never modify that shadow halfway through its bounded scanout job.
    mov rax,[rel fb_compose_requested]
    cmp rax,[rel fb_compose_completed]
    je .out
    cmp byte [rel fb_present_pending],0
    jne .out
    mov byte [rel fb_compose_pending],1
.work:
    cmp byte [rel fb_compose_fault],0
    jne .out
    cmp byte [rel fb_compose_clip_active],0
    jne .fault
    cmp byte [rel fb_compose_prepaid],0
    jne .fault
    cmp byte [rel cadence_batch_depth],0
    jne .fault
    cmp byte [rel fb_compose_job_active],0
    je .bind
    call fb_compose_context_compatible
    jnc .tile
    ; A prefix is meaningful only in its original logical scene and surface.
    ; Do not reuse it after a mode, authority or base change. Ordinary redraws
    ; owe a subsequent full scene instead of starving this finite cursor.
    mov byte [rel fb_compose_job_active],0
.bind:
    mov rax,[rel fb_base]
    test rax,rax
    jz .out
    cmp rax,[rel fb_shadow_base]
    jne .out
    mov rdx,[rel fb_scanout_base]
    test rdx,rdx
    jz .out
    cmp rax,rdx
    je .out
    mov ecx,[rel fb_width]
    test ecx,ecx
    jle .out
    cmp ecx,[rel fb_stride]
    ja .out
    mov esi,[rel fb_height]
    test esi,esi
    jle .out
    movzx edi,byte [rel fb_scale]
    cmp edi,1
    je .scale_ok
    cmp edi,2
    jne .out
.scale_ok:
    ; Attach keeps fb_stride physical at scale one. Only scale two saves a
    ; separate fb_out_stride; it remains zero on an ordinary native attach.
    ; Use 64-bit arithmetic before accepting the scaled physical row width.
    mov r8d,ecx
    imul r8,rdi
    mov r9d,[rel fb_stride]
    cmp edi,2
    jne .stride_ok
    mov r9d,[rel fb_out_stride]
.stride_ok:
    cmp r8,r9
    ja .out
    cmp qword [rel fb_compose_serial],-1
    je .fault
    inc qword [rel fb_compose_serial]
    mov [rel fb_compose_job_base],rax
    mov [rel fb_compose_job_scanout],rdx
    mov [rel fb_compose_job_width],ecx
    mov [rel fb_compose_job_height],esi
    mov rax,[rel session_authority_epoch]
    mov [rel fb_compose_job_authority],rax
    mov rax,[rel fb_compose_requested]
    mov [rel fb_compose_job_generation],rax
    mov eax,[rel fb_stride]
    mov [rel fb_compose_job_stride],eax
    mov eax,[rel fb_out_stride]
    mov [rel fb_compose_job_out_stride],eax
    mov al,[rel fb_scale]
    mov [rel fb_compose_job_scale],al
    mov al,[rel session_locked]
    mov [rel fb_compose_job_locked],al
    mov dword [rel fb_compose_x0],0
    mov dword [rel fb_compose_y0],0
    mov dword [rel fb_compose_job_tile_width],64
    mov qword [rel fb_compose_pixel_units],800
    mov qword [rel fb_compose_done],0
    mov byte [rel fb_compose_job_active],1
.tile:
    mov eax,[rel fb_compose_x0]
    mov edx,[rel fb_compose_job_tile_width]
    add rax,rdx
    mov ecx,[rel fb_compose_job_width]
    cmp rax,rcx
    cmova rax,rcx
    mov [rel fb_compose_x1],eax
    mov eax,[rel fb_compose_y0]
    inc eax
    mov [rel fb_compose_y1],eax
    mov qword [rel fb_compose_seen],0
    mov eax,800
    cmp dword [rel fb_compose_job_tile_width],1
    jne .budget_ready
    mov rax,[rel fb_compose_pixel_units]
.budget_ready:
    mov [rel fb_compose_turn_units],rax
    mov [rel fb_compose_budget],rax
    mov byte [rel fb_compose_blocked],0
    mov byte [rel fb_compose_clip_active],1
    call fb_compose_scene
    ; This is the only yield boundary. No painter stack, prepaid source, or
    ; batch may survive it; a broken scene refuses future work and completion.
    cmp byte [rel fb_compose_clip_active],1
    jne .fault
    mov byte [rel fb_compose_clip_active],0
    cmp byte [rel fb_compose_prepaid],0
    jne .fault
    cmp byte [rel cadence_batch_depth],0
    jne .fault
    call fb_compose_context_compatible
    jc .cancel
    ; Publication is withheld until this job finishes. Report useful bounded
    ; composition separately, or the idle tail sleeps between every tile
    ; while its publication-progress test can never become true.
    mov rax,[rel fb_compose_turn_units]
    cmp [rel fb_compose_budget],rax
    je .no_raster_progress
    mov byte [rel fb_compose_progress],1
.no_raster_progress:
    cmp byte [rel fb_compose_blocked],0
    jne .learn_depth
    ; An empty tile also advances the finite cursor. A blocked operation
    ; which admitted no work must not make an indefinite busy-idle loop.
    mov byte [rel fb_compose_progress],1
    mov qword [rel fb_compose_done],0
    mov eax,[rel fb_compose_x1]
    cmp eax,[rel fb_compose_job_width]
    jae .next_row
    mov [rel fb_compose_x0],eax
    jmp .out
.next_row:
    mov dword [rel fb_compose_x0],0
    mov eax,[rel fb_compose_y1]
    mov [rel fb_compose_y0],eax
    cmp eax,[rel fb_compose_job_height]
    jb .out
    ; Completion is not a visibility receipt. The publication owner must still
    ; copy every owed pixel under the existing lock/DPMS/consent gates.
    mov byte [rel fb_compose_job_active],0
    mov byte [rel fb_compose_pending],0
    mov rax,[rel fb_compose_job_generation]
    mov [rel fb_compose_completed],rax
    call fb_compose_frame_ready
    jmp .out
.learn_depth:
    ; Even blocked consumers traverse to the scene's end and count each
    ; intersected operation. At width one the next turn can therefore finish
    ; this depth without any prefix surviving a redraw. Keep the high-water
    ; depth while the frame advances; depth changes can only increase it.
    cmp dword [rel fb_compose_job_tile_width],1
    jne .out
    mov rax,[rel fb_compose_seen]
    mov rdx,0x3fffffffffffffff
    cmp rax,rdx
    ja .fault
    shl rax,2
    cmp rax,[rel fb_compose_pixel_units]
    jbe .out
    mov [rel fb_compose_pixel_units],rax
    jmp .out
.cancel:
    mov byte [rel fb_compose_job_active],0
    mov qword [rel fb_compose_done],0
    jmp .out
.fault:
    mov byte [rel fb_compose_clip_active],0
    mov byte [rel fb_compose_prepaid],0
    mov byte [rel fb_compose_fault],1
    mov byte [rel fb_compose_pending],1
.out:
    COMPOSE_RESTORE
    ret

; EAX=1 only when the last idle turn advanced this finite scene. Pending,
; withheld, faulted and invalid jobs alone are never a reason to spin.
fb_compose_idle_progress:
    movzx eax,byte [rel fb_compose_progress]
    ret

; Read-only completion probe for SCREEN's bounded idle sender. An old serial,
; in-progress composition/copy, stale authority/mode, or changed surface cannot
; stand in for a complete current frame. CF=0 returns serial/epoch in RAX/RDX.
fb_compose_capture_probe:
    cmp byte [rel fb_compose_pending],0
    jne .unready
    cmp byte [rel fb_present_pending],0
    jne .unready
    mov rax,[rel fb_present_completed_serial]
    test rax,rax
    jz .unready
    cmp rax,[rel fb_compose_serial]
    jne .unready
    call fb_compose_context_current
    jc .unready
    mov rdx,[rel fb_surface_epoch]
    cmp rdx,[rel fb_present_completed_surface_epoch]
    jne .unready
    mov rax,[rel fb_present_completed_serial]
    clc
    ret
.unready:
    stc
    ret

; Read-only capture identity, independent of ordinary scene/damage generations.
; RAX=authority epoch, RDX=scanout, RCX=out-stride/scale/lock/reset,
; R8=shadow base. SCREEN pins these values, never mutable job-context fields.
fb_compose_capture_context:
    mov rax,[rel session_authority_epoch]
    mov rdx,[rel fb_scanout_base]
    mov ecx,[rel fb_out_stride]
    movzx r8d,byte [rel fb_scale]
    shl r8,32
    or rcx,r8
    movzx r8d,byte [rel session_locked]
    shl r8,40
    or rcx,r8
    movzx r8d,byte [rel reset_wipe_done]
    shl r8,48
    or rcx,r8
    mov r8,[rel fb_shadow_base]
    ret

; CF=0 only for precisely the context captured before this replay. The shadow
; damage epoch is deliberately absent: our own successful stores advance it.
fb_compose_context_current:
    mov rax,[rel fb_compose_requested]
    cmp rax,[rel fb_compose_job_generation]
    jne .stale
    jmp fb_compose_context_compatible
.stale:
    stc
    ret

; Ordinary redraw generations may queue behind work already in progress.
; Security/geometry identity may never do so. Visibility receipts continue
; using context_current above, so an older completed copy earns no current
; scene receipt while a newer requested generation remains outstanding.
fb_compose_context_compatible:
    mov rax,[rel session_authority_epoch]
    cmp rax,[rel fb_compose_job_authority]
    jne .stale
    mov rax,[rel fb_base]
    cmp rax,[rel fb_shadow_base]
    jne .stale
    cmp rax,[rel fb_compose_job_base]
    jne .stale
    mov rax,[rel fb_scanout_base]
    cmp rax,[rel fb_compose_job_scanout]
    jne .stale
    mov eax,[rel fb_width]
    cmp eax,[rel fb_compose_job_width]
    jne .stale
    mov eax,[rel fb_height]
    cmp eax,[rel fb_compose_job_height]
    jne .stale
    mov eax,[rel fb_stride]
    cmp eax,[rel fb_compose_job_stride]
    jne .stale
    mov eax,[rel fb_out_stride]
    cmp eax,[rel fb_compose_job_out_stride]
    jne .stale
    mov al,[rel fb_scale]
    cmp al,[rel fb_compose_job_scale]
    jne .stale
    mov al,[rel session_locked]
    cmp al,[rel fb_compose_job_locked]
    jne .stale
    cmp byte [rel reset_wipe_done],0
    jne .stale
    clc
    ret
.stale:
    stc
    ret

%include "core/abi/wdata.inc"
%macro WDATA_gui_compose_job 0
align 8
fb_compose_serial: dq 0
fb_compose_requested: dq 0
fb_compose_completed: dq 0
fb_compose_job_generation: dq 0
fb_compose_job_authority: dq 0
fb_compose_job_base: dq 0
fb_compose_job_scanout: dq 0
fb_compose_pixel_units: dq 0
fb_compose_turn_units: dq 0
fb_compose_job_width: dd 0
fb_compose_job_height: dd 0
fb_compose_job_tile_width: dd 0
fb_compose_job_stride: dd 0
fb_compose_job_out_stride: dd 0
fb_compose_job_scale: db 0
fb_compose_job_locked: db 0
fb_compose_pending: db 0
fb_compose_job_active: db 0
fb_compose_fault: db 0
fb_compose_live: db 0
fb_compose_progress: db 0
%endmacro
WDATA_DEFER WDATA_gui_compose_job
