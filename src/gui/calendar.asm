;; MODULE gui/calendar
;; LAYER 6
;; EXPORTS calendar_open, calendar_clock_hit, calendar_rect, calendar_hit, calendar_overlaps, calendar_toggle, calendar_close, calendar_pointer_press, calendar_other_press, calendar_escape, calendar_tick, calendar_layout, calendar_declare, calendar_reply_retire
;; IMPORTS gui/window, gui/window_mgmt, gui/summon_palette, sec/session, dev/input/ps2, gui/widget_image, svc/command, gui/command_gui
;; CAPS
;; OWNER saga:gui
; Read-only month flyout. Wall fields come from the taskbar's one local-time
; conversion; no timer, service, notification store or date-setting action.
CALENDAR_W equ 256
CALENDAR_H equ 240

; Same half-open rectangle as the painted clock. EDI/ESI preserved.
calendar_clock_hit:
    xor  eax, eax
    cmp  qword [rel fb_base], 0
    je   .out
    cmp  dword [rel fb_width], 104
    jl   .out
    cmp  dword [rel fb_height], TASKBAR_H
    jl   .out
    mov  ecx, [rel fb_width]
    sub  ecx, CLOCK_TRAY_XOFF
    cmp  edi, ecx
    jl   .out
    add  ecx, CLOCK_TRAY_W
    cmp  edi, ecx
    jge  .out
    mov  ecx, [rel fb_height]
    sub  ecx, TASKBAR_H - CLOCK_TRAY_YOFF
    cmp  esi, ecx
    jl   .out
    add  ecx, CLOCK_TRAY_H
    cmp  esi, ecx
    jge  .out
    inc  eax
.out:
    ret

; One visibility/geometry predicate for paint, hit and occlusion. No partial
; panel on a small framebuffer; the clock and the panel keep an 8px inset.
calendar_rect:
    xor  eax, eax
    cmp  byte [rel calendar_open], 1
    jne  .out
    cmp  byte [rel session_locked], SESSION_UNLOCKED
    jne  .out
    cmp  byte [rel summon_palette_open], 0
    jne  .out
    cmp  qword [rel fb_base], 0
    je   .out
    mov  r8d, [rel fb_width]
    sub  r8d, CALENDAR_W + 8
    js   .out
    mov  r9d, [rel fb_height]
    sub  r9d, TASKBAR_H + CALENDAR_H + 8
    js   .out
    mov  r10d, CALENDAR_W
    mov  r11d, CALENDAR_H
    inc  eax
.out:
    ret

; Rectangle overlap (R8/R9 left/top, ECX/EDX right/bottom), exclusive signed
; edges. Like ime_popup_overlaps, preserves all registers except RAX.
calendar_overlaps:
    push r8
    push r9
    push r10
    push r11
    call calendar_rect
    test eax, eax
    jz   .out
    xor  eax, eax
    cmp  ecx, r8d
    jle  .out
    cmp  edx, r9d
    jle  .out
    add  r10d, r8d
    cmp  [rsp + 24], r10d
    jge  .out
    add  r11d, r9d
    cmp  [rsp + 16], r11d
    jge  .out
    inc  eax
.out:
    pop  r11
    pop  r10
    pop  r9
    pop  r8
    ret

; EDI/ESI point, preserves everything except RAX.
calendar_hit:
    push rcx
    push rdx
    push r8
    push r9
    mov  r8d, edi
    mov  r9d, esi
    lea  ecx, [rdi + 1]
    lea  edx, [rsi + 1]
    call calendar_overlaps
    pop  r9
    pop  r8
    pop  rdx
    pop  rcx
    ret

calendar_today:
    call taskbar_read_wall
    cmp  byte [rel clock_wall_valid], 1
    jne  .out
    movzx eax, word [rel clock_year]
    mov  [rel calendar_year], eax
    movzx eax, byte [rel clock_month]
    mov  [rel calendar_month], eax
    mov  eax, [rel clock_day]
    mov  [rel calendar_day_seen], eax
.out:
    ret

calendar_toggle:
    cmp  byte [rel calendar_open], 0
    jne  calendar_close
    cmp  byte [rel session_locked], SESSION_UNLOCKED
    jne  .out
    call calendar_today
    cmp  byte [rel clock_wall_valid], 1
    jne  .out
    mov  byte [rel calendar_open], 1
    call calendar_rect
    test eax, eax
    jnz  .draw
    mov  byte [rel calendar_open], 0
    ret
.draw:
    call calendar_layout
    jmp  wmx_draw_all
.out:
    ret

calendar_close:
    cmp  byte [rel calendar_open], 0
    je   .out
    ; Capture the painted footprint before clearing the flag. A locked or
    ; hidden panel is already covered; do not erase the sign-in surface.
    call calendar_rect
    mov  byte [rel calendar_open], 0
    test eax, eax
    jz   .out
    push r8
    push r9
    push r10
    push r11
    call ps2_cursor_hide
    pop  r11
    pop  r10
    pop  r9
    pop  r8
    call wallpaper_paint_rect
    call wmx_draw_all
.out:
    ret

calendar_escape:
calendar_other_press:
    cmp  byte [rel calendar_open], 0
    je   .no
    call calendar_close
    mov  eax, 1
    ret
.no:
    xor  eax, eax
    ret

; Runs before underlying press handlers. Outside-dismiss consumes that press.
; Inside, only previous/next month and Today act; dates remain read-only.
calendar_pointer_press:
    cmp  byte [rel calendar_open], 0
    je   .no
    call calendar_hit
    test eax, eax
    jz   .close
    call calendar_rect
    sub  edi, r8d
    sub  esi, r9d
    cmp  esi, 32
    jae  .footer
    cmp  edi, 32
    jb   .previous
    cmp  edi, CALENDAR_W - 32
    jae  .next
    jmp  .yes
.footer:
    cmp  esi, CALENDAR_H - 24
    jb   .yes
    call calendar_browse_today
    jmp  .yes
.previous:
    call calendar_browse_previous
    jmp  .yes
.next:
    call calendar_browse_next
.yes:
    mov  eax, 1
    ret
.close:
    call calendar_close
    jmp  .yes
.no:
    xor  eax, eax
    ret

; Pointer and command routes share these exact bounded browsing operations.
; Callers establish visibility first; neither route changes the wall clock.
calendar_browse_previous:
    cmp  dword [rel calendar_month], 1
    jne  .decrement
    cmp  dword [rel calendar_year], 1970
    jbe  .out
    dec  dword [rel calendar_year]
    mov  dword [rel calendar_month], 13
.decrement:
    dec  dword [rel calendar_month]
    jmp  calendar_browse_redraw
.out:
    ret

calendar_browse_next:
    cmp  dword [rel calendar_month], 12
    jne  .increment
    cmp  dword [rel calendar_year], 9999
    jae  .out
    inc  dword [rel calendar_year]
    mov  dword [rel calendar_month], 0
.increment:
    inc  dword [rel calendar_month]
    jmp  calendar_browse_redraw
.out:
    ret

calendar_browse_today:
    call calendar_today
calendar_browse_redraw:
    call calendar_layout
    jmp  wmx_draw_all

; Existing clock cadence calls after reading local wall. Repaint only on a
; day change; preserves a browsed month and moves today's marker at midnight.
calendar_tick:
    cmp  byte [rel calendar_open], 1
    jne  .out
    mov  eax, [rel clock_day]
    cmp  eax, [rel calendar_day_seen]
    je   .out
    mov  [rel calendar_day_seen], eax
    jmp  wmx_draw_all
.out:
    ret

; Gregorian month layout, Sunday first. No dependency on the host date or
; on clock_day for browsed months. Bounded to 11 month additions, 1970..9999.
calendar_layout:
    mov  r8d, [rel calendar_year]
    lea  eax, [r8 - 1]
    imul r9d, eax, 365
    mov  r10d, eax
    shr  eax, 2
    add  r9d, eax
    mov  eax, r10d
    xor  edx, edx
    mov  ecx, 100
    div  ecx
    sub  r9d, eax
    mov  eax, r10d
    xor  edx, edx
    mov  ecx, 400
    div  ecx
    add  r9d, eax
    sub  r9d, 719162                    ; days before 1970-01-01
    xor  r10d, r10d                     ; leap-day increment
    test r8d, 3
    jnz  .months
    mov  eax, r8d
    xor  edx, edx
    mov  ecx, 100
    div  ecx
    test edx, edx
    jnz  .leap
    mov  eax, r8d
    xor  edx, edx
    mov  ecx, 400
    div  ecx
    test edx, edx
    jnz  .months
.leap:
    inc  r10d
.months:
    lea  rsi, [rel clock_month_days]
    xor  ecx, ecx
    mov  r8d, [rel calendar_month]
    dec  r8d
.month:
    movzx eax, byte [rsi + rcx]
    cmp  ecx, 1
    jne  .length
    add  eax, r10d
.length:
    cmp  ecx, r8d
    je   .selected
    add  r9d, eax
    inc  ecx
    jmp  .month
.selected:
    mov  [rel calendar_days], eax
    lea  eax, [r9 + 4]                 ; 1970-01-01 was Thursday
    xor  edx, edx
    mov  ecx, 7
    div  ecx
    mov  [rel calendar_first], edx
    ret

align 4
calendar_year: dd 1970
calendar_month: dd 1
calendar_days: dd 31
calendar_first: dd 4
calendar_day_seen: dd -1
calendar_open: db 0

; CALENDAR_COMMAND_BEGIN
; One native entry for the six public flyout operations. Registry dispatch
; keeps the normal MUTATE owner ticket floor; the desktop's existing binding
; and lock gate is checked again here. This never sets a date or grants HUMAN.
calendar_declare:
    lea  rdi, [rel str_verb_calendar]
    lea  rsi, [rel cmd_verb_calendar]
    xor  edx, edx
    mov  ecx, ARGT_TEXT
    xor  r8, r8
    mov  r9, 1
    call command_register_verb
    ret

cmd_verb_calendar:
    push rbx
    push r12
    sub  rsp, 8
    mov  rbx, rdi
    mov  r12, rsi
    call calendar_reply_retire
    call session_shell_require_unlocked
    test eax, eax
    jnz  .locked
    mov  rdi, [rbx + REQ_ARG]
    test rdi, rdi
    jz   .bad
    lea  rsi, [rel str_calendar_status]
    call strcmp
    test eax, eax
    jz   .report
    mov  rdi, [rbx + REQ_ARG]
    lea  rsi, [rel str_calendar_close]
    call strcmp
    test eax, eax
    jz   .close
    mov  rdi, [rbx + REQ_ARG]
    lea  rsi, [rel str_calendar_open]
    call strcmp
    test eax, eax
    jz   .open
    call calendar_rect
    test eax, eax
    jz   .busy
    mov  rdi, [rbx + REQ_ARG]
    lea  rsi, [rel str_calendar_previous]
    call strcmp
    test eax, eax
    jz   .previous
    mov  rdi, [rbx + REQ_ARG]
    lea  rsi, [rel str_calendar_next]
    call strcmp
    test eax, eax
    jz   .next
    mov  rdi, [rbx + REQ_ARG]
    lea  rsi, [rel str_calendar_today]
    call strcmp
    test eax, eax
    jnz  .bad
    cmp  byte [rel clock_wall_valid], 1
    jne  .busy
    call calendar_browse_today
    jmp  .report
.previous:
    call calendar_browse_previous
    jmp  .report
.next:
    call calendar_browse_next
    jmp  .report
.open:
    cmp  byte [rel calendar_open], 1
    je   .visible
    call calendar_toggle
.visible:
    call calendar_rect
    test eax, eax
    jz   .busy
    jmp  .report
.close:
    call calendar_close
.report:
    call calendar_reply
    mov  qword [r12 + RSP_CODE], CMDE_OK
    jmp  .out
.bad:
    mov  qword [r12 + RSP_CODE], CMDE_BADARG
    jmp  .out
.busy:
    mov  qword [r12 + RSP_CODE], CMDE_BUSY
    jmp  .out
.locked:
    mov  qword [r12 + RSP_CODE], CMDE_DESKTOP_LOCKED
.out:
    xor  eax, eax
    add  rsp, 8
    pop  r12
    pop  rbx
    ret

calendar_reply_retire:
    mov  byte [rel gui_out_ready], 0
    mov  byte [rel gui_out_buf], 0
    jmp  gui_out_reset

; Fixed keys plus ten unsigned 32-bit decimals: under 240 bytes,
; within the existing GUI staging lane. No pointers, credentials or host time.
calendar_reply:
    lea  rdi, [rel str_calendar_reply_open]
    call gui_out_str
    movzx edi, byte [rel calendar_open]
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_visible]
    call gui_out_str
    call calendar_rect
    mov  edi, eax
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_year]
    call gui_out_str
    mov  edi, [rel calendar_year]
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_month]
    call gui_out_str
    mov  edi, [rel calendar_month]
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_days]
    call gui_out_str
    mov  edi, [rel calendar_days]
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_first]
    call gui_out_str
    mov  edi, [rel calendar_first]
    call gui_out_dec
    ; The painter's current-day marker can move without changing the browsed
    ; month. Include the same cached local-wall facts in GET/OBSERVE; status
    ; does not sample a clock or redraw the desktop.
    lea  rdi, [rel str_calendar_reply_today_valid]
    call gui_out_str
    movzx edi, byte [rel clock_wall_valid]
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_today_year]
    call gui_out_str
    movzx edi, word [rel clock_year]
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_today_month]
    call gui_out_str
    movzx edi, byte [rel clock_month]
    call gui_out_dec
    lea  rdi, [rel str_calendar_reply_today_day]
    call gui_out_str
    movzx edi, byte [rel clock_date_day]
    call gui_out_dec
    mov  byte [rel gui_out_ready], 1
    ret

str_verb_calendar: db "CALENDAR", 0
str_calendar_status: db "status", 0
str_calendar_open: db "open", 0
str_calendar_close: db "close", 0
str_calendar_previous: db "previous", 0
str_calendar_next: db "next", 0
str_calendar_today: db "today", 0
str_calendar_reply_open: db " CALENDAR open=", 0
str_calendar_reply_visible: db " visible=", 0
str_calendar_reply_year: db " year=", 0
str_calendar_reply_month: db " month=", 0
str_calendar_reply_days: db " days=", 0
str_calendar_reply_first: db " first=", 0
str_calendar_reply_today_valid: db " today_valid=", 0
str_calendar_reply_today_year: db " today_year=", 0
str_calendar_reply_today_month: db " today_month=", 0
str_calendar_reply_today_day: db " today_day=", 0
