;; MODULE gui/accessibility
;; LAYER 6
;; PURPOSE Owner-controlled contrast/larger-caption state; the widget kit owns pixels.
;; EXPORTS accessibility_contrast_toggle, accessibility_larger_toggle, accessibility_contrast, accessibility_larger
;; IMPORTS gui/lock_backdrop
;; CAPS
;; OWNER saga:accessibility

; Settings performs the unchanged local owner PID/epoch check before calling.
; Presentation only, this boot; no command registration or authority mutation.
accessibility_contrast_toggle:
    xor  byte [rel accessibility_contrast], 1
    movzx edi, byte [rel accessibility_contrast]
    jmp  lock_card_contrast_set
accessibility_larger_toggle:
    xor  byte [rel accessibility_larger], 1
    ret

%include "core/abi/wdata.inc"
%macro WDATA_gui_accessibility 0
accessibility_contrast: db 0
accessibility_larger: db 0
%endmacro
WDATA_DEFER WDATA_gui_accessibility
