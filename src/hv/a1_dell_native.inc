; The signed sole-NIC branch's actual native implementation. No selector,
; policy, reset qualification or default build option is supplied here.
; Ordinary images without PAOS_A1_SOLE_SELECTION_INC include no bytes.
%ifndef PAOS_A1_SOLE_SELECTION_INC
%error "Dell native graph requires the signed sole-NIC selection branch"
%endif
%include "hv/a1_intel_held.asm"
%include "hv/a1_dell_irq.asm"
%include "hv/a1_dell_bar.asm"
%include "hv/a1_i219_trap.asm"
%include "hv/a1_i219_virtual.asm"
%include "hv/a1_i219_identity.asm"
%include "hv/a1_i219_interrupt.asm"
%include "hv/a1_i219_data.asm"
%include "hv/a1_i219_pic.asm"
%include "hv/a1_dell_fetch.asm"
%include "hv/a1_dell_capture.asm"
%include "hv/a1_dell_completion.asm"
%include "hv/a1_dell_mii.asm"
%include "hv/a1_dell_facts.asm"
%include "hv/a1_dell_io_guard.asm"
%include "hv/a1_dell_interrupt.asm"
%include "hv/a1_dell_pic_delivery.asm"
%include "hv/a1_dell_pic_sources.asm"
%include "hv/a1_dell_virtual_exit.asm"
%include "hv/a1_dell_data_exit.asm"
%include "hv/a1_dell_virtual_full.asm"
%include "hv/a1_dell_pci.asm"
%include "hv/a1_dell_pio.asm"
%include "hv/a1_dell_route.asm"
%include "hv/driver_domain_dell_owner.asm"
%include "hv/driver_domain_dell_prepare.asm"
%include "hv/driver_domain_dell_activate.asm"
%include "hv/driver_domain_dell_start.asm"
%include "hv/driver_domain_dell_current.asm"
%include "hv/driver_domain_dell_quiesce.asm"
%include "hv/driver_domain_dell_retire.asm"
%include "hv/driver_domain_dell_stop.asm"
; These pre-existing observation helpers satisfy the returned guard's link
; references. The boot_only STOP caller never invokes reset_out/context_return
; or Intel return. They confer neither reset qualification nor native rebind.
%include "hv/driver_domain_dell_reset_out.asm"
%include "hv/driver_domain_dell_context_return.asm"
