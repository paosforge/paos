# Roadmap

This is the plan, not a promise. Things move between versions as we learn. There are no dates: a version ships when it passes its applicable checks. Open checks that apply to the whole fleet now cover eight reference machines; machine-specific checks retain their stated applicability.

"Done" below records tagged results, each on one build: 18 across the former six-machine fleet, with explicit exceptions and emulator-equivalent checks stated below, and one across all eight current reference machines. Completed tags keep their original definitions. The earlier 18 do not certify the current engineering build or the two added machines. Everything else is planned or in progress.

**December 23, 2026 update:** authenticated remote control (incoming SSH) has tagged results on all eight current machines on one engineering build, the first required item to do so. Snapshot 14 moves the source to that build (version 0.0.329) and records 19 of 47 required items with tagged results. The scope is 47 required items, a corrected count; earlier snapshots said 48. The 18 earlier tags keep their original six-machine scope. This makes no release claim.

## 0.1 Preview: a solid base you can try

**Done** (19 of 47 required items with tagged results when this snapshot was made). On the six machines covered by the earlier tags:
- One PaOS image that starts on all six reference machines
- The core Secure Boot chain: tampered boot files are refused (the full try-and-install journey isn't checked yet)
- Recovery from a bad start
- All processor cores in use; hardware discovery; interrupts and clocks; memory protection
- Hardware error handling
- Common driver framework, where each device reports its real state, including when it is limited or not working
- The old separate Console retired from view in favour of Terminal: it is hidden, never opens by itself and has no Start entry; a protected recovery path stays
- Cryptography and identity base
- Disk sector geometry: 512-byte transfers on four machines (not applicable on the Dell and HP); unsupported 4Kn geometry refused before I/O and never reported healthy, checked with emulator equivalents. One transfer result was regraded from its saved original after a grader correction. Broader disk compatibility is planned for 0.2
- System information, including the measured device name, checked on all six machines
- Signed modules and bundles: 30 checks on one build across all six machines for signature checking, declared trust anchors, admission permissions, and safe refusal of missing isolation or invalid signatures. Broader app-kit refinements remain in progress

- Wired networking: four frozen checks on all six machines (24 results)
- TCP retry, timeout, cancellation and cleanup: six checks on all six machines (36 results)
- Multicore scheduling for scaling, responsiveness, fairness and idle: eleven checks on all six machines (66 results). Inference scaling remains optional 0.1 stretch work, outside these closure checks

On all eight current machines, on one engineering build:
- Authenticated remote control over incoming SSH: nine checks (72 results) for the existing command set, the included SSH server, who may connect, what they may target and do, replay refusal, and remote access that works whether or not the console is locked and never unlocks the desktop. The authenticated UDP check covers a lab-only interface that the public image leaves out; the release build is checked again before release

**In progress for 0.1:**
- Headless boot and operation, with no display attached (new requirement; still open)
- Try from USB, approve the PaOS key, install to free space or a second disk
- Owner password, lock screen and sign-in
- Desktop, windows, Start menu and taskbar; Settings; Terminal; Explorer; wallpaper; clock
- Network Monitor, SSH out, and SSH in staying off until you add your own key
- Reading Windows and Linux drives; writing to PaOS's own partition and USB sticks
- Linux in a virtual machine, with Claude Code and Codex in the Terminal
- Network chips without a native driver, through the Linux guest
- Apps as single `.paosapp` files, with a permission card
- Typed commands (each with a fixed name and checked inputs) that scripts and AI tools can use, with your permission
- Failure records, a report you can send yourself, and USB repair in Rescue
- Published boot-time and reliability measurements
- Security: processor protections, signed updates, a public way to report security problems, and fuzz testing (feeding programs large amounts of malformed input to find bugs)

**Maybe in 0.1** (only if ready in time; never holds the release):
- Web browser in a window
- Local AI running on the processor
- Win+Space chat app

## 0.2: more of your hardware, more everyday use

- Sound, sleep and wake, and USB network adapters
- Windows and Linux desktop apps in a window
- Install by shrinking Windows, and writing to Windows and Linux drives
- More built-in apps and tools, and smaller updates

## 0.3

More languages, smarter safety and more AI features. Details later.

## Later

Wi-Fi, GPU acceleration for AI, and an outside security review before 1.0. Details later.
