# Sourced by the image builders: the Sentinel changes to the reference config.txt, in one place (docs/findings.md).
#   sq_boot_config <config.txt>      also writes an empty startup.txt next to it (copy both to the boot partition)
# Env: SQ_KADDR=<addr|keep|drop> (default 0x80000), SQ_RP1_UART=0 (keep firmware messages on the debug UART), SQ_PCIE=0.
sq_boot_config() {
  local f=$1
  # config.txt names cmdline=startup.txt, which the reference image lacks: "Failed to open command line file". Ship it empty.
  printf '\n' > "$(dirname "$f")/startup.txt"
  # Raspberry Pi OS leftovers the Pi 5 firmware complains about ("Unknown dtparam 'audio'", "No matching initramfs found")
  sed -i -e '/^dtparam=audio=on/d' -e '/^auto_initramfs=1/d' "$f"
  # THE boot fix: the QNX IFS jumps to an absolute address and only runs when loaded at 0x80000; the reference says 0x8000000.
  case "${SQ_KADDR:-0x80000}" in
    keep) ;;
    drop) sed -i '/^kernel_address=/d' "$f" ;;
    *) sed -i '/^kernel_address=/d' "$f"; printf '\nkernel_address=%s\n' "${SQ_KADDR:-0x80000}" >> "$f" ;;
  esac
  # fixed maximum CPU clock (cores reported 1500 MHz without it; QNX's BSP guide sets it). Needs a fan.
  grep -q '^force_turbo=' "$f" || printf 'force_turbo=1\n' >> "$f"
  # firmware and bootloader messages; enable_rp1_uart sends them to header pins 8/10 and leaves RP1 running for the OS.
  # QNX's own startup and kernel messages stay on the debug UART (TP35) either way.
  grep -q '^uart_2ndstage=' "$f" || printf 'uart_2ndstage=1\n' >> "$f"
  if [ "${SQ_RP1_UART:-1}" = 1 ]; then
    grep -q '^enable_rp1_uart=' "$f" || printf 'enable_rp1_uart=1\n' >> "$f"
  fi
  if [ "${SQ_PCIE:-1}" = 1 ] && ! grep -q '^dtparam=pciex1$' "$f"; then
    printf '\n# Sentinel-QNX: PCIe x1 for the NVMe SSD (VERIFY-ON-TARGET)\ndtparam=pciex1\ndtparam=pciex1_gen=3\n' >> "$f"
  fi
}
